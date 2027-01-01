// Package failover composes the service's passive and active failover paths.
package failover

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/zyeyefyass/CubeX/internal/dataplane"
	"github.com/zyeyefyass/CubeX/internal/netutil"
	"github.com/zyeyefyass/CubeX/internal/probe"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/telemetry"
)

type LogSink interface {
	Add(level, module, msg string)
}

type TelemetrySink interface {
	Record(cat telemetry.EventCategory, level, summary string, costMs int64)
}

type Core interface {
	GetActiveEngine() schema.EngineType
	GetIR() *schema.ConfigIR
	IsCoreReady() bool
	SetCoreLogObserver(func(schema.EngineType, string))
	SetFaultCallbacks(func(string), func(schema.EngineType, string))
}

type NodeScheduler interface {
	PenalizeAndRotateNode(nodeName, reason string, cooldown time.Duration) ([]string, string)
}

type StaleFlowCleaner interface {
	KillNodeConnections(context.Context, string) (int, error)
}

type WANConnectionHealer interface {
	FlushStaleConnections(context.Context, string) error
}

type FailOpen interface {
	TriggerFailOpen(context.Context, string, ...string) error
}

// Adapters are narrow service boundaries used by the handlers and their tests.
type Adapters struct {
	Core           Core
	Scheduler      NodeScheduler
	CircuitBreaker interface {
		CurrentBackoff(string) time.Duration
		IsInStormCooldown() bool
		RecordHandshakeFailure(string, string, string) (bool, time.Duration)
	}
	StaleFlowCleaner       StaleFlowCleaner
	WANConnectionHealer    WANConnectionHealer
	FailOpen               FailOpen
	RegionAlert            func()
	Log                    LogSink
	Telemetry              TelemetrySink
	LocalConnectivityCheck func() bool
}

// Handlers contains the failover callbacks installed on core and probe engines.
type Handlers struct {
	adapters Adapters
	History  *probe.SwitchHistoryRing
}

func NewHandlers(adapters Adapters) *Handlers {
	return &Handlers{adapters: adapters, History: probe.NewSwitchHistoryRing(64)}
}

func (h *Handlers) onTrip(nodeName, reason string) {
	a := h.adapters
	var cooldown time.Duration
	var nextNode string
	if a.CircuitBreaker != nil {
		cooldown = a.CircuitBreaker.CurrentBackoff(nodeName)
	}
	if a.Scheduler != nil {
		_, nextNode = a.Scheduler.PenalizeAndRotateNode(nodeName, reason, cooldown)
	}
	var msg string
	switch {
	case nextNode != "":
		msg = fmt.Sprintf("线路 [%s] 连续握手失败（%s），已 1 秒自动切至 [%s] 并冷却 %ds", nodeName, reason, nextNode, int(cooldown.Seconds()))
	case a.CircuitBreaker != nil && a.CircuitBreaker.IsInStormCooldown():
		msg = fmt.Sprintf("多条线路连续握手异常（%s），已启动 30 秒防震荡冷静期保护", reason)
	default:
		msg = fmt.Sprintf("线路 [%s] 连续握手失败（%s），已隔离冷却 %ds", nodeName, reason, int(cooldown.Seconds()))
	}
	if a.Log != nil {
		a.Log.Add("WARN", "AutoPilot", msg)
	}
	if a.Telemetry != nil {
		a.Telemetry.Record(telemetry.CatEWMARoute, "WARN", msg, 0)
	}
	if a.StaleFlowCleaner != nil {
		killed, err := a.StaleFlowCleaner.KillNodeConnections(context.Background(), nodeName)
		if err != nil {
			log.Printf("⚠️ [StaleKiller] 被动熔断清理旧节点 [%s] 连接失败: %v", nodeName, err)
			if a.Log != nil {
				a.Log.Add("WARN", "StaleKiller", fmt.Sprintf("被动熔断清理旧节点 [%s] 连接失败: %v", nodeName, err))
			}
		} else if killed > 0 && a.Log != nil {
			a.Log.Add("INFO", "StaleKiller", fmt.Sprintf("被动熔断精准清道夫: 已立即斩断旧节点 [%s] 僵尸会话 %d 条 (0误伤其它节点与直连)", nodeName, killed))
		}
	}
}

func (h *Handlers) onRecover(nodeName string) {
	msg := fmt.Sprintf("线路 [%s] 试探恢复正常，已解除冷却隔离", nodeName)
	if h.adapters.Log != nil {
		h.adapters.Log.Add("INFO", "AutoPilot", msg)
	}
	if h.adapters.Telemetry != nil {
		h.adapters.Telemetry.Record(telemetry.CatEWMARoute, "INFO", msg, 0)
	}
}

func (h *Handlers) onSwitch(ev probe.SwitchEvent) {
	a := h.adapters
	if h.History != nil {
		h.History.Record(ev)
	}
	if ev.Emergency && strings.Contains(ev.Reason, "跨区切换") && a.RegionAlert != nil {
		a.RegionAlert()
	}
	plainReason := probe.FormatPlainSwitchReason(ev.Reason, ev.Emergency, ev)
	if a.Log != nil {
		a.Log.Add("INFO", "EWMA", fmt.Sprintf("微秒闭环选路: 组 [%s] 节点自适应切换: %s -> %s (原因: %s, 紧急: %v)", ev.Group, ev.FromNode, ev.ToNode, plainReason, ev.Emergency))
	}
	// Other groups may still use this fallback member.
	if ev.PriorityFallback {
		return
	}
	if a.StaleFlowCleaner != nil && ev.FromNode != "" {
		killed, err := a.StaleFlowCleaner.KillNodeConnections(context.Background(), ev.FromNode)
		if err != nil {
			log.Printf("⚠️ [StaleKiller] 节点漂移清理旧节点 [%s] 连接失败: %v", ev.FromNode, err)
			if a.Log != nil {
				a.Log.Add("WARN", "StaleKiller", fmt.Sprintf("节点漂移清理旧节点 [%s] 连接失败: %v", ev.FromNode, err))
			}
		} else if killed > 0 && a.Log != nil {
			a.Log.Add("INFO", "StaleKiller", fmt.Sprintf("节点漂移精准清道夫: 清理旧节点 [%s] 僵尸会话 %d 条 (0误伤其它节点与直连)", ev.FromNode, killed))
		}
	} else if ev.Emergency && a.WANConnectionHealer != nil {
		if err := a.WANConnectionHealer.FlushStaleConnections(context.Background(), fmt.Sprintf("EWMA紧急熔断切换 [%s]", ev.Group)); err != nil {
			log.Printf("⚠️ [WAN_HEALER] EWMA紧急熔断冲刷陈旧连接失败: %v", err)
			if a.Log != nil {
				a.Log.Add("WARN", "WAN_HEALER", fmt.Sprintf("EWMA紧急熔断冲刷陈旧连接失败: %v", err))
			}
		}
	}
}

func (h *Handlers) observeCoreLog(eng schema.EngineType, rawLine string) {
	if node, target, errKind, ok := probe.ParseCoreHandshakeFailure(string(eng), rawLine); ok {
		if h.adapters.CircuitBreaker != nil {
			h.adapters.CircuitBreaker.RecordHandshakeFailure(node, target, errKind)
		}
		return
	}
	if detail, ok := probe.IsUpstreamDNSJitter(rawLine); ok && h.adapters.Telemetry != nil {
		h.adapters.Telemetry.Record(telemetry.EventCategory("DNS_JITTER"), "WARN", detail, 0)
	}
}

func (h *Handlers) allCoresDown(reason string) {
	if h.adapters.FailOpen == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	fakeIPRange := ""
	if h.adapters.Core != nil {
		if ir := h.adapters.Core.GetIR(); ir != nil {
			fakeIPRange = ir.DNS.FakeIPRange
		}
	}
	if err := h.adapters.FailOpen.TriggerFailOpen(ctx, reason, fakeIPRange); err != nil && h.adapters.Log != nil {
		h.adapters.Log.Add("ERROR", "FAIL_OPEN", fmt.Sprintf("故障旁路未启用: %v", err))
	}
}

func (h *Handlers) upstreamStalled(active schema.EngineType, detail string) {
	if strings.Contains(detail, "抑制双核轮切") && h.adapters.RegionAlert != nil {
		h.adapters.RegionAlert()
	}
	if h.adapters.Log != nil {
		h.adapters.Log.Add("WARN", "WATCHDOG", fmt.Sprintf("⚠️ 引擎 %s 上游节点链路异常（内核与国内直连正常），交由 EWMA/熔断调度处理: %s", active, detail))
	}
	if esc, ok := h.adapters.Scheduler.(interface {
		EvaluateAllDeadRegionEscape(context.Context) int
	}); ok {
		netutil.SafeGo("WatchdogRegionEscape", func() {
			escCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			esc.EvaluateAllDeadRegionEscape(escCtx)
		})
	}
}

// Runtime owns the concrete probe and dataplane components while exposing them
// for the service's existing routes, workers, and telemetry.
type Runtime struct {
	WANHealer       *dataplane.WANHealer
	StaleFlowKiller *dataplane.StaleFlowKiller
	CircuitBreaker  *probe.PassiveCircuitBreaker
	EWMAScheduler   *probe.EWMAScheduler
	SwitchHistory   *probe.SwitchHistoryRing
	FailOpenCtrl    *dataplane.FailOpenController
}

type Config struct {
	Core                     Core
	EWMA                     *probe.EWMAManager
	ClashAPIBase             string
	ClashAPISecret           string
	ClashAPISecretProvider   func() string
	ClashAPIEndpointProvider func() (string, string)
	ManagedGroups            []string
	FallbackGroups           func() []string
	LocalConnectivityCheck   func() bool
	RegionAlert              func()
	Log                      LogSink
	Telemetry                TelemetrySink
}

func New(cfg Config) *Runtime {
	r := &Runtime{
		SwitchHistory:   probe.NewSwitchHistoryRing(64),
		StaleFlowKiller: dataplane.NewStaleFlowKiller(cfg.ClashAPIBase, cfg.ClashAPISecret),
	}
	if cfg.ClashAPISecretProvider != nil {
		r.StaleFlowKiller.SetSecretProvider(cfg.ClashAPISecretProvider)
	}
	if cfg.ClashAPIEndpointProvider != nil {
		r.StaleFlowKiller.SetEndpointProvider(cfg.ClashAPIEndpointProvider)
	}
	handlers := NewHandlers(Adapters{
		Core: cfg.Core, Scheduler: nil, StaleFlowCleaner: r.StaleFlowKiller,
		RegionAlert: cfg.RegionAlert, Log: cfg.Log, Telemetry: cfg.Telemetry, LocalConnectivityCheck: cfg.LocalConnectivityCheck,
	})
	r.WANHealer = dataplane.NewWANHealer(cfg.ClashAPIBase, cfg.ClashAPISecret, func(reason string) {
		if cfg.Log != nil {
			cfg.Log.Add("INFO", "WAN_HEALER", fmt.Sprintf("WAN重拨与连接自愈: 已瞬时冲刷陈旧连接池 (原因: %s)", reason))
		}
		if cfg.Telemetry != nil {
			cfg.Telemetry.Record(telemetry.CatWANIPChange, "INFO", fmt.Sprintf("宽带重新拨号或公网状态变化（%s），已自动清理旧连接", reason), 0)
		}
	})
	if cfg.ClashAPISecretProvider != nil {
		r.WANHealer.SetSecretProvider(cfg.ClashAPISecretProvider)
	}
	if cfg.ClashAPIEndpointProvider != nil {
		r.WANHealer.SetEndpointProvider(cfg.ClashAPIEndpointProvider)
	}
	handlers.adapters.WANConnectionHealer = r.WANHealer
	breaker := probe.NewPassiveCircuitBreaker(5, 5*time.Minute, handlers.onTrip, handlers.onRecover)
	handlers.adapters.CircuitBreaker = breaker
	breaker.SetLocalConnectivityCheck(cfg.LocalConnectivityCheck)
	r.CircuitBreaker = breaker
	managed := append([]string(nil), cfg.ManagedGroups...)
	var readiness func() bool
	if cfg.Core != nil {
		readiness = cfg.Core.IsCoreReady
	}
	r.EWMAScheduler = probe.NewEWMAScheduler(probe.SchedulerConfig{
		ClashAPIBase: cfg.ClashAPIBase, ClashAPISecret: cfg.ClashAPISecret,
		ClashAPISecretProvider:   cfg.ClashAPISecretProvider,
		ClashAPIEndpointProvider: cfg.ClashAPIEndpointProvider,
		TickInterval:             15 * time.Second, MaxConcurrency: 4, ManagedGroups: managed,
		FallbackGroups: cfg.FallbackGroups,
		ReadinessCheck: readiness, StartupGrace: 30 * time.Second,
	}, cfg.EWMA, handlers.onSwitch)
	handlers.adapters.Scheduler = r.EWMAScheduler
	r.EWMAScheduler.SetCircuitBreaker(breaker)
	r.FailOpenCtrl = dataplane.NewFailOpenController(func(state dataplane.FailOpenState, reason string) {
		if cfg.Log == nil {
			return
		}
		if state == dataplane.FailOpenActive {
			cfg.Log.Add("WARN", "FAIL_OPEN", fmt.Sprintf("已启用 IPv4 标记旁路: %s（DNS 与缓存 Fake-IP 的可用性未保证）", reason))
		} else {
			cfg.Log.Add("INFO", "FAIL_OPEN", fmt.Sprintf("✅ 代理引擎恢复健康，已切回正常加速: %s", reason))
		}
	})
	handlers.adapters.FailOpen = r.FailOpenCtrl
	if cfg.Core != nil {
		cfg.Core.SetCoreLogObserver(handlers.observeCoreLog)
		cfg.Core.SetFaultCallbacks(handlers.allCoresDown, handlers.upstreamStalled)
	}
	r.SwitchHistory = handlers.History
	return r
}
