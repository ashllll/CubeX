package main

import (
	"context"
	"fmt"
	"log"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/zyeyefyass/CubeX/internal/schema"
	"github.com/zyeyefyass/CubeX/internal/sub"
)

type subscriptionFetcher interface {
	FetchWithContext(ctx context.Context, url string) (*sub.FetchResult, error)
}

type subscriptionSnapshotWriter interface {
	SaveIfChanged(subMeta schema.Subscription, oldNodes []schema.ProxyNode, reason string) (bool, error)
}

type subscriptionRefreshGuard interface {
	EvaluateAndSync(ctx context.Context, validNodes []schema.ProxyNode, quota sub.QuotaTelemetry, forceReload bool, reloadEngineFn func(context.Context, []schema.ProxyNode) error) (*sub.SyncExecutionReport, error)
}

type subscriptionRefreshLogger interface {
	Add(level, module, msg string)
}

type singleSubscriptionRefreshResult struct {
	NotFound bool
	Err      error
	Body     map[string]any
}

// subscriptionRefresher owns the subscription refresh transaction: selection, fetch,
// collapse protection, snapshot writeback, config apply, engine reload and aggregate logging.
type subscriptionRefresher struct {
	recordFetch      func(id, category string)
	fetcher          subscriptionFetcher
	guard            subscriptionRefreshGuard
	snapshots        subscriptionSnapshotWriter
	logger           subscriptionRefreshLogger
	lock             func()
	unlock           func()
	getIR            func() *schema.ConfigIR
	apply            func(*schema.ConfigIR) error
	reload           func() error
	reloadWithNotice func(map[string]any) error
	scheduleProbe    func([]string)
	isDraining       func() bool
	gc               func()
	logf             func(string, ...any)
	now              func() time.Time
}

func (r *subscriptionRefresher) printf(format string, args ...any) {
	if r != nil && r.logf != nil {
		r.logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

func (r *subscriptionRefresher) logAdd(level, module, msg string) {
	if r != nil && r.logger != nil {
		r.logger.Add(level, module, msg)
	}
}

func (r *subscriptionRefresher) nowTime() time.Time {
	if r != nil && r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (r *subscriptionRefresher) gcNow() {
	if r != nil && r.gc != nil {
		r.gc()
	}
}

// warnOverQuotaSubs emits a non-blocking reminder; it never alters subscriptions or node membership.
func (r *subscriptionRefresher) warnOverQuotaSubs(subs []schema.Subscription) {
	if r == nil {
		return
	}
	for _, w := range schema.OverQuotaSubscriptions(subs) {
		r.printf("⚠️ [SubQuota] %s", w.Message)
		r.logAdd("WARN", "SUB_QUOTA", w.Message)
	}
}

func (r *subscriptionRefresher) saveSnapshot(subRec schema.Subscription, oldNodes []schema.ProxyNode, reason string) {
	if r == nil || r.snapshots == nil || len(oldNodes) == 0 || subRec.ID == "" {
		return
	}
	if _, err := r.snapshots.SaveIfChanged(subRec, oldNodes, reason); err != nil {
		r.printf("⚠️ [SubSnapshot] 保存订阅 %s 更新前快照失败: %v", subRec.ID, err)
	}
}

func (r *subscriptionRefresher) UpdateOne(ctx context.Context, id string, force bool) singleSubscriptionRefreshResult {
	if r == nil {
		return singleSubscriptionRefreshResult{Err: fmt.Errorf("subscription refresher not initialized")}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if r.lock != nil {
		r.lock()
	}
	defer func() {
		if r.unlock != nil {
			r.unlock()
		}
	}()
	if r.isDraining != nil && r.isDraining() {
		return singleSubscriptionRefreshResult{Err: fmt.Errorf("controller is draining")}
	}
	return r.updateOneLocked(ctx, id, force)
}

// Commit the candidate while the refresh lock is held. A rejected reload must
// leave the previously active subscription and node set on disk as well.
func (r *subscriptionRefresher) commitNodes(ir *schema.ConfigIR, subs []schema.Subscription, nodes []schema.ProxyNode, notice map[string]any) error {
	next := ir.Clone()
	next.Subscriptions, next.Proxies = subs, nodes
	if err := r.apply(next); err != nil {
		return err
	}
	var err error
	if notice != nil && r.reloadWithNotice != nil {
		err = r.reloadWithNotice(notice)
	} else if r.reload != nil {
		err = r.reload()
	}
	if err != nil {
		if restore := r.apply(ir); restore != nil {
			return fmt.Errorf("reload: %w, restore: %w", err, restore)
		}
		return err
	}
	return nil
}

func (r *subscriptionRefresher) updateOneLocked(ctx context.Context, id string, force bool) singleSubscriptionRefreshResult {
	ir := r.getIR()
	if ir == nil {
		return singleSubscriptionRefreshResult{Err: fmt.Errorf("IR not initialized")}
	}
	if r.fetcher == nil {
		return singleSubscriptionRefreshResult{Err: fmt.Errorf("subscription fetcher is not initialized")}
	}
	totalNodes := 0
	var updatedProxies []schema.ProxyNode
	nextSubs := make([]schema.Subscription, len(ir.Subscriptions))
	copy(nextSubs, ir.Subscriptions)
	oldSubNodes := collectSubProxies(ir.Proxies, id)
	oldSubCount := len(oldSubNodes)
	entityMismatch := false
	for _, subItem := range nextSubs {
		if subItem.ID == id && subItem.Enabled && subItem.NodeCount > 0 && oldSubCount == 0 {
			entityMismatch = true
			break
		}
	}
	if entityMismatch {
		r.logAdd("INFO", "SUB_GUARD", fmt.Sprintf("检测到已启用订阅 (%s) 声明节点非空但实体为 0，已绕过防抖强制自愈补拉", id))
	}
	for _, p := range ir.Proxies {
		if p.Type == "direct" || p.Type == "block" || p.Type == "reject" || p.SubID == "custom" || p.SubID != id {
			updatedProxies = append(updatedProxies, p)
		}
	}
	var targetQuota sub.QuotaTelemetry
	subFound := false
	var singleFetchErr error
	var singleFailItem subSyncFailureItem
	var singleDropMsg string
	var pendingSnapshotSub *schema.Subscription
	for i := range nextSubs {
		if nextSubs[i].ID != id {
			continue
		}
		subFound = true
		if !nextSubs[i].Enabled || nextSubs[i].URL == "" {
			return singleSubscriptionRefreshResult{Body: map[string]any{"ok": true, "status": "skipped", "total_nodes": len(ir.Proxies)}}
		}
		res, err := r.fetcher.FetchWithContext(ctx, nextSubs[i].URL)
		if err == nil && res != nil && res.NodeCount > 0 && len(res.Nodes) > 0 {
			if !force && sub.NodeCountCollapsed(oldSubCount, len(res.Nodes)) {
				singleDropMsg = fmt.Sprintf("订阅「%s」节点异常暴跌 (%d -> %d)，已触发单订阅熔断并保留现有节点", nextSubs[i].Name, oldSubCount, len(res.Nodes))
				r.logAdd("WARN", "SUB_GUARD", singleDropMsg)
				applySubCircuitBreakRecord(&nextSubs[i], singleDropMsg)
				for _, p := range oldSubNodes {
					updatedProxies = append(updatedProxies, p)
					totalNodes++
				}
			} else {
				prevSubCopy := ir.Subscriptions[i]
				pendingSnapshotSub = &prevSubCopy
				nextSubs[i].NodeCount = res.NodeCount
				nextSubs[i].UsedBytes = res.Upload + res.Download
				nextSubs[i].TotalBytes = res.Total
				nextSubs[i].ExpireAt = res.Expire
				nextSubs[i].UpdatedAt = r.nowTime()
				clearSubErrorRecord(&nextSubs[i])
				if r.recordFetch != nil {
					r.recordFetch(nextSubs[i].ID, "")
				}
				targetQuota = sub.QuotaTelemetry{
					Upload:   res.Upload,
					Download: res.Download,
					Total:    res.Total,
					Expire:   res.Expire,
				}
				prefix := fmt.Sprintf("[%s]", nextSubs[i].Name)
				for _, n := range res.Nodes {
					n.SubID = nextSubs[i].ID
					if !strings.HasPrefix(n.Name, prefix) {
						n.Name = fmt.Sprintf("%s %s", prefix, n.Name)
					}
					applySubDisabledState(nextSubs[i], &n)
					updatedProxies = append(updatedProxies, n)
				}
				totalNodes += res.NodeCount
			}
		} else {
			if err == nil {
				err = &sub.FetchError{Category: "empty_body", Domain: nextSubs[i].Name, Hint: sub.SuggestFetchHint("empty_body", 0, ""), Message: "far-end returned 0 valid nodes"}
			}
			singleFetchErr = err
			singleFailItem = applySubFetchErrorRecord(&nextSubs[i], err)
			if r.recordFetch != nil {
				r.recordFetch(nextSubs[i].ID, singleFailItem.Category)
			}
			r.printf("⚠️ [Sub] Failed to fetch sub '%s' (domain=%s, category=%s, http=%d, used_proxy=%v): %v. Preserving existing nodes.",
				nextSubs[i].Name, singleFailItem.Domain, singleFailItem.Category, singleFailItem.HTTPStatus, singleFailItem.UsedProxy, err)
			r.logAdd("WARN", "SUB", fmt.Sprintf("订阅「%s」拉取失败 (%s, 域名=%s): 已保留现有节点", nextSubs[i].Name, singleFailItem.Category, singleFailItem.Domain))
			for _, p := range oldSubNodes {
				updatedProxies = append(updatedProxies, p)
				totalNodes++
			}
		}
		break
	}
	if !subFound {
		return singleSubscriptionRefreshResult{NotFound: true}
	}
	r.warnOverQuotaSubs(nextSubs)
	if singleDropMsg != "" {
		ir.Subscriptions = nextSubs
		if err := r.apply(ir); err != nil {
			return singleSubscriptionRefreshResult{Err: err}
		}
		return singleSubscriptionRefreshResult{Body: map[string]any{
			"ok":          true,
			"status":      "circuit_broken",
			"message":     singleDropMsg,
			"total_nodes": totalNodes,
		}}
	}
	if singleFetchErr != nil {
		ir.Subscriptions = nextSubs
		if err := r.apply(ir); err != nil {
			return singleSubscriptionRefreshResult{Err: err}
		}
		return singleSubscriptionRefreshResult{Body: map[string]any{
			"ok":             false,
			"status":         "fetch_failed",
			"error":          singleFetchErr.Error(),
			"error_category": singleFailItem.Category,
			"error_domain":   singleFailItem.Domain,
			"http_status":    singleFailItem.HTTPStatus,
			"error_hint":     singleFailItem.Hint,
			"used_proxy":     singleFailItem.UsedProxy,
			"total_nodes":    totalNodes,
		}}
	}
	outcomeStatus := "updated"
	msg := fmt.Sprintf("订阅更新完成，共加载 %d 个节点", totalNodes)
	if r.guard != nil {
		report, guardErr := r.guard.EvaluateAndSync(
			ctx,
			updatedProxies,
			targetQuota,
			force || entityMismatch,
			func(ctx context.Context, validNodes []schema.ProxyNode) error {
				if pendingSnapshotSub != nil {
					r.saveSnapshot(*pendingSnapshotSub, oldSubNodes, "订阅更新前自动备份")
				}
				return r.commitNodes(ir, nextSubs, validNodes, nil)
			},
		)
		if guardErr != nil {
			return singleSubscriptionRefreshResult{Err: guardErr}
		}
		if report != nil {
			msg = report.Message
			switch report.Outcome {
			case sub.OutcomeCircuitBroken:
				outcomeStatus = "circuit_broken"
				r.logAdd("WARN", "SUB_GUARD", fmt.Sprintf("单订阅熔断保护: %s", report.Message))
			case sub.OutcomeSkippedUnchanged:
				outcomeStatus = "skipped_unchanged"
				r.logAdd("INFO", "SUB_GUARD", fmt.Sprintf("单订阅防抖静默跳过: %s", report.Message))
				ir.Subscriptions = nextSubs
				if err := r.apply(ir); err != nil {
					return singleSubscriptionRefreshResult{Err: err}
				}
			case sub.OutcomeAppliedAndReload:
				outcomeStatus = "updated"
				r.logAdd("INFO", "SUB_GUARD", fmt.Sprintf("单订阅更新已平滑生效: %s", report.Message))
			}
		}
	}
	resp := map[string]any{
		"ok":          true,
		"status":      outcomeStatus,
		"message":     msg,
		"total_nodes": totalNodes,
	}
	if r.guard == nil {
		if pendingSnapshotSub != nil {
			r.saveSnapshot(*pendingSnapshotSub, oldSubNodes, "订阅更新前自动备份")
		}
		if err := r.commitNodes(ir, nextSubs, updatedProxies, resp); err != nil {
			resp["ok"] = false
			resp["status"] = "error"
			resp["warning"] = err.Error()
			return singleSubscriptionRefreshResult{Body: resp, Err: err}
		}
	}
	if outcomeStatus == "updated" && r.scheduleProbe != nil {
		r.scheduleProbe([]string{id})
	}
	r.gcNow()
	return singleSubscriptionRefreshResult{Body: resp}
}

func (r *subscriptionRefresher) UpdateAll(ctx context.Context, autoOnly bool) (int, int, []subSyncFailureItem, error) {
	if r == nil {
		return 0, 0, nil, fmt.Errorf("subscription refresher not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if r.lock != nil {
		r.lock()
	}
	defer func() {
		if r.unlock != nil {
			r.unlock()
		}
	}()
	if r.isDraining != nil && r.isDraining() {
		return 0, 0, nil, fmt.Errorf("controller is draining")
	}
	return r.updateAllLocked(ctx, autoOnly)
}

func (r *subscriptionRefresher) updateAllLocked(ctx context.Context, autoOnly bool) (int, int, []subSyncFailureItem, error) {
	ir := r.getIR()
	if ir == nil {
		return 0, 0, nil, fmt.Errorf("IR not initialized")
	}
	if r.fetcher == nil {
		return 0, 0, nil, fmt.Errorf("subscription fetcher is not initialized")
	}
	totalNodes := 0
	subsUpdated := 0
	var failedItems []subSyncFailureItem
	var updatedProxies []schema.ProxyNode
	nextSubs := make([]schema.Subscription, len(ir.Subscriptions))
	copy(nextSubs, ir.Subscriptions)
	oldBySub := make(map[string][]schema.ProxyNode, len(nextSubs))
	for _, p := range ir.Proxies {
		if p.Type == "direct" || p.Type == "block" || p.Type == "reject" || p.SubID == "custom" || p.SubID == "" {
			updatedProxies = append(updatedProxies, p)
		} else if p.SubID != "" {
			oldBySub[p.SubID] = append(oldBySub[p.SubID], p)
		}
	}
	type pendingSnap struct {
		subMeta schema.Subscription
		nodes   []schema.ProxyNode
	}
	var snapsToWrite []pendingSnap
	var totalQuota sub.QuotaTelemetry
	entityMismatch := hasAnyEnabledSubEntityMismatch(nextSubs, oldBySub)
	if entityMismatch {
		r.logAdd("INFO", "SUB_GUARD", "检测到存在已启用且声明有节点但本地实体缺失的订阅，自动同步将绕过防抖强制补拉自愈")
	}
	updatedSubIDs := make([]string, 0, len(nextSubs))
	for i := range nextSubs {
		if !nextSubs[i].Enabled || nextSubs[i].URL == "" || (autoOnly && !nextSubs[i].IsAutoUpdateEnabled()) {
			for _, p := range oldBySub[nextSubs[i].ID] {
				updatedProxies = append(updatedProxies, p)
				totalNodes++
			}
			continue
		}
		res, err := r.fetcher.FetchWithContext(ctx, nextSubs[i].URL)
		oldNodes := oldBySub[nextSubs[i].ID]
		prevCount := len(oldNodes)
		if err == nil && res != nil && res.NodeCount > 0 && len(res.Nodes) > 0 {
			if sub.NodeCountCollapsed(prevCount, len(res.Nodes)) {
				msg := fmt.Sprintf("订阅「%s」节点数异常暴跌 (%d -> %d)，已自动保留原节点与元数据", nextSubs[i].Name, prevCount, len(res.Nodes))
				r.printf("🛡️ [SubGuard] %s", msg)
				r.logAdd("WARN", "SUB_GUARD", msg)
				applySubCircuitBreakRecord(&nextSubs[i], msg)
				failedItems = append(failedItems, subSyncFailureItem{
					ID:       nextSubs[i].ID,
					Name:     nextSubs[i].Name,
					Domain:   nextSubs[i].Name,
					Category: "circuit_broken",
					Error:    msg,
					Hint:     nextSubs[i].LastErrorHint,
				})
				for _, p := range oldNodes {
					updatedProxies = append(updatedProxies, p)
					totalNodes++
				}
				continue
			}
			snapsToWrite = append(snapsToWrite, pendingSnap{
				subMeta: ir.Subscriptions[i],
				nodes:   oldNodes,
			})
			nextSubs[i].NodeCount = res.NodeCount
			nextSubs[i].UsedBytes = res.Upload + res.Download
			nextSubs[i].TotalBytes = res.Total
			nextSubs[i].ExpireAt = res.Expire
			nextSubs[i].UpdatedAt = r.nowTime()
			clearSubErrorRecord(&nextSubs[i])
			if r.recordFetch != nil {
				r.recordFetch(nextSubs[i].ID, "")
			}
			totalQuota.Upload += res.Upload
			totalQuota.Download += res.Download
			totalQuota.Total += res.Total
			if res.Expire > totalQuota.Expire {
				totalQuota.Expire = res.Expire
			}
			prefix := fmt.Sprintf("[%s]", nextSubs[i].Name)
			for _, n := range res.Nodes {
				n.SubID = nextSubs[i].ID
				if !strings.HasPrefix(n.Name, prefix) {
					n.Name = fmt.Sprintf("%s %s", prefix, n.Name)
				}
				applySubDisabledState(nextSubs[i], &n)
				updatedProxies = append(updatedProxies, n)
			}
			totalNodes += res.NodeCount
			subsUpdated++
			updatedSubIDs = append(updatedSubIDs, nextSubs[i].ID)
		} else {
			if err == nil {
				err = &sub.FetchError{Category: "empty_body", Domain: nextSubs[i].Name, Hint: sub.SuggestFetchHint("empty_body", 0, ""), Message: "far-end returned 0 valid nodes"}
			}
			failItem := applySubFetchErrorRecord(&nextSubs[i], err)
			if r.recordFetch != nil {
				r.recordFetch(nextSubs[i].ID, failItem.Category)
			}
			failedItems = append(failedItems, failItem)
			r.printf("⚠️ [Sub] Failed to fetch sub '%s' (domain=%s, category=%s, http=%d): %v. Preserving existing nodes.",
				nextSubs[i].Name, failItem.Domain, failItem.Category, failItem.HTTPStatus, err)
			for _, p := range oldNodes {
				updatedProxies = append(updatedProxies, p)
				totalNodes++
			}
		}
	}
	r.warnOverQuotaSubs(nextSubs)
	writePendingSnaps := func() {
		for _, sn := range snapsToWrite {
			r.saveSnapshot(sn.subMeta, sn.nodes, "订阅更新前自动备份")
		}
	}
	if subsUpdated == 0 {
		if len(failedItems) == 0 {
			return 0, len(ir.Proxies), nil, nil
		}
		ir.Subscriptions = nextSubs
		return 0, len(ir.Proxies), failedItems, r.apply(ir)
	}
	if r.guard != nil {
		report, guardErr := r.guard.EvaluateAndSync(
			ctx,
			updatedProxies,
			totalQuota,
			entityMismatch,
			func(ctx context.Context, validNodes []schema.ProxyNode) error {
				writePendingSnaps()
				return r.commitNodes(ir, nextSubs, validNodes, nil)
			},
		)
		if guardErr != nil {
			return subsUpdated, totalNodes, failedItems, guardErr
		}
		if report != nil {
			switch report.Outcome {
			case sub.OutcomeCircuitBroken:
				r.logAdd("WARN", "SUB_GUARD", fmt.Sprintf("批量订阅触发熔断拦截，%s", report.Message))
				r.printf("🛡️ [SubGuard] %s", report.Message)
				ir.Subscriptions = nextSubs
				return subsUpdated, len(ir.Proxies), failedItems, r.apply(ir)
			case sub.OutcomeSkippedUnchanged:
				r.logAdd("INFO", "SUB_GUARD", fmt.Sprintf("批量订阅无变更，跳过重载，%s", report.Message))
				r.printf("🛡️ [SubGuard] %s", report.Message)
				ir.Subscriptions = nextSubs
				return subsUpdated, len(ir.Proxies), failedItems, r.apply(ir)
			case sub.OutcomeAppliedAndReload:
				r.logAdd("INFO", "SUB_GUARD", fmt.Sprintf("批量订阅已加载，%s", report.Message))
				r.printf("✅ [SubGuard] %s", report.Message)
				if r.scheduleProbe != nil {
					r.scheduleProbe(updatedSubIDs)
				}
			}
		}
	} else {
		writePendingSnaps()
		if err := r.commitNodes(ir, nextSubs, updatedProxies, nil); err != nil {
			return subsUpdated, totalNodes, failedItems, err
		}
		if r.scheduleProbe != nil {
			r.scheduleProbe(updatedSubIDs)
		}
	}
	r.gcNow()
	return subsUpdated, totalNodes, failedItems, nil
}

func (r *subscriptionRefresher) RefreshAutomatic(label string) {
	count, nodes, failures, err := r.UpdateAll(context.Background(), true)
	level, msg := "INFO", ""
	switch {
	case err != nil:
		level, msg = "WARN", fmt.Sprintf("异常，%v", err)
	case len(failures) > 0:
		protected := 0
		for _, item := range failures {
			if item.Category == "circuit_broken" {
				protected++
			}
		}
		level = "WARN"
		msg = fmt.Sprintf("拉取成功 %d 个，保护拦截 %d 个，其他失败 %d 个", count, protected, len(failures)-protected)
	case count == 0:
		msg = "跳过，没有符合自动更新条件的订阅"
	case r.guard != nil:
		return
	default:
		msg = fmt.Sprintf("已加载 %d 个订阅，共 %d 个节点", count, nodes)
	}
	r.printf("[Sub] %s%s", label, msg)
	r.logAdd(level, "SUB", label+msg)
}

func (r *subscriptionRefresher) RefreshStartup() {
	if r == nil {
		return
	}
	var ir *schema.ConfigIR
	if r.getIR != nil {
		ir = r.getIR()
	}
	if ir != nil {
		for _, item := range ir.Subscriptions {
			if item.Enabled && item.URL != "" {
				r.RefreshAutomatic("开机首轮订阅自动更新")
				return
			}
		}
	}
	r.logAdd("INFO", "SUB", "开机首轮订阅更新跳过，无已启用订阅")
}

func (s *Server) newSubscriptionRefresher() *subscriptionRefresher {
	if s == nil {
		return &subscriptionRefresher{}
	}
	r := &subscriptionRefresher{
		fetcher: s.newSubFetcher(), recordFetch: s.recordSubFetch,
		getIR: func() *schema.ConfigIR {
			if s.engMgr == nil {
				return nil
			}
			return s.engMgr.GetIR()
		},
		lock:   s.subSyncMu.Lock,
		unlock: s.subSyncMu.Unlock,
		apply:  s.applyConfigIR,
		reload: func() error {
			_, err := s.reloadActiveEngine()
			return err
		},
		reloadWithNotice: func(resp map[string]any) error {
			return s.reloadActiveEngineWithNotice("订阅更新已保存", resp)
		},
		scheduleProbe: s.scheduleBackgroundSubNodesProbe,
		isDraining:    s.draining.Load,
		gc: func() {
			runtime.GC()
			debug.FreeOSMemory()
		},
		logf: log.Printf,
		now:  time.Now,
	}
	if s.logBuffer != nil {
		r.logger = s.logBuffer
	}
	if s.autoSyncGuard != nil {
		r.guard = s.autoSyncGuard
	}
	if s.subSnapshots != nil {
		r.snapshots = s.subSnapshots
	}
	return r
}
