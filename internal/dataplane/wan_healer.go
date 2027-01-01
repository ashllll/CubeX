package dataplane

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/zyeyefyass/CubeX/internal/clashapi"
)

// WANHealer 监控主路由网络状态切换，在 PPPoE 重拨或上游闪断恢复瞬间冲刷内核陈旧 Socket
type WANHealer struct {
	api      *clashapi.Client
	onHealed func(reason string)
}

// NewWANHealer 创建 WAN 重拨与僵尸连接瞬时冲刷器
func NewWANHealer(clashAPIBase, secret string, onHealed func(reason string)) *WANHealer {
	return &WANHealer{
		api:      clashapi.NewClient(clashAPIBase, secret, &http.Client{Timeout: 2 * time.Second}),
		onHealed: onHealed,
	}
}

// SetSecretProvider configures a dynamic provider for the Clash API Bearer secret.
func (h *WANHealer) SetSecretProvider(fn func() string) {
	if h != nil && h.api != nil {
		h.api.SecretProvider = fn
	}
}

// SetEndpointProvider configures a dynamic provider returning the live Clash API base URL and Bearer secret from one snapshot.
func (h *WANHealer) SetEndpointProvider(fn func() (string, string)) {
	if h != nil && h.api != nil {
		h.api.EndpointProvider = fn
	}
}

// FlushStaleConnections 调用内核 Clash API (DELETE /connections) 瞬时清理绑定在旧 WAN IP 上的僵尸连接
// 优势：无需重启 Mihomo / sing-box 进程，0 内存毛刺，耗时 < 3ms
func (h *WANHealer) FlushStaleConnections(ctx context.Context, reason string) error {
	if h == nil || !h.api.HasEndpoint() {
		return nil
	}
	if err := h.api.DeleteAllConnections(ctx); err != nil {
		return fmt.Errorf("flush stale connections failed: %w", err)
	}
	if h.onHealed != nil {
		h.onHealed(reason)
	}
	return nil
}

// WatchGatewayTransition clears stale connections only after a confirmed down-to-up
// transition. A probe with known=false leaves the last confirmed state unchanged.
func (h *WANHealer) WatchGatewayTransition(ctx context.Context, interval time.Duration, probeGatewayFn func() (reachable, known bool)) {
	if probeGatewayFn == nil {
		return
	}
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastReachable := true
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			currentReachable, known := probeGatewayFn()
			if !known {
				continue
			}
			if !lastReachable && currentReachable {
				// Only confirmed reachability recovery warrants clearing stale sockets.
				if err := h.FlushStaleConnections(ctx, "上游网关从确认不可达恢复为可达"); err != nil {
					log.Printf("⚠️ [WANHealer] 网关恢复后冲刷陈旧连接失败: %v", err)
				}
			}
			lastReachable = currentReachable
		}
	}
}
