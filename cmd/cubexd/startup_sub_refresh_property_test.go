package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/quick"

	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

// 属性：开机首轮刷新只允许拉取 enabled && auto_update 的订阅。
// 任意 enabled/auto_update 组合下，手动或停用的订阅必须零上游请求且保留缓存节点。
func TestPropertyStartupRefreshGatesOnEnabledAndAutoUpdate(t *testing.T) {
	const n = 4
	check := func(seed int64) bool {
		u := uint64(seed)
		var hits [n]int32
		subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var i int
			if _, err := fmt.Sscanf(r.URL.Path, "/sub%d", &i); err == nil && i >= 0 && i < n {
				atomic.AddInt32(&hits[i], 1)
			}
			// 404 是显式拒绝：走单次直连，不触发 UA 回退/代理回拉，测试保持快速。
			w.WriteHeader(http.StatusNotFound)
		}))
		defer subSrv.Close()

		ir := schema.NewDefaultIR()
		for i := 0; i < n; i++ {
			auto := u&(1<<uint(i)) != 0
			enabled := u&(1<<uint(n+i)) != 0
			au := auto
			ir.Subscriptions = append(ir.Subscriptions, schema.Subscription{
				ID:         fmt.Sprintf("s%d", i),
				Name:       fmt.Sprintf("S%d", i),
				URL:        fmt.Sprintf("%s/sub%d", subSrv.URL, i),
				Enabled:    enabled,
				AutoUpdate: &au,
			})
			ir.Proxies = append(ir.Proxies, schema.ProxyNode{
				Name: fmt.Sprintf("[S%d] Cached", i), Type: "ss", Server: "198.51.100.10",
				Port: 8388, Cipher: "aes-128-gcm", Password: "x", SubID: fmt.Sprintf("s%d", i),
			})
		}
		srv := &Server{engMgr: engine.NewManager(t.TempDir(), ir), logBuffer: NewRingLogBuffer(128), allowPrivateSubTargets: true}
		srv.refreshStartupSubscriptions()

		got := srv.engMgr.GetIR()
		for i := 0; i < n; i++ {
			auto := u&(1<<uint(i)) != 0
			enabled := u&(1<<uint(n+i)) != 0
			if hit := atomic.LoadInt32(&hits[i]) > 0; hit != (enabled && auto) {
				return false
			}
			if enabled && !auto {
				kept := false
				for _, p := range got.Proxies {
					if p.SubID == fmt.Sprintf("s%d", i) {
						kept = true
					}
				}
				if !kept {
					return false
				}
			}
		}
		return true
	}
	if err := quick.Check(check, &quick.Config{MaxCount: 12}); err != nil {
		t.Fatal(err)
	}
}
