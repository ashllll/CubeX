package main

import (
	"strings"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/engine"
	"github.com/zyeyefyass/CubeX/internal/schema"
)

// 首轮刷新遇到「无已启用订阅」时必须快速返回且不触网，只留一条 INFO 跳过日志。
func TestStartupSubscriptionRefreshSkipsWithoutEnabledSubs(t *testing.T) {
	cases := map[string][]schema.Subscription{
		"no_subscriptions": nil,
		"disabled": {
			{ID: "s1", Name: "off", URL: "http://127.0.0.1:1/sub", Enabled: false},
		},
		"enabled_but_empty_url": {
			{ID: "s2", Name: "nourl", URL: "", Enabled: true},
		},
	}

	for name, subs := range cases {
		t.Run(name, func(t *testing.T) {
			ir := schema.NewDefaultIR()
			ir.Subscriptions = subs
			srv := &Server{
				engMgr:    engine.NewManager(t.TempDir(), ir),
				logBuffer: NewRingLogBuffer(64),
			}

			done := make(chan struct{})
			go func() {
				defer close(done)
				srv.refreshStartupSubscriptions()
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("refreshStartupSubscriptions 在无已启用订阅时阻塞")
			}

			found := false
			for _, e := range srv.logBuffer.GetLogs(0) {
				if e.Level == "INFO" && e.Module == "SUB" && strings.Contains(e.Message, "无已启用订阅") {
					found = true
				}
			}
			if !found {
				t.Fatalf("缺少 INFO 跳过日志, logs=%+v", srv.logBuffer.GetLogs(0))
			}
		})
	}
}
