package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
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

// 开机首轮刷新是后台自动同步：auto_update=false 的「仅手动」订阅不得被偷偷拉取。
func TestStartupRefreshHonorsManualOnlySubscription(t *testing.T) {
	var hits int32
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("not-a-valid-subscription"))
	}))
	defer subSrv.Close()

	off := false
	ir := schema.NewDefaultIR()
	ir.Subscriptions = []schema.Subscription{
		{ID: "manual", Name: "Manual", URL: subSrv.URL, Enabled: true, AutoUpdate: &off, NodeCount: 1},
	}
	ir.Proxies = []schema.ProxyNode{{
		Name: "[Manual] ExistingNode", Type: "ss", Server: "198.51.100.70", Port: 8388,
		Cipher: "aes-128-gcm", Password: "secret", SubID: "manual",
	}}
	srv := &Server{
		engMgr:    engine.NewManager(t.TempDir(), ir),
		logBuffer: NewRingLogBuffer(64),
	}

	srv.refreshStartupSubscriptions()

	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Fatalf("manual-only subscription must not be fetched at startup, hits=%d", got)
	}
	found := false
	for _, p := range srv.engMgr.GetIR().Proxies {
		if p.Name == "[Manual] ExistingNode" {
			found = true
		}
	}
	if !found {
		t.Fatalf("existing node removed by startup refresh")
	}
}
