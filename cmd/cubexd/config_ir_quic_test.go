package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The profile switch must take effect on the only explicit save/profile-change path:
// PUT /api/v1/config/ir. A dead switch (data saved but never read) is the bug being fixed.
func TestHandleConfigIRAppliesProfileQUICPolicy(t *testing.T) {
	cases := []struct {
		name      string
		quicBlock bool
		policy    string
		want      string
	}{
		{"enabled_converges_smart", true, "direct", "smart"},
		{"enabled_overrides_block", true, "block", "smart"},
		{"disabled_converges_direct", false, "smart", "direct"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServerWithDir(t)
			mux := http.NewServeMux()
			srv.RegisterRoutes(mux)

			ir := srv.engMgr.GetIR()
			ir.Meta.ActiveProfile = "balanced"
			ir.Network.QUICPolicy = tc.policy
			found := false
			for i := range ir.Profiles {
				if ir.Profiles[i].ID == "balanced" {
					ir.Profiles[i].QuicBlock = tc.quicBlock
					found = true
				}
			}
			if !found {
				t.Fatal("default IR has no balanced profile")
			}

			body, err := json.Marshal(ir)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPut, "/api/v1/config/ir", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("PUT config/ir status = %d, body = %s", rec.Code, rec.Body.String())
			}

			if got := srv.engMgr.GetIR().Network.QUICPolicy; got != tc.want {
				t.Fatalf("saved quic_policy = %q, want %q", got, tc.want)
			}
		})
	}
}
