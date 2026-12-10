package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func quicDegradationRequest(t *testing.T, srv *Server, method, body string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	var reader *bytes.Reader
	if body == "" {
		reader = bytes.NewReader(nil)
	} else {
		reader = bytes.NewReader([]byte(body))
	}
	req := httptest.NewRequest(method, "/api/v1/network/quic-degradation", reader)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func setActiveProfile(t *testing.T, srv *Server, id string) {
	t.Helper()
	ir := srv.engMgr.GetIR()
	ir.Meta.ActiveProfile = id
	srv.engMgr.UpdateIR(ir)
}

func setStoredQUICPolicy(t *testing.T, srv *Server, policy string) {
	t.Helper()
	ir := srv.engMgr.GetIR()
	ir.Network.QUICPolicy = policy
	srv.engMgr.UpdateIR(ir)
}

// Covers GET/POST of the panel endpoint: the switch writes the active profile and converges
// quic_policy in one save, and a read-back agrees with what POST returned.
func TestHandleQUICDegradation(t *testing.T) {
	cases := []struct {
		name      string
		method    string
		body      string
		prepare   func(t *testing.T, srv *Server)
		wantCode  int
		wantBody  string
		wantState *struct {
			enabled bool
			policy  string
			profile string
		}
	}{
		{
			name:     "get_default_profile",
			method:   http.MethodGet,
			wantCode: http.StatusOK,
			wantState: &struct {
				enabled bool
				policy  string
				profile string
			}{true, "direct", "balanced"},
		},
		{
			name:     "post_enable_converges_smart",
			method:   http.MethodPost,
			body:     `{"enabled": true}`,
			wantCode: http.StatusOK,
			wantState: &struct {
				enabled bool
				policy  string
				profile string
			}{true, "smart", "balanced"},
		},
		{
			name:     "post_disable_converges_direct",
			method:   http.MethodPost,
			body:     `{"enabled": false}`,
			prepare:  func(t *testing.T, srv *Server) { setStoredQUICPolicy(t, srv, "smart") },
			wantCode: http.StatusOK,
			wantState: &struct {
				enabled bool
				policy  string
				profile string
			}{false, "direct", "balanced"},
		},
		{
			name:     "post_missing_profile_400",
			method:   http.MethodPost,
			body:     `{"enabled": true}`,
			prepare:  func(t *testing.T, srv *Server) { setActiveProfile(t, srv, "ghost") },
			wantCode: http.StatusBadRequest,
			wantBody: "未找到当前档位",
		},
		{
			name:     "get_missing_profile_400",
			method:   http.MethodGet,
			prepare:  func(t *testing.T, srv *Server) { setActiveProfile(t, srv, "ghost") },
			wantCode: http.StatusBadRequest,
			wantBody: "未找到当前档位",
		},
		{
			name:     "post_missing_enabled_400",
			method:   http.MethodPost,
			body:     `{}`,
			wantCode: http.StatusBadRequest,
			wantBody: "enabled",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTestServerWithDir(t)
			if tc.prepare != nil {
				tc.prepare(t, srv)
			}
			rec := quicDegradationRequest(t, srv, tc.method, tc.body)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d, body = %s", rec.Code, tc.wantCode, rec.Body.String())
			}
			if tc.wantBody != "" && !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Fatalf("body = %q, want it to contain %q", rec.Body.String(), tc.wantBody)
			}
			if tc.wantState == nil {
				return
			}

			var got struct {
				Status     string `json:"status"`
				Enabled    bool   `json:"enabled"`
				QUICPolicy string `json:"quic_policy"`
				Profile    string `json:"profile"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("decode response: %v, body = %s", err, rec.Body.String())
			}
			if got.Enabled != tc.wantState.enabled || got.QUICPolicy != tc.wantState.policy || got.Profile != tc.wantState.profile {
				t.Fatalf("response = %+v, want enabled=%v policy=%q profile=%q", got, tc.wantState.enabled, tc.wantState.policy, tc.wantState.profile)
			}
			if tc.method == http.MethodPost && got.Status != "saved" && got.Status != "saved_with_warning" {
				// The test manager has a default active engine, so the kernel switch may
				// fail here; the real daemon returns applied. Both are valid save outcomes.
				t.Fatalf("POST status = %q, want saved or saved_with_warning", got.Status)
			}

			// Read-back must agree with the write, proving it was persisted not just echoed.
			if tc.method == http.MethodPost {
				getRec := quicDegradationRequest(t, srv, http.MethodGet, "")
				if getRec.Code != http.StatusOK {
					t.Fatalf("read-back GET status = %d, body = %s", getRec.Code, getRec.Body.String())
				}
				var readBack struct {
					Enabled    bool   `json:"enabled"`
					QUICPolicy string `json:"quic_policy"`
					Profile    string `json:"profile"`
				}
				if err := json.Unmarshal(getRec.Body.Bytes(), &readBack); err != nil {
					t.Fatalf("decode read-back: %v", err)
				}
				if readBack.Enabled != got.Enabled || readBack.QUICPolicy != got.QUICPolicy || readBack.Profile != got.Profile {
					t.Fatalf("read-back = %+v, want %+v", readBack, got)
				}
			}
		})
	}
}
