package ikuai

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func newIKuaiTestClient(t *testing.T, handler http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/Action/login" {
			http.SetCookie(w, &http.Cookie{Name: "sess_key", Value: "reg-sess"})
			_, _ = w.Write([]byte(`{"Result":10000,"ErrMsg":"Success"}`))
			return
		}
		handler(w, r)
	})
	ts := httptest.NewServer(wrapped)
	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())
	c := NewClient(Config{Host: u.Hostname(), Port: port, User: "admin", Password: "pw"})
	return c, ts
}

func writeIKuaiRows(w http.ResponseWriter, rows []map[string]any) {
	_, _ = w.Write([]byte(`{"Result":30000,"ErrMsg":"Success","Data":{"data":`))
	if rows == nil {
		rows = []map[string]any{}
	}
	b, _ := json.Marshal(rows)
	_, _ = w.Write(b)
	_, _ = w.Write([]byte(`}}`))
}

func TestExecuteLoginAttemptResolvesRedirectAndNormalizesLoginPath(t *testing.T) {
	var mu sync.Mutex
	var gotPath, gotQuery, gotMethod, gotBody string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			w.Header().Set("Location", "/redirected/home?keep=1")
			w.WriteHeader(http.StatusFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotPath, gotQuery, gotMethod, gotBody = r.URL.Path, r.URL.RawQuery, r.Method, string(body)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"code":20000,"message":"ok","data":{}}`))
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())
	c := NewClient(Config{Host: u.Hostname(), Port: port, User: "admin", Password: "pw"})
	if _, _, _, err := c.executeLoginAttempt(ts.URL+"/start", map[string]any{"username": "admin"}); err != nil {
		t.Fatalf("executeLoginAttempt failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotPath != "/Action/login" || gotQuery != "" || gotMethod != http.MethodPost {
		t.Fatalf("redirect not normalized: path=%q query=%q method=%q", gotPath, gotQuery, gotMethod)
	}
	if !strings.Contains(gotBody, "admin") {
		t.Fatalf("login body lost on redirect: %q", gotBody)
	}
}

func TestSetBypassEscapeFallsBackToRouteStaticWhenStaticRTTogglesZero(t *testing.T) {
	var mu sync.Mutex
	var editedTable string
	var editPayload map[string]any
	c, ts := newIKuaiTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		var req RPCRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.FuncName {
		case "static_rt":
			if req.Action == "show" {
				writeIKuaiRows(w, []map[string]any{})
				return
			}
		case "route_static":
			switch req.Action {
			case "show":
				writeIKuaiRows(w, []map[string]any{{"id": 9, "ip": "198.18.0.0", "gateway": "198.51.100.10", "comment": "CubeX", "enabled": "yes"}})
				return
			case "edit":
				mu.Lock()
				editedTable = req.FuncName
				editPayload, _ = req.Param.(map[string]any)
				mu.Unlock()
			}
		}
		_, _ = w.Write([]byte(`{"Result":30000,"ErrMsg":"Success"}`))
	})
	defer ts.Close()
	logs, err := c.SetBypassEscape("198.51.100.10", "203.0.113.53", true)
	if err != nil {
		t.Fatalf("SetBypassEscape failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if editedTable != "route_static" || editPayload["enabled"] != "no" {
		t.Fatalf("expected route_static fallback edit enabled=no, got table=%q payload=%v logs=%v", editedTable, editPayload, logs)
	}
	if !strings.Contains(strings.Join(logs, ","), "3.x") {
		t.Fatalf("expected 3.x fallback log, got %v", logs)
	}
}

func TestRemoveBypassAndMultiWANUseRowIDWhenIDAbsent(t *testing.T) {
	var mu sync.Mutex
	deletes := map[string][]map[string]any{}
	c, ts := newIKuaiTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		var req RPCRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Action == "del" {
			if m, ok := req.Param.(map[string]any); ok {
				mu.Lock()
				deletes[req.FuncName] = append(deletes[req.FuncName], m)
				mu.Unlock()
			}
			_, _ = w.Write([]byte(`{"Result":30000,"ErrMsg":"Success"}`))
			return
		}
		if req.Action != "show" {
			_, _ = w.Write([]byte(`{"Result":30000,"ErrMsg":"Success"}`))
			return
		}
		switch req.FuncName {
		case "static_rt":
			writeIKuaiRows(w, []map[string]any{{"rowid": 77, "dst_addr": "198.18.0.0/15", "tagname": "CubeX"}})
		case "dhcp_option":
			writeIKuaiRows(w, []map[string]any{{"rowid": 88, "comment": "CubeX Option 6", "ip": "198.51.100.10"}})
		case "stream_ip":
			writeIKuaiRows(w, []map[string]any{{"rowid": 99, "comment": "CubeX-MultiWAN-Exempt", "dst_ip": "198.18.0.0/15"}, {"rowid": 100, "comment": "wan2", "interface": "wan2"}})
		default:
			writeIKuaiRows(w, nil)
		}
	})
	defer ts.Close()
	if _, err := c.RemoveBypass("198.51.100.10", "203.0.113.53"); err != nil {
		t.Fatalf("RemoveBypass failed: %v", err)
	}
	if _, err := c.ApplyMultiWANExemption("198.51.100.10", "lan1"); err != nil {
		t.Fatalf("ApplyMultiWANExemption failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	checks := []struct {
		fn     string
		wantID string
	}{
		{"static_rt", "77"},
		{"dhcp_option", "88"},
		{"stream_ip", "99"},
	}
	for _, chk := range checks {
		found := false
		for _, payload := range deletes[chk.fn] {
			if payload["id"] != nil {
				t.Fatalf("%s rowid-only deletion must not send id: %v", chk.fn, payload)
			}
			if rid, ok := payload["rowid"]; ok && fmtAny(rid) == chk.wantID {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s missing rowid=%s deletion, got %v", chk.fn, chk.wantID, deletes[chk.fn])
		}
	}
}

func fmtAny(v any) string {
	switch n := v.(type) {
	case float64:
		return strconv.FormatInt(int64(n), 10)
	case int:
		return strconv.Itoa(n)
	case string:
		return n
	default:
		b, _ := json.Marshal(v)
		return strings.Trim(string(b), `"`)
	}
}
