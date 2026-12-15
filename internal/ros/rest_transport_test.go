package ros

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
)

func TestRESTTransportUsesAuthenticatedPut(t *testing.T) {
	var method, auth, contentType, body string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, auth, contentType = r.Method, r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		if r.URL.Path == "/rest/fail" {
			http.Error(w, "denied", http.StatusUnauthorized)
			return
		}
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	host, port, _ := net.SplitHostPort(u.Host)
	transport := newRESTTransport(func() ROSConfig { return ROSConfig{Host: host, Port: port, User: "operator", Password: "secret"} }, srv.Client())
	if _, err := transport.Put("items", map[string]string{"name": "edge"}); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPut || auth != "Basic b3BlcmF0b3I6c2VjcmV0" || contentType != "application/json" || body != "{\"name\":\"edge\"}" {
		t.Fatalf("method=%q auth=%q type=%q body=%q", method, auth, contentType, body)
	}
	if err := transport.Patch("patch", nil); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPatch || contentType != "application/json" || body != "null" {
		t.Fatalf("PATCH method=%q type=%q body=%q", method, contentType, body)
	}
	if _, err := transport.Get("fail", 1024); err == nil {
		t.Fatal("expected unauthorized REST error")
	}
}

func TestManagerDeviceRuntimeCachesConnectionProbe(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rest/system/resource" {
			http.NotFound(w, r)
			return
		}
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"7.25.2","board-name":"x86"}`))
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(t.TempDir())
	defer mgr.Close()
	if err := mgr.SaveConfig(map[string]string{"host": host, "port": port, "user": "operator", "password": "secret"}); err != nil {
		t.Fatal(err)
	}
	if !mgr.IsConnected() || !mgr.IsConnected() {
		t.Fatal("expected device runtime to report cached connection")
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("probe requests=%d, want 1", got)
	}
}
