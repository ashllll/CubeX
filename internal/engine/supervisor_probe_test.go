package engine

import (
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestProbeCoreHealthForWithPorts_RequiresHTTP200AndBearerSecret(t *testing.T) {
	var sawBearer atomic.Bool
	mockClash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/version" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer sup-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		sawBearer.Store(true)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"version":"v1.19.0"}`))
	}))
	defer mockClash.Close()

	mgr := NewManager(t.TempDir(), schema.NewDefaultIR())
	selfProc, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}

	// Without secret -> mock returns 401 Unauthorized -> must NOT be considered healthy!
	if mgr.probeCoreHealthForWithPorts(selfProc, nil, schema.EngineMihomo, mockClash.URL, "", 0, 120*time.Millisecond) {
		t.Fatalf("expected HTTP 401 response without ClashSecret to fail health probe")
	}

	// With matching secret -> mock returns 200 OK -> healthy!
	if !mgr.probeCoreHealthForWithPorts(selfProc, nil, schema.EngineMihomo, mockClash.URL, "sup-secret", 0, 200*time.Millisecond) {
		t.Fatalf("expected HTTP 200 response with Bearer secret to pass health probe")
	}
	if !sawBearer.Load() {
		t.Fatalf("expected probe to send Authorization: Bearer sup-secret")
	}
}
