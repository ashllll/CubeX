package ros

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRESTSession struct {
	mu        sync.Mutex
	responses map[string][]byte
	errs      map[string]error
	paths     []string
}

func (f *fakeRESTSession) record(path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paths = append(f.paths, path)
	if err, ok := f.errs[path]; ok {
		return err
	}
	return nil
}

func (f *fakeRESTSession) Get(path string, _ int64) ([]byte, error) {
	if err := f.record(path); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.responses[path]...), nil
}

func (f *fakeRESTSession) Patch(path string, _ any) error {
	return f.record(path)
}

func (f *fakeRESTSession) Put(path string, _ any) ([]byte, error) {
	if err := f.record(path); err != nil {
		return nil, err
	}
	return []byte("{}"), nil
}

func (f *fakeRESTSession) Delete(path string) error {
	return f.record(path)
}

func (f *fakeRESTSession) Post(path string, _ any) ([]byte, error) {
	if err := f.record(path); err != nil {
		return nil, err
	}
	return []byte("{}"), nil
}

func (f *fakeRESTSession) seenPaths() map[string]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[string]bool, len(f.paths))
	for _, path := range f.paths {
		out[path] = true
	}
	return out
}

func TestDeviceRuntimeHardwareTelemetryUsesNarrowRESTSession(t *testing.T) {
	rest := &fakeRESTSession{responses: map[string][]byte{
		"/system/resource":    []byte(`{"board-name":"RB5009","architecture-name":"arm64","version":"7.25.2","uptime":"1d2h","cpu":"ARM64","cpu-count":"4","cpu-frequency":"1400","cpu-load":"12","free-memory":"104857600","total-memory":"419430400","free-hdd-space":"52428800","total-hdd-space":"104857600"}`),
		"/system/health":      []byte(`{"temperature":"48","voltage":"24"}`),
		"/ip/address":         []byte(`[{"address":"203.0.113.8/24","interface":"ether1-wan","disabled":"false"},{"address":"192.168.88.1/24","interface":"bridge1","disabled":"false"}]`),
		"/interface/ethernet": []byte(`[{"name":"ether1","running":"true","disabled":"false","mac-address":"AA:BB:CC:DD:EE:FF","speed":"1Gbps","full-duplex":"true"}]`),
	}}
	device := newDeviceRuntime(t.TempDir(), "192.168.88.1")
	device.rest = rest

	info, err := device.GetRouterHardwareInfo()
	if err != nil {
		t.Fatalf("expected hardware telemetry via REST seam, got %v", err)
	}
	if info == nil || !info.Connected || info.Model != "RB5009" || info.CPUCount != 4 || info.Temperature != 48 {
		t.Fatalf("unexpected hardware telemetry: %+v", info)
	}
	if info.WANInterface != "ether1-wan" || info.LANInterface != "bridge1" || len(info.Interfaces) != 1 || info.Interfaces[0].Name != "ether1" {
		t.Fatalf("unexpected telemetry interfaces: %+v", info)
	}
	seen := rest.seenPaths()
	for _, path := range []string{"/system/resource", "/system/health", "/ip/address", "/interface/ethernet"} {
		if !seen[path] {
			t.Fatalf("expected REST seam call to %s, seen=%v", path, seen)
		}
	}

	facade := &Manager{device: device}
	if got, err := facade.GetRouterHardwareInfo(); err != nil || got == nil || got.Model != "RB5009" {
		t.Fatalf("expected Manager facade to delegate cached telemetry, got info=%+v err=%v", got, err)
	}

	failing := &fakeRESTSession{errs: map[string]error{"/system/resource": errors.New("rest unavailable")}}
	failedDevice := newDeviceRuntime(t.TempDir(), "192.168.88.1")
	failedDevice.rest = failing
	failedInfo, failedErr := failedDevice.GetRouterHardwareInfo()
	if failedErr == nil || !strings.Contains(failedErr.Error(), "rest unavailable") {
		t.Fatalf("expected REST failure to propagate, got info=%+v err=%v", failedInfo, failedErr)
	}
	if failedInfo == nil || failedInfo.Connected {
		t.Fatalf("expected disconnected fallback on REST failure, got %+v", failedInfo)
	}
}

func TestDeviceRuntimeConfigPersistenceAndCacheInvalidation(t *testing.T) {
	device := newDeviceRuntime(t.TempDir(), "192.168.88.1")
	device.routerHWCacheMu.Lock()
	device.routerHWInfo = &RouterHardwareInfo{Connected: true, Model: "stale"}
	device.routerHWAt = time.Now()
	device.routerHWCacheMu.Unlock()
	device.connCacheMu.Lock()
	device.connCheckedAt = time.Now()
	device.connCacheMu.Unlock()

	if err := device.SaveConfig(map[string]any{"host": " 192.168.100.1 ", "port": "22", "user": "operator", "password": "secret"}); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}
	cfg := device.configSnapshot()
	if cfg.Host != "192.168.100.1" || cfg.Port != "80" || cfg.User != "operator" || cfg.Password != "secret" {
		t.Fatalf("unexpected normalized config: %+v", cfg)
	}
	fi, err := os.Stat(device.configFile)
	if err != nil {
		t.Fatalf("expected persisted config file: %v", err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 config permissions, got %o", fi.Mode().Perm())
	}
	pdata, err := os.ReadFile(device.configFile)
	if err != nil || !strings.Contains(string(pdata), "192.168.100.1") || !strings.Contains(string(pdata), "operator") {
		t.Fatalf("unexpected persisted config: data=%q err=%v", string(pdata), err)
	}
	device.routerHWCacheMu.Lock()
	staleInfo, staleAt := device.routerHWInfo, device.routerHWAt
	device.routerHWCacheMu.Unlock()
	if staleInfo != nil || !staleAt.IsZero() {
		t.Fatalf("expected router hardware cache invalidated after config save, info=%+v at=%v", staleInfo, staleAt)
	}
	device.connCacheMu.Lock()
	checkedAt := device.connCheckedAt
	device.connCacheMu.Unlock()
	if !checkedAt.IsZero() {
		t.Fatalf("expected connection probe cache invalidated after config save, got %v", checkedAt)
	}

	if err := device.SaveConfig(map[string]any{"host": "192.168.100.2", "port": "443", "password": "******"}); err != nil {
		t.Fatalf("SaveConfig masked update failed: %v", err)
	}
	cfg = device.configSnapshot()
	if cfg.Host != "192.168.100.2" || cfg.Port != "443" || cfg.User != "operator" || cfg.Password != "secret" {
		t.Fatalf("masked update must preserve credentials, got %+v", cfg)
	}
	if err := device.SaveConfig(map[string]any{"host": "203.0.113.99", "port": "70000"}); err == nil || !strings.Contains(err.Error(), "无效 RouterOS 端口号") {
		t.Fatalf("expected invalid port rejection, got %v", err)
	}
	if got := device.configSnapshot(); got.Host != "192.168.100.2" || got.Port != "443" {
		t.Fatalf("invalid save must leave config unchanged, got %+v", got)
	}
	if err := device.ClearConfig(); err != nil {
		t.Fatalf("ClearConfig failed: %v", err)
	}
	if got := device.configSnapshot(); got.Host != "" || got.Port != "80" || got.User != "" || got.Password != "" {
		t.Fatalf("unexpected cleared config: %+v", got)
	}
}

func TestDeviceRuntimeGeoUpdateFailureRecordsLastError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	device := newDeviceRuntime(t.TempDir(), "")
	device.SetURLOptimizer(func(string) string { return srv.URL })
	reloadCalls := 0
	res, err := device.UpdateGeoData(func() error {
		reloadCalls++
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "所有规则数据包下载均未成功") {
		t.Fatalf("expected geo update failure, got res=%+v err=%v", res, err)
	}
	if res == nil || res.Success || res.FilesUpdated != 0 {
		t.Fatalf("expected failed geo update result, got %+v", res)
	}
	if reloadCalls != 0 {
		t.Fatalf("reload must not run when no geo file updated, got %d calls", reloadCalls)
	}
	st := device.GetGeoDataStatus()
	if st.IsUpdating || st.LastSuccess || st.LastError == "" {
		t.Fatalf("expected recorded failure status, got updating=%v lastSuccess=%v lastError=%q", st.IsUpdating, st.LastSuccess, st.LastError)
	}
}
