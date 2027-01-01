package device

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSetPolicyDeletesStaleLastIPAndMACPolicyWins(t *testing.T) {
	mgr := NewManager(t.TempDir(), nil, "")
	mac := "AA:BB:CC:DD:EE:10"
	oldIP := net.IPv4(192, 168, 1, 10).String()
	newIP := net.IPv4(192, 168, 1, 20).String()
	if err := mgr.SetPolicy(oldIP, mac, "proxy", ""); err != nil {
		t.Fatal(err)
	}
	if err := mgr.SetPolicy(newIP, mac, "media", ""); err != nil {
		t.Fatal(err)
	}
	pols := mgr.GetPolicies()
	if _, stale := pols[oldIP]; stale {
		t.Fatalf("stale LastIP policy key %s must be deleted after MAC moves", oldIP)
	}
	if pols[mac].LastIP != newIP || pols[newIP].Mode != "media" {
		t.Fatalf("unexpected policies after move: %+v", pols)
	}
	// Conflicting IP-keyed policy must not beat MAC-authoritative policy.
	mgr.mu.Lock()
	mgr.store.Policies[newIP] = DevicePolicy{Mode: "bypass", LastIP: newIP}
	mgr.mu.Unlock()
	mgr.SetHostClientFetcher(func() []HostRouterDevice {
		return []HostRouterDevice{{IP: newIP, MAC: mac, HostName: "host", Online: true}}
	})
	devices := mgr.GetDevices()
	var found *Device
	for i := range devices {
		if devices[i].IP == newIP {
			found = &devices[i]
		}
	}
	if found == nil {
		t.Fatalf("device %s not discovered: %+v", newIP, devices)
	}
	if found.Mode != "media" {
		t.Fatalf("MAC policy must win over IP policy: mode=%q, want media", found.Mode)
	}
}

func TestGetDevicesBackfillMACUpdatesMacToIPAndPolicyFallbackKeepsMACOutOfIP(t *testing.T) {
	mgr := NewManager(t.TempDir(), nil, "")
	mac := "AA:BB:CC:DD:EE:20"
	ip := net.IPv4(192, 168, 1, 30).String()
	mgr.mu.Lock()
	mgr.store.Aliases = map[string]string{mac: "Alias One"}
	mgr.store.Policies = map[string]DevicePolicy{mac: {Mode: "proxy", LastIP: ""}}
	mgr.mu.Unlock()
	mgr.SetHostClientFetcher(func() []HostRouterDevice {
		return []HostRouterDevice{
			{IP: ip, MAC: "", Online: true},
			{IP: ip, MAC: mac, Online: true},
		}
	})
	devices := mgr.GetDevices()
	var matchCount int
	var dev Device
	for _, d := range devices {
		if strings.Contains(d.IP, ":") {
			t.Fatalf("MAC-formatted key leaked into Device.IP: %q", d.IP)
		}
		if d.IP == ip || strings.EqualFold(d.MAC, mac) {
			matchCount++
			dev = d
		}
	}
	if matchCount != 1 {
		t.Fatalf("expected single merged device for %s/%s, got %d in %+v", ip, mac, matchCount, devices)
	}
	if dev.IP != ip || dev.MAC != mac || dev.Name != "Alias One" {
		t.Fatalf("unexpected merged device: %+v", dev)
	}

	mgr2 := NewManager(t.TempDir(), nil, "")
	mgr2.mu.Lock()
	mgr2.store.Aliases = map[string]string{mac: "MAC Only"}
	mgr2.store.Policies = map[string]DevicePolicy{mac: {Mode: "proxy", LastIP: ""}}
	mgr2.mu.Unlock()
	devices2 := mgr2.GetDevices()
	var fallback *Device
	for i := range devices2 {
		if strings.Contains(devices2[i].IP, ":") {
			t.Fatalf("MAC-formatted key assigned to Device.IP: %q", devices2[i].IP)
		}
		if strings.EqualFold(devices2[i].MAC, mac) {
			fallback = &devices2[i]
		}
	}
	if fallback == nil {
		t.Fatalf("expected policy fallback device for %s, got %+v", mac, devices2)
	}
	if fallback.IP != "-" || fallback.MAC != mac {
		t.Fatalf("MAC key must populate MAC field, not IP: %+v", *fallback)
	}
}

func TestGetDevicesDoesNotHoldLockAcrossExternalFetcher(t *testing.T) {
	mgr := NewManager(t.TempDir(), nil, "")
	targetIP := net.IPv4(192, 168, 1, 40).String()
	lockAttempted := make(chan struct{})
	mgr.SetHostClientFetcher(func() []HostRouterDevice {
		mgr.mu.Lock()
		mgr.mu.Unlock()
		close(lockAttempted)
		return []HostRouterDevice{{IP: targetIP, MAC: "AA:BB:CC:DD:EE:40", Online: true}}
	})
	done := make(chan []Device, 1)
	go func() { done <- mgr.GetDevices() }()
	select {
	case devices := <-done:
		found := false
		for _, d := range devices {
			if d.IP == targetIP {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected fetched device %s in %+v", targetIP, devices)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("GetDevices held m.mu across external network/fetcher call (deadlock with writer)")
	}
	<-lockAttempted
}

func TestSetPolicyReleasesLockBeforeRouterOSSync(t *testing.T) {
	src, err := os.ReadFile("manager.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "return m.SetPolicyWithScene(ip, mac, mode, boundNode,") {
		t.Fatal("SetPolicy must use the shared implementation")
	}
	start := strings.Index(string(src), "func (m *Manager) SetPolicyWithScene(")
	if start < 0 {
		t.Fatal("SetPolicy not found")
	}
	end := strings.Index(string(src)[start:], "\n}\n")
	if end < 0 {
		t.Fatal("SetPolicy end not found")
	}
	body := string(src)[start : start+end]
	if strings.Contains(body, "defer m.mu.Unlock()") {
		t.Fatal("SetPolicy must not defer lock unlock across SetClientProxy network call")
	}
	unlockIdx := strings.Index(body, "m.mu.Unlock()")
	syncIdx := strings.Index(body, "SetClientProxy")
	if unlockIdx < 0 || syncIdx < 0 || unlockIdx > syncIdx {
		t.Fatalf("SetPolicy must release m.mu before SetClientProxy: unlock=%d sync=%d", unlockIdx, syncIdx)
	}
}

func TestGetDevicesHotRebindEndpointAndEmptyBoundary(t *testing.T) {
	var oldMu, newMu sync.Mutex
	var oldAuths, newAuths []string

	oldSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oldMu.Lock()
		oldAuths = append(oldAuths, r.Header.Get("Authorization"))
		oldMu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"connections": []map[string]any{
				{"metadata": map[string]any{"sourceIP": "198.51.100.31"}},
			},
		})
	}))
	defer oldSrv.Close()

	newSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		newMu.Lock()
		newAuths = append(newAuths, r.Header.Get("Authorization"))
		newMu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"connections": []map[string]any{
				{"metadata": map[string]any{"sourceIP": "203.0.113.32"}},
			},
		})
	}))
	defer newSrv.Close()

	curBase, curSecret := oldSrv.URL, "secret-v1"
	mgr := NewManager(t.TempDir(), nil, oldSrv.URL)
	mgr.SetClashEndpointProvider(func() (string, string) {
		return curBase, curSecret
	})

	hasIP := func(devs []Device, want string) bool {
		for _, d := range devs {
			if d.IP == want {
				return true
			}
		}
		return false
	}

	if devs := mgr.GetDevices(); !hasIP(devs, "198.51.100.31") {
		t.Fatalf("phase1 expected 198.51.100.31 in %+v", devs)
	}

	// Hot-rebind to newSrv with new secret.
	oldMu.Lock()
	oldAuths = nil
	oldMu.Unlock()
	curBase, curSecret = strings.TrimPrefix(newSrv.URL, "http://")+"/", "secret-v2"

	devs2 := mgr.GetDevices()
	if !hasIP(devs2, "203.0.113.32") || hasIP(devs2, "198.51.100.31") {
		t.Fatalf("phase2 expected only 203.0.113.32 from newSrv, got %+v", devs2)
	}

	// Empty base from provider must NOT fall back to stale startup clashURL.
	curBase, curSecret = "", "secret-v3"
	_ = mgr.GetDevices()

	oldMu.Lock()
	leaked := append([]string(nil), oldAuths...)
	oldMu.Unlock()
	if len(leaked) != 0 {
		t.Fatalf("oldSrv received auth headers after rebind: %v", leaked)
	}

	newMu.Lock()
	gotNew := append([]string(nil), newAuths...)
	newMu.Unlock()
	if len(gotNew) != 1 || gotNew[0] != "Bearer secret-v2" {
		t.Fatalf("unexpected newSrv auths: %v", gotNew)
	}
}
