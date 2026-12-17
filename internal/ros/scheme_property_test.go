package ros

import (
	"math/rand"
	"strconv"
	"strings"
	"testing"
)

func TestPropertyROSSchemeCandidatesAndURLInvariants(t *testing.T) {
	rng := rand.New(rand.NewSource(20261217))
	prefs := []string{"", "http", "https", "auto", " HTTP ", "unknown"}
	for i := 0; i < 500; i++ {
		port := strconv.Itoa(rng.Intn(65535) + 1)
		pref := prefs[rng.Intn(len(prefs))]
		cands := ResolveROSSchemeCandidates(port, pref)
		if len(cands) == 0 || len(cands) > 2 {
			t.Fatalf("port=%s pref=%q: invalid candidates %v", port, pref, cands)
		}
		normPref := NormalizeROSScheme(pref)
		if normPref != "" && cands[0] != normPref {
			t.Fatalf("port=%s pref=%q: first candidate=%q, want explicit %q", port, pref, cands[0], normPref)
		}
		if normPref == "" {
			switch port {
			case "80":
				if len(cands) != 1 || cands[0] != "http" {
					t.Fatalf("port 80 candidates=%v, want [http]", cands)
				}
			case "443":
				if cands[0] != "https" || len(cands) != 2 || cands[1] != "http" {
					t.Fatalf("port 443 candidates=%v, want [https http]", cands)
				}
			default:
				if len(cands) != 2 || cands[0] != "http" || cands[1] != "https" {
					t.Fatalf("custom port %s candidates=%v, want [http https]", port, cands)
				}
			}
		}
		for _, sch := range cands {
			if sch != "http" && sch != "https" {
				t.Fatalf("port=%s pref=%q: unexpected scheme %q", port, pref, sch)
			}
			u, err := BuildROSURLWithScheme("192.168.88.1", port, sch, "/system/resource")
			if err != nil {
				t.Fatalf("port=%s scheme=%s: BuildROSURLWithScheme error: %v", port, sch, err)
			}
			wantPrefix := sch + "://192.168.88.1:" + port + "/rest/system/resource"
			if u != wantPrefix {
				t.Fatalf("port=%s scheme=%s: url=%q, want %q", port, sch, u, wantPrefix)
			}
		}
	}
	if _, err := BuildROSURLWithScheme("192.168.88.1", "22", "http", "system/resource"); err == nil || !strings.Contains(err.Error(), "22") {
		t.Fatalf("expected port 22 rejection, got %v", err)
	}
}

func TestManagerSchemeAndPreserveHostDHCPConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir)
	defer mgr.Close()
	if err := mgr.SaveConfig(map[string]any{
		"host":               "192.168.88.1",
		"port":               "443",
		"scheme":             "https",
		"user":               "admin",
		"password":           "secret",
		"preserve_host_dhcp": true,
	}); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}
	if got := mgr.GetConfig()["scheme"]; got != "https" {
		t.Fatalf("scheme=%q, want https", got)
	}
	if !mgr.ShouldPreserveHostDHCP() {
		t.Fatal("expected preserve_host_dhcp=true")
	}
	mgr.SetPreserveHostDHCP(false)
	if mgr.ShouldPreserveHostDHCP() {
		t.Fatal("expected SetPreserveHostDHCP(false) to persist")
	}
	reloaded := NewManager(dir)
	defer reloaded.Close()
	if reloaded.GetConfig()["scheme"] != "https" || reloaded.ShouldPreserveHostDHCP() {
		t.Fatalf("persisted config mismatch: scheme=%q preserve=%v", reloaded.GetConfig()["scheme"], reloaded.ShouldPreserveHostDHCP())
	}
}
