package engine

import "testing"

func TestRoutineSingboxInfoDoesNotBecomeLastCoreError(t *testing.T) {
	mgr := &Manager{}

	infoLines := []string{
		"+0800 2026-12-15 18:29:09 INFO [123 0ms] inbound/tun[tun-in]: inbound connection to 198.19.0.23:443",
		"+0800 2026-12-15 18:29:09 INFO [124 0ms] inbound/mixed[mixed-in]: inbound connection from 127.0.0.1:5000",
		"+0800 2026-12-15 18:29:09 INFO [125 0ms] outbound/anytls[[glados] TW]: outbound connection to www.gstatic.com:443",
		"+0800 2026-12-15 18:29:09 INFO [126 0ms] clash-api: restful api listening at 0.0.0.0:9090",
	}
	for _, line := range infoLines {
		mgr.captureCoreOutput("stderr", line)
		if got := mgr.GetEngineFaultStatus().LastCoreError; got != "" {
			t.Fatalf("routine INFO line polluted LastCoreError: %q (line=%q)", got, line)
		}
	}

	errLine := "+0800 2026-12-15 18:30:00 ERROR connection upload handshake: dial tcp 1.2.3.4:443: i/o timeout"
	mgr.captureCoreOutput("stderr", errLine)
	if got := mgr.GetEngineFaultStatus().LastCoreError; got != errLine {
		t.Fatalf("expected real error line in LastCoreError, got %q", got)
	}
}
