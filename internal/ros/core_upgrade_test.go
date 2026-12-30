package ros

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/config"
)

const mockVerMarker = "__CUBEX_MOCK_VER__="

func TestMain(m *testing.M) {
	base := strings.ToLower(filepath.Base(os.Args[0]))
	if strings.HasPrefix(base, "mihomo") || strings.HasPrefix(base, "sing-box") {
		runROSMockCoreBinary(base)
		return
	}
	os.Exit(m.Run())
}

func runROSMockCoreBinary(base string) {
	ver := "v1.0.0"
	if exePath, err := os.Executable(); err == nil {
		if f, oErr := os.Open(exePath); oErr == nil {
			if st, sErr := f.Stat(); sErr == nil && st.Size() > 0 {
				readLen := int64(256)
				if st.Size() < readLen {
					readLen = st.Size()
				}
				buf := make([]byte, readLen)
				if _, rErr := f.ReadAt(buf, st.Size()-readLen); rErr == nil {
					tail := string(buf)
					if idx := strings.LastIndex(tail, mockVerMarker); idx >= 0 {
						rest := tail[idx+len(mockVerMarker):]
						if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
							rest = rest[:nl]
						}
						ver = strings.TrimSpace(rest)
					}
				}
			}
			_ = f.Close()
		}
	}

	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "-v":
			_, _ = os.Stdout.WriteString("Mihomo Meta " + ver + " mock\n")
			os.Exit(0)
		case "version":
			_, _ = os.Stdout.WriteString("sing-box version " + strings.TrimPrefix(ver, "v") + "\n")
			os.Exit(0)
		case "check":
			var cfgPath, etcDir string
			for i := 1; i < len(args); i++ {
				if args[i] == "-c" && i+1 < len(args) {
					cfgPath = args[i+1]
				}
				if args[i] == "-D" && i+1 < len(args) {
					etcDir = args[i+1]
				}
			}
			if cfgPath == "" || etcDir == "" {
				_, _ = os.Stderr.WriteString("missing -c or -D flag\n")
				os.Exit(2)
			}
			raw, err := os.ReadFile(cfgPath)
			if err != nil {
				_, _ = os.Stderr.WriteString("read config failed: " + err.Error() + "\n")
				os.Exit(1)
			}
			txt := string(raw)
			if strings.Contains(txt, "INVALID_FOR_"+ver) || strings.Contains(txt, "CORRUPT_JSON") {
				_, _ = os.Stderr.WriteString("FATAL decode config failed for " + ver + "\n")
				os.Exit(1)
			}
			os.Exit(0)
		case "-t":
			var cfgPath, etcDir string
			for i := 1; i < len(args); i++ {
				if args[i] == "-f" && i+1 < len(args) {
					cfgPath = args[i+1]
				}
				if args[i] == "-d" && i+1 < len(args) {
					etcDir = args[i+1]
				}
			}
			if cfgPath == "" || etcDir == "" {
				_, _ = os.Stderr.WriteString("missing -f or -d flag\n")
				os.Exit(2)
			}
			raw, err := os.ReadFile(cfgPath)
			if err != nil {
				_, _ = os.Stderr.WriteString("read yaml failed: " + err.Error() + "\n")
				os.Exit(1)
			}
			txt := string(raw)
			if strings.Contains(txt, "INVALID_FOR_"+ver) || strings.Contains(txt, "CORRUPT_YAML") {
				_, _ = os.Stderr.WriteString("configuration test failed for " + ver + "\n")
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
	os.Exit(1)
}

func buildMockBinaryPayload(t *testing.T, version string, extraPad int) []byte {
	t.Helper()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}
	baseBytes, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatalf("read test executable failed: %v", err)
	}
	var buf bytes.Buffer
	buf.Write(baseBytes)
	if extraPad > 0 {
		buf.Write(bytes.Repeat([]byte("P"), extraPad))
	}
	buf.WriteString("\n" + mockVerMarker + version + "\n")
	return buf.Bytes()
}

func writeMockCoreBinary(t *testing.T, binDir, baseName, version string, extraPad int) string {
	t.Helper()
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	fileName := baseName
	if runtime.GOOS == "windows" {
		fileName += ".exe"
	}
	fullPath := filepath.Join(binDir, fileName)
	payload := buildMockBinaryPayload(t, version, extraPad)
	// Atomic write via closed temp file + os.Rename prevents Linux kernel ETXTBSY ("text file busy")
	// when replacing an executable or racing against concurrent fork/exec calls in the test binary.
	tmpFile, err := os.CreateTemp(binDir, ".mock-core-*")
	if err != nil {
		t.Fatalf("create temp mock binary in %s: %v", binDir, err)
	}
	tmpName := tmpFile.Name()
	if _, wErr := tmpFile.Write(payload); wErr != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
		t.Fatalf("write temp mock binary %s: %v", tmpName, wErr)
	}
	if cErr := tmpFile.Close(); cErr != nil {
		_ = os.Remove(tmpName)
		t.Fatalf("close temp mock binary %s: %v", tmpName, cErr)
	}
	if mErr := os.Chmod(tmpName, 0755); mErr != nil {
		_ = os.Remove(tmpName)
		t.Fatalf("chmod temp mock binary %s: %v", tmpName, mErr)
	}
	if rErr := os.Rename(tmpName, fullPath); rErr != nil {
		_ = os.Remove(tmpName)
		t.Fatalf("rename temp mock binary to %s: %v", fullPath, rErr)
	}
	return fullPath
}

func packGzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func packTarGzSingleBinary(t *testing.T, entryName string, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	hdr := &tar.Header{
		Name:     "sing-box-pkg/" + entryName,
		Mode:     0755,
		Size:     int64(len(raw)),
		Typeflag: tar.TypeReg,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(tw, bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newIsolatedTestROSManager(t *testing.T) *Manager {
	t.Helper()
	rootDir := t.TempDir()
	d := &deviceRuntime{
		rootDir:    rootDir,
		binDir:     filepath.Join(rootDir, "bin"),
		dataDir:    filepath.Join(rootDir, "data"),
		metaFile:   filepath.Join(rootDir, "meta.json"),
		configFile: filepath.Join(rootDir, "data", "ros-config.json"),
		stopCh:     make(chan struct{}),
	}
	rest := newRESTTransport(d.configSnapshot, nil)
	d.rest = rest
	m := &Manager{device: d, rest: rest}
	t.Cleanup(func() { m.Close() })
	return m
}

func TestLocalCoreVersionCache_ModTimeSizeAndWindowsExeCompat(t *testing.T) {
	mgr := newIsolatedTestROSManager(t)

	var execCalls atomic.Int32
	mgr.device.localVerExecHook = func(binPath string, args ...string) ([]byte, error) {
		execCalls.Add(1)
		// Delegate to real mock binary execution so Windows .exe resolution and CLI flags are tested end-to-end
		mgrReal := &deviceRuntime{}
		return mgrReal.execLocalVersionCmd(binPath, args...)
	}

	// 1. Missing binaries: must fallback to default versions with ZERO exec calls
	if got := mgr.GetLocalSingboxVersion(); got != config.DefaultSingBoxVersion {
		t.Fatalf("missing sing-box version = %q, want %q", got, config.DefaultSingBoxVersion)
	}
	if got := mgr.GetLocalMihomoVersion(); got != config.DefaultMihomoVersion {
		t.Fatalf("missing mihomo version = %q, want %q", got, config.DefaultMihomoVersion)
	}
	if execCalls.Load() != 0 {
		t.Fatalf("expected 0 exec calls when binaries are absent, got %d", execCalls.Load())
	}

	// 2. Stage initial binaries (.exe on Windows): first call executes once, repeated calls hit (ModTime, Size) cache
	sbPath := writeMockCoreBinary(t, mgr.device.binDir, "sing-box", "v1.14.6", 0)
	mhPath := writeMockCoreBinary(t, mgr.device.binDir, "mihomo", "v1.19.33", 0)

	for i := 0; i < 10; i++ {
		if got := mgr.GetLocalSingboxVersion(); got != "v1.14.6" {
			t.Fatalf("iter %d: sing-box version = %q, want v1.14.6", i, got)
		}
		if got := mgr.GetLocalMihomoVersion(); got != "v1.19.33" {
			t.Fatalf("iter %d: mihomo version = %q, want v1.19.33", i, got)
		}
	}
	if execCalls.Load() != 2 {
		t.Fatalf("expected exactly 2 exec calls (1 sing-box + 1 mihomo) across 10 cached reads, got %d", execCalls.Load())
	}

	// 3. Replace binaries on disk (new Size & ModTime): cache must auto-invalidate and re-read once
	future := time.Now().Add(2 * time.Second)
	writeMockCoreBinary(t, mgr.device.binDir, "sing-box", "v1.14.7", 64)
	writeMockCoreBinary(t, mgr.device.binDir, "mihomo", "v1.19.34", 64)
	_ = os.Chtimes(sbPath, future, future)
	_ = os.Chtimes(mhPath, future, future)

	for i := 0; i < 5; i++ {
		if got := mgr.GetLocalSingboxVersion(); got != "v1.14.7" {
			t.Fatalf("after replace iter %d: sing-box version = %q, want v1.14.7", i, got)
		}
		if got := mgr.GetLocalMihomoVersion(); got != "v1.19.34" {
			t.Fatalf("after replace iter %d: mihomo version = %q, want v1.19.34", i, got)
		}
	}
	if execCalls.Load() != 4 {
		t.Fatalf("expected 4 total exec calls after binary replacement + 5 cached reads, got %d", execCalls.Load())
	}
}

func TestUpgradeSingboxCore_PrecheckAndRestartRollback(t *testing.T) {
	mgr := newIsolatedTestROSManager(t)
	writeMockCoreBinary(t, mgr.device.binDir, "sing-box", "v1.14.6", 0)

	etcDir := filepath.Join(mgr.device.rootDir, "etc")
	if err := os.MkdirAll(etcDir, 0755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(etcDir, "config.json")

	newBinPayload := buildMockBinaryPayload(t, "v1.14.7", 128)
	tarGzBytes := packTarGzSingleBinary(t, "sing-box", newBinPayload)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(tarGzBytes)
	}))
	defer srv.Close()

	mgr.device.latestSingboxVerFn = func() (string, error) { return "v1.14.7", nil }
	mgr.SetURLOptimizer(func(_ string) string { return srv.URL + "/sing-box.tar.gz" })
	sbArchiveSum := sha256.Sum256(tarGzBytes)
	mgr.device.releaseSHA256Hook = func(_, _, _ string) (string, error) {
		return hex.EncodeToString(sbArchiveSum[:]), nil
	}

	// Case A: Existing etc/config.json fails new binary `check -c <cfg> -D <etcDir>` -> must block BEFORE replacing old binary!
	if err := os.WriteFile(cfgPath, []byte(`{"note":"INVALID_FOR_v1.14.7"}`), 0644); err != nil {
		t.Fatal(err)
	}
	restartCalled := 0
	_, err := mgr.UpgradeSingboxCore(func() error {
		restartCalled++
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "precheck failed") {
		t.Fatalf("expected config precheck failure, got err=%v", err)
	}
	if restartCalled != 0 {
		t.Fatalf("restartFn must not be called when config precheck fails, got %d calls", restartCalled)
	}
	if got := mgr.GetLocalSingboxVersion(); got != "v1.14.6" {
		t.Fatalf("old sing-box binary must remain v1.14.6 after precheck rejection, got %q", got)
	}

	// Case B: Config passes precheck, but restartFn fails on v1.14.7 -> must restore .bak (v1.14.6), recover old core, and return error!
	if err := os.WriteFile(cfgPath, []byte(`{"log":{"level":"info"}}`), 0644); err != nil {
		t.Fatal(err)
	}
	var seenVersionsInRestart []string
	_, err = mgr.UpgradeSingboxCore(func() error {
		verNow := mgr.GetLocalSingboxVersion()
		seenVersionsInRestart = append(seenVersionsInRestart, verNow)
		if verNow == "v1.14.7" {
			return errors.New("simulated runtime health probe failure on v1.14.7")
		}
		return nil
	})
	if err == nil {
		t.Fatal("expected UpgradeSingboxCore to return error when restartFn fails, got nil")
	}
	if got := mgr.GetLocalSingboxVersion(); got != "v1.14.6" {
		t.Fatalf("expected sing-box binary rolled back to v1.14.6 after restart failure, got %q", got)
	}
	if len(seenVersionsInRestart) != 2 || seenVersionsInRestart[0] != "v1.14.7" || seenVersionsInRestart[1] != "v1.14.6" {
		t.Fatalf("expected restartFn called first with v1.14.7 then recovery with v1.14.6, got %v", seenVersionsInRestart)
	}

	// Case C: Clean upgrade when precheck and restartFn both succeed
	gotVer, err := mgr.UpgradeSingboxCore(func() error {
		return nil
	})
	if err != nil || gotVer != "v1.14.7" {
		t.Fatalf("expected clean upgrade to v1.14.7, got ver=%q err=%v", gotVer, err)
	}
	if got := mgr.GetLocalSingboxVersion(); got != "v1.14.7" {
		t.Fatalf("expected upgraded local sing-box version v1.14.7, got %q", got)
	}
	_, _, bakPath := mgr.device.coreUpgradePaths("sing-box")
	if _, statErr := os.Stat(bakPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected backup %s cleaned up after successful upgrade", bakPath)
	}
}

func TestUpgradeMihomoCore_PrecheckAndRestartRollback(t *testing.T) {
	mgr := newIsolatedTestROSManager(t)
	writeMockCoreBinary(t, mgr.device.binDir, "mihomo", "v1.19.34", 0)

	etcDir := filepath.Join(mgr.device.rootDir, "etc")
	if err := os.MkdirAll(etcDir, 0755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(etcDir, "config.yaml")

	newBinPayload := buildMockBinaryPayload(t, "v1.19.35", 128)
	gzBytes := packGzipBytes(t, newBinPayload)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(gzBytes)
	}))
	defer srv.Close()

	mgr.device.latestMihomoVerFn = func() (string, error) { return "v1.19.35", nil }
	mgr.SetURLOptimizer(func(_ string) string { return srv.URL + "/mihomo.gz" })
	mhArchiveSum := sha256.Sum256(gzBytes)
	mgr.device.releaseSHA256Hook = func(_, _, _ string) (string, error) {
		return hex.EncodeToString(mhArchiveSum[:]), nil
	}

	// Case A: Invalid config.yaml rejected by `<tmpPath> -t -d <etcDir> -f <cfg>` before touching old binary
	if err := os.WriteFile(cfgPath, []byte("mixed-port: 7890 # INVALID_FOR_v1.19.35\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.UpgradeMihomoCore(func() error {
		t.Fatal("restartFn must not execute when mihomo -t precheck fails")
		return nil
	}); err == nil || !strings.Contains(err.Error(), "precheck failed") {
		t.Fatalf("expected mihomo config precheck error, got %v", err)
	}
	if got := mgr.GetLocalMihomoVersion(); got != "v1.19.34" {
		t.Fatalf("expected mihomo binary untouched at v1.19.34, got %q", got)
	}

	// Case B: Valid config.yaml, restartFn fails on v1.19.35 -> atomic .bak restore + recovery restart + explicit error
	if err := os.WriteFile(cfgPath, []byte("mixed-port: 7890\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var seen []string
	_, err := mgr.UpgradeMihomoCore(func() error {
		cur := mgr.GetLocalMihomoVersion()
		seen = append(seen, cur)
		if cur == "v1.19.35" {
			return errors.New("mihomo v1.19.35 startup failed")
		}
		return nil
	})
	if err == nil {
		t.Fatal("expected UpgradeMihomoCore error when restartFn fails")
	}
	if got := mgr.GetLocalMihomoVersion(); got != "v1.19.34" {
		t.Fatalf("expected mihomo binary restored to v1.19.34 after restart failure, got %q", got)
	}
	if len(seen) != 2 || seen[0] != "v1.19.35" || seen[1] != "v1.19.34" {
		t.Fatalf("expected restart sequence [v1.19.35, v1.19.34], got %v", seen)
	}
}

func TestGeoOverviewAndStatus_DynamicFilesAndZeroFakeDefaults(t *testing.T) {
	mgr := newIsolatedTestROSManager(t)

	// Point upstream URL optimizer to closed loopback server so fetch217HeidaiMeta exercises offline fallback deterministically
	closedSrv := httptest.NewServer(http.NotFoundHandler())
	closedURL := closedSrv.URL
	closedSrv.Close()
	mgr.SetURLOptimizer(func(_ string) string { return closedURL })

	// 1. Empty workspace: must return "--" and 0 (zero hardcoded fallback dates or rule counts)
	ovEmpty := mgr.GetOverview()
	geoMap, ok := ovEmpty["geodata"].(map[string]any)
	if !ok {
		t.Fatalf("expected geodata map in GetOverview, got %T", ovEmpty["geodata"])
	}
	if geoMap["geoip_date"] != "--" || geoMap["geosite_date"] != "--" || geoMap["adblock_rules"] != 0 {
		t.Fatalf("expected empty geodata {'--','--',0}, got %+v", geoMap)
	}
	if ovEmpty["geodata_update_avail"] != false {
		t.Fatalf("expected geodata_update_avail=false when empty, got %v", ovEmpty["geodata_update_avail"])
	}

	stEmpty := mgr.GetGeoDataStatus()
	if stEmpty.TotalRules != 0 || stEmpty.Version != "--" || stEmpty.GeoIPUpdated != "--" || stEmpty.GeoSiteUpdated != "--" {
		t.Fatalf("unexpected non-empty defaults in GetGeoDataStatus: %+v", stEmpty)
	}

	rulesCnt, rulesVer := mgr.device.fetch217HeidaiMeta()
	if rulesCnt != 0 || rulesVer != "--" {
		t.Fatalf("expected offline fetch217HeidaiMeta fallback (0, '--'), got (%d, %q)", rulesCnt, rulesVer)
	}

	// 2. Real files in etc/ + etc/rules/ + etc/rules_meta.json: must dynamically reflect real mtimes and rule counts
	etcDir := filepath.Join(mgr.device.rootDir, "etc")
	rulesDir := filepath.Join(etcDir, "rules")
	if err := os.MkdirAll(rulesDir, 0755); err != nil {
		t.Fatal(err)
	}
	geoipPath := filepath.Join(etcDir, "GeoIP.dat")
	geositePath := filepath.Join(etcDir, "GeoSite.dat")
	srsPath := filepath.Join(rulesDir, "adblocksingbox.srs")
	if err := os.WriteFile(geoipPath, []byte("geoip-bytes"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(geositePath, []byte("geosite-bytes"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srsPath, []byte("srs-bytes"), 0644); err != nil {
		t.Fatal(err)
	}

	tGeoIP := time.Date(2026, 11, 20, 8, 30, 0, 0, time.Local)
	tGeoSite := time.Date(2026, 11, 25, 9, 15, 0, 0, time.Local)
	_ = os.Chtimes(geoipPath, tGeoIP, tGeoIP)
	_ = os.Chtimes(geositePath, tGeoSite, tGeoSite)
	_ = os.Chtimes(srsPath, tGeoSite, tGeoSite)

	// Without rules_meta.json: falls back to real file modification dates and installed rule-set file count (1)
	ovFiles := mgr.GetOverview()
	geoFiles := ovFiles["geodata"].(map[string]any)
	if geoFiles["geoip_date"] != "2026-11-20" || geoFiles["geosite_date"] != "2026-11-25" || geoFiles["adblock_rules"] != 1 {
		t.Fatalf("expected real file dates and rule-set count=1, got %+v", geoFiles)
	}

	// With rules_meta.json: uses exact synced rule count and version
	metaRaw, _ := json.Marshal(RulesMeta{
		TotalRules: 198765,
		Version:    "20261128",
		UpdatedAt:  "2026-11-28 12:00:00",
	})
	if err := os.WriteFile(filepath.Join(etcDir, "rules_meta.json"), metaRaw, 0644); err != nil {
		t.Fatal(err)
	}

	ovMeta := mgr.GetOverview()
	geoMeta := ovMeta["geodata"].(map[string]any)
	if geoMeta["adblock_rules"] != 198765 || geoMeta["geoip_date"] != "2026-11-20" || geoMeta["geosite_date"] != "2026-11-25" {
		t.Fatalf("expected rules_meta count 198765 with real geoip/geosite dates, got %+v", geoMeta)
	}
	stMeta := mgr.GetGeoDataStatus()
	if stMeta.TotalRules != 198765 || stMeta.Version != "20261128" {
		t.Fatalf("expected GetGeoDataStatus TotalRules=198765 Version=20261128, got %+v", stMeta)
	}
}
