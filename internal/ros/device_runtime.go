package ros

import (
	"context"
	_ "embed"
	"github.com/zyeyefyass/CubeX/internal/netutil"
	"github.com/zyeyefyass/CubeX/internal/updateverify"

	"archive/tar"

	"archive/zip"

	"bytes"

	"compress/gzip"

	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"

	"encoding/json"

	"fmt"

	"io"

	"log"

	"net"

	"net/http"

	"net/url"

	"os"

	"os/exec"

	"path"

	"path/filepath"

	"runtime"

	"regexp"

	"strconv"

	"strings"

	"sync"

	"time"

	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/netenv"
)

// deviceRuntime owns RouterOS device state: connection/config caches, platform/version probes, upgrades and geodata.
// It collaborates with the narrow deviceRESTSession transport and never references Manager.
type deviceRuntime struct {
	isUpdatingGeo  bool
	geoStatusCache *GeoDataStatus
	geoCacheTime   time.Time
	rootDir        string
	binDir         string
	dataDir        string
	metaFile       string
	mu             sync.RWMutex
	upgradeMu      sync.Mutex
	config         ROSConfig
	configFile     string
	// URLOptimizer optionally rewrites download URLs through custom mirror
	URLOptimizer           func(rawURL string) string
	urlOptMu               sync.RWMutex
	mixedPortProvider      func() int
	mixedPortMu            sync.RWMutex
	controlPortProvider    func() int
	controlPortMu          sync.RWMutex
	lastConnected          bool
	lastConnectedAt        time.Time
	lastVersion            string
	lastFreeHddSpace       int64
	lastTotalHddSpace      int64
	cachedLatestMihomo     string
	cachedLatestSingbox    string
	cachedLatestPanel      string
	cachedLatestGeoVer     string
	cachedLatestGeoRules   int
	cachedVerTime          time.Time
	lastContainerMem       float64
	lastContainerMemAt     time.Time
	rest                   deviceRESTSession
	stopCh                 chan struct{}
	stopOnce               sync.Once
	verCacheMu             sync.RWMutex
	singboxVerCache        binaryVersionCacheEntry
	mihomoVerCache         binaryVersionCacheEntry
	localVerExecHook       func(binPath string, args ...string) ([]byte, error)
	latestMihomoVerFn      func() (string, error)
	latestSingboxVerFn     func() (string, error)
	releaseSHA256Hook      func(ownerRepo, tag, assetName string) (string, error)
	precheckCfgMu          sync.RWMutex
	precheckConfigProvider func(coreKind string) ([]byte, error)
	lastGeoResult          *GeoUpdateResult
	lastGeoError           string
	// Read-path async caches: router hangs must never block dashboard/status handlers.
	connCacheMu      sync.Mutex
	connCheckedAt    time.Time
	connRefreshing   bool
	routerHWCacheMu  sync.Mutex
	routerHWInfo     *RouterHardwareInfo
	routerHWErr      error
	routerHWAt       time.Time
	routerHWInFlight bool
	routerHWDone     chan struct{}
}

func newDeviceRuntime(rootDir, defaultHost string) *deviceRuntime {
	dataDir := config.ResolveStorageLayout(rootDir).DataDir
	return &deviceRuntime{
		rootDir:    rootDir,
		binDir:     filepath.Join(rootDir, "bin"),
		dataDir:    dataDir,
		metaFile:   filepath.Join(rootDir, "meta.json"),
		configFile: filepath.Join(dataDir, "ros-config.json"),
		config:     ROSConfig{Host: defaultHost, Port: "80", User: "", Password: ""},
		stopCh:     make(chan struct{}),
	}
}

func (m *deviceRuntime) configSnapshot() ROSConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

//go:embed panel_repository.conf
var panelRepositoryFile string

var panelRepository = strings.TrimSpace(panelRepositoryFile)

var injectedPanelVersion string

// SetLocalPanelVersion 允许主控进程注入编译期版本号，避免硬编码兜底漂移。
func SetLocalPanelVersion(v string) {
	injectedPanelVersion = strings.TrimSpace(v)
}

// Manager handles RouterOS connectivity, Mihomo core upgrades,

// CubeX web panel upgrades, and firmware upgrade triggers.

type binaryVersionCacheEntry struct {
	path        string
	modTimeNano int64
	size        int64
	version     string
	valid       bool
}

// SetPrecheckConfigProvider 注入实时 IR 配置渲染回调，确保在线热更前可基于真实业务配置对新二进制执行静态预检
func (m *deviceRuntime) SetPrecheckConfigProvider(fn func(coreKind string) ([]byte, error)) {
	m.precheckCfgMu.Lock()
	m.precheckConfigProvider = fn
	m.precheckCfgMu.Unlock()
}

// SetLatestVersionProvidersForTest 供单元测试注入离线目标版本回调，避免测试触发真实外网超时
func (m *deviceRuntime) SetLatestVersionProvidersForTest(mihomoFn, singboxFn func() (string, error)) {
	m.latestMihomoVerFn = mihomoFn
	m.latestSingboxVerFn = singboxFn
}

type ROSConfig struct {
	Host               string `json:"host"`
	Port               string `json:"port"`
	Scheme             string `json:"scheme,omitempty"`
	User               string `json:"user"`
	Password           string `json:"password"`
	RouteTelegramCIDRs *bool  `json:"route_telegram_cidrs,omitempty"`
	PreserveHostDHCP   bool   `json:"preserve_host_dhcp,omitempty"`
}

func (m *deviceRuntime) ShouldPreserveHostDHCP() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config.PreserveHostDHCP
}

func (m *deviceRuntime) SetPreserveHostDHCP(preserve bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.config.PreserveHostDHCP = preserve
	_ = m.saveConfigLocked()
	m.mu.Unlock()
}

// NewManager initialises the ROS and system upgrade manager.

// DetectDefaultGatewayIP inspects the host's routing table via netenv without guessing x.x.x.1.
func DetectDefaultGatewayIP() string {
	return netenv.DetectHostTopology("", "").GatewayIP
}

// SetURLOptimizer sets the URL rewrite hook safely under dedicated mutex.
func (m *deviceRuntime) SetURLOptimizer(fn func(rawURL string) string) {
	m.urlOptMu.Lock()
	m.URLOptimizer = fn
	m.urlOptMu.Unlock()
}

func (m *deviceRuntime) optimizeURL(rawURL string) string {
	m.urlOptMu.RLock()
	fn := m.URLOptimizer
	m.urlOptMu.RUnlock()
	if fn != nil {
		return fn(rawURL)
	}
	return rawURL
}

// SetControlPortProvider injects a dynamic provider for the active daemon HTTP listen port.
func (m *deviceRuntime) SetControlPortProvider(fn func() int) {
	m.controlPortMu.Lock()
	m.controlPortProvider = fn
	m.controlPortMu.Unlock()
}

func (m *deviceRuntime) resolveControlPort() int {
	m.controlPortMu.RLock()
	fn := m.controlPortProvider
	m.controlPortMu.RUnlock()
	if fn != nil {
		if p := fn(); p > 0 && p <= 65535 {
			return p
		}
	}
	return 2026
}

// SetMixedPortProvider injects a dynamic provider for the active IR mixed proxy port.
func (m *deviceRuntime) SetMixedPortProvider(fn func() int) {
	m.mixedPortMu.Lock()
	m.mixedPortProvider = fn
	m.mixedPortMu.Unlock()
}

func (m *deviceRuntime) resolveMixedProxyURL() string {
	irPort := 0
	m.mixedPortMu.RLock()
	fn := m.mixedPortProvider
	m.mixedPortMu.RUnlock()
	if fn != nil {
		irPort = fn()
	}
	if irPort <= 0 && m.dataDir != "" {
		if data, err := os.ReadFile(filepath.Join(m.dataDir, "config.ir.json")); err == nil {
			var ir struct {
				Network struct {
					MixedPort int `json:"mixed_port"`
				} `json:"network"`
			}
			if json.Unmarshal(data, &ir) == nil && ir.Network.MixedPort > 0 {
				irPort = ir.Network.MixedPort
			}
		}
	}
	return config.ResolveMixedProxyURL(irPort)
}

// Close stops background RouterOS manager workers cleanly.
func (m *deviceRuntime) Close() {
	m.stopOnce.Do(func() {
		if m.stopCh != nil {
			close(m.stopCh)
		}
	})
}

func (m *deviceRuntime) startAsyncVersionWorker() {
	select {
	case <-time.After(1 * time.Second):
	case <-m.stopCh:
		return
	}
	m.refreshVersionsAsync()
	ticker := time.NewTicker(2 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.refreshVersionsAsync()
		}
	}
}

func (m *deviceRuntime) refreshVersionsAsync() {
	var wg sync.WaitGroup
	var latestMihomo, latestPanel, latestSingbox string
	var latestGeoRules int
	var latestGeoVer string
	wg.Add(4)
	netutil.SafeGo("refreshVersionsAsync_297", func() {
		defer wg.Done()
		latestMihomo, _ = m.fetchLatestMihomoVersion()
	})
	netutil.SafeGo("refreshVersionsAsync_301", func() {
		defer wg.Done()
		latestPanel, _ = m.fetchLatestPanelVersion()
	})
	netutil.SafeGo("refreshVersionsAsync_305", func() {
		defer wg.Done()
		latestSingbox, _ = m.fetchLatestSingboxVersion()
	})
	netutil.SafeGo("refreshVersionsAsync_309", func() {
		defer wg.Done()
		latestGeoRules, latestGeoVer = m.fetch217HeidaiMeta()
	})
	wg.Wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	if latestMihomo != "" {
		m.cachedLatestMihomo = latestMihomo
	}
	if latestPanel != "" {
		m.cachedLatestPanel = latestPanel
	}
	if latestSingbox != "" {
		m.cachedLatestSingbox = latestSingbox
	}
	if latestGeoVer != "" && latestGeoVer != "--" {
		m.cachedLatestGeoVer = latestGeoVer
	}
	if latestGeoRules > 0 {
		m.cachedLatestGeoRules = latestGeoRules
	}
	m.cachedVerTime = time.Now()
}

// ──────────────────────────────────────────────

// Overview

// ──────────────────────────────────────────────

// GetOverview returns system, core, and panel version information.

func (m *deviceRuntime) GetOverview() map[string]any {
	mihomoVer := m.getLocalMihomoVersion()
	panelVer := m.getLocalPanelVersion()
	singboxVer := m.getLocalSingboxVersion()
	rosConnected, rosVersion := m.checkROSConnectionCached()
	m.mu.RLock()
	latestMihomo := m.cachedLatestMihomo
	latestPanel := m.cachedLatestPanel
	latestSingbox := m.cachedLatestSingbox
	latestGeo := m.cachedLatestGeoVer
	freeHdd := m.lastFreeHddSpace
	totalHdd := m.lastTotalHddSpace
	m.mu.RUnlock()
	defSingboxVer, defMihomoVer := config.MetaCoreVersions(m.metaFile)
	if latestMihomo == "" {
		latestMihomo = defMihomoVer
	}
	if latestPanel == "" {
		latestPanel = panelVer
	}
	if latestSingbox == "" {
		latestSingbox = defSingboxVer
	}
	panelUpdateAvail := IsVersionNewer(latestPanel, panelVer)
	mihomoUpdateAvail := IsVersionNewer(latestMihomo, mihomoVer)
	singboxUpdateAvail := IsVersionNewer(latestSingbox, singboxVer)
	// Geo rules update detection (dynamically read from local metadata & real files, zero hardcoded dates/counts)
	snap := m.readLocalGeoSnapshot()
	geoVer := snap.Version
	geoUpdateAvail := latestGeo != "" && latestGeo != "--" && geoVer != "" && geoVer != "--" && latestGeo > geoVer
	effectiveLatestGeo := latestGeo
	if effectiveLatestGeo == "" {
		effectiveLatestGeo = geoVer
	}
	result := map[string]any{
		"ros_connected":          rosConnected,
		"ros_version":            rosVersion,
		"ros_free_hdd_mb":        freeHdd / (1024 * 1024),
		"ros_total_hdd_mb":       totalHdd / (1024 * 1024),
		"ros_hdd_warning":        freeHdd > 0 && (freeHdd < 200*1024*1024),
		"mihomo_curr_version":    mihomoVer,
		"mihomo_latest_version":  latestMihomo,
		"mihomo_update_avail":    mihomoUpdateAvail,
		"singbox_curr_version":   singboxVer,
		"singbox_latest_version": latestSingbox,
		"singbox_update_avail":   singboxUpdateAvail,
		"panel_curr_version":     panelVer,
		"panel_latest_version":   latestPanel,
		"panel_update_avail":     panelUpdateAvail,
		"geodata_update_avail":   geoUpdateAvail,
		"geodata_latest_version": effectiveLatestGeo,
		"update_available":       mihomoUpdateAvail || singboxUpdateAvail || panelUpdateAvail || geoUpdateAvail,
		"arch":                   runtime.GOARCH,
		"geodata": map[string]any{
			"geoip_date":    snap.GeoIPDate,
			"geosite_date":  snap.GeoSiteDate,
			"adblock_rules": snap.RuleCount,
		},
	}
	return result
}

// ──────────────────────────────────────────────

// Panel Self-Upgrade

// ──────────────────────────────────────────────

// normalizeReleaseArch maps Go runtime.GOARCH to CubeX / upstream release architecture naming.
// Notably Go reports 32-bit ARM as "arm", while upstream Mihomo / sing-box / CubeX assets use "armv7".
func normalizeReleaseArch(goarch string) string {
	switch strings.ToLower(strings.TrimSpace(goarch)) {
	case "amd64", "x86_64":
		return "amd64"
	case "arm64", "aarch64":
		return "arm64"
	case "arm", "armv7", "armv7l", "armhf":
		return "armv7"
	default:
		return strings.ToLower(strings.TrimSpace(goarch))
	}
}

func mihomoAssetNameForArch(goarch, latestTag string) (string, error) {
	switch normalizeReleaseArch(goarch) {
	case "amd64":
		return fmt.Sprintf("mihomo-linux-amd64-compatible-%s.gz", latestTag), nil
	case "arm64":
		return fmt.Sprintf("mihomo-linux-arm64-%s.gz", latestTag), nil
	case "armv7":
		return fmt.Sprintf("mihomo-linux-armv7-%s.gz", latestTag), nil
	default:
		return "", fmt.Errorf("unsupported architecture: %s", goarch)
	}
}

func singboxTargetArchForGOARCH(goarch string) (string, error) {
	switch normalizeReleaseArch(goarch) {
	case "amd64":
		return "amd64", nil
	case "arm64":
		return "arm64", nil
	case "armv7":
		return "armv7", nil
	default:
		return "", fmt.Errorf("unsupported architecture: %s", goarch)
	}
}

func cubexPanelAssetNameForArch(goos, goarch string) string {
	if goos == "windows" {
		return "cubexd.exe"
	}
	return fmt.Sprintf("cubexd-linux-%s", normalizeReleaseArch(goarch))
}

// UpgradePanel downloads the latest cubexd binary and restarts the panel process.

func (m *deviceRuntime) UpgradePanel(force bool, restartFn func() error) (string, error) {
	m.upgradeMu.Lock()
	defer m.upgradeMu.Unlock()
	latestTag, err := m.fetchLatestPanelVersion()
	if err != nil {
		return "", fmt.Errorf("cannot check latest panel release: %w", err)
	}
	if !isValidReleaseTag(latestTag) {
		return "", fmt.Errorf("invalid release tag %q", latestTag)
	}
	currTag := m.getEffectiveLocalPanelVersion()
	if allow, reason := ShouldAllowPanelUpgrade(latestTag, currTag, force); !allow {
		return currTag, fmt.Errorf("当前版本 (%s) 已是最新或高于云端版本 (%s)，无需升级 (%s)", currTag, latestTag, reason)
	}
	log.Printf("[Upgrade] Starting CubeX panel upgrade: %s -> %s", currTag, latestTag)
	arch := normalizeReleaseArch(runtime.GOARCH)
	destPath, err := os.Executable()
	if err != nil || destPath == "" {
		serverName := "cubexd"
		if runtime.GOOS == "windows" {
			serverName = "cubexd.exe"
		}
		destPath = filepath.Join(m.binDir, serverName)
	}
	tmpPath := destPath + ".new"
	backupPath := destPath + ".bak"
	effectiveTag := strings.ReplaceAll(latestTag, " ", "-")
	if !isValidReleaseTag(effectiveTag) {
		return "", fmt.Errorf("invalid release tag %q", effectiveTag)
	}
	escapedTag := url.PathEscape(effectiveTag)
	// Try candidate 1: direct binary asset
	assetName := cubexPanelAssetNameForArch(runtime.GOOS, arch)
	customBase := strings.TrimRight(strings.TrimSpace(os.Getenv("CUBEX_PANEL_UPDATE_BASE_URL")), "/")
	releaseURL := "https://github.com/" + panelRepository + "/releases/download/" + escapedTag + "/"
	assetURL := func(name string) string {
		if customBase != "" {
			return customBase + "/download/" + escapedTag + "/" + url.PathEscape(name)
		}
		return m.optimizeURL(releaseURL + url.PathEscape(name))
	}
	// Mirrors may serve assets, but never supply their checksums.
	directManifestURL := releaseURL + "SHA256SUMS"
	mixedProxy := m.resolveMixedProxyURL()
	downloadErr := m.downloadFile(assetURL(assetName), tmpPath)
	usedZipFallback := false
	var zipPkgName string
	if downloadErr != nil {
		// Try candidate 2: verify and extract binary from zip release package
		zipPkgName = fmt.Sprintf("CubeX-%s-linux-%s.zip", effectiveTag, arch)
		if runtime.GOOS == "windows" {
			zipPkgName = fmt.Sprintf("CubeX-%s-windows-%s.zip", effectiveTag, arch)
		}
		targetBinName := "cubexd"
		if runtime.GOOS == "windows" {
			targetBinName = "cubexd.exe"
		}
		downloadErr = m.downloadVerifyAndExtractZipWithTag(assetURL(zipPkgName), effectiveTag, directManifestURL, zipPkgName, mixedProxy, targetBinName, tmpPath)
		usedZipFallback = true
	}
	if downloadErr != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("download panel binary failed: %w", downloadErr)
	}
	// CRITICAL: Verify SHA-256 against official direct GitHub SHA256SUMS BEFORE chmod +x or executing tmpPath!
	if !usedZipFallback {
		if err := m.verifyReleaseFileSHA256(panelRepository, effectiveTag, directManifestURL, assetName, tmpPath, mixedProxy); err != nil {
			_ = os.Remove(tmpPath)
			return "", fmt.Errorf("panel binary checksum verification failed: %w", err)
		}
	}
	if err := validateDownloadedCoreBinary(tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("downloaded panel binary validation failed: %w", err)
	}
	_ = os.Chmod(tmpPath, 0755)
	// Verify new binary by executing quick version test ONLY after cryptographic checksum & magic verification
	if runtime.GOOS != "windows" {
		probeCtx, probeCancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, err := exec.CommandContext(probeCtx, tmpPath, "-help").CombinedOutput()
		probeCancel()
		if err != nil && len(out) == 0 {
			_ = os.Remove(tmpPath)
			return "", fmt.Errorf("downloaded binary verification failed: %w", err)
		}
	}
	// Backup current binary
	_ = os.Remove(backupPath)
	_ = os.Rename(destPath, backupPath)
	// Move new binary in place
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Rename(backupPath, destPath) // Rollback
		return "", fmt.Errorf("replace panel binary failed: %w", err)
	}
	_ = os.Chmod(destPath, 0755)
	// Update meta.json with new version
	m.updateLocalMetaVersion(latestTag)
	// If restart function is provided, call it
	if restartFn != nil {
		netutil.SafeGo("UpgradePanel_539", func() {
			time.Sleep(400 * time.Millisecond)
			_ = restartFn()
		})
	}
	log.Printf("[Upgrade] CubeX panel successfully upgraded to %s", latestTag)
	return latestTag, nil
}

// ──────────────────────────────────────────────

// Mihomo Core Upgrade

// ──────────────────────────────────────────────

func (m *deviceRuntime) resolveEtcDir() string {
	if strings.TrimSpace(m.rootDir) != "" {
		layout := config.ResolveStorageLayout(m.rootDir)
		if layout.EtcDir != "" {
			if st, err := os.Stat(layout.EtcDir); err == nil && st.IsDir() {
				return layout.EtcDir
			}
		}
		return filepath.Join(m.rootDir, "etc")
	}
	return config.ResolveStorageLayout("").EtcDir
}

func (m *deviceRuntime) coreUpgradePaths(baseName string) (destPath, tmpPath, backupPath string) {
	_ = os.MkdirAll(m.binDir, 0755)
	if runtime.GOOS == "windows" {
		plain := filepath.Join(m.binDir, baseName)
		withExe := plain + ".exe"
		if st, err := os.Stat(plain); err == nil && !st.IsDir() {
			if _, exeErr := os.Stat(withExe); exeErr != nil {
				return plain, plain + ".new.exe", plain + ".bak"
			}
		}
		return withExe, withExe + ".new.exe", filepath.Join(m.binDir, baseName+".bak")
	}
	destPath = filepath.Join(m.binDir, baseName)
	return destPath, destPath + ".new", destPath + ".bak"
}

// validateDownloadedCoreBinary 校验下载并解压后的临时内核二进制魔数与完整性，阻断镜像站返回 HTML/错误文本伪装包
func validateDownloadedCoreBinary(binPath string) error {
	fi, err := os.Stat(binPath)
	if err != nil {
		return fmt.Errorf("内核文件不存在: %w", err)
	}
	if fi.IsDir() || fi.Size() == 0 {
		return fmt.Errorf("下载的内核文件为空或格式异常")
	}
	f, err := os.Open(binPath)
	if err != nil {
		return fmt.Errorf("读取内核文件失败: %w", err)
	}
	defer f.Close()
	head := make([]byte, 512)
	n, _ := io.ReadAtLeast(f, head, 4)
	head = head[:n]
	trimmedLower := strings.ToLower(strings.TrimSpace(string(head)))
	if strings.HasPrefix(trimmedLower, "<!doctype") ||
		strings.HasPrefix(trimmedLower, "<html") ||
		strings.HasPrefix(trimmedLower, "<?xml") ||
		strings.HasPrefix(trimmedLower, "{\"error") ||
		strings.Contains(trimmedLower, "<title>") {
		return fmt.Errorf("下载产物为网页或错误提示文本，非合法可执行二进制（可能被上游镜像拦截）")
	}
	if runtime.GOOS == "linux" && n >= 4 && !bytes.HasPrefix(head, []byte("\x7fELF")) && !bytes.HasPrefix(head, []byte("#!")) {
		return fmt.Errorf("下载的内核非有效 Linux ELF 可执行文件（魔数校验失败）")
	}
	return nil
}

func (m *deviceRuntime) precheckCoreConfig(coreKind, tmpBinPath string) error {
	etcDir := m.resolveEtcDir()
	_ = os.MkdirAll(etcDir, 0755)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	m.precheckCfgMu.RLock()
	cfgProvider := m.precheckConfigProvider
	m.precheckCfgMu.RUnlock()
	resolvePrecheckFile := func(canonicalName, tempName string) (string, func(), error) {
		canonicalPath := filepath.Join(etcDir, canonicalName)
		if cfgProvider != nil {
			cfgBytes, err := cfgProvider(coreKind)
			if err == nil && len(bytes.TrimSpace(cfgBytes)) > 0 {
				tempPath := filepath.Join(etcDir, tempName)
				if wErr := os.WriteFile(tempPath, cfgBytes, 0600); wErr == nil {
					return tempPath, func() { _ = os.Remove(tempPath) }, nil
				}
			}
			// 若实时 IR 渲染失败但已有磁盘配置，退回校验现有配置文件
			if err != nil {
				log.Printf("⚠️ [ROS] 实时 IR 预检配置渲染回退至磁盘配置 (%s): %v", coreKind, err)
			}
		}
		fi, err := os.Stat(canonicalPath)
		if err != nil || fi.IsDir() || fi.Size() == 0 {
			return "", nil, nil
		}
		return canonicalPath, nil, nil
	}
	switch coreKind {
	case "singbox":
		cfgPath, cleanup, err := resolvePrecheckFile("config.json", ".cubex-precheck-config.json")
		if cleanup != nil {
			defer cleanup()
		}
		if err != nil || cfgPath == "" {
			return nil
		}
		cmd := exec.CommandContext(ctx, tmpBinPath, "check", "-c", cfgPath, "-D", etcDir)
		cmd.Dir = etcDir
		out, err := cmd.CombinedOutput()
		outText := strings.TrimSpace(string(out))
		hasDeprecated := strings.Contains(strings.ToLower(outText), "deprecated")
		if err != nil || hasDeprecated {
			if hasDeprecated && err == nil {
				return fmt.Errorf("sing-box config precheck failed (%s): 新版本检出已弃用(DEPRECATED)配置语法，为防后续版本断网已中止切换: %s", cfgPath, outText)
			}
			return fmt.Errorf("sing-box config precheck failed (%s): 新核配置静态语法校验未通过: %w (%s)", cfgPath, err, outText)
		}
	case "mihomo":
		cfgPath, cleanup, err := resolvePrecheckFile("config.yaml", ".cubex-precheck-config.yaml")
		if cleanup != nil {
			defer cleanup()
		}
		if err != nil || cfgPath == "" {
			return nil
		}
		cmd := exec.CommandContext(ctx, tmpBinPath, "-t", "-d", etcDir, "-f", cfgPath)
		out, err := cmd.CombinedOutput()
		outText := strings.TrimSpace(string(out))
		if err != nil {
			return fmt.Errorf("mihomo config precheck failed (%s): 新核配置静态语法校验未通过: %w (%s)", cfgPath, err, outText)
		}
	}
	return nil
}

func restoreCoreBackup(destPath, backupPath string, hadExisting bool) error {
	if !hadExisting {
		_ = os.Remove(destPath)
		_ = os.Remove(backupPath)
		return nil
	}
	if err := os.Rename(backupPath, destPath); err != nil {
		_ = os.Remove(destPath)
		if err2 := os.Rename(backupPath, destPath); err2 != nil {
			return err2
		}
	}
	_ = os.Chmod(destPath, 0755)
	return nil
}

// UpgradeMihomoCore downloads the latest mihomo binary, prechecks existing config, and restarts the core with atomic rollback.

func (m *deviceRuntime) UpgradeMihomoCore(restartFn func() error) (string, error) {
	m.upgradeMu.Lock()
	defer m.upgradeMu.Unlock()
	latestTag, err := m.fetchLatestMihomoVersion()
	if err != nil {
		return "", fmt.Errorf("cannot fetch latest version: %w", err)
	}
	if !isValidReleaseTag(latestTag) {
		return "", fmt.Errorf("invalid release tag %q", latestTag)
	}
	currentVer := m.getLocalMihomoVersion()
	if latestTag == currentVer {
		return currentVer, fmt.Errorf("already at latest version %s", currentVer)
	}
	log.Printf("[ROS] Upgrading mihomo from %s to %s", currentVer, latestTag)
	assetName, err := mihomoAssetNameForArch(runtime.GOARCH, latestTag)
	if err != nil {
		return "", err
	}
	downloadURL := m.optimizeURL(fmt.Sprintf(
		"https://github.com/MetaCubeX/mihomo/releases/download/%s/%s",
		url.PathEscape(latestTag), url.PathEscape(assetName),
	))
	mihomoPath, tmpPath, backupPath := m.coreUpgradePaths("mihomo")
	archiveSHA256, err := m.downloadAndDecompressWithArchiveHash(downloadURL, tmpPath)
	if err != nil {
		return "", fmt.Errorf("download failed: %w", err)
	}
	// Verify compressed .gz archive SHA-256 against official GitHub Releases API digest / checksums BEFORE execution.
	if err := m.verifyUpstreamReleaseArchiveSHA256("MetaCubeX/mihomo", latestTag, assetName, archiveSHA256); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("mihomo binary checksum verification failed: %w", err)
	}
	if err := validateDownloadedCoreBinary(tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("downloaded binary verification failed: %w", err)
	}
	_ = os.Chmod(tmpPath, 0755)
	verCtx, verCancel := context.WithTimeout(context.Background(), 10*time.Second)
	out, err := exec.CommandContext(verCtx, tmpPath, "-v").CombinedOutput()
	verCancel()
	if err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("downloaded binary verification failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if err := m.precheckCoreConfig("mihomo", tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	hadExisting := false
	if st, statErr := os.Stat(mihomoPath); statErr == nil && !st.IsDir() {
		hadExisting = true
	}
	_ = os.Remove(backupPath)
	if hadExisting {
		if err := os.Rename(mihomoPath, backupPath); err != nil {
			_ = os.Remove(tmpPath)
			return "", fmt.Errorf("backup existing mihomo binary failed: %w", err)
		}
	}
	if err := os.Rename(tmpPath, mihomoPath); err != nil {
		_ = os.Remove(tmpPath)
		_ = restoreCoreBackup(mihomoPath, backupPath, hadExisting)
		return "", fmt.Errorf("replace binary failed: %w", err)
	}
	_ = os.Chmod(mihomoPath, 0755)
	m.invalidateLocalCoreVersionCache()
	if restartFn != nil {
		if err := restartFn(); err != nil {
			log.Printf("[ROS] Error: mihomo restart after upgrade to %s failed (%v); restoring backup %s", latestTag, err, backupPath)
			rbErr := restoreCoreBackup(mihomoPath, backupPath, hadExisting)
			m.invalidateLocalCoreVersionCache()
			if rbErr != nil {
				return "", fmt.Errorf("Mihomo 热更重启失败且回滚旧核文件失败 (%v): %w", rbErr, err)
			}
			if hadExisting {
				if recErr := restartFn(); recErr != nil {
					return "", fmt.Errorf("Mihomo 热更重启失败，已回滚文件至 %s 但恢复启动失败 (%v): %w", currentVer, recErr, err)
				}
			}
			return "", fmt.Errorf("Mihomo 热更后新核未就绪，已自动回滚至旧版本 %s 保持零断网运行: %w", currentVer, err)
		}
	}
	_ = os.Remove(backupPath)
	log.Printf("[ROS] Mihomo upgraded to %s successfully", latestTag)
	return latestTag, nil
}

// UpgradeSingboxCore downloads the latest sing-box binary, prechecks existing config, and restarts the core with atomic rollback.

func (m *deviceRuntime) UpgradeSingboxCore(restartFn func() error) (string, error) {
	m.upgradeMu.Lock()
	defer m.upgradeMu.Unlock()
	latestTag, err := m.fetchLatestSingboxVersion()
	if err != nil {
		return "", fmt.Errorf("cannot fetch latest sing-box version: %w", err)
	}
	if !isValidReleaseTag(latestTag) {
		return "", fmt.Errorf("invalid release tag %q", latestTag)
	}
	currentVer := m.getLocalSingboxVersion()
	if latestTag == currentVer {
		return currentVer, fmt.Errorf("already at latest version %s", currentVer)
	}
	log.Printf("[ROS] Upgrading sing-box from %s to %s", currentVer, latestTag)
	targetArch, err := singboxTargetArchForGOARCH(runtime.GOARCH)
	if err != nil {
		return "", err
	}
	verNum := strings.TrimPrefix(latestTag, "v")
	// Try musl first (mandatory for Alpine Linux in RouterOS container)
	assetMusl := fmt.Sprintf("sing-box-%s-linux-%s-musl.tar.gz", verNum, targetArch)
	escapedTag := url.PathEscape(latestTag)
	downloadURL := m.optimizeURL(fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/%s/%s", escapedTag, url.PathEscape(assetMusl)))
	singboxPath, tmpPath, backupPath := m.coreUpgradePaths("sing-box")
	var chosenSBAsset string
	var archiveSHA256 string
	if sum, err := m.downloadAndExtractTarGzWithArchiveHash(downloadURL, "sing-box", tmpPath); err != nil {
		// Fallback to standard build
		assetStd := fmt.Sprintf("sing-box-%s-linux-%s.tar.gz", verNum, targetArch)
		downloadURL2 := m.optimizeURL(fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/%s/%s", escapedTag, url.PathEscape(assetStd)))
		sum2, err2 := m.downloadAndExtractTarGzWithArchiveHash(downloadURL2, "sing-box", tmpPath)
		if err2 != nil {
			return "", fmt.Errorf("download sing-box failed: %w (fallback: %v)", err, err2)
		}
		chosenSBAsset = assetStd
		archiveSHA256 = sum2
	} else {
		chosenSBAsset = assetMusl
		archiveSHA256 = sum
	}
	if err := m.verifyUpstreamReleaseArchiveSHA256("SagerNet/sing-box", latestTag, chosenSBAsset, archiveSHA256); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("sing-box binary checksum verification failed: %w", err)
	}
	if err := validateDownloadedCoreBinary(tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("downloaded binary verification failed: %w", err)
	}
	_ = os.Chmod(tmpPath, 0755)
	verCtx, verCancel := context.WithTimeout(context.Background(), 10*time.Second)
	out, err := exec.CommandContext(verCtx, tmpPath, "version").CombinedOutput()
	verCancel()
	if err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("downloaded binary verification failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if err := m.precheckCoreConfig("singbox", tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	hadExisting := false
	if st, statErr := os.Stat(singboxPath); statErr == nil && !st.IsDir() {
		hadExisting = true
	}
	_ = os.Remove(backupPath)
	if hadExisting {
		if err := os.Rename(singboxPath, backupPath); err != nil {
			_ = os.Remove(tmpPath)
			return "", fmt.Errorf("backup existing sing-box binary failed: %w", err)
		}
	}
	if err := os.Rename(tmpPath, singboxPath); err != nil {
		_ = os.Remove(tmpPath)
		_ = restoreCoreBackup(singboxPath, backupPath, hadExisting)
		return "", fmt.Errorf("replace binary failed: %w", err)
	}
	_ = os.Chmod(singboxPath, 0755)
	m.invalidateLocalCoreVersionCache()
	if restartFn != nil {
		if err := restartFn(); err != nil {
			log.Printf("[ROS] Error: sing-box restart after upgrade to %s failed (%v); restoring backup %s", latestTag, err, backupPath)
			rbErr := restoreCoreBackup(singboxPath, backupPath, hadExisting)
			m.invalidateLocalCoreVersionCache()
			if rbErr != nil {
				return "", fmt.Errorf("sing-box 热更重启失败且回滚旧核文件失败 (%v): %w", rbErr, err)
			}
			if hadExisting {
				if recErr := restartFn(); recErr != nil {
					return "", fmt.Errorf("sing-box 热更重启失败，已回滚文件至 %s 但恢复启动失败 (%v): %w", currentVer, recErr, err)
				}
			}
			return "", fmt.Errorf("sing-box 热更后新核未就绪，已自动回滚至旧版本 %s 保持零断网运行: %w", currentVer, err)
		}
	}
	_ = os.Remove(backupPath)
	log.Printf("[ROS] sing-box upgraded to %s successfully", latestTag)
	return latestTag, nil
}

// ──────────────────────────────────────────────

// RouterOS Firmware Upgrade

// ──────────────────────────────────────────────

// ROSFirmwareCheckResult holds parsed RouterOS package update status.

type ROSFirmwareCheckResult struct {
	InstalledVersion string `json:"installed_version"`
	LatestVersion    string `json:"latest_version"`
	Channel          string `json:"channel"`
	Status           string `json:"status"`
	HasUpdate        bool   `json:"has_update"`
	UpToDate         bool   `json:"up_to_date"`
	CheckFailed      bool   `json:"check_failed"`
	ErrorMessage     string `json:"error_message,omitempty"`
	Message          string `json:"message"`
}

func isROSUpdateStatusError(status string) bool {
	lower := strings.ToLower(strings.TrimSpace(status))
	if lower == "" {
		return false
	}
	for _, kw := range []string{
		"error",
		"timed out",
		"timeout",
		"could not resolve",
		"failed",
		"connection refused",
		"unreachable",
		"no internet",
		"disconnected",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func formatROSUpdateErrorMessage(status string) string {
	lower := strings.ToLower(strings.TrimSpace(status))
	if strings.Contains(lower, "timed out") || strings.Contains(lower, "timeout") {
		return "连接 MikroTik 官方更新服务器超时，暂时无法确认是否有新固件，请检查主路由外网连通性后重试"
	}
	if strings.Contains(lower, "could not resolve") || strings.Contains(lower, "dns") {
		return "主路由暂时无法解析 MikroTik 官方更新服务器地址，请检查主路由外网与 DNS 设置后重试"
	}
	return "连接 MikroTik 官方更新服务器失败，暂时无法确认是否有新固件，请检查主路由外网连通性后重试"
}

func buildROSFirmwareCheckResult(installed, latest, channel, status string) *ROSFirmwareCheckResult {
	if channel == "" {
		channel = "stable"
	}
	if isROSUpdateStatusError(status) {
		msg := formatROSUpdateErrorMessage(status)
		return &ROSFirmwareCheckResult{
			InstalledVersion: installed,
			LatestVersion:    "",
			Channel:          channel,
			Status:           status,
			HasUpdate:        false,
			UpToDate:         false,
			CheckFailed:      true,
			ErrorMessage:     status,
			Message:          msg,
		}
	}
	if status == "" {
		status = "System is already up to date"
	}
	lowerStatus := strings.ToLower(status)
	if latest == "" && installed != "" && (strings.Contains(lowerStatus, "up to date") || strings.Contains(lowerStatus, "already")) {
		latest = installed
	}
	hasUpdate := IsVersionNewer(latest, installed)
	if hasUpdate {
		return &ROSFirmwareCheckResult{
			InstalledVersion: installed,
			LatestVersion:    latest,
			Channel:          channel,
			Status:           status,
			HasUpdate:        true,
			UpToDate:         false,
			CheckFailed:      false,
			Message:          fmt.Sprintf("发现 RouterOS 官方新固件 %s（当前版本 %s，升级通道 %s）", latest, installed, channel),
		}
	}
	if installed != "" && (strings.Contains(lowerStatus, "up to date") || strings.Contains(lowerStatus, "already") || latest != "") {
		if latest == "" {
			latest = installed
		}
		return &ROSFirmwareCheckResult{
			InstalledVersion: installed,
			LatestVersion:    latest,
			Channel:          channel,
			Status:           status,
			HasUpdate:        false,
			UpToDate:         true,
			CheckFailed:      false,
			Message:          fmt.Sprintf("RouterOS 固件已是最新稳定版本（当前版本 %s，升级通道 %s）", installed, channel),
		}
	}
	return &ROSFirmwareCheckResult{
		InstalledVersion: installed,
		LatestVersion:    "",
		Channel:          channel,
		Status:           status,
		HasUpdate:        false,
		UpToDate:         false,
		CheckFailed:      true,
		ErrorMessage:     status,
		Message:          "暂时无法确认 RouterOS 官方最新固件版本，请检查主路由外网连通性后重试",
	}
}

func parseROSUpdateJSON(data []byte) (installed, latest, channel, status string) {
	var arr []map[string]any
	if err := json.Unmarshal(data, &arr); err == nil && len(arr) > 0 {
		last := arr[len(arr)-1]
		if v, ok := last["installed-version"].(string); ok {
			installed = v
		}
		if v, ok := last["latest-version"].(string); ok {
			latest = v
		}
		if v, ok := last["channel"].(string); ok {
			channel = v
		}
		if v, ok := last["status"].(string); ok {
			status = v
		}
		return
	}
	var single map[string]any
	if err := json.Unmarshal(data, &single); err == nil {
		if v, ok := single["installed-version"].(string); ok {
			installed = v
		}
		if v, ok := single["latest-version"].(string); ok {
			latest = v
		}
		if v, ok := single["channel"].(string); ok {
			channel = v
		}
		if v, ok := single["status"].(string); ok {
			status = v
		}
	}
	return
}

// CheckROSFirmwareUpgradeDetails queries RouterOS system package updates and returns structured details.

func (m *deviceRuntime) CheckROSFirmwareUpgradeDetails() (*ROSFirmwareCheckResult, error) {
	cfg := m.configSnapshot()
	if cfg.Host == "" {
		return nil, fmt.Errorf("RouterOS host not configured")
	}
	checkBody, err := m.postROSWithTimeout("system/package/update/check-for-updates", map[string]any{}, 0)
	var installed, latest, channel, status string
	if err == nil {
		installed, latest, channel, status = parseROSUpdateJSON(checkBody)
	}
	for i := 0; i < 5; i++ {
		lowerStatus := strings.ToLower(status)
		if latest != "" && !strings.Contains(lowerStatus, "finding") && !strings.Contains(lowerStatus, "checking") {
			break
		}
		time.Sleep(800 * time.Millisecond)
		if getBody, gErr := m.getROSWithTimeout("system/package/update", 0); gErr == nil {
			inst, lat, ch, st := parseROSUpdateJSON(getBody)
			if inst != "" {
				installed = inst
			}
			if lat != "" {
				latest = lat
			}
			if ch != "" {
				channel = ch
			}
			if st != "" {
				status = st
			}
		}
	}
	return buildROSFirmwareCheckResult(installed, latest, channel, status), nil
}

// CheckROSFirmwareUpgrade queries RouterOS system package updates via REST API.

func (m *deviceRuntime) CheckROSFirmwareUpgrade() (string, error) {
	res, err := m.CheckROSFirmwareUpgradeDetails()
	if err != nil {
		return "", err
	}
	return res.Message, nil
}

// TriggerROSFirmwareUpgrade sends an upgrade command to RouterOS via its REST API.

func (m *deviceRuntime) TriggerROSFirmwareUpgrade() error {
	// First check whether an update actually exists
	checkRes, err := m.CheckROSFirmwareUpgradeDetails()
	if err == nil && checkRes != nil {
		if !checkRes.HasUpdate && checkRes.InstalledVersion != "" {
			return fmt.Errorf("RouterOS 当前固件已是最新稳定版本 (%s)，无需重复更新", checkRes.InstalledVersion)
		}
	}
	cfg := m.configSnapshot()
	if cfg.Host == "" {
		return fmt.Errorf("RouterOS host not configured")
	}
	// 1. Check if firmware is already downloaded
	alreadyDownloaded := false
	if stBody, stErr := m.getROSWithTimeout("system/package/update", 0); stErr == nil {
		var stObj struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(stBody, &stObj) == nil {
			if strings.Contains(strings.ToLower(stObj.Status), "downloaded") || strings.Contains(strings.ToLower(stObj.Status), "reboot") {
				alreadyDownloaded = true
			}
		}
	}
	// 2. If not downloaded yet, trigger download first
	if !alreadyDownloaded {
		_, _ = m.postROSWithTimeout("system/package/update/download", map[string]any{}, 120*time.Second)
	}
	// 3. Trigger install/reboot
	_, err = m.postROSWithTimeout("system/package/update/install", map[string]any{}, 120*time.Second)
	if err != nil {
		errStr := strings.ToLower(err.Error())
		if strings.Contains(errStr, "reset") || strings.Contains(errStr, "eof") || strings.Contains(errStr, "broken pipe") {
			log.Printf("[ROS] Firmware installation triggered and RouterOS is rebooting: %v", err)
			return nil
		}
		if strings.HasPrefix(errStr, "ros status") || strings.HasPrefix(errStr, "ros returned") || strings.Contains(errStr, "鉴权失败") {
			return err
		}
		return fmt.Errorf("RouterOS connection failed: %w", err)
	}
	log.Printf("[ROS] Firmware upgrade triggered on %s", cfg.Host)
	return nil
}

type deviceRESTTimeoutSession interface {
	GetWithTimeout(path string, errorLimit int64, timeout time.Duration) ([]byte, error)
	PostWithTimeout(path string, body any, timeout time.Duration) ([]byte, error)
}

func (m *deviceRuntime) getROSWithTimeout(path string, timeout time.Duration) ([]byte, error) {
	if m.rest == nil {
		return nil, fmt.Errorf("RouterOS not configured")
	}
	if session, ok := m.rest.(deviceRESTTimeoutSession); ok {
		return session.GetWithTimeout(path, 0, timeout)
	}
	return m.rest.Get(path, 0)
}

func (m *deviceRuntime) postROSWithTimeout(path string, body any, timeout time.Duration) ([]byte, error) {
	if m.rest == nil {
		return nil, fmt.Errorf("RouterOS not configured")
	}
	if session, ok := m.rest.(deviceRESTTimeoutSession); ok {
		return session.PostWithTimeout(path, body, timeout)
	}
	return m.rest.Post(path, body)
}

// ──────────────────────────────────────────────

// Helpers & Version Queries

// ──────────────────────────────────────────────

func (m *deviceRuntime) getLocalPanelVersion() string {
	return "v10.3.8"
}

func (m *deviceRuntime) getEffectiveLocalPanelVersion() string {
	if data, err := os.ReadFile(m.metaFile); err == nil {
		var meta map[string]any
		if json.Unmarshal(data, &meta) == nil {
			if v, ok := meta["version"].(string); ok && strings.TrimSpace(v) != "" {
				v = strings.TrimSpace(v)
				if !strings.HasPrefix(strings.ToLower(v), "v") && !strings.HasPrefix(strings.ToLower(v), "test") {
					v = "v" + v
				}
				return v
			}
		}
	}
	if injectedPanelVersion != "" {
		return injectedPanelVersion
	}
	return m.getLocalPanelVersion()
}

// IsConfigured returns true if RouterOS host and user credentials are non-empty.
func (m *deviceRuntime) IsConfigured() bool {
	m.mu.RLock()
	configured := strings.TrimSpace(m.config.Host) != "" && strings.TrimSpace(m.config.User) != ""
	m.mu.RUnlock()
	return configured
}

// IsConnected returns whether the RouterOS host is currently reachable and authenticated.

func (m *deviceRuntime) IsConnected() bool {
	m.mu.RLock()
	cached := m.lastConnected && time.Since(m.lastConnectedAt) < 10*time.Second
	m.mu.RUnlock()
	if cached {
		return true
	}
	conn, _ := m.checkROSConnection()
	return conn
}

func (m *deviceRuntime) updateLocalMetaVersion(newVer string) {
	data, err := os.ReadFile(m.metaFile)
	if err != nil {
		return
	}
	var meta map[string]any
	if json.Unmarshal(data, &meta) != nil {
		return
	}
	meta["version"] = strings.TrimPrefix(newVer, "v")
	sbVer := strings.TrimSpace(m.GetLocalSingboxVersion())
	if sbVer == "" {
		sbVer = config.DefaultSingBoxVersion
	}
	mhVer := strings.TrimSpace(m.GetLocalMihomoVersion())
	if mhVer == "" {
		mhVer = config.DefaultMihomoVersion
	}
	meta["core_versions"] = map[string]string{
		"sing_box": sbVer,
		"mihomo":   mhVer,
	}
	meta["engines"] = []string{
		"sing-box " + sbVer,
		"mihomo " + mhVer,
	}
	out, _ := json.MarshalIndent(meta, "", "  ")
	_ = config.WriteFileAtomic(m.metaFile, out, 0644)
}

func normalizeVersion(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "v")
	v = strings.ReplaceAll(v, " ", "")
	v = strings.ReplaceAll(v, "-", "")
	v = strings.ReplaceAll(v, "_", "")
	return v
}

// extractVersionNumbers parses major, minor, patch, prerelease from strings like "Test v3.9", "Test-v1.4", "v1.19.0".

func extractVersionNumbers(v string) []int {
	v = strings.ToLower(v)
	var b strings.Builder
	for _, r := range v {
		if (r >= '0' && r <= '9') || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteRune(' ')
		}
	}
	parts := strings.Fields(b.String())
	if len(parts) == 0 {
		return nil
	}
	// Prefer the first segment containing '.' so suffixes like "v9.91-rc1" or "v9.91-fix2" keep "9.91"
	verStr := parts[len(parts)-1]
	for _, p := range parts {
		if strings.Contains(p, ".") {
			verStr = strings.Trim(p, ".")
			break
		}
	}
	segStrs := strings.Split(verStr, ".")
	nums := make([]int, 0, len(segStrs))
	for _, s := range segStrs {
		n, err := strconv.Atoi(s)
		if err == nil {
			nums = append(nums, n)
		}
	}
	return nums
}

// isVersionNewer returns true only if candidate is strictly greater than current.

func IsVersionNewer(candidate, current string) bool {
	candidate = strings.TrimSpace(candidate)
	current = strings.TrimSpace(current)
	if candidate == "" || current == "" {
		return false
	}
	if strings.EqualFold(candidate, current) {
		return false
	}
	cNums := extractVersionNumbers(candidate)
	currNums := extractVersionNumbers(current)
	if len(cNums) == 0 || len(currNums) == 0 {
		return false
	}
	maxLen := len(cNums)
	if len(currNums) > maxLen {
		maxLen = len(currNums)
	}
	for i := 0; i < maxLen; i++ {
		cVal := 0
		if i < len(cNums) {
			cVal = cNums[i]
		}
		currVal := 0
		if i < len(currNums) {
			currVal = currNums[i]
		}
		if cVal > currVal {
			return true
		}
		if cVal < currVal {
			return false
		}
	}
	return false
}

// ShouldAllowPanelUpgrade evaluates whether upgrading from currTag to latestTag should proceed.
// It supports cross-segment releases (e.g., v9.9.9 -> v9.91) and non-semver custom tags,
// rejecting only when normalized tags are identical or currTag is strictly newer than latestTag.
func ShouldAllowPanelUpgrade(latestTag, currTag string, force bool) (bool, string) {
	if force {
		return true, "forced"
	}
	latestTrim := strings.TrimSpace(latestTag)
	currTrim := strings.TrimSpace(currTag)
	if latestTrim == "" {
		return false, "empty_latest"
	}
	if normalizeVersion(latestTrim) == normalizeVersion(currTrim) {
		return false, "already_latest"
	}
	if IsVersionNewer(latestTrim, currTrim) {
		return true, "newer_version"
	}
	if IsVersionNewer(currTrim, latestTrim) {
		return false, "local_is_newer"
	}
	// Cross-format / custom suffix tags where numeric prefix matches or is unparsed
	return true, "custom_or_cross_tag"
}

func fetchGitHubLatestTag(repo string) (string, error) {
	return fetchGitHubLatestTagWithProxy(repo, config.ResolveMixedProxyURL(0))
}

func fetchGitHubLatestTagWithProxy(repo, proxyURLStr string) (string, error) {
	var lastErr error
	// Tier 0: Direct query via local active proxy port if engine is running
	proxyURL, err := url.Parse(proxyURLStr)
	if err == nil {
		tr := &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: allowInsecureTLSFromEnv()},
			DisableKeepAlives: true,
		}
		defer tr.CloseIdleConnections()
		pClient := &http.Client{
			Transport: tr,
			Timeout:   4 * time.Second,
		}
		pReq, err := http.NewRequest(http.MethodGet, "https://api.github.com/repos/"+repo+"/releases/latest", nil)
		if err == nil {
			pReq.Header.Set("User-Agent", "CubeX-Daemon/1.0")
			pReq.Header.Set("Accept", "application/vnd.github.v3+json")
			pResp, err := pClient.Do(pReq)
			if err == nil {
				if pResp.StatusCode == http.StatusOK {
					var rel struct {
						TagName string `json:"tag_name"`
					}
					if json.NewDecoder(pResp.Body).Decode(&rel) == nil && rel.TagName != "" {
						_ = pResp.Body.Close()
						if isValidReleaseTag(rel.TagName) {
							return rel.TagName, nil
						}
						lastErr = fmt.Errorf("invalid release tag %q", rel.TagName)
						goto tier1
					}
				}
				_ = pResp.Body.Close()
			}
		}
	}
tier1:
	// Tier 1: Web 302 Redirect via verified fast GitHub mirrors (aligned with install.sh gh-proxy.com first)
	redirectCandidates := domesticGitHubDownloadCandidates("https://github.com/" + repo + "/releases/latest")
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	for _, targetURL := range redirectCandidates {
		req, err := http.NewRequest(http.MethodHead, targetURL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
		resp, err := client.Do(req)
		if err != nil {
			req.Method = http.MethodGet
			resp, err = client.Do(req)
			if err != nil {
				continue
			}
		}
		loc := resp.Header.Get("Location")
		resp.Body.Close()
		if loc != "" && strings.Contains(loc, "/releases/tag/") {
			u, err := url.Parse(loc)
			var targetPath string
			if err == nil {
				targetPath = u.Path
			} else {
				targetPath = loc
			}
			tag := path.Base(targetPath)
			if tag != "" && tag != "." && tag != "/" && tag != "tag" {
				if isValidReleaseTag(tag) {
					return tag, nil
				}
				lastErr = fmt.Errorf("invalid release tag %q", tag)
			}
		}
	}
	// Tier 2: GitHub API fallback (direct)
	apiCandidates := []string{
		"https://api.github.com/repos/" + repo + "/releases/latest",
	}
	apiClient := &http.Client{Timeout: 6 * time.Second}
	for _, targetURL := range apiCandidates {
		req, err := http.NewRequest(http.MethodGet, targetURL, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "CubeX-Daemon/1.0")
		req.Header.Set("Accept", "application/vnd.github.v3+json")
		resp, err := apiClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
			continue
		}
		var release struct {
			TagName string `json:"tag_name"`
		}
		err = json.NewDecoder(resp.Body).Decode(&release)
		resp.Body.Close()
		if err == nil && release.TagName != "" {
			if isValidReleaseTag(release.TagName) {
				return release.TagName, nil
			}
			lastErr = fmt.Errorf("invalid release tag %q", release.TagName)
		}
	}
	// main may already advertise a version whose release has not passed CI.
	return "", lastErr
}

func (m *deviceRuntime) fetchLatestPanelVersion() (string, error) {
	if customBase := strings.TrimRight(strings.TrimSpace(os.Getenv("CUBEX_PANEL_UPDATE_BASE_URL")), "/"); customBase != "" {
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Get(customBase + "/latest")
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var rel struct {
					TagName string `json:"tag_name"`
				}
				if json.NewDecoder(resp.Body).Decode(&rel) == nil && rel.TagName != "" {
					if !isValidReleaseTag(rel.TagName) {
						return "", fmt.Errorf("invalid release tag %q", rel.TagName)
					}
					return rel.TagName, nil
				}
			}
		}
	}
	tag, err := fetchGitHubLatestTagWithProxy(panelRepository, m.resolveMixedProxyURL())
	if err != nil || tag == "" {
		return m.getLocalPanelVersion(), nil
	}
	if !isValidReleaseTag(tag) {
		return "", fmt.Errorf("invalid release tag %q", tag)
	}
	return tag, nil
}

func (m *deviceRuntime) invalidateLocalCoreVersionCache() {
	m.verCacheMu.Lock()
	m.singboxVerCache = binaryVersionCacheEntry{}
	m.mihomoVerCache = binaryVersionCacheEntry{}
	m.verCacheMu.Unlock()
}

func (m *deviceRuntime) resolveLocalCoreBinary(baseName string) (string, os.FileInfo, error) {
	var candidates []string
	if runtime.GOOS == "windows" {
		candidates = []string{
			filepath.Join(m.binDir, baseName+".exe"),
			filepath.Join(m.binDir, baseName),
			filepath.Join(m.binDir, "windows", baseName+".exe"),
		}
	} else {
		normArch := normalizeReleaseArch(runtime.GOARCH)
		candidates = []string{
			filepath.Join(m.binDir, baseName),
			filepath.Join(m.binDir, normArch, baseName),
			filepath.Join(m.binDir, runtime.GOARCH, baseName),
		}
	}
	var lastErr error = os.ErrNotExist
	for _, p := range candidates {
		fi, err := os.Stat(p)
		if err == nil && !fi.IsDir() {
			return p, fi, nil
		}
		if err != nil {
			lastErr = err
		}
	}
	return "", nil, lastErr
}

func (m *deviceRuntime) execLocalVersionCmd(binPath string, args ...string) ([]byte, error) {
	if m.localVerExecHook != nil {
		return m.localVerExecHook(binPath, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, binPath, args...).CombinedOutput()
}

// GetLocalMihomoVersion returns the local Mihomo version cached by binary (ModTime, Size).
func (m *deviceRuntime) GetLocalMihomoVersion() string {
	return m.getLocalMihomoVersion()
}

func (m *deviceRuntime) getLocalMihomoVersion() string {
	_, defMihomoVer := config.MetaCoreVersions(m.metaFile)
	mihomoPath, fi, err := m.resolveLocalCoreBinary("mihomo")
	if err != nil {
		return defMihomoVer
	}
	modNano := fi.ModTime().UnixNano()
	fSize := fi.Size()
	m.verCacheMu.RLock()
	cached := m.mihomoVerCache
	m.verCacheMu.RUnlock()
	if cached.valid && cached.path == mihomoPath && cached.modTimeNano == modNano && cached.size == fSize && cached.version != "" {
		return cached.version
	}
	out, err := m.execLocalVersionCmd(mihomoPath, "-v")
	if err != nil {
		return defMihomoVer
	}
	parsed := ""
	for _, field := range strings.Fields(string(out)) {
		if strings.HasPrefix(field, "v") && strings.Contains(field, ".") {
			parsed = field
			break
		}
	}
	if parsed == "" {
		return defMihomoVer
	}
	m.verCacheMu.Lock()
	m.mihomoVerCache = binaryVersionCacheEntry{
		path:        mihomoPath,
		modTimeNano: modNano,
		size:        fSize,
		version:     parsed,
		valid:       true,
	}
	m.verCacheMu.Unlock()
	return parsed
}

func (m *deviceRuntime) fetchLatestMihomoVersion() (string, error) {
	if m.latestMihomoVerFn != nil {
		return m.latestMihomoVerFn()
	}
	tag, _ := fetchGitHubLatestTagWithProxy("MetaCubeX/mihomo", m.resolveMixedProxyURL())
	if tag != "" {
		return tag, nil
	}
	_, defMihomoVer := config.MetaCoreVersions(m.metaFile)
	return defMihomoVer, nil
}

// GetLocalSingboxVersion returns the local sing-box version cached by binary (ModTime, Size).
func (m *deviceRuntime) GetLocalSingboxVersion() string {
	return m.getLocalSingboxVersion()
}

func (m *deviceRuntime) getLocalSingboxVersion() string {
	defSingboxVer, _ := config.MetaCoreVersions(m.metaFile)
	singboxPath, fi, err := m.resolveLocalCoreBinary("sing-box")
	if err != nil {
		return defSingboxVer
	}
	modNano := fi.ModTime().UnixNano()
	fSize := fi.Size()
	m.verCacheMu.RLock()
	cached := m.singboxVerCache
	m.verCacheMu.RUnlock()
	if cached.valid && cached.path == singboxPath && cached.modTimeNano == modNano && cached.size == fSize && cached.version != "" {
		return cached.version
	}
	out, err := m.execLocalVersionCmd(singboxPath, "version")
	if err != nil {
		return defSingboxVer
	}
	parsed := ""
	fields := strings.Fields(string(out))
	for i, field := range fields {
		if (field == "version" || field == "v") && i+1 < len(fields) {
			ver := fields[i+1]
			if !strings.HasPrefix(ver, "v") {
				ver = "v" + ver
			}
			parsed = ver
			break
		}
		if (strings.HasPrefix(field, "v") || strings.HasPrefix(field, "1.")) && strings.Contains(field, ".") {
			if !strings.HasPrefix(field, "v") {
				parsed = "v" + field
			} else {
				parsed = field
			}
			break
		}
	}
	if parsed == "" {
		return defSingboxVer
	}
	m.verCacheMu.Lock()
	m.singboxVerCache = binaryVersionCacheEntry{
		path:        singboxPath,
		modTimeNano: modNano,
		size:        fSize,
		version:     parsed,
		valid:       true,
	}
	m.verCacheMu.Unlock()
	return parsed
}

func (m *deviceRuntime) fetchLatestSingboxVersion() (string, error) {
	if m.latestSingboxVerFn != nil {
		return m.latestSingboxVerFn()
	}
	tag, _ := fetchGitHubLatestTagWithProxy("SagerNet/sing-box", m.resolveMixedProxyURL())
	if tag != "" {
		return tag, nil
	}
	defSingboxVer, _ := config.MetaCoreVersions(m.metaFile)
	return defSingboxVer, nil
}

const (
	rosConnCacheTTL    = 10 * time.Second
	rosConnFastTimeout = 50 * time.Millisecond
)

func (m *deviceRuntime) checkROSConnection() (bool, string) {
	return m.probeROSConnection(3*time.Second, true, 0)
}

// checkROSConnectionCached keeps read paths (overview/status) fast even when the router hangs.
// It serves the recent snapshot, runs at most one bounded fast probe, and refreshes in background.
func (m *deviceRuntime) checkROSConnectionCached() (bool, string) {
	m.mu.RLock()
	host := strings.TrimSpace(m.config.Host)
	user := strings.TrimSpace(m.config.User)
	lastConn := m.lastConnected
	lastVer := m.lastVersion
	m.mu.RUnlock()
	if host == "" || user == "" {
		return false, ""
	}
	m.connCacheMu.Lock()
	if !m.connCheckedAt.IsZero() && time.Since(m.connCheckedAt) < rosConnCacheTTL {
		m.connCacheMu.Unlock()
		return lastConn, lastVer
	}
	if m.connRefreshing {
		m.connCacheMu.Unlock()
		return lastConn, lastVer
	}
	m.connRefreshing = true
	m.connCacheMu.Unlock()
	conn, ver := m.probeROSConnection(rosConnFastTimeout, false, rosConnFastTimeout)
	m.connCacheMu.Lock()
	m.connCheckedAt = time.Now()
	if conn {
		m.connRefreshing = false
		m.connCacheMu.Unlock()
		return conn, ver
	}
	// Fast probe missed (slow or offline router): finish a full probe off the request path.
	netutil.SafeGo("checkROSConnectionCached_1744", func() {
		_, _ = m.checkROSConnection()
		m.connCacheMu.Lock()
		m.connCheckedAt = time.Now()
		m.connRefreshing = false
		m.connCacheMu.Unlock()
	})
	m.connCacheMu.Unlock()
	return false, ""
}

// IsConnectedCached reports router reachability without blocking on a hung router.
func (m *deviceRuntime) IsConnectedCached() bool {
	conn, _ := m.checkROSConnectionCached()
	return conn
}

// probeROSConnection checks RouterOS REST connectivity. When totalTimeout > 0 it bounds all
// ports together; retry keeps the legacy 3s/2-attempt behavior for action paths.
func (m *deviceRuntime) probeROSConnection(requestTimeout time.Duration, retry bool, totalTimeout time.Duration) (connected bool, version string) {
	m.mu.RLock()
	host := m.config.Host
	port := m.config.Port
	scheme := m.config.Scheme
	user := m.config.User
	pass := m.config.Password
	m.mu.RUnlock()
	if host == "" || user == "" {
		return false, ""
	}
	if requestTimeout <= 0 {
		requestTimeout = 3 * time.Second
	}
	ports := []string{port}
	if port == "443" || port == "80" || port == "" || port == "22" || port == "0" {
		ports = []string{"80", "443"}
	}
	ctx := context.Background()
	var cancel context.CancelFunc
	if totalTimeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, totalTimeout)
		defer cancel()
	}
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:   requestTimeout,
		Transport: tr,
	}
	for _, p := range ports {
		if ctx.Err() != nil {
			break
		}
		prefScheme := ""
		if p == port {
			prefScheme = scheme
		}
		for _, sch := range ResolveROSSchemeCandidates(p, prefScheme) {
			if ctx.Err() != nil {
				break
			}
			url, urlErr := BuildROSURLWithScheme(host, p, sch, "system/resource")
			if urlErr != nil {
				continue
			}
			attempts := 1
			if retry {
				attempts = 2
			}
			type rosResource struct {
				Version       string `json:"version"`
				BoardName     string `json:"board-name"`
				FreeHddSpace  any    `json:"free-hdd-space"`
				TotalHddSpace any    `json:"total-hdd-space"`
			}
			var resource rosResource
			decoded := false
			for attempt := 0; attempt < attempts && ctx.Err() == nil; attempt++ {
				resource = rosResource{}
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
				if err != nil {
					break
				}
				req.SetBasicAuth(user, pass)
				resp, err := client.Do(req)
				if err != nil {
					if resp != nil {
						_ = resp.Body.Close()
					}
					if IsROSProtocolMismatchErr(err) {
						break
					}
					if attempt+1 < attempts {
						select {
						case <-ctx.Done():
						case <-time.After(200 * time.Millisecond):
						}
					}
					continue
				}
				if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
					_ = resp.Body.Close()
					m.rememberROSScheme(host, port, sch, false)
					return false, ""
				}
				if resp.StatusCode == http.StatusOK {
					decErr := json.NewDecoder(resp.Body).Decode(&resource)
					_ = resp.Body.Close()
					if decErr == nil && resource.Version != "" {
						decoded = true
						break
					}
				} else {
					_ = resp.Body.Close()
				}
				break
			}
			if !decoded {
				continue
			}
			ver := strings.TrimSpace(resource.Version)
			if !strings.HasPrefix(strings.ToLower(ver), "v") {
				ver = "v" + ver
			}
			if resource.BoardName != "" && !strings.EqualFold(resource.BoardName, "x86") {
				ver = fmt.Sprintf("%s · %s", ver, resource.BoardName)
			}
			parseSpace := func(val any) int64 {
				if val == nil {
					return 0
				}
				switch v := val.(type) {
				case float64:
					return int64(v)
				case string:
					n, _ := strconv.ParseInt(v, 10, 64)
					return n
				}
				return 0
			}
			free := parseSpace(resource.FreeHddSpace)
			total := parseSpace(resource.TotalHddSpace)
			m.mu.Lock()
			m.lastConnected = true
			m.lastConnectedAt = time.Now()
			m.lastVersion = ver
			if free > 0 {
				m.lastFreeHddSpace = free
			}
			if total > 0 {
				m.lastTotalHddSpace = total
			}
			if strings.EqualFold(m.config.Host, host) && m.config.User == user && (m.config.Port != p || NormalizeROSScheme(m.config.Scheme) != sch) {
				m.config.Port = p
				m.config.Scheme = sch
				if strings.TrimSpace(m.configFile) != "" {
					_ = m.saveConfigLocked()
				}
			}
			m.mu.Unlock()
			return true, ver
		}
	}
	m.mu.Lock()
	m.lastConnected = false
	m.lastVersion = ""
	m.mu.Unlock()
	return false, ""
}

// GetFullPlatformInfo returns whether ROS is connected and its formatted platform string.

func (m *deviceRuntime) GetFullPlatformInfo() (connected bool, platformName string) {
	conn, ver := m.checkROSConnection()
	if conn && ver != "" {
		return true, "RouterOS " + ver
	}
	m.mu.RLock()
	lastConn := m.lastConnected
	lastVer := m.lastVersion
	m.mu.RUnlock()
	if lastVer != "" {
		return lastConn, "RouterOS " + lastVer
	}
	return false, "RouterOS v7.x"
}

func (m *deviceRuntime) downloadFile(rawURL, destPath string) error {
	return m.downloadFileContext(context.Background(), rawURL, destPath)
}

func (m *deviceRuntime) downloadFileContext(ctx context.Context, rawURL, destPath string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cleanGitHubURL := rawURL
	if idx := strings.Index(rawURL, "https://github.com/"); idx >= 0 {
		cleanGitHubURL = rawURL[idx:]
	} else if idx := strings.Index(rawURL, "http://github.com/"); idx >= 0 {
		cleanGitHubURL = "https://" + rawURL[idx+7:]
	}
	// Determine dynamic timeout & min file size based on payload type.
	// Inspect only the basename (stripping transient .tmp/.dl_tmp suffixes) so paths like
	// /opt/cubex/store/etc/rules/*.mrs never match "cubex" as a binary package.
	targetBase := normalizePayloadTargetName(destPath)
	isGeoOrDBPayload := strings.HasSuffix(targetBase, ".srs") || strings.HasSuffix(targetBase, ".mrs") ||
		strings.HasSuffix(targetBase, ".dat") || strings.HasSuffix(targetBase, ".metadb") ||
		strings.HasSuffix(targetBase, ".mmdb")
	isChecksumOrMetaPayload := targetBase == "sha256sums" ||
		strings.HasSuffix(targetBase, ".sha256sums") ||
		strings.HasSuffix(targetBase, ".sha256sum") ||
		strings.HasSuffix(targetBase, ".sig")
	isLargeDatabase := targetBase == "geoip.metadb" || targetBase == "geosite.dat" || targetBase == "geoip.dat"
	isBinaryPackage := !isGeoOrDBPayload && !isChecksumOrMetaPayload && (strings.Contains(targetBase, "cubexd") || strings.Contains(targetBase, "cubex") ||
		strings.Contains(targetBase, "mihomo") || strings.Contains(targetBase, "sing-box") ||
		strings.HasSuffix(targetBase, ".zip") || strings.HasSuffix(targetBase, ".tar") || strings.HasSuffix(targetBase, ".gz"))

	// Determine dynamic timeout based on payload type
	timeout := 35 * time.Second
	if isBinaryPackage {
		timeout = 300 * time.Second // 5 minutes for large binaries (45MB - 120MB)
	} else if isLargeDatabase {
		timeout = 180 * time.Second // 3 minutes for databases
	}

	// Helper to stream write, verify magic/checksum, and atomically rename without buffering entire file in RAM
	fileMode := os.FileMode(0644)
	if isBinaryPackage {
		fileMode = 0755
	}
	streamDownload := func(client *http.Client, reqURL string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("server returned HTTP %d", resp.StatusCode)
		}
		tmpFile := destPath + ".dl_tmp"
		out, err := os.OpenFile(tmpFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fileMode)
		if err != nil {
			return fmt.Errorf("create tmp file failed: %w", err)
		}
		hasher := sha256.New()
		written, copyErr := io.Copy(io.MultiWriter(out, hasher), resp.Body)
		out.Close()
		if copyErr != nil {
			_ = os.Remove(tmpFile)
			return copyErr
		}
		if err := validateDownloadedFilePayload(destPath, tmpFile, written, isBinaryPackage, isLargeDatabase); err != nil {
			_ = os.Remove(tmpFile)
			return err
		}

		if strings.Contains(cleanGitHubURL, "/MetaCubeX/meta-rules-dat/release/") {
			if expectedHex, ok := fetchExpectedSHA256(ctx, client, reqURL+".sha256sum"); ok {
				gotHex := hex.EncodeToString(hasher.Sum(nil))
				if !strings.EqualFold(gotHex, expectedHex) {
					_ = os.Remove(tmpFile)
					return fmt.Errorf("sha256 mismatch (got %s, expected %s)", gotHex, expectedHex)
				}
			} else {
				log.Printf("⚠️ [GeoUpdater] 镜像源未提供 .sha256sum，%s 已降级通过格式魔数核验", filepath.Base(destPath))
			}
		}

		if err := os.Rename(tmpFile, destPath); err != nil {
			_ = os.Remove(tmpFile)
			return fmt.Errorf("atomic rename failed: %w", err)
		}
		_ = os.Chmod(destPath, fileMode)
		return nil
	}
	isJsDelivrURL := strings.Contains(rawURL, "jsdelivr.net")
	isGitHubHost := false
	isLoopbackOrPrivateHost := false
	if parsedRaw, parseErr := url.Parse(cleanGitHubURL); parseErr == nil {
		host := strings.ToLower(parsedRaw.Hostname())
		isGitHubHost = host == "github.com" || strings.HasSuffix(host, ".github.com") || strings.HasSuffix(host, ".githubusercontent.com")
		if host == "localhost" || host == "::1" {
			isLoopbackOrPrivateHost = true
		} else if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
			isLoopbackOrPrivateHost = true
		}
	}
	// 1. If local mixed proxy is active and target is public, try download via local proxy first.
	if !isLoopbackOrPrivateHost {
		proxyURL, pErr := url.Parse(m.resolveMixedProxyURL())
		if pErr == nil {
			tr := &http.Transport{
				Proxy:             http.ProxyURL(proxyURL),
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: allowInsecureTLSFromEnv()},
				DisableKeepAlives: true,
			}
			defer tr.CloseIdleConnections()
			pClient := &http.Client{
				Transport: tr,
				Timeout:   timeout,
			}
			if err := streamDownload(pClient, cleanGitHubURL); err == nil {
				return nil
			}
		}
	}
	// 2. Candidates with fast CDN mirrors (ghproxy.cn excluded due to captive HTML challenge pages)
	var candidates []string
	if isJsDelivrURL {
		candidates = []string{
			rawURL,
			strings.ReplaceAll(rawURL, "gcore.jsdelivr.net", "fastly.jsdelivr.net"),
			strings.ReplaceAll(rawURL, "gcore.jsdelivr.net", "cdn.jsdelivr.net"),
		}
	} else if isGitHubHost {
		candidates = domesticGitHubDownloadCandidates(cleanGitHubURL)
	} else {
		candidates = []string{rawURL}
	}
	client := &http.Client{Timeout: timeout}
	var lastErr error
	for _, targetURL := range candidates {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		if err := streamDownload(client, targetURL); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	return fmt.Errorf("download failed: %w", lastErr)
}

func domesticGitHubDownloadCandidates(cleanGitHubURL string) []string {
	return []string{
		"https://gh-proxy.com/" + cleanGitHubURL,
		"https://ghfast.top/" + cleanGitHubURL,
		"https://ghproxy.net/" + cleanGitHubURL,
		"https://gh.ddlc.top/" + cleanGitHubURL,
		cleanGitHubURL,
	}
}

func classifyArchiveDownloadTarget(rawURL string) (cleanGitHubURL string, isGitHubHost, isLoopbackOrPrivate bool) {
	cleanGitHubURL = rawURL
	if idx := strings.Index(rawURL, "https://github.com/"); idx >= 0 {
		cleanGitHubURL = rawURL[idx:]
	} else if idx := strings.Index(rawURL, "http://github.com/"); idx >= 0 {
		cleanGitHubURL = "https://" + rawURL[idx+7:]
	}
	if parsed, err := url.Parse(cleanGitHubURL); err == nil {
		host := strings.ToLower(parsed.Hostname())
		isGitHubHost = host == "github.com" || strings.HasSuffix(host, ".github.com") || strings.HasSuffix(host, ".githubusercontent.com")
		if host == "localhost" || host == "::1" {
			isLoopbackOrPrivate = true
		} else if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
			isLoopbackOrPrivate = true
		}
	}
	return cleanGitHubURL, isGitHubHost, isLoopbackOrPrivate
}

// resolveActiveCubexTunIface 动态识别当前 UP 状态的 CubeX TUN 网卡（兼容 cubex-tun / cubex-tun-a / cubex-tun-b）
func resolveActiveCubexTunIface() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "cubex-tun"
	}
	fallback := ""
	for _, iface := range ifaces {
		if strings.HasPrefix(iface.Name, "cubex-tun") {
			if iface.Flags&net.FlagUp != 0 {
				return iface.Name
			}
			if fallback == "" {
				fallback = iface.Name
			}
		}
	}
	return fallback
}

func allowInsecureTLSFromEnv() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("CUBEX_INSECURE_TLS")))
	return v == "1" || v == "true"
}

func allowUnverifiedUpgradeFromEnv() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("CUBEX_ALLOW_UNVERIFIED_UPGRADE")))
	return v == "1" || v == "true"
}

func isTrustedGitHubManifestHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "github.com" || h == "api.github.com" || strings.HasSuffix(h, ".githubusercontent.com")
}

func fetchVerifiedGitHubHTTPS(rawURL, mixedProxyURL string, maxBytes int64) ([]byte, int, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" {
		return nil, 0, fmt.Errorf("URL must use HTTPS")
	}
	if !isTrustedGitHubManifestHost(parsed.Hostname()) {
		return nil, 0, fmt.Errorf("refusing non-GitHub host %q", parsed.Hostname())
	}
	tryFetch := func(proxyStr string) ([]byte, int, error) {
		tr := &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: false},
			DisableKeepAlives: true,
		}
		if proxyStr != "" {
			pURL, pErr := url.Parse(proxyStr)
			if pErr != nil {
				return nil, 0, pErr
			}
			tr.Proxy = http.ProxyURL(pURL)
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{
			Timeout:   10 * time.Second,
			Transport: tr,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 6 {
					return fmt.Errorf("too many redirects")
				}
				if req.URL == nil || req.URL.Scheme != "https" || !isTrustedGitHubManifestHost(req.URL.Hostname()) {
					return fmt.Errorf("refusing redirect to untrusted target")
				}
				return nil
			},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("User-Agent", "CubeX-UpgradeVerifier/10.2")
		req.Header.Set("Accept", "application/vnd.github+json, text/plain;q=0.9, */*;q=0.8")
		resp, err := client.Do(req)
		if err != nil {
			return nil, 0, err
		}
		defer resp.Body.Close()
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
		if readErr != nil {
			return nil, resp.StatusCode, readErr
		}
		return body, resp.StatusCode, nil
	}
	// When local mixed proxy is reachable, prefer it first only on fallback after direct, or vice versa:
	// try direct HTTPS first, then fall back to local mixed proxy (still strictly x509-verified to GitHub).
	body, status, err := tryFetch("")
	if err != nil && strings.TrimSpace(mixedProxyURL) != "" {
		if pBody, pStatus, pErr := tryFetch(strings.TrimSpace(mixedProxyURL)); pErr == nil {
			return pBody, pStatus, nil
		}
	}
	return body, status, err
}

// verifyAssetSHA256FromDirectManifest fetches SHA256SUMS strictly from an official direct HTTPS GitHub URL
// (never from third-party mirrors). Fails closed when the manifest is missing, unreachable, non-200,
// non-GitHub, or omits assetName unless CUBEX_ALLOW_UNVERIFIED_UPGRADE=1 is explicitly set.
// A SHA-256 mismatch ALWAYS fails closed regardless of CUBEX_ALLOW_UNVERIFIED_UPGRADE.
func verifyAssetSHA256FromDirectManifest(manifestURL, assetName, filePath string) error {
	return verifyAssetSHA256FromDirectManifestWithProxy(manifestURL, assetName, filePath, "")
}

func verifyAssetSHA256FromDirectManifestWithProxy(manifestURL, assetName, filePath, mixedProxyURL string) error {
	failOrOptOut := func(reason string) error {
		if allowUnverifiedUpgradeFromEnv() {
			log.Printf("[Upgrade] WARNING: CUBEX_ALLOW_UNVERIFIED_UPGRADE=1 bypassing checksum gate for %s: %s", assetName, reason)
			return nil
		}
		return fmt.Errorf("checksum verification failed for %s: %s (set CUBEX_ALLOW_UNVERIFIED_UPGRADE=1 to override)", assetName, reason)
	}
	parsed, err := url.Parse(manifestURL)
	if err != nil || parsed.Scheme != "https" {
		return failOrOptOut("manifest URL must use HTTPS")
	}
	host := strings.ToLower(parsed.Hostname())
	if host != "github.com" && !strings.HasSuffix(host, ".githubusercontent.com") {
		return failOrOptOut(fmt.Sprintf("refusing checksum manifest on non-GitHub host %q", host))
	}
	body, status, err := fetchVerifiedGitHubHTTPS(manifestURL, mixedProxyURL, 256*1024)
	if err != nil {
		return failOrOptOut(fmt.Sprintf("direct GitHub SHA256SUMS unavailable: %v", err))
	}
	if status != http.StatusOK {
		return failOrOptOut(fmt.Sprintf("direct GitHub SHA256SUMS returned HTTP %d", status))
	}
	expected := lookupSHA256InManifest(string(body), assetName)
	if expected == "" {
		return failOrOptOut(fmt.Sprintf("asset %s not listed in direct GitHub SHA256SUMS", assetName))
	}
	actual, err := computeFileSHA256Hex(filePath)
	if err != nil {
		return fmt.Errorf("hash %s failed: %w", filePath, err)
	}
	if !strings.EqualFold(actual, expected) {
		return fmt.Errorf("SHA-256 mismatch for %s: got %s, want %s", assetName, actual, expected)
	}
	log.Printf("[Upgrade] Verified SHA-256 for %s against official GitHub SHA256SUMS", assetName)
	return nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

var releaseTagPattern = regexp.MustCompile(`^[vV]?[0-9A-Za-z._-]+$`)

func isValidReleaseTag(tag string) bool {
	if tag == "" || strings.HasPrefix(tag, ".") || strings.HasSuffix(tag, ".") {
		return false
	}
	if strings.Contains(tag, "..") || strings.ContainsAny(tag, "/\\?#") {
		return false
	}
	return releaseTagPattern.MatchString(tag)
}

func (m *deviceRuntime) resolveExpectedGitHubAssetSHA256(ownerRepo, tag, assetName, mixedProxyURL string) (string, error) {
	if !isValidReleaseTag(tag) {
		return "", fmt.Errorf("invalid release tag %q", tag)
	}
	if m != nil && m.releaseSHA256Hook != nil {
		return m.releaseSHA256Hook(ownerRepo, tag, assetName)
	}
	// 1. Official GitHub Releases REST API (provides GitHub-computed `assets[*].digest: "sha256:..."` for .gz/.tar.gz/.zip/binaries)
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/tags/%s", ownerRepo, url.PathEscape(tag))
	if body, status, err := fetchVerifiedGitHubHTTPS(apiURL, mixedProxyURL, 1<<20); err == nil && status == http.StatusOK {
		var rel struct {
			Body   string `json:"body"`
			Assets []struct {
				Name               string `json:"name"`
				Digest             string `json:"digest"`
				BrowserDownloadURL string `json:"browser_download_url"`
			} `json:"assets"`
		}
		if json.Unmarshal(body, &rel) == nil {
			var checksumURLs []string
			var singleAssetSHAURL string
			for _, a := range rel.Assets {
				if a.Name == assetName {
					if strings.HasPrefix(strings.ToLower(a.Digest), "sha256:") {
						cand := strings.ToLower(strings.TrimSpace(a.Digest[len("sha256:"):]))
						if isValidSHA256Hex(cand) {
							return cand, nil
						}
					}
				}
				lowName := strings.ToLower(a.Name)
				if a.Name == assetName+".sha256" || a.Name == assetName+".sha256sum" {
					singleAssetSHAURL = a.BrowserDownloadURL
				} else if lowName == "sha256sums" || lowName == "sha256sums.txt" || lowName == "checksums.txt" || strings.HasSuffix(lowName, "sha256sums.txt") {
					checksumURLs = append(checksumURLs, a.BrowserDownloadURL)
				}
			}
			if singleAssetSHAURL != "" {
				if cBody, cStatus, cErr := fetchVerifiedGitHubHTTPS(singleAssetSHAURL, mixedProxyURL, 64*1024); cErr == nil && cStatus == http.StatusOK {
					if h := lookupSHA256InManifest(string(cBody), assetName); isValidSHA256Hex(h) {
						return h, nil
					}
					fields := strings.Fields(strings.TrimSpace(string(cBody)))
					if len(fields) >= 1 && isValidSHA256Hex(strings.ToLower(fields[0])) {
						return strings.ToLower(fields[0]), nil
					}
				}
			}
			for _, cu := range checksumURLs {
				if cBody, cStatus, cErr := fetchVerifiedGitHubHTTPS(cu, mixedProxyURL, 512*1024); cErr == nil && cStatus == http.StatusOK {
					if h := lookupSHA256InManifest(string(cBody), assetName); isValidSHA256Hex(h) {
						return h, nil
					}
				}
			}
			if h := lookupSHA256InManifest(rel.Body, assetName); isValidSHA256Hex(h) {
				return h, nil
			}
		}
	}
	// 2. Fallback to direct release asset manifest filenames
	for _, manifestName := range []string{"SHA256SUMS", "sha256sums.txt", "checksums.txt"} {
		mURL := fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", ownerRepo, url.PathEscape(tag), manifestName)
		body, status, err := fetchVerifiedGitHubHTTPS(mURL, mixedProxyURL, 512*1024)
		if err == nil && status == http.StatusOK {
			if h := lookupSHA256InManifest(string(body), assetName); isValidSHA256Hex(h) {
				return h, nil
			}
		}
	}
	return "", fmt.Errorf("official GitHub SHA-256 digest/manifest unavailable for %s@%s/%s", ownerRepo, tag, assetName)
}

func (m *deviceRuntime) verifyReleaseFileSHA256(ownerRepo, tag, directManifestURL, assetName, filePath, mixedProxyURL string) error {
	if m != nil && m.releaseSHA256Hook != nil {
		actual, err := computeFileSHA256Hex(filePath)
		if err != nil {
			return fmt.Errorf("hash %s failed: %w", filePath, err)
		}
		return m.verifyArchiveHashAgainstExpected(ownerRepo, tag, assetName, actual, mixedProxyURL)
	}
	if ownerRepo == panelRepository && (strings.TrimSpace(os.Getenv("CUBEX_RELEASE_ED25519_PUBKEY")) != "" || updateverify.ReleaseEd25519PublicKeyBase64 != "") {
		body, status, err := fetchVerifiedGitHubHTTPS(directManifestURL, mixedProxyURL, 256*1024)
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return fmt.Errorf("manifest HTTP %d", status)
		}
		return verifyPanelReleaseSignature(body, assetName, filePath)
	}
	return verifyAssetSHA256FromDirectManifestWithProxy(directManifestURL, assetName, filePath, mixedProxyURL)
}

func (m *deviceRuntime) verifyUpstreamReleaseArchiveSHA256(ownerRepo, tag, assetName, actualArchiveSHA256 string) error {
	mixedProxy := ""
	if m != nil {
		mixedProxy = m.resolveMixedProxyURL()
	}
	return m.verifyArchiveHashAgainstExpected(ownerRepo, tag, assetName, actualArchiveSHA256, mixedProxy)
}

func (m *deviceRuntime) verifyArchiveHashAgainstExpected(ownerRepo, tag, assetName, actualArchiveSHA256, mixedProxyURL string) error {
	if !isValidSHA256Hex(actualArchiveSHA256) {
		return fmt.Errorf("invalid computed archive SHA-256 for %s", assetName)
	}
	expected, err := m.resolveExpectedGitHubAssetSHA256(ownerRepo, tag, assetName, mixedProxyURL)
	if err != nil || !isValidSHA256Hex(expected) {
		reason := "missing SHA-256 digest"
		if err != nil {
			reason = err.Error()
		}
		if allowUnverifiedUpgradeFromEnv() {
			log.Printf("[Upgrade] WARNING: CUBEX_ALLOW_UNVERIFIED_UPGRADE=1 bypassing checksum gate for %s: %s", assetName, reason)
			return nil
		}
		return fmt.Errorf("checksum verification failed for %s: %s (set CUBEX_ALLOW_UNVERIFIED_UPGRADE=1 to override)", assetName, reason)
	}
	if !strings.EqualFold(actualArchiveSHA256, expected) {
		return fmt.Errorf("SHA-256 mismatch for %s: got %s, want %s", assetName, actualArchiveSHA256, expected)
	}
	log.Printf("[Upgrade] Verified archive SHA-256 for %s (%s)", assetName, actualArchiveSHA256[:12])
	return nil
}

func lookupSHA256InManifest(manifest, assetName string) string {
	for _, line := range strings.Split(manifest, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if name == assetName || path.Base(name) == assetName {
			h := strings.ToLower(fields[0])
			if len(h) == 64 {
				return h
			}
		}
	}
	return ""
}

func computeFileSHA256Hex(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

const maxDecompressedBinaryBytes = 256 << 20

func (m *deviceRuntime) downloadAndDecompress(rawURL, destPath string) error {
	_, err := m.downloadAndDecompressWithArchiveHash(rawURL, destPath)
	return err
}

func (m *deviceRuntime) downloadAndDecompressWithArchiveHash(rawURL, destPath string) (string, error) {
	// Never mutate the live 198.18.0.0/15 Fake-IP route inside a download helper;
	// doing so breaks active Make-Before-Break dual-slot draining routes.
	cleanGitHubURL, isGitHubHost, isLoopbackOrPrivate := classifyArchiveDownloadTarget(rawURL)
	minBytes := int64(5000000)
	if isLoopbackOrPrivate {
		minBytes = 256
	}
	streamDecompressAndHash := func(body io.ReadCloser) (string, int64, error) {
		defer body.Close()
		archiveHasher := sha256.New()
		tee := io.TeeReader(body, archiveHasher)
		gzReader, err := gzip.NewReader(tee)
		if err != nil {
			return "", 0, fmt.Errorf("gzip header error: %w", err)
		}
		tmpFile := destPath + ".dl_tmp"
		outFile, err := os.OpenFile(tmpFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			gzReader.Close()
			return "", 0, fmt.Errorf("create tmp file %s failed: %w", tmpFile, err)
		}
		written, copyErr := io.Copy(outFile, io.LimitReader(gzReader, maxDecompressedBinaryBytes+1))
		closeErr := outFile.Close()
		gzCloseErr := gzReader.Close()
		// Drain any trailing gzip footer bytes on tee so archiveHasher reflects the complete .gz stream.
		_, drainErr := io.Copy(io.Discard, io.LimitReader(tee, 1<<20))
		if copyErr != nil || closeErr != nil || gzCloseErr != nil || drainErr != nil || written > maxDecompressedBinaryBytes || written < minBytes {
			_ = os.Remove(tmpFile)
			if copyErr != nil {
				return "", 0, copyErr
			}
			if gzCloseErr != nil {
				return "", 0, gzCloseErr
			}
			if written > maxDecompressedBinaryBytes {
				return "", 0, fmt.Errorf("decompressed binary exceeds %d MiB safety limit", maxDecompressedBinaryBytes>>20)
			}
			if written < minBytes {
				return "", 0, fmt.Errorf("decompressed size too small (%d bytes)", written)
			}
			if closeErr != nil {
				return "", 0, closeErr
			}
			return "", 0, drainErr
		}
		if err := os.Rename(tmpFile, destPath); err != nil {
			_ = os.Remove(tmpFile)
			return "", 0, fmt.Errorf("atomic rename to %s failed: %w", destPath, err)
		}
		return hex.EncodeToString(archiveHasher.Sum(nil)), written, nil
	}
	// 1. Try high-speed download through local mixed proxy if active (0-downtime hot download)
	if !isLoopbackOrPrivate {
		if proxyURL, pErr := url.Parse(m.resolveMixedProxyURL()); pErr == nil {
			tr := &http.Transport{
				Proxy:             http.ProxyURL(proxyURL),
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: allowInsecureTLSFromEnv()},
				DisableKeepAlives: true,
			}
			defer tr.CloseIdleConnections()
			pClient := &http.Client{
				Transport: tr,
				Timeout:   300 * time.Second,
			}
			pReq, err := http.NewRequest(http.MethodGet, cleanGitHubURL, nil)
			if err == nil {
				pReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
				if pResp, err := pClient.Do(pReq); err == nil {
					if pResp.StatusCode != http.StatusOK {
						_ = pResp.Body.Close()
					} else if sumHex, written, dErr := streamDecompressAndHash(pResp.Body); dErr == nil {
						log.Printf("[ROS] Successfully downloaded Mihomo core via local proxy (%d bytes)", written)
						return sumHex, nil
					}
				} else if pResp != nil {
					pResp.Body.Close()
				}
			}
		}
	}
	var candidates []string
	if isGitHubHost {
		candidates = domesticGitHubDownloadCandidates(cleanGitHubURL)
	} else {
		candidates = []string{rawURL}
	}
	client := &http.Client{Timeout: 300 * time.Second}
	var lastErr error
	for _, targetURL := range candidates {
		log.Printf("[ROS] Downloading Mihomo core from: %s", targetURL)
		req, err := http.NewRequest(http.MethodGet, targetURL, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			log.Printf("[ROS] Download request failed for %s: %v", targetURL, err)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
			log.Printf("[ROS] %v", lastErr)
			continue
		}
		sumHex, written, dErr := streamDecompressAndHash(resp.Body)
		if dErr != nil {
			lastErr = dErr
			log.Printf("[ROS] Decompress failed for %s: %v", targetURL, dErr)
			continue
		}
		log.Printf("[ROS] Successfully downloaded and decompressed %d bytes to %s", written, destPath)
		return sumHex, nil
	}
	return "", fmt.Errorf("all download mirrors failed: %w", lastErr)
}

func (m *deviceRuntime) downloadAndExtractTarGz(rawURL, targetBinaryName, destPath string) error {
	_, err := m.downloadAndExtractTarGzWithArchiveHash(rawURL, targetBinaryName, destPath)
	return err
}

func (m *deviceRuntime) downloadAndExtractTarGzWithArchiveHash(rawURL, targetBinaryName, destPath string) (string, error) {
	cleanGitHubURL, isGitHubHost, isLoopbackOrPrivate := classifyArchiveDownloadTarget(rawURL)
	extractTarAndHash := func(body io.ReadCloser) (string, error) {
		defer body.Close()
		archiveHasher := sha256.New()
		tee := io.TeeReader(body, archiveHasher)
		gzReader, err := gzip.NewReader(tee)
		if err != nil {
			return "", fmt.Errorf("gzip reader error: %w", err)
		}
		defer gzReader.Close()
		tarReader := tar.NewReader(gzReader)
		found := false
		for {
			header, err := tarReader.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return "", fmt.Errorf("tar read error: %w", err)
			}
			base := path.Base(strings.ReplaceAll(header.Name, "\\", "/"))
			if (base == targetBinaryName || base == targetBinaryName+".exe") && (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
				tmpFile := destPath + ".dl_tmp"
				outFile, err := os.OpenFile(tmpFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
				if err != nil {
					return "", fmt.Errorf("cannot create temp destination: %w", err)
				}
				written, copyErr := io.Copy(outFile, io.LimitReader(tarReader, maxDecompressedBinaryBytes+1))
				closeErr := outFile.Close()
				if copyErr != nil || closeErr != nil || written > maxDecompressedBinaryBytes {
					_ = os.Remove(tmpFile)
					if copyErr != nil {
						return "", fmt.Errorf("copy failed: %w", copyErr)
					}
					if written > maxDecompressedBinaryBytes {
						return "", fmt.Errorf("extracted binary exceeds %d MiB safety limit", maxDecompressedBinaryBytes>>20)
					}
					return "", closeErr
				}
				if renErr := os.Rename(tmpFile, destPath); renErr != nil {
					_ = os.Remove(tmpFile)
					return "", fmt.Errorf("atomic rename failed: %w", renErr)
				}
				found = true
				break
			}
		}
		if !found {
			return "", fmt.Errorf("target binary %s not found in tar.gz", targetBinaryName)
		}
		// Drain remaining compressed stream through tee so archiveHasher matches full .tar.gz SHA-256.
		if _, drainErr := io.Copy(io.Discard, io.LimitReader(tee, maxDecompressedBinaryBytes)); drainErr != nil {
			_ = os.Remove(destPath)
			return "", fmt.Errorf("drain archive tail failed: %w", drainErr)
		}
		return hex.EncodeToString(archiveHasher.Sum(nil)), nil
	}
	// 1. Try high-speed download through local mixed proxy if active (0-downtime hot download)
	if !isLoopbackOrPrivate {
		if proxyURL, pErr := url.Parse(m.resolveMixedProxyURL()); pErr == nil {
			tr := &http.Transport{
				Proxy:             http.ProxyURL(proxyURL),
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: allowInsecureTLSFromEnv()},
				DisableKeepAlives: true,
			}
			defer tr.CloseIdleConnections()
			pClient := &http.Client{
				Transport: tr,
				Timeout:   300 * time.Second,
			}
			pReq, err := http.NewRequest(http.MethodGet, cleanGitHubURL, nil)
			if err == nil {
				pReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
				if pResp, err := pClient.Do(pReq); err == nil {
					if pResp.StatusCode != http.StatusOK {
						_ = pResp.Body.Close()
					} else if sumHex, exErr := extractTarAndHash(pResp.Body); exErr == nil {
						log.Printf("[ROS] Core %s successfully downloaded via active proxy!", targetBinaryName)
						return sumHex, nil
					}
				}
			}
		}
	}
	var candidates []string
	if isGitHubHost {
		candidates = domesticGitHubDownloadCandidates(cleanGitHubURL)
	} else {
		candidates = []string{rawURL}
	}
	client := &http.Client{Timeout: 300 * time.Second}
	var lastErr error
	for _, targetURL := range candidates {
		log.Printf("[ROS] Downloading core from: %s", targetURL)
		req, err := http.NewRequest(http.MethodGet, targetURL, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
			continue
		}
		sumHex, exErr := extractTarAndHash(resp.Body)
		if exErr != nil {
			lastErr = exErr
			continue
		}
		log.Printf("[ROS] Successfully extracted %s to %s", targetBinaryName, destPath)
		return sumHex, nil
	}
	return "", fmt.Errorf("all download mirrors failed: %w", lastErr)
}

func (m *deviceRuntime) downloadVerifyAndExtractZipWithTag(rawURL, tag, directManifestURL, zipAssetName, mixedProxyURL, targetBinaryName, destPath string) error {
	tmpZip := destPath + ".dl.zip"
	defer os.Remove(tmpZip)
	if err := m.downloadFile(rawURL, tmpZip); err != nil {
		return err
	}
	if directManifestURL != "" && zipAssetName != "" {
		if err := m.verifyReleaseFileSHA256(panelRepository, tag, directManifestURL, zipAssetName, tmpZip, mixedProxyURL); err != nil {
			return fmt.Errorf("panel zip checksum verification failed: %w", err)
		}
	}
	return extractBinaryFromVerifiedZip(tmpZip, targetBinaryName, destPath)
}

func (m *deviceRuntime) downloadVerifyAndExtractZip(rawURL, directManifestURL, zipAssetName, mixedProxyURL, targetBinaryName, destPath string) error {
	return m.downloadVerifyAndExtractZipWithTag(rawURL, "", directManifestURL, zipAssetName, mixedProxyURL, targetBinaryName, destPath)
}

func (m *deviceRuntime) downloadAndExtractZip(rawURL, targetBinaryName, destPath string) error {
	return m.downloadVerifyAndExtractZip(rawURL, "", "", "", targetBinaryName, destPath)
}

func extractBinaryFromVerifiedZip(tmpZip, targetBinaryName, destPath string) error {
	zr, err := zip.OpenReader(tmpZip)
	if err != nil {
		return fmt.Errorf("open zip failed: %w", err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		cleanName := strings.ReplaceAll(f.Name, "\\", "/")
		base := path.Base(cleanName)
		if base == targetBinaryName || base == targetBinaryName+".exe" {
			rc, err := f.Open()
			if err != nil {
				return err
			}
			tmpDest := destPath + ".dl_tmp"
			outFile, err := os.OpenFile(tmpDest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
			if err != nil {
				rc.Close()
				return err
			}
			written, copyErr := io.Copy(outFile, io.LimitReader(rc, maxDecompressedBinaryBytes+1))
			closeErr := outFile.Close()
			rc.Close()
			if copyErr != nil || closeErr != nil || written > maxDecompressedBinaryBytes {
				_ = os.Remove(tmpDest)
				if copyErr != nil {
					return copyErr
				}
				if written > maxDecompressedBinaryBytes {
					return fmt.Errorf("zip entry exceeds %d MiB safety limit", maxDecompressedBinaryBytes>>20)
				}
				return closeErr
			}
			if err := os.Rename(tmpDest, destPath); err != nil {
				_ = os.Remove(tmpDest)
				return err
			}
			log.Printf("[Upgrade] Successfully extracted %s from zip to %s", base, destPath)
			return nil
		}
	}
	return fmt.Errorf("target binary %s not found in zip archive", targetBinaryName)
}

func (m *deviceRuntime) GetConfig() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return map[string]string{
		"host":     m.config.Host,
		"port":     m.config.Port,
		"scheme":   NormalizeROSScheme(m.config.Scheme),
		"user":     m.config.User,
		"password": m.config.Password,
	}
}

func (m *deviceRuntime) SaveConfig(v any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var rawMap map[string]any
	_ = json.Unmarshal(data, &rawMap)
	var cfg ROSConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return err
	}
	nextPort := m.config.Port
	if p := strings.TrimSpace(cfg.Port); p != "" {
		pNum, pErr := strconv.Atoi(p)
		if pErr != nil || pNum < 0 || pNum > 65535 {
			return fmt.Errorf("无效 RouterOS 端口号: %s", p)
		}
		if p == "22" || pNum == 0 {
			nextPort = "80"
		} else {
			nextPort = strconv.Itoa(pNum)
		}
	} else if nextPort == "" || nextPort == "22" || nextPort == "0" {
		nextPort = "80"
	}
	nextHost := m.config.Host
	if _, hasHost := rawMap["host"]; hasHost {
		nextHost = strings.TrimSpace(cfg.Host)
	} else if cfg.Host != "" {
		nextHost = strings.TrimSpace(cfg.Host)
	}
	endpointChanged := !strings.EqualFold(nextHost, m.config.Host) || nextPort != m.config.Port
	m.config.Host = nextHost
	m.config.Port = nextPort
	if _, hasScheme := rawMap["scheme"]; hasScheme {
		m.config.Scheme = NormalizeROSScheme(cfg.Scheme)
	} else if rawTLS, hasTLS := rawMap["tls"]; hasTLS {
		isTLS := false
		switch tv := rawTLS.(type) {
		case bool:
			isTLS = tv
		case string:
			isTLS = strings.EqualFold(strings.TrimSpace(tv), "true") || strings.TrimSpace(tv) == "1"
		}
		if isTLS && nextPort != "80" {
			m.config.Scheme = "https"
		} else if endpointChanged {
			m.config.Scheme = ""
		}
	} else if endpointChanged {
		m.config.Scheme = ""
	}
	if cfg.User != "" {
		m.config.User = cfg.User
	}
	if cfg.Password != "" && cfg.Password != "******" {
		m.config.Password = cfg.Password
	}
	if rawTG, hasTG := rawMap["route_telegram_cidrs"]; hasTG {
		switch v := rawTG.(type) {
		case bool:
			val := v
			m.config.RouteTelegramCIDRs = &val
		case string:
			val := strings.EqualFold(strings.TrimSpace(v), "true") || strings.TrimSpace(v) == "1"
			m.config.RouteTelegramCIDRs = &val
		}
	}

	if rawVal, hasPreserve := rawMap["preserve_host_dhcp"]; hasPreserve {
		switch v := rawVal.(type) {
		case bool:
			m.config.PreserveHostDHCP = v
		case string:
			m.config.PreserveHostDHCP = strings.EqualFold(strings.TrimSpace(v), "true") || strings.TrimSpace(v) == "1"
		}
	}
	if err := m.saveConfigLocked(); err != nil {
		return err
	}
	m.invalidateReadProbeCaches()
	return nil
}

func (m *deviceRuntime) loadConfig() {
	data, err := os.ReadFile(m.configFile)
	if err != nil {
		return
	}
	var loaded ROSConfig
	if json.Unmarshal(data, &loaded) != nil {
		return
	}
	normalized := NormalizeROSConfigDefaults(loaded)
	m.mu.Lock()
	m.config = normalized
	m.mu.Unlock()
	m.invalidateReadProbeCaches()
}

// NormalizeROSConfigDefaults ensures persisted ros-config.json fields stay normalized and rejects invalid/SSH ports.
func NormalizeROSConfigDefaults(cfg ROSConfig) ROSConfig {
	cfg.Host = strings.TrimSpace(cfg.Host)
	cfg.User = strings.TrimSpace(cfg.User)
	cfg.Port = sanitizeROSPort(cfg.Port)
	cfg.Scheme = NormalizeROSScheme(cfg.Scheme)
	return cfg
}

// ClearConfig clears active RouterOS credentials when the user explicitly switches to a non-RouterOS host platform.
func (m *deviceRuntime) ClearConfig() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.config = ROSConfig{Port: "80"}
	m.lastConnected = false
	if err := m.saveConfigLocked(); err != nil {
		return err
	}
	m.invalidateReadProbeCaches()
	return nil
}

func (m *deviceRuntime) invalidateReadProbeCaches() {
	m.connCacheMu.Lock()
	m.connCheckedAt = time.Time{}
	m.connCacheMu.Unlock()
	m.routerHWCacheMu.Lock()
	m.routerHWAt = time.Time{}
	m.routerHWInfo = nil
	m.routerHWErr = nil
	m.routerHWCacheMu.Unlock()
}

func (m *deviceRuntime) saveConfigLocked() error {
	dir := filepath.Dir(m.configFile)
	_ = os.MkdirAll(dir, 0700)
	data, err := json.MarshalIndent(m.config, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".ros-config-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, m.configFile); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func sanitizeROSPort(port string) string {
	p := strings.TrimSpace(port)
	if p == "" || p == "0" || p == "22" {
		return "80"
	}
	pNum, err := strconv.Atoi(p)
	if err != nil || pNum <= 0 || pNum > 65535 {
		return "80"
	}
	return strconv.Itoa(pNum)
}

func buildROSURLFrom(host, port, apiPath string) (string, error) {
	return BuildROSURLWithScheme(host, port, "", apiPath)
}

func (m *deviceRuntime) buildROSURL(apiPath string) (user, pass, reqURL string, err error) {
	m.mu.RLock()
	host := m.config.Host
	port := m.config.Port
	scheme := m.config.Scheme
	user = m.config.User
	pass = m.config.Password
	m.mu.RUnlock()
	reqURL, err = BuildROSURLWithScheme(host, port, scheme, apiPath)
	return user, pass, reqURL, err
}

func (m *deviceRuntime) rememberROSScheme(expectedHost, expectedPort, workingScheme string, persist bool) {
	sch := NormalizeROSScheme(workingScheme)
	if sch == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !strings.EqualFold(strings.TrimSpace(m.config.Host), strings.TrimSpace(expectedHost)) ||
		sanitizeROSPort(m.config.Port) != sanitizeROSPort(expectedPort) {
		return
	}
	changed := m.config.Scheme != sch
	m.config.Scheme = sch
	if persist && changed && strings.TrimSpace(m.configFile) != "" && strings.TrimSpace(m.config.Host) != "" {
		_ = m.saveConfigLocked()
	}
}

func formatROSHTTPError(status int, detail string) error {
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return fmt.Errorf("RouterOS REST 鉴权失败 (HTTP %d): 请核对主路由管理员账号/密码及 REST/www(ssl) 服务权限", status)
	}
	trimmed := strings.TrimSpace(detail)
	if trimmed != "" {
		return fmt.Errorf("ROS status %d: %s", status, trimmed)
	}
	return fmt.Errorf("ROS returned status %d", status)
}

// QueryROS executes an authenticated GET request against RouterOS REST API.

func (m *deviceRuntime) GetContainerMemoryCurrent() (float64, error) {
	m.mu.RLock()
	if time.Since(m.lastContainerMemAt) < 5*time.Second && m.lastContainerMem > 0 {
		cached := m.lastContainerMem
		m.mu.RUnlock()
		return cached, nil
	}
	cached := m.lastContainerMem
	m.mu.RUnlock()
	data, err := m.rest.Get("/container", 0)
	if err != nil {
		if cached > 0 {
			return cached, nil
		}
		return 0, err
	}
	var containers []map[string]any
	if err := json.Unmarshal(data, &containers); err != nil {
		if cached > 0 {
			return cached, nil
		}
		return 0, err
	}
	for _, c := range containers {
		name, _ := c["name"].(string)
		comment, _ := c["comment"].(string)
		running, _ := c["running"].(string)
		// Match CubeX container or if only 1 running container
		if strings.Contains(strings.ToLower(name), "cubex") || strings.Contains(strings.ToLower(comment), "cubex") || running == "true" || len(containers) == 1 {
			if memVal, ok := c["memory-current"]; ok {
				var bytesVal float64
				switch v := memVal.(type) {
				case string:
					bytesVal, _ = strconv.ParseFloat(v, 64)
				case float64:
					bytesVal = v
				}
				if bytesVal > 0 {
					memMB := bytesVal / (1024 * 1024)
					m.mu.Lock()
					m.lastContainerMem = memMB
					m.lastContainerMemAt = time.Now()
					m.mu.Unlock()
					return memMB, nil
				}
			}
		}
	}
	if cached > 0 {
		return cached, nil
	}
	return 0, fmt.Errorf("container memory-current not found")
}

func (m *deviceRuntime) GetOutboundIP() string {
	m.mu.Lock()
	host := m.config.Host
	m.mu.Unlock()
	if host != "" {
		if conn, err := net.DialTimeout("udp", net.JoinHostPort(host, "80"), 1*time.Second); err == nil {
			defer conn.Close()
			if localAddr, ok := conn.LocalAddr().(*net.UDPAddr); ok && localAddr.IP != nil && !localAddr.IP.IsLoopback() {
				return localAddr.IP.String()
			}
		}
	}
	return netenv.DetectHostTopology("", "").LocalIP
}

// ──────────────────────────────────────────────

// Geo Data & 217heidai MRS/SRS Rule Providers Management

// ──────────────────────────────────────────────

type GeoRuleFile struct {
	Name        string `json:"name"`
	Filename    string `json:"filename"`
	SizeBytes   int64  `json:"size_bytes"`
	SizeStr     string `json:"size_str"`
	Category    string `json:"category"`
	UpdatedAt   string `json:"updated_at"`
	Description string `json:"description"`
	Status      string `json:"status"`
	Engine      string `json:"engine"` // "Mihomo" | "sing-box" | "双核通用"
	Group       string `json:"group"`  // 对应策略组
}

type GeoDataStatus struct {
	TotalRules     int              `json:"total_rules"`
	Version        string           `json:"version"`
	LatestVersion  string           `json:"latest_version"`
	HasUpdate      bool             `json:"has_update"`
	LastUpdated    string           `json:"last_updated"`
	GeoIPSize      int64            `json:"geoip_size"`
	GeoIPSizeStr   string           `json:"geoip_size_str"`
	GeoIPUpdated   string           `json:"geoip_updated"`
	GeoSiteSize    int64            `json:"geosite_size"`
	GeoSiteSizeStr string           `json:"geosite_size_str"`
	GeoSiteUpdated string           `json:"geosite_updated"`
	RulesCount     int              `json:"rules_count"`
	FilesCount     int              `json:"files_count"`
	Files          []GeoRuleFile    `json:"files"`
	RecentLogs     []string         `json:"recent_logs"`
	IsUpdating     bool             `json:"is_updating"`
	LastError      string           `json:"last_error,omitempty"`
	LastSuccess    bool             `json:"last_success"`
	LastResult     *GeoUpdateResult `json:"last_result,omitempty"`
}

type GeoUpdateResult struct {
	Success      bool          `json:"success"`
	TotalRules   int           `json:"total_rules"`
	Version      string        `json:"version"`
	FilesUpdated int           `json:"files_updated"`
	Logs         []string      `json:"logs"`
	UpdatedAt    string        `json:"updated_at"`
	Files        []GeoRuleFile `json:"files"`
}

type RulesMeta struct {
	TotalRules int      `json:"total_rules"`
	Version    string   `json:"version"`
	UpdatedAt  string   `json:"updated_at"`
	RecentLogs []string `json:"recent_logs"`
}

type ruleItemDef struct {
	Name        string
	Filename    string
	URL         string
	Category    string
	Description string
	Engine      string
	Group       string
}

type compactRuleSpec struct {
	prefIdx, fnMode, engIdx, catIdx, grpIdx uint8
	name, urlTail, fnOverride, desc         string
}

var allGeoRuleDefs = func() []ruleItemDef {
	prefs := [...]string{"https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/", "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/", "https://gcore.jsdelivr.net/gh/217heidai/adblockfilters@main/rules/"}
	engs := [...]string{"Mihomo", "sing-box", "双核通用"}
	cats := [...]string{"基础数据库", "广告与恶意追踪拦截", "基础路由分流", "应用专线分流", "常用生态与自定义扩展"}
	grps := [...]string{"双核基础IP库", "双核基础域名库", "🛑 全网广告拦截", "🎯 国内流量", "🌐 国外流量", "Telegram", "AI", "Gemini & Antigravity", "YouTube", "Google", "Apple 服务", "Microsoft", "GitHub & Docker", "Twitter (X)", "Netflix & 流媒体", "Spotify", "Steam 游戏"}
	specs := [...]compactRuleSpec{
		{6, 0, 0, 0, 0, "Mihomo 高性能 GeoIP 数据库 (geoip.metadb)", "geoip.metadb", "", "全球 IP 归属地高精度数据库 (MaxMind 格式，Mihomo 专享)"},
		{6, 0, 0, 0, 1, "官方全量 GeoSite 域名分类库 (geosite.dat)", "geosite.dat", "", "全量分类域名数据库，包含国内外各大服务与 CDN 顶级标识"},
		{6, 2, 2, 0, 0, "官方全量 GeoIP 数据库 (geoip.dat)", "geoip.dat", "geoip.dat", "全量全球 IP 数据库 (MaxMind MMDB 兼容格式)"},
		{7, 2, 0, 1, 2, "217heidai Mihomo 专享去广告规则 (ads_domain.mrs)", "adblockmihomo.mrs", "rules/ads_domain.mrs", "Mihomo 专用 MRS 格式 217heidai 全网去广告与恶意追踪过滤"},
		{7, 1, 1, 1, 2, "217heidai sing-box 专享去广告规则 (adblocksingbox.srs)", "adblocksingbox.srs", "", "sing-box 1.14+ 专用 SRS 格式 217heidai 全网去广告过滤"},
		{0, 1, 0, 2, 3, "局域网与私网保留域名规则集 (private.mrs)", "private.mrs", "", "局域网保留域名、本地私有域及 mDNS 直连直出"},
		{4, 2, 0, 2, 3, "局域网私网 IP 段规则集 (geoip-private.mrs)", "private.mrs", "rules/geoip-private.mrs", "局域网与 RFC1918 私网保留 IP 地址段直连直出"},
		{1, 2, 1, 2, 3, "局域网与私网保留域名规则集 (privacy.srs)", "private.srs", "rules/privacy.srs", "sing-box 专用局域网与私网保留域名规则集 (直连)"},
		{0, 2, 0, 2, 3, "国内直连域名规则集 (cn_domain.mrs)", "cn.mrs", "rules/cn_domain.mrs", "中国大陆各大互联网公司、政企官网、银行及云服务器直连"},
		{1, 2, 1, 2, 3, "国内直连域名规则集 (cn_domain.srs)", "cn.srs", "rules/cn_domain.srs", "中国大陆各大互联网公司、政企官网直连 (sing-box 专享)"},
		{4, 2, 0, 2, 3, "国内 IP 分流规则集 (cn_ip.mrs)", "cn.mrs", "rules/cn_ip.mrs", "中国电信/联通/移动/广电真实公网 IP 地址段零延迟物理直连"},
		{5, 2, 1, 2, 3, "国内 IP 分流规则集 (cn_ip.srs)", "cn.srs", "rules/cn_ip.srs", "中国电信/联通/移动/广电真实公网 IP 地址段物理直连 (sing-box 专享)"},
		{0, 2, 0, 2, 4, "国外加速域名规则集 (cn_not_domain.mrs)", "geolocation-!cn.mrs", "rules/cn_not_domain.mrs", "非国内境外网站与全球互联网节点加速分流"},
		{1, 2, 1, 2, 4, "国外加速域名规则集 (cn_not_domain.srs)", "geolocation-!cn.srs", "rules/cn_not_domain.srs", "非国内境外网站与全球互联网节点加速分流 (sing-box 专享)"},
		{0, 2, 0, 2, 4, "GFW 拦截域名规则集 (gfw_domain.mrs)", "gfw.mrs", "rules/gfw_domain.mrs", "GFW 精准匹配走代理出站，确保敏感受限网站秒级穿透"},
		{1, 1, 1, 2, 4, "GFW 拦截域名规则集 (gfw.srs)", "gfw.srs", "", "GFW 精准匹配走代理出站 (sing-box 专享)"},
		{4, 2, 0, 2, 5, "Telegram 全球专有 IP 段 (telegram_ip.mrs)", "telegram.mrs", "rules/telegram_ip.mrs", "Telegram 官方 DC1~DC5 全球数据中心专有网段秒级路由"},
		{5, 2, 1, 2, 5, "Telegram 全球专有 IP 段 (telegram_ip.srs)", "telegram.srs", "rules/telegram_ip.srs", "Telegram 官方 DC1~DC5 全球数据中心专有网段 (sing-box 专享)"},
		{0, 1, 0, 2, 3, "游戏平台国内下载 CDN (category-game-platforms-download.mrs)", "category-game-platforms-download.mrs", "", "各大游戏平台官方下载分发 CDN 国内直连加速"},
		{0, 1, 0, 2, 3, "Windows Update 国内直连 (win-update.mrs)", "win-update.mrs", "", "Windows 系统更新与补丁分发域名直连加速"},
		{0, 1, 0, 2, 3, "Microsoft 国内域名 (microsoft@cn.mrs)", "microsoft@cn.mrs", "", "微软官方国内服务与分发节点直连"},
		{0, 1, 0, 2, 3, "Steam 国内域名 (steam@cn.mrs)", "steam@cn.mrs", "", "Steam 官方国内下载与资源 CDN 直连"},
		{0, 1, 0, 2, 3, "游戏综合国内域名 (category-games@cn.mrs)", "category-games@cn.mrs", "", "国内外游戏平台与发行商国内 CDN 直连"},
		{0, 1, 0, 2, 3, "Apple 国内域名 (apple@cn.mrs)", "apple@cn.mrs", "", "Apple 官方国内 CDN、系统更新与 App Store 资源直连"},
		{0, 1, 0, 2, 3, "NVIDIA 国内域名 (nvidia@cn.mrs)", "nvidia@cn.mrs", "", "NVIDIA 驱动与资源国内分发节点直连"},
		{0, 1, 0, 2, 3, "Xbox 国内域名 (xbox@cn.mrs)", "xbox@cn.mrs", "", "Xbox 官方国内下载与资源 CDN 直连"},
		{0, 1, 0, 3, 6, "OpenAI / ChatGPT (openai.mrs)", "openai.mrs", "", "ChatGPT、Codex、Sora 及 OpenAI 官方 API 智能分流"},
		{1, 1, 1, 3, 6, "OpenAI / ChatGPT (openai.srs)", "openai.srs", "", "ChatGPT、Codex、Sora 及 OpenAI 官方 API 智能分流 (sing-box 专享)"},
		{0, 1, 0, 3, 6, "Anthropic / Claude (anthropic.mrs)", "anthropic.mrs", "", "Claude 网页端、客户端与 Anthropic 官方 API 分流"},
		{0, 1, 0, 3, 6, "海外 AI 对话综合规则集 (category-ai-chat-!cn.mrs)", "category-ai-chat-!cn.mrs", "", "主流非国内 AI 对话与大模型服务统一分流"},
		{0, 1, 0, 3, 4, "Hugging Face 模型生态 (huggingface.mrs)", "huggingface.mrs", "", "Hugging Face 模型权重与开源数据集服务分流"},
		{2, 1, 0, 3, 7, "Google Gemini (google-gemini.mrs)", "google-gemini.mrs", "", "Google Gemini 对话界面、多模态与核心大模型分流"},
		{3, 1, 1, 3, 7, "Google Gemini (google-gemini.srs)", "google-gemini.srs", "", "Google Gemini 对话界面、多模态与核心大模型分流 (sing-box 专享)"},
		{0, 1, 0, 3, 8, "YouTube 视频流 (youtube.mrs)", "youtube.mrs", "", "YouTube 官方主站、Googlevideo 4K/8K 视频分流"},
		{1, 1, 1, 3, 8, "YouTube 视频流 (youtube.srs)", "youtube.srs", "", "YouTube 官方主站、Googlevideo 4K/8K 视频分流 (sing-box 专享)"},
		{0, 1, 0, 3, 9, "Google 核心服务 (google.mrs)", "google.mrs", "", "Google 搜索、Gmail、Play 商店及全球基础设施分流"},
		{1, 1, 1, 3, 9, "Google 核心服务 (google.srs)", "google.srs", "", "Google 搜索、Gmail、Play 商店及全球基础设施分流 (sing-box 专享)"},
		{0, 1, 0, 3, 10, "Apple 官方服务 (apple.mrs)", "apple.mrs", "", "Apple 固件更新、iCloud 同步与 App Store 官方分流"},
		{1, 1, 1, 3, 10, "Apple 官方服务 (apple.srs)", "apple.srs", "", "Apple 固件更新、iCloud 同步与 App Store 官方分流 (sing-box 专享)"},
		{0, 1, 0, 3, 11, "Microsoft 微软 (microsoft.mrs)", "microsoft.mrs", "", "Windows Update、Office 365 及 Azure 云服务分流"},
		{1, 1, 1, 3, 11, "Microsoft 微软 (microsoft.srs)", "microsoft.srs", "", "Windows Update、Office 365 及 Azure 云服务分流 (sing-box 专享)"},
		{0, 1, 0, 3, 11, "OneDrive 云盘 (onedrive.mrs)", "onedrive.mrs", "", "微软 OneDrive 个人与企业版大文件极速同步分流"},
		{1, 1, 1, 3, 11, "OneDrive 云盘 (onedrive.srs)", "onedrive.srs", "", "微软 OneDrive 个人与企业版大文件极速同步分流 (sing-box 专享)"},
		{0, 1, 0, 3, 12, "GitHub 开发协同 (github.mrs)", "github.mrs", "", "GitHub 代码托管、Git Clone、Releases 极速加速"},
		{1, 1, 1, 3, 12, "GitHub 开发协同 (github.srs)", "github.srs", "", "GitHub 代码托管、Git Clone、Releases 极速加速 (sing-box 专享)"},
		{0, 1, 0, 3, 12, "Docker 容器镜像仓库 (docker.mrs)", "docker.mrs", "", "Docker Hub 与官方容器镜像服务分流"},
		{0, 1, 0, 3, 5, "Telegram 官方域名 (telegram.mrs)", "telegram.mrs", "", "Telegram 官方网页端、API 节点及文件直连分流"},
		{1, 1, 1, 3, 5, "Telegram 官方域名 (telegram.srs)", "telegram.srs", "", "Telegram 官方网页端、API 节点及文件直连分流 (sing-box 专享)"},
		{0, 1, 0, 3, 13, "Twitter / X (twitter.mrs)", "twitter.mrs", "", "Twitter 社交平台、X 媒体流及 Twimg 资源加速分流"},
		{1, 1, 1, 3, 13, "Twitter / X (twitter.srs)", "twitter.srs", "", "Twitter 社交平台、X 媒体流及 Twimg 资源加速分流 (sing-box 专享)"},
		{0, 1, 0, 3, 14, "Netflix 流媒体 (netflix.mrs)", "netflix.mrs", "", "奈飞全球原生流媒体与 CDN 节点定向解锁分流"},
		{1, 1, 1, 3, 14, "Netflix 流媒体 (netflix.srs)", "netflix.srs", "", "奈飞全球原生流媒体与 CDN 节点定向解锁分流 (sing-box 专享)"},
		{0, 1, 0, 3, 14, "Disney+ 流媒体 (disney.mrs)", "disney.mrs", "", "迪士尼 Disney+、Star+ 全球专线加速分流"},
		{1, 1, 1, 3, 14, "Disney+ 流媒体 (disney.srs)", "disney.srs", "", "迪士尼 Disney+、Star+ 全球专线加速分流 (sing-box 专享)"},
		{0, 1, 0, 3, 15, "Spotify 音乐 (spotify.mrs)", "spotify.mrs", "", "Spotify 高品质流媒体音乐与歌曲数据加载分流"},
		{1, 1, 1, 3, 15, "Spotify 音乐 (spotify.srs)", "spotify.srs", "", "Spotify 高品质流媒体音乐与歌曲数据加载分流 (sing-box 专享)"},
		{0, 1, 0, 3, 16, "Steam 游戏平台 (steam.mrs)", "steam.mrs", "", "Steam 商店、社区讨论区及游戏下载 CDN 分流"},
		{1, 1, 1, 3, 16, "Steam 游戏平台 (steam.srs)", "steam.srs", "", "Steam 商店、社区讨论区及游戏下载 CDN 分流 (sing-box 专享)"},
		{0, 1, 0, 3, 16, "Epic Games (epicgames.mrs)", "epicgames.mrs", "", "Epic 游戏平台、虚幻引擎商城领取代连"},
		{1, 1, 1, 3, 16, "Epic Games (epicgames.srs)", "epicgames.srs", "", "Epic 游戏平台、虚幻引擎商城领取代连 (sing-box 专享)"},
		{0, 1, 0, 4, 16, "Xbox 游戏平台 (xbox.mrs)", "xbox.mrs", "", "Xbox 商店、Xbox Live 与联机服务分流"},
		{0, 1, 0, 4, 16, "Ubisoft 育碧平台 (ubisoft.mrs)", "ubisoft.mrs", "", "Ubisoft Connect 商店与联机服务分流"},
		{0, 1, 0, 4, 3, "腾讯生态 / 微信 / QQ (tencent.mrs)", "tencent.mrs", "", "微信、QQ、腾讯会议、腾讯视频及腾讯云直连分流"},
		{1, 1, 1, 4, 3, "腾讯生态 / 微信 / QQ (tencent.srs)", "tencent.srs", "", "微信、QQ、腾讯会议、腾讯视频及腾讯云直连分流 (sing-box 专享)"},
		{0, 1, 0, 4, 3, "阿里生态 / 淘宝 / 支付宝 (alibaba.mrs)", "alibaba.mrs", "", "淘宝、天猫、支付宝、阿里云及高德地图服务直连"},
		{1, 1, 1, 4, 3, "阿里生态 / 淘宝 / 支付宝 (alibaba.srs)", "alibaba.srs", "", "淘宝、天猫、支付宝、阿里云及高德地图服务直连 (sing-box 专享)"},
		{0, 1, 0, 4, 3, "百度服务 / 百度网盘 (baidu.mrs)", "baidu.mrs", "", "百度搜索、百度网盘下载加速与百度智能云直连"},
		{1, 1, 1, 4, 3, "百度服务 / 百度网盘 (baidu.srs)", "baidu.srs", "", "百度搜索、百度网盘下载加速与百度智能云直连 (sing-box 专享)"},
		{0, 1, 0, 4, 3, "字节跳动 / 抖音 / 飞书 (bytedance.mrs)", "bytedance.mrs", "", "抖音、今日头条、飞书协作及火山引擎加速分流"},
		{1, 1, 1, 4, 3, "字节跳动 / 抖音 / 飞书 (bytedance.srs)", "bytedance.srs", "", "抖音、今日头条、飞书协作及火山引擎加速分流 (sing-box 专享)"},
		{0, 1, 0, 4, 3, "网易云音乐 / 网易游戏 (netease.mrs)", "netease.mrs", "", "网易云音乐无损音频、有道词典与网易游戏直连"},
		{1, 1, 1, 4, 3, "网易云音乐 / 网易游戏 (netease.srs)", "netease.srs", "", "网易云音乐无损音频、有道词典与网易游戏直连 (sing-box 专享)"},
		{0, 1, 0, 4, 3, "Bilibili 哔哩哔哩 (bilibili.mrs)", "bilibili.mrs", "", "哔哩哔哩视频流与海外番剧解锁分流"},
		{1, 1, 1, 4, 3, "Bilibili 哔哩哔哩 (bilibili.srs)", "bilibili.srs", "", "哔哩哔哩视频流与海外番剧解锁分流 (sing-box 专享)"},
		{0, 1, 0, 4, 4, "Discord 语音与社群 (discord.mrs)", "discord.mrs", "", "Discord 极客社群、语音频道与 Bot 机器人高速分流"},
		{1, 1, 1, 4, 4, "Discord 语音与社群 (discord.srs)", "discord.srs", "", "Discord 极客社群、语音频道与 Bot 机器人高速分流 (sing-box 专享)"},
		{0, 1, 0, 4, 5, "WhatsApp 通讯 (whatsapp.mrs)", "whatsapp.mrs", "", "WhatsApp 即时文字、高清语音与视频通话专线"},
		{1, 1, 1, 4, 5, "WhatsApp 通讯 (whatsapp.srs)", "whatsapp.srs", "", "WhatsApp 即时文字、高清语音与视频通话专线 (sing-box 专享)"},
		{0, 1, 0, 4, 5, "LINE 通讯服务 (line.mrs)", "line.mrs", "", "LINE 亚洲流行即时通讯与表情包加载专线"},
		{1, 1, 1, 4, 5, "LINE 通讯服务 (line.srs)", "line.srs", "", "LINE 亚洲流行即时通讯与表情包加载专线 (sing-box 专享)"},
		{0, 1, 0, 4, 5, "Signal 加密通讯 (signal.mrs)", "signal.mrs", "", "Signal 端到端强加密隐私通讯低延迟专线"},
		{1, 1, 1, 4, 5, "Signal 加密通讯 (signal.srs)", "signal.srs", "", "Signal 端到端强加密隐私通讯低延迟专线 (sing-box 专享)"},
		{0, 1, 0, 4, 14, "Amazon Prime Video (primevideo.mrs)", "primevideo.mrs", "", "亚马逊 Prime Video 原生流媒体与 4K 超清影视专线"},
		{1, 1, 1, 4, 14, "Amazon Prime Video (primevideo.srs)", "primevideo.srs", "", "亚马逊 Prime Video 原生流媒体与 4K 超清影视专线 (sing-box 专享)"},
		{0, 1, 0, 4, 14, "HBO Max / Max (hbo.mrs)", "hbo.mrs", "", "HBO Max 原创美剧与华纳影视极速解锁分流"},
		{1, 1, 1, 4, 14, "HBO Max / Max (hbo.srs)", "hbo.srs", "", "HBO Max 原创美剧与华纳影视极速解锁分流 (sing-box 专享)"},
		{0, 1, 0, 4, 14, "Twitch 游戏直播 (twitch.mrs)", "twitch.mrs", "", "Twitch 全球游戏电竞赛事与互动直播流畅分流"},
		{1, 1, 1, 4, 14, "Twitch 游戏直播 (twitch.srs)", "twitch.srs", "", "Twitch 全球游戏电竞赛事与互动直播流畅分流 (sing-box 专享)"},
		{0, 1, 0, 4, 14, "巴哈姆特动画疯 (bahamut.mrs)", "bahamut.mrs", "", "巴哈姆特动画疯台湾地区独占番剧解锁分流"},
		{1, 1, 1, 4, 14, "巴哈姆特动画疯 (bahamut.srs)", "bahamut.srs", "", "巴哈姆特动画疯台湾地区独占番剧解锁分流 (sing-box 专享)"},
		{0, 1, 0, 4, 16, "PlayStation / PSN (playstation.mrs)", "playstation.mrs", "", "索尼 PS4/PS5 商店下载、联机对战与 PSN 会员专线"},
		{1, 1, 1, 4, 16, "PlayStation / PSN (playstation.srs)", "playstation.srs", "", "索尼 PS4/PS5 商店下载、联机对战与 PSN 会员专线 (sing-box 专享)"},
		{0, 1, 0, 4, 16, "Nintendo 任天堂 (nintendo.mrs)", "nintendo.mrs", "", "任天堂 Switch eShop 商店下载与 NSO 联机专线"},
		{1, 1, 1, 4, 16, "Nintendo 任天堂 (nintendo.srs)", "nintendo.srs", "", "任天堂 Switch eShop 商店下载与 NSO 联机专线 (sing-box 专享)"},
		{0, 1, 0, 4, 16, "EA 艺电平台 (ea.mrs)", "ea.mrs", "", "EA App / Origin 战地、Apex 英雄联机专线"},
		{1, 1, 1, 4, 16, "EA 艺电平台 (ea.srs)", "ea.srs", "", "EA App / Origin 战地、Apex 英雄联机专线 (sing-box 专享)"},
		{0, 1, 0, 4, 16, "暴雪战网 / Battle.net (blizzard.mrs)", "blizzard.mrs", "", "暴雪战网国服/外服魔兽、暗黑4、守望先锋专线"},
		{1, 1, 1, 4, 16, "暴雪战网 / Battle.net (blizzard.srs)", "blizzard.srs", "", "暴雪战网国服/外服魔兽、暗黑4、守望先锋专线 (sing-box 专享)"},
		{0, 1, 0, 4, 4, "币安 Binance (binance.mrs)", "binance.mrs", "", "全球最大加密货币交易所 Web/App 与 API 毫秒交易专线"},
		{1, 1, 1, 4, 4, "币安 Binance (binance.srs)", "binance.srs", "", "全球最大加密货币交易所 Web/App 与 API 毫秒交易专线 (sing-box 专享)"},
		{0, 1, 0, 4, 4, "欧易 OKX (okx.mrs)", "okx.mrs", "", "OKX 欧易交易平台与 Web3 钱包极速连接专线"},
		{1, 1, 1, 4, 4, "欧易 OKX (okx.srs)", "okx.srs", "", "OKX 欧易交易平台与 Web3 钱包极速连接专线 (sing-box 专享)"},
		{0, 1, 0, 4, 4, "PayPal 贝宝 (paypal.mrs)", "paypal.mrs", "", "PayPal 全球跨境支付与电商结账安全直通"},
		{1, 1, 1, 4, 4, "PayPal 贝宝 (paypal.srs)", "paypal.srs", "", "PayPal 全球跨境支付与电商结账安全直通 (sing-box 专享)"},
		{0, 1, 0, 4, 12, "GitLab 源码托管 (gitlab.mrs)", "gitlab.mrs", "", "GitLab 企业与个人自建/官方代码仓库极速同步"},
		{1, 1, 1, 4, 12, "GitLab 源码托管 (gitlab.srs)", "gitlab.srs", "", "GitLab 企业与个人自建/官方代码仓库极速同步 (sing-box 专享)"},
		{0, 1, 0, 4, 11, "Notion 笔记协作 (notion.mrs)", "notion.mrs", "", "Notion 全球云端知识库与协作看板低延迟分流"},
		{1, 1, 1, 4, 11, "Notion 笔记协作 (notion.srs)", "notion.srs", "", "Notion 全球云端知识库与协作看板低延迟分流 (sing-box 专享)"},
		{0, 1, 0, 4, 11, "Zoom 视频会议 (zoom.mrs)", "zoom.mrs", "", "Zoom 全球音视频跨国会议与屏幕共享分流"},
		{1, 1, 1, 4, 11, "Zoom 视频会议 (zoom.srs)", "zoom.srs", "", "Zoom 全球音视频跨国会议与屏幕共享分流 (sing-box 专享)"},
		{0, 1, 0, 4, 4, "Amazon / AWS 云服务 (amazon.mrs)", "amazon.mrs", "", "AWS 云控制台、S3 存储桶与亚马逊全球电商专线"},
		{1, 1, 1, 4, 4, "Amazon / AWS 云服务 (amazon.srs)", "amazon.srs", "", "AWS 云控制台、S3 存储桶与亚马逊全球电商专线 (sing-box 专享)"},
		{0, 1, 0, 4, 4, "Speedtest 测速节点 (speedtest.mrs)", "speedtest.mrs", "", "Ookla Speedtest 全球网络测速服务器分流"},
		{1, 1, 1, 4, 4, "Speedtest 测速节点 (speedtest.srs)", "speedtest.srs", "", "Ookla Speedtest 全球网络测速服务器分流 (sing-box 专享)"},
		{0, 1, 0, 4, 4, "TikTok 国际版 (tiktok.mrs)", "tiktok.mrs", "", "字节跳动 TikTok 全球短视频与电商专线"},
		{1, 1, 1, 4, 4, "TikTok 国际版 (tiktok.srs)", "tiktok.srs", "", "字节跳动 TikTok 全球短视频与电商专线 (sing-box 专享)"},
		{0, 1, 0, 4, 4, "Reddit 极客社区 (reddit.mrs)", "reddit.mrs", "", "Reddit 极客社区讨论区与媒体流高速加载"},
		{1, 1, 1, 4, 4, "Reddit 极客社区 (reddit.srs)", "reddit.srs", "", "Reddit 极客社区讨论区与媒体流高速加载 (sing-box 专享)"},
	}
	out := make([]ruleItemDef, len(specs))
	for i, s := range specs {
		fn := s.urlTail
		if s.fnMode == 1 {
			fn = "rules/" + s.urlTail
		} else if s.fnMode == 2 {
			fn = s.fnOverride
		}
		out[i] = ruleItemDef{
			Name:        s.name,
			Filename:    fn,
			URL:         prefs[s.prefIdx] + s.urlTail,
			Category:    cats[s.catIdx],
			Description: s.desc,
			Engine:      engs[s.engIdx],
			Group:       grps[s.grpIdx],
		}
	}
	return out
}()

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

type localGeoSnapshot struct {
	EtcDir         string
	Version        string
	GeoIPDate      string
	GeoIPUpdated   string
	GeoIPSize      int64
	GeoSiteDate    string
	GeoSiteUpdated string
	GeoSiteSize    int64
	LastUpdated    string
	RuleCount      int
	RecentLogs     []string
}

func countPlainRuleEntries(path string) int {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return 0
	}
	count := 0
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "# Blocked domains:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "# Blocked domains:"))
			if n, nErr := strconv.Atoi(val); nErr == nil && n > 0 {
				return n
			}
			continue
		}
		if strings.HasPrefix(line, "#") || line == "payload:" || strings.HasPrefix(line, "rules:") {
			continue
		}
		count++
	}
	return count
}

func (m *deviceRuntime) readLocalGeoSnapshot() localGeoSnapshot {
	etcDir := m.resolveEtcDir()
	snap := localGeoSnapshot{
		EtcDir:         etcDir,
		Version:        "--",
		GeoIPDate:      "--",
		GeoIPUpdated:   "--",
		GeoSiteDate:    "--",
		GeoSiteUpdated: "--",
		LastUpdated:    "--",
		RuleCount:      0,
		RecentLogs:     make([]string, 0),
	}
	var newestMod time.Time
	trackNewest := func(t time.Time) {
		if t.After(newestMod) {
			newestMod = t
		}
	}
	// 1. Inspect GeoIP files (geoip.dat / GeoIP.dat / geoip.metadb / Country.mmdb)
	var newestGeoIP time.Time
	for _, name := range []string{"geoip.dat", "GeoIP.dat", "geoip.metadb", "Country.mmdb"} {
		if fi, err := os.Stat(filepath.Join(etcDir, name)); err == nil && !fi.IsDir() && fi.Size() > 0 {
			trackNewest(fi.ModTime())
			if newestGeoIP.IsZero() || fi.ModTime().After(newestGeoIP) {
				newestGeoIP = fi.ModTime()
				snap.GeoIPSize = fi.Size()
			}
		}
	}
	if !newestGeoIP.IsZero() {
		snap.GeoIPDate = newestGeoIP.Format("2006-01-02")
		snap.GeoIPUpdated = newestGeoIP.Format("2006-01-02 15:04:05")
	}
	// 2. Inspect GeoSite files (geosite.dat / GeoSite.dat)
	var newestGeoSite time.Time
	for _, name := range []string{"geosite.dat", "GeoSite.dat"} {
		if fi, err := os.Stat(filepath.Join(etcDir, name)); err == nil && !fi.IsDir() && fi.Size() > 0 {
			trackNewest(fi.ModTime())
			if newestGeoSite.IsZero() || fi.ModTime().After(newestGeoSite) {
				newestGeoSite = fi.ModTime()
				snap.GeoSiteSize = fi.Size()
			}
		}
	}
	if !newestGeoSite.IsZero() {
		snap.GeoSiteDate = newestGeoSite.Format("2006-01-02")
		snap.GeoSiteUpdated = newestGeoSite.Format("2006-01-02 15:04:05")
	}
	// 3. Inspect etc/rules/ directory for actual rule-set files and entries
	rulesDir := filepath.Join(etcDir, "rules")
	plainEntries := 0
	binaryRuleSets := 0
	if entries, err := os.ReadDir(rulesDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			fullPath := filepath.Join(rulesDir, entry.Name())
			fi, sErr := entry.Info()
			if sErr != nil || fi.Size() == 0 {
				continue
			}
			trackNewest(fi.ModTime())
			lower := strings.ToLower(entry.Name())
			switch {
			case strings.HasSuffix(lower, ".mrs") || strings.HasSuffix(lower, ".srs"):
				binaryRuleSets++
			case strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".txt") || strings.HasSuffix(lower, ".list"):
				plainEntries += countPlainRuleEntries(fullPath)
			}
		}
	}
	// 4. Read etc/rules_meta.json if present (authoritative synced count & version)
	if data, err := os.ReadFile(filepath.Join(etcDir, "rules_meta.json")); err == nil {
		var meta RulesMeta
		if json.Unmarshal(data, &meta) == nil {
			if meta.TotalRules > 0 {
				snap.RuleCount = meta.TotalRules
			}
			if v := strings.TrimSpace(meta.Version); v != "" && v != "--" {
				snap.Version = v
			}
			if u := strings.TrimSpace(meta.UpdatedAt); u != "" {
				snap.LastUpdated = u
			}
			if len(meta.RecentLogs) > 0 {
				snap.RecentLogs = meta.RecentLogs
			}
		}
	}
	// 5. Fallback to actual local file counts / modification dates when rules_meta.json is absent
	if snap.RuleCount == 0 {
		if plainEntries > 0 {
			snap.RuleCount = plainEntries
		} else if binaryRuleSets > 0 {
			snap.RuleCount = binaryRuleSets
		}
	}
	if snap.Version == "--" && !newestMod.IsZero() {
		snap.Version = newestMod.Format("20060102")
	}
	if snap.LastUpdated == "--" && !newestMod.IsZero() {
		snap.LastUpdated = newestMod.Format("2006-01-02 15:04:05")
	}
	return snap
}

// GetGeoDataStatus returns the file sizes, modification timestamps, total rules, and full file list.

func (m *deviceRuntime) GetGeoDataStatus() *GeoDataStatus {
	m.mu.Lock()
	isUp := m.isUpdatingGeo
	lastErr := m.lastGeoError
	lastRes := m.lastGeoResult
	m.mu.Unlock()
	snap := m.readLocalGeoSnapshot()
	etcDir := snap.EtcDir
	st := &GeoDataStatus{
		TotalRules:     snap.RuleCount,
		Version:        snap.Version,
		LastUpdated:    snap.LastUpdated,
		GeoIPSize:      snap.GeoIPSize,
		GeoIPUpdated:   snap.GeoIPUpdated,
		GeoSiteSize:    snap.GeoSiteSize,
		GeoSiteUpdated: snap.GeoSiteUpdated,
		IsUpdating:     isUp,
		LastError:      lastErr,
		LastSuccess:    lastRes != nil && lastRes.Success,
		LastResult:     lastRes,
		Files:          make([]GeoRuleFile, 0, len(allGeoRuleDefs)),
		RecentLogs:     snap.RecentLogs,
	}
	if st.GeoIPSize > 0 {
		st.GeoIPSizeStr = formatBytes(st.GeoIPSize)
	}
	if st.GeoSiteSize > 0 {
		st.GeoSiteSizeStr = formatBytes(st.GeoSiteSize)
	}
	// Inspect each rule file
	installedCount := 0
	for _, def := range allGeoRuleDefs {
		targetPath := filepath.Join(etcDir, def.Filename)
		rf := GeoRuleFile{
			Name:        def.Name,
			Filename:    filepath.Base(def.Filename),
			Category:    def.Category,
			Description: def.Description,
			Engine:      def.Engine,
			Group:       def.Group,
		}
		if fi, err := os.Stat(targetPath); err == nil && !fi.IsDir() {
			rf.SizeBytes = fi.Size()
			rf.SizeStr = formatBytes(fi.Size())
			rf.UpdatedAt = fi.ModTime().Format("2006-01-02 15:04:05")
			rf.Status = "已装载生效"
			installedCount++
		} else {
			rf.SizeStr = "未装载"
			rf.Status = "未装载"
		}
		st.Files = append(st.Files, rf)
	}
	st.RulesCount = len(allGeoRuleDefs)
	st.FilesCount = installedCount
	m.mu.Lock()
	cachedGeoVer := m.cachedLatestGeoVer
	cachedGeoRules := m.cachedLatestGeoRules
	m.mu.Unlock()
	st.LatestVersion = cachedGeoVer
	if st.LatestVersion == "" {
		st.LatestVersion = st.Version
	}
	if cachedGeoVer != "" && cachedGeoVer != "--" && st.Version != "" && st.Version != "--" && cachedGeoVer > st.Version {
		st.HasUpdate = true
	} else if cachedGeoRules > 0 && st.TotalRules > 0 && cachedGeoRules != st.TotalRules {
		st.HasUpdate = true
	}
	return st
}

// CheckGeoDataUpdate queries upstream metadata and updates cache

func (m *deviceRuntime) CheckGeoDataUpdate() (bool, string, int) {
	totalRules, ruleVer := m.fetch217HeidaiMeta()
	m.mu.Lock()
	if ruleVer != "" && ruleVer != "--" {
		m.cachedLatestGeoVer = ruleVer
	}
	if totalRules > 0 {
		m.cachedLatestGeoRules = totalRules
	}
	m.mu.Unlock()
	st := m.GetGeoDataStatus()
	hasUpdate := false
	if ruleVer != "" && ruleVer != "--" && st.Version != "" && st.Version != "--" && ruleVer > st.Version {
		hasUpdate = true
	} else if totalRules > 0 && st.TotalRules > 0 && totalRules != st.TotalRules {
		hasUpdate = true
	}
	return hasUpdate, ruleVer, totalRules
}

// fetch217HeidaiMeta attempts to read Blocked domains and Version from 217heidai rules header,
// falling back to local dynamic rule metadata when offline (zero hardcoded dates/counts).

func (m *deviceRuntime) fetch217HeidaiMeta() (int, string) {
	urls := []string{
		"https://gcore.jsdelivr.net/gh/217heidai/adblockfilters@main/rules/adblockmihomo.yaml",
		"https://raw.githubusercontent.com/217heidai/adblockfilters/main/rules/adblockmihomo.yaml",
	}
	client := &http.Client{Timeout: 6 * time.Second}
	for _, u := range urls {
		targetURL := m.optimizeURL(u)
		req, err := http.NewRequest(http.MethodGet, targetURL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("Range", "bytes=0-2048")
		req.Header.Set("User-Agent", "CubeX-Gateway/1.5")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
			continue
		}
		content := string(body)
		totalRules := 0
		version := ""
		for _, line := range strings.Split(content, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "# Blocked domains:") {
				val := strings.TrimSpace(strings.TrimPrefix(line, "# Blocked domains:"))
				if n, err := strconv.Atoi(val); err == nil && n > 0 {
					totalRules = n
				}
			} else if strings.HasPrefix(line, "# Version:") {
				version = strings.TrimSpace(strings.TrimPrefix(line, "# Version:"))
			}
		}
		if totalRules > 0 {
			if version == "" {
				version = time.Now().Format("20060102")
			}
			return totalRules, version
		}
	}
	snap := m.readLocalGeoSnapshot()
	return snap.RuleCount, snap.Version
}

// UpdateGeoData downloads the latest GeoIP, GeoSite, and 39 217heidai MRS/SRS rules, saves metadata, and reloads core.

func (m *deviceRuntime) claimGeoUpdateSlot() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isUpdatingGeo {
		return false
	}
	m.isUpdatingGeo = true
	m.lastGeoError = ""
	m.lastGeoResult = nil
	return true
}

// StartGeoDataUpdateAsync launches a detached background Geo/rule sync under singleflight protection.
func (m *deviceRuntime) StartGeoDataUpdateAsync(reloadCoreFn func() error, onComplete func(*GeoUpdateResult, error)) (started bool, alreadyRunning bool) {
	if !m.claimGeoUpdateSlot() {
		return false, true
	}
	netutil.SafeGo("StartGeoDataUpdateAsync_3355", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		res, err := m.executeGeoDataUpdateLocked(ctx, reloadCoreFn)
		if onComplete != nil {
			onComplete(res, err)
		}
	})
	return true, false
}

func (m *deviceRuntime) UpdateGeoData(reloadCoreFn func() error) (*GeoUpdateResult, error) {
	if !m.claimGeoUpdateSlot() {
		return nil, fmt.Errorf("规则库正在全速同步中，请稍候...")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	return m.executeGeoDataUpdateLocked(ctx, reloadCoreFn)
}

func (m *deviceRuntime) executeGeoDataUpdateLocked(ctx context.Context, reloadCoreFn func() error) (finalRes *GeoUpdateResult, finalErr error) {
	defer func() {
		m.mu.Lock()
		m.isUpdatingGeo = false
		if finalErr != nil {
			m.lastGeoError = finalErr.Error()
		} else {
			m.lastGeoError = ""
		}
		m.lastGeoResult = finalRes
		m.mu.Unlock()
	}()
	res := &GeoUpdateResult{
		Success: false,
		Logs:    make([]string, 0),
		Files:   make([]GeoRuleFile, 0),
	}
	etcDir := m.resolveEtcDir()
	rulesDir := filepath.Join(etcDir, "rules")
	_ = os.MkdirAll(rulesDir, 0755)
	// Step 1: Probe 217heidai upstream metadata
	totalRules, ruleVer := m.fetch217HeidaiMeta()
	res.TotalRules = totalRules
	res.Version = ruleVer
	res.Logs = append(res.Logs, fmt.Sprintf("📡 连线 217heidai 权威规则源成功 (版本: %s, 规则总计: %d 条)", ruleVer, totalRules))
	// Step 2: Download and stage ALL files first before swapping any live rule file.
	type downloadJob struct {
		def  ruleItemDef
		dest string
	}
	type stagedFile struct {
		def     ruleItemDef
		dest    string
		tmpPath string
		bakPath string
		hadPrev bool
		size    int64
	}
	jobs := make(chan downloadJob, len(allGeoRuleDefs))
	for _, def := range allGeoRuleDefs {
		jobs <- downloadJob{
			def:  def,
			dest: filepath.Join(etcDir, def.Filename),
		}
	}
	close(jobs)
	var wg sync.WaitGroup
	var mu sync.Mutex
	staged := make([]stagedFile, 0, len(allGeoRuleDefs))
	failedCount := 0
	workerCount := 5
	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		netutil.SafeGo("executeGeoDataUpdateLocked_3419", func() {
			defer wg.Done()
			for job := range jobs {
				if ctx.Err() != nil {
					mu.Lock()
					failedCount++
					res.Logs = append(res.Logs, fmt.Sprintf("⚠️ %s 同步中止: 总体更新超时", job.def.Name))
					mu.Unlock()
					continue
				}
				tmpPath := job.dest + ".tmp"
				targetURL := m.optimizeURL(job.def.URL)
				if err := m.downloadFileContext(ctx, targetURL, tmpPath); err != nil {
					mu.Lock()
					failedCount++
					res.Logs = append(res.Logs, fmt.Sprintf("⚠️ %s 同步失败: %v", job.def.Name, err))
					mu.Unlock()
					_ = os.Remove(tmpPath)
					continue
				}
				fi, vErr := validateStagedGeoFile(tmpPath)
				if vErr != nil {
					mu.Lock()
					failedCount++
					res.Logs = append(res.Logs, fmt.Sprintf("⚠️ %s 校验失败: %v", job.def.Name, vErr))
					mu.Unlock()
					_ = os.Remove(tmpPath)
					continue
				}
				mu.Lock()
				staged = append(staged, stagedFile{
					def:     job.def,
					dest:    job.dest,
					tmpPath: tmpPath,
					size:    fi.Size(),
				})
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	nowStr := time.Now().Format("2006-01-02 15:04:05")
	res.UpdatedAt = nowStr
	if len(staged) == 0 {
		res.FilesUpdated = 0
		return res, fmt.Errorf("所有规则数据包下载均未成功，请检查外网连接或代理节点状态")
	}
	if failedCount > 0 {
		for _, sf := range staged {
			_ = os.Remove(sf.tmpPath)
		}
		res.FilesUpdated = 0
		return res, fmt.Errorf("规则库暂存阶段有 %d/%d 个文件下载或校验失败，已中止切换并保留原有规则", failedCount, len(allGeoRuleDefs))
	}
	// Stage legacy sing-box aliases in the same rollback set as their source.
	for _, sf := range staged {
		alias := ""
		switch filepath.Base(sf.dest) {
		case "cn_domain.srs":
			alias = "geosite-cn.srs"
		case "cn_ip.srs":
			alias = "geoip-cn.srs"
		default:
			continue
		}
		sf.dest = filepath.Join(filepath.Dir(sf.dest), alias)
		if err := syncRuleAliasFile(sf.tmpPath, sf.dest+".tmp"); err != nil {
			for _, pending := range staged {
				_ = os.Remove(pending.tmpPath)
			}
			return res, fmt.Errorf("stage rule alias %s: %w", alias, err)
		}
		sf.tmpPath = sf.dest + ".tmp"
		staged = append(staged, sf)
	}
	// Step 3: Back up existing files and atomically swap staged files into place.
	swapped := make([]stagedFile, 0, len(staged))
	rollbackSwapped := func() {
		for i := len(swapped) - 1; i >= 0; i-- {
			sf := swapped[i]
			if sf.hadPrev {
				if err := os.Rename(sf.bakPath, sf.dest); err != nil {
					log.Printf("[GeoUpdate] rollback restore failed for %s: %v", sf.dest, err)
				}
			} else {
				_ = os.Remove(sf.dest)
			}
		}
		for _, sf := range staged {
			_ = os.Remove(sf.tmpPath)
		}
	}
	for i := range staged {
		sf := &staged[i]
		bakPath := sf.dest + ".geobak"
		if st, err := os.Stat(sf.dest); err == nil && !st.IsDir() {
			_ = os.Remove(bakPath)
			if err := os.Rename(sf.dest, bakPath); err != nil {
				res.Logs = append(res.Logs, fmt.Sprintf("❌ %s 备份原文件失败: %v", sf.def.Name, err))
				rollbackSwapped()
				return res, fmt.Errorf("backup existing rule file %s failed: %w", sf.def.Filename, err)
			}
			sf.bakPath = bakPath
			sf.hadPrev = true
		}
		if err := os.Rename(sf.tmpPath, sf.dest); err != nil {
			res.Logs = append(res.Logs, fmt.Sprintf("❌ %s 原子替换失败: %v", sf.def.Name, err))
			if sf.hadPrev {
				if rbErr := os.Rename(sf.bakPath, sf.dest); rbErr != nil {
					log.Printf("[GeoUpdate] rollback restore failed for %s: %v", sf.dest, rbErr)
				}
			}
			rollbackSwapped()
			return res, fmt.Errorf("atomic rename rule file %s failed: %w", sf.def.Filename, err)
		}
		swapped = append(swapped, *sf)
	}
	// Step 4: Reload core; if reload fails, roll back all replaced rule files!
	if reloadCoreFn != nil {
		if err := reloadCoreFn(); err != nil {
			rollbackSwapped()
			res.Logs = append(res.Logs, fmt.Sprintf("❌ 路由内核热重载失败，已回滚全部 %d 个规则文件: %v", len(swapped), err))
			res.Success = false
			res.FilesUpdated = 0
			return res, fmt.Errorf("rule update rolled back after core reload failure: %w", err)
		}
		res.Logs = append(res.Logs, "✨ 路由内核已热重载最新 Geo 数据库与 217heidai 规则体系！")
	}
	for _, sf := range swapped {
		if sf.hadPrev {
			_ = os.Remove(sf.bakPath)
		}
		res.Logs = append(res.Logs, fmt.Sprintf("✅ %s (%s) 已同步", sf.def.Name, formatBytes(sf.size)))
	}
	res.FilesUpdated = len(swapped)
	if ruleVer == "" || ruleVer == "--" {
		ruleVer = time.Now().Format("20060102")
		res.Version = ruleVer
	}
	meta := RulesMeta{
		TotalRules: totalRules,
		Version:    ruleVer,
		UpdatedAt:  nowStr,
		RecentLogs: res.Logs,
	}
	if metaBytes, err := json.MarshalIndent(meta, "", "  "); err == nil {
		_ = config.WriteFileAtomic(filepath.Join(etcDir, "rules_meta.json"), metaBytes, 0644)
	}
	res.Success = true
	// Update live status for response
	st := m.GetGeoDataStatus()
	res.Files = st.Files
	return res, nil
}

func validateStagedGeoFile(path string) (os.FileInfo, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(path), ".tmp"))
	isRuleSet := strings.HasSuffix(base, ".mrs") || strings.HasSuffix(base, ".srs")
	if isRuleSet && fi.Size() < 20 {
		return nil, fmt.Errorf("rule file too small (%d bytes < 20)", fi.Size())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 256)
	n, _ := f.Read(buf)
	_ = f.Close()
	sample := strings.ToLower(strings.TrimSpace(string(buf[:n])))
	if strings.HasPrefix(sample, "<!doctype") || strings.HasPrefix(sample, "<html") ||
		strings.HasPrefix(sample, "{\"message\":") || strings.HasPrefix(sample, "{\"error\":") {
		return nil, fmt.Errorf("staged file looks like HTML/JSON error response")
	}
	return fi, nil
}

func normalizePayloadTargetName(destPath string) string {
	base := strings.ToLower(filepath.Base(destPath))
	base = strings.TrimSuffix(base, ".dl_tmp")
	base = strings.TrimSuffix(base, ".tmp")
	return base
}

func validateDownloadedFilePayload(destPath, tmpFile string, written int64, isBinaryPackage, isLargeDatabase bool) error {
	if written <= 0 {
		return fmt.Errorf("empty payload (0 bytes)")
	}
	if isBinaryPackage && written < 5*1024*1024 {
		return fmt.Errorf("binary package too small (%d bytes, min 5 MiB)", written)
	}
	if isLargeDatabase && written < 64*1024 {
		return fmt.Errorf("database payload too small (%d bytes, min 64 KiB)", written)
	}

	f, err := os.Open(tmpFile)
	if err != nil {
		return err
	}
	defer f.Close()

	headBuf := make([]byte, 512)
	n, _ := f.Read(headBuf)
	head := headBuf[:n]
	headSample := strings.ToLower(string(head))
	if strings.Contains(headSample, "<!doctype") || strings.Contains(headSample, "<html") ||
		strings.Contains(headSample, "<!--") || strings.Contains(headSample, "{\"message\":\"not found\"") ||
		strings.HasPrefix(strings.TrimSpace(headSample), "404: not found") {
		return fmt.Errorf("received HTML/error page instead of valid payload")
	}

	name := normalizePayloadTargetName(destPath)
	switch {
	case strings.HasSuffix(name, ".srs"):
		if n < 8 || head[0] != 'S' || head[1] != 'R' || head[2] != 'S' {
			return fmt.Errorf("invalid .srs magic header (expected SRS)")
		}
	case strings.HasSuffix(name, ".mrs"):
		isZstd := n >= 8 && head[0] == 0x28 && head[1] == 0xB5 && head[2] == 0x2F && head[3] == 0xFD
		isGzip := n >= 8 && head[0] == 0x1F && head[1] == 0x8B
		if !isZstd && !isGzip {
			return fmt.Errorf("invalid .mrs magic header (expected zstd/gzip)")
		}
	case strings.HasSuffix(name, ".metadb"):
		const maxScan = 64 * 1024
		offset := written - maxScan
		if offset < 0 {
			offset = 0
		}
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return fmt.Errorf("seek metadb metadata failed: %w", err)
		}
		tailBuf, _ := io.ReadAll(io.LimitReader(f, maxScan))
		if !bytes.Contains(tailBuf, []byte("\xAB\xCD\xEFMaxMind.com")) {
			return fmt.Errorf("invalid .metadb payload (missing MaxMind metadata marker)")
		}
	case strings.HasSuffix(name, ".dat"):
		// GeoIP.dat / geosite.dat use protobuf wire format (field 1 length-delimited = 0x0A)
		if n < 8 || (head[0]&0x07) != 2 {
			return fmt.Errorf("invalid .dat protobuf header")
		}
	}
	return nil
}

func fetchExpectedSHA256(ctx context.Context, client *http.Client, shaURL string) (string, bool) {
	if client == nil || strings.TrimSpace(shaURL) == "" {
		return "", false
	}
	subCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(subCtx, http.MethodGet, shaURL, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("User-Agent", "CubeX-GeoUpdater/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512))
	if err != nil {
		return "", false
	}
	fields := strings.Fields(string(body))
	if len(fields) == 0 || len(fields[0]) != 64 {
		return "", false
	}
	if _, err := hex.DecodeString(fields[0]); err != nil {
		return "", false
	}
	return strings.ToLower(fields[0]), true
}

func syncRuleAliasFile(srcPath, dstPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	if err := os.MkdirAll(filepath.Dir(dstPath), 0755); err != nil {
		return err
	}
	tmpPath := dstPath + ".alias_tmp"
	dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(dst, src)
	closeErr := dst.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return closeErr
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func verifyPanelReleaseSignature(rawSums []byte, assetName, localFile string) error {
	pubKey, err := updateverify.ResolveEffectivePublicKey()
	if err != nil {
		return err
	}
	entries, err := updateverify.VerifySHA256SUMS(rawSums, pubKey)
	if err != nil {
		return err
	}
	if err := updateverify.VerifyFileDigest(localFile, assetName, entries); err != nil {
		return err
	}
	log.Printf("✓ [Upgrade] Ed25519 签章与 SHA-256 双重校验通过: %s", assetName)
	return nil
}
