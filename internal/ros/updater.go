package ros

import "github.com/zyeyefyass/CubeX/internal/netutil"

// Manager is the RouterOS facade: device runtime operations live on deviceRuntime
// and routing lifecycle operations live on routingModule.
type Manager struct {
	rest    *restTransport
	device  *deviceRuntime
	routing *routingModule
}

// NewManager initialises the RouterOS device runtime and transport facade.
func NewManager(rootDir string) *Manager {
	defaultHost := DetectDefaultGatewayIP()
	d := newDeviceRuntime(rootDir, defaultHost)
	rest := newRESTTransport(d.configSnapshot, nil)
	rest.rememberScheme = d.rememberROSScheme
	d.rest = rest
	d.loadConfig()
	if d.config.Host == "" {
		d.config.Host = defaultHost
	}
	// Launch background worker for periodic non-blocking version checks
	netutil.SafeGo("NewManager_213", func() { d.startAsyncVersionWorker() })
	return &Manager{rest: rest, device: d, routing: newRoutingModule(rest, d)}
}

// SetPrecheckConfigProvider injects the live IR renderer used before online core upgrades.
func (m *Manager) SetPrecheckConfigProvider(fn func(coreKind string) ([]byte, error)) {
	m.device.SetPrecheckConfigProvider(fn)
}

// SetLatestVersionProvidersForTest injects offline target version providers for tests.
func (m *Manager) SetLatestVersionProvidersForTest(mihomoFn, singboxFn func() (string, error)) {
	m.device.SetLatestVersionProvidersForTest(mihomoFn, singboxFn)
}

// SetURLOptimizer sets the URL rewrite hook safely under its dedicated mutex.
func (m *Manager) SetURLOptimizer(fn func(rawURL string) string) {
	m.device.SetURLOptimizer(fn)
}

// SetMixedPortProvider injects a dynamic provider for the active IR mixed proxy port.
func (m *Manager) SetMixedPortProvider(fn func() int) {
	m.device.SetMixedPortProvider(fn)
}

// SetControlPortProvider injects a dynamic provider for the active daemon HTTP listen port.
func (m *Manager) SetControlPortProvider(fn func() int) {
	m.device.SetControlPortProvider(fn)
}

// Close stops background RouterOS manager workers cleanly.
func (m *Manager) Close() {
	m.device.Close()
}

func (m *Manager) GetOverview() map[string]any {
	return m.device.GetOverview()
}

func (m *Manager) UpgradePanel(force bool, restartFn func() error) (string, error) {
	return m.device.UpgradePanel(force, restartFn)
}

func (m *Manager) UpgradeMihomoCore(restartFn func() error) (string, error) {
	return m.device.UpgradeMihomoCore(restartFn)
}

func (m *Manager) UpgradeSingboxCore(restartFn func() error) (string, error) {
	return m.device.UpgradeSingboxCore(restartFn)
}

func (m *Manager) IsConfigured() bool {
	return m.device.IsConfigured()
}

func (m *Manager) IsConnected() bool {
	return m.device.IsConnected()
}

func (m *Manager) IsConnectedCached() bool {
	return m.device.IsConnectedCached()
}

func (m *Manager) GetFullPlatformInfo() (bool, string) {
	return m.device.GetFullPlatformInfo()
}

func (m *Manager) GetConfig() map[string]string {
	return m.device.GetConfig()
}

func (m *Manager) ShouldPreserveHostDHCP() bool {
	return m.device.ShouldPreserveHostDHCP()
}

func (m *Manager) SetPreserveHostDHCP(preserve bool) {
	m.device.SetPreserveHostDHCP(preserve)
}

func (m *Manager) checkROSConnection() (bool, string) {
	return m.device.checkROSConnection()
}

func (m *Manager) applyRoutingLocked(targetIP string) (*ApplyResult, error) {
	return m.routing.applyRoutingLocked(targetIP)
}

func (m *Manager) SaveConfig(v any) error {
	return m.device.SaveConfig(v)
}

func (m *Manager) ReloadConfig() {
	m.device.loadConfig()
}

func (m *Manager) ClearConfig() error {
	return m.device.ClearConfig()
}

func (m *Manager) CheckROSFirmwareUpgradeDetails() (*ROSFirmwareCheckResult, error) {
	return m.device.CheckROSFirmwareUpgradeDetails()
}

func (m *Manager) CheckROSFirmwareUpgrade() (string, error) {
	return m.device.CheckROSFirmwareUpgrade()
}

func (m *Manager) TriggerROSFirmwareUpgrade() error {
	return m.device.TriggerROSFirmwareUpgrade()
}

func (m *Manager) GetLocalMihomoVersion() string {
	return m.device.GetLocalMihomoVersion()
}

func (m *Manager) GetLocalSingboxVersion() string {
	return m.device.GetLocalSingboxVersion()
}

func (m *Manager) GetContainerMemoryCurrent() (float64, error) {
	return m.device.GetContainerMemoryCurrent()
}

func (m *Manager) GetOutboundIP() string {
	return m.device.GetOutboundIP()
}

func (m *Manager) GetGeoDataStatus() *GeoDataStatus {
	return m.device.GetGeoDataStatus()
}

func (m *Manager) CheckGeoDataUpdate() (bool, string, int) {
	return m.device.CheckGeoDataUpdate()
}

func (m *Manager) StartGeoDataUpdateAsync(reloadCoreFn func() error, onComplete func(*GeoUpdateResult, error)) (bool, bool) {
	return m.device.StartGeoDataUpdateAsync(reloadCoreFn, onComplete)
}

func (m *Manager) UpdateGeoData(reloadCoreFn func() error) (*GeoUpdateResult, error) {
	return m.device.UpdateGeoData(reloadCoreFn)
}

func (m *Manager) GetRouterHardwareInfo() (*RouterHardwareInfo, error) {
	return m.device.GetRouterHardwareInfo()
}

func (m *Manager) buildROSURL(apiPath string) (user, pass, reqURL string, err error) {
	return m.device.buildROSURL(apiPath)
}

// Raw RouterOS REST transport facade used by routing and hardware policy code.
func (m *Manager) QueryROS(path string) ([]byte, error) { return m.rest.Get(path, 1024) }
func (m *Manager) PatchROS(path string, body any) error { return m.rest.Patch(path, body) }
func (m *Manager) PutROS(path string, body any) ([]byte, error) {
	return m.rest.Put(path, body)
}
func (m *Manager) DeleteROS(path string) error { return m.rest.Delete(path) }
func (m *Manager) PostROS(path string, body any) ([]byte, error) {
	return m.rest.Post(path, body)
}
func (m *Manager) GetROS(path string) ([]byte, error) { return m.rest.Get(path, 0) }
