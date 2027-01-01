package ros

import (
	"context"
	"sync"
)

// routingREST is the narrow transport seam required by the RouterOS routing module.
type routingREST interface {
	Get(path string, errorLimit int64) ([]byte, error)
	Put(path string, body any) ([]byte, error)
	Patch(path string, body any) error
	Delete(path string) error
	Post(path string, body any) ([]byte, error)
}

// routingDevice is the narrow device-information seam used by routing decisions.
type routingDevice interface {
	checkROSConnection() (bool, string)
	configSnapshot() ROSConfig
	GetConfig() map[string]string
	GetOutboundIP() string
	IsConfigured() bool
}

// routingModule owns RouterOS inspect/apply/cleanup/failover lifecycle and talks
// to RouterOS only through routingREST.
type routingModule struct {
	mu     sync.Mutex
	rest   routingREST
	device routingDevice
}

func newRoutingModule(rest routingREST, device routingDevice) *routingModule {
	return &routingModule{rest: rest, device: device}
}

// routingContextREST is an optional context-aware extension implemented by restTransport.
type routingContextREST interface {
	GetContext(ctx context.Context, path string, errorLimit int64) ([]byte, error)
	DeleteContext(ctx context.Context, path string) error
}

func (m *routingModule) QueryROS(path string) ([]byte, error) { return m.rest.Get(path, 1024) }
func (m *routingModule) QueryROSContext(ctx context.Context, path string) ([]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if cr, ok := m.rest.(routingContextREST); ok {
			return cr.GetContext(ctx, path, 1024)
		}
	}
	return m.rest.Get(path, 1024)
}
func (m *routingModule) PutROS(path string, body any) ([]byte, error) {
	return m.rest.Put(path, body)
}
func (m *routingModule) PatchROS(path string, body any) error { return m.rest.Patch(path, body) }
func (m *routingModule) DeleteROS(path string) error          { return m.rest.Delete(path) }
func (m *routingModule) DeleteROSContext(ctx context.Context, path string) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		if cr, ok := m.rest.(routingContextREST); ok {
			return cr.DeleteContext(ctx, path)
		}
	}
	return m.rest.Delete(path)
}
func (m *routingModule) PostROS(path string, body any) ([]byte, error) {
	return m.rest.Post(path, body)
}
func (m *routingModule) GetROS(path string) ([]byte, error) { return m.rest.Get(path, 0) }

func (m *routingModule) ShouldPreserveHostDHCP() bool {
	return m.device.configSnapshot().PreserveHostDHCP
}

func (m *routingModule) controlPort() int {
	if p, ok := m.device.(interface{ resolveControlPort() int }); ok {
		if cp := p.resolveControlPort(); cp > 0 && cp <= 65535 {
			return cp
		}
	}
	return 2026
}

func (m *routingModule) GetConfig() map[string]string { return m.device.GetConfig() }
func (m *routingModule) GetOutboundIP() string        { return m.device.GetOutboundIP() }
func (m *routingModule) IsConfigured() bool           { return m.device.IsConfigured() }

// Routing facade methods on Manager delegate to routingModule.

func (m *Manager) InspectRouting() (*InspectionReport, error) {
	return m.routing.InspectRouting()
}

func (m *Manager) ApplyRouting(targetIP string) (*ApplyResult, error) {
	return m.routing.ApplyRouting(targetIP)
}

func (m *Manager) CleanRoutingRules() (*ApplyResult, error) {
	return m.routing.CleanRoutingRules()
}

func (m *Manager) RemoveBypass(targetIP, backupDNS string) ([]string, error) {
	return m.routing.RemoveBypass(targetIP, backupDNS)
}

func (m *Manager) PurgeConflictingFakeIPRoutes(targetIP string) int {
	return m.routing.PurgeConflictingFakeIPRoutes(targetIP)
}

func (m *Manager) PurgeStaleFakeIPConnections() int {
	return m.routing.PurgeStaleFakeIPConnections()
}

func (m *Manager) PurgeFakeIPConnectionsByPrefixes(prefixes ...string) int {
	return m.routing.PurgeFakeIPConnectionsByPrefixes(prefixes...)
}

func (m *Manager) PurgeFakeIPConnectionsByCIDRsContext(
	ctx context.Context,
	includeCIDRs []string,
	excludeCIDRs []string,
	shouldContinue func() bool,
) int {
	return m.routing.PurgeFakeIPConnectionsByCIDRsContext(ctx, includeCIDRs, excludeCIDRs, shouldContinue)
}

func (m *Manager) CleanAndReapplyRouting(targetIP string) (*ApplyResult, error) {
	return m.routing.CleanAndReapplyRouting(targetIP)
}

func (m *Manager) GenerateWinBoxScript(targetIP string) string {
	return m.routing.GenerateWinBoxScript(targetIP)
}

func (m *Manager) CleanWinBoxScript() string {
	return m.routing.CleanWinBoxScript()
}

func (m *Manager) SetupIPv6DualStack(targetIP string) (*ApplyResult, error) {
	return m.routing.SetupIPv6DualStack(targetIP)
}

func (m *Manager) SetContainerRegistryURL(mirrorURL string) error {
	return m.routing.SetContainerRegistryURL(mirrorURL)
}

func (m *Manager) GetContainerRegistryURL() (string, error) {
	return m.routing.GetContainerRegistryURL()
}

func (m *Manager) TriggerPreShutdownFailover() error {
	return m.routing.TriggerPreShutdownFailover()
}

func (m *Manager) RestoreRulesAfterBoot() error {
	return m.routing.RestoreRulesAfterBoot()
}

func (m *Manager) EnsureFakeIPRoute(targetIP string) bool {
	return m.routing.EnsureFakeIPRoute(targetIP)
}

func (m *Manager) AdaptHostMemoryWatermark() {
	m.routing.AdaptHostMemoryWatermark()
}

func (m *Manager) EnsureBridgeDAIProtection(targetIP string) (bool, string) {
	return m.routing.EnsureBridgeDAIProtection(targetIP)
}

func (m *Manager) GracefulDrain(ctx context.Context, maintenance bool) error {
	return m.routing.GracefulDrain(ctx, maintenance)
}

func (m *Manager) NotifyEngineReady(ctx context.Context) error {
	return m.routing.NotifyEngineReady(ctx)
}
