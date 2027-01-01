package main

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

type ConfigApplyPersistence interface {
	Persist(*schema.ConfigIR) error
}

type ConfigValidationError struct{ Message string }

func (e *ConfigValidationError) Error() string { return e.Message }

type ConfigApplyReloadError struct{ Err error }

func (e *ConfigApplyReloadError) Error() string { return e.Err.Error() }

func (e *ConfigApplyReloadError) Unwrap() error { return e.Err }

func configApplyReloadCause(err error) error {
	var reloadErr *ConfigApplyReloadError
	if errors.As(err, &reloadErr) {
		return reloadErr.Err
	}
	return nil
}

func configValidationMessage(err error) (string, bool) {
	var validationErr *ConfigValidationError
	if errors.As(err, &validationErr) {
		return validationErr.Message, true
	}
	return "", false
}

type configApplyIRWriter interface {
	UpdateIRWithErr(*schema.ConfigIR) error
}

type configApplyPersistence struct{ writer configApplyIRWriter }

func (p configApplyPersistence) Persist(ir *schema.ConfigIR) error {
	return p.writer.UpdateIRWithErr(ir)
}

type serverConfigApplyEngine struct {
	server *Server
	target schema.EngineType
}

func (e *serverConfigApplyEngine) ApplyUserOverrides(ir *schema.ConfigIR) {
	if ir == nil || e.server == nil || e.server.userOverrideMgr == nil {
		return
	}
	// UserOverrideManager is the single source of truth: copy manager -> IR so stale
	// IR snapshots from concurrent handlers or legacy PUT clients can never silently wipe
	// force_group_rules or domain overrides. Dedicated override endpoints update the manager
	// first under s.subSyncMu.
	cleaned := e.server.userOverrideMgr.GetSpec()
	hasAny := len(cleaned.ForceDirectDomains) > 0 || len(cleaned.ForceProxyDomains) > 0 ||
		len(cleaned.ForceRejectDomains) > 0 || len(cleaned.ForceGroupRules) > 0
	if !hasAny && ir.UserOverrides == nil {
		return
	}
	if ir.UserOverrides == nil {
		ir.UserOverrides = &schema.UserOverrideRules{}
	}
	ir.UserOverrides.ForceDirectDomains = cleaned.ForceDirectDomains
	ir.UserOverrides.ForceProxyDomains = cleaned.ForceProxyDomains
	ir.UserOverrides.ForceRejectDomains = cleaned.ForceRejectDomains
	ir.UserOverrides.ForceGroupRules = cleaned.ForceGroupRules
}
func (e *serverConfigApplyEngine) SyncStrategyGroups(ir *schema.ConfigIR) {
	schema.SyncAllStrategyGroups(ir)
}
func (e *serverConfigApplyEngine) InvalidateChangedNodeHealth(ir *schema.ConfigIR) {
	e.server.invalidateChangedNodeHealth(ir)
}
func (e *serverConfigApplyEngine) SyncKernelFastPath(ir *schema.ConfigIR) {
	e.server.syncKernelFastPath(ir)
}
func (e *serverConfigApplyEngine) ScheduleDebouncedReload(delay time.Duration) {
	e.server.scheduleConfigReload(delay)
}
func (e *serverConfigApplyEngine) ReloadActiveEngine() (any, error) {
	target := e.target
	if target == "" {
		target = e.server.engMgr.GetActiveEngine()
	}
	res, _, err := e.server.switchEngine(target)
	return res, err
}

func (s *Server) applyConfigIR(ir *schema.ConfigIR) error {
	_, err := s.applyConfigIRMode(ir, ConfigApplyPersistOnly, 0)
	return err
}

func (s *Server) applyConfigIRReload(ir *schema.ConfigIR) (any, error) {
	return s.applyConfigIRMode(ir, ConfigApplyReload, 0)
}

func (s *Server) applyConfigIRDebounced(ir *schema.ConfigIR, delay time.Duration) error {
	_, err := s.applyConfigIRMode(ir, ConfigApplyDebouncedReload, delay)
	return err
}

var errControllerDraining = errors.New("controller is draining")

// acquireConfigWriteLock acquires s.subSyncMu and immediately rejects late writes if the controller
// entered draining (e.g., completed live handoff) while the caller was queued on the mutex.
func (s *Server) acquireConfigWriteLock() error {
	if s == nil {
		return fmt.Errorf("server not initialized")
	}
	s.subSyncMu.Lock() // delivery-gate: allow=CUBEX_UNGUARDED_SUBSYNCMU_LOCK
	if s.draining.Load() {
		s.subSyncMu.Unlock()
		return errControllerDraining
	}
	return nil
}

func (s *Server) applyConfigIRMode(ir *schema.ConfigIR, mode ConfigApplyMode, delay time.Duration) (any, error) {
	if s == nil || s.engMgr == nil {
		return nil, fmt.Errorf("engine manager not initialized")
	}
	if s.draining.Load() {
		return nil, errControllerDraining
	}
	engine := &serverConfigApplyEngine{server: s}
	return (ConfigApply{Persistence: configApplyPersistence{writer: s.engMgr}, Engine: engine, Debounce: delay}).Apply(ir, mode)
}

// mutateIR serializes read-modify-write IR updates under s.subSyncMu to prevent lost updates.
func (s *Server) mutateIR(mode ConfigApplyMode, delay time.Duration, mutate func(ir *schema.ConfigIR) error) (*schema.ConfigIR, any, error) {
	if s == nil || s.engMgr == nil {
		return nil, nil, fmt.Errorf("engine manager not initialized")
	}
	if err := s.acquireConfigWriteLock(); err != nil {
		return nil, nil, err
	}
	defer s.subSyncMu.Unlock()
	ir := s.engMgr.GetIR()
	if ir == nil {
		return nil, nil, fmt.Errorf("IR not initialized")
	}
	if err := mutate(ir); err != nil {
		return nil, nil, err
	}
	res, err := s.applyConfigIRMode(ir, mode, delay)
	return ir, res, err
}

func (s *Server) reloadActiveEngine() (any, error) {
	return s.reloadEngineTarget("")
}

func (s *Server) reloadEngineTarget(target schema.EngineType) (any, error) {
	if s == nil || s.engMgr == nil {
		return nil, fmt.Errorf("engine manager not initialized")
	}
	return (ConfigApply{Engine: &serverConfigApplyEngine{server: s, target: target}}).Reload()
}

type ConfigApplyEngine interface {
	ApplyUserOverrides(*schema.ConfigIR)
	SyncStrategyGroups(*schema.ConfigIR)
	InvalidateChangedNodeHealth(*schema.ConfigIR)
	SyncKernelFastPath(*schema.ConfigIR)
	ScheduleDebouncedReload(time.Duration)
	ReloadActiveEngine() (any, error)
}

type ConfigApplyMode uint8

const (
	ConfigApplyPersistOnly ConfigApplyMode = iota
	ConfigApplyReload
	ConfigApplyDebouncedReload
)

// ConfigApply owns validation, normalization and ordered effects for desired IR writes.
type ConfigApply struct {
	Persistence ConfigApplyPersistence
	Engine      ConfigApplyEngine
	Debounce    time.Duration
}

func (a ConfigApply) Reload() (any, error) {
	if a.Engine == nil {
		return nil, fmt.Errorf("configuration apply adapters are not initialized")
	}
	result, err := a.Engine.ReloadActiveEngine()
	if err != nil {
		return result, &ConfigApplyReloadError{Err: err}
	}
	return result, nil
}

// ValidateConfigIR validates ports, engine type, and TUN stack without mutating managers or disk.
func ValidateConfigIR(ir *schema.ConfigIR) error {
	if ir == nil {
		return fmt.Errorf("cannot update engine with nil ConfigIR")
	}
	if ir.Network.MixedPort < 1 || ir.Network.MixedPort > 65535 ||
		ir.Network.DNSPort < 1 || ir.Network.DNSPort > 65535 ||
		ir.Network.ClashAPIPort < 1 || ir.Network.ClashAPIPort > 65535 {
		return &ConfigValidationError{Message: "端口范围填写有误，请检查后重试"}
	}
	ir.Meta.ActiveEngine = schema.NormalizeEngineType(ir.Meta.ActiveEngine)
	if ir.Meta.ActiveEngine != "" && ir.Meta.ActiveEngine != schema.EngineMihomo && ir.Meta.ActiveEngine != schema.EngineSingbox {
		return &ConfigValidationError{Message: "内核类型填写有误，仅支持 sing-box 或 Mihomo"}
	}
	tunStack := strings.ToLower(strings.TrimSpace(ir.Network.TunStack))
	if tunStack == "" {
		tunStack = "mixed"
	}
	switch tunStack {
	case "system", "gvisor", "mixed":
	default:
		return &ConfigValidationError{Message: "TUN 协议栈填写有误，仅支持 system、gvisor 或 mixed"}
	}
	ir.Network.TunStack = tunStack
	return nil
}

func (a ConfigApply) Apply(ir *schema.ConfigIR, mode ConfigApplyMode) (any, error) {
	if ir == nil {
		return nil, fmt.Errorf("cannot update engine with nil ConfigIR")
	}
	if a.Persistence == nil || a.Engine == nil {
		return nil, fmt.Errorf("configuration apply adapters are not initialized")
	}
	if err := ValidateConfigIR(ir); err != nil {
		return nil, err
	}
	ir.ApplyQUICPolicyFromActiveProfile()
	if ir.UpdatedAt.IsZero() {
		ir.UpdatedAt = time.Now()
	}
	a.Engine.ApplyUserOverrides(ir)
	a.Engine.SyncStrategyGroups(ir)
	a.Engine.InvalidateChangedNodeHealth(ir)
	if err := a.Persistence.Persist(ir); err != nil {
		return nil, err
	}
	switch mode {
	case ConfigApplyPersistOnly:
		a.Engine.SyncKernelFastPath(ir)
	case ConfigApplyReload:
		a.Engine.SyncKernelFastPath(ir)
		return a.Reload()
	case ConfigApplyDebouncedReload:
		a.Engine.ScheduleDebouncedReload(a.Debounce)
	default:
		return nil, fmt.Errorf("unknown configuration apply mode")
	}
	return nil, nil
}
