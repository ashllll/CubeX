package main

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/zyeyefyass/CubeX/internal/compiler"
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
	if ir == nil || ir.UserOverrides == nil || e.server.userOverrideMgr == nil {
		return
	}
	_ = e.server.userOverrideMgr.UpdateSpec(compiler.UserOverrideSpec{
		ForceDirectDomains: ir.UserOverrides.ForceDirectDomains,
		ForceProxyDomains:  ir.UserOverrides.ForceProxyDomains,
		ForceRejectDomains: ir.UserOverrides.ForceRejectDomains,
		ForceGroupRules:    ir.UserOverrides.ForceGroupRules,
	})
	cleaned := e.server.userOverrideMgr.GetSpec()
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
	return e.server.engMgr.SwitchEngine(target)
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

func (s *Server) applyConfigIRMode(ir *schema.ConfigIR, mode ConfigApplyMode, delay time.Duration) (any, error) {
	if s == nil || s.engMgr == nil {
		return nil, fmt.Errorf("engine manager not initialized")
	}
	engine := &serverConfigApplyEngine{server: s}
	return (ConfigApply{Persistence: configApplyPersistence{writer: s.engMgr}, Engine: engine, Debounce: delay}).Apply(ir, mode)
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

func (a ConfigApply) Apply(ir *schema.ConfigIR, mode ConfigApplyMode) (any, error) {
	if ir == nil {
		return nil, fmt.Errorf("cannot update engine with nil ConfigIR")
	}
	if a.Persistence == nil || a.Engine == nil {
		return nil, fmt.Errorf("configuration apply adapters are not initialized")
	}
	if ir.Network.MixedPort < 1 || ir.Network.MixedPort > 65535 ||
		ir.Network.DNSPort < 1 || ir.Network.DNSPort > 65535 ||
		ir.Network.ClashAPIPort < 1 || ir.Network.ClashAPIPort > 65535 {
		return nil, &ConfigValidationError{Message: "端口范围填写有误，请检查后重试"}
	}
	ir.Meta.ActiveEngine = schema.NormalizeEngineType(ir.Meta.ActiveEngine)
	if ir.Meta.ActiveEngine != "" && ir.Meta.ActiveEngine != schema.EngineMihomo && ir.Meta.ActiveEngine != schema.EngineSingbox {
		return nil, &ConfigValidationError{Message: "内核类型填写有误，仅支持 sing-box 或 Mihomo"}
	}
	tunStack := strings.ToLower(strings.TrimSpace(ir.Network.TunStack))
	if tunStack == "" {
		tunStack = "mixed"
	}
	switch tunStack {
	case "system", "gvisor", "mixed":
	default:
		return nil, &ConfigValidationError{Message: "TUN 协议栈填写有误，仅支持 system、gvisor 或 mixed"}
	}
	ir.Network.TunStack = tunStack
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
