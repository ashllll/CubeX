package main

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

type configApplyRecorder struct {
	steps  []string
	got    *schema.ConfigIR
	err    error
	result any
}

func (r *configApplyRecorder) Persist(ir *schema.ConfigIR) error {
	r.steps = append(r.steps, "persist")
	r.got = ir.Clone()
	return r.err
}
func (r *configApplyRecorder) ApplyUserOverrides(*schema.ConfigIR) {
	r.steps = append(r.steps, "overrides")
}
func (r *configApplyRecorder) SyncStrategyGroups(*schema.ConfigIR) {
	r.steps = append(r.steps, "groups")
}
func (r *configApplyRecorder) InvalidateChangedNodeHealth(*schema.ConfigIR) {
	r.steps = append(r.steps, "health")
}
func (r *configApplyRecorder) SyncKernelFastPath(*schema.ConfigIR) {
	r.steps = append(r.steps, "kernel")
}
func (r *configApplyRecorder) ScheduleDebouncedReload(time.Duration) {
	r.steps = append(r.steps, "debounce")
}
func (r *configApplyRecorder) ReloadActiveEngine() (any, error) {
	r.steps = append(r.steps, "reload")
	return r.result, r.err
}

func TestConfigApplyNormalizesBeforePersistAndReload(t *testing.T) {
	ir := schema.NewDefaultIR()
	ir.Network.TunStack = " GVISOR "
	ir.Profiles[0].QuicBlock = true
	ir.Network.QUICPolicy = "direct"
	recorder := &configApplyRecorder{result: map[string]any{"ok": true}}
	apply := ConfigApply{Persistence: recorder, Engine: recorder}
	result, err := apply.Apply(ir, ConfigApplyReload)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatalf("reload result was not propagated")
	}
	if recorder.got == nil || recorder.got.Network.TunStack != "gvisor" || recorder.got.Network.QUICPolicy != "smart" {
		t.Fatalf("persisted IR was not normalized: %+v", recorder.got.Network)
	}
	if recorder.got.Meta.ActiveEngine != schema.NormalizeEngineType(recorder.got.Meta.ActiveEngine) {
		t.Fatalf("active engine was not normalized: %q", recorder.got.Meta.ActiveEngine)
	}
	if !reflect.DeepEqual(recorder.steps, []string{"overrides", "groups", "health", "persist", "kernel", "reload"}) {
		t.Fatalf("apply order = %v", recorder.steps)
	}
}

func TestConfigApplyStopsAfterPersistenceFailure(t *testing.T) {
	wantErr := errors.New("disk unavailable")
	recorder := &configApplyRecorder{err: wantErr}
	_, err := (ConfigApply{Persistence: recorder, Engine: recorder}).Apply(schema.NewDefaultIR(), ConfigApplyReload)
	if !errors.Is(err, wantErr) {
		t.Fatalf("error = %v, want %v", err, wantErr)
	}
	if _, ok := configValidationMessage(err); ok {
		t.Fatalf("persistence error misclassified as validation error")
	}
	if !reflect.DeepEqual(recorder.steps, []string{"overrides", "groups", "health", "persist"}) {
		t.Fatalf("failed apply continued side effects: %v", recorder.steps)
	}
}

func TestConfigApplyValidationErrorsSkipSideEffects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*schema.ConfigIR)
		want   string
	}{
		{name: "port", mutate: func(ir *schema.ConfigIR) { ir.Network.MixedPort = 70000 }, want: "端口范围填写有误，请检查后重试"},
		{name: "engine", mutate: func(ir *schema.ConfigIR) { ir.Meta.ActiveEngine = "clash" }, want: "内核类型填写有误，仅支持 sing-box 或 Mihomo"},
		{name: "tun", mutate: func(ir *schema.ConfigIR) { ir.Network.TunStack = "tun" }, want: "TUN 协议栈填写有误，仅支持 system、gvisor 或 mixed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ir := schema.NewDefaultIR()
			tc.mutate(ir)
			recorder := &configApplyRecorder{}
			_, err := (ConfigApply{Persistence: recorder, Engine: recorder}).Apply(ir, ConfigApplyReload)
			msg, ok := configValidationMessage(err)
			if !ok || msg != tc.want {
				t.Fatalf("validation error = %v (ok=%v), want %q", err, ok, tc.want)
			}
			if len(recorder.steps) != 0 {
				t.Fatalf("validation failure ran side effects: %v", recorder.steps)
			}
		})
	}
}

func TestConfigApplyReloadErrorPreservesCause(t *testing.T) {
	cause := errors.New("reload failed")
	recorder := &configApplyRecorder{}
	apply := ConfigApply{Persistence: recorder, Engine: &configApplyReloadFailing{configApplyRecorder: recorder, err: cause}}
	_, err := apply.Apply(schema.NewDefaultIR(), ConfigApplyReload)
	if got := configApplyReloadCause(err); got != cause {
		t.Fatalf("reload cause = %v, want %v", got, cause)
	}
	if _, ok := configValidationMessage(err); ok {
		t.Fatalf("reload error misclassified as validation error")
	}
}

type configApplyReloadFailing struct {
	*configApplyRecorder
	err error
}

func (r *configApplyReloadFailing) ReloadActiveEngine() (any, error) {
	r.steps = append(r.steps, "reload")
	return nil, r.err
}

func TestConfigApplySchedulesDebouncedReload(t *testing.T) {
	recorder := &configApplyRecorder{}
	_, err := (ConfigApply{Persistence: recorder, Engine: recorder, Debounce: 50 * time.Millisecond}).Apply(schema.NewDefaultIR(), ConfigApplyDebouncedReload)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(recorder.steps, []string{"overrides", "groups", "health", "persist", "debounce"}) {
		t.Fatalf("debounced apply steps = %v", recorder.steps)
	}
}
