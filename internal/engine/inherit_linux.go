package engine

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/netutil"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"golang.org/x/sys/unix"
)

func inheritedEngineSupported(eng schema.EngineType) bool {
	return eng == schema.EngineMihomo || eng == schema.EngineSingbox
}

func inheritedBinaryName(eng schema.EngineType) string {
	if schema.NormalizeEngineType(eng) == schema.EngineSingbox {
		return "sing-box"
	}
	return "mihomo"
}

func inheritedBinaryPath(dir string, eng schema.EngineType) string {
	name := inheritedBinaryName(eng)
	env := "CUBEX_MIHOMO_BIN"
	if schema.NormalizeEngineType(eng) == schema.EngineSingbox {
		env = "CUBEX_SINGBOX_BIN"
	}
	if p := strings.TrimSpace(os.Getenv(env)); p != "" {
		return p
	}
	if resolved, err := ResolveCoreBinaryPath(dir, name); err == nil && resolved != "" {
		return resolved
	}
	return filepath.Join(dir, "bin", name)
}

// InheritCore attaches to an existing Mihomo or sing-box core without rendering or
// reloading its configuration. The supervisor passes the read ends of the core's
// stdout and stderr as descriptors 4 and 5.
func InheritCore(dir string, pid int) (*Manager, error) {
	data, err := os.ReadFile(filepath.Join(config.ResolveStorageLayout(dir).DataDir, "config.ir.json"))
	if err != nil {
		return nil, err
	}
	var ir schema.ConfigIR
	if err := json.Unmarshal(data, &ir); err != nil {
		return nil, err
	}
	eng := schema.NormalizeEngineType(ir.Meta.ActiveEngine)
	if !inheritedEngineSupported(eng) || pid <= 1 {
		return nil, fmt.Errorf("handoff requires a live Mihomo or sing-box configuration")
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if fd >= 0 {
			unix.Close(fd)
		}
	}()
	root := fmt.Sprintf("/proc/%d", pid)
	binary := inheritedBinaryPath(dir, eng)
	want, err := os.Stat(binary)
	if err != nil {
		return nil, err
	}
	actual, err := os.Stat(root + "/exe")
	group, groupErr := unix.Getpgid(pid)
	if err != nil || groupErr != nil || group != pid || !os.SameFile(actual, want) {
		return nil, fmt.Errorf("unexpected %s executable or process group", inheritedBinaryName(eng))
	}
	// Validate descriptors 4 and 5 via raw fstat/fcntl before wrapping with os.NewFile
	// so validation failures never attach Go finalizers that close caller FDs.
	for i := 0; i < 2; i++ {
		pipeFD := 4 + i
		var readerStat, writerStat unix.Stat_t
		flags, ferr := unix.FcntlInt(uintptr(pipeFD), unix.F_GETFL, 0)
		rerr := unix.Fstat(pipeFD, &readerStat)
		werr := unix.Stat(fmt.Sprintf("%s/fd/%d", root, i+1), &writerStat)
		mode := readerStat.Mode & unix.S_IFMT
		validType := mode == unix.S_IFIFO || mode == unix.S_IFSOCK
		validAccess := (mode == unix.S_IFIFO && flags&unix.O_ACCMODE == unix.O_RDONLY) ||
			(mode == unix.S_IFSOCK && flags&unix.O_ACCMODE != unix.O_WRONLY)
		if ferr != nil || rerr != nil || werr != nil || !validType || !validAccess ||
			readerStat.Dev != writerStat.Dev || readerStat.Ino != writerStat.Ino {
			return nil, fmt.Errorf("wrong core log pipe %d", i+1)
		}
	}
	unix.CloseOnExec(4)
	unix.CloseOnExec(5)
	pipes := [2]*os.File{os.NewFile(4, "stdout"), os.NewFile(5, "stderr")}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return nil, err
	}
	ir.Meta.ActiveEngine = eng
	m := newManagerWithIR(dir, &ir, ir.Clone())
	m.activeEngine = eng
	m.mu.Lock()
	defer m.mu.Unlock()
	done := make(chan struct{})
	m.setCurrentProc(proc)
	m.recordActiveBinaryIdentity(binary)
	m.procDone = done
	m.logPipes = pipes
	if !m.probeCoreHealth(eng, time.Second) || proc.Signal(unix.Signal(0)) != nil {
		close(m.stopCh)
		return nil, fmt.Errorf("inherited core is not ready")
	}
	// A pidfd reports exit even if this controller is not the parent.
	watch := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	fd = -1
	netutil.SafeGo("InheritedCore", func() {
		defer unix.Close(int(watch[0].Fd))
		defer close(done)
		for {
			if _, err := unix.Poll(watch, -1); err != unix.EINTR {
				return
			}
		}
	})
	m.coreReady.Store(true)
	m.publishRuntimeIRLocked(m.ir, eng)
	m.clearLastCoreError()
	m.setLifecycleState(LifecycleRunning, "接管运行中的 "+inheritedBinaryName(eng))
	return m, nil
}

// InheritMihomo is kept for callers/tests that only expect Mihomo handoff.
func InheritMihomo(dir string, pid int) (*Manager, error) {
	return InheritCore(dir, pid)
}

// ActivateInherited starts consumers only after the supervisor gives us ownership.
func (m *Manager) ActivateInherited() {
	m.startMonitoring()
	m.mu.RLock()
	eng := m.activeEngine
	pid := int(m.corePID.Load())
	m.mu.RUnlock()
	for i, pipe := range m.logPipes {
		netutil.SafeGo("InheritedLog", func() {
			defer pipe.Close()
			m.streamLogPipeWithDiag(eng, []string{"stdout", "stderr"}[i], pipe, nil, pid)
			// Keep the core writable even after a log line exceeds the scanner limit.
			_, _ = io.Copy(io.Discard, pipe)
		})
	}
}

// Probe measurements are persisted without reloading the core. Compare copies
// so normalization never mutates the live snapshot or its pending replacement.
func sameHandoffConfig(live, saved *schema.ConfigIR) bool {
	if live == nil || saved == nil {
		return live == saved
	}
	a, b := live.Clone(), saved.Clone()
	b.UpdatedAt = a.UpdatedAt
	if len(a.Proxies) != len(b.Proxies) {
		return false
	}
	for i := range b.Proxies {
		p, q := &a.Proxies[i], &b.Proxies[i]
		q.Delay, q.DelayStatus, q.DelayText = p.Delay, p.DelayStatus, p.DelayText
	}
	return reflect.DeepEqual(a, b)
}

// Handoff serializes a control-plane upgrade with engine replacements and shutdown.
// Success transfers ownership permanently. The outgoing controller must then exit.
func (m *Manager) Handoff(transfer func(int, [2]*os.File) error) error {
	if !m.switchMu.TryLock() {
		return fmt.Errorf("engine switch or handoff in progress")
	}
	m.mu.RLock()
	// The child reconstructs the live snapshot from disk. A pending save is not a successful reload.
	if !sameHandoffConfig(m.runtimeIR, m.ir) {
		m.mu.RUnlock()
		m.switchMu.Unlock()
		return fmt.Errorf("unapplied configuration pending; reload before handoff")
	}
	proc, done, pipes := m.currentProc, m.procDone, m.logPipes
	ready := !m.stopping && inheritedEngineSupported(m.activeEngine) && m.coreReady.Load()
	m.mu.RUnlock()
	if !ready || proc == nil || done == nil || pipes[0] == nil || pipes[1] == nil || proc.Signal(unix.Signal(0)) != nil {
		m.switchMu.Unlock()
		return fmt.Errorf("live core and log pipes required")
	}
	select {
	case <-done:
		m.switchMu.Unlock()
		return fmt.Errorf("Mihomo has exited")
	default:
	}
	if err := transfer(proc.Pid, pipes); err != nil {
		m.switchMu.Unlock()
		return err
	}
	return nil
}
