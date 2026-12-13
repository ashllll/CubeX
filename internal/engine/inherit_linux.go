package engine

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/zyeyefyass/CubeX/internal/config"
	"github.com/zyeyefyass/CubeX/internal/netutil"
	"github.com/zyeyefyass/CubeX/internal/schema"
	"golang.org/x/sys/unix"
)

// InheritMihomo attaches to an existing core without rendering or reloading its configuration.
// The supervisor passes the read ends of the core's stdout and stderr as descriptors 4 and 5.
func InheritMihomo(dir string, pid int) (*Manager, error) {
	data, err := os.ReadFile(filepath.Join(config.ResolveStorageLayout(dir).DataDir, "config.ir.json"))
	if err != nil {
		return nil, err
	}
	var ir schema.ConfigIR
	if err := json.Unmarshal(data, &ir); err != nil {
		return nil, err
	}
	if ir.Meta.ActiveEngine != schema.EngineMihomo || pid <= 1 {
		return nil, fmt.Errorf("handoff requires a live Mihomo configuration")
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
	binary := os.Getenv("CUBEX_MIHOMO_BIN")
	if binary == "" {
		binary = filepath.Join(dir, "bin", "mihomo")
	}
	want, err := os.Stat(binary)
	if err != nil {
		return nil, err
	}
	actual, err := os.Stat(root + "/exe")
	group, groupErr := unix.Getpgid(pid)
	if err != nil || groupErr != nil || group != pid || !os.SameFile(actual, want) {
		return nil, fmt.Errorf("unexpected Mihomo executable or process group")
	}
	pipes := [2]*os.File{os.NewFile(4, "stdout"), os.NewFile(5, "stderr")}
	for i, pipe := range pipes {
		unix.CloseOnExec(4 + i)
		flags, ferr := unix.FcntlInt(uintptr(4+i), unix.F_GETFL, 0)
		reader, rerr := pipe.Stat()
		writer, werr := os.Stat(fmt.Sprintf("%s/fd/%d", root, i+1))
		if ferr != nil || flags&unix.O_ACCMODE != unix.O_RDONLY || rerr != nil || werr != nil ||
			reader.Mode()&os.ModeNamedPipe == 0 || !os.SameFile(reader, writer) {
			return nil, fmt.Errorf("wrong Mihomo log pipe %d", i+1)
		}
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return nil, err
	}
	m := newManagerWithIR(dir, &ir, ir.Clone())
	m.mu.Lock()
	defer m.mu.Unlock()
	done := make(chan struct{})
	m.currentProc, m.procDone = proc, done
	m.logPipes = pipes
	if !m.probeCoreHealth(schema.EngineMihomo, time.Second) || proc.Signal(unix.Signal(0)) != nil {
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
	m.setLifecycleState(LifecycleRunning, "接管运行中的 Mihomo")
	return m, nil
}

// ActivateInherited starts consumers only after the supervisor gives us ownership.
func (m *Manager) ActivateInherited() {
	m.startMonitoring()
	for i, pipe := range m.logPipes {
		netutil.SafeGo("InheritedLog", func() {
			defer pipe.Close()
			m.streamLogPipe(schema.EngineMihomo, []string{"stdout", "stderr"}[i], pipe)
			// Keep the core writable even after a log line exceeds the scanner limit.
			_, _ = io.Copy(io.Discard, pipe)
		})
	}
}

// Handoff serializes a control-plane upgrade with engine replacements and shutdown.
// Success transfers ownership permanently. The outgoing controller must then exit.
func (m *Manager) Handoff(transfer func(int, [2]*os.File) error) error {
	if !m.switchMu.TryLock() {
		return fmt.Errorf("engine switch or handoff in progress")
	}
	m.mu.RLock()
	proc, done, pipes := m.currentProc, m.procDone, m.logPipes
	ready := !m.stopping && m.activeEngine == schema.EngineMihomo && m.coreReady.Load()
	m.mu.RUnlock()
	if !ready || proc == nil || done == nil || pipes[0] == nil || pipes[1] == nil || proc.Signal(unix.Signal(0)) != nil {
		m.switchMu.Unlock()
		return fmt.Errorf("live Mihomo and log pipes required")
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
