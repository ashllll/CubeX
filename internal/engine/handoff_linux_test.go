package engine

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"github.com/zyeyefyass/CubeX/internal/schema"
)

func TestHandoffParentDeathSignal(t *testing.T) {
	t.Setenv("CUBEX_HANDOFF_UNIT", "cubex.service")
	t.Setenv("INVOCATION_ID", "test")
	t.Setenv("NOTIFY_SOCKET", "/run/systemd/notify")
	t.Setenv("CUBEX_DISABLE_MBB", "1")
	for _, k := range []string{"", "CUBEX_HANDOFF_UNIT", "INVOCATION_ID", "NOTIFY_SOCKET", "CUBEX_DISABLE_MBB"} {
		t.Run("missing_"+k, func(t *testing.T) {
			want := syscall.Signal(0)
			if k != "" {
				t.Setenv(k, "")
				want = syscall.SIGKILL
			}
			cmd := exec.Command("mihomo")
			configureSysProcAttr(cmd)
			if !cmd.SysProcAttr.Setpgid || cmd.SysProcAttr.Pdeathsig != want {
				t.Fatal("unsafe core process policy")
			}
		})
	}
}

func TestHandoffFailureReleasesSwitchLock(t *testing.T) {
	proc, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	defer proc.Release()
	m := &Manager{activeEngine: schema.EngineMihomo, currentProc: proc, procDone: make(chan struct{}), logPipes: [2]*os.File{os.Stdin, os.Stdin}}
	m.coreReady.Store(true)
	failed := errors.New("rejected")
	calls := 0
	fn := func(pid int, pipes [2]*os.File) error {
		if pid != proc.Pid || pipes != m.logPipes || m.switchMu.TryLock() {
			t.Fatal("handoff not exclusive")
		}
		calls++
		return failed
	}
	for i := 0; i < 2; i++ {
		if !errors.Is(m.Handoff(fn), failed) {
			t.Fatal("failed handoff blocked retry")
		}
	}
	close(m.procDone)
	if m.Handoff(fn) == nil || calls != 2 {
		t.Fatal("accepted a dead core")
	}
}
