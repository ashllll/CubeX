//go:build linux

package engine

import (
	"os"
	"os/exec"
	"syscall"
)

// In managed handoffs systemd owns the service cgroup across controller generations.
func configureSysProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if os.Getenv("CUBEX_HANDOFF_UNIT") != "" && os.Getenv("INVOCATION_ID") != "" &&
		os.Getenv("NOTIFY_SOCKET") != "" && os.Getenv("CUBEX_DISABLE_MBB") == "1" {
		cmd.SysProcAttr.Pdeathsig = 0
	}
}

// signalProcessGroup 向整个子进程组发送信号（负 PID）
func signalProcessGroup(pid int, sig syscall.Signal) error {
	if pid <= 0 {
		return nil
	}
	err := syscall.Kill(-pid, sig)
	if err == syscall.ESRCH {
		return nil // 进程组已不存在，视为成功（幂等）
	}
	return err
}
