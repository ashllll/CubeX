package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func unitProperty(unit, key string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "show", "--value", "-p", key, unit).Output()
	return strings.TrimSpace(string(out)), err
}

func validateHandoffUnit(unit string) error {
	if filepath.Base(unit) != unit || strings.HasPrefix(unit, "-") || !strings.HasSuffix(unit, ".service") ||
		os.Getenv("CUBEX_DISABLE_MBB") != "1" || os.Getenv("NOTIFY_SOCKET") == "" || os.Getenv("INVOCATION_ID") == "" {
		return fmt.Errorf("live handoff requires a supervised single-slot service")
	}
	cg, err := unitProperty(unit, "ControlGroup")
	self, readErr := os.ReadFile("/proc/self/cgroup")
	if err != nil || readErr != nil || cg == "" || strings.TrimSpace(string(self)) != "0::"+cg {
		return fmt.Errorf("handoff service cgroup mismatch")
	}
	if mode, err := unitProperty(unit, "KillMode"); err != nil || mode != "control-group" {
		return fmt.Errorf("handoff requires KillMode=control-group")
	}
	return nil
}

func trustedPath(path string, dir bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0022 != 0 ||
		(dir && !info.IsDir()) || (!dir && !info.Mode().IsRegular()) {
		return fmt.Errorf("unsafe handoff path: %s", path)
	}
	return nil
}

func verifyCandidate(next string) error {
	for _, file := range []string{next, next + ".sha256"} {
		if err := trustedPath(file, false); err != nil {
			return err
		}
	}
	want, err := os.ReadFile(next + ".sha256")
	if err != nil {
		return err
	}
	file, err := os.Open(next)
	if err != nil {
		return err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err = io.Copy(hash, file); err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(string(want)), fmt.Sprintf("%x", hash.Sum(nil))) {
		return fmt.Errorf("candidate SHA-256 mismatch")
	}
	return nil
}

func (s *Server) handoffReady() bool {
	h := s.dataplaneSnapshot.Load()
	return h != nil && h.Healthy && h.CoreAlive && h.ClashAPI && h.TunReady &&
		h.DNSSentinel && h.DNSService && h.FailStreak == 0 && h.SuccessStreak >= 3
}

func (s *Server) enableHandoff(unit, addr string, ln net.Listener, child bool) error {
	dir := filepath.Join("/run", unit+".handoff")
	if err := trustedPath(dir, true); err != nil {
		return err
	}
	tcp, ok := ln.(*net.TCPListener)
	if !ok {
		return fmt.Errorf("handoff requires TCP panel listener")
	}
	socket := filepath.Join(dir, strconv.Itoa(os.Getpid())+".sock")
	control, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	if err := os.Chmod(socket, 0600); err != nil {
		control.Close()
		_ = os.Remove(socket)
		return err
	}
	s.handoffMu.Lock()
	s.handoffListener = control
	s.handoffSocketPath = socket
	s.handoffMu.Unlock()
	runLiveUpgrade := func(r *http.Request, force bool) error {
		if s.standby.Load() || !s.handoffReady() || s.draining.Load() {
			return fmt.Errorf("dataplane not ready for handoff")
		}
		callerConn := panelConnFromRequest(r)
		var excludeReqs int64
		if r != nil {
			excludeReqs = 1
		}
		if !force && s.hasActivePanelClientsExcluding(callerConn, excludeReqs) {
			return fmt.Errorf("active panel session in use, deferring controller handoff")
		}
		if !s.subSyncMu.TryLock() {
			return fmt.Errorf("configuration or subscription update in progress")
		}
		defer s.subSyncMu.Unlock()
		if s.draining.Load() || s.hasPendingConfigReload() {
			return fmt.Errorf("pending configuration reload in progress")
		}
		if !force && s.hasActivePanelClientsExcluding(callerConn, excludeReqs) {
			return fmt.Errorf("active panel session in use, deferring controller handoff")
		}
		return s.engMgr.Handoff(func(pid int, pipes [2]*os.File) error {
			if err := s.transferPanel(unit, addr, tcp, pid, pipes, force, callerConn, excludeReqs); err != nil {
				return err
			}
			s.handedOff.Store(true)
			s.draining.Store(true)
			s.cancelScheduledConfigReload()
			engName := "core"
			if s.engMgr != nil {
				if active := s.engMgr.GetActiveEngine(); active != "" {
					engName = string(active)
				}
			}
			log.Printf("Transferred control of live %s PID %d", engName, pid)
			SafeGo("HandoffExit", func() {
				control.Close()
				// Allow any initiating HTTP upgrade response to flush before stopping listeners,
				// then stop accepting new panel sockets so arrivals go to the promoted MainPID successor.
				time.Sleep(50 * time.Millisecond)
				s.shutdownHTTPServers(1200 * time.Millisecond)
				// The successor owns the core. Normal shutdown would stop it.
				os.Exit(0)
			})
			return nil
		})
	}
	s.liveUpgradeWithReq = runLiveUpgrade
	s.liveUpgrade = func() error {
		return runLiveUpgrade(nil, false)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /reload", func(w http.ResponseWriter, r *http.Request) {
		force := r.URL.Query().Get("force") == "1" || strings.EqualFold(r.URL.Query().Get("force"), "true")
		if err := runLiveUpgrade(nil, force); err != nil {
			log.Printf("Controller handoff rejected: %v", err)
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	api := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second}
	SafeGo("HandoffControlAPI", func() { _ = api.Serve(control) })
	if child {
		unix.CloseOnExec(6)
		f := os.NewFile(6, "handoff-ready")
		if stat, err := f.Stat(); err != nil || stat.Mode()&os.ModeNamedPipe == 0 {
			return fmt.Errorf("invalid readiness pipe")
		}
		defer f.Close()
		for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if s.handoffReady() {
				if _, err := f.Write([]byte{1}); err != nil {
					return err
				}
				// Do not compete for the panel, core logs or timers before promotion.
				promoDeadline := time.Now().Add(60 * time.Second)
				for time.Now().Before(promoDeadline) {
					if id, err := unitProperty(unit, "MainPID"); err == nil && id == strconv.Itoa(os.Getpid()) {
						return nil
					}
					time.Sleep(100 * time.Millisecond)
				}
				return fmt.Errorf("timed out waiting for MainPID promotion")
			}
		}
		return fmt.Errorf("new controller health checks failed")
	}
	return nil
}

func (s *Server) transferPanel(unit, addr string, ln *net.TCPListener, pid int, pipes [2]*os.File, force bool, callerConn net.Conn, excludeReqs int64) error {
	coreExePath := fmt.Sprintf("/proc/%d/exe", pid)
	coreExeBefore, err := os.Stat(coreExePath)
	if err != nil {
		return fmt.Errorf("active core executable unavailable: %w", err)
	}
	lock, err := os.OpenFile("/run/lock/mihomo-maintenance.lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("maintenance in progress: %w", err)
	}
	if err := validateHandoffUnit(unit); err != nil {
		return err
	}
	if id, err := unitProperty(unit, "MainPID"); err != nil || id != strconv.Itoa(os.Getpid()) {
		return fmt.Errorf("not the active service controller")
	}
	bin := filepath.Join(s.workDir, "bin")
	current := filepath.Join(bin, "cubexd")
	next := current + ".next"
	for _, dir := range []string{s.workDir, bin} {
		if err := trustedPath(dir, true); err != nil {
			return err
		}
	}
	if err := verifyCandidate(next); err != nil {
		return err
	}
	if err := trustedPath(current, false); err != nil {
		return err
	}
	active, err := os.Stat("/proc/self/exe")
	onDisk, statErr := os.Stat(current)
	if err != nil || statErr != nil || !os.SameFile(active, onDisk) {
		return fmt.Errorf("running binary changed")
	}
	listener, err := ln.File()
	if err != nil {
		return err
	}
	defer listener.Close()
	rd, wr, err := os.Pipe()
	if err != nil {
		return err
	}
	defer rd.Close()
	cmd := exec.Command(next, "-dir", s.workDir, "-listen", addr, "-handoff")
	cmd.Env = append(os.Environ(),
		"CUBEX_INHERIT_CORE_PID="+strconv.Itoa(pid),
		"CUBEX_INHERIT_MIHOMO_PID="+strconv.Itoa(pid),
	)
	cmd.ExtraFiles = []*os.File{listener, pipes[0], pipes[1], wr}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	err = cmd.Start()
	wr.Close()
	if err != nil {
		return err
	}
	replaced, committed := false, false
	defer func() {
		if !committed {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			_ = os.Remove(filepath.Join("/run", unit+".handoff", strconv.Itoa(cmd.Process.Pid)+".sock"))
			if replaced {
				if err := exchangeBinaries(current, next); err != nil {
					log.Printf("CRITICAL: restore controller binary: %v", err)
				}
			}
		}
	}()
	if err := rd.SetReadDeadline(time.Now().Add(13 * time.Second)); err != nil {
		return err
	}
	var status [1]byte
	if _, err := io.ReadFull(rd, status[:]); err != nil {
		return fmt.Errorf("candidate failed readiness: %w", err)
	}
	if status[0] != 1 || !s.handoffReady() || cmd.Process.Signal(syscall.Signal(0)) != nil || unix.Kill(pid, 0) != nil {
		return fmt.Errorf("candidate or core no longer ready")
	}
	// An exited-but-unreaped child still satisfies Signal(0); verify /proc/<corePID>/exe inode identity.
	coreExeAfter, coreStatErr := os.Stat(coreExePath)
	if coreStatErr != nil || !os.SameFile(coreExeBefore, coreExeAfter) || (s.engMgr != nil && s.engMgr.GetCurrentProcPID() != pid) {
		return fmt.Errorf("core process exited or changed during candidate prewarm")
	}
	if !force && s.hasActivePanelClientsExcluding(callerConn, excludeReqs) {
		return fmt.Errorf("active panel session arrived during prewarm, deferring controller handoff")
	}
	exe, err := os.Stat(fmt.Sprintf("/proc/%d/exe", cmd.Process.Pid))
	staged, statErr := os.Stat(next)
	if err != nil || statErr != nil || !os.SameFile(exe, staged) || verifyCandidate(next) != nil {
		return fmt.Errorf("candidate changed during validation")
	}
	sock, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: os.Getenv("NOTIFY_SOCKET"), Net: "unixgram"})
	if err != nil {
		return err
	}
	defer sock.Close()
	if err := exchangeBinaries(current, next); err != nil {
		return err
	}
	replaced = true
	id := strconv.Itoa(cmd.Process.Pid)
	if _, err := sock.Write([]byte("MAINPID=" + id)); err != nil {
		return err
	}
	// Never kill a possibly promoted controller just because a single status query timed out,
	// but enforce a strict wall-clock deadline and detect premature candidate exit so switchMu
	// and maintenance.lock cannot be held indefinitely.
	deadline := time.Now().Add(15 * time.Second)
	for attempts := 0; ; {
		var ws unix.WaitStatus
		if wpid, wErr := unix.Wait4(cmd.Process.Pid, &ws, unix.WNOHANG, nil); wErr == nil && wpid == cmd.Process.Pid {
			return fmt.Errorf("candidate controller exited before systemd MainPID promotion")
		}
		main, err := unitProperty(unit, "MainPID")
		if err == nil && main == id {
			committed = true
			_ = os.Remove(next + ".sha256")
			// The previous controller binary has been replaced by the new one; remove the old copy.
			_ = os.Remove(next)
			return nil
		}
		if err == nil && main == strconv.Itoa(os.Getpid()) {
			attempts++
			if attempts == 20 {
				return fmt.Errorf("systemd did not acknowledge new controller")
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for systemd MainPID promotion to %s", id)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func exchangeBinaries(a, b string) error {
	return unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_EXCHANGE)
}
