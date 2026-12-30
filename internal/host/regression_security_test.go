package host

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateDockerRegistryMirrorURL(t *testing.T) {
	for _, ok := range []string{
		"http://mirror.example.com",
		"https://mirror.example.com/v2",
		"http://198.51.100.10:5000",
	} {
		if err := validateDockerRegistryMirrorURL(ok); err != nil {
			t.Fatalf("expected %q valid, got %v", ok, err)
		}
	}
	bad := []string{
		"",
		"ftp://mirror.example.com",
		"https://user:pass@mirror.example.com",
		"https://",
		"http://mirror.example.com/'inject",
		"http://mirror.example.com/\"inject",
		"http://mirror.example.com/\\inject",
		"http://mirror.example.com/`id`",
		"http://mirror.example.com/$HOME",
		"http://mirror.example.com/a b",
		"http://mirror.example.com/a\nb",
		"http://mirror.example.com/a\x00b",
	}
	for _, u := range bad {
		if err := validateDockerRegistryMirrorURL(u); err == nil {
			t.Fatalf("expected %q to be rejected", u)
		}
	}
	var m Manager
	if err := m.SetDockerRegistryMirror("https://user:pass@mirror.example.com"); err == nil {
		t.Fatal("SetDockerRegistryMirror must reject credential-bearing URL before any I/O")
	}
}

func TestWrapSudoUsesPrintfAndEscapesPassword(t *testing.T) {
	pwd := "-n\\foo'bar"
	got := wrapSudo("systemctl restart docker", "admin", pwd)
	if !strings.HasPrefix(got, "printf '%s\\n' '") {
		t.Fatalf("wrapSudo must use printf for password, got %q", got)
	}
	if strings.Contains(got, "echo '") {
		t.Fatalf("wrapSudo must not use echo: %q", got)
	}
	if !strings.Contains(got, "-n\\foo'\\''bar") {
		t.Fatalf("single quote not escaped correctly: %q", got)
	}
	if got := wrapSudo("ls", "root", pwd); got != "ls" {
		t.Fatalf("root must run command unmodified, got %q", got)
	}
}

func TestHostManagerNoHardcodedShimRouteAndUsesJoinHostPort(t *testing.T) {
	src, err := os.ReadFile("manager.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, forbidden := range []string{
		".228",
		"shimHost",
		"Auto-inject container host route",
		"fmt.Sprintf(\"%s:%d\", cfg.Host, cfg.Port)",
		"targetHost+\":80\"",
		`if "%s" in mirrors`,
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("manager.go must not contain forbidden legacy pattern %q", forbidden)
		}
	}
	for _, want := range []string{
		"net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))",
		"net.JoinHostPort(targetHost, \"80\")",
		"python3 -c %s %s",
		"sys.argv[1]",
		"wrapSudo(cmd, cfg.User, cfg.Password)",
		"localShortcut := (cfg.Enabled && strings.TrimSpace(cfg.Host) != \"\") || m.DetectLocalHostInfo().IsContainer",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("manager.go missing expected secure pattern %q", want)
		}
	}
}

func TestLinuxLinkAdapterProbeClosesDialedClient(t *testing.T) {
	src, err := os.ReadFile("link_adapters_linuxssh.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "client, err = deps.DialSSH(cfg)") {
		t.Fatal("expected DialSSH branch")
	}
	text := string(src)
	idx := strings.Index(text, "client, err = deps.DialSSH(cfg)")
	if idx < 0 || !strings.Contains(text[idx:idx+250], "defer client.Close()") {
		t.Fatal("linuxLinkAdapter.Probe must defer client.Close() after DialSSH succeeds")
	}
}

func TestBuildDockerRegistryMirrorRemoteCmdFallbackValidJSON(t *testing.T) {
	mirror := "https://mirror.example.com/v2"
	cmd := buildDockerRegistryMirrorRemoteCmd(mirror)
	if strings.Contains(cmd, "/tmp/d.json") {
		t.Fatalf("remote command must not use predictable /tmp/d.json: %s", cmd)
	}
	if !strings.Contains(cmd, "mktemp /etc/docker/daemon.json.XXXXXX") {
		t.Fatalf("remote command must stage jq output via mktemp: %s", cmd)
	}

	tmp := t.TempDir()
	etcDocker := filepath.Join(tmp, "etc", "docker")
	daemonJSON := filepath.Join(etcDocker, "daemon.json")
	emptyBin := filepath.Join(tmp, "empty-bin")
	if err := os.MkdirAll(emptyBin, 0755); err != nil {
		t.Fatal(err)
	}
	// Symlink only basic POSIX utilities (mkdir, printf) without python3 or jq to force the printf fallback branch.
	for _, util := range []string{"mkdir", "printf"} {
		if p, err := exec.LookPath(util); err == nil {
			_ = os.Symlink(p, filepath.Join(emptyBin, util))
		}
	}
	rewritten := strings.ReplaceAll(cmd, "/etc/docker", etcDocker)
	shCmd := exec.Command("/bin/sh", "-c", rewritten)
	shCmd.Env = []string{"PATH=" + emptyBin}
	if out, err := shCmd.CombinedOutput(); err != nil {
		t.Fatalf("fallback shell command failed: %v (%s)", err, string(out))
	}
	raw, err := os.ReadFile(daemonJSON)
	if err != nil {
		t.Fatalf("read generated daemon.json: %v", err)
	}
	var parsed struct {
		RegistryMirrors []string `json:"registry-mirrors"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("printf fallback wrote invalid JSON %q: %v", string(raw), err)
	}
	if len(parsed.RegistryMirrors) != 1 || parsed.RegistryMirrors[0] != mirror {
		t.Fatalf("unexpected registry-mirrors: %+v", parsed.RegistryMirrors)
	}
}
