//go:build darwin || linux

package engine

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// MBB uses the same internal slot ports in every checkout, even with distinct
// front listeners. Keep the lease until process exit. Never unlink a locked
// inode or pass its descriptor to a core subprocess.
func init() {
	if os.Getenv("CUBEX_ENGINE_TEST_HELPER") == "1" || os.Getenv("CUBEX_TEST_HELPER_SLEEP") == "1" {
		return
	}
	name := filepath.Join(os.TempDir(), fmt.Sprintf("cubex-engine-slots-%d.lock", os.Getuid()))
	fd, err := unix.Open(name, unix.O_RDONLY|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		panic(err)
	}
	for {
		err = unix.Flock(fd, unix.LOCK_EX)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		panic(err)
	}
}
