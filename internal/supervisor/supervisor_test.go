package supervisor

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"magen-v1-core/internal/config"
	"magen-v1-core/internal/logging"
	"magen-v1-core/internal/platform"
)

func TestProxyHTTPProbeReportsVideoBlockStatus(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil || !strings.Contains(line, "http://example.com/magen-ci-video-test.mp4") {
			return
		}
		_, _ = fmt.Fprint(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	}()

	code, err := probeProxyHTTP(listener.Addr().String(), "http://example.com/magen-ci-video-test.mp4")
	if err != nil {
		t.Fatal(err)
	}
	if code != 403 {
		t.Fatalf("expected video probe to report 403, got %d", code)
	}
}

func TestSupervisorFailOpenAfterRepeatedCrashes(t *testing.T) {
	dir := t.TempDir()
	paths := config.ResolvePaths(dir)
	_ = paths.EnsureDirs()
	store, err := config.LoadStore(paths.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.MaxCrashesInWindow = 3
		c.CrashWindowSeconds = 30
		c.WorkerCtrlPort = 19999 // unused
		return nil
	})
	logger, err := logging.New(paths.LogFile, 1024*1024, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	mgr := platform.NewProxyManager()
	// Simulate an active proxy applied before repeated crashes.
	_ = mgr.Apply("127.0.0.1:17890", paths.ProxyBackupPath)

	sup := New(paths, store, logger, mgr, "tok")
	sup.SetTimings(100*time.Millisecond, 100*time.Millisecond)
	sup.SetLauncher(func(p config.Paths, tok string) *exec.Cmd {
		// Exits immediately with error code to simulate crashing worker.
		return exec.Command("sh", "-c", "exit 2")
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go sup.Run(ctx)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		snap := sup.Snapshot()
		if snap.Mode == ModeFailOpen {
			// Ensure proxy was restored (disabled)!
			enabled, _, _ := mgr.Status("127.0.0.1:17890")
			if enabled {
				t.Fatalf("expected system proxy to be restored (disabled) in fail-open mode")
			}
			// Ensure CRITICAL log entry was written!
			raw, _ := os.ReadFile(paths.LogFile)
			if !strings.Contains(string(raw), "fail_open_activated") {
				t.Fatalf("expected fail_open_activated entry in log, got:\n%s", string(raw))
			}
			// Retry clears fail-open state
			if err := sup.RetryFromFailOpen(); err != nil {
				t.Fatalf("RetryFromFailOpen: %v", err)
			}
			sup.RequestStop()
			sup.Wait()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("supervisor did not enter fail_open mode in time; snapshot=%+v", sup.Snapshot())
}
