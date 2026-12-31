package logging

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoggerRotationAndTail(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "magen.log")
	l, err := New(logPath, 250, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	for i := 0; i < 20; i++ {
		l.Info("test", "event", strings.Repeat("x", 40))
	}

	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Fatalf("expected rotated backup file .1: %v", err)
	}
	lines, err := ReadTail(logPath, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) == 0 || len(lines) > 5 {
		t.Fatalf("unexpected tail length: %d", len(lines))
	}
}
