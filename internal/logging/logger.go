package logging

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Level represents log severity.
type Level string

const (
	LevelDebug    Level = "DEBUG"
	LevelInfo     Level = "INFO"
	LevelWarn     Level = "WARN"
	LevelError    Level = "ERROR"
	LevelCritical Level = "CRITICAL"
)

// Logger writes structured, timestamped lines to a persistent rotating log file
// and optionally mirrors them to stdout/stderr.
type Logger struct {
	mu          sync.Mutex
	path        string
	file        *os.File
	size        int64
	maxBytes    int64
	maxBackups  int
	mirrorStd   bool
	defaultComp string
}

// New creates a persistent rotating logger writing to path.
func New(path string, maxBytes int64, maxBackups int, mirrorStd bool) (*Logger, error) {
	if maxBytes <= 0 {
		maxBytes = 5 * 1024 * 1024
	}
	if maxBackups <= 0 {
		maxBackups = 3
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open log file: %w", err)
	}
	info, err := f.Stat()
	var size int64
	if err == nil {
		size = info.Size()
	}
	return &Logger{
		path:        path,
		file:        f,
		size:        size,
		maxBytes:    maxBytes,
		maxBackups:  maxBackups,
		mirrorStd:   mirrorStd,
		defaultComp: "app",
	}, nil
}

// Path returns the active log file path.
func (l *Logger) Path() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.path
}

// Close closes the underlying file handle.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		err := l.file.Close()
		l.file = nil
		return err
	}
	return nil
}

// Log writes a structured log entry.
func (l *Logger) Log(level Level, component, event, details string) {
	if l == nil {
		return
	}
	if component == "" {
		component = l.defaultComp
	}
	cleanDetails := strings.ReplaceAll(strings.ReplaceAll(details, "\r", " "), "\n", " | ")
	ts := time.Now().Format("2006-01-02T15:04:05.000-07:00")
	var line string
	if cleanDetails != "" {
		line = fmt.Sprintf("%s [%s] [%s] %s: %s\n", ts, level, component, event, cleanDetails)
	} else {
		line = fmt.Sprintf("%s [%s] [%s] %s\n", ts, level, component, event)
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.mirrorStd {
		_, _ = os.Stdout.WriteString(line)
	}
	if l.file == nil {
		return
	}
	if l.size+int64(len(line)) > l.maxBytes {
		_ = l.rotateLocked()
	}
	n, err := l.file.WriteString(line)
	if err == nil {
		l.size += int64(n)
	}
}

func (l *Logger) rotateLocked() error {
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
	for i := l.maxBackups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", l.path, i)
		dst := fmt.Sprintf("%s.%d", l.path, i+1)
		_ = os.Remove(dst)
		if _, err := os.Stat(src); err == nil {
			_ = os.Rename(src, dst)
		}
	}
	firstBackup := fmt.Sprintf("%s.1", l.path)
	_ = os.Remove(firstBackup)
	_ = os.Rename(l.path, firstBackup)

	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	l.file = f
	l.size = 0
	return nil
}

func (l *Logger) Info(comp, event, details string)     { l.Log(LevelInfo, comp, event, details) }
func (l *Logger) Warn(comp, event, details string)     { l.Log(LevelWarn, comp, event, details) }
func (l *Logger) Error(comp, event, details string)    { l.Log(LevelError, comp, event, details) }
func (l *Logger) Critical(comp, event, details string) { l.Log(LevelCritical, comp, event, details) }

// ReadTail reads the last maxLines lines from the log file safely.
func ReadTail(path string, maxLines int) ([]string, error) {
	if maxLines <= 0 {
		maxLines = 100
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return []string{}, nil
	}
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return lines, nil
}

// FindLastError returns the most recent [ERROR] or [CRITICAL] line from the log file,
// or an empty string if none exist.
func FindLastError(path string) string {
	lines, err := ReadTail(path, 400)
	if err != nil {
		return ""
	}
	for i := len(lines) - 1; i >= 0; i-- {
		line := lines[i]
		if strings.Contains(line, "[ERROR]") || strings.Contains(line, "[CRITICAL]") {
			return line
		}
	}
	return ""
}
