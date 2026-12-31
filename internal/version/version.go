package version

const (
	AppName        = "Magen"
	AppDisplayName = "מגן v1-core"
	Version        = "1.0.0-core"

	DefaultProxyPort      = 17890
	DefaultUIPort         = 17891
	DefaultWorkerCtrlPort = 17892

	// Default Fail-Open thresholds: after 5 worker crashes within 60 seconds,
	// supervisor stops restarting automatically, restores system proxy, logs CRITICAL,
	// and shows a visible notification.
	DefaultMaxCrashesInWindow = 5
	DefaultCrashWindowSeconds = 60

	DefaultSessionTTLMinutes = 5
	DefaultMaxAuthFailures   = 5
	DefaultCooldownSeconds   = 60

	DefaultLogMaxBytes   = 5 * 1024 * 1024 // 5 MiB
	DefaultLogMaxBackups = 3
)
