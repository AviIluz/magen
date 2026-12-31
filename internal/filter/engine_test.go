package filter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"magen-v1-core/internal/config"
)

func newTestEngine(t *testing.T, level config.Level) (*Engine, *config.Store, string) {
	t.Helper()
	dir := t.TempDir()
	listsDir := filepath.Join(dir, "lists")
	if err := os.MkdirAll(listsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	store, err := config.LoadStore(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.Level = level
		return nil
	})
	return NewEngine(store, listsDir, filepath.Join(dir, "quota.json")), store, listsDir
}

func TestLevelsSubdomainsAndEvasion(t *testing.T) {
	eng, store, _ := newTestEngine(t, config.LevelBasic)

	// Level 1 blocks porn + evasion + subdomains
	if dec := eng.Evaluate("sub.blocked-test.magen.invalid", "", "GET", false); dec.Allowed || dec.Category != "porn" {
		t.Fatalf("expected porn subdomain blocked at level 1, got %+v", dec)
	}
	if dec := eng.Evaluate("dns.google", "", "CONNECT", false); dec.Allowed || dec.Category != "evasion" {
		t.Fatalf("expected DoH blocked at level 1, got %+v", dec)
	}
	// Gambling allowed at level 1
	if dec := eng.Evaluate("bet365.com", "", "GET", false); !dec.Allowed {
		t.Fatalf("expected gambling allowed at level 1, got %+v", dec)
	}

	// Evasion CANNOT be bypassed even by explicit allow override!
	_ = store.Update(func(c *config.Config) error {
		c.Overrides = []config.SiteOverride{{Domain: "dns.google", Action: "allow"}}
		return nil
	})
	if dec := eng.Evaluate("sub.dns.google", "", "CONNECT", false); dec.Allowed || dec.RuleSource != "evasion" {
		t.Fatalf("expected evasion to stay blocked despite allow override, got %+v", dec)
	}

	// Level 2 blocks gambling/drugs/dating
	_ = store.Update(func(c *config.Config) error { c.Level = config.LevelBalancedLight; return nil })
	if dec := eng.Evaluate("bet365.com", "", "GET", false); dec.Allowed || dec.Category != "gambling" {
		t.Fatalf("expected gambling blocked at level 2, got %+v", dec)
	}
	if dec := eng.Evaluate("www.facebook.com", "", "GET", false); !dec.Allowed {
		t.Fatalf("expected social allowed at level 2, got %+v", dec)
	}

	// Level 3 blocks self_harm seed
	_ = store.Update(func(c *config.Config) error { c.Level = config.LevelBalanced; return nil })
	if dec := eng.Evaluate("selfharm-test.magen.invalid", "", "GET", false); dec.Allowed || dec.Category != "self_harm" {
		t.Fatalf("expected self_harm blocked at level 3, got %+v", dec)
	}

	// Level 4 blocks entertainment/violence/video
	_ = store.Update(func(c *config.Config) error { c.Level = config.LevelStrict; return nil })
	if dec := eng.Evaluate("9gag.com", "", "GET", false); dec.Allowed || dec.Category != "entertainment" {
		t.Fatalf("expected entertainment blocked at level 4, got %+v", dec)
	}
	if dec := eng.Evaluate("youtube.com", "", "CONNECT", false); dec.Allowed || dec.Category != "video" {
		t.Fatalf("expected video server blocked at level 4, got %+v", dec)
	}
	if dec := eng.Evaluate("r1---sn.googlevideo.com", "", "CONNECT", false); dec.Allowed || dec.Category != "video" {
		t.Fatalf("expected video CDN subdomain blocked at level 4, got %+v", dec)
	}

	// Default config level must be LevelMax (5 - רמת שמירה קיצונית)
	if config.Default().Level != config.LevelMax {
		t.Fatalf("expected default level LevelMax (5), got %d", config.Default().Level)
	}

	// Level 5 blocks social, games, news, missionary, video, and expanded DoH/VPN
	_ = store.Update(func(c *config.Config) error { c.Level = config.LevelMax; return nil })
	for _, host := range []string{"www.facebook.com", "roblox.com", "ynet.co.il", "jw.org", "video-test.magen.invalid", "vimeo.com", "chrome.cloudflare-dns.com", "dns.mullvad.net", "blockaway.net"} {
		if dec := eng.Evaluate(host, "", "GET", false); dec.Allowed {
			t.Fatalf("expected %s blocked at level 5, got %+v", host, dec)
		}
	}
	// Clean allowed site still passes at level 5
	if dec := eng.Evaluate("example.com", "", "GET", false); !dec.Allowed {
		t.Fatalf("expected example.com allowed at level 5, got %+v", dec)
	}
}

func TestOverridesExpiryScheduleQuotaSafeSearchAndExternalLists(t *testing.T) {
	eng, store, listsDir := newTestEngine(t, config.LevelBalanced)

	// External list supporting plain, hosts, and adblock formats
	customList := "# comment\n0.0.0.0 hosts-bad.example\n||adblock-bad.example^\nplain-bad.example\n"
	if err := os.WriteFile(filepath.Join(listsDir, "porn.txt"), []byte(customList), 0o644); err != nil {
		t.Fatal(err)
	}
	eng.ReloadLists()
	for _, host := range []string{"hosts-bad.example", "sub.adblock-bad.example", "plain-bad.example"} {
		if dec := eng.Evaluate(host, "", "GET", false); dec.Allowed {
			t.Fatalf("expected external list domain %s to be blocked", host)
		}
	}

	// Expired override ignored, active block override enforced
	past := time.Now().Add(-1 * time.Hour)
	future := time.Now().Add(2 * time.Hour)
	_ = store.Update(func(c *config.Config) error {
		c.Overrides = []config.SiteOverride{
			{Domain: "expired-block.example", Action: "block", ExpiresAt: &past},
			{Domain: "active-block.example", Action: "block", ExpiresAt: &future},
		}
		return nil
	})
	if dec := eng.Evaluate("expired-block.example", "", "GET", false); !dec.Allowed {
		t.Fatalf("expected expired override ignored")
	}
	if dec := eng.Evaluate("active-block.example", "", "GET", false); dec.Allowed {
		t.Fatalf("expected active block override enforced")
	}

	// Schedule blocking outside hours
	_ = store.Update(func(c *config.Config) error {
		c.Schedule = config.ScheduleRule{Enabled: true, StartHour: 9, EndHour: 10}
		return nil
	})
	eng.nowFn = func() time.Time { return time.Date(2026, 12, 30, 23, 30, 0, 0, time.Local) }
	if dec := eng.Evaluate("example.com", "", "GET", false); dec.Allowed || dec.RuleSource != "schedule" {
		t.Fatalf("expected schedule block at 23:30, got %+v", dec)
	}
	eng.nowFn = func() time.Time { return time.Date(2026, 12, 30, 9, 15, 0, 0, time.Local) }
	if dec := eng.Evaluate("example.com", "", "GET", false); !dec.Allowed {
		t.Fatalf("expected schedule allow at 09:15, got %+v", dec)
	}

	// Daily quota enforcement
	_ = store.Update(func(c *config.Config) error {
		c.Schedule.Enabled = false
		c.Quotas = []config.QuotaRule{{Target: "quota.example", DailyLimitMins: 2, Enabled: true}}
		return nil
	})
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.Local)
	eng.nowFn = func() time.Time { return t0 }
	if dec := eng.Evaluate("quota.example", "", "GET", true); !dec.Allowed {
		t.Fatalf("expected minute 1 allowed")
	}
	eng.nowFn = func() time.Time { return t0.Add(2 * time.Minute) }
	if dec := eng.Evaluate("quota.example", "", "GET", true); !dec.Allowed {
		t.Fatalf("expected minute 2 allowed")
	}
	eng.nowFn = func() time.Time { return t0.Add(4 * time.Minute) }
	if dec := eng.Evaluate("quota.example", "", "GET", true); dec.Allowed || dec.RuleSource != "quota" {
		t.Fatalf("expected quota block after 2 mins, got %+v", dec)
	}

	// HTTP SafeSearch injection
	rewritten, changed := ApplySafeSearchHTTP("http://www.google.com/search?q=test")
	if !changed || !strings.Contains(rewritten, "safe=active") {
		t.Fatalf("expected Google SafeSearch rewrite, got %q changed=%v", rewritten, changed)
	}
	rewritten, changed = ApplySafeSearchHTTP("http://www.bing.com/search?q=test")
	if !changed || !strings.Contains(rewritten, "adlt=strict") {
		t.Fatalf("expected Bing SafeSearch rewrite, got %q changed=%v", rewritten, changed)
	}
	rewritten, changed = ApplySafeSearchHTTP("http://duckduckgo.com/?q=test")
	if !changed || !strings.Contains(rewritten, "kp=1") {
		t.Fatalf("expected DuckDuckGo SafeSearch rewrite, got %q changed=%v", rewritten, changed)
	}
	rewritten, changed = ApplySafeSearchHTTP("http://search.yahoo.com/search?p=test")
	if !changed || !strings.Contains(rewritten, "vm=r") {
		t.Fatalf("expected Yahoo SafeSearch rewrite, got %q changed=%v", rewritten, changed)
	}
	rewritten, changed = ApplySafeSearchHTTP("http://yandex.com/search/?text=test")
	if !changed || !strings.Contains(rewritten, "family=yes") {
		t.Fatalf("expected Yandex SafeSearch rewrite, got %q changed=%v", rewritten, changed)
	}
	if _, changed := ApplySafeSearchHTTP("https://www.google.com/search?q=test"); changed {
		t.Fatalf("HTTPS SafeSearch must not claim rewrite without local CA")
	}
}
