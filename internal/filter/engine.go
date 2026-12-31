package filter

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"magen-v1-core/internal/config"
)

// Decision is the result of evaluating a host/URL against Magen's rules.
type Decision struct {
	Allowed       bool   `json:"allowed"`
	Domain        string `json:"domain"`
	Category      string `json:"category,omitempty"`
	CategoryLabel string `json:"category_label,omitempty"`
	Reason        string `json:"reason,omitempty"`
	RuleSource    string `json:"rule_source,omitempty"` // evasion | override_block | override_allow | schedule | quota | category | allowed
	SafeSearchURL string `json:"safe_search_url,omitempty"`
}

// BlockEvent records a recent blocked request for UI visibility and diagnostics.
type BlockEvent struct {
	Timestamp     time.Time `json:"timestamp"`
	Domain        string    `json:"domain"`
	Category      string    `json:"category"`
	CategoryLabel string    `json:"category_label"`
	Reason        string    `json:"reason"`
	Method        string    `json:"method"`
}

// Stats summarizes filter counters and loaded list sizes.
type Stats struct {
	TotalRequests  int64          `json:"total_requests"`
	BlockedCount   int64          `json:"blocked_count"`
	AllowedCount   int64          `json:"allowed_count"`
	CategoryCounts map[string]int `json:"category_counts"`
	TotalDomains   int            `json:"total_domains"`
	ExternalFiles  []string       `json:"external_files"`
}

type quotaUsage struct {
	Date    string         `json:"date"`
	Minutes map[string]int `json:"minutes"`
	lastHit map[string]time.Time
}

// Engine evaluates domains, subdomains, evasion lists, overrides, schedules,
// daily quotas, and HTTP SafeSearch parameters.
type Engine struct {
	mu             sync.RWMutex
	store          *config.Store
	listsDir       string
	quotaStatePath string
	domains        map[string]map[string]struct{} // category -> normalized domain set
	catCounts      map[string]int
	externalFiles  []string
	totalDomains   int

	paused       atomic.Bool
	totalReq     atomic.Int64
	blockedCount atomic.Int64
	allowedCount atomic.Int64

	eventsMu     sync.RWMutex
	recentBlocks []BlockEvent
	maxEvents    int

	quotaMu sync.Mutex
	usage   quotaUsage
	nowFn   func() time.Time
}

// NewEngine initializes the filter engine with embedded seed lists plus any
// external list files found in listsDir.
func NewEngine(store *config.Store, listsDir, quotaStatePath string) *Engine {
	e := &Engine{
		store:          store,
		listsDir:       listsDir,
		quotaStatePath: quotaStatePath,
		domains:        make(map[string]map[string]struct{}),
		catCounts:      make(map[string]int),
		maxEvents:      100,
		recentBlocks:   make([]BlockEvent, 0, 100),
		nowFn:          time.Now,
		usage: quotaUsage{
			Date:    time.Now().Format("2006-01-02"),
			Minutes: make(map[string]int),
			lastHit: make(map[string]time.Time),
		},
	}
	e.loadQuotaState()
	e.ReloadLists()
	return e
}

// SetPaused toggles temporary filter bypass (controlled by supervisor/auth).
func (e *Engine) SetPaused(paused bool) {
	e.paused.Store(paused)
}

// IsPaused reports whether filtering is temporarily paused.
func (e *Engine) IsPaused() bool {
	return e.paused.Load()
}

// ReloadLists rebuilds domain sets from embedded seeds + external *.txt files in listsDir.
func (e *Engine) ReloadLists() (int, []string) {
	next := make(map[string]map[string]struct{}, len(AllCategories))
	counts := make(map[string]int, len(AllCategories))
	var extFiles []string
	total := 0

	for _, cat := range AllCategories {
		set := make(map[string]struct{})
		for _, d := range embeddedSeedDomains[cat.ID] {
			if nd := NormalizeDomain(d); nd != "" {
				set[nd] = struct{}{}
			}
		}
		if e.listsDir != "" {
			extPath := filepath.Join(e.listsDir, cat.ID+".txt")
			if added := loadDomainFile(extPath, set); added >= 0 {
				extFiles = append(extFiles, filepath.Base(extPath))
			}
		}
		next[cat.ID] = set
		counts[cat.ID] = len(set)
		total += len(set)
	}

	e.mu.Lock()
	e.domains = next
	e.catCounts = counts
	e.externalFiles = extFiles
	e.totalDomains = total
	e.mu.Unlock()
	return total, extFiles
}

// loadDomainFile reads plain domain lines, hosts-file lines ("0.0.0.0 domain"),
// or adblock-style lines ("||domain^"). Returns -1 if file does not exist.
func loadDomainFile(path string, target map[string]struct{}) int {
	f, err := os.Open(path)
	if err != nil {
		return -1
	}
	defer f.Close()

	added := 0
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		// Strip inline comments
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		// Handle hosts file format: "0.0.0.0 bad.example" or "127.0.0.1 bad.example"
		fields := strings.Fields(line)
		if len(fields) >= 2 && net.ParseIP(fields[0]) != nil {
			line = fields[1]
		} else if len(fields) >= 1 {
			line = fields[0]
		}
		// Handle simple adblock rules: "||bad.example^"
		line = strings.TrimPrefix(line, "||")
		line = strings.TrimSuffix(line, "^")
		if d := NormalizeDomain(line); d != "" {
			if _, exists := target[d]; !exists {
				target[d] = struct{}{}
				added++
			}
		}
	}
	return added
}

// NormalizeDomain cleans host:port, trailing dots, whitespace, and lowercase.
func NormalizeDomain(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			s = u.Hostname()
		}
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	s = strings.Trim(s, ".")
	if s == "" || strings.ContainsAny(s, " /\\*?@") {
		return ""
	}
	return s
}

// Evaluate checks a domain (and optional raw URL for HTTP SafeSearch) without mutating stats if record==false.
func (e *Engine) Evaluate(rawHost string, rawURL string, method string, record bool) Decision {
	if record {
		e.totalReq.Add(1)
	}
	domain := NormalizeDomain(rawHost)
	if domain == "" {
		return Decision{Allowed: true, RuleSource: "allowed"}
	}

	// Never block loopback addresses so the local UI and health checks always work.
	if domain == "localhost" || domain == "127.0.0.1" || domain == "::1" {
		if record {
			e.allowedCount.Add(1)
		}
		return Decision{Allowed: true, Domain: domain, RuleSource: "loopback"}
	}

	if e.paused.Load() {
		if record {
			e.allowedCount.Add(1)
		}
		return Decision{Allowed: true, Domain: domain, RuleSource: "paused"}
	}

	cfg := e.store.Get()
	now := e.nowFn()

	e.mu.RLock()
	domainsMap := e.domains
	e.mu.RUnlock()

	// 1. Always block evasion (DoH/VPN) across ALL levels — even if overridden as "allow"!
	if match := matchDomainSet(domain, domainsMap["evasion"]); match != "" {
		dec := Decision{
			Allowed:       false,
			Domain:        domain,
			Category:      "evasion",
			CategoryLabel: "עקיפות (DoH / VPN)",
			Reason:        fmt.Sprintf("חסימת עקיפה פעילה בכל הרמות (התאמה: %s)", match),
			RuleSource:    "evasion",
		}
		if record {
			e.recordBlock(dec, method, now)
		}
		return dec
	}

	// 2. Check per-site overrides (respecting expiration timestamps).
	var allowedByOverride bool
	for _, ov := range cfg.Overrides {
		if ov.ExpiresAt != nil && now.After(*ov.ExpiresAt) {
			continue
		}
		ovDomain := NormalizeDomain(ov.Domain)
		if ovDomain == "" {
			continue
		}
		if domainMatches(domain, ovDomain) {
			switch strings.ToLower(ov.Action) {
			case "block":
				reason := "נחסם לפי כלל אישי"
				if ov.Note != "" {
					reason = fmt.Sprintf("נחסם לפי כלל אישי: %s", ov.Note)
				}
				dec := Decision{
					Allowed:       false,
					Domain:        domain,
					Category:      "override",
					CategoryLabel: "כלל אישי",
					Reason:        reason,
					RuleSource:    "override_block",
				}
				if record {
					e.recordBlock(dec, method, now)
				}
				return dec
			case "allow":
				allowedByOverride = true
			}
		}
	}

	// 3. Check browsing schedule (allowed hours window).
	if !allowedByOverride && cfg.Schedule.Enabled && !withinSchedule(now, cfg.Schedule) {
		reason := fmt.Sprintf("מחוץ לשעות הגלישה המותרות (%02d:00–%02d:00)", cfg.Schedule.StartHour, cfg.Schedule.EndHour)
		if cfg.Schedule.BlockNote != "" {
			reason = cfg.Schedule.BlockNote
		}
		dec := Decision{
			Allowed:       false,
			Domain:        domain,
			Category:      "schedule",
			CategoryLabel: "לוח זמנים",
			Reason:        reason,
			RuleSource:    "schedule",
		}
		if record {
			e.recordBlock(dec, method, now)
		}
		return dec
	}

	// 4. Evaluate active categories for current filtering level.
	var matchedCategory string
	var matchedLabel string
	var matchedDomain string
	for _, cat := range AllCategories {
		if cat.ID == "evasion" {
			continue
		}
		if cfg.Level < cat.MinLevel {
			continue
		}
		if match := matchDomainSet(domain, domainsMap[cat.ID]); match != "" {
			matchedCategory = cat.ID
			matchedLabel = cat.HebrewName
			matchedDomain = match
			break
		}
	}

	if matchedCategory != "" && !allowedByOverride {
		dec := Decision{
			Allowed:       false,
			Domain:        domain,
			Category:      matchedCategory,
			CategoryLabel: matchedLabel,
			Reason:        fmt.Sprintf("קטגוריה '%s' חסומה ברמה %d (%s) — התאמה: %s", matchedLabel, cfg.Level, cfg.Level.HebrewName(), matchedDomain),
			RuleSource:    "category",
		}
		if record {
			e.recordBlock(dec, method, now)
		}
		return dec
	}

	// 5. Check daily quotas for domain or matching category (only when enabled).
	if len(cfg.Quotas) > 0 {
		if blockedTarget, limit := e.checkQuota(domain, matchedCategory, cfg.Quotas, now, record); blockedTarget != "" {
			dec := Decision{
				Allowed:       false,
				Domain:        domain,
				Category:      "quota",
				CategoryLabel: "מכסת זמן יומית",
				Reason:        fmt.Sprintf("המכסה היומית ל-'%s' (%d דקות) הסתיימה", blockedTarget, limit),
				RuleSource:    "quota",
			}
			if record {
				e.recordBlock(dec, method, now)
			}
			return dec
		}
	}

	// 6. Enforce SafeSearch parameter rewrite for plain HTTP requests (level >= 2 or enabled).
	var safeURL string
	if cfg.SafeSearchEnabled && cfg.Level >= config.LevelBalancedLight && rawURL != "" {
		if rewritten, changed := ApplySafeSearchHTTP(rawURL); changed {
			safeURL = rewritten
		}
	}

	if record {
		e.allowedCount.Add(1)
	}
	source := "allowed"
	if allowedByOverride {
		source = "override_allow"
	}
	return Decision{
		Allowed:       true,
		Domain:        domain,
		RuleSource:    source,
		SafeSearchURL: safeURL,
	}
}

func (e *Engine) recordBlock(dec Decision, method string, now time.Time) {
	e.blockedCount.Add(1)
	ev := BlockEvent{
		Timestamp:     now,
		Domain:        dec.Domain,
		Category:      dec.Category,
		CategoryLabel: dec.CategoryLabel,
		Reason:        dec.Reason,
		Method:        method,
	}
	e.eventsMu.Lock()
	defer e.eventsMu.Unlock()
	e.recentBlocks = append([]BlockEvent{ev}, e.recentBlocks...)
	if len(e.recentBlocks) > e.maxEvents {
		e.recentBlocks = e.recentBlocks[:e.maxEvents]
	}
}

// RecentBlocks returns up to limit most recent blocked events.
func (e *Engine) RecentBlocks(limit int) []BlockEvent {
	e.eventsMu.RLock()
	defer e.eventsMu.RUnlock()
	if limit <= 0 || limit > len(e.recentBlocks) {
		limit = len(e.recentBlocks)
	}
	out := make([]BlockEvent, limit)
	copy(out, e.recentBlocks[:limit])
	return out
}

// Stats returns live counters and loaded domain counts.
func (e *Engine) Stats() Stats {
	e.mu.RLock()
	defer e.mu.RUnlock()
	counts := make(map[string]int, len(e.catCounts))
	for k, v := range e.catCounts {
		counts[k] = v
	}
	ext := append([]string(nil), e.externalFiles...)
	return Stats{
		TotalRequests:  e.totalReq.Load(),
		BlockedCount:   e.blockedCount.Load(),
		AllowedCount:   e.allowedCount.Load(),
		CategoryCounts: counts,
		TotalDomains:   e.totalDomains,
		ExternalFiles:  ext,
	}
}

func matchDomainSet(host string, set map[string]struct{}) string {
	if len(set) == 0 {
		return ""
	}
	cur := host
	for {
		if _, ok := set[cur]; ok {
			return cur
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			break
		}
		cur = cur[idx+1:]
	}
	return ""
}

func domainMatches(host, rule string) bool {
	return host == rule || strings.HasSuffix(host, "."+rule)
}

func withinSchedule(now time.Time, s config.ScheduleRule) bool {
	start := s.StartHour
	end := s.EndHour
	if start == end {
		return true
	}
	h := now.Hour()
	if start < end {
		return h >= start && h < end
	}
	// Overnight window (e.g., 22 -> 6)
	return h >= start || h < end
}

func (e *Engine) checkQuota(domain, category string, rules []config.QuotaRule, now time.Time, record bool) (string, int) {
	e.quotaMu.Lock()
	defer e.quotaMu.Unlock()

	today := now.Format("2006-01-02")
	if e.usage.Date != today {
		e.usage.Date = today
		e.usage.Minutes = make(map[string]int)
		e.usage.lastHit = make(map[string]time.Time)
	}
	for _, r := range rules {
		if !r.Enabled || r.DailyLimitMins <= 0 {
			continue
		}
		target := NormalizeDomain(r.Target)
		if target == "" {
			continue
		}
		matched := domainMatches(domain, target) || (category != "" && category == strings.ToLower(r.Target))
		if !matched {
			continue
		}
		key := strings.ToLower(r.Target)
		used := e.usage.Minutes[key]
		if used >= r.DailyLimitMins {
			return r.Target, r.DailyLimitMins
		}
		if record {
			// Count 1 active minute per distinct minute bucket.
			last := e.usage.lastHit[key]
			if last.IsZero() || now.Sub(last) >= time.Minute {
				e.usage.Minutes[key] = used + 1
				e.usage.lastHit[key] = now
				e.saveQuotaStateLocked()
			}
		}
	}
	return "", 0
}

func (e *Engine) loadQuotaState() {
	if e.quotaStatePath == "" {
		return
	}
	data, err := os.ReadFile(e.quotaStatePath)
	if err != nil {
		return
	}
	var q quotaUsage
	if err := json.Unmarshal(data, &q); err == nil && q.Minutes != nil {
		q.lastHit = make(map[string]time.Time)
		e.usage = q
	}
}

func (e *Engine) saveQuotaStateLocked() {
	if e.quotaStatePath == "" {
		return
	}
	data, err := json.Marshal(e.usage)
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(e.quotaStatePath), 0o700)
	_ = os.WriteFile(e.quotaStatePath, data, 0o600)
}

// ApplySafeSearchHTTP injects SafeSearch query parameters into plain HTTP search URLs
// (Google, Bing, DuckDuckGo, Yahoo, Yandex).
func ApplySafeSearchHTTP(rawURL string) (string, bool) {
	u, err := url.Parse(rawURL)
	if err != nil || strings.ToLower(u.Scheme) != "http" {
		return rawURL, false
	}
	return ApplySafeSearchURL(rawURL)
}

// ApplySafeSearchURL injects SafeSearch query parameters into both HTTP and decrypted HTTPS URLs
// (used inside the HTTPS MITM proxy when local CA is verified).
func ApplySafeSearchURL(rawURL string) (string, bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return rawURL, false
	}
	host := strings.ToLower(u.Hostname())
	q := u.Query()
	changed := false

	switch {
	case host == "google.com" || strings.HasSuffix(host, ".google.com") || strings.HasSuffix(host, ".google.co.il"):
		if strings.HasPrefix(u.Path, "/search") || u.Path == "/" || u.Path == "" {
			if q.Get("safe") != "active" {
				q.Set("safe", "active")
				changed = true
			}
		}
	case host == "bing.com" || strings.HasSuffix(host, ".bing.com"):
		if strings.HasPrefix(u.Path, "/search") {
			if q.Get("adlt") != "strict" {
				q.Set("adlt", "strict")
				changed = true
			}
		}
	case host == "duckduckgo.com" || strings.HasSuffix(host, ".duckduckgo.com"):
		if q.Get("kp") != "1" {
			q.Set("kp", "1")
			changed = true
		}
	case host == "search.yahoo.com" || strings.HasSuffix(host, ".search.yahoo.com"):
		if q.Get("vm") != "r" {
			q.Set("vm", "r")
			changed = true
		}
	case host == "yandex.com" || strings.HasSuffix(host, ".yandex.com") || host == "yandex.ru" || strings.HasSuffix(host, ".yandex.ru"):
		if strings.HasPrefix(u.Path, "/search") {
			if q.Get("family") != "yes" {
				q.Set("family", "yes")
				changed = true
			}
		}
	}
	if !changed {
		return rawURL, false
	}
	u.RawQuery = q.Encode()
	return u.String(), true
}
