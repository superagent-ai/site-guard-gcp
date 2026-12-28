package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	packageVersion          = "0.4.4"
	scannerHeader           = "x-superagent-scanner"
	originCheckHeader       = "x-superagent-origin-check"
	originBypassHeader      = "x-superagent-origin-bypass"
	passCookieName          = "sa_pass"
	passTTLSeconds          = 60 * 60
	escalatedPassTTLSeconds = 15 * 60
	passClearCookie         = "sa_pass=; Max-Age=0; Path=/; Secure; SameSite=Lax"
	passWorkBits            = 16
	escalatedPassWorkBits   = 18
	maxLocalEscalations     = 5000
	maxAppendBodyLen        = 500_000
	maxForwardedBodyBytes   = 8192
)

var (
	tripCookieRe = regexp.MustCompile(`(?:^|;\s*)sa_trip=(blk1h|blk)(?:;|$)`)
	passCookieRe = regexp.MustCompile(`(?:^|;\s*)sa_pass=(\d{1,12})\.([0-9a-f]{64})\.(\d{1,12})(?:;|$)`)
	tokenRe      = regexp.MustCompile(`^int_[A-Za-z0-9_-]{38}$`)
	hexEscapeRe  = regexp.MustCompile(`(?i)%([0-9a-f]{2})`)
)

// Decoy mirrors SiteGuardPackageConfig.decoys from Superagent.
type Decoy struct {
	ID        string `json:"id"`
	Path      string `json:"path"`
	Match     string `json:"match"` // "exact" | "prefix"
	Group     string `json:"group"`
	Severity  string `json:"severity"`
	Response  string `json:"response"`
	TokenOnly bool   `json:"tokenOnly,omitempty"`
}

// AgentLures mirrors SiteGuardPackageConfig.agent_lures.
type AgentLures struct {
	LLMS     string `json:"llms"`
	LLMSFile string `json:"llms_file"`
}

// SiteConfig mirrors SiteGuardPackageConfig returned by GET /api/site-guard/v1/config.
type SiteConfig struct {
	Version              int              `json:"version"`
	Enabled              bool             `json:"enabled"`
	Mode                 string           `json:"mode"` // "shadow" | "enforce"
	Hostname             string           `json:"hostname"`
	Decoys               []Decoy          `json:"decoys"`
	Robots               *string          `json:"robots"`
	AgentLures           *AgentLures      `json:"agent_lures"`
	ScannerSecret        string           `json:"scanner_secret"`
	Allowlist            []string         `json:"allowlist"`
	Blocked              []string         `json:"blocked"`
	Escalated            []string         `json:"escalated,omitempty"`
	BlockRevisions       map[string]int64 `json:"block_revisions,omitempty"`
	PassWorkBits         int              `json:"pass_work_bits,omitempty"`
	EscalatedPassWorkBit int              `json:"escalated_pass_work_bits,omitempty"`
	Unblocked            []string         `json:"unblocked"`

	parsedAllowlist []ipEntry
	parsedBlocked   []ipEntry
	parsedEscalated []ipEntry
	parsedUnblocked []ipEntry
}

type ipEntry struct {
	raw    string
	prefix netip.Prefix
}

func parseIPList(entries []string) []ipEntry {
	out := make([]ipEntry, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if p, err := netip.ParsePrefix(s); err == nil {
				out = append(out, ipEntry{raw: s, prefix: p.Masked()})
			}
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			addr = addr.Unmap()
			out = append(out, ipEntry{raw: s, prefix: netip.PrefixFrom(addr, addr.BitLen())})
		}
	}
	return out
}

func parseClientIP(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap(), true
	}
	// Handle host:port if an attribute or header includes a port.
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	return netip.Addr{}, false
}

func matchIPEntry(addr netip.Addr, ok bool, list []ipEntry) (string, bool) {
	if !ok || len(list) == 0 {
		return "", false
	}
	for _, entry := range list {
		if entry.prefix.Contains(addr) {
			return entry.raw, true
		}
	}
	return "", false
}

// DecoyReply mirrors the response from POST /api/site-guard/v1/decoy.
type DecoyReply struct {
	Status        int               `json:"status"`
	Headers       map[string]string `json:"headers"`
	Body          string            `json:"body"`
	SetCookie     *string           `json:"set_cookie"`
	EscalateIP    bool              `json:"escalate_ip,omitempty"`
	ClearPass     bool              `json:"clear_pass,omitempty"`
	BlockRevision int64             `json:"block_revision,omitempty"`
}

type localEscalationEntry struct {
	rev        int64
	escalated  bool
	recordedAt time.Time
	expiresAt  time.Time
}

// ConfigStore fetches and caches Site Guard configuration from Superagent and
// reports the instance's monotonically growing request counter.
type ConfigStore struct {
	baseURL      string
	siteKey      string
	originKey    string
	instanceID   string
	ttl          time.Duration
	decoyTimeout time.Duration
	client       *http.Client
	logger       *slog.Logger

	requests atomic.Int64

	mu               sync.RWMutex
	cfg              *SiteConfig
	expires          time.Time
	localEscalations map[netip.Prefix]localEscalationEntry
	nowFn            func() time.Time
}

func NewConfigStore(
	baseURL string,
	siteKey string,
	instanceID string,
	ttl time.Duration,
	decoyTimeout time.Duration,
	logger *slog.Logger,
) *ConfigStore {
	trimmedKey := strings.TrimSpace(siteKey)
	originKey := ""
	if trimmedKey != "" {
		sum := sha256.Sum256([]byte("superagent-origin:" + trimmedKey))
		originKey = hex.EncodeToString(sum[:])
	}
	return &ConfigStore{
		baseURL:      strings.TrimRight(baseURL, "/"),
		siteKey:      trimmedKey,
		originKey:    originKey,
		instanceID:   instanceID,
		ttl:          ttl,
		decoyTimeout: decoyTimeout,
		client: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        64,
				MaxIdleConnsPerHost: 32,
				IdleConnTimeout:     90 * time.Second,
			},
		},
		logger:           logger,
		localEscalations: make(map[netip.Prefix]localEscalationEntry),
		nowFn:            time.Now,
	}
}

func visitorPrefix(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap()
	if addr.Is4() {
		return netip.PrefixFrom(addr, 32)
	}
	return netip.PrefixFrom(addr, 64).Masked()
}

func visitorEntryString(addr netip.Addr) string {
	p := visitorPrefix(addr)
	if p.Addr().Is4() {
		return p.Addr().String()
	}
	return p.String()
}

func (s *ConfigStore) RecordLocalEscalation(addr netip.Addr, ok bool, persistedRev int64, escalate bool) {
	if !ok || (persistedRev <= 0 && !escalate) {
		return
	}
	prefix := visitorPrefix(addr)
	now := s.nowFn()
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, exists := s.localEscalations[prefix]
	if len(s.localEscalations) >= maxLocalEscalations && !exists {
		for k, v := range s.localEscalations {
			if !now.Before(v.expiresAt) {
				delete(s.localEscalations, k)
			}
		}
		if len(s.localEscalations) >= maxLocalEscalations {
			var oldestKey netip.Prefix
			var oldestTime time.Time
			first := true
			for k, v := range s.localEscalations {
				if first || v.recordedAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.recordedAt
					first = false
				}
			}
			if !first {
				delete(s.localEscalations, oldestKey)
			}
		}
	}
	// Use only the server-persisted revision so passes minted here stay valid
	// across other instances and after the next config refresh.
	nextRev := prev.rev
	if persistedRev > nextRev {
		nextRev = persistedRev
	}
	s.localEscalations[prefix] = localEscalationEntry{
		rev:        nextRev,
		escalated:  prev.escalated || escalate,
		recordedAt: now,
		expiresAt:  now.Add(s.ttl),
	}
}

func (s *ConfigStore) LocalEscalation(addr netip.Addr, ok bool) (localEscalationEntry, bool) {
	if !ok {
		return localEscalationEntry{}, false
	}
	prefix := visitorPrefix(addr)
	now := s.nowFn()
	s.mu.RLock()
	entry, exists := s.localEscalations[prefix]
	s.mu.RUnlock()
	if !exists {
		return localEscalationEntry{}, false
	}
	if !now.Before(entry.expiresAt) {
		s.mu.Lock()
		if cur, still := s.localEscalations[prefix]; still && !now.Before(cur.expiresAt) {
			delete(s.localEscalations, prefix)
		}
		s.mu.Unlock()
		return localEscalationEntry{}, false
	}
	return entry, true
}

func (s *ConfigStore) Now() time.Time {
	return s.nowFn()
}

func (s *ConfigStore) IncRequests() {
	s.requests.Add(1)
}

func (s *ConfigStore) RequestCount() int64 {
	return s.requests.Load()
}

// Start performs an immediate check-in so Superagent marks the callout active,
// then refreshes config periodically until ctx is cancelled.
func (s *ConfigStore) Start(ctx context.Context) {
	if s.siteKey == "" {
		s.logger.Warn("SUPERAGENT_SITE_KEY is empty; Site Guard callout failing open")
		return
	}
	s.Refresh(ctx)
	ticker := time.NewTicker(s.ttl)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.Refresh(ctx)
			}
		}
	}()
}

// Current returns the cached config (or nil if unavailable/unauthorized).
func (s *ConfigStore) Current() *SiteConfig {
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	return cfg
}

// Refresh fetches fresh config from Superagent and reports the running request total.
func (s *ConfigStore) Refresh(ctx context.Context) {
	if s.siteKey == "" {
		return
	}
	fetchedAt := s.nowFn()
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(
		reqCtx,
		http.MethodGet,
		s.baseURL+"/api/site-guard/v1/config",
		nil,
	)
	if err != nil {
		s.logger.Warn("failed to build config request", "error", err)
		return
	}
	req.Header.Set("Authorization", "Bearer "+s.siteKey)
	req.Header.Set("x-site-guard-instance", s.instanceID)
	req.Header.Set("x-site-guard-version", packageVersion)
	req.Header.Set("x-site-guard-requests", strconv.FormatInt(s.requests.Load(), 10))
	req.Header.Set("Cache-Control", "no-store")

	resp, err := s.client.Do(req)
	if err != nil {
		s.logger.Warn("failed to fetch Site Guard config; keeping cached config", "error", err)
		return
	}
	defer resp.Body.Close()

	// A rejected key was rotated or its site deleted: stop enforcing and fail open.
	if resp.StatusCode == http.StatusUnauthorized {
		s.mu.Lock()
		s.cfg = nil
		s.expires = s.nowFn().Add(s.ttl)
		clear(s.localEscalations)
		s.mu.Unlock()
		s.logger.Warn("Site Guard site key rejected (401); failing open")
		return
	}
	if resp.StatusCode != http.StatusOK {
		s.logger.Warn("unexpected Site Guard config status", "status", resp.StatusCode)
		return
	}

	var next SiteConfig
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&next); err != nil {
		s.logger.Warn("failed to decode Site Guard config", "error", err)
		return
	}
	next.parsedAllowlist = parseIPList(next.Allowlist)
	next.parsedBlocked = parseIPList(next.Blocked)
	next.parsedEscalated = parseIPList(next.Escalated)
	next.parsedUnblocked = parseIPList(next.Unblocked)

	now := s.nowFn()
	s.mu.Lock()
	s.cfg = &next
	s.expires = now.Add(s.ttl)
	for k, v := range s.localEscalations {
		if v.recordedAt.Before(fetchedAt) || !now.Before(v.expiresAt) {
			delete(s.localEscalations, k)
		}
	}
	s.mu.Unlock()
}

// DecoyRequest mirrors the payload accepted by POST /api/site-guard/v1/decoy.
type DecoyRequest struct {
	DecoyID       string  `json:"decoy_id"`
	Evasion       bool    `json:"evasion"`
	Method        string  `json:"method"`
	URL           string  `json:"url"`
	ClientIP      *string `json:"client_ip"`
	Country       *string `json:"country"`
	UserAgent     *string `json:"user_agent"`
	Authorization *string `json:"authorization"`
	Body          *string `json:"body,omitempty"`
	ContentType   *string `json:"content_type,omitempty"`
	Origin        *string `json:"origin,omitempty"`
	SecFetchSite  *string `json:"sec_fetch_site,omitempty"`
	Trip          *string `json:"trip"`
	Passed        bool    `json:"passed,omitempty"`
	Scanner       bool    `json:"scanner"`
}

// FetchDecoy calls Superagent's decoy endpoint with a tight timeout so we never
// overrun GCP Service Extensions' 1.0s callout timeout.
func (s *ConfigStore) FetchDecoy(ctx context.Context, payload DecoyRequest) (*DecoyReply, error) {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, s.decoyTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(
		reqCtx,
		http.MethodPost,
		s.baseURL+"/api/site-guard/v1/decoy",
		bytes.NewReader(bodyBytes),
	)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.siteKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("decoy endpoint returned status %d", resp.StatusCode)
	}
	var reply DecoyReply
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&reply); err != nil {
		return nil, err
	}
	return &reply, nil
}

func validWorkBits(bits int, fallback int) int {
	if bits >= 12 && bits <= 22 {
		return bits
	}
	return fallback
}

func hasLeadingZeroBits(sum [32]byte, bits int) bool {
	full := bits / 8
	for i := 0; i < full; i++ {
		if sum[i] != 0 {
			return false
		}
	}
	rem := bits % 8
	return rem == 0 || sum[full] < byte(1<<(8-rem))
}

func blockRevision(cfg *SiteConfig, entry string) int64 {
	if cfg == nil || cfg.BlockRevisions == nil {
		return 0
	}
	if rev := cfg.BlockRevisions[entry]; rev > 0 {
		return rev
	}
	return 0
}

func (s *ConfigStore) passHMAC(entry string, rev int64, bits int, expires int64) string {
	mac := hmac.New(sha256.New, []byte("superagent-pass:"+s.siteKey))
	fmt.Fprintf(mac, "%s|%d|%d|%d", entry, rev, bits, expires)
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *ConfigStore) hasValidPassCookie(cookieHeader string, entry string, rev int64, bits int, ttl int64) bool {
	m := passCookieRe.FindStringSubmatch(cookieHeader)
	if len(m) != 4 {
		return false
	}
	expires, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return false
	}
	now := s.nowFn().Unix()
	if expires <= now || expires > now+ttl+60 {
		return false
	}
	expectedSig := s.passHMAC(entry, rev, bits, expires)
	if !hmac.Equal([]byte(m[2]), []byte(expectedSig)) {
		return false
	}
	sum := sha256.Sum256([]byte(m[1] + "." + m[2] + "." + m[3]))
	return hasLeadingZeroBits(sum, bits)
}

func (s *ConfigStore) buildChallengeHTML(entry string, rev int64, bits int, ttl int64) (html string, csp string) {
	expires := s.nowFn().Unix() + ttl
	token := fmt.Sprintf("%d.%s", expires, s.passHMAC(entry, rev, bits, expires))
	var nonceBytes [16]byte
	_, _ = rand.Read(nonceBytes[:])
	scriptNonce := hex.EncodeToString(nonceBytes[:])
	tokenJSON, _ := json.Marshal(token)
	script := fmt.Sprintf(
		`(async()=>{const t=%s,e=new TextEncoder(),b=%d,f=b>>3,m=1<<(8-(b&7)),B=64,ok=a=>{for(let i=0;i<f;i++)if(a[i])return 0;return(b&7)?a[f]<m:1};for(let n=0;;n+=B){const hs=await Promise.all(Array.from({length:B},(_,i)=>crypto.subtle.digest("SHA-256",e.encode(t+"."+(n+i)))));for(let i=0;i<B;i++)if(ok(new Uint8Array(hs[i]))){document.cookie="%s="+t+"."+(n+i)+"; Max-Age=%d; Path=/; Secure; SameSite=Lax";location.reload();return}}})();`,
		string(tokenJSON),
		bits,
		passCookieName,
		ttl,
	)
	html = fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>One moment…</title>
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:28rem;margin:20vh auto;padding:0 1rem;color:#222}</style>
</head>
<body>
<p>Checking your browser before you continue. This takes a moment.</p>
<noscript><p>Turn on JavaScript and reload this page to continue.</p></noscript>
<script nonce="%s">%s</script>
</body>
</html>
`, scriptNonce, script)
	csp = fmt.Sprintf(
		"default-src 'none'; script-src 'nonce-%s'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
		scriptNonce,
	)
	return html, csp
}

func extractTripCookie(cookieHeader string) string {
	m := tripCookieRe.FindStringSubmatch(cookieHeader)
	if len(m) == 2 {
		return m[1]
	}
	return ""
}

func constantTimeEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func hasScannerSecret(header string, secret string) bool {
	if header == "" || secret == "" {
		return false
	}
	matched := false
	for _, token := range strings.FieldsFunc(header, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
	}) {
		if constantTimeEqual(token, secret) {
			matched = true
		}
	}
	return matched
}

func matchDecoyExact(decoys []Decoy, pathname string) *Decoy {
	for i := range decoys {
		d := &decoys[i]
		if d.Match == "exact" {
			if pathname == d.Path {
				return d
			}
			continue
		}
		base := strings.TrimRight(d.Path, "/")
		if pathname == base || strings.HasPrefix(pathname, base+"/") {
			return d
		}
	}
	return nil
}

// normalizePath mirrors normalizePath() in packages/site-guard/index.mjs.
func normalizePath(raw string) string {
	path := raw
	for round := 0; round < 3; round++ {
		next, err := url.PathUnescape(path)
		if err != nil {
			next = hexEscapeRe.ReplaceAllStringFunc(path, func(m string) string {
				v, parseErr := strconv.ParseUint(m[1:], 16, 8)
				if parseErr != nil {
					return m
				}
				return string(rune(v))
			})
		}
		if next == path {
			break
		}
		path = next
	}
	path = strings.ReplaceAll(path, `\`, "/")
	parts := strings.Split(path, "/")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		segment := part
		if idx := strings.IndexByte(segment, ';'); idx >= 0 {
			segment = segment[:idx]
		}
		if segment == "" || segment == "." {
			continue
		}
		if segment == ".." {
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			continue
		}
		trimmed := strings.TrimRightFunc(segment, func(r rune) bool {
			return r == '.' || r == 0 || r == ' ' || r == '\t' || r == '\r' || r == '\n'
		})
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return strings.ToLower("/" + strings.Join(out, "/"))
}

func matchDecoyEvasion(decoys []Decoy, pathname string) *Decoy {
	norm := normalizePath(pathname)
	for i := range decoys {
		d := &decoys[i]
		base := strings.TrimSuffix(strings.ToLower(d.Path), "/")
		if norm == base || strings.HasPrefix(norm, base+"/") {
			return d
		}
	}
	return nil
}

func isTokenResponse(response string) bool {
	switch response {
	case "internal_api", "mcp", "debug_json", "graphql":
		return true
	default:
		return false
	}
}

func isBodyResponse(response string) bool {
	switch response {
	case "mcp", "graphql":
		return true
	default:
		return false
	}
}

func isJSONContentType(value string) bool {
	media := value
	if idx := strings.IndexByte(media, ';'); idx >= 0 {
		media = media[:idx]
	}
	media = strings.TrimSpace(strings.ToLower(media))
	return media == "application/json" ||
		(strings.HasPrefix(media, "application/") && strings.HasSuffix(media, "+json"))
}

func isCrossSiteRequest(authority, origin, secFetchSite string) bool {
	if strings.EqualFold(strings.TrimSpace(secFetchSite), "cross-site") {
		return true
	}
	trimmed := strings.TrimSpace(origin)
	if trimmed == "" {
		return false
	}
	if strings.EqualFold(trimmed, "null") {
		return true
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Hostname() == "" {
		return true
	}
	return !strings.EqualFold(parsed.Hostname(), stripHostPort(authority))
}

func shouldCaptureDecoyBody(decoy *Decoy, method, authority, contentType, origin, secFetchSite string) bool {
	if decoy == nil || !strings.EqualFold(method, http.MethodPost) || !isBodyResponse(decoy.Response) {
		return false
	}
	if decoy.Response == "mcp" {
		return isJSONContentType(contentType) && !isCrossSiteRequest(authority, origin, secFetchSite)
	}
	return true
}

func carriesDecoyToken(decoy *Decoy, authHeader string) bool {
	if !isTokenResponse(decoy.Response) {
		return false
	}
	auth := strings.TrimSpace(authHeader)
	if len(auth) >= 7 && strings.EqualFold(auth[:7], "bearer ") {
		auth = strings.TrimSpace(auth[7:])
	}
	return tokenRe.MatchString(auth)
}

func isOriginFirst(response string) bool {
	switch response {
	case "ai_api", "mcp", "internal_api", "ollama_api", "graphql":
		return true
	default:
		return false
	}
}

func isJSON404Real(response string) bool {
	switch response {
	case "ai_api", "mcp", "ollama_api", "graphql":
		return true
	default:
		return false
	}
}

func isDecoyRoot(decoy *Decoy, pathname string) bool {
	return pathname == decoy.Path || pathname+"/" == decoy.Path
}

func originHasNothing(statusCode int, contentType string, decoy *Decoy) bool {
	if isJSON404Real(decoy.Response) {
		if statusCode == http.StatusMethodNotAllowed {
			return true
		}
		if statusCode != http.StatusNotFound && statusCode != http.StatusGone {
			return false
		}
		return !strings.Contains(strings.ToLower(contentType), "json")
	}
	return statusCode == http.StatusNotFound || statusCode == http.StatusGone
}

func stripHostPort(authority string) string {
	host := strings.TrimSpace(authority)
	if host == "" {
		return ""
	}
	if u, err := url.Parse("https://" + host); err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	return strings.ToLower(host)
}

func hostMatchesSite(authority string, siteHostname string) bool {
	if siteHostname == "" {
		return true
	}
	return stripHostPort(authority) == strings.ToLower(strings.TrimSpace(siteHostname))
}
