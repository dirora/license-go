// Package license is the Dirora software-licensing client for Go.
//
// Your shop sells the software; this package lets the software activate a
// licence (with a key, or by signing in with the customer's account), check
// in, take a floating seat, start a trial, work offline, report usage, and
// find and download updates — trusting only answers signed with your shop's
// key.
//
// Quick start:
//
//	c, err := license.New(license.Config{
//		Tenant:       "your-shop",               // shop subdomain or id
//		PublicKeyHex: "79b5…",                   // Admin › Licences › For developers
//		AppVersion:   "2.4.0",
//		BuildDate:    time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
//		CachePath:    filepath.Join(configDir, "licence.json"),
//	})
//	tok, err := c.Activate(ctx, key, license.ActivateOptions{})
//	...
//	state := c.Check(ctx) // on every start: cached token, online when due
//	if !state.CanRun { ... }
package license

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// DefaultBaseURL is the public licence API.
const DefaultBaseURL = "https://api.dirora.com/api/licenses/v"

// Config configures a Client.
type Config struct {
	// BaseURL of the licence API (default DefaultBaseURL).
	BaseURL string
	// Tenant is your shop: its subdomain or id.
	Tenant string
	// PublicKeyHex is your shop's Ed25519 public key (64 hex characters).
	// Embed it in the app; never fetch it at run time.
	PublicKeyHex string
	// ExtraPublicKeysHex are further keys to accept — during a key
	// rotation, ship both the old and the new key.
	ExtraPublicKeysHex []string
	// ProductID is your product's id (trials and sign-in need it).
	ProductID string
	// SKU names the product for sign-in instead of ProductID (a SKU stays
	// the same when the shop renames the product). Used when ProductID is
	// empty. A licence on any plan of the product signs in.
	SKU string
	// Fingerprint identifies this machine (default: MachineFingerprint(Tenant)).
	Fingerprint string
	// MachineLabel is shown to the customer in their account (default: hostname).
	MachineLabel string
	// AppVersion is this build's version, sent on check-ins.
	AppVersion string
	// BuildDate is when this build was released; a lapsed licence (or one
	// whose updates period ended) may only run builds released on or before
	// its updates_until.
	BuildDate time.Time
	// CachePath stores the last signed answer for offline use ("" = no cache).
	CachePath string
	// DisableHardwareInfo stops sending hashed hardware components and the
	// virtual-machine flag (the shop may then not recognise a changed machine).
	DisableHardwareInfo bool
	// HTTPClient (default: 30 s timeout).
	HTTPClient *http.Client
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Client talks to the licence API for one product installation.
type Client struct {
	cfg  Config
	keys map[string]ed25519.PublicKey // kid → key
	http *http.Client
	now  func() time.Time

	mu     sync.Mutex
	key    string // licence key ("" for sign-in)
	secret string // activation secret of a signed-in machine
	hw     *HardwareInfo
}

// Token is a verified licence answer.
type Token struct {
	Version            int      `json:"v"`
	LicenseID          string   `json:"license_id"`
	ProductID          string   `json:"product_id"`
	TenantID           string   `json:"tenant_id"`
	MachineFingerprint string   `json:"machine_fingerprint"`
	Status             string   `json:"status"` // valid | lapsed | blocked
	Reason             string   `json:"reason,omitempty"`
	LicenseType        string   `json:"license_type"` // perpetual | subscription | trial
	ExpiresAt          string   `json:"expires_at,omitempty"`
	UpdatesPolicy      string   `json:"updates_policy"`
	UpdatesUntil       string   `json:"updates_until,omitempty"`
	SupportPolicy      string   `json:"support_policy"`
	SupportUntil       string   `json:"support_until,omitempty"`
	Features           []string `json:"features"`
	IssuedAt           string   `json:"issued_at"`
	CheckinAfter       string   `json:"checkin_after"`
	ValidUntil         string   `json:"valid_until"`
	Nonce              string   `json:"nonce,omitempty"`
	// LicenseModel: node_locked, or floating — a floating answer is a
	// lease: renew it (Check) before ValidUntil and Release it on exit.
	LicenseModel string `json:"license_model,omitempty"`
	// Auth: key (activated with the licence key) or user (signed in).
	Auth  string `json:"auth,omitempty"`
	Seats int    `json:"seats,omitempty"`
	// Offline: activated with a licence file; no check-ins.
	Offline bool `json:"offline,omitempty"`
	// SKU of the licence's current plan; empty when the product has none.
	SKU string `json:"sku,omitempty"`
}

// SignedToken is the wire form: the payload bytes and their signature.
// Kid names the key that signed it.
type SignedToken struct {
	Alg       string `json:"alg"`
	Kid       string `json:"kid,omitempty"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// APIError is a refusal from the licence API. Code is stable (see the
// Code* constants); Message is English, for logs.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("licence API %d %s: %s", e.Status, e.Code, e.Message)
}

// Stable error codes.
const (
	CodeInvalidRequest         = "invalid_request"
	CodeTenantNotFound         = "tenant_not_found"
	CodeLicenseNotFound        = "license_not_found"
	CodeKeyReplaced            = "key_replaced"
	CodeLicenseBlocked         = "license_blocked"
	CodeActivationLimit        = "activation_limit_reached"
	CodeActivationCodeRequired = "activation_code_required"
	CodeActivationCodeInvalid  = "activation_code_invalid"
	CodeMachineNotActivated    = "machine_not_activated"
	CodeReleaseNotFound        = "release_not_found"
	CodeUpdateNotCovered       = "update_not_covered"
	CodeFileUnavailable        = "file_unavailable"
	CodeVirtualMachine         = "virtual_machine_not_allowed"
	CodeNoSeatAvailable        = "no_seat_available"
	CodeTrialNotAvailable      = "trial_not_available"
	CodeTrialLimit             = "trial_limit_reached"
	CodeSignInRequired         = "sign_in_required"
	CodeDeviceCodeInvalid      = "device_code_invalid"
	CodeNoSeat                 = "no_seat"
	CodeUsageLimit             = "usage_limit_reached"
	CodeMeterNotFound          = "meter_not_found"
	CodeRateLimited            = "rate_limited"
)

// ErrBadSignature: the answer was not signed by your shop's key, or not
// for this request and machine.
var ErrBadSignature = errors.New("licence answer signature does not verify")

// KeyID is a public key's id: the first 16 hex characters of its SHA-256.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:])[:16]
}

func parseKey(h string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(h))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("license: public keys must be 64 hex characters")
	}
	return ed25519.PublicKey(b), nil
}

// New creates a Client.
func New(cfg Config) (*Client, error) {
	if cfg.Tenant == "" {
		return nil, errors.New("license: Tenant is required")
	}
	keys := map[string]ed25519.PublicKey{}
	for _, h := range append([]string{cfg.PublicKeyHex}, cfg.ExtraPublicKeysHex...) {
		k, err := parseKey(h)
		if err != nil {
			return nil, err
		}
		keys[KeyID(k)] = k
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.Fingerprint == "" {
		fp, err := MachineFingerprint(cfg.Tenant)
		if err != nil {
			return nil, fmt.Errorf("license: machine fingerprint: %w", err)
		}
		cfg.Fingerprint = fp
	}
	if cfg.MachineLabel == "" {
		cfg.MachineLabel, _ = os.Hostname()
	}
	c := &Client{cfg: cfg, keys: keys, http: cfg.HTTPClient, now: cfg.Now}
	if c.http == nil {
		c.http = &http.Client{Timeout: 30 * time.Second}
	}
	if c.now == nil {
		c.now = func() time.Time { return time.Now().UTC() }
	}
	if f, err := c.loadCache(); err == nil && f != nil {
		c.key, c.secret = f.Key, f.Secret
	}
	return c, nil
}

// Platform is this OS as the licence API names it.
func Platform() string {
	switch runtime.GOOS {
	case "darwin":
		return "macos"
	case "windows", "linux", "android", "ios":
		return runtime.GOOS
	}
	return "any"
}

// Arch is this CPU as the licence API names it.
func Arch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x64"
	case "arm64":
		return "arm64"
	case "386":
		return "x86"
	}
	return "any"
}

// verifyBytes checks a signature with the key named by kid (or, without
// a kid, any configured key) and returns the payload bytes.
func verifyBytes(keys map[string]ed25519.PublicKey, kid, payload, signature string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return nil, ErrBadSignature
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrBadSignature
	}
	if kid != "" {
		if k, ok := keys[kid]; ok && ed25519.Verify(k, raw, sig) {
			return raw, nil
		}
		return nil, ErrBadSignature
	}
	for _, k := range keys {
		if ed25519.Verify(k, raw, sig) {
			return raw, nil
		}
	}
	return nil, ErrBadSignature
}

// Verify checks a signed answer against the shop's keys and returns its
// payload. It does not check dates — see Token.CanRun.
func (c *Client) Verify(st SignedToken) (*Token, error) {
	raw, err := verifyBytes(c.keys, st.Kid, st.Payload, st.Signature)
	if err != nil {
		return nil, err
	}
	var t Token
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, fmt.Errorf("parse licence payload: %w", err)
	}
	return &t, nil
}

// VerifyToken checks st against one public key and parses the payload.
func VerifyToken(pub ed25519.PublicKey, st SignedToken) (*Token, error) {
	c := &Client{keys: map[string]ed25519.PublicKey{KeyID(pub): pub}}
	if st.Kid != "" && st.Kid != KeyID(pub) {
		return nil, ErrBadSignature
	}
	return c.Verify(st)
}

func parseTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil
}

// HasFeature reports whether the licence grants a feature flag.
func (t *Token) HasFeature(name string) bool {
	for _, f := range t.Features {
		if f == name {
			return true
		}
	}
	return false
}

// IsTrial reports a trial licence; TrialDaysLeft how many days remain.
func (t *Token) IsTrial() bool { return t.LicenseType == "trial" }

// TrialDaysLeft is the days left of a trial (0 when it ended or isn't one).
func (t *Token) TrialDaysLeft(now time.Time) int {
	end, ok := parseTime(t.ExpiresAt)
	if !t.IsTrial() || !ok || !now.Before(end) {
		return 0
	}
	return int(end.Sub(now).Hours()/24) + 1
}

// CoversBuild reports whether a build released at buildDate is within the
// licence's updates period (always true for lifetime updates).
func (t *Token) CoversBuild(buildDate time.Time) bool {
	if t.UpdatesPolicy != "term" {
		return true
	}
	until, ok := parseTime(t.UpdatesUntil)
	return ok && !buildDate.After(until)
}

// CanRun is the gate to call before the software starts working: the
// answer is for this machine, not blocked, still within its offline grace
// (or lease), the clock was not turned back, and — for a lapsed licence or
// an ended updates period — the build is one the licence covers.
func (t *Token) CanRun(fingerprint string, buildDate, now time.Time) bool {
	if t.Status == "blocked" || t.MachineFingerprint != fingerprint {
		return false
	}
	validUntil, ok := parseTime(t.ValidUntil)
	if !ok || now.After(validUntil) {
		return false
	}
	if issued, ok := parseTime(t.IssuedAt); ok && now.Before(issued.Add(-10*time.Minute)) {
		return false // clock set back
	}
	if t.Status == "lapsed" || t.UpdatesPolicy == "term" {
		return buildDate.IsZero() || t.CoversBuild(buildDate)
	}
	return t.Status == "valid"
}

// NeedsCheckin reports whether the app should check in online now.
func (t *Token) NeedsCheckin(now time.Time) bool {
	after, ok := parseTime(t.CheckinAfter)
	return !ok || !now.Before(after)
}

// ── HTTP ────────────────────────────────────────────────────────────

func newNonce() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (c *Client) post(ctx context.Context, path string, body any) (*http.Response, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.BaseURL+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		defer resp.Body.Close()
		var e struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&e)
		return nil, &APIError{Status: resp.StatusCode, Code: e.Error, Message: e.Message}
	}
	return resp, nil
}

func (c *Client) postJSON(ctx context.Context, path string, body, out any) error {
	resp, err := c.post(ctx, path, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode licence answer: %w", err)
	}
	return nil
}

// hardware returns the hashed components and VM flag (cached).
func (c *Client) hardware() *HardwareInfo {
	if c.cfg.DisableHardwareInfo {
		return &HardwareInfo{Components: map[string]string{}}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hw == nil {
		hw := CollectHardware(c.cfg.Tenant)
		c.hw = &hw
	}
	return c.hw
}

// clientInfo is what every app call reports about the machine.
func (c *Client) clientInfo(body map[string]any, nonce string) map[string]any {
	hw := c.hardware()
	body["tenant"] = c.cfg.Tenant
	body["machine_fingerprint"] = c.cfg.Fingerprint
	body["machine_label"] = c.cfg.MachineLabel
	body["platform"] = Platform()
	body["app_version"] = c.cfg.AppVersion
	body["components"] = hw.Components
	body["virtual"] = hw.Virtual
	if nonce != "" {
		body["nonce"] = nonce
	}
	return body
}

// credential adds the licence key or the sign-in secret.
func (c *Client) credential(body map[string]any) (map[string]any, error) {
	c.mu.Lock()
	key, secret := c.key, c.secret
	c.mu.Unlock()
	switch {
	case secret != "":
		body["activation_secret"] = secret
	case key != "":
		body["license_key"] = key
	default:
		return nil, &APIError{Code: CodeMachineNotActivated, Message: "no licence activated on this machine"}
	}
	return body, nil
}

// acceptToken verifies a signed answer for this request and machine and
// stores it.
func (c *Client) acceptToken(st SignedToken, nonce string, f cacheFile) (*Token, error) {
	tok, err := c.Verify(st)
	if err != nil {
		return nil, err
	}
	// Bound to this request and machine: a replayed or redirected answer
	// fails here.
	if tok.Nonce != nonce || tok.MachineFingerprint != c.cfg.Fingerprint {
		return nil, ErrBadSignature
	}
	f.Token = st
	if err := c.saveCache(f); err != nil {
		return tok, err
	}
	return tok, nil
}

func (c *Client) tokenCall(ctx context.Context, path string, body map[string]any, f cacheFile) (*Token, error) {
	nonce := newNonce()
	var out struct {
		Data SignedToken `json:"data"`
	}
	if err := c.postJSON(ctx, path, c.clientInfo(body, nonce), &out); err != nil {
		return nil, err
	}
	return c.acceptToken(out.Data, nonce, f)
}

// ActivateOptions are the optional inputs of Activate.
type ActivateOptions struct {
	// ActivationCode is the one-time code from the owner's account, when the
	// product requires one for new machines.
	ActivationCode string
}

// Activate registers this machine on the licence key and stores the answer.
// For a floating licence it takes a seat (a lease).
func (c *Client) Activate(ctx context.Context, licenseKey string, opts ActivateOptions) (*Token, error) {
	key := strings.ToUpper(strings.TrimSpace(licenseKey))
	tok, err := c.tokenCall(ctx, "/activate", map[string]any{"license_key": key, "activation_code": opts.ActivationCode}, cacheFile{Key: key})
	if err == nil || errors.Is(err, ErrCacheWrite) {
		c.mu.Lock()
		c.key, c.secret = key, ""
		c.mu.Unlock()
	}
	return tok, err
}

// Validate checks in online (and renews a floating seat).
func (c *Client) Validate(ctx context.Context) (*Token, error) {
	body, err := c.credential(map[string]any{})
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	f := cacheFile{Key: c.key, Secret: c.secret}
	c.mu.Unlock()
	return c.tokenCall(ctx, "/validate", body, f)
}

// Deactivate frees this machine's place on the licence and forgets the
// licence (key or sign-in) on this machine.
func (c *Client) Deactivate(ctx context.Context) error {
	if err := c.Release(ctx); err != nil {
		return err
	}
	c.mu.Lock()
	c.key, c.secret = "", ""
	c.mu.Unlock()
	if c.cfg.CachePath != "" {
		_ = os.Remove(c.cfg.CachePath)
	}
	return nil
}

// Release frees a floating seat when the app closes, keeping the licence
// on the machine (the next Check takes a seat again). For node-locked
// licences it deactivates the machine — prefer Deactivate there.
func (c *Client) Release(ctx context.Context) error {
	body, err := c.credential(map[string]any{})
	if err != nil {
		return nil
	}
	body["tenant"] = c.cfg.Tenant
	body["machine_fingerprint"] = c.cfg.Fingerprint
	resp, err := c.post(ctx, "/deactivate", body)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// State is what Check found.
type State struct {
	Token  *Token
	CanRun bool
	// Online is false when the answer came from the cache (offline).
	Online bool
	// Err is the online error, if the check-in failed.
	Err error
}

// Check is the start-up routine: use the cached answer while it is fresh,
// check in online when due, and fall back to the cache while it is within
// its offline grace. Call it again before a floating lease runs out.
func (c *Client) Check(ctx context.Context) State {
	now := c.now()
	cached, _ := c.cachedToken()
	if cached != nil && (cached.Offline || !cached.NeedsCheckin(now)) {
		return State{Token: cached, CanRun: cached.CanRun(c.cfg.Fingerprint, c.cfg.BuildDate, now)}
	}
	tok, err := c.Validate(ctx)
	if err == nil {
		return State{Token: tok, Online: true, CanRun: tok.CanRun(c.cfg.Fingerprint, c.cfg.BuildDate, c.now())}
	}
	var api *APIError
	if errors.As(err, &api) && api.Status > 0 && api.Status < 500 && api.Status != http.StatusTooManyRequests {
		// The server refused (replaced key, machine removed, no free
		// floating seat…): no fallback.
		return State{Err: err}
	}
	if cached != nil {
		return State{Token: cached, Err: err, CanRun: cached.CanRun(c.cfg.Fingerprint, c.cfg.BuildDate, now)}
	}
	return State{Err: err}
}

// ── Updates ─────────────────────────────────────────────────────────

// ManifestRelease is a version in a signed update manifest.
type ManifestRelease struct {
	Version    string `json:"version"`
	Channel    string `json:"channel"`
	ReleasedAt string `json:"released_at"`
	FileID     string `json:"file_id,omitempty"`
	FileName   string `json:"file_name,omitempty"`
	FileSize   int64  `json:"file_size,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
}

// UpdateInfo is the verified answer of CheckForUpdate.
type UpdateInfo struct {
	UpdateAvailable bool `json:"update_available"`
	// Latest: the newest version this licence may install (nil: none).
	Latest *ManifestRelease `json:"latest"`
	// NewerBlocked: a newer version outside the updates period (renew to get it).
	NewerBlocked *ManifestRelease `json:"newer_blocked"`
	Kind         string           `json:"kind"`
	Machine      string           `json:"machine_fingerprint"`
	Nonce        string           `json:"nonce"`
}

// CheckForUpdate asks for the newest version this licence may install.
// channel is "stable" (default) or "beta". The answer is verified against
// the shop's keys; download Latest with Download(ctx, *Latest, w).
func (c *Client) CheckForUpdate(ctx context.Context, channel string) (*UpdateInfo, error) {
	body, err := c.credential(map[string]any{
		"tenant": c.cfg.Tenant, "machine_fingerprint": c.cfg.Fingerprint,
		"current_version": c.cfg.AppVersion, "platform": Platform(), "arch": Arch(), "channel": channel,
	})
	if err != nil {
		return nil, err
	}
	nonce := newNonce()
	body["nonce"] = nonce
	var out struct {
		Data struct {
			Manifest *SignedToken `json:"manifest"`
		} `json:"data"`
	}
	if err := c.postJSON(ctx, "/updates/check", body, &out); err != nil {
		return nil, err
	}
	if out.Data.Manifest == nil {
		return nil, ErrBadSignature
	}
	raw, err := verifyBytes(c.keys, out.Data.Manifest.Kid, out.Data.Manifest.Payload, out.Data.Manifest.Signature)
	if err != nil {
		return nil, err
	}
	var info UpdateInfo
	if err := json.Unmarshal(raw, &info); err != nil || info.Kind != "update" || info.Nonce != nonce || info.Machine != c.cfg.Fingerprint {
		return nil, ErrBadSignature
	}
	return &info, nil
}

// ErrChecksum: the downloaded file does not match the signed SHA-256.
var ErrChecksum = errors.New("downloaded file checksum mismatch")

// Download streams a release file to w and checks it against the SHA-256
// from the signed update manifest. Write to a temporary file and only
// install it when Download returns nil.
func (c *Client) Download(ctx context.Context, rel ManifestRelease, w io.Writer) error {
	body, err := c.credential(map[string]any{
		"tenant": c.cfg.Tenant, "machine_fingerprint": c.cfg.Fingerprint, "file_id": rel.FileID,
	})
	if err != nil {
		return err
	}
	resp, err := c.post(ctx, "/releases/download", body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, h), resp.Body); err != nil {
		return err
	}
	want := strings.ToLower(rel.SHA256)
	if want == "" {
		want = strings.ToLower(resp.Header.Get("X-Checksum-SHA256"))
	}
	if want != "" && want != hex.EncodeToString(h.Sum(nil)) {
		return ErrChecksum
	}
	return nil
}

// ── Cache ───────────────────────────────────────────────────────────

// ErrCacheWrite wraps a failure to store the answer on disk.
var ErrCacheWrite = errors.New("licence cache write failed")

type cacheFile struct {
	Key    string      `json:"license_key,omitempty"`
	Secret string      `json:"activation_secret,omitempty"`
	Token  SignedToken `json:"token"`
	// PendingOffline is the nonce of the offline request this machine
	// last wrote; only the matching licence file is accepted.
	PendingOffline string `json:"pending_offline_nonce,omitempty"`
}

func (c *Client) saveCache(f cacheFile) error {
	if c.cfg.CachePath == "" {
		return nil
	}
	b, _ := json.Marshal(f)
	if err := os.MkdirAll(filepath.Dir(c.cfg.CachePath), 0o700); err != nil {
		return fmt.Errorf("%w: %v", ErrCacheWrite, err)
	}
	tmp := c.cfg.CachePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("%w: %v", ErrCacheWrite, err)
	}
	if err := os.Rename(tmp, c.cfg.CachePath); err != nil {
		return fmt.Errorf("%w: %v", ErrCacheWrite, err)
	}
	return nil
}

func (c *Client) loadCache() (*cacheFile, error) {
	if c.cfg.CachePath == "" {
		return nil, nil
	}
	b, err := os.ReadFile(c.cfg.CachePath)
	if err != nil {
		return nil, err
	}
	var f cacheFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

// cachedToken returns the stored answer if it still verifies (a cache file
// edited by hand fails here).
func (c *Client) cachedToken() (*Token, error) {
	f, err := c.loadCache()
	if err != nil || f == nil || f.Token.Payload == "" {
		return nil, err
	}
	return c.Verify(f.Token)
}

// LicenseKey is the activated key ("" when none, or signed in).
func (c *Client) LicenseKey() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.key
}

// SignedIn reports whether this machine is signed in (user licensing).
func (c *Client) SignedIn() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.secret != ""
}
