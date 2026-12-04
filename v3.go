package license

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ── Trials ──────────────────────────────────────────────────────────

// StartTrial starts (or resumes) this machine's free trial of the product
// (Config.ProductID). Each machine gets one trial; asking again returns the
// same one. The trial licence is stored like an activated key — Check
// works as usual and Token.IsTrial / TrialDaysLeft tell the app it's a
// trial. When it ends, the answer is blocked with Reason "trial_ended".
func (c *Client) StartTrial(ctx context.Context, email string) (*Token, error) {
	if c.cfg.ProductID == "" {
		return nil, errors.New("license: Config.ProductID is required for trials")
	}
	nonce := newNonce()
	var out struct {
		Data struct {
			LicenseKey string      `json:"license_key"`
			Token      SignedToken `json:"token"`
		} `json:"data"`
	}
	body := c.clientInfo(map[string]any{"product_id": c.cfg.ProductID, "email": email}, nonce)
	if err := c.postJSON(ctx, "/trials/start", body, &out); err != nil {
		return nil, err
	}
	key := strings.ToUpper(out.Data.LicenseKey)
	tok, err := c.acceptToken(out.Data.Token, nonce, cacheFile{Key: key})
	if err == nil || errors.Is(err, ErrCacheWrite) {
		c.mu.Lock()
		c.key, c.secret = key, ""
		c.mu.Unlock()
	}
	return tok, err
}

// ── Sign-in (user licensing) ────────────────────────────────────────

// SignIn is a started device sign-in: show UserCode and open (or show)
// VerificationURL, where the person approves this machine with their
// account. Then call WaitForSignIn (or PollSignIn every Interval).
type SignIn struct {
	DeviceCode      string        `json:"device_code"`
	UserCode        string        `json:"user_code"`
	VerificationURL string        `json:"verification_url"`
	ExpiresIn       int           `json:"expires_in"`
	Interval        int           `json:"interval"`
	Started         time.Time     `json:"-"`
	poll            time.Duration `json:"-"`
}

// ErrSignInDenied / ErrSignInExpired: the person refused, or took too long.
var (
	ErrSignInDenied  = errors.New("sign-in was not allowed")
	ErrSignInExpired = errors.New("sign-in request expired")
	ErrSignInPending = errors.New("sign-in not approved yet")
)

// StartSignIn begins signing this machine in with a customer account
// (products sold for sign-in, or key-or-sign-in).
func (c *Client) StartSignIn(ctx context.Context) (*SignIn, error) {
	product := map[string]any{"product_id": c.cfg.ProductID}
	switch {
	case c.cfg.ProductID != "":
	case c.cfg.SKU != "":
		product = map[string]any{"sku": c.cfg.SKU}
	default:
		return nil, errors.New("license: Config.ProductID or Config.SKU is required for sign-in")
	}
	var out struct {
		Data SignIn `json:"data"`
	}
	body := c.clientInfo(product, "")
	if err := c.postJSON(ctx, "/device/start", body, &out); err != nil {
		return nil, err
	}
	s := out.Data
	s.Started = c.now()
	s.poll = time.Duration(max(s.Interval, 2)) * time.Second
	return &s, nil
}

// PollSignIn asks once whether the person approved. It returns
// ErrSignInPending while waiting; on approval the machine is signed in.
func (c *Client) PollSignIn(ctx context.Context, s *SignIn) (*Token, error) {
	nonce := newNonce()
	var out struct {
		Data struct {
			Status           string      `json:"status"`
			ActivationSecret string      `json:"activation_secret"`
			Token            SignedToken `json:"token"`
		} `json:"data"`
	}
	if err := c.postJSON(ctx, "/device/poll", map[string]any{"tenant": c.cfg.Tenant, "device_code": s.DeviceCode, "nonce": nonce}, &out); err != nil {
		return nil, err
	}
	switch out.Data.Status {
	case "pending":
		return nil, ErrSignInPending
	case "denied":
		return nil, ErrSignInDenied
	case "expired":
		return nil, ErrSignInExpired
	case "approved":
	default:
		return nil, fmt.Errorf("unexpected sign-in status %q", out.Data.Status)
	}
	tok, err := c.acceptToken(out.Data.Token, nonce, cacheFile{Secret: out.Data.ActivationSecret})
	if err == nil || errors.Is(err, ErrCacheWrite) {
		c.mu.Lock()
		c.key, c.secret = "", out.Data.ActivationSecret
		c.mu.Unlock()
	}
	return tok, err
}

// WaitForSignIn polls until the person approves, refuses, the request
// expires or ctx ends.
func (c *Client) WaitForSignIn(ctx context.Context, s *SignIn) (*Token, error) {
	deadline := s.Started.Add(time.Duration(s.ExpiresIn) * time.Second)
	for {
		tok, err := c.PollSignIn(ctx, s)
		if !errors.Is(err, ErrSignInPending) {
			return tok, err
		}
		if c.now().After(deadline) {
			return nil, ErrSignInExpired
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(s.poll):
		}
	}
}

// ── Offline activation ──────────────────────────────────────────────

// OfflineRequest writes the request for a machine without internet: give
// the returned text (save it as a .req file) to the licence owner, who
// uploads it in their account and gets a licence file back for
// ImportOfflineLicence. Only the file answering this machine's latest
// request is accepted.
func (c *Client) OfflineRequest(licenseKey string) (string, error) {
	nonce := newNonce()
	hw := c.hardware()
	req := map[string]any{
		"v": 1, "kind": "offline_request", "license_key": strings.ToUpper(strings.TrimSpace(licenseKey)),
		"product_id": c.cfg.ProductID, "machine_fingerprint": c.cfg.Fingerprint, "machine_label": c.cfg.MachineLabel,
		"platform": Platform(), "app_version": c.cfg.AppVersion, "nonce": nonce,
		"components": hw.Components, "virtual": hw.Virtual,
	}
	b, _ := json.Marshal(req)
	f, _ := c.loadCache()
	if f == nil {
		f = &cacheFile{}
	}
	f.PendingOffline = nonce
	if c.cfg.CachePath == "" {
		return "", errors.New("license: Config.CachePath is required for offline activation")
	}
	if err := c.saveCache(*f); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// ImportOfflineLicence checks a licence file (from the owner's account)
// and stores it. It must answer this machine's latest OfflineRequest.
func (c *Client) ImportOfflineLicence(file []byte) (*Token, error) {
	var lf struct {
		Kind  string      `json:"kind"`
		Token SignedToken `json:"token"`
	}
	if err := json.Unmarshal(file, &lf); err != nil || lf.Kind != "dirora_offline_licence" {
		return nil, errors.New("license: not a licence file")
	}
	f, _ := c.loadCache()
	if f == nil || f.PendingOffline == "" {
		return nil, errors.New("license: no offline request is pending on this machine")
	}
	tok, err := c.Verify(lf.Token)
	if err != nil {
		return nil, err
	}
	if !tok.Offline || tok.Nonce != f.PendingOffline || tok.MachineFingerprint != c.cfg.Fingerprint {
		return nil, ErrBadSignature
	}
	if err := c.saveCache(cacheFile{Token: lf.Token}); err != nil {
		return tok, err
	}
	c.mu.Lock()
	c.key, c.secret = "", ""
	c.mu.Unlock()
	return tok, nil
}

// ── Usage ───────────────────────────────────────────────────────────

// Usage is a meter's verified state after a report.
type Usage struct {
	Kind               string `json:"kind"`
	Meter              string `json:"meter"`
	Used               int64  `json:"used"`
	Limit              int64  `json:"limit"`
	Remaining          int64  `json:"remaining"`
	Period             string `json:"period"`
	PeriodStart        string `json:"period_start"`
	PeriodEnd          string `json:"period_end,omitempty"`
	MachineFingerprint string `json:"machine_fingerprint"`
	Nonce              string `json:"nonce"`
}

// ReportUsage counts amount on a usage meter (amount 0 just reads it).
// Pass an idempotencyKey (e.g. the export's id) so a retried report counts
// once. Over the limit it returns an APIError with CodeUsageLimit.
func (c *Client) ReportUsage(ctx context.Context, meter string, amount int64, idempotencyKey string) (*Usage, error) {
	body, err := c.credential(map[string]any{
		"tenant": c.cfg.Tenant, "machine_fingerprint": c.cfg.Fingerprint,
		"meter": meter, "amount": amount, "idempotency_key": idempotencyKey,
	})
	if err != nil {
		return nil, err
	}
	nonce := newNonce()
	body["nonce"] = nonce
	var out struct {
		Data SignedToken `json:"data"`
	}
	if err := c.postJSON(ctx, "/usage", body, &out); err != nil {
		return nil, err
	}
	raw, err := verifyBytes(c.keys, out.Data.Kid, out.Data.Payload, out.Data.Signature)
	if err != nil {
		return nil, err
	}
	var u Usage
	if err := json.Unmarshal(raw, &u); err != nil || u.Kind != "usage" || u.Nonce != nonce || u.MachineFingerprint != c.cfg.Fingerprint {
		return nil, ErrBadSignature
	}
	return &u, nil
}
