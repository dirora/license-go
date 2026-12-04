package license

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type vector struct {
	PublicKeyHex string `json:"public_key_hex"`
	Kid          string `json:"kid"`
	Response     struct {
		Data SignedToken `json:"data"`
	} `json:"response"`
	UpdateManifest SignedToken `json:"update_manifest"`
}

func loadVector(t *testing.T) vector {
	b, err := os.ReadFile("testdata/token-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// The shared vector is signed by the server's own code.
func TestVerifyServerVector(t *testing.T) {
	v := loadVector(t)
	pub, _ := hex.DecodeString(v.PublicKeyHex)
	if KeyID(pub) != v.Kid || v.Response.Data.Kid != v.Kid {
		t.Fatalf("kid: computed %s, vector %s, token %s", KeyID(pub), v.Kid, v.Response.Data.Kid)
	}
	tok, err := VerifyToken(pub, v.Response.Data)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if tok.Status != "valid" || tok.UpdatesUntil != "2027-06-30T23:59:59Z" || !tok.HasFeature("pro") || tok.Nonce != "n-123" || tok.LicenseModel != "node_locked" {
		t.Fatalf("payload: %+v", tok)
	}
	bad := v.Response.Data
	raw, _ := base64.StdEncoding.DecodeString(bad.Payload)
	bad.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"valid"`, `"VALID"`, 1)))
	if _, err := VerifyToken(pub, bad); !errors.Is(err, ErrBadSignature) {
		t.Fatal("tampered payload verified")
	}
	// The signed update manifest.
	m, err := verifyBytes(map[string]ed25519.PublicKey{v.Kid: pub}, v.UpdateManifest.Kid, v.UpdateManifest.Payload, v.UpdateManifest.Signature)
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	var info UpdateInfo
	json.Unmarshal(m, &info)
	if info.Latest == nil || info.Latest.SHA256 != "9a3a45d01531a20e89ac6ae10b0b0beb0492acd7216a368aa062d1a5fecaf9cd" || info.Nonce != "m-1" {
		t.Fatalf("manifest payload: %+v", info)
	}
}

func TestCanRun(t *testing.T) {
	v := loadVector(t)
	pub, _ := hex.DecodeString(v.PublicKeyHex)
	tok, _ := VerifyToken(pub, v.Response.Data)
	fp := tok.MachineFingerprint
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	if !tok.CanRun(fp, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), now) {
		t.Error("covered build must run")
	}
	if tok.CanRun(fp, time.Date(2027, 8, 1, 0, 0, 0, 0, time.UTC), now) {
		t.Error("build after updates_until must not run")
	}
	if tok.CanRun("other-machine", time.Time{}, now) {
		t.Error("another machine's answer must not run")
	}
	if tok.CanRun(fp, time.Time{}, time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)) {
		t.Error("past valid_until must not run offline")
	}
	if tok.CanRun(fp, time.Time{}, time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error("clock set back before issued_at must not run")
	}
}

// fakeAPI signs answers like the licence API.
type fakeAPI struct {
	t        *testing.T
	priv     ed25519.PrivateKey
	kid      string
	mu       sync.Mutex
	floating bool
	approved bool
	seats    map[string]bool
	used     int64
	seen     map[string]bool
	// signInFor: how the last sign-in named the product.
	signInFor string
}

func newFakeAPI(t *testing.T) (*fakeAPI, string) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &fakeAPI{t: t, priv: priv, kid: KeyID(pub), seats: map[string]bool{}, seen: map[string]bool{}}, hex.EncodeToString(pub)
}

func (f *fakeAPI) sign(v any) SignedToken {
	p, _ := json.Marshal(v)
	return SignedToken{Alg: "Ed25519", Kid: f.kid, Payload: base64.StdEncoding.EncodeToString(p), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(f.priv, p))}
}

func (f *fakeAPI) token(fp, nonce, auth string, valid time.Duration) SignedToken {
	now := time.Now().UTC()
	model := "node_locked"
	if f.floating {
		model = "floating"
	}
	return f.sign(Token{Version: 2, Status: "valid", MachineFingerprint: fp, Nonce: nonce, UpdatesPolicy: "lifetime",
		LicenseModel: model, Auth: auth, SKU: "PLAN-PRO", IssuedAt: now.Format(time.RFC3339),
		CheckinAfter: now.Add(valid / 2).Format(time.RFC3339), ValidUntil: now.Add(valid).Format(time.RFC3339)})
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	str := func(k string) string { s, _ := body[k].(string); return s }
	reply := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"data": v}) }
	refuse := func(status int, code string) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"code":` + http.StatusText(status)[:0] + `0,"error":"` + code + `","message":"x"}`))
	}
	if _, ok := body["components"].(map[string]any); r.URL.Path != "/deactivate" && r.URL.Path != "/device/poll" && r.URL.Path != "/usage" && r.URL.Path != "/updates/check" && r.URL.Path != "/releases/download" && !ok {
		f.t.Errorf("%s: hardware components missing", r.URL.Path)
	}
	valid := 48 * time.Hour
	if f.floating {
		valid = 10 * time.Minute
	}
	authorised := str("license_key") == "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE" || str("activation_secret") == "secret-1"
	switch r.URL.Path {
	case "/activate", "/validate":
		if !authorised {
			refuse(404, "license_not_found")
			return
		}
		if f.floating {
			if !f.seats[str("machine_fingerprint")] && len(f.seats) >= 1 {
				refuse(409, "no_seat_available")
				return
			}
			f.seats[str("machine_fingerprint")] = true
		}
		auth := "key"
		if str("activation_secret") != "" {
			auth = "user"
		}
		reply(f.token(str("machine_fingerprint"), str("nonce"), auth, valid))
	case "/deactivate":
		delete(f.seats, str("machine_fingerprint"))
		reply(map[string]any{})
	case "/trials/start":
		now := time.Now().UTC()
		reply(map[string]any{"license_key": "TTTTT-TTTTT-TTTTT-TTTTT-TTTTT", "token": f.sign(Token{Version: 2, Status: "valid", LicenseType: "trial",
			MachineFingerprint: str("machine_fingerprint"), Nonce: str("nonce"), UpdatesPolicy: "lifetime",
			ExpiresAt: now.Add(14 * 24 * time.Hour).Format(time.RFC3339), IssuedAt: now.Format(time.RFC3339),
			CheckinAfter: now.Add(time.Hour).Format(time.RFC3339), ValidUntil: now.Add(48 * time.Hour).Format(time.RFC3339)})})
	case "/device/start":
		f.seen["fp:"+str("machine_fingerprint")] = true
		f.signInFor = "product_id=" + str("product_id") + " sku=" + str("sku")
		reply(map[string]any{"device_code": "dev-1", "user_code": "ABCD-EFGH", "verification_url": "https://shop/account/device?code=ABCD-EFGH", "expires_in": 900, "interval": 1})
	case "/device/poll":
		if !f.approved {
			reply(map[string]any{"status": "pending"})
			return
		}
		fp := ""
		for k := range f.seen {
			fp = strings.TrimPrefix(k, "fp:")
		}
		reply(map[string]any{"status": "approved", "activation_secret": "secret-1", "token": f.token(fp, str("nonce"), "user", valid)})
	case "/usage":
		if !authorised {
			refuse(404, "license_not_found")
			return
		}
		amount := int64(body["amount"].(float64))
		key := str("idempotency_key")
		if key != "" && f.seen["u:"+key] {
			amount = 0
		}
		if f.used+amount > 3 {
			refuse(409, "usage_limit_reached")
			return
		}
		f.used += amount
		if key != "" {
			f.seen["u:"+key] = true
		}
		reply(f.sign(map[string]any{"v": 1, "kind": "usage", "meter": str("meter"), "used": f.used, "limit": 3, "remaining": 3 - f.used,
			"period": "month", "machine_fingerprint": str("machine_fingerprint"), "nonce": str("nonce")}))
	case "/updates/check":
		sum := sha256.Sum256([]byte("binary"))
		reply(map[string]any{"manifest": f.sign(map[string]any{"v": 1, "kind": "update", "machine_fingerprint": str("machine_fingerprint"),
			"nonce": str("nonce"), "update_available": true, "latest": map[string]any{"version": "2.0.0", "file_id": "f-1", "sha256": hex.EncodeToString(sum[:])}})})
	case "/releases/download":
		_, _ = w.Write([]byte("binary"))
	default:
		w.WriteHeader(404)
	}
}

func newClient(t *testing.T, srv *httptest.Server, pub, fp, cache string) *Client {
	c, err := New(Config{BaseURL: srv.URL, Tenant: "shop", PublicKeyHex: pub, Fingerprint: fp, CachePath: cache, ProductID: "p-1"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestActivateCheckAndOffline(t *testing.T) {
	api, pub := newFakeAPI(t)
	srv := httptest.NewServer(api)
	cache := filepath.Join(t.TempDir(), "licence.json")
	c := newClient(t, srv, pub, "fp-1", cache)
	ctx := context.Background()
	var apiErr *APIError
	if _, err := c.Activate(ctx, "zzzzz-zzzzz-zzzzz-zzzzz-zzzzz", ActivateOptions{}); !errors.As(err, &apiErr) || apiErr.Code != CodeLicenseNotFound {
		t.Fatalf("want license_not_found, got %v", err)
	}
	if _, err := c.Activate(ctx, "aaaaa-bbbbb-ccccc-ddddd-eeeee", ActivateOptions{}); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if st := c.Check(ctx); !st.CanRun {
		t.Fatalf("fresh cache must run: %+v", st)
	}
	srv.Close()
	c2 := newClient(t, srv, pub, "fp-1", cache)
	c2.now = func() time.Time { return time.Now().UTC().Add(30 * time.Hour) }
	if st := c2.Check(ctx); !st.CanRun || st.Online || st.Err == nil {
		t.Fatalf("offline within grace: %+v", st)
	}
	c2.now = func() time.Time { return time.Now().UTC().Add(72 * time.Hour) }
	if st := c2.Check(ctx); st.CanRun {
		t.Fatal("past the offline grace must not run")
	}
}

func TestKeyRotationAcceptsExtraKey(t *testing.T) {
	api, newPub := newFakeAPI(t)
	srv := httptest.NewServer(api)
	defer srv.Close()
	oldPub, _, _ := ed25519.GenerateKey(rand.Reader)
	// The app shipped with the old key and the new one.
	c, err := New(Config{BaseURL: srv.URL, Tenant: "shop", PublicKeyHex: hex.EncodeToString(oldPub), ExtraPublicKeysHex: []string{newPub}, Fingerprint: "fp"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Activate(context.Background(), "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", ActivateOptions{}); err != nil {
		t.Fatalf("answer signed by the new key must verify: %v", err)
	}
	only, _ := New(Config{BaseURL: srv.URL, Tenant: "shop", PublicKeyHex: hex.EncodeToString(oldPub), Fingerprint: "fp"})
	if _, err := only.Activate(context.Background(), "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", ActivateOptions{}); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("an unknown key must not verify: %v", err)
	}
}

func TestFloatingSeatAndRelease(t *testing.T) {
	api, pub := newFakeAPI(t)
	api.floating = true
	srv := httptest.NewServer(api)
	defer srv.Close()
	ctx := context.Background()
	a := newClient(t, srv, pub, "fp-a", filepath.Join(t.TempDir(), "a.json"))
	b := newClient(t, srv, pub, "fp-b", filepath.Join(t.TempDir(), "b.json"))
	tok, err := a.Activate(ctx, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", ActivateOptions{})
	if err != nil || tok.LicenseModel != "floating" {
		t.Fatalf("a: %v %+v", err, tok)
	}
	var apiErr *APIError
	if _, err := b.Activate(ctx, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", ActivateOptions{}); !errors.As(err, &apiErr) || apiErr.Code != CodeNoSeatAvailable {
		t.Fatalf("b must wait for a seat: %v", err)
	}
	if err := a.Release(ctx); err != nil || a.LicenseKey() == "" {
		t.Fatalf("release keeps the key: %v", err)
	}
	if _, err := b.Activate(ctx, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", ActivateOptions{}); err != nil {
		t.Fatalf("b after release: %v", err)
	}
}

func TestTrialAndSignIn(t *testing.T) {
	api, pub := newFakeAPI(t)
	srv := httptest.NewServer(api)
	defer srv.Close()
	ctx := context.Background()
	c := newClient(t, srv, pub, "fp-1", filepath.Join(t.TempDir(), "licence.json"))
	tok, err := c.StartTrial(ctx, "me@example.com")
	if err != nil || !tok.IsTrial() || tok.TrialDaysLeft(time.Now()) < 13 || c.LicenseKey() == "" {
		t.Fatalf("trial: %v %+v", err, tok)
	}
	s, err := c.StartSignIn(ctx)
	if err != nil || s.UserCode != "ABCD-EFGH" {
		t.Fatalf("start sign-in: %v %+v", err, s)
	}
	if _, err := c.PollSignIn(ctx, s); !errors.Is(err, ErrSignInPending) {
		t.Fatalf("pending: %v", err)
	}
	api.mu.Lock()
	api.approved = true
	api.mu.Unlock()
	tok, err = c.WaitForSignIn(ctx, s)
	if err != nil || tok.Auth != "user" || !c.SignedIn() || tok.SKU != "PLAN-PRO" {
		t.Fatalf("signed in: %v %+v", err, tok)
	}
	if api.signInFor != "product_id=p-1 sku=" {
		t.Fatalf("sign-in named the product as %q", api.signInFor)
	}
	// Check-ins now use the secret, not a key.
	if st := c.Check(ctx); !st.CanRun {
		t.Fatalf("check after sign-in: %+v", st)
	}
	reloaded := newClient(t, srv, pub, "fp-1", c.cfg.CachePath)
	if !reloaded.SignedIn() {
		t.Fatal("the sign-in must survive a restart")
	}
}

func TestUsageAndUpdates(t *testing.T) {
	api, pub := newFakeAPI(t)
	srv := httptest.NewServer(api)
	defer srv.Close()
	ctx := context.Background()
	c := newClient(t, srv, pub, "fp-1", filepath.Join(t.TempDir(), "licence.json"))
	if _, err := c.Activate(ctx, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", ActivateOptions{}); err != nil {
		t.Fatal(err)
	}
	u, err := c.ReportUsage(ctx, "exports", 2, "job-1")
	if err != nil || u.Used != 2 || u.Remaining != 1 {
		t.Fatalf("usage: %v %+v", err, u)
	}
	if u, _ = c.ReportUsage(ctx, "exports", 2, "job-1"); u.Used != 2 {
		t.Fatalf("a retried report must count once: %+v", u)
	}
	var apiErr *APIError
	if _, err := c.ReportUsage(ctx, "exports", 2, "job-2"); !errors.As(err, &apiErr) || apiErr.Code != CodeUsageLimit {
		t.Fatalf("limit: %v", err)
	}
	info, err := c.CheckForUpdate(ctx, "stable")
	if err != nil || !info.UpdateAvailable || info.Latest == nil {
		t.Fatalf("update: %v %+v", err, info)
	}
	var out strings.Builder
	if err := c.Download(ctx, *info.Latest, &out); err != nil || out.String() != "binary" {
		t.Fatalf("download: %v", err)
	}
	tampered := *info.Latest
	tampered.SHA256 = strings.Repeat("0", 64)
	if err := c.Download(ctx, tampered, &strings.Builder{}); !errors.Is(err, ErrChecksum) {
		t.Fatalf("a file not matching the signed SHA-256 must fail: %v", err)
	}
}

func TestOfflineRequestAndImport(t *testing.T) {
	api, pub := newFakeAPI(t)
	srv := httptest.NewServer(api)
	defer srv.Close()
	c := newClient(t, srv, pub, "fp-air", filepath.Join(t.TempDir(), "licence.json"))
	reqText, err := c.OfflineRequest("AAAAA-BBBBB-CCCCC-DDDDD-EEEEE")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(reqText)
	var req map[string]any
	json.Unmarshal(raw, &req)
	if req["kind"] != "offline_request" || req["machine_fingerprint"] != "fp-air" {
		t.Fatalf("request: %+v", req)
	}
	// What the owner's account answers (signed by the shop).
	now := time.Now().UTC()
	answer := func(nonce string) []byte {
		b, _ := json.Marshal(map[string]any{"kind": "dirora_offline_licence", "v": 1, "token": api.sign(Token{Version: 2, Status: "valid",
			MachineFingerprint: "fp-air", Nonce: nonce, Offline: true, UpdatesPolicy: "lifetime", IssuedAt: now.Format(time.RFC3339),
			CheckinAfter: now.AddDate(1, 0, 0).Format(time.RFC3339), ValidUntil: now.AddDate(1, 0, 0).Format(time.RFC3339)})})
		return b
	}
	if _, err := c.ImportOfflineLicence(answer("someone-elses-request")); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a file for another request must be refused: %v", err)
	}
	tok, err := c.ImportOfflineLicence(answer(req["nonce"].(string)))
	if err != nil || !tok.Offline {
		t.Fatalf("import: %v", err)
	}
	srv.Close() // offline machine: Check uses the file without going online
	if st := c.Check(context.Background()); !st.CanRun || st.Err != nil {
		t.Fatalf("offline licence must run without a network: %+v", st)
	}
}

func TestHardwareComponentsAreHashed(t *testing.T) {
	hw := CollectHardware("shop")
	for name, v := range hw.Components {
		if len(v) != 64 {
			t.Fatalf("%s is not a hash: %q", name, v)
		}
	}
	if !looksVirtual("VMware Virtual Platform") || looksVirtual("ThinkPad X1") {
		t.Fatal("virtual machine markers")
	}
}

// TestSignInBySKU: with only a SKU configured, sign-in names the product by
// it; with neither, sign-in refuses to start.
func TestSignInBySKU(t *testing.T) {
	api, pub := newFakeAPI(t)
	srv := httptest.NewServer(api)
	defer srv.Close()
	ctx := context.Background()
	c, err := New(Config{BaseURL: srv.URL, Tenant: "shop", PublicKeyHex: pub, Fingerprint: "fp-s", CachePath: filepath.Join(t.TempDir(), "licence.json"), SKU: "PLAN-FREE"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.StartSignIn(ctx); err != nil {
		t.Fatalf("start by sku: %v", err)
	}
	if api.signInFor != "product_id= sku=PLAN-FREE" {
		t.Fatalf("sign-in named the product as %q", api.signInFor)
	}
	none, err := New(Config{BaseURL: srv.URL, Tenant: "shop", PublicKeyHex: pub, Fingerprint: "fp-n", CachePath: filepath.Join(t.TempDir(), "licence.json")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := none.StartSignIn(ctx); err == nil {
		t.Fatal("sign-in without ProductID or SKU must fail")
	}
}
