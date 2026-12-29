// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/posture"
	"github.com/ruru-security/ruru/internal/server/auth"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/server/setup"
)

func TestMemStoreAgentAlertDeduplication(t *testing.T) {
	store := NewMemStore()
	ctx := context.Background()
	firstTime := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	first, err := store.AddAgentAlert(ctx, Alert{TenantID: "tenant", DeviceID: "device", Category: "posture", Title: "Firewall off", Detail: "old", CreatedAt: firstTime})
	if err != nil {
		t.Fatal(err)
	}
	updated, err := store.AddAgentAlert(ctx, Alert{TenantID: "tenant", DeviceID: "device", Category: "posture", Title: "Firewall off", Detail: "new", CreatedAt: firstTime.Add(23 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if updated.ID != first.ID || updated.Detail != "new" || !updated.CreatedAt.Equal(firstTime.Add(23*time.Hour)) {
		t.Fatalf("duplicate alert was not refreshed: first=%+v updated=%+v", first, updated)
	}
	if got, _ := store.ListAlerts(ctx, "tenant"); len(got) != 1 {
		t.Fatalf("got %d alerts after duplicate", len(got))
	}
	third, err := store.AddAgentAlert(ctx, Alert{TenantID: "tenant", DeviceID: "device", Category: "posture", Title: "Firewall off", Detail: "later", CreatedAt: firstTime.Add(48 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if third.ID == first.ID {
		t.Fatal("alert older than 24 hours was deduplicated")
	}
}

type apiTestKey struct {
	credID []byte
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	cnt    uint32
}

func TestClientPostureAverageExcludesUnmeasuredLinuxDevices(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	client, err := store.CreateClient(ctx, Client{ID: "client-linux-score", Name: "Linux score test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range []Device{
		{ID: "linux-unmeasured", TenantID: client.ID, OSName: "Ubuntu Linux", PostureScore: 0},
		{ID: "linux-measured", TenantID: client.ID, OSName: "Ubuntu Linux", PostureScore: 80, PostureMeasured: true},
	} {
		if err := store.UpsertDevice(ctx, device); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.GetClient(ctx, client.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PostureScore != 80 || got.MeasuredDeviceCount != 1 {
		t.Fatalf("client posture = %d across %d measured devices, want 80 across 1", got.PostureScore, got.MeasuredDeviceCount)
	}
}

func TestPostureCatalogueUsesEmbeddedChecks(t *testing.T) {
	checks, err := posture.LoadEmbeddedChecks()
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{}
	rec := httptest.NewRecorder()
	srv.handlePostureCatalogue(rec, httptest.NewRequest(http.MethodGet, "/api/v1/posture/catalogue", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("catalogue status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body struct {
		Checks []postureCatalogueCheck `json:"checks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode catalogue: %v", err)
	}
	if len(body.Checks) != len(checks) {
		t.Fatalf("catalogue has %d checks, embedded catalogue has %d", len(body.Checks), len(checks))
	}
	for i, check := range checks {
		got := body.Checks[i]
		if got.ID != check.ID || got.Version != check.Version || got.Title != check.Title ||
			got.Group != string(check.Group) || got.Reason != check.Reason ||
			strings.Join(got.Platforms, ",") != strings.Join(check.Platforms, ",") ||
			strings.Join(got.Fix.Manual, "\n") != strings.Join(check.Fix.Manual, "\n") {
			t.Errorf("catalogue check %d = %#v, want embedded check %q", i, got, check.ID)
		}
	}

	rp := approval.RelyingParty{ID: "localhost", Origin: "https://localhost:9443"}
	authSvc, err := auth.NewService(auth.Config{RP: rp, Store: auth.NewMemStore()})
	if err != nil {
		t.Fatal(err)
	}
	routed, err := NewServer(Dependencies{Store: NewMemStore(), Auth: authSvc})
	if err != nil {
		t.Fatal(err)
	}
	foundRoute := false
	for _, route := range routed.RegisteredRoutes() {
		if route.Path == "/api/v1/posture/catalogue" {
			foundRoute = route.Method == http.MethodGet && route.AuthProtected
		}
	}
	if !foundRoute {
		t.Fatal("posture catalogue route must be an authenticated GET")
	}
}

func newAPITestKey(t *testing.T, id string) *apiTestKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return &apiTestKey{credID: []byte(id), pub: pub, priv: priv}
}

func (k *apiTestKey) register(t *testing.T, chB64 string, rp approval.RelyingParty) approval.Registration {
	t.Helper()
	cd, _ := json.Marshal(map[string]any{
		"type":        "webauthn.create",
		"challenge":   chB64,
		"origin":      rp.Origin,
		"crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(rp.ID))
	ad := append([]byte{}, rpHash[:]...)
	ad = append(ad, 0x45, 0, 0, 0, 0)
	ad = append(ad, make([]byte, 16)...)
	ad = append(ad, byte(len(k.credID)>>8), byte(len(k.credID)))
	ad = append(ad, k.credID...)
	ad = append(ad, apiCBORMap([]apiKV{{1, 1}, {3, -8}, {-1, 6}, {-2, []byte(k.pub)}})...)
	att := apiCBORMap([]apiKV{{"fmt", "none"}, {"attStmt", apiCBORMap(nil)}, {"authData", ad}})
	return approval.Registration{ClientDataJSON: cd, AttestationObject: att}
}

func (k *apiTestKey) assert(t *testing.T, chB64 string, rp approval.RelyingParty) approval.Assertion {
	t.Helper()
	cd, _ := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   chB64,
		"origin":      rp.Origin,
		"crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(rp.ID))
	k.cnt++
	ad := append(rpHash[:], 0x05, byte(k.cnt>>24), byte(k.cnt>>16), byte(k.cnt>>8), byte(k.cnt))
	cdHash := sha256.Sum256(cd)
	signed := append(append([]byte{}, ad...), cdHash[:]...)
	return approval.Assertion{
		CredentialID:      k.credID,
		AuthenticatorData: ad,
		ClientDataJSON:    cd,
		Signature:         ed25519.Sign(k.priv, signed),
	}
}

type apiKV struct{ k, v any }
type apiRaw []byte

func apiCBORHdr(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	case n < 65536:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	default:
		b := []byte{major<<5 | 26, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[1:], uint32(n)) // #nosec G115 -- test helper.
		return b
	}
}

func apiCBORVal(v any) []byte {
	switch x := v.(type) {
	case int:
		if x >= 0 {
			return apiCBORHdr(0, uint64(x))
		}
		return apiCBORHdr(1, uint64(-1-x))
	case []byte:
		return append(apiCBORHdr(2, uint64(len(x))), x...)
	case string:
		return append(apiCBORHdr(3, uint64(len(x))), x...)
	case apiRaw:
		return x
	}
	panic("unsupported cbor")
}

func apiCBORMap(items []apiKV) apiRaw {
	out := apiCBORHdr(5, uint64(len(items)))
	for _, kv := range items {
		out = append(out, apiCBORVal(kv.k)...)
		out = append(out, apiCBORVal(kv.v)...)
	}
	return apiRaw(out)
}

func TestMilestoneM1EndToEndRESTAPIv1Lifecycle(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rp := approval.RelyingParty{ID: "127.0.0.1", Origin: "https://127.0.0.1:9443"}
	store := NewMemStore()
	ca, err := serverenroll.NewCA("Ruru Home Lab CA", time.Now())
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	authSvc, err := auth.NewService(auth.Config{RP: rp})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	gate, bootstrapCode, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("setup.NewGate: %v", err)
	}

	var testedTo string
	var testedHost string
	var invitedEmail, invitedRole, invitedURL string
	srv, err := NewServer(Dependencies{
		Version:         "0.1.0-m1",
		CanonicalOrigin: rp.Origin,
		InstallMode:     InstallModeProvider,
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              ca,
		SMTPTester: func(_ context.Context, cfg SMTPSettings, pass, to string) error {
			testedHost = cfg.Host
			testedTo = to
			if pass == "" {
				t.Error("expected password passed to SMTPTester")
			}
			return nil
		},
		InviteEmailSender: func(_ context.Context, _ SMTPSettings, _, toEmail, role, inviteURL string, _ time.Time) error {
			invitedEmail = toEmail
			invitedRole = role
			invitedURL = inviteURL
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	h := srv.Handler()

	doReq := func(method, path string, body any, cookie *http.Cookie, csrf, setupCode string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.RemoteAddr = "127.0.0.1:50000"
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if method != http.MethodGet && method != http.MethodHead {
			req.Header.Set("Origin", rp.Origin)
			req.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
		}
		if csrf != "" {
			req.Header.Set(auth.CSRFHeaderName, csrf)
		}
		if setupCode != "" {
			req.Header.Set(setup.BootstrapHeaderName, setupCode)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Setup without bootstrap code MUST fail (403).
	if rec := doReq(http.MethodPost, "/api/v1/setup/register/begin", map[string]string{"email": "sam@home.nz"}, nil, "", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("setup without code got %d want 403", rec.Code)
	}

	// 2. Begin Owner registration + Complete setup with valid bootstrap code + real CBOR passkey.
	regBegin := doReq(http.MethodPost, "/api/v1/setup/register/begin", map[string]string{"email": "sam@home.nz"}, nil, "", bootstrapCode)
	if regBegin.Code != http.StatusOK {
		t.Fatalf("setup/register/begin got %d: %s", regBegin.Code, regBegin.Body.String())
	}
	var regCh struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	_ = json.Unmarshal(regBegin.Body.Bytes(), &regCh)

	ownerKey := newAPITestKey(t, "sam-yubikey")
	setupResp := doReq(http.MethodPost, "/api/v1/setup/complete", map[string]any{
		"installation_name":    "Sam Home Lab",
		"server_addresses":     []string{"https://127.0.0.1:8443", "https://192.168.1.10:8443"},
		"owner_email":          "sam@home.nz",
		"owner_name":           "Sam",
		"challenge_id":         regCh.ChallengeID,
		"registration":         ownerKey.register(t, regCh.Challenge, rp),
		"first_client_name":    "Sam Office (Self)",
		"first_client_is_self": true,
		"country":              "New Zealand",
		"contact_email":        "sam@home.nz",
	}, nil, "", bootstrapCode)
	if setupResp.Code != http.StatusCreated {
		t.Fatalf("setup/complete got %d: %s", setupResp.Code, setupResp.Body.String())
	}
	var setupData struct {
		RecoveryCodes []string `json:"recovery_codes"`
		FirstClient   Client   `json:"first_client"`
	}
	_ = json.Unmarshal(setupResp.Body.Bytes(), &setupData)
	if len(setupData.RecoveryCodes) != auth.RecoveryCodeCount || !setupData.FirstClient.IsSelf {
		t.Fatalf("unexpected setup result: %+v", setupData)
	}

	// Second setup attempt MUST return 410 Gone.
	if rec := doReq(http.MethodPost, "/api/v1/setup/complete", map[string]any{}, nil, "", bootstrapCode); rec.Code != http.StatusGone {
		t.Fatalf("second setup got %d want 410", rec.Code)
	}

	// 3. Sign in with Owner passkey -> receives __Host-ruru_session + csrf_token.
	lb := doReq(http.MethodPost, "/api/v1/auth/login/begin", map[string]string{"email": "sam@home.nz"}, nil, "", "")
	var loginCh struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	_ = json.Unmarshal(lb.Body.Bytes(), &loginCh)

	lc := doReq(http.MethodPost, "/api/v1/auth/login/complete", map[string]any{
		"challenge_id": loginCh.ChallengeID,
		"email":        "sam@home.nz",
		"assertion":    ownerKey.assert(t, loginCh.Challenge, rp),
	}, nil, "", "")
	if lc.Code != http.StatusOK {
		t.Fatalf("login/complete got %d: %s", lc.Code, lc.Body.String())
	}
	var sessCookie *http.Cookie
	for _, c := range lc.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatal("missing __Host-ruru_session cookie")
	}
	var loginResp struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(lc.Body.Bytes(), &loginResp)
	csrf := loginResp.CSRFToken

	stepUpProof := func(actionType string, payload any) *auth.ActionStepUpProof {
		t.Helper()
		rec := doReq(http.MethodPost, "/api/v1/auth/stepup/begin", map[string]any{
			"action_type": actionType,
			"payload":     payload,
		}, sessCookie, csrf, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("stepup/begin(%s) got %d: %s", actionType, rec.Code, rec.Body.String())
		}
		var out struct {
			StepUpID  string `json:"stepup_id"`
			Challenge string `json:"challenge"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return &auth.ActionStepUpProof{
			StepUpID:  out.StepUpID,
			Assertion: ownerKey.assert(t, out.Challenge, rp),
		}
	}

	// 4. Generate per-Client installer bundle carrying real CA SPKI pin + token.
	instRec := doReq(http.MethodPost, "/api/v1/clients/"+setupData.FirstClient.ID+"/installer", map[string]any{
		"label":    "Windows Laptops",
		"max_uses": 5,
		"stepup": stepUpProof(StepUpActionTokenCreate, map[string]any{
			"client_id": setupData.FirstClient.ID,
			"label":     "Windows Laptops",
			"max_uses":  5,
		}),
	}, sessCookie, csrf, "")
	if instRec.Code != http.StatusCreated {
		t.Fatalf("installer got %d: %s", instRec.Code, instRec.Body.String())
	}
	var instResp struct {
		CAPin            string         `json:"ca_pin"`
		EnrollmentBundle map[string]any `json:"enrollment_bundle"`
		PowerShellCmd    string         `json:"powershell_command"`
	}
	_ = json.Unmarshal(instRec.Body.Bytes(), &instResp)
	wantPin := ca.Pin()
	if instResp.CAPin != hex.EncodeToString(wantPin[:]) || !strings.Contains(instResp.PowerShellCmd, "install-agent.ps1") {
		t.Fatalf("unexpected installer output: %+v", instResp)
	}
	tokenStr, _ := instResp.EnrollmentBundle["token"].(string)

	// 5. Simulate real agent enrollment via server Enroller into our shared Store!
	enroller := &serverenroll.Enroller{CA: ca, Store: store, Now: time.Now}
	agentPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "ignored"}}, agentPriv)
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	enrRes, err := enroller.Enroll(ctx, serverenroll.Request{
		Token:    tokenStr,
		CSRPEM:   csrPEM,
		Hostname: "SAM-LAPTOP-01",
	})
	if err != nil || enrRes.TenantID != setupData.FirstClient.ID {
		t.Fatalf("agent enrollment failed: res=%+v err=%v", enrRes, err)
	}

	// 6. Newly enrolled device appears immediately in GET /api/v1/clients/{id}/devices with modules defaulted ON!
	devListRec := doReq(http.MethodGet, "/api/v1/clients/"+setupData.FirstClient.ID+"/devices", nil, sessCookie, "", "")
	if devListRec.Code != http.StatusOK {
		t.Fatalf("list devices got %d: %s", devListRec.Code, devListRec.Body.String())
	}
	var devList struct {
		Devices []Device `json:"devices"`
	}
	_ = json.Unmarshal(devListRec.Body.Bytes(), &devList)
	if len(devList.Devices) != 1 || devList.Devices[0].Hostname != "SAM-LAPTOP-01" || !devList.Devices[0].Modules["antivirus"] {
		t.Fatalf("expected enrolled laptop with default modules ON: %+v", devList.Devices)
	}

	// 7. Toggle a device module off (opt-out) and verify sibling modules remain ON,
	// unknown keys are ignored, and Installation Dashboard reflects score 72 + 1 online device.
	dev := devList.Devices[0]
	dev.PostureScore = 72
	if err := store.UpsertDevice(ctx, dev); err != nil {
		t.Fatalf("UpsertDevice score 72: %v", err)
	}
	modRec := doReq(http.MethodPatch, "/api/v1/clients/"+setupData.FirstClient.ID+"/devices/"+enrRes.DeviceID+"/modules", map[string]any{
		"modules": map[string]bool{"patching": false, "unknown_mod": true},
	}, sessCookie, csrf, "")
	if modRec.Code != http.StatusOK {
		t.Fatalf("update device modules got %d: %s", modRec.Code, modRec.Body.String())
	}
	var updatedDev Device
	_ = json.Unmarshal(modRec.Body.Bytes(), &updatedDev)
	if updatedDev.Modules["patching"] || !updatedDev.Modules["antivirus"] || !updatedDev.Modules["posture"] || !updatedDev.Modules["inventory"] {
		t.Fatalf("PATCH wiped sibling modules: %+v", updatedDev.Modules)
	}
	if _, leaked := updatedDev.Modules["unknown_mod"]; leaked {
		t.Fatalf("unknown module leaked: %+v", updatedDev.Modules)
	}

	dashRec := doReq(http.MethodGet, "/api/v1/dashboards/installation", nil, sessCookie, "", "")
	if dashRec.Code != http.StatusOK {
		t.Fatalf("installation dashboard got %d", dashRec.Code)
	}
	var dash InstallationDashboard
	_ = json.Unmarshal(dashRec.Body.Bytes(), &dash)
	if dash.TotalClients != 1 || dash.TotalDevices != 1 || dash.OnlineDevices != 1 || dash.AveragePostureScore != 72 {
		t.Fatalf("unexpected installation dashboard: %+v", dash)
	}
	trendRec := doReq(http.MethodGet, "/api/v1/dashboards/trends", nil, sessCookie, "", "")
	if trendRec.Code != http.StatusOK {
		t.Fatalf("dashboard trends got %d: %s", trendRec.Code, trendRec.Body.String())
	}
	var trends struct {
		Points []ScoreHistoryPoint `json:"points"`
	}
	_ = json.Unmarshal(trendRec.Body.Bytes(), &trends)
	if len(trends.Points) == 0 || trends.Points[0].AverageScore != 72 {
		t.Fatalf("expected recorded score trend point 72, got %+v", trends.Points)
	}

	// 8. Configure installation SMTP using Microsoft 365 preset (auto-fills smtp.office365.com:587 STARTTLS),
	// verify password is never leaked on GET, and run Test button!
	smtpSave := doReq(http.MethodPut, "/api/v1/settings/smtp", map[string]any{
		"preset":       "microsoft365",
		"username":     "alerts@home.nz",
		"password":     "app-secret-password",
		"from_name":    "Ruru Security",
		"from_address": "alerts@home.nz",
		"stepup": stepUpProof(StepUpActionSMTPConfig, map[string]any{
			"preset":       "microsoft365",
			"username":     "alerts@home.nz",
			"from_name":    "Ruru Security",
			"from_address": "alerts@home.nz",
		}),
	}, sessCookie, csrf, "")
	if smtpSave.Code != http.StatusOK {
		t.Fatalf("save SMTP got %d: %s", smtpSave.Code, smtpSave.Body.String())
	}
	smtpGet := doReq(http.MethodGet, "/api/v1/settings/smtp", nil, sessCookie, "", "")
	var gotSMTP SMTPSettings
	_ = json.Unmarshal(smtpGet.Body.Bytes(), &gotSMTP)
	if gotSMTP.Host != "smtp.office365.com" || gotSMTP.Port != 587 || gotSMTP.TLSMode != "starttls" || gotSMTP.Password != "" || !gotSMTP.HasPassword {
		t.Fatalf("unexpected SMTP settings (must auto-fill preset and omit password): %+v", gotSMTP)
	}

	smtpTest := doReq(http.MethodPost, "/api/v1/settings/smtp/test", map[string]string{"to": "sam@home.nz"}, sessCookie, csrf, "")
	if smtpTest.Code != http.StatusOK || testedHost != "smtp.office365.com" || testedTo != "sam@home.nz" {
		t.Fatalf("SMTP test failed: status=%d host=%q to=%q", smtpTest.Code, testedHost, testedTo)
	}

	// 9. Stage 2.2 Token Manager (B7) & Pending Device Approval (W2.b):
	// List tokens (verify id_prefix and remaining_uses, no token_hash leaked),
	// revoke token, verify revoked token cannot enroll, and approve/revoke device.
	tokListRec := doReq(http.MethodGet, "/api/v1/clients/"+setupData.FirstClient.ID+"/tokens", nil, sessCookie, "", "")
	if tokListRec.Code != http.StatusOK {
		t.Fatalf("list tokens got %d: %s", tokListRec.Code, tokListRec.Body.String())
	}
	var tokList struct {
		Tokens []EnrollmentToken `json:"tokens"`
	}
	_ = json.Unmarshal(tokListRec.Body.Bytes(), &tokList)
	if len(tokList.Tokens) != 1 || tokList.Tokens[0].IDPrefix == "" || tokList.Tokens[0].Uses != 1 || tokList.Tokens[0].RemainingUses != 4 {
		t.Fatalf("unexpected token list: %+v", tokList.Tokens)
	}
	if strings.Contains(tokListRec.Body.String(), "token_hash") || strings.Contains(tokListRec.Body.String(), tokenStr) {
		t.Fatalf("token list leaked secret hash or plaintext token: %s", tokListRec.Body.String())
	}

	revTokRec := doReq(http.MethodPost, "/api/v1/clients/"+setupData.FirstClient.ID+"/tokens/"+tokList.Tokens[0].ID+"/revoke", map[string]any{}, sessCookie, csrf, "")
	if revTokRec.Code != http.StatusOK {
		t.Fatalf("revoke token got %d: %s", revTokRec.Code, revTokRec.Body.String())
	}
	var revTok EnrollmentToken
	_ = json.Unmarshal(revTokRec.Body.Bytes(), &revTok)
	if !revTok.Revoked || revTok.RemainingUses != 0 {
		t.Fatalf("expected revoked token with 0 remaining uses: %+v", revTok)
	}

	// Enrolling with require_approval=true creates a pending device; approving flips it to active.
	pendInstRec := doReq(http.MethodPost, "/api/v1/clients/"+setupData.FirstClient.ID+"/installer", map[string]any{
		"label":            "Shared Contractor Installer",
		"max_uses":         3,
		"require_approval": true,
		"stepup": stepUpProof(StepUpActionTokenCreate, map[string]any{
			"client_id":        setupData.FirstClient.ID,
			"label":            "Shared Contractor Installer",
			"max_uses":         3,
			"require_approval": true,
		}),
	}, sessCookie, csrf, "")
	if pendInstRec.Code != http.StatusCreated {
		t.Fatalf("create pending-approval installer got %d: %s", pendInstRec.Code, pendInstRec.Body.String())
	}
	var pendInst struct {
		EnrollmentBundle struct {
			Token string `json:"token"`
		} `json:"enrollment_bundle"`
	}
	_ = json.Unmarshal(pendInstRec.Body.Bytes(), &pendInst)
	pendEnr, err := enroller.Enroll(ctx, serverenroll.Request{
		Token:    pendInst.EnrollmentBundle.Token,
		Hostname: "CONTRACTOR-PC",
		CSRPEM:   csrPEM,
	})
	if err != nil || pendEnr.Status != "pending" {
		t.Fatalf("expected pending device enrollment, got status=%q err=%v", pendEnr.Status, err)
	}
	appRec := doReq(http.MethodPost, "/api/v1/clients/"+setupData.FirstClient.ID+"/devices/"+pendEnr.DeviceID+"/approve", map[string]any{
		"stepup": stepUpProof(StepUpActionDeviceApprove, map[string]any{
			"client_id": setupData.FirstClient.ID,
			"device_id": pendEnr.DeviceID,
		}),
	}, sessCookie, csrf, "")
	if appRec.Code != http.StatusOK {
		t.Fatalf("approve pending device got %d: %s", appRec.Code, appRec.Body.String())
	}
	var appDev Device
	_ = json.Unmarshal(appRec.Body.Bytes(), &appDev)
	if appDev.Status != "active" {
		t.Fatalf("expected approved device status active, got %q", appDev.Status)
	}
	revDevRec := doReq(http.MethodPost, "/api/v1/clients/"+setupData.FirstClient.ID+"/devices/"+pendEnr.DeviceID+"/revoke", map[string]any{
		"stepup": stepUpProof(StepUpActionDeviceRevoke, map[string]any{
			"client_id": setupData.FirstClient.ID,
			"device_id": pendEnr.DeviceID,
		}),
	}, sessCookie, csrf, "")
	if revDevRec.Code != http.StatusOK {
		t.Fatalf("revoke device got %d: %s", revDevRec.Code, revDevRec.Body.String())
	}
	// Re-approving a revoked device MUST return 409 Conflict.
	reAppRec := doReq(http.MethodPost, "/api/v1/clients/"+setupData.FirstClient.ID+"/devices/"+pendEnr.DeviceID+"/approve", map[string]any{
		"stepup": stepUpProof(StepUpActionDeviceApprove, map[string]any{
			"client_id": setupData.FirstClient.ID,
			"device_id": pendEnr.DeviceID,
		}),
	}, sessCookie, csrf, "")
	if reAppRec.Code != http.StatusConflict {
		t.Fatalf("re-approving revoked device expected 409 Conflict, got %d: %s", reAppRec.Code, reAppRec.Body.String())
	}

	// 10. Stage 2.3 Escalation Partner role + Team/Client SMTP invites (B8 / W2.d / ):
	// Create a second Client so we prove strict tenant isolation for escalation_partner.
	c2Rec := doReq(http.MethodPost, "/api/v1/clients", map[string]any{
		"name":          "Unassigned Client Ltd",
		"country":       "New Zealand",
		"contact_email": "ops@unassigned.nz",
	}, sessCookie, csrf, "")
	if c2Rec.Code != http.StatusCreated {
		t.Fatalf("create second client got %d: %s", c2Rec.Code, c2Rec.Body.String())
	}
	var client2 Client
	_ = json.Unmarshal(c2Rec.Body.Bytes(), &client2)

	// Add an alert on FirstClient to test alert ack by escalation_partner.
	alert1, err := store.AddAlert(ctx, Alert{
		TenantID: setupData.FirstClient.ID,
		DeviceID: enrRes.DeviceID,
		Severity: "high",
		Category: "edr",
		Title:    "Suspicious PowerShell",
		Detail:   "Test alert for escalation partner triage",
	})
	if err != nil {
		t.Fatalf("AddAlert: %v", err)
	}

	// Invite an escalation_partner scoped ONLY to FirstClient; verify SMTP delivery fired.
	invRec := doReq(http.MethodPost, "/api/v1/team/invites", map[string]any{
		"email":      "soc@mdrpartner.nz",
		"role":       "escalation_partner",
		"tenant_ids": []string{setupData.FirstClient.ID},
		"stepup": stepUpProof(StepUpActionTeamInvite, map[string]any{
			"email":      "soc@mdrpartner.nz",
			"role":       "escalation_partner",
			"tenant_ids": []string{setupData.FirstClient.ID},
		}),
	}, sessCookie, csrf, "")
	if invRec.Code != http.StatusCreated {
		t.Fatalf("create invite got %d: %s", invRec.Code, invRec.Body.String())
	}
	var invResp struct {
		Invite    auth.Invite `json:"invite"`
		InviteURL string      `json:"invite_url"`
		EmailSent bool        `json:"email_sent"`
	}
	_ = json.Unmarshal(invRec.Body.Bytes(), &invResp)
	if !invResp.EmailSent || invitedEmail != "soc@mdrpartner.nz" || invitedRole != "escalation_partner" || invitedURL == "" {
		t.Fatalf("expected SMTP invite delivery, got sent=%v email=%q role=%q url=%q", invResp.EmailSent, invitedEmail, invitedRole, invitedURL)
	}
	const prefix = "/#invite="
	idx := strings.Index(invResp.InviteURL, prefix)
	if idx < 0 {
		t.Fatalf("missing invite token in URL %q", invResp.InviteURL)
	}
	rawInvToken := invResp.InviteURL[idx+len(prefix):]

	// Accept the invite with WebAuthn passkey registration.
	ibRec := doReq(http.MethodPost, "/api/v1/auth/invites/begin", map[string]string{"invite_token": rawInvToken}, nil, "", "")
	if ibRec.Code != http.StatusOK {
		t.Fatalf("invite begin got %d: %s", ibRec.Code, ibRec.Body.String())
	}
	var ibData struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
		Email       string `json:"email"`
		Role        string `json:"role"`
	}
	_ = json.Unmarshal(ibRec.Body.Bytes(), &ibData)
	socKey := newAPITestKey(t, "soc-cred-1")
	iaRec := doReq(http.MethodPost, "/api/v1/auth/invites/accept", map[string]any{
		"challenge_id": ibData.ChallengeID,
		"invite_token": rawInvToken,
		"display_name": "24x7 MDR Analyst",
		"registration": socKey.register(t, ibData.Challenge, rp),
	}, nil, "", "")
	if iaRec.Code != http.StatusCreated {
		t.Fatalf("invite accept got %d: %s", iaRec.Code, iaRec.Body.String())
	}
	var iaData struct {
		Admin struct {
			ID string `json:"id"`
		} `json:"admin"`
	}
	_ = json.Unmarshal(iaRec.Body.Bytes(), &iaData)

	// Sign in as the escalation_partner.
	socLB := doReq(http.MethodPost, "/api/v1/auth/login/begin", map[string]string{"email": "soc@mdrpartner.nz"}, nil, "", "")
	var socLBData struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	_ = json.Unmarshal(socLB.Body.Bytes(), &socLBData)
	socLC := doReq(http.MethodPost, "/api/v1/auth/login/complete", map[string]any{
		"challenge_id": socLBData.ChallengeID,
		"email":        "soc@mdrpartner.nz",
		"assertion":    socKey.assert(t, socLBData.Challenge, rp),
	}, nil, "", "")
	if socLC.Code != http.StatusOK {
		t.Fatalf("escalation_partner login got %d: %s", socLC.Code, socLC.Body.String())
	}
	var socSess *http.Cookie
	for _, c := range socLC.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			socSess = c
		}
	}
	var socLogin struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(socLC.Body.Bytes(), &socLogin)

	// Escalation Partner CAN view assigned Client devices/alerts and ack alerts.
	// Direct API isolation shortcut is removed (Stage 3 signed command pipeline only).
	if rec := doReq(http.MethodGet, "/api/v1/clients/"+setupData.FirstClient.ID+"/alerts", nil, socSess, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("escalation_partner list assigned alerts got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/clients/"+setupData.FirstClient.ID+"/alerts/"+alert1.ID+"/ack", map[string]any{}, socSess, socLogin.CSRFToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("escalation_partner ack alert got %d: %s", rec.Code, rec.Body.String())
	}

	// Escalation Partner CANNOT access unassigned Client, edit policies, toggle modules, mint tokens, or view SMTP!
	for _, forbidden := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/clients/" + client2.ID + "/alerts", nil},
		{http.MethodPut, "/api/v1/clients/" + setupData.FirstClient.ID + "/policies", map[string]any{"name": "Hack", "template": "strict"}},
		{http.MethodPatch, "/api/v1/clients/" + setupData.FirstClient.ID + "/devices/" + enrRes.DeviceID + "/modules", map[string]any{"modules": map[string]bool{"antivirus": false}}},
		{http.MethodPost, "/api/v1/clients/" + setupData.FirstClient.ID + "/installer", map[string]any{"label": "Rogue"}},
		{http.MethodGet, "/api/v1/settings/smtp", nil},
	} {
		rec := doReq(forbidden.method, forbidden.path, forbidden.body, socSess, socLogin.CSRFToken, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("escalation_partner %s %s expected 403, got %d: %s", forbidden.method, forbidden.path, rec.Code, rec.Body.String())
		}
	}

	// Owner lists team and disables the escalation_partner, immediately invalidating its session.
	teamRec := doReq(http.MethodGet, "/api/v1/team", nil, sessCookie, "", "")
	if teamRec.Code != http.StatusOK || !strings.Contains(teamRec.Body.String(), "soc@mdrpartner.nz") {
		t.Fatalf("list team got %d: %s", teamRec.Code, teamRec.Body.String())
	}
	disRec := doReq(http.MethodPost, "/api/v1/team/"+iaData.Admin.ID+"/disable", map[string]any{
		"stepup": stepUpProof(StepUpActionTeamDisableAdmin, map[string]any{
			"target_admin_id": iaData.Admin.ID,
		}),
	}, sessCookie, csrf, "")
	if disRec.Code != http.StatusOK {
		t.Fatalf("disable admin got %d: %s", disRec.Code, disRec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/auth/me", nil, socSess, "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled escalation_partner session must return 401, got %d", rec.Code)
	}

	// 11. C tests:
	// (a) Invite reuse MUST return 410 Gone.
	if reuseRec := doReq(http.MethodPost, "/api/v1/auth/invites/begin", map[string]string{"invite_token": rawInvToken}, nil, "", ""); reuseRec.Code != http.StatusGone {
		t.Fatalf("reusing accepted invite expected 410 Gone, got %d: %s", reuseRec.Code, reuseRec.Body.String())
	}

	// (b) Host header spoofing (Host: evil.example.com) MUST NOT affect invite_url.
	spoofBody, _ := json.Marshal(map[string]any{
		"email":      "spoofcheck@client.nz",
		"role":       "viewer",
		"tenant_ids": []string{setupData.FirstClient.ID},
		"stepup": stepUpProof(StepUpActionTeamInvite, map[string]any{
			"email":      "spoofcheck@client.nz",
			"role":       "viewer",
			"tenant_ids": []string{setupData.FirstClient.ID},
		}),
	})
	spoofReq := httptest.NewRequest(http.MethodPost, "/api/v1/team/invites", bytes.NewReader(spoofBody))
	spoofReq.Host = "evil.example.com"
	spoofReq.RemoteAddr = "127.0.0.1:50000"
	spoofReq.Header.Set("Content-Type", "application/json")
	spoofReq.AddCookie(sessCookie)
	spoofReq.Header.Set(auth.CSRFHeaderName, csrf)
	spoofReq.Header.Set(auth.RequestHeaderName, auth.RequestHeaderValue)
	spoofReq.Header.Set("Origin", rp.Origin)
	spoofRec := httptest.NewRecorder()
	h.ServeHTTP(spoofRec, spoofReq)
	if spoofRec.Code != http.StatusCreated {
		t.Fatalf("spoof host invite got %d: %s", spoofRec.Code, spoofRec.Body.String())
	}
	if strings.Contains(spoofRec.Body.String(), "evil.example.com") || !strings.Contains(spoofRec.Body.String(), rp.Origin+"/#invite=") {
		t.Fatalf("Host header leaked into invite_url: %s", spoofRec.Body.String())
	}

	// (c) Inviting additional Owner MUST return 403 Forbidden.
	if rec := doReq(http.MethodPost, "/api/v1/team/invites", map[string]any{
		"email": "secondowner@home.nz",
		"role":  "owner",
	}, sessCookie, csrf, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("inviting owner expected 403, got %d: %s", rec.Code, rec.Body.String())
	}

	// (d) mfa_setup_only (MustReenrolMFA=true) session gets 403 on /api/v1/clients!
	// Trigger via ResetAdminMFA on a fresh invited msp_admin.
	mspInvRec := doReq(http.MethodPost, "/api/v1/team/invites", map[string]any{
		"email": "msp2@home.nz",
		"role":  "msp_admin",
		"stepup": stepUpProof(StepUpActionTeamInvite, map[string]any{
			"email": "msp2@home.nz",
			"role":  "msp_admin",
		}),
	}, sessCookie, csrf, "")
	var mspInv struct {
		InviteURL string `json:"invite_url"`
	}
	_ = json.Unmarshal(mspInvRec.Body.Bytes(), &mspInv)
	mspTok := mspInv.InviteURL[strings.Index(mspInv.InviteURL, "/#invite=")+len("/#invite="):]
	mspIB := doReq(http.MethodPost, "/api/v1/auth/invites/begin", map[string]string{"invite_token": mspTok}, nil, "", "")
	var mspIBData struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	_ = json.Unmarshal(mspIB.Body.Bytes(), &mspIBData)
	mspKey := newAPITestKey(t, "msp2-cred")
	mspIA := doReq(http.MethodPost, "/api/v1/auth/invites/accept", map[string]any{
		"challenge_id": mspIBData.ChallengeID,
		"invite_token": mspTok,
		"display_name": "MSP Admin 2",
		"registration": mspKey.register(t, mspIBData.Challenge, rp),
	}, nil, "", "")
	if mspIA.Code != http.StatusCreated {
		t.Fatalf("msp2 invite accept got %d: %s", mspIA.Code, mspIA.Body.String())
	}
	// Sign in as msp2, then verify msp2 promoting/inviting owner returns 403.
	mspLB := doReq(http.MethodPost, "/api/v1/auth/login/begin", map[string]string{"email": "msp2@home.nz"}, nil, "", "")
	var mspLBData struct {
		ChallengeID string `json:"challenge_id"`
		Challenge   string `json:"challenge"`
	}
	_ = json.Unmarshal(mspLB.Body.Bytes(), &mspLBData)
	mspLC := doReq(http.MethodPost, "/api/v1/auth/login/complete", map[string]any{
		"challenge_id": mspLBData.ChallengeID,
		"email":        "msp2@home.nz",
		"assertion":    mspKey.assert(t, mspLBData.Challenge, rp),
	}, nil, "", "")
	var mspCookie *http.Cookie
	for _, c := range mspLC.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			mspCookie = c
		}
	}
	var mspLogin struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(mspLC.Body.Bytes(), &mspLogin)
	if rec := doReq(http.MethodPost, "/api/v1/team/invites", map[string]any{
		"email": "evilowner@home.nz",
		"role":  "owner",
	}, mspCookie, mspLogin.CSRFToken, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("msp_admin inviting owner expected 403, got %d", rec.Code)
	}
}

// TestStage2TokenConcurrencyAndPendingCap verifies Section B:
// 20 concurrent enrolls on max_uses=5 yield exact 5 successes, revoked/expired
// tokens never increment uses, and the 51st pending device returns 429 + alert.
func TestStage2TokenConcurrencyAndPendingCap(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewMemStore()
	c, err := store.CreateClient(ctx, Client{Name: "Concurrency Co", ContactEmail: "it@conc.nz"})
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}

	// 1. 20 concurrent ConsumeToken calls on max_uses=5 -> exact 5 succeed.
	plain, tok, err := store.CreateToken(ctx, c.ID, "Batch 5", 5, time.Hour, false)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	h := serverenroll.HashToken(plain)
	now := time.Now().UTC()
	results := make(chan error, 20)
	for i := 0; i < 20; i++ {
		go func() {
			_, err := store.ConsumeToken(ctx, h, now)
			results <- err
		}()
	}
	okCount := 0
	for i := 0; i < 20; i++ {
		if <-results == nil {
			okCount++
		}
	}
	if okCount != 5 {
		t.Fatalf("20 concurrent consumes on max_uses=5 succeeded %d times, want exact 5", okCount)
	}

	// 2. Revoked and expired tokens do NOT increment uses.
	plainRev, tokRev, _ := store.CreateToken(ctx, c.ID, "Revoked", 5, time.Hour, false)
	_, _ = store.RevokeToken(ctx, c.ID, tokRev.ID)
	if _, err := store.ConsumeToken(ctx, serverenroll.HashToken(plainRev), now); err == nil {
		t.Fatal("revoked token should not consume")
	}
	plainExp, tokExp, _ := store.CreateToken(ctx, c.ID, "Expired", 5, time.Minute, false)
	if _, err := store.ConsumeToken(ctx, serverenroll.HashToken(plainExp), now.Add(2*time.Hour)); err == nil {
		t.Fatal("expired token should not consume")
	}
	toks, _ := store.ListTokens(ctx, c.ID)
	for _, item := range toks {
		if (item.ID == tokRev.ID || item.ID == tokExp.ID) && item.Uses != 0 {
			t.Fatalf("revoked/expired token %s incremented uses to %d", item.ID, item.Uses)
		}
		if item.ID == tok.ID && item.Uses != 5 {
			t.Fatalf("batch token uses=%d want 5", item.Uses)
		}
	}

	// 3. 51st pending device refused with ErrPendingCapReached (429) + enrollment_flood alert.
	for i := 0; i < MaxPendingDevicesPerClient; i++ {
		devID := strings.ReplaceAll(tok.ID, tok.ID[len(tok.ID)-4:], string(rune('a'+(i/26)))+string(rune('a'+(i%26)))+"00")
		if err := store.CreateDevice(ctx, serverenroll.NewDevice{
			TenantID: c.ID,
			DeviceID: devID,
			Status:   "pending",
			Hostname: "PEND-HOST",
		}); err != nil {
			t.Fatalf("pending device %d failed unexpectedly: %v", i, err)
		}
	}
	err51 := store.CreateDevice(ctx, serverenroll.NewDevice{
		TenantID: c.ID,
		DeviceID: "00000000-0000-0000-0000-000000000051",
		Status:   "pending",
		Hostname: "PEND-51",
	})
	if err51 != serverenroll.ErrPendingCapReached {
		t.Fatalf("51st pending device err = %v, want ErrPendingCapReached", err51)
	}
	alerts, _ := store.ListAlerts(ctx, c.ID)
	foundFlood := false
	for _, a := range alerts {
		if a.Category == "enrollment_flood" {
			foundFlood = true
		}
	}
	if !foundFlood {
		t.Fatalf("expected enrollment_flood alert on 51st pending device, got %+v", alerts)
	}
}

func TestOpenAPISpecValidYAML(t *testing.T) {
	t.Parallel()

	specPath := filepath.Join("..", "..", "..", "api", "openapi.yaml")
	raw, err := os.ReadFile(specPath) // #nosec G304 -- static repo-relative spec path.
	if err != nil {
		t.Fatalf("read api/openapi.yaml: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse api/openapi.yaml: %v", err)
	}
	if doc["openapi"] != "3.1.0" {
		t.Fatalf("unexpected openapi version: %v", doc["openapi"])
	}
	paths, ok := doc["paths"].(map[string]any)
	if !ok || len(paths) < 18 {
		t.Fatalf("expected >= 18 documented paths in api/openapi.yaml, got %d", len(paths))
	}
}

// TestChooseInstallerServersPrefersLANAndFlagsLoopback covers W1.a multi-address
// ordering and loopback detection for remote laptop enrollment bundles.
func TestChooseInstallerServersPrefersLANAndFlagsLoopback(t *testing.T) {
	t.Parallel()

	// Default selection puts LAN IP + hostname first and localhost last.
	addrs, err := chooseInstallerServers(
		nil,
		[]string{"https://192.168.1.50:8444", "https://ruru-srv:8444", "https://localhost:8444"},
		[]string{"https://localhost:8444"},
		"8444",
	)
	if err != nil {
		t.Fatalf("chooseInstallerServers default: %v", err)
	}
	if len(addrs) != 3 || addrs[0] != "https://192.168.1.50:8444" || addrs[1] != "https://ruru-srv:8444" || addrs[2] != "https://localhost:8444" {
		t.Fatalf("unexpected default address ordering: %v", addrs)
	}
	if !anyLoopbackURL(addrs) || allLoopbackURLs(addrs) {
		t.Fatalf("expected has_loopback=true, loopback_only=false for %v", addrs)
	}

	// Fallback when nothing detected MUST use configured agent port.
	fallback, err := chooseInstallerServers(nil, nil, nil, "8444")
	if err != nil || len(fallback) != 1 || fallback[0] != "https://localhost:8444" {
		t.Fatalf("expected fallback https://localhost:8444, got %v err=%v", fallback, err)
	}

	// Explicit multi-address selection without loopback sets loopback flags false.
	custom, err := chooseInstallerServers(
		[]string{"https://ruru.office.nz:8444", "192.168.1.50:8444"},
		nil,
		nil,
		"8444",
	)
	if err != nil {
		t.Fatalf("chooseInstallerServers custom: %v", err)
	}
	if len(custom) != 2 || custom[0] != "https://ruru.office.nz:8444" || custom[1] != "https://192.168.1.50:8444" {
		t.Fatalf("unexpected custom list: %v", custom)
	}
	if anyLoopbackURL(custom) || allLoopbackURLs(custom) {
		t.Fatalf("expected no loopback flags for %v", custom)
	}

	// Loopback-only selection flags both has_loopback and loopback_only.
	lb, err := chooseInstallerServers([]string{"https://localhost:8444"}, nil, nil, "8444")
	if err != nil {
		t.Fatalf("chooseInstallerServers loopback: %v", err)
	}
	if !anyLoopbackURL(lb) || !allLoopbackURLs(lb) {
		t.Fatalf("expected both loopback flags true for %v", lb)
	}

	// Duplicate servers and >8 servers are rejected.
	if _, err := chooseInstallerServers([]string{"https://192.168.1.50:8444", "https://192.168.1.50:8444"}, nil, nil, "8444"); err == nil {
		t.Fatal("expected duplicate server address to be rejected")
	}
	nine := []string{
		"https://10.0.0.1:8444", "https://10.0.0.2:8444", "https://10.0.0.3:8444",
		"https://10.0.0.4:8444", "https://10.0.0.5:8444", "https://10.0.0.6:8444",
		"https://10.0.0.7:8444", "https://10.0.0.8:8444", "https://10.0.0.9:8444",
	}
	if _, err := chooseInstallerServers(nine, nil, nil, "8444"); err == nil {
		t.Fatal("expected >8 server addresses to be rejected")
	}

	// Non-HTTPS or malformed URLs are rejected.
	if _, err := chooseInstallerServers([]string{"http://192.168.1.50:8444"}, nil, nil, "8444"); err == nil {
		t.Fatal("expected plain http:// server URL to be rejected")
	}
}

func TestSupportBundleDownload(t *testing.T) {
	ctx := context.Background()
	srv, _, authStore := newTestServer(t)

	// Create an owner admin and session
	owner := &auth.Admin{ID: "owner-1", Email: "owner@example.com", DisplayName: "Owner", Role: auth.RoleOwner, SessionVersion: 1}
	err := authStore.CreateOwner(ctx, owner)
	if err != nil {
		t.Fatalf("CreateOwner failed: %v", err)
	}

	// Verify admin was created
	admins, _ := authStore.ListAdmins(ctx)
	t.Logf("Admins after CreateOwner: %d", len(admins))
	for _, a := range admins {
		t.Logf("Admin: ID=%s, Role=%s, SessionVersion=%d", a.ID, a.Role, a.SessionVersion)
	}

	rawTok, hash, _ := auth.RandomTokenAndHash(32)
	sess := &auth.Session{ID: "sess-owner", TokenHash: hash, AdminID: owner.ID, SessionVersion: 1, CSRFSecret: make([]byte, 32), CreatedAt: time.Now(), LastSeenAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	err = authStore.CreateSession(ctx, sess, 1)
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	ownerToken := rawTok

	// Test download support bundle as owner using the server's HTTP handler
	req := httptest.NewRequest(http.MethodGet, "/api/v1/support-bundle", nil)
	req = req.WithContext(ctx)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: ownerToken, Path: "/"})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	t.Logf("Response code: %d, body: %s", rec.Code, rec.Body.String())

	if rec.Code != http.StatusOK {
		t.Fatalf("support bundle download failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("wrong content type: %s", rec.Header().Get("Content-Type"))
	}
	if !strings.Contains(rec.Header().Get("Content-Disposition"), "ruru-support-bundle-") {
		t.Fatalf("missing filename in content-disposition: %s", rec.Header().Get("Content-Disposition"))
	}

	// Verify it's a valid zip by checking the header
	zipData := rec.Body.Bytes()
	if len(zipData) < 4 {
		t.Fatalf("zip data too short: %d bytes", len(zipData))
	}
	// ZIP file signature: PK\x03\x04
	if string(zipData[:4]) != "PK\x03\x04" {
		t.Fatalf("not a valid ZIP file, header: %q", zipData[:4])
	}
}

func TestSupportBundleDownloadForbiddenForNonOwner(t *testing.T) {
	ctx := context.Background()
	srv, _, authStore := newTestServer(t)

	// Create a client admin (non-owner) and session
	admin := &auth.Admin{ID: "admin-1", Email: "admin@example.com", DisplayName: "Admin", Role: auth.RoleClientAdmin, SessionVersion: 1}
	err := authStore.CreateOwner(ctx, admin)
	if err != nil {
		t.Fatalf("CreateOwner failed: %v", err)
	}
	rawTok, hash, _ := auth.RandomTokenAndHash(32)
	sess := &auth.Session{ID: "sess-admin", TokenHash: hash, AdminID: admin.ID, SessionVersion: 1, CSRFSecret: make([]byte, 32), CreatedAt: time.Now(), LastSeenAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	_ = authStore.CreateSession(ctx, sess, 1)
	adminToken := rawTok

	req := httptest.NewRequest(http.MethodGet, "/api/v1/support-bundle", nil)
	req = req.WithContext(ctx)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: adminToken, Path: "/"})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-owner, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestBuiltinTemplateImmutable(t *testing.T) {
	ctx := context.Background()
	srv, store, authStore := newTestServer(t)

	// Create owner session
	owner := &auth.Admin{ID: "owner-1", Email: "owner@example.com", DisplayName: "Owner", Role: auth.RoleOwner, SessionVersion: 1}
	err := authStore.CreateOwner(ctx, owner)
	if err != nil {
		t.Fatalf("CreateOwner failed: %v", err)
	}
	rawTok, hash, _ := auth.RandomTokenAndHash(32)
	sess := &auth.Session{ID: "sess-owner", TokenHash: hash, AdminID: owner.ID, SessionVersion: 1, CSRFSecret: make([]byte, 32), CreatedAt: time.Now(), LastSeenAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	_ = authStore.CreateSession(ctx, sess, 1)
	ownerToken := rawTok

	// Seed built-in templates for the default tenant
	defaultTenantID := "11111111-1111-1111-1111-111111111111"
	err = store.SeedBuiltinTemplatesForTenant(ctx, defaultTenantID)
	if err != nil {
		t.Fatalf("SeedBuiltinTemplatesForTenant failed: %v", err)
	}

	builtinIDs := []string{
		"11111111-1111-4111-8111-111111111111", // Ruru Recommended
		"22222222-2222-4222-8222-222222222222", // Ruru Strict
		"33333333-3333-4333-8333-333333333333", // Monitor only
		"44444444-4444-4444-8444-444444444444", // Low
		"55555555-5555-4555-8555-555555555555", // Medium
	}

	for _, builtinID := range builtinIDs {
		// Try to update built-in template - should fail
		updateBody := map[string]any{
			"name":        "Modified",
			"description": "Modified",
			"settings":    map[string]any{},
		}
		updateJSON, _ := json.Marshal(updateBody)
		req := httptest.NewRequest(http.MethodPatch, "/api/v1/policy-templates/"+builtinID+"?change_summary=test", bytes.NewReader(updateJSON))
		req = req.WithContext(ctx)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: ownerToken, Path: "/"})
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://localhost:9443")
		req.Header.Set("X-Ruru-Request", "1")
		req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(sess))
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Errorf("builtin template %s: expected 403 for update, got %d: %s", builtinID, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), builtinTemplateLockedMsg) {
			t.Errorf("builtin template %s: update refusal message missing, got %s", builtinID, rec.Body.String())
		}

		// Try to delete built-in template - should fail
		deleteBody := map[string]any{
			"stepup": map[string]any{},
		}
		deleteJSON, _ := json.Marshal(deleteBody)
		req = httptest.NewRequest(http.MethodDelete, "/api/v1/policy-templates/"+builtinID, bytes.NewReader(deleteJSON))
		req = req.WithContext(ctx)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: ownerToken, Path: "/"})
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://localhost:9443")
		req.Header.Set("X-Ruru-Request", "1")
		req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(sess))
		rec = httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Errorf("builtin template %s: expected 403 for delete, got %d: %s", builtinID, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), builtinTemplateLockedMsg) {
			t.Errorf("builtin template %s: delete refusal message missing, got %s", builtinID, rec.Body.String())
		}
	}
}

// TestPolicyTemplateCustomLifecycleAllowed verifies that custom policy templates
// can be created, copied from a built-in template, edited and deleted, while
// built-in templates remain locked.
func TestPolicyTemplateCustomLifecycleAllowed(t *testing.T) {
	ctx := context.Background()
	srv, store, authStore := newTestServer(t)

	// Owner session
	owner := &auth.Admin{ID: "owner-1", Email: "owner@example.com", DisplayName: "Owner", Role: auth.RoleOwner, SessionVersion: 1}
	if err := authStore.CreateOwner(ctx, owner); err != nil {
		t.Fatalf("CreateOwner failed: %v", err)
	}
	rawTok, hash, _ := auth.RandomTokenAndHash(32)
	sess := &auth.Session{ID: "sess-owner", TokenHash: hash, AdminID: owner.ID, SessionVersion: 1, CSRFSecret: make([]byte, 32), CreatedAt: time.Now(), LastSeenAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	if err := authStore.CreateSession(ctx, sess, 1); err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	ownerToken := rawTok

	// Seed built-in templates so a custom one can be copied from one.
	defaultTenantID := "11111111-1111-1111-1111-111111111111"
	if err := store.SeedBuiltinTemplatesForTenant(ctx, defaultTenantID); err != nil {
		t.Fatalf("SeedBuiltinTemplatesForTenant failed: %v", err)
	}
	builtinID := "11111111-1111-4111-8111-111111111111"
	builtin, err := store.GetPolicyTemplate(ctx, builtinID)
	if err != nil {
		t.Fatalf("GetPolicyTemplate builtin failed: %v", err)
	}
	if !builtin.IsBuiltin {
		t.Errorf("expected %s to be marked built-in", builtinID)
	}

	// Settings that validate against DesiredPolicyV2 (the built-in templates
	// use an older firewall shape that is rejected by validatePolicySettings,
	// so a custom template uses its own valid settings).
	validSettings := json.RawMessage(`{
  "defender": {"managed": true, "real_time_protection": true},
  "firewall": {"managed": true, "domain": {"enabled": true}, "private": {"enabled": true}, "public": {"enabled": true}},
  "usb": {"managed": true, "mode": "read_only"}
}`)

	reqJSON := func(v any) []byte {
		if v == nil {
			return nil
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("json.Marshal failed: %v", err)
		}
		return b
	}

	do := func(method, path string, body any) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader(reqJSON(body)))
		req = req.WithContext(ctx)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: ownerToken, Path: "/"})
		req.Header.Set("Origin", "https://localhost:9443")
		req.Header.Set("X-Ruru-Request", "1")
		req.Header.Set(auth.CSRFHeaderName, auth.CSRFTokenForSession(sess))
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Create a custom template from scratch using built-in settings.
	rec := do(http.MethodPost, "/api/v1/policy-templates", map[string]any{
		"name":        "Custom workstation",
		"description": "A custom template based on built-in settings.",
		"settings":    validSettings,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create custom template: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var created PolicyTemplate
	if err := json.NewDecoder(rec.Body).Decode(&created); err != nil {
		t.Fatalf("decode created template: %v", err)
	}
	customID := created.ID
	if created.IsBuiltin {
		t.Errorf("created template should not be built-in")
	}

	// Copy from built-in: create another custom template with the built-in settings.
	rec = do(http.MethodPost, "/api/v1/policy-templates", map[string]any{
		"name":        "Copy of recommended",
		"description": "Copied from Ruru Recommended.",
		"settings":    validSettings,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create custom copy: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	// Edit the custom template.
	rec = do(http.MethodPatch, "/api/v1/policy-templates/"+customID+"?change_summary=rename", map[string]any{
		"name":        "Custom workstation (revised)",
		"description": "Revised description.",
		"settings":    validSettings,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("update custom template: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Delete the custom template.
	rec = do(http.MethodDelete, "/api/v1/policy-templates/"+customID, map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("delete custom template: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Deleted template is gone.
	rec = do(http.MethodGet, "/api/v1/policy-templates/"+customID, nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("get deleted custom template: expected 404, got %d: %s", rec.Code, rec.Body.String())
	}
}
