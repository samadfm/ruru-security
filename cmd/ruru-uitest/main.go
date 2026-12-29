// SPDX-License-Identifier: AGPL-3.0-only
//go:build uitest
// +build uitest

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/ruru-security/ruru/internal/approval"
	"github.com/ruru-security/ruru/internal/server/api"
	"github.com/ruru-security/ruru/internal/server/auth"
)

const (
	uitestVersion     = "0.1.0-uitest"
	sessionCookieName = "ruru_uitest_session"
)

type routeInfo struct {
	Path         string `json:"path"`
	Title        string `json:"title"`
	RequiresAuth bool   `json:"requiresAuth"`
}

func main() {
	ctx := context.Background()

	// 1. Create MemStore and seed test data
	apiStore := api.NewMemStore()
	seedTestData(ctx, apiStore)

	// 2. Create auth service with Owner admin
	authStore := auth.NewMemStore()
	authSvc := createAuthService(ctx, authStore)

	// 3. Create Owner session and get cookie value
	sessionCookie, ownerAdmin := createOwnerSession(ctx, authSvc, authStore)

	// 4. Build API server with MemStore and auth
	apiServer := createAPIServer(apiStore, authSvc)

	// 5. Determine console dist path
	distPath := resolveConsoleDist()
	if distPath == "" {
		slog.Error("console/dist not found. Run 'npm run build' in console/ first.")
		os.Exit(1)
	}

	// 6. Create HTTP mux with API, console, and uitest endpoints
	mux := http.NewServeMux()

	// API routes under /api/v1/.
	// Wrap the API handler so the uitest session cookie (ruru_uitest_session,
	// set by the Playwright harness) is copied to __Host-ruru_session, which is
	// the cookie name the auth middleware expects (auth.SessionCookieName).
	// This keeps the uitest harness on HTTP localhost while the production
	// auth layer keeps its strict __Host- cookie name.
	apiHandler := copyUITestSessionCookie(apiServer.Handler())
	mux.Handle("/api/v1/", apiHandler)

	// UITest endpoints (no auth required)
	mux.HandleFunc("/uitest/session-cookie", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"cookieName":  sessionCookieName,
			"cookieValue": sessionCookie,
			"ownerEmail":  ownerAdmin.Email,
			"ownerID":     ownerAdmin.ID,
		})
	})

	mux.HandleFunc("/uitest/routes", func(w http.ResponseWriter, r *http.Request) {
		routes := getConsoleRoutes()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(routes)
	})

	// Console static files with security headers
	consoleHandler := createConsoleHandler(distPath)
	mux.Handle("/", consoleHandler)

	// 7. Start server on fixed port for testing
	server := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	listener, err := net.Listen("tcp", "127.0.0.1:34567")
	if err != nil {
		slog.Error("failed to listen", "error", err)
		os.Exit(1)
	}
	defer listener.Close()

	port := 34567
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)

	slog.Info("UI test server started", "baseURL", baseURL, "consoleDir", distPath)
	fmt.Printf("UITEST_BASE_URL=%s\n", baseURL)

	// Log all requests for debugging
	loggedMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slog.Debug("request", "method", r.Method, "path", r.URL.Path)
		mux.ServeHTTP(w, r)
	})
	server.Handler = loggedMux

	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("server error", "error", err)
		os.Exit(1)
	}
}

func seedTestData(ctx context.Context, store api.Store) {
	now := time.Now().UTC()

	// Create installation metadata
	if err := store.SetInstallationMeta(ctx, "Ruru Test", []string{"http://127.0.0.1:9443"}, "", ""); err != nil {
		slog.Error("failed to set installation meta", "error", err)
	}

	// Create MSP client (tenant)
	mspClient := api.Client{
		ID:             "11111111-1111-1111-1111-111111111111",
		Name:           "Ruru MSP",
		LegalName:      "Ruru Security MSP Ltd",
		Country:        "NZ",
		ContactPerson:  "Test Owner",
		ContactEmail:   "owner@test.ruru",
		SupportEmail:   "support@test.ruru",
		AlertEmail:     "alerts@test.ruru",
		IsSelf:         true,
		Plan:           "msp",
		DeviceLimit:    1000,
		DefaultModules: map[string]bool{"antivirus": true, "firewall": true, "web": true, "edr": true},
		CreatedAt:      now,
		Edition:        "business",
	}
	if _, err := store.CreateClient(ctx, mspClient); err != nil {
		slog.Error("failed to create MSP client", "error", err)
	}

	// Create Client 1 (Business)
	client1 := api.Client{
		ID:             "22222222-2222-2222-2222-222222222222",
		Name:           "Acme Corp",
		LegalName:      "Acme Corporation Ltd",
		Country:        "US",
		ContactPerson:  "John Admin",
		ContactEmail:   "admin@acme.test",
		SupportEmail:   "support@acme.test",
		AlertEmail:     "alerts@acme.test",
		IsSelf:         false,
		Plan:           "business",
		DeviceLimit:    100,
		DefaultModules: map[string]bool{"antivirus": true, "firewall": true, "web": true, "edr": true},
		CreatedAt:      now,
		Edition:        "business",
	}
	if _, err := store.CreateClient(ctx, client1); err != nil {
		slog.Error("failed to create client1", "error", err)
	}

	// Create Client 2 (Home)
	client2 := api.Client{
		ID:             "33333333-3333-3333-3333-333333333333",
		Name:           "Smith Family",
		LegalName:      "",
		Country:        "NZ",
		ContactPerson:  "Jane Smith",
		ContactEmail:   "jane@smith.test",
		SupportEmail:   "",
		AlertEmail:     "jane@smith.test",
		IsSelf:         false,
		Plan:           "home",
		DeviceLimit:    10,
		DefaultModules: map[string]bool{"antivirus": true, "web": true},
		CreatedAt:      now,
		Edition:        "home",
	}
	if _, err := store.CreateClient(ctx, client2); err != nil {
		slog.Error("failed to create client2", "error", err)
	}

	// Seed built-in policy templates for each tenant
	for _, tenantID := range []string{mspClient.ID, client1.ID, client2.ID} {
		if err := store.SeedBuiltinTemplatesForTenant(ctx, tenantID); err != nil {
			slog.Error("failed to seed templates", "tenant", tenantID, "error", err)
		}
	}

	// Assign default policy to each client
	for _, clientID := range []string{client1.ID, client2.ID} {
		templates, _ := store.ListPolicyTemplates(ctx)
		if len(templates) > 0 {
			store.SetClientPolicyAssignment(ctx, clientID, templates[0].ID, 1, "system")
		}
	}

	// Create 4 devices (2 per client)
	devices := []api.Device{
		{
			ID:              "44444444-4444-4444-4444-444444444444",
			TenantID:        client1.ID,
			Hostname:        "ACME-WORKSTATION-01",
			OSName:          "Windows 11 Pro",
			OSVersion:       "10.0.22631",
			AgentVersion:    "0.1.0",
			PrimaryIP:       "192.168.1.10",
			Status:          "active",
			Online:          true,
			LastSeen:        now,
			PostureScore:    85,
			PostureMeasured: true,
			Modules:         map[string]bool{"antivirus": true, "firewall": true, "web": true, "edr": true},
			PendingUpdates:  3,
		},
		{
			ID:              "55555555-5555-5555-5555-555555555555",
			TenantID:        client1.ID,
			Hostname:        "ACME-SERVER-01",
			OSName:          "Windows Server 2022",
			OSVersion:       "10.0.20348",
			AgentVersion:    "0.1.0",
			PrimaryIP:       "192.168.1.11",
			Status:          "active",
			Online:          true,
			LastSeen:        now.Add(-2 * time.Hour),
			PostureScore:    92,
			PostureMeasured: true,
			Modules:         map[string]bool{"antivirus": true, "firewall": true, "web": true, "edr": true},
			PendingUpdates:  0,
		},
		{
			ID:              "66666666-6666-6666-6666-666666666666",
			TenantID:        client2.ID,
			Hostname:        "SMITH-LAPTOP",
			OSName:          "Windows 11 Home",
			OSVersion:       "10.0.22631",
			AgentVersion:    "0.1.0",
			PrimaryIP:       "192.168.1.20",
			Status:          "active",
			Online:          true,
			LastSeen:        now,
			PostureScore:    78,
			PostureMeasured: true,
			Modules:         map[string]bool{"antivirus": true, "web": true},
			PendingUpdates:  1,
		},
		{
			ID:              "77777777-7777-7777-7777-777777777777",
			TenantID:        client2.ID,
			Hostname:        "SMITH-DESKTOP",
			OSName:          "Windows 10 Pro",
			OSVersion:       "10.0.19045",
			AgentVersion:    "0.1.0",
			PrimaryIP:       "192.168.1.21",
			Status:          "active",
			Online:          false,
			LastSeen:        now.Add(-24 * time.Hour),
			PostureScore:    65,
			PostureMeasured: false,
			Modules:         map[string]bool{"antivirus": true, "web": true},
			PendingUpdates:  5,
		},
	}

	for _, d := range devices {
		if err := store.UpsertDevice(ctx, d); err != nil {
			slog.Error("failed to upsert device", "device", d.Hostname, "error", err)
		}
	}

	// Create alerts
	alerts := []api.Alert{
		{ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", TenantID: client1.ID, DeviceID: devices[0].ID, Severity: "critical", Category: "malware", Title: "Ransomware detected", Detail: "Suspicious encryption activity on ACME-WORKSTATION-01", Acknowledged: false, CreatedAt: now.Add(-1 * time.Hour)},
		{ID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", TenantID: client1.ID, DeviceID: devices[1].ID, Severity: "high", Category: "vulnerability", Title: "Critical CVE unpatched", Detail: "CVE-2024-12345 affects Windows Server", Acknowledged: false, CreatedAt: now.Add(-3 * time.Hour)},
		{ID: "cccccccc-cccc-cccc-cccc-cccccccccccc", TenantID: client2.ID, DeviceID: devices[2].ID, Severity: "medium", Category: "policy", Title: "Firewall rule violation", Detail: "Outbound connection to known malicious IP blocked", Acknowledged: true, CreatedAt: now.Add(-6 * time.Hour)},
		{ID: "dddddddd-dddd-dddd-dddd-dddddddddddd", TenantID: client2.ID, DeviceID: devices[3].ID, Severity: "low", Category: "health", Title: "Disk space low", Detail: "SMITH-DESKTOP has 8% free space on C:", Acknowledged: false, CreatedAt: now.Add(-12 * time.Hour)},
		{ID: "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee", TenantID: mspClient.ID, Severity: "medium", Category: "system", Title: "Agent version outdated", Detail: "3 devices running agent version 0.0.9", Acknowledged: false, CreatedAt: now.Add(-24 * time.Hour)},
	}

	for _, a := range alerts {
		if _, err := store.AddAlert(ctx, a); err != nil {
			slog.Error("failed to add alert", "alert", a.Title, "error", err)
		}
	}

	// Create script library entries
	scripts := []api.ScriptLibraryRecord{
		{ID: "ffffffff-ffff-ffff-ffff-ffffffffffff", TenantID: mspClient.ID, Name: "Restart Windows Update", Description: "Restarts the Windows Update service and triggers a scan", ScriptType: "powershell", IsBuiltin: false, CreatedBy: "owner@test.ruru", CreatedAt: now},
		{ID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", TenantID: mspClient.ID, Name: "Flush DNS Cache", Description: "Clears the DNS resolver cache on the device", ScriptType: "powershell", IsBuiltin: false, CreatedBy: "owner@test.ruru", CreatedAt: now},
		{ID: "bbbbbbbb-cccc-dddd-eeee-ffffffffffff", TenantID: mspClient.ID, Name: "Collect System Info", Description: "Gathers hardware and OS information for inventory", ScriptType: "powershell", IsBuiltin: false, CreatedBy: "owner@test.ruru", CreatedAt: now},
	}

	for _, s := range scripts {
		if _, err := store.CreateScriptLibrary(ctx, s); err != nil {
			slog.Error("failed to create script", "script", s.Name, "error", err)
		}
	}

	// Create report templates
	reportTemplates := []api.ReportTemplate{
		{ID: "11111111-2222-3333-4444-555555555555", ClientID: client1.ID, Name: "Monthly Security Summary", Type: "compliance", Config: json.RawMessage(`{}`), Enabled: true, CreatedBy: "owner@test.ruru", CreatedAt: now, UpdatedAt: now},
		{ID: "22222222-3333-4444-5555-666666666666", ClientID: client2.ID, Name: "Home Device Health", Type: "compliance", Config: json.RawMessage(`{}`), Enabled: true, CreatedBy: "owner@test.ruru", CreatedAt: now, UpdatedAt: now},
	}

	for _, rt := range reportTemplates {
		if _, err := store.CreateReportTemplate(ctx, rt); err != nil {
			slog.Error("failed to create report template", "template", rt.Name, "error", err)
		}
	}

	// Create generated reports
	generatedReports := []api.GeneratedReport{
		{ID: "33333333-4444-5555-6666-777777777777", ClientID: client1.ID, TemplateID: reportTemplates[0].ID, ReportType: "compliance", Status: "completed", Format: "pdf", GeneratedBy: "owner@test.ruru", GeneratedAt: now.Add(-7 * 24 * time.Hour), CompletedAt: &[]time.Time{now.Add(-7 * 24 * time.Hour)}[0]},
		{ID: "44444444-5555-6666-7777-888888888888", ClientID: client2.ID, TemplateID: reportTemplates[1].ID, ReportType: "compliance", Status: "completed", Format: "pdf", GeneratedBy: "owner@test.ruru", GeneratedAt: now.Add(-3 * 24 * time.Hour), CompletedAt: &[]time.Time{now.Add(-3 * 24 * time.Hour)}[0]},
	}

	for _, gr := range generatedReports {
		if _, err := store.CreateGeneratedReport(ctx, gr); err != nil {
			slog.Error("failed to create generated report", "report", gr.ID, "error", err)
		}
	}

	// Mark setup as complete so the console shows the dashboard shell instead of the setup wizard.
	if err := store.MarkSetupDone(ctx); err != nil {
		slog.Error("failed to mark setup done", "error", err)
	}

	// Enable feature flags for preview features
	store.SetFeatureFlag(ctx, "vault", true, "system")
	store.SetFeatureFlag(ctx, "ransomware_restore", true, "system")
	store.SetFeatureFlag(ctx, "software_install", true, "system")
	store.SetFeatureFlag(ctx, "application_control", true, "system")
	store.SetFeatureFlag(ctx, "mac_agent_enrollment", true, "system")
	store.SetFeatureFlag(ctx, "home_signup", true, "system")
}

func createAuthService(ctx context.Context, store auth.Store) *auth.Service {
	// Create a passkey for the owner
	ownerPasskey := createTestPasskey()

	rp := approval.RelyingParty{
		ID:     "127.0.0.1",
		Origin: "http://127.0.0.1",
	}

	svc, err := auth.NewService(auth.Config{
		RP:             rp,
		AllowedRPs:     []approval.RelyingParty{rp},
		Store:          store,
		PasswordPepper: make([]byte, 32),
		RecoveryPepper: make([]byte, 32),
		Now:            time.Now,
	})
	if err != nil {
		slog.Error("failed to create auth service", "error", err)
		os.Exit(1)
	}

	// Create Owner admin with passkey
	ownerID := "owner-admin-id"
	owner := &auth.Admin{
		ID:                 ownerID,
		Email:              "owner@test.ruru",
		DisplayName:        "Test Owner",
		Role:               auth.RoleOwner,
		PasswordHash:       "",
		Passkeys:           []approval.Key{ownerPasskey},
		SessionVersion:     1,
		RecoveryCodeHashes: [][]byte{},
		CreatedAt:          time.Now().UTC(),
	}

	if err := svc.Store().CreateOwner(ctx, owner); err != nil && !strings.Contains(err.Error(), "already exists") {
		slog.Error("failed to create owner", "error", err)
		os.Exit(1)
	}

	return svc
}

func createTestPasskey() approval.Key {
	// Create a deterministic test passkey (Ed25519)
	seed := make([]byte, 32)
	rand.Read(seed)
	pubKey := make([]byte, 32)
	copy(pubKey, seed)
	return approval.Key{
		AdminID:      "owner-admin-id",
		CredentialID: []byte("test-credential-id"),
		Alg:          -8, // Ed25519
		PublicKey:    pubKey,
	}
}

func createOwnerSession(ctx context.Context, svc *auth.Service, store auth.Store) (string, *auth.Admin) {
	ownerID := "owner-admin-id"
	owner, err := store.GetAdminByID(ctx, ownerID)
	if err != nil {
		slog.Error("failed to get owner", "error", err)
		os.Exit(1)
	}

	// Create a session for the owner
	sessionID := uuid.New().String()
	rawToken := generateSessionToken()
	tokenHash := sha256.Sum256([]byte(rawToken))
	csrfSecret := make([]byte, 32)
	rand.Read(csrfSecret)

	session := &auth.Session{
		ID:             sessionID,
		AdminID:        ownerID,
		SessionVersion: owner.SessionVersion,
		TokenHash:      tokenHash[:],
		CSRFSecret:     csrfSecret,
		CreatedAt:      time.Now().UTC(),
		ExpiresAt:      time.Now().UTC().Add(24 * time.Hour),
		LastSeenAt:     time.Now().UTC(),
		SourceIP:       "127.0.0.1",
		MFASetupOnly:   false,
	}

	if err := store.CreateSession(ctx, session, 1); err != nil {
		slog.Error("failed to create session", "error", err)
		os.Exit(1)
	}

	// Build the __Host- cookie value
	cookie := auth.BuildSessionCookie(rawToken)
	return cookie.Value, owner
}

func generateSessionToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func createAPIServer(store api.Store, authSvc *auth.Service) *api.Server {
	deps := api.Dependencies{
		Store:                    store,
		Auth:                     authSvc,
		Version:                  uitestVersion,
		CanonicalOrigin:          "http://127.0.0.1",
		AllowedOrigins:           []string{"http://127.0.0.1"},
		ConsoleMode:              "localhost",
		ConsoleRPID:              "127.0.0.1",
		ConsoleCASHA256:          "",
		ConsoleCADER:             nil,
		DefaultAgentPort:         "8444",
		DetectedAgentAddresses:   []string{"http://127.0.0.1:8444"},
		AgentBinaryHashes:        func() map[string]string { return nil },
		SignDownloadQuery:        func(target, tokenID string, exp time.Time) string { return "" },
		AgentServerSPKIPin:       "",
		ReleaseDir:               "",
		ReleaseKeys:              nil,
		ReleaseStoreDir:          "",
		OnServerAddressesChanged: nil,
		SetupGate:                nil,
		SMTPTester:               nil,
		InviteEmailSender:        nil,
		PasswordResetEmailSender: nil,
		ExposureStore:            nil,
		ExposureChecker:          nil,
		ExposureHTTPClient:       nil,
		SignReport:               nil,
		OIDCTransactionStore:     nil,
	}

	server, err := api.NewServer(deps)
	if err != nil {
		slog.Error("failed to create API server", "error", err)
		os.Exit(1)
	}
	return server
}

func resolveConsoleDist() string {
	// Try relative to cmd/ruru-uitest
	paths := []string{
		filepath.Join("..", "..", "console", "dist"),
		filepath.Join("..", "..", "..", "console", "dist"),
		"console/dist",
	}

	for _, p := range paths {
		abs, _ := filepath.Abs(p)
		if _, err := os.Stat(abs); err == nil {
			// Check for index.html
			if _, err := os.Stat(filepath.Join(abs, "index.html")); err == nil {
				return abs
			}
		}
	}
	return ""
}

func createConsoleHandler(distPath string) http.Handler {
	fs := http.FileServer(http.Dir(distPath))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Security headers matching the real server
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()")

		// Handle SPA routing - serve index.html for non-asset routes
		path := r.URL.Path
		if path != "/" && !strings.HasPrefix(path, "/api/") && !strings.HasPrefix(path, "/uitest/") {
			// Check if file exists
			fullPath := filepath.Join(distPath, path)
			if _, err := os.Stat(fullPath); os.IsNotExist(err) {
				// Serve index.html for SPA routes
				r.URL.Path = "/"
			}
		}

		fs.ServeHTTP(w, r)
	})
}

// copyUITestSessionCookie copies the ruru_uitest_session cookie (set by the
// Playwright harness on HTTP localhost) to __Host-ruru_session so the auth
// middleware (auth.SessionCookieName) can find it. uitest build tag only.
// Modifies the Cookie header directly to avoid r.Cookie() parsing caches.
func copyUITestSessionCookie(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const uitestName = sessionCookieName + "="
		header := r.Header.Get("Cookie")
		start := strings.Index(header, uitestName)
		if start < 0 {
			next.ServeHTTP(w, r)
			return
		}
		start += len(uitestName)
		end := strings.IndexByte(header[start:], ';')
		if end < 0 {
			end = len(header) - start
		}
		value := header[start : start+end]
		if value == "" {
			next.ServeHTTP(w, r)
			return
		}
		existing := r.Header.Get("Cookie")
		if existing == "" {
			r.Header.Set("Cookie", auth.SessionCookieName+"="+value)
		} else {
			r.Header.Set("Cookie", existing+"; "+auth.SessionCookieName+"="+value)
		}
		next.ServeHTTP(w, r)
	})
}

func getConsoleRoutes() []routeInfo {
	// These match the activePage values in console/src/App.svelte
	// Extracted from the navigation structure
	return []routeInfo{
		{Path: "/", Title: "Security overview", RequiresAuth: true},
		{Path: "/home", Title: "Home customers", RequiresAuth: true},
		{Path: "/signup", Title: "Create your Ruru Security Home account", RequiresAuth: false},
		{Path: "/clients", Title: "Clients", RequiresAuth: true},
		{Path: "/health", Title: "Health", RequiresAuth: true},
		{Path: "/devices", Title: "Managed devices", RequiresAuth: true},
		{Path: "/policies", Title: "Protection rules", RequiresAuth: true},
		{Path: "/alerts", Title: "Security alerts", RequiresAuth: true},
		{Path: "/patches", Title: "Software updates", RequiresAuth: true},
		{Path: "/vulnerabilities", Title: "Vulnerabilities", RequiresAuth: true},
		{Path: "/ai-posture", Title: "AI posture", RequiresAuth: true},
		{Path: "/email", Title: "Email protection", RequiresAuth: true},
		{Path: "/activity", Title: "Admin activity", RequiresAuth: true},
		{Path: "/usage", Title: "Usage export", RequiresAuth: true},
		{Path: "/team", Title: "Team and access", RequiresAuth: true},
		{Path: "/account", Title: "My account", RequiresAuth: true},
		{Path: "/settings", Title: "Server and email settings", RequiresAuth: true},
		{Path: "/protection", Title: "Protection overview", RequiresAuth: true},
		{Path: "/protection/antivirus", Title: "Antivirus", RequiresAuth: true},
		{Path: "/protection/web", Title: "Web protection", RequiresAuth: true},
		{Path: "/protection/web-filtering", Title: "Web filtering", RequiresAuth: true},
		{Path: "/protection/ransomware", Title: "Ransomware protection", RequiresAuth: true},
		{Path: "/protection/asr", Title: "Attack surface reduction", RequiresAuth: true},
		{Path: "/protection/firewall", Title: "Firewall", RequiresAuth: true},
		{Path: "/protection/device-control", Title: "Device control", RequiresAuth: true},
		{Path: "/protection/application-control", Title: "Application control", RequiresAuth: true},
		{Path: "/protection/exclusions", Title: "Exclusions", RequiresAuth: true},
		{Path: "/protection/templates", Title: "Policy templates", RequiresAuth: true},
		{Path: "/vault", Title: "Password vault", RequiresAuth: true},
		{Path: "/script-library", Title: "Script library", RequiresAuth: true},
	}
}
