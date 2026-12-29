// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ruru-security/ruru/internal/server/auth"
	"github.com/ruru-security/ruru/internal/server/exposure"
	"github.com/ruru-security/ruru/internal/server/setup"
)

func newTestServerWithDeps(t *testing.T, deps Dependencies) *Server {
	t.Helper()
	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv
}

func setupGate(t *testing.T, store Store) *setup.Gate {
	t.Helper()
	ctx := context.Background()
	gate, _, err := setup.NewGate(ctx, store, nil, setup.Config{})
	if err != nil {
		t.Fatalf("setup.NewGate: %v", err)
	}
	return gate
}

func makeRequest(t *testing.T, method, path string, admin *auth.Admin, sessionID string, origin string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	sess := &auth.Session{ID: sessionID, AdminID: admin.ID}
	req = req.WithContext(auth.WithPrincipal(req.Context(), sess, admin))
	req.Header.Set("Origin", origin)
	req.Header.Set("X-Ruru-Request", "1")
	return req
}

func setPathValues(req *http.Request, clientID, channelID string) {
	req.SetPathValue("clientID", clientID)
	req.SetPathValue("channelID", channelID)
}

func makeTestAdmin(id string, role auth.Role, tenantIDs []string) *auth.Admin {
	return &auth.Admin{ID: id, Email: "admin@example.com", Role: role, TenantIDs: tenantIDs}
}

// newTLSTestServerOnLAN creates an HTTPS httptest.Server that listens on loopback.
// This avoids Windows Firewall prompts during tests.
func newTLSTestServerOnLAN(t *testing.T, handler http.Handler) (*httptest.Server, string) {
	t.Helper()
	lanIP := "127.0.0.1"

	ln, err := net.Listen("tcp", lanIP+":0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	// Generate a self-signed certificate for the LAN IP
	cert, err := generateSelfSignedCert(lanIP)
	if err != nil {
		t.Fatalf("generateSelfSignedCert: %v", err)
	}

	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}}
	tlsListener := tls.NewListener(ln, tlsConfig)

	server := httptest.NewUnstartedServer(handler)
	server.Listener = tlsListener
	server.Start()

	// Update URL to use HTTPS since we're using a TLS listener
	server.URL = "https://" + server.Listener.Addr().String()

	return server, lanIP
}

// generateSelfSignedCert creates a self-signed certificate for the given IP.
func generateSelfSignedCert(ip string) (tls.Certificate, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Ruru Test"},
		},
		IPAddresses: []net.IP{net.ParseIP(ip)},
		NotBefore:   time.Now().Add(-time.Hour),
		NotAfter:    time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  priv,
	}, nil
}

func TestHandleTestNotificationChannelEmailSuccess(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	gate := setupGate(t, store)

	smtpCalled := false
	smtpTo := ""
	deps := Dependencies{
		CanonicalOrigin: "https://test.ruru.local",
		AllowedOrigins:  []string{"https://test.ruru.local"},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
		SMTPTester: func(ctx context.Context, cfg SMTPSettings, password, toAddress string) error {
			smtpCalled = true
			smtpTo = toAddress
			return nil
		},
	}
	srv := newTestServerWithDeps(t, deps)

	client, err := store.CreateClient(ctx, Client{Name: "Test Client"})
	if err != nil {
		t.Fatal(err)
	}

	channel, err := store.CreateNotificationChannel(ctx, NotificationChannel{
		TenantID:    client.ID,
		ChannelType: NotificationChannelEmail,
		Name:        "Test Email Channel",
	}, "admin@example.com", "admin-id")
	if err != nil {
		t.Fatal(err)
	}

	_, err = store.SaveSMTPSettings(ctx, SMTPSettings{
		Preset:      "generic",
		Host:        "smtp.example.com",
		Port:        587,
		TLSMode:     "starttls",
		Username:    "alerts@example.com",
		Password:    "test-password",
		FromName:    "Ruru Test",
		FromAddress: "alerts@example.com",
		Configured:  true,
	})
	if err != nil {
		t.Fatal(err)
	}

	admin := makeTestAdmin("admin-id", auth.RoleClientAdmin, []string{client.ID})
	req := makeRequest(t, http.MethodPost, "/api/v1/clients/"+client.ID+"/notification-channels/"+channel.ID+"/test", admin, "sess-1", "https://test.ruru.local")
	setPathValues(req, client.ID, channel.ID)

	rec := httptest.NewRecorder()
	srv.handleTestNotificationChannel(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}

	if !resp["success"].(bool) {
		t.Fatalf("expected success=true, got %v", resp)
	}

	if !smtpCalled {
		t.Fatal("SMTPTester was not called")
	}

	if smtpTo != "admin@example.com" {
		t.Fatalf("test email sent to %s, expected admin@example.com", smtpTo)
	}

	msg := resp["message"].(string)
	if msg != "Test email sent to admin@example.com via channel Test Email Channel" {
		t.Fatalf("unexpected message: %s", msg)
	}
}

func TestHandleTestNotificationChannelEmailNoSMTP(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	gate := setupGate(t, store)

	deps := Dependencies{
		CanonicalOrigin: "https://test.ruru.local",
		AllowedOrigins:  []string{"https://test.ruru.local"},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
	}
	srv := newTestServerWithDeps(t, deps)

	client, err := store.CreateClient(ctx, Client{Name: "Test Client"})
	if err != nil {
		t.Fatal(err)
	}

	channel, err := store.CreateNotificationChannel(ctx, NotificationChannel{
		TenantID:    client.ID,
		ChannelType: NotificationChannelEmail,
		Name:        "Test Email Channel",
	}, "admin@example.com", "admin-id")
	if err != nil {
		t.Fatal(err)
	}

	admin := makeTestAdmin("admin-id", auth.RoleClientAdmin, []string{client.ID})
	req := makeRequest(t, http.MethodPost, "/api/v1/clients/"+client.ID+"/notification-channels/"+channel.ID+"/test", admin, "sess-1", "https://test.ruru.local")
	setPathValues(req, client.ID, channel.ID)

	rec := httptest.NewRecorder()
	srv.handleTestNotificationChannel(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestHandleTestNotificationChannelWebhookSuccess(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	gate := setupGate(t, store)

	webhookCalled := false
	testServer, allowedHost := newTLSTestServerOnLAN(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookCalled = true
		var payload map[string]any
		json.NewDecoder(r.Body).Decode(&payload)
		if payload["test"] != true {
			t.Errorf("unexpected payload: %v", payload)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer testServer.Close()

	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // #nosec G402 -- test only, self-signed cert
	}
	httpClient, err := exposure.NewSafeHTTPClient(allowedHost, 10, time.Hour, tlsConfig, true)
	if err != nil {
		t.Fatalf("NewSafeHTTPClient: %v", err)
	}
	defer httpClient.Close()

	deps := Dependencies{
		CanonicalOrigin:    "https://test.ruru.local",
		AllowedOrigins:     []string{"https://test.ruru.local"},
		Store:              store,
		SetupGate:          gate,
		Auth:               authSvc,
		CA:                 nil,
		ExposureHTTPClient: httpClient,
	}
	srv := newTestServerWithDeps(t, deps)

	client, err := store.CreateClient(ctx, Client{Name: "Test Client"})
	if err != nil {
		t.Fatal(err)
	}

	hmacSecret := "test-hmac-secret"
	channel, err := store.CreateNotificationChannel(ctx, NotificationChannel{
		TenantID:      client.ID,
		ChannelType:   NotificationChannelWebhook,
		Name:          "Test Webhook Channel",
		WebhookURLEnc: testServer.URL,
		HMACSecretEnc: hmacSecret,
	}, "admin@example.com", "admin-id")
	if err != nil {
		t.Fatal(err)
	}

	admin := makeTestAdmin("admin-id", auth.RoleClientAdmin, []string{client.ID})
	req := makeRequest(t, http.MethodPost, "/api/v1/clients/"+client.ID+"/notification-channels/"+channel.ID+"/test", admin, "sess-1", "https://test.ruru.local")
	setPathValues(req, client.ID, channel.ID)

	rec := httptest.NewRecorder()
	srv.handleTestNotificationChannel(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}

	if !resp["success"].(bool) {
		t.Fatalf("expected success=true, got %v", resp)
	}

	if !webhookCalled {
		t.Fatal("webhook was not called")
	}

	// webhookURL is just the path ("/") from r.URL.String(), verify it was called on the correct server
	// by checking the response message contains the channel name
	msg := resp["message"].(string)
	if msg != "Test webhook sent to Test Webhook Channel (status 200)" {
		t.Fatalf("unexpected message: %s", msg)
	}
}

func TestHandleTestNotificationChannelWebhookSSRFBlocked(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	gate := setupGate(t, store)

	httpClient, err := exposure.NewSafeHTTPClient("", 10, time.Hour, nil, false)
	if err != nil {
		t.Fatalf("NewSafeHTTPClient: %v", err)
	}
	defer httpClient.Close()

	deps := Dependencies{
		CanonicalOrigin:    "https://test.ruru.local",
		AllowedOrigins:     []string{"https://test.ruru.local"},
		Store:              store,
		SetupGate:          gate,
		Auth:               authSvc,
		CA:                 nil,
		ExposureHTTPClient: httpClient,
	}
	srv := newTestServerWithDeps(t, deps)

	client, err := store.CreateClient(ctx, Client{Name: "Test Client"})
	if err != nil {
		t.Fatal(err)
	}

	channel, err := store.CreateNotificationChannel(ctx, NotificationChannel{
		TenantID:      client.ID,
		ChannelType:   NotificationChannelWebhook,
		Name:          "Test Webhook Channel",
		WebhookURLEnc: "http://127.0.0.1:8080/webhook",
	}, "admin@example.com", "admin-id")
	if err != nil {
		t.Fatal(err)
	}

	admin := makeTestAdmin("admin-id", auth.RoleClientAdmin, []string{client.ID})
	req := makeRequest(t, http.MethodPost, "/api/v1/clients/"+client.ID+"/notification-channels/"+channel.ID+"/test", admin, "sess-1", "https://test.ruru.local")
	setPathValues(req, client.ID, channel.ID)

	rec := httptest.NewRecorder()
	srv.handleTestNotificationChannel(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}

	if resp["success"] == true {
		t.Fatal("expected success=false for SSRF blocked webhook")
	}
}

func TestHandleTestNotificationChannelUnsupportedType(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	gate := setupGate(t, store)

	deps := Dependencies{
		CanonicalOrigin: "https://test.ruru.local",
		AllowedOrigins:  []string{"https://test.ruru.local"},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
	}
	srv := newTestServerWithDeps(t, deps)

	client, err := store.CreateClient(ctx, Client{Name: "Test Client"})
	if err != nil {
		t.Fatal(err)
	}

	unsupportedTypes := []NotificationChannelType{
		NotificationChannelTeams,
		NotificationChannelSlack,
		NotificationChannelHaloPSA,
		NotificationChannelConnectWise,
		NotificationChannelAutotask,
	}

	for _, channelType := range unsupportedTypes {
		channel, err := store.CreateNotificationChannel(ctx, NotificationChannel{
			TenantID:    client.ID,
			ChannelType: channelType,
			Name:        "Test " + string(channelType) + " Channel",
		}, "admin@example.com", "admin-id")
		if err != nil {
			t.Fatal(err)
		}

		admin := makeTestAdmin("admin-id", auth.RoleClientAdmin, []string{client.ID})
		req := makeRequest(t, http.MethodPost, "/api/v1/clients/"+client.ID+"/notification-channels/"+channel.ID+"/test", admin, "sess-1", "https://test.ruru.local")
		setPathValues(req, client.ID, channel.ID)

		rec := httptest.NewRecorder()
		srv.handleTestNotificationChannel(rec, req)

		if rec.Code != http.StatusNotImplemented {
			t.Fatalf("channel type %s: expected 501 Not Implemented, got %d: %s", channelType, rec.Code, rec.Body.String())
		}
	}
}

func TestHandleTestNotificationChannelRateLimit(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	gate := setupGate(t, store)

	smtpCalled := 0
	deps := Dependencies{
		CanonicalOrigin: "https://test.ruru.local",
		AllowedOrigins:  []string{"https://test.ruru.local"},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
		SMTPTester: func(ctx context.Context, cfg SMTPSettings, password, toAddress string) error {
			smtpCalled++
			return nil
		},
	}
	srv := newTestServerWithDeps(t, deps)

	client, err := store.CreateClient(ctx, Client{Name: "Test Client"})
	if err != nil {
		t.Fatal(err)
	}

	channel, err := store.CreateNotificationChannel(ctx, NotificationChannel{
		TenantID:    client.ID,
		ChannelType: NotificationChannelEmail,
		Name:        "Test Email Channel",
	}, "admin@example.com", "admin-id")
	if err != nil {
		t.Fatal(err)
	}

	_, err = store.SaveSMTPSettings(ctx, SMTPSettings{
		Preset:      "generic",
		Host:        "smtp.example.com",
		Port:        587,
		TLSMode:     "starttls",
		Username:    "alerts@example.com",
		Password:    "test-password",
		FromName:    "Ruru Test",
		FromAddress: "alerts@example.com",
		Configured:  true,
	})
	if err != nil {
		t.Fatal(err)
	}

	admin := makeTestAdmin("admin-id", auth.RoleClientAdmin, []string{client.ID})

	// First 3 requests should succeed
	for i := 0; i < 3; i++ {
		req := makeRequest(t, http.MethodPost, "/api/v1/clients/"+client.ID+"/notification-channels/"+channel.ID+"/test", admin, "sess-1", "https://test.ruru.local")
		setPathValues(req, client.ID, channel.ID)
		rec := httptest.NewRecorder()
		srv.handleTestNotificationChannel(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200 OK, got %d: %s", i+1, rec.Code, rec.Body.String())
		}
	}

	// 4th request should be rate limited
	req := makeRequest(t, http.MethodPost, "/api/v1/clients/"+client.ID+"/notification-channels/"+channel.ID+"/test", admin, "sess-1", "https://test.ruru.local")
	setPathValues(req, client.ID, channel.ID)
	rec := httptest.NewRecorder()
	srv.handleTestNotificationChannel(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("4th request: expected 429 Too Many Requests, got %d: %s", rec.Code, rec.Body.String())
	}

	if smtpCalled != 3 {
		t.Fatalf("SMTPTester called %d times, expected 3", smtpCalled)
	}
}

func TestHandleTestNotificationChannelAuditLogged(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	gate := setupGate(t, store)

	deps := Dependencies{
		CanonicalOrigin: "https://test.ruru.local",
		AllowedOrigins:  []string{"https://test.ruru.local"},
		Store:           store,
		SetupGate:       gate,
		Auth:            authSvc,
		CA:              nil,
		SMTPTester: func(ctx context.Context, cfg SMTPSettings, password, toAddress string) error {
			return nil
		},
	}
	srv := newTestServerWithDeps(t, deps)

	client, err := store.CreateClient(ctx, Client{Name: "Test Client"})
	if err != nil {
		t.Fatal(err)
	}

	channel, err := store.CreateNotificationChannel(ctx, NotificationChannel{
		TenantID:    client.ID,
		ChannelType: NotificationChannelEmail,
		Name:        "Test Email Channel",
	}, "admin@example.com", "admin-id")
	if err != nil {
		t.Fatal(err)
	}

	_, err = store.SaveSMTPSettings(ctx, SMTPSettings{
		Preset:      "generic",
		Host:        "smtp.example.com",
		Port:        587,
		TLSMode:     "starttls",
		Username:    "alerts@example.com",
		Password:    "test-password",
		FromName:    "Ruru Test",
		FromAddress: "alerts@example.com",
		Configured:  true,
	})
	if err != nil {
		t.Fatal(err)
	}

	admin := makeTestAdmin("admin-id", auth.RoleClientAdmin, []string{client.ID})
	req := makeRequest(t, http.MethodPost, "/api/v1/clients/"+client.ID+"/notification-channels/"+channel.ID+"/test", admin, "sess-1", "https://test.ruru.local")
	setPathValues(req, client.ID, channel.ID)

	rec := httptest.NewRecorder()
	srv.handleTestNotificationChannel(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}

	// Check audit log
	auditEntries, err := store.ListAudit(ctx, AuditQuery{ClientID: client.ID, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}

	found := false
	for _, entry := range auditEntries {
		if entry.Action == "notification_channel.test_sent" && entry.Target == channel.ID {
			found = true
			if entry.Actor != "admin@example.com" {
				t.Errorf("audit actor = %s, expected admin@example.com", entry.Actor)
			}
			if entry.Details["channel_type"] != "email" {
				t.Errorf("audit channel_type = %s, expected email", entry.Details["channel_type"])
			}
			if entry.Details["channel_name"] != "Test Email Channel" {
				t.Errorf("audit channel_name = %s, expected Test Email Channel", entry.Details["channel_name"])
			}
			break
		}
	}

	if !found {
		t.Fatal("audit entry for notification_channel.test_sent not found")
	}
}

func TestHandleTestNotificationChannelWebhookHMAC(t *testing.T) {
	ctx := context.Background()
	store := NewMemStore()
	authSvc := newTestAuthService(t)
	gate := setupGate(t, store)

	hmacSecret := "test-hmac-secret"
	var receivedHMAC string
	testServer, allowedHost := newTLSTestServerOnLAN(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHMAC = r.Header.Get("X-Ruru-Signature")
		w.WriteHeader(http.StatusOK)
	}))
	defer testServer.Close()

	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // #nosec G402 -- test only, self-signed cert
	}
	httpClient, err := exposure.NewSafeHTTPClient(allowedHost, 10, time.Hour, tlsConfig, true)
	if err != nil {
		t.Fatalf("NewSafeHTTPClient: %v", err)
	}
	defer httpClient.Close()

	deps := Dependencies{
		CanonicalOrigin:    "https://test.ruru.local",
		AllowedOrigins:     []string{"https://test.ruru.local"},
		Store:              store,
		SetupGate:          gate,
		Auth:               authSvc,
		CA:                 nil,
		ExposureHTTPClient: httpClient,
	}
	srv := newTestServerWithDeps(t, deps)

	client, err := store.CreateClient(ctx, Client{Name: "Test Client"})
	if err != nil {
		t.Fatal(err)
	}

	channel, err := store.CreateNotificationChannel(ctx, NotificationChannel{
		TenantID:      client.ID,
		ChannelType:   NotificationChannelWebhook,
		Name:          "Test Webhook Channel",
		WebhookURLEnc: testServer.URL,
		HMACSecretEnc: hmacSecret,
	}, "admin@example.com", "admin-id")
	if err != nil {
		t.Fatal(err)
	}

	admin := makeTestAdmin("admin-id", auth.RoleClientAdmin, []string{client.ID})
	req := makeRequest(t, http.MethodPost, "/api/v1/clients/"+client.ID+"/notification-channels/"+channel.ID+"/test", admin, "sess-1", "https://test.ruru.local")
	setPathValues(req, client.ID, channel.ID)

	rec := httptest.NewRecorder()
	srv.handleTestNotificationChannel(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}

	if receivedHMAC == "" {
		t.Fatal("X-Ruru-Signature header not sent")
	}

	if len(receivedHMAC) < 7 || receivedHMAC[:7] != "sha256=" {
		t.Fatalf("X-Ruru-Signature has wrong format: %s", receivedHMAC)
	}
}
