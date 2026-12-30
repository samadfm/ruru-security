// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/ruru-security/ruru/internal/netaddr"
	"github.com/ruru-security/ruru/internal/server/agentapi"
	serverapi "github.com/ruru-security/ruru/internal/server/api"
	"github.com/ruru-security/ruru/internal/server/auth"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
	"github.com/ruru-security/ruru/internal/server/exposure"
	"github.com/ruru-security/ruru/internal/server/joblock"
	"github.com/ruru-security/ruru/internal/server/mail"
	"github.com/ruru-security/ruru/internal/server/masterkey"
	"github.com/ruru-security/ruru/internal/server/oidc"
	"github.com/ruru-security/ruru/internal/server/remoterelay"
	"github.com/ruru-security/ruru/internal/server/setup"
	serversync "github.com/ruru-security/ruru/internal/server/sync"
	"github.com/ruru-security/ruru/internal/serverdb"
	"github.com/ruru-security/ruru/internal/signedcmd"
)

// AAD keys are defined in internal/server/api to allow override via build tags.

// Runtime owns the separated agent (8443) and console (9443) TLS 1.3 listeners
// along with the PostgreSQL-backed REST API v1, auth service, master key,
// setup bootstrap gate, persisted installation CA, device enroller, heartbeat
// store, and stream limiter.
type Runtime struct {
	cfg              Config
	db               *serverdb.DB
	masterKey        *masterkey.Key
	store            serverapi.Store
	ca               *serverenroll.CA // Agent installation CA (never imported into OS root store)
	consoleCA        *serverenroll.CA // Name-constrained Console CA for port 9443
	enroller         *serverenroll.Enroller
	agentAPI         *agentapi.Handler
	binServer        *agentapi.BinaryServer
	installHandler   *agentapi.InstallHandler
	agentCertMgr     *AgentCertManager
	authSvc          *auth.Service
	setupGate        *setup.Gate
	apiServer        *serverapi.Server
	heartbeats       *serversync.HeartbeatStore
	limiter          *serversync.StreamLimiter
	monitorEvaluator *serverapi.MonitorEvaluator
	metricsRollup    *serverapi.MetricsRollupJob

	agentTLS   *tls.Config
	consoleTLS *tls.Config
	agentLn    net.Listener
	consoleLn  net.Listener
	agentSrv   *http.Server
	consoleSv  *http.Server
}

// resolvePrincipalScope maps the authenticated admin principal in ctx to the
// tenant list passed into PostgreSQL Row Level Security.
func resolvePrincipalScope(ctx context.Context) ([]string, bool, error) {
	if _, tenantID, isHome := auth.HomeCustomerPrincipalFromContext(ctx); isHome {
		return []string{tenantID}, false, nil
	}
	_, adm, ok := auth.PrincipalFromContext(ctx)
	if !ok || adm == nil || adm.Disabled {
		return nil, false, serverapi.ErrNoScope
	}
	// Owner, MSP Admin, and MSP Read Only have cross-tenant access (all = true).
	// Technician only sees their assigned AccessibleTenantIDs().
	if adm.Role == auth.RoleOwner || adm.Role == auth.RoleMSPAdmin || adm.Role == auth.RoleMSPReadOnly {
		return nil, true, nil
	}
	return adm.AccessibleTenantIDs(), false, nil
}

// NewRuntime constructs a ruru-server Runtime from cfg, wiring the REST API v1
// (/api/v1/*) on the console listener (9443) and keeping /agent/v1/* isolated
// on the agent listener (8443). Production startups require PostgreSQL and a
// validated T-082 master key outside DataDir (never silently falling back to memory).
func NewRuntime(cfg Config) (*Runtime, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	var (
		db        *serverdb.DB
		mk        *masterkey.Key
		apiStore  serverapi.Store
		enrStore  serverenroll.Store
		authStore auth.Store
		ca        *serverenroll.CA
		consoleCA *serverenroll.CA
	)

	if cfg.DatabaseURL != "" {
		openCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		var err error
		db, err = serverdb.Open(openCtx, cfg.DatabaseURL)
		if err != nil {
			return nil, fmt.Errorf("connect PostgreSQL (serverdb.Open): %w", err)
		}
		mk, err = masterkey.Load(masterkey.LoadConfig{
			KeyFilePath: cfg.MasterKeyFile,
			DataDir:     cfg.DataDir,
		})
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("load server master key (T-082): %w", err)
		}
		exposureSubkeyBytes := mk.DeriveSubkey("exposure_api_keys")
		exposureSubkey, err := masterkey.FromBytes(exposureSubkeyBytes)
		if err != nil {
			mk.Zero()
			db.Close()
			return nil, fmt.Errorf("derive exposure api keys subkey: %w", err)
		}
		pgAPI := &serverapi.PgStore{
			DB:      db,
			Resolve: resolvePrincipalScope,
			Seal: func(plain []byte) ([]byte, error) {
				return mk.Seal(serverapi.SmtpKeyAAD(), plain)
			},
			Open: func(sealed []byte) ([]byte, error) {
				return mk.Open(serverapi.SmtpKeyAAD(), sealed)
			},
			SealOIDC: func(plain []byte) ([]byte, error) {
				return mk.Seal(serverapi.OidcKeyAAD(), plain)
			},
			OpenOIDC: func(sealed []byte) ([]byte, error) {
				return mk.Open(serverapi.OidcKeyAAD(), sealed)
			},
			SealNotificationChannel: func(plain []byte) ([]byte, error) {
				return mk.Seal(serverapi.NotificationChannelKeyAAD(), plain)
			},
			OpenNotificationChannel: func(sealed []byte) ([]byte, error) {
				return mk.Open(serverapi.NotificationChannelKeyAAD(), sealed)
			},
			SealExposure: func(tenantID, clientID, provider string, plain []byte) ([]byte, error) {
				return serverapi.SealExposureV1(exposureSubkey, tenantID, clientID, provider, plain)
			},
			OpenExposure: func(tenantID, clientID, provider string, sealed []byte) ([]byte, error) {
				return serverapi.OpenExposureV1(exposureSubkey, tenantID, clientID, provider, sealed)
			},
			SealEmailConnector: func(plain []byte) ([]byte, error) {
				return mk.Seal(serverapi.EmailConnectorKeyAAD(), plain)
			},
			OpenEmailConnector: func(sealed []byte) ([]byte, error) {
				return mk.Open(serverapi.EmailConnectorKeyAAD(), sealed)
			},
			SealBitLocker: func(tenantID, deviceID, mount, keyID string, plain []byte) ([]byte, error) {
				return mk.Seal(bitlockerKeyAAD(tenantID, deviceID, mount, keyID), plain)
			},
			OpenBitLocker: func(tenantID, deviceID, mount, keyID string, sealed []byte) ([]byte, error) {
				return mk.Open(bitlockerKeyAAD(tenantID, deviceID, mount, keyID), sealed)
			},
		}
		apiStore = pgAPI
		enrStore = pgAPI
		authStore = auth.NewPgStore(db)

		ca, err = loadOrCreatePersistedCA(cfg.DataDir, mk)
		if err != nil {
			mk.Zero()
			db.Close()
			return nil, fmt.Errorf("init persisted installation CA: %w", err)
		}
		consoleCA, err = loadOrCreatePersistedConsoleCA(cfg.DataDir, mk, cfg.TLSHosts)
		if err != nil {
			mk.Zero()
			db.Close()
			return nil, fmt.Errorf("init persisted console CA: %w", err)
		}
	} else {
		if !cfg.AllowInMemoryForTests {
			return nil, errors.New("RURU_DATABASE_DSN is required; in-memory mode is disabled in production")
		}
		mem := serverapi.NewMemStore()
		apiStore = mem
		enrStore = mem
		authStore = auth.NewMemStore()
		var err error
		ca, err = serverenroll.NewCA("Ruru Installation CA", time.Now())
		if err != nil {
			return nil, fmt.Errorf("init installation CA: %w", err)
		}
		consoleCA, err = loadOrCreatePersistedConsoleCA("", nil, cfg.TLSHosts)
		if err != nil {
			return nil, fmt.Errorf("init console CA: %w", err)
		}
	}

	cleanupOnErr := func() {
		if mk != nil {
			mk.Zero()
		}
		if db != nil {
			db.Close()
		}
	}

	osHost, _ := os.Hostname()
	discoveredNet := netaddr.Discover()
	primaryRP, allowedRPs, allowedOrigins := resolveConsoleRPs(cfg, osHost, discoveredNet.PrimaryIP)
	canonicalOrigin := primaryRP.Origin
	var sealTOTP, openTOTP func(aad, data []byte) ([]byte, error)
	var passwordPepper, recoveryPepper, downloadHMACKey []byte
	if mk != nil {
		sealTOTP = mk.Seal
		openTOTP = mk.Open
		passwordPepper = mk.DeriveSubkey("ruru-password-pepper-v1")
		recoveryPepper = mk.DeriveSubkey("ruru-recovery-pepper-v1")
		downloadHMACKey = mk.DeriveSubkey("ruru-download-hmac-v1")
	}
	authSvc, err := auth.NewService(auth.Config{
		RP:             primaryRP,
		AllowedRPs:     allowedRPs,
		Store:          authStore,
		SealTOTP:       sealTOTP,
		OpenTOTP:       openTOTP,
		PasswordPepper: passwordPepper,
		RecoveryPepper: recoveryPepper,
		Audit:          serverapi.AuthAuditSink{Store: apiStore},
	})
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("init auth service: %w", err)
	}

	// Initialize pwned password checker from stored settings
	if apiStore != nil {
		pwnedSettings, err := apiStore.GetPwnedPasswordSettings(context.Background())
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("load pwned password settings: %w", err)
		}
		pwnedCfg := auth.PwnedPasswordConfig{
			Mode:       auth.PwnedPasswordMode(pwnedSettings.Mode),
			FilterPath: pwnedSettings.FilterPath,
			Logger:     slog.Default(),
		}
		if err := authSvc.ConfigurePwnedChecker(pwnedCfg); err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("init pwned password checker: %w", err)
		}
	}

	bootstrapFile := ""
	if cfg.DataDir != "" {
		bootstrapFile = filepath.Join(cfg.DataDir, "setup-bootstrap.txt")
	}
	gate, _, err := setup.NewGate(context.Background(), apiStore, nil, setup.Config{
		PrintWriter:       os.Stdout,
		BootstrapFilePath: bootstrapFile,
	})
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("init setup gate: %w", err)
	}

	_, agentPort, _ := net.SplitHostPort(cfg.AgentAddr)
	if agentPort == "" || agentPort == "0" {
		agentPort = "8443"
	}
	binServer := &agentapi.BinaryServer{
		ReleaseDir:            agentapi.DetectReleaseDir(cfg.ReleaseDir, cfg.DataDir),
		Now:                   time.Now,
		DownloadHMACKey:       downloadHMACKey,
		RequireSignedDownload: resolveRequireSignedDownload(cfg.TLSHosts),
		TrustedProxies:        cfg.TrustedProxies,
		IsTokenActive:         apiStore.IsEnrollmentTokenActive,
	}

	consoleCAFingerprint := ""
	var consoleCADER []byte
	if consoleCA != nil && consoleCA.Cert != nil {
		consoleCAFingerprint = certSHA256Fingerprint(consoleCA.Cert)
		consoleCADER = append([]byte(nil), consoleCA.Cert.Raw...)
	}

	var signDownloadQuery func(target, tokenID string, exp time.Time) string
	if len(downloadHMACKey) > 0 {
		signDownloadQuery = func(target, tokenID string, exp time.Time) string {
			return agentapi.SignDownloadQuery(downloadHMACKey, target, tokenID, exp)
		}
	}

	var agentTLS, consoleTLS *tls.Config
	var agentCertMgr *AgentCertManager
	var baseAgentNames []string
	var baseAgentIPs []net.IP
	var agentServerSPKIPin string
	if !cfg.PlainHTTPForTests {
		// Agent listener presents [leaf, CA] for localhost, 127.0.0.1, LAN IPs,
		// and hostname, verifying client certs when provided (so
		// POST /agent/v1/enroll and B-045 install routes work pre-enrollment while sync routes require mTLS).
		agentTLS, baseAgentNames, baseAgentIPs, err = buildServerTLSConfig(ca, cfg.TLSHosts, nil, tls.VerifyClientCertIfGiven, []string{"h2", "http/1.1"})
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("init agent TLS: %w", err)
		}
		if mgr, merr := NewAgentCertManager(ca, baseAgentNames, baseAgentIPs, time.Now); merr == nil {
			agentCertMgr = mgr
			agentTLS.Certificates = nil
			agentTLS.GetCertificate = mgr.GetCertificate
			if pair, _ := mgr.GetCertificate(nil); pair != nil && pair.Leaf != nil && len(pair.Leaf.RawSubjectPublicKeyInfo) > 0 {
				spki := sha256.Sum256(pair.Leaf.RawSubjectPublicKeyInfo)
				agentServerSPKIPin = base64.StdEncoding.EncodeToString(spki[:])
			}
		} else if len(agentTLS.Certificates) > 0 && len(agentTLS.Certificates[0].Certificate) > 0 {
			if leaf, perr := x509.ParseCertificate(agentTLS.Certificates[0].Certificate[0]); perr == nil && len(leaf.RawSubjectPublicKeyInfo) > 0 {
				spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
				agentServerSPKIPin = base64.StdEncoding.EncodeToString(spki[:])
			}
		}
		var cNames []string
		var cIPs []net.IP
		consoleTLS, cNames, cIPs, err = buildConsoleTLSConfig(consoleCA, cfg.TLSHosts, nil, []string{"h2", "http/1.1"})
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("init console TLS: %w", err)
		}
		if cfg.DataDir != "" {
			_ = os.MkdirAll(cfg.DataDir, 0o700)
			_ = os.WriteFile(filepath.Join(cfg.DataDir, "ruru-ca.crt"), ca.CertPEM(), 0o600)
			_ = os.WriteFile(filepath.Join(cfg.DataDir, "ruru-console-ca.crt"), consoleCA.CertPEM(), 0o600)
			fmt.Printf("Ruru Console mode=%s RP_ID=%s SAN_DNS=%v SAN_IPs=%v ConsoleCA_SHA256=%s\n",
				cfg.EffectiveConsoleMode(), primaryRP.ID, cNames, cIPs, consoleCAFingerprint)
		}
	}

	detectedAgentAddrs := orderRecommendedAgentAddresses(cfg.AgentAddr, cfg.TLSHosts, discoveredNet)

	// B-064 External exposure monitoring
	var exposureStore exposure.Store
	var exposureChecker *exposure.CheckerImpl
	var exposureHTTPClient *exposure.SafeHTTPClient
	if pgStore, ok := apiStore.(*serverapi.PgStore); ok {
		exposureStore = exposure.NewPgStore(pgStore.DB)
		exposureConfig := exposure.DefaultScanConfig()
		var err error
		exposureChecker, err = exposure.NewChecker(exposureStore, exposureConfig, "", func(tenantID, provider string, encrypted []byte) (string, error) {
			if pgStore.OpenExposure == nil {
				return "", fmt.Errorf("exposure decryption not configured")
			}
			plain, err := pgStore.OpenExposure(tenantID, tenantID, provider, encrypted)
			if err != nil {
				return "", err
			}
			return string(plain), nil
		})
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("init exposure checker: %w", err)
		}
		exposureHTTPClient, err = exposure.NewSafeHTTPClient("", exposureConfig.RateLimitRPS, time.Duration(exposureConfig.CacheTTLDNS)*time.Hour, nil, false)
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("init exposure HTTP client: %w", err)
		}
	} else {
		exposureConfig := exposure.DefaultScanConfig()
		exposureChecker, _ = exposure.NewChecker(nil, exposureConfig, "", nil)
		exposureHTTPClient, _ = exposure.NewSafeHTTPClient("", exposureConfig.RateLimitRPS, time.Duration(exposureConfig.CacheTTLDNS)*time.Hour, nil, false)
	}

	ownerKeyApprovals := serverapi.NewOwnerKeyApprovalStore()
	remoteRelayHub := remoterelay.NewHub(remoterelay.Config{Now: time.Now})
	apiSrv, err := serverapi.NewServer(serverapi.Dependencies{
		Version:                Version,
		CanonicalOrigin:        canonicalOrigin,
		AllowedOrigins:         allowedOrigins,
		TrustedProxies:         cfg.TrustedProxies,
		ConsoleMode:            cfg.EffectiveConsoleMode(),
		InstallMode:            cfg.InstallMode,
		ConsoleRPID:            primaryRP.ID,
		ConsoleCASHA256:        consoleCAFingerprint,
		ConsoleCADER:           consoleCADER,
		DefaultAgentPort:       agentPort,
		DetectedAgentAddresses: detectedAgentAddrs,
		AgentBinaryHashes:      binServer.CatalogSHA256,
		SignDownloadQuery:      signDownloadQuery,
		AgentServerSPKIPin:     agentServerSPKIPin,
		ReleaseDir:             binServer.ReleaseDir,
		ReleaseKeys:            cfg.ReleaseKeysForTests,
		ReleaseStoreDir:        filepath.Join(cfg.DataDir, "release-bundles"),
		OnServerAddressesChanged: func(_ context.Context, dnsNames []string) error {
			if agentCertMgr == nil {
				return nil
			}
			merged := append(append([]string(nil), baseAgentNames...), dnsNames...)
			return agentCertMgr.Reissue(merged, baseAgentIPs)
		},
		Store:                apiStore,
		SetupGate:            gate,
		Auth:                 authSvc,
		CA:                   ca,
		ExposureStore:        exposureStore,
		ExposureChecker:      exposureChecker,
		ExposureHTTPClient:   exposureHTTPClient,
		OIDCTransactionStore: oidc.NewBoundTransactionStore(256),
		SignReport: func(data []byte) ([]byte, error) {
			subkey := mk.DeriveSubkey("monthly_report_signing")
			mac := hmac.New(sha256.New, subkey)
			_, _ = mac.Write(data)
			return mac.Sum(nil), nil
		},
		SMTPTester: func(ctx context.Context, cfg serverapi.SMTPSettings, password, toAddress string) error {
			installName, _, _, _, _ := apiStore.GetInstallationMeta(ctx)
			return mail.SendTestEmail(ctx, mail.SMTPConfig{
				Host:        cfg.Host,
				Port:        cfg.Port,
				TLSMode:     cfg.TLSMode,
				Username:    cfg.Username,
				Password:    password,
				FromName:    cfg.FromName,
				FromAddress: cfg.FromAddress,
			}, installName, canonicalOrigin, toAddress)
		},
		InviteEmailSender: func(ctx context.Context, cfg serverapi.SMTPSettings, password, toEmail, role, inviteURL string, expiresAt time.Time) error {
			installName, _, _, _, _ := apiStore.GetInstallationMeta(ctx)
			return mail.SendInviteEmail(ctx, mail.SMTPConfig{
				Host:        cfg.Host,
				Port:        cfg.Port,
				TLSMode:     cfg.TLSMode,
				Username:    cfg.Username,
				Password:    password,
				FromName:    cfg.FromName,
				FromAddress: cfg.FromAddress,
			}, installName, toEmail, role, inviteURL, expiresAt)
		},
		PasswordResetEmailSender: func(ctx context.Context, cfg serverapi.SMTPSettings, password, toEmail, resetURL string, expiresAt time.Time) error {
			installName, _, _, _, _ := apiStore.GetInstallationMeta(ctx)
			return mail.SendPasswordResetEmail(ctx, mail.SMTPConfig{
				Host:        cfg.Host,
				Port:        cfg.Port,
				TLSMode:     cfg.TLSMode,
				Username:    cfg.Username,
				Password:    password,
				FromName:    cfg.FromName,
				FromAddress: cfg.FromAddress,
			}, installName, toEmail, resetURL, expiresAt)
		},
		OwnerKeyApprovals: ownerKeyApprovals,
		RemoteRelay:       remoteRelayHub,
	})
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("init REST API v1: %w", err)
	}

	// ADR-048: record the immutable startup install_mode in the audit log at server boot.
	if err := apiStore.AppendAudit(context.Background(), serverapi.AuditEntry{
		Actor:  "system:server",
		Action: "server.boot",
		Target: "install_mode",
		Details: map[string]string{
			"install_mode": apiSrv.InstallMode(),
			"version":      Version,
		},
		At: time.Now().UTC(),
	}); err != nil {
		slog.Warn("failed to record server.boot audit entry", "install_mode", apiSrv.InstallMode(), "error", err)
	}

	// Seed built-in policy templates for existing tenants (T-107)
	if err := apiStore.EnsureBuiltinPolicyTemplates(context.Background()); err != nil {
		slog.Warn("ensure builtin policy templates", "error", err)
	}

	enroller := &serverenroll.Enroller{
		CA:    ca,
		Store: enrStore,
		Now:   time.Now,
	}

	effectiveAgentAddresses := func(ctx context.Context) []string {
		_, storedAddrs, _, _, _ := apiStore.GetInstallationMeta(ctx)
		out := make([]string, 0, serverapi.MaxPolicyServerAddresses)
		seen := make(map[string]bool, serverapi.MaxPolicyServerAddresses)
		add := func(list []string) {
			for _, raw := range list {
				if len(out) >= serverapi.MaxPolicyServerAddresses {
					return
				}
				u := strings.TrimSpace(raw)
				if u == "" {
					continue
				}
				key := strings.ToLower(u)
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, u)
			}
		}
		add(storedAddrs)
		add(detectedAgentAddrs)
		return out
	}

	installHandler := &agentapi.InstallHandler{
		Store:             apiStore,
		CA:                ca,
		Limiter:           serverapi.NewInstallCodeLimiter(time.Now),
		AgentBinaryHashes: binServer.CatalogSHA256,
		SignDownloadQuery: signDownloadQuery,
		Servers:           effectiveAgentAddresses,
		Now:               time.Now,
		OnGlobalAlert: func(ctx context.Context, sourceIP string) {
			recordInstallCodeSpikeAlert(ctx, apiStore, sourceIP, time.Now().UTC())
		},
	}

	heartbeats := serversync.NewHeartbeatStore(nil, serversync.HeartbeatConfig{})
	rollbackTracker := serverapi.NewRollbackTracker()
	agentAPIHandler := &agentapi.Handler{
		Store: &agentStoreAdapter{
			store:      apiStore,
			heartbeats: heartbeats,
			now:        time.Now,
		},
		Now:                  time.Now,
		RemoteRelay:          remoteRelayHub,
		OfferServerAddresses: effectiveAgentAddresses,
		OfferPendingCommands: func(ctx context.Context, tenantID, deviceID string, now time.Time) []signedcmd.Envelope {
			tCtx := serverapi.WithAgentTenant(ctx, tenantID)
			cmds, err := apiStore.ListPendingDeviceCommands(tCtx, tenantID, deviceID, now)
			if err != nil {
				return nil
			}
			return cmds
		},
		GetLatestCRL: func(ctx context.Context) *serverapi.CommandRevocationRecord {
			rec, _ := apiStore.GetLatestCommandCRL(ctx)
			return rec
		},
		OnCommandResult: func(ctx context.Context, tenantID, deviceID, commandID string, rep agentapi.CommandResultReport) error {
			tCtx := serverapi.WithAgentTenant(ctx, tenantID)
			now := time.Now().UTC()
			if err := apiStore.RecordCommandResult(tCtx, serverapi.CommandResultRecord{
				CommandID:  commandID,
				ClientID:   tenantID,
				DeviceID:   deviceID,
				Status:     rep.Status,
				Detail:     rep.Detail,
				ReportedAt: now,
			}); err != nil {
				return err
			}
			_ = apiStore.AppendAudit(tCtx, serverapi.AuditEntry{
				ClientID: tenantID,
				Actor:    "agent:" + deviceID,
				Action:   "command.result",
				Target:   commandID,
				Details: map[string]string{
					"device_id":    deviceID,
					"status":       rep.Status,
					"tamper_stage": rep.TamperStage,
				},
				At: now,
			})
			return nil
		},
		OnBitLockerKeyEscrow: func(ctx context.Context, tenantID, deviceID, mount, keyID, recoveryPassword string) error {
			tCtx := serverapi.WithAgentTenant(ctx, tenantID)
			if err := apiStore.EscrowBitLockerKey(tCtx, tenantID, deviceID, mount, keyID, recoveryPassword); err != nil {
				return err
			}
			_ = apiStore.AppendAudit(tCtx, serverapi.AuditEntry{
				ClientID: tenantID,
				Actor:    "agent:" + deviceID,
				Action:   "bitlocker.key_escrowed",
				Target:   deviceID,
				Details:  map[string]string{"device_id": deviceID, "mount": mount},
				At:       time.Now().UTC(),
			})
			return nil
		},
		OnDiagBundleUpload: func(ctx context.Context, tenantID, deviceID string, data []byte) error {
			tCtx := serverapi.WithAgentTenant(ctx, tenantID)
			return apiStore.SaveDiagBundle(tCtx, tenantID, deviceID, data)
		},
		OfferRelease: func(ctx context.Context, tenantID, deviceID, currentVersion string) *serverapi.OfferedRelease {
			tCtx := serverapi.WithAgentTenant(ctx, tenantID)
			pol, err := apiStore.GetClientRolloutPolicy(tCtx, tenantID)
			if err != nil {
				return nil
			}
			rels, err := apiStore.ListAgentReleases(ctx)
			if err != nil || len(rels) == 0 {
				return nil
			}
			devs, _ := apiStore.ListDevices(tCtx, tenantID)
			ids := make([]string, 0, len(devs))
			for _, d := range devs {
				ids = append(ids, d.ID)
			}
			return serverapi.SelectOfferedRelease(time.Now().UTC(), pol, rels, deviceID, ids, currentVersion)
		},
		OnRollback: func(ctx context.Context, tenantID, deviceID string, ev agentapi.RollbackEvent) bool {
			tCtx := serverapi.WithAgentTenant(ctx, tenantID)
			devs, _ := apiStore.ListDevices(tCtx, tenantID)
			ids := make([]string, 0, len(devs))
			for _, d := range devs {
				ids = append(ids, d.ID)
			}
			canaries := serverapi.SelectCanaryCohort(ids)
			shouldPause, count := rollbackTracker.RecordPostSwapRollback(ev.ReleaseID, deviceID, canaries[deviceID], len(canaries))
			if shouldPause {
				_ = apiStore.PauseAgentRelease(ctx, ev.ReleaseID)
			}
			now := time.Now().UTC()
			_ = apiStore.AppendAudit(tCtx, serverapi.AuditEntry{
				ClientID: tenantID,
				Actor:    "agent:" + deviceID,
				Action:   "release.rollback",
				Target:   ev.ReleaseID,
				Details: map[string]string{
					"version":         ev.Version,
					"release_counter": fmt.Sprintf("%d", ev.ReleaseCounter),
					"reason":          ev.Reason,
					"paused_release":  fmt.Sprintf("%v", shouldPause),
					"failure_count":   fmt.Sprintf("%d", count),
				},
				At: now,
			})
			_, _ = apiStore.AddAgentAlert(tCtx, serverapi.Alert{
				TenantID: tenantID,
				DeviceID: deviceID,
				Severity: "high",
				Category: "update",
				Title:    fmt.Sprintf("Agent update %s rolled back", ev.Version),
				Detail:   fmt.Sprintf("Device %s rolled back release %s (counter %d): %s. Installation release paused: %v.", deviceID, ev.Version, ev.ReleaseCounter, ev.Reason, shouldPause),
			})
			return shouldPause
		},
		LookupRelease: func(ctx context.Context, releaseID string) (string, []string, bool) {
			rel, err := apiStore.GetAgentRelease(ctx, releaseID)
			if err != nil || rel.StoragePath == "" {
				return "", nil, false
			}
			allowed := make([]string, 0, len(rel.Artifacts))
			for _, a := range rel.Artifacts {
				allowed = append(allowed, a.Filename)
			}
			return rel.StoragePath, allowed, true
		},
		CheckOwnerKeyApproval: func(_ context.Context, tenantID, deviceID string, now time.Time) (string, time.Time, bool) {
			req, ok := ownerKeyApprovals.PendingForDevice(tenantID, deviceID, now)
			if !ok {
				return "", time.Time{}, false
			}
			return req.RequestID, req.ExpiresAt, true
		},
		OwnerKeyTrust: func() (string, []string) {
			return apiSrv.InstallationUUID(), apiSrv.EffectiveAllowedOrigins()
		},
		ApproveOwnerKeyRelease: func(ctx context.Context, tenantID, deviceID, requestID string, now time.Time) ([]signedcmd.RootAuthenticator, error) {
			req, err := ownerKeyApprovals.ConsumeOnTrayApprove(tenantID, deviceID, requestID, now)
			if err != nil {
				return nil, err
			}
			roots, err := apiStore.ListRootAuthenticators(ctx)
			if err != nil || len(roots) == 0 {
				return nil, serverapi.ErrOwnerKeyApprovalNotFound
			}
			tCtx := serverapi.WithAgentTenant(ctx, tenantID)
			_ = apiStore.AppendAudit(tCtx, serverapi.AuditEntry{
				ClientID: tenantID,
				Actor:    "agent:" + deviceID,
				Action:   "device.owner_key_approval.released",
				Target:   deviceID,
				Details: map[string]string{
					"device_id":      deviceID,
					"request_id":     req.RequestID,
					"owner_admin_id": req.OwnerAdminID,
					"root_count":     fmt.Sprintf("%d", len(roots)),
				},
				At: now.UTC(),
			})
			return roots, nil
		},
	}

	monitorEvaluator := serverapi.NewMonitorEvaluator(apiStore, time.Now)
	metricsRollup := serverapi.NewMetricsRollupJob(apiStore, time.Now)

	return &Runtime{
		cfg:              cfg,
		db:               db,
		masterKey:        mk,
		store:            apiStore,
		ca:               ca,
		consoleCA:        consoleCA,
		enroller:         enroller,
		agentAPI:         agentAPIHandler,
		binServer:        binServer,
		installHandler:   installHandler,
		agentCertMgr:     agentCertMgr,
		authSvc:          authSvc,
		setupGate:        gate,
		apiServer:        apiSrv,
		heartbeats:       heartbeats,
		limiter:          serversync.NewStreamLimiter(serversync.AgentLimitsConfig{}),
		monitorEvaluator: monitorEvaluator,
		metricsRollup:    metricsRollup,
		agentTLS:         agentTLS,
		consoleTLS:       consoleTLS,
	}, nil
}

// Start binds both the agent and console listeners and serves until ctx is
// cancelled, then performs a graceful shutdown.
func (r *Runtime) Start(ctx context.Context) error {
	agentLn, err := net.Listen("tcp", r.cfg.AgentAddr)
	if err != nil {
		return fmt.Errorf("listen agent %s: %w", r.cfg.AgentAddr, err)
	}
	consoleLn, err := net.Listen("tcp", r.cfg.ConsoleAddr)
	if err != nil {
		_ = agentLn.Close()
		return fmt.Errorf("listen console %s: %w", r.cfg.ConsoleAddr, err)
	}
	r.agentLn = agentLn
	r.consoleLn = consoleLn

	r.agentSrv = &http.Server{
		Handler:           r.agentHandler(),
		ReadHeaderTimeout: serversync.DefaultReadHeaderTimeout,
		IdleTimeout:       serversync.DefaultIdleTimeout,
		MaxHeaderBytes:    serversync.DefaultMaxHeaderBytes,
	}
	serversync.HardenAgentHTTPServer(r.agentSrv, nil)

	if r.agentTLS != nil {
		r.agentSrv.TLSConfig = r.agentTLS
		agentLn = tls.NewListener(agentLn, r.agentTLS)
	}

	r.consoleSv = &http.Server{
		Handler:           withSecurityHeaders(r.consoleHandler()),
		ReadHeaderTimeout: serversync.DefaultReadHeaderTimeout,
		IdleTimeout:       serversync.DefaultIdleTimeout,
		MaxHeaderBytes:    serversync.DefaultMaxHeaderBytes,
	}
	if r.consoleTLS != nil {
		r.consoleSv.TLSConfig = r.consoleTLS
		consoleLn = tls.NewListener(consoleLn, r.consoleTLS)
	}

	r.heartbeats.StartFlusher(ctx)
	defer r.heartbeats.Close()

	// PostgreSQL connection pool for advisory locks (use the same pool as the store)
	var pgPool *pgxpool.Pool
	if pgStore, ok := r.store.(*serverapi.PgStore); ok {
		pgPool = pgStore.DB.Pool()
	}

	// Start monitor evaluator background job with advisory lock
	monitorEvalCtx, monitorEvalCancel := context.WithCancel(ctx)
	defer monitorEvalCancel()
	monitorRunner := joblock.NewPeriodicRunner(joblock.LockConfig{
		Name:   "monitor-evaluator",
		Key:    joblock.HashName("monitor-evaluator"),
		Pool:   pgPool,
		Logger: slog.Info,
	}, 5*time.Minute, func(ctx context.Context) error {
		return r.monitorEvaluator.EvaluateAll(ctx)
	})
	monitorRunner.Start(monitorEvalCtx)
	defer monitorRunner.Stop()

	// Start device metrics 5-minute rollup and retention pruning job (B-102).
	metricsRollupCtx, metricsRollupCancel := context.WithCancel(ctx)
	defer metricsRollupCancel()
	metricsRollupRunner := joblock.NewPeriodicRunner(joblock.LockConfig{
		Name:   "device-metrics-rollup",
		Key:    joblock.HashName("device-metrics-rollup"),
		Pool:   pgPool,
		Logger: slog.Info,
	}, serverapi.DefaultMetricsRollupInterval, func(ctx context.Context) error {
		_, _, _, err := r.metricsRollup.RunOnce(ctx)
		return err
	})
	metricsRollupRunner.Start(metricsRollupCtx)
	defer metricsRollupRunner.Stop()

	// Start scheduled reports runner with advisory lock (hourly check)
	reportsCtx, reportsCancel := context.WithCancel(ctx)
	defer reportsCancel()
	reportsRunner := joblock.NewPeriodicRunner(joblock.LockConfig{
		Name:   "scheduled-reports",
		Key:    joblock.HashName("scheduled-reports"),
		Pool:   pgPool,
		Logger: slog.Info,
	}, 1*time.Hour, func(ctx context.Context) error {
		return r.apiServer.RunScheduledReports(ctx)
	})
	reportsRunner.Start(reportsCtx)
	defer reportsRunner.Stop()

	// Start exposure scans runner with advisory lock (hourly check)
	exposureCtx, exposureCancel := context.WithCancel(ctx)
	defer exposureCancel()
	exposureRunner := joblock.NewPeriodicRunner(joblock.LockConfig{
		Name:   "scheduled-exposure-checks",
		Key:    joblock.HashName("scheduled-exposure-checks"),
		Pool:   pgPool,
		Logger: slog.Info,
	}, 1*time.Hour, func(ctx context.Context) error {
		return r.apiServer.RunScheduledExposureChecks(ctx)
	})
	exposureRunner.Start(exposureCtx)
	defer exposureRunner.Stop()

	errCh := make(chan error, 2)
	go func() {
		if err := r.agentSrv.Serve(agentLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("agent server: %w", err)
		}
	}()
	go func() {
		if err := r.consoleSv.Serve(consoleLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("console server: %w", err)
		}
	}()

	select {
	case <-ctx.Done():
	case err := <-errCh:
		r.shutdown()
		return err
	}
	r.shutdown()
	return nil
}

// AgentAddress returns the bound address of the agent listener (useful for tests).
func (r *Runtime) AgentAddress() string {
	if r.agentLn == nil {
		return ""
	}
	return r.agentLn.Addr().String()
}

// ConsoleAddress returns the bound address of the console listener (useful for tests).
func (r *Runtime) ConsoleAddress() string {
	if r.consoleLn == nil {
		return ""
	}
	return r.consoleLn.Addr().String()
}

func (r *Runtime) shutdown() {
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if r.agentSrv != nil {
		_ = r.agentSrv.Shutdown(shutCtx)
	}
	if r.consoleSv != nil {
		_ = r.consoleSv.Shutdown(shutCtx)
	}
	if r.db != nil {
		r.db.Close()
	}
	if r.masterKey != nil {
		r.masterKey.Zero()
	}
}

func (r *Runtime) agentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /agent/v1/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":         "ok",
			"version":        Version,
			"active_streams": r.limiter.ActiveStreams(),
		})
	})
	if r.enroller != nil {
		mux.Handle("POST /agent/v1/enroll", r.enroller.Handler(nil))
	}
	if r.agentAPI != nil {
		r.agentAPI.Routes(mux)
	}
	if r.binServer != nil {
		r.binServer.Routes(mux)
	}
	if r.installHandler != nil {
		r.installHandler.Routes(mux)
	}
	return serverapi.RejectUnsafePathMiddleware(mux)
}

// recordInstallCodeSpikeAlert writes both an installation audit record and a
// console security alert ("Many wrong installer codes were tried") when failed
// short-code lookups exceed 500/hour. Deduplication to 1/hour is
// enforced by api.InstallCodeLimiter.
func recordInstallCodeSpikeAlert(ctx context.Context, store serverapi.Store, sourceIP string, now time.Time) {
	if store == nil {
		return
	}
	sysCtx := auth.WithPrincipal(ctx, &auth.Session{ID: "system-install-limiter"}, &auth.Admin{
		ID:   "system-install-limiter",
		Role: auth.RoleOwner,
	})
	_ = store.AppendAudit(sysCtx, serverapi.AuditEntry{
		Actor:  "install-code-limiter",
		Action: "install_code.failed_lookup_spike",
		Details: map[string]string{
			"last_source_ip": sourceIP,
			"threshold":      "500/hour",
		},
		At: now,
	})
	clients, err := store.ListClients(sysCtx)
	if err != nil || len(clients) == 0 {
		return
	}
	targetClient := clients[0]
	for _, c := range clients {
		if c.IsSelf {
			targetClient = c
			break
		}
	}
	_, _ = store.AddAlert(sysCtx, serverapi.Alert{
		TenantID: targetClient.ID,
		Severity: "high",
		Category: "security",
		Title:    "Many wrong installer codes were tried",
		Detail:   fmt.Sprintf("More than %d failed installer code lookups occurred in the last hour (latest source IP: %s). Per-IP blocking is active and valid installer codes remain usable.", serverapi.InstallCodeGlobalAlertLim, sourceIP),
	})
}

func (r *Runtime) consoleHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"version": Version,
		})
	})
	mux.HandleFunc("GET /api/v1/status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"service":        ServiceName,
			"version":        Version,
			"online_devices": r.heartbeats.Count(),
			"active_streams": r.limiter.ActiveStreams(),
			"db_configured":  r.db != nil,
		})
	})
	if r.apiServer != nil {
		mux.Handle("/api/v1/", r.apiServer.Handler())
	}

	if info, err := os.Stat(filepath.Join(r.cfg.ConsoleDir, "index.html")); err == nil && !info.IsDir() {
		fs := http.FileServer(http.Dir(r.cfg.ConsoleDir))
		mux.Handle("/", auth.FetchMetadataMiddleware(true)(fs))
	} else {
		mux.Handle("/", auth.FetchMetadataMiddleware(true)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, "Ruru Server %s is running.\n", Version)
		})))
	}
	return serverapi.RejectUnsafePathMiddleware(mux)
}

// ConsoleCSP is the strict Content-Security-Policy served on every console
// response (B-006). Svelte 5's compile-time static template engine uses the
// built-in 'svelte-trusted-html' Trusted Types policy; 'ruru' is reserved for
// our documented static-string-only policy (console/src/lib/trustedTypes.ts).
// style-src-attr 'unsafe-inline' allows inline style attributes with dynamic
// values (e.g. CSS custom properties via style="--score: 42"). This does not
// permit <style> elements or script execution. style-src and script-src remain
// strict at 'self'. The console escapes all HTML content, so CSS-based data
// exfiltration would require a prior HTML injection.
const ConsoleCSP = "default-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types svelte-trusted-html ruru"

// ConsolePermissionsPolicy disables unused sensitive browser hardware APIs
// while keeping WebAuthn passkeys enabled on same-origin (B-006).
const ConsolePermissionsPolicy = "camera=(), microphone=(), geolocation=(), usb=(), publickey-credentials-get=(self)"

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", ConsoleCSP)
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", ConsolePermissionsPolicy)
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// resolveRequireSignedDownload defaults to true for internet-facing installs
// (any configured public DNS name or public IP in RURU_TLS_HOSTS) and can be
// explicitly overridden via RURU_REQUIRE_SIGNED_DOWNLOAD=true|false (B-008).
func resolveRequireSignedDownload(tlsHosts []string) bool {
	if raw := strings.TrimSpace(strings.ToLower(os.Getenv("RURU_REQUIRE_SIGNED_DOWNLOAD"))); raw != "" {
		return raw == "1" || raw == "true" || raw == "yes"
	}
	for _, h := range tlsHosts {
		h = strings.TrimSpace(strings.ToLower(h))
		if h == "" || h == "localhost" {
			continue
		}
		if addr, err := netip.ParseAddr(h); err == nil {
			addr = addr.Unmap()
			if !addr.IsLoopback() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() && !addr.IsUnspecified() {
				return true
			}
			continue
		}
		if strings.Contains(h, ".") && !strings.HasSuffix(h, ".local") && !strings.HasSuffix(h, ".lan") && !strings.HasSuffix(h, ".internal") && !strings.HasSuffix(h, ".home.arpa") {
			return true
		}
	}
	return false
}

// bitlockerKeyAAD binds a sealed recovery password to its tenant, device, mount and key id.
func bitlockerKeyAAD(tenantID, deviceID, mount, keyID string) []byte {
	return []byte("ruru/bitlocker-recovery-key/v1|" + tenantID + "|" + deviceID + "|" + mount + "|" + keyID)
}
