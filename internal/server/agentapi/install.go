// SPDX-License-Identifier: AGPL-3.0-only
package agentapi

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ruru-security/ruru/internal/server/api"
	serverenroll "github.com/ruru-security/ruru/internal/server/enroll"
)

// InstallStore is the narrow store subset needed to redeem B-045 short codes.
type InstallStore interface {
	RedeemInstallShortCode(ctx context.Context, codeHash [32]byte, at time.Time) (api.RedeemedShortCode, error)
	AppendAudit(ctx context.Context, e api.AuditEntry) error
}

// InstallHandler serves the unauthenticated (pre-enrollment) B-045 short-code
// redemption routes on the agent listener (port 8443, VerifyClientCertIfGiven).
type InstallHandler struct {
	Store             InstallStore
	CA                *serverenroll.CA
	Limiter           *api.InstallCodeLimiter
	AgentBinaryHashes func() map[string]string
	SignDownloadQuery func(target, tokenID string, exp time.Time) string
	Servers           func(ctx context.Context) []string
	Now               func() time.Time
	OnGlobalAlert     func(ctx context.Context, sourceIP string)
}

// Routes registers the B-045 short-code redemption endpoints on the agent mux.
func (h *InstallHandler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /agent/v1/install/{code}", h.handleLinuxScript)
	mux.HandleFunc("GET /agent/v1/install/{code}/bundle", h.handleWindowsBundle)
}

func (h *InstallHandler) now() time.Time {
	if h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

func clientIPFromRequest(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func (h *InstallHandler) redeem(w http.ResponseWriter, r *http.Request) (api.RedeemedShortCode, bool) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	ip := clientIPFromRequest(r)
	if h.Limiter != nil && !h.Limiter.Allow(ip) {
		http.Error(w, `{"error":"too many failed install code attempts"}`, http.StatusTooManyRequests)
		return api.RedeemedShortCode{}, false
	}

	rawCode := r.PathValue("code")
	norm, ok := api.NormalizeInstallCode(rawCode)
	if !ok {
		h.recordFailure(r.Context(), ip)
		http.Error(w, `{"error":"install code not found or expired"}`, http.StatusNotFound)
		return api.RedeemedShortCode{}, false
	}

	red, err := h.Store.RedeemInstallShortCode(r.Context(), api.HashInstallCode(norm), h.now())
	if err != nil {
		h.recordFailure(r.Context(), ip)
		http.Error(w, `{"error":"install code not found or expired"}`, http.StatusNotFound)
		return api.RedeemedShortCode{}, false
	}

	_ = h.Store.AppendAudit(api.WithAgentTenant(r.Context(), red.TenantID), api.AuditEntry{
		ClientID: red.TenantID,
		Actor:    "install-code:" + ip,
		Action:   "install_code.redeem",
		Target:   red.ShortCodeID,
		Details: map[string]string{
			"kind":            red.Kind,
			"parent_token_id": red.ParentTokenID,
			"child_token_id":  red.ChildTokenID,
		},
		At: h.now(),
	})

	return red, true
}

func (h *InstallHandler) recordFailure(ctx context.Context, ip string) {
	if h.Limiter == nil {
		return
	}
	_, raiseAlert := h.Limiter.RecordFailure(ip)
	if raiseAlert && h.OnGlobalAlert != nil {
		h.OnGlobalAlert(ctx, ip)
	}
}

func (h *InstallHandler) buildBundleAndDownloads(ctx context.Context, red api.RedeemedShortCode, reqHost string) (map[string]any, map[string]map[string]string, string, string) {
	var addrs []string
	if h.Servers != nil {
		addrs = h.Servers(ctx)
	}
	if len(addrs) == 0 && strings.TrimSpace(reqHost) != "" {
		addrs = []string{"https://" + strings.TrimSpace(reqHost)}
	}
	if len(addrs) == 0 {
		addrs = []string{"https://localhost:8443"}
	}
	primary := strings.TrimRight(addrs[0], "/")

	caPinHex := ""
	caPEM := ""
	if h.CA != nil {
		pin := h.CA.Pin()
		caPinHex = hex.EncodeToString(pin[:])
		caPEM = string(h.CA.CertPEM())
	}

	var hashes map[string]string
	if h.AgentBinaryHashes != nil {
		hashes = h.AgentBinaryHashes()
	}

	downloadQueries := make(map[string]string, len(hashes))
	downloads := make(map[string]map[string]string, len(hashes))
	for target, sha := range hashes {
		q := ""
		if h.SignDownloadQuery != nil {
			q = h.SignDownloadQuery(target, red.ChildTokenID, red.ChildExpiresAt)
		}
		if q != "" {
			downloadQueries[target] = q
		}
		dlURL := primary + "/agent/v1/download/" + target
		if q != "" {
			dlURL += "?" + q
		}
		downloads[target] = map[string]string{
			"url":    dlURL,
			"sha256": sha,
		}
	}

	bundle := map[string]any{
		"format":        2,
		"tenant_id":     red.TenantID,
		"servers":       addrs,
		"ca_pin_sha256": caPinHex,
		"token":         red.ChildTokenPlain,
		"expires_at":    red.ChildExpiresAt.UTC().Format(time.RFC3339),
	}
	if caPEM != "" {
		bundle["ca_cert_pem"] = caPEM
	}
	if len(hashes) > 0 {
		bundle["agent_sha256"] = hashes
	}
	if len(downloadQueries) > 0 {
		bundle["download_query"] = downloadQueries
	}

	return bundle, downloads, caPEM, primary
}

func (h *InstallHandler) handleWindowsBundle(w http.ResponseWriter, r *http.Request) {
	red, ok := h.redeem(w, r)
	if !ok {
		return
	}
	bundle, downloads, _, _ := h.buildBundleAndDownloads(r.Context(), red, r.Host)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"enrollment_bundle": bundle,
		"downloads":         downloads,
	})
}

func (h *InstallHandler) handleLinuxScript(w http.ResponseWriter, r *http.Request) {
	red, ok := h.redeem(w, r)
	if !ok {
		return
	}
	bundle, downloads, caPEM, _ := h.buildBundleAndDownloads(r.Context(), red, r.Host)

	amd64 := downloads["linux/amd64"]
	arm64 := downloads["linux/arm64"]
	amd64Upd := downloads["linux/amd64-updater"]
	arm64Upd := downloads["linux/arm64-updater"]
	if amd64["url"] == "" && arm64["url"] == "" {
		http.Error(w, "# Linux agent release binaries are not available on this server\nexit 1\n", http.StatusServiceUnavailable)
		return
	}

	bundleJSON, err := json.Marshal(bundle)
	if err != nil {
		http.Error(w, "# failed to encode enrollment bundle\nexit 1\n", http.StatusInternalServerError)
		return
	}
	bundleB64 := base64.StdEncoding.EncodeToString(bundleJSON)
	caB64 := base64.StdEncoding.EncodeToString([]byte(caPEM))

	script := renderLinuxInstallScript(amd64["url"], amd64["sha256"], arm64["url"], arm64["sha256"], amd64Upd["url"], amd64Upd["sha256"], arm64Upd["url"], arm64Upd["sha256"], caB64, bundleB64)
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(script))
}

// renderLinuxInstallScript builds a main()-wrapped POSIX sh installer so a
// truncated download can never partially execute (B-045).
func renderLinuxInstallScript(amd64URL, amd64SHA, arm64URL, arm64SHA, amd64UpdURL, amd64UpdSHA, arm64UpdURL, arm64UpdSHA, caB64, bundleB64 string) string {
	return fmt.Sprintf(`#!/bin/sh
set -eu

main() {
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64|amd64)
      DL_URL='%s'
      DL_SHA='%s'
      UPD_URL='%s'
      UPD_SHA='%s'
      ;;
    aarch64|arm64)
      DL_URL='%s'
      DL_SHA='%s'
      UPD_URL='%s'
      UPD_SHA='%s'
      ;;
    *)
      echo "Unsupported architecture: $ARCH" >&2
      exit 1
      ;;
  esac

  if [ -z "$DL_URL" ] || [ -z "$DL_SHA" ]; then
    echo "No Linux agent binary available for architecture: $ARCH" >&2
    exit 1
  fi

  TMPD="$(mktemp -d)"
  trap 'rm -rf "$TMPD"' EXIT

  CA_FLAG=""
  if [ -n '%s' ]; then
    printf '%%s' '%s' | base64 -d > "$TMPD/ca.pem"
    CA_FLAG="--cacert $TMPD/ca.pem"
  fi

  # shellcheck disable=SC2086
  curl -fsSL --proto '=https' --tlsv1.3 $CA_FLAG -o "$TMPD/ruru-agent" "$DL_URL"
  printf '%%s  %%s/ruru-agent\n' "$DL_SHA" "$TMPD" | sha256sum -c -

  install -m 0755 "$TMPD/ruru-agent" /usr/local/bin/ruru-agent
  install -d -m 0700 /var/lib/ruru/agent
  printf '%%s' '%s' | base64 -d > /var/lib/ruru/agent/enrollment-bundle.json
  chmod 0600 /var/lib/ruru/agent/enrollment-bundle.json

  cat > /etc/systemd/system/ruru-agent.service <<'UNIT'
[Unit]
Description=Ruru Security Endpoint Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/ruru-agent run --data-dir /var/lib/ruru/agent
Restart=always
RestartSec=10s
MemoryMax=150M
MemoryHigh=120M
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=6
Environment=GOMEMLIMIT=32MiB
Environment=GOMAXPROCS=2
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=read-only

[Install]
WantedBy=multi-user.target
UNIT
  chmod 0644 /etc/systemd/system/ruru-agent.service

  if [ -n "$UPD_URL" ] && [ -n "$UPD_SHA" ]; then
    # shellcheck disable=SC2086
    curl -fsSL --proto '=https' --tlsv1.3 $CA_FLAG -o "$TMPD/ruru-agent-updater" "$UPD_URL"
    printf '%%s  %%s/ruru-agent-updater\n' "$UPD_SHA" "$TMPD" | sha256sum -c -
    install -m 0755 "$TMPD/ruru-agent-updater" /usr/local/bin/ruru-agent-updater
    cat > /etc/systemd/system/ruru-agent-updater.service <<'UUNIT'
[Unit]
Description=Ruru Security Agent Automatic Updater
After=network-online.target ruru-agent.service
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/ruru-agent-updater --install-dir /usr/local/bin --data-dir /var/lib/ruru/agent
Restart=always
RestartSec=15s
MemoryMax=64M
MemoryHigh=48M
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=6
Environment=GOMEMLIMIT=32MiB
Environment=GOMAXPROCS=1
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=read-only

[Install]
WantedBy=multi-user.target
UUNIT
    chmod 0644 /etc/systemd/system/ruru-agent-updater.service
    systemctl daemon-reload
    systemctl enable --now ruru-agent.service ruru-agent-updater.service
  else
    systemctl daemon-reload
    systemctl enable --now ruru-agent.service
  fi
  echo "Ruru agent and updater installed and started."
}

main "$@"
`, amd64URL, amd64SHA, amd64UpdURL, amd64UpdSHA, arm64URL, arm64SHA, arm64UpdURL, arm64UpdSHA, caB64, caB64, bundleB64)
}
