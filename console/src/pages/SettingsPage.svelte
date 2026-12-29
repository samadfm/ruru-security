<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import {
    performPasskeyStepUp,
    ruruApi,
    type ApiClient,
    type ApiOIDCProvider,
    type ApiSMTPPreset,
    type ApiSMTPSettings,
    type AuthMeResponse,
    type ApiFeatureFlags,
    type ApiFeatureFlagInfo,
    type SetupStatusResponse,
    FeatureFlagMetadata,
  } from '../lib/api';
  import AgentUpdatesSection from '../components/AgentUpdatesSection.svelte';
  import ServerAddressesSection from '../components/ServerAddressesSection.svelte';
  import { Button, Card, Input, Select, Toggle, Skeleton, PageHeader, Badge, HelpDrawer } from '../lib/ui';
  import { settingsHelp } from '../lib/help/settings';
  import { SSO_PRESETS } from '../lib/sso-presets';
  import { stepUpErrorMessage } from '../lib/stepUpError';

  interface Props {
    setupStatus: SetupStatusResponse | null;
    currentAdmin: AuthMeResponse['admin'] | null;
    clients: ApiClient[];
    isHomeEdition?: boolean;
    onFeatureFlagsChanged?: (flags: ApiFeatureFlags) => void;
  }

  let { setupStatus, currentAdmin, clients, isHomeEdition = false, onFeatureFlagsChanged }: Props = $props();

  // PageHelp for PageHeader (different from HelpContent used by HelpDrawer)
  const settingsPageHelp = {
    title: 'Server and email settings',
    what: 'Configure outbound email (SMTP), single sign on, public server addresses for remote computers, and agent updates.',
    how: 'Choose an email preset (Microsoft 365, Google Workspace, Gmail with an app password, or Other) to fill host, port, and security automatically. Enter your sending address and password, save with your passkey, and run Send test email to verify delivery.',
    tasks: [
      'Set up outbound email: select preset, enter address and password, save with passkey, send test email.',
      'Configure MSP staff SSO: copy redirect URI to identity provider, select provider, enter issuer/client ID/secret, enable and save with passkey.',
      'Manage feature flags: enable preview/beta features for testing.',
      'Turn public Home sign up on or off (off by default).',
      'Configure Vault browser extension: add Chrome/Edge extension IDs for enterprise deployment.',
    ],
    learnMore: { label: 'Full guide in repository', href: 'docs/deploy/README.md' },
  };

  // SMTP state (installation-only, ADR-034 point 3)
  let presets = $state<ApiSMTPPreset[]>([]);
  let preset = $state('microsoft365');
  let host = $state('smtp.office365.com');
  let port = $state('587');
  let tlsMode = $state<'starttls' | 'implicit_tls'>('starttls');
  let username = $state('');
  let password = $state('');
  let fromName = $state('Ruru');
  let fromAddress = $state('');
  let hasPassword = $state(false);
  let testTo = $state('');

  let saving = $state(false);
  let testing = $state(false);
  let notice = $state('');
  let smtpTestOk = $state('');
  let smtpTestErr = $state('');
  let errMsg = $state('');
  let helpOpen = $state(false);

  // SSO / OIDC state (B-016: installation-level + per-Client)

  let oidcCallbackUrl = $state('');
  let canManageInstallation = $state(false);
  let installationOidc = $state<ApiOIDCProvider | null>(null);
  let clientOidcList = $state<ApiOIDCProvider[]>([]);
  let oidcScope = $state<'installation' | 'client'>('installation');
  let oidcClientId = $state('');
  let oidcPreset = $state('entra');
  let oidcName = $state('Microsoft Entra ID');
  let oidcIssuer = $state('');
  let oidcClientAppId = $state('');
  let oidcClientSecret = $state('');
  let oidcHasSecret = $state(false);
  let oidcScopes = $state('openid email profile');
  let oidcEntraTenants = $state('');
  let oidcGoogleHD = $state('');
  let oidcEnabled = $state(true);
  let oidcConfigured = $state(false);

  let oidcLoading = $state(false);
  let oidcSaving = $state(false);
  let oidcDeleting = $state(false);
  let oidcNotice = $state('');
  let oidcErr = $state('');
  let copiedCallback = $state(false);
  let copiedCAFingerprint = $state(false);

  // Feature flags state (installation-level, Owner only)
  let featureFlagMetas = $state<ApiFeatureFlagInfo[]>([]);
  let ffLoading = $state(false);
  let ffSaving = $state(false);
  let ffNotice = $state('');
  let ffErr = $state('');

  // Public sign up (Home customers). Off by default: the Owner switches it on
  // here with passkey confirmation. When off, the public sign up API routes
  // return 404 and nobody can create a Home account.
  let publicSignUp = $state(false);
  let publicSignUpSaving = $state(false);
  let publicSignUpNotice = $state('');
  let publicSignUpErr = $state('');
  let featureFlags = $state<ApiFeatureFlags | null>(null);

  // Vault browser extension settings (installation-level, Owner only)
  let vaultExtLoading = $state(false);
  let vaultExtSaving = $state(false);
  let vaultExtNotice = $state('');
  let vaultExtErr = $state('');
  let vaultExtChromeId = $state('');
  let vaultExtEdgeId = $state('');

  async function loadFeatureFlags(): Promise<void> {
    ffLoading = true;
    ffErr = '';
    try {
      const flags = await ruruApi.getFeatureFlags();
      onFeatureFlagsChanged?.(flags);
      // Merge with static metadata
      const metas = FeatureFlagMetadata();
      const flagValues: Record<string, boolean> = {
        vault: flags.vault,
        ransomware_restore: flags.ransomware_restore,
        software_install: flags.software_install,
        application_control: flags.application_control,
        mac_agent_enrollment: flags.mac_agent_enrollment,
      };
      featureFlags = flags;
      featureFlagMetas = metas.map((m: ApiFeatureFlagInfo) => ({ ...m, enabled: flagValues[m.key] ?? false }));
      publicSignUp = flags.home_signup ?? false;
    } catch (err) {
      ffErr = err instanceof Error ? err.message : 'Failed to load feature flags.';
    } finally {
      ffLoading = false;
    }
  }

  async function handleSetPublicSignUp(enabled: boolean): Promise<void> {
    if (!currentAdmin || currentAdmin.role !== 'owner') return;
    publicSignUpSaving = true;
    publicSignUpNotice = '';
    publicSignUpErr = '';
    try {
      const stepup = await performPasskeyStepUp('feature_flag.home_signup', { flag: 'home_signup', enabled });
      const updated = await ruruApi.setFeatureFlag('home_signup', enabled, stepup);
      publicSignUp = updated.home_signup ?? false;
      featureFlags = updated;
      publicSignUpNotice = `Public sign up ${enabled ? 'enabled' : 'disabled'}.`;
    } catch (err) {
      publicSignUp = featureFlags?.home_signup ?? false;
      publicSignUpErr = stepUpErrorMessage(err);
    } finally {
      publicSignUpSaving = false;
    }
  }

  async function handleSetFeatureFlag(meta: ApiFeatureFlagInfo, enabled: boolean): Promise<void> {
    if (!currentAdmin || currentAdmin.role !== 'owner') return;
    ffSaving = true;
    ffNotice = '';
    ffErr = '';
    try {
      const stepUpPayload = { flag: meta.key, enabled };
      const stepup = await performPasskeyStepUp(`feature_flag.${meta.key}`, stepUpPayload);
      const updated = await ruruApi.setFeatureFlag(meta.key, enabled, stepup);
      onFeatureFlagsChanged?.(updated);
      // Update local metadata
      const updatedValues: Record<string, boolean> = {
        vault: updated.vault,
        ransomware_restore: updated.ransomware_restore,
        software_install: updated.software_install,
        application_control: updated.application_control,
        mac_agent_enrollment: updated.mac_agent_enrollment,
      };
      featureFlagMetas = featureFlagMetas.map((m: ApiFeatureFlagInfo) =>
        m.key === meta.key ? { ...m, enabled: updatedValues[m.key] ?? false } : m
      );
      // The sidebar applies saved flags live, so tell the Owner no reload is needed.
      ffNotice = `${meta.label} ${enabled ? 'enabled' : 'disabled'}. The sidebar updated now, no reload needed.`;
    } catch (err) {
      ffErr = stepUpErrorMessage(err);
    } finally {
      ffSaving = false;
    }
  }

  async function loadVaultExtensionSettings(): Promise<void> {
    if (!currentAdmin || currentAdmin.role !== 'owner') return;
    vaultExtLoading = true;
    vaultExtErr = '';
    try {
      const settings = await ruruApi.getVaultExtensionSettings();
      vaultExtChromeId = settings.chrome_extension_id ?? '';
      vaultExtEdgeId = settings.edge_extension_id ?? '';
    } catch (err) {
      vaultExtErr = err instanceof Error ? err.message : 'Failed to load vault extension settings.';
    } finally {
      vaultExtLoading = false;
    }
  }

  async function handleSaveVaultExtensionSettings(): Promise<void> {
    if (!currentAdmin || currentAdmin.role !== 'owner') return;
    vaultExtSaving = true;
    vaultExtNotice = '';
    vaultExtErr = '';
    try {
      // Validate extension ID format (32 lowercase a-p)
      const extIdRegex = /^[a-p]{32}$/;
      const chromeId = vaultExtChromeId.trim().toLowerCase();
      const edgeId = vaultExtEdgeId.trim().toLowerCase();
      if (chromeId && !extIdRegex.test(chromeId)) {
        vaultExtErr = 'Chrome extension ID must be 32 lowercase characters a-p or empty.';
        return;
      }
      if (edgeId && !extIdRegex.test(edgeId)) {
        vaultExtErr = 'Edge extension ID must be 32 lowercase characters a-p or empty.';
        return;
      }
      const stepUpPayload = { chrome_extension_id: chromeId, edge_extension_id: edgeId };
      const stepup = await performPasskeyStepUp('settings.vault_extension', stepUpPayload);
      const saved = await ruruApi.saveVaultExtensionSettings(chromeId, edgeId, stepup);
      vaultExtChromeId = saved.chrome_extension_id ?? '';
      vaultExtEdgeId = saved.edge_extension_id ?? '';
      vaultExtNotice = 'Vault browser extension settings saved.';
    } catch (err) {
      vaultExtErr = stepUpErrorMessage(err);
    } finally {
      vaultExtSaving = false;
    }
  }

  async function copyCAFingerprint(): Promise<void> {
    const fp = setupStatus?.console_ca_sha256;
    if (!fp) return;
    try {
      await navigator.clipboard.writeText(fp);
      copiedCAFingerprint = true;
      window.setTimeout(() => {
        copiedCAFingerprint = false;
      }, 2500);
    } catch {
      copiedCAFingerprint = false;
    }
  }

  let isMSP = $derived(
    currentAdmin?.role === 'owner' || currentAdmin?.role === 'msp_admin'
  );

  let canWriteSelectedOidcScope = $derived.by(() => {
    if (!currentAdmin) return false;
    if (oidcScope === 'installation') {
      return canManageInstallation;
    }
    if (!oidcClientId) return false;
    if (isMSP) return true;
    return currentAdmin.role === 'client_admin';
  });

  function clientNameById(id: string | undefined): string {
    if (!id) return 'Unknown Client';
    return clients.find((c) => c.id === id)?.name ?? id;
  }

  function hydrateOidcForm(scope: 'installation' | 'client', targetClientId: string): void {
    oidcScope = scope;
    oidcClientId = scope === 'client' ? targetClientId : '';
    oidcNotice = '';
    oidcErr = '';
    oidcClientSecret = '';

    const found =
      scope === 'installation'
        ? installationOidc
        : clientOidcList.find((p) => p.client_id === targetClientId) ?? null;

    if (found && found.configured) {
      oidcPreset = found.preset || 'generic';
      oidcName = found.name || '';
      oidcIssuer = found.issuer || '';
      oidcClientAppId = found.client_app_id || '';
      oidcHasSecret = found.has_client_secret;
      oidcScopes = found.scopes || 'openid email profile';
      oidcEntraTenants = (found.allowed_entra_tenants ?? []).join(', ');
      oidcGoogleHD = found.required_google_hd || '';
      oidcEnabled = found.enabled;
      oidcConfigured = true;
    } else {
      oidcPreset = 'entra';
      oidcName = 'Microsoft Entra ID';
      oidcIssuer = '';
      oidcClientAppId = '';
      oidcHasSecret = false;
      oidcScopes = 'openid email profile';
      oidcEntraTenants = '';
      oidcGoogleHD = '';
      oidcEnabled = true;
      oidcConfigured = false;
    }
  }

  function applyOidcPreset(id: string): void {
    oidcPreset = id;
    const match = SSO_PRESETS.find((p) => p.id === id);
    if (!match) return;
    if (!oidcConfigured || oidcName.trim() === '' || SSO_PRESETS.some((p) => p.name === oidcName)) {
      oidcName = match.name;
    }
    if (match.issuer && (!oidcIssuer.trim() || SSO_PRESETS.some((p) => p.issuer === oidcIssuer))) {
      oidcIssuer = match.issuer;
    }
  }

  async function loadSMTP(): Promise<void> {
    try {
      const [pRes, cfg] = await Promise.all([ruruApi.smtpPresets(), ruruApi.getSMTP()]);
      presets = pRes.presets ?? [];
      if (cfg.configured) {
        preset = cfg.preset || 'generic';
        host = cfg.host;
        port = String(cfg.port);
        tlsMode = cfg.tls_mode;
        username = cfg.username;
        fromName = cfg.from_name;
        fromAddress = cfg.from_address;
        hasPassword = cfg.has_password;
      }
    } catch {
      // Non-MSP admins cannot read installation SMTP settings (ADR-034 point 3).
    }
  }

  async function loadOIDC(): Promise<void> {
    oidcLoading = true;
    oidcErr = '';
    try {
      const res = await ruruApi.getOIDCSettings();
      oidcCallbackUrl =
        res.callback_url || `${window.location.origin}/api/v1/auth/oidc/callback`;
      canManageInstallation = Boolean(res.can_manage_installation);
      installationOidc = res.installation ?? null;
      clientOidcList = res.clients ?? [];

      if (canManageInstallation && oidcScope === 'installation') {
        hydrateOidcForm('installation', '');
      } else {
        const nextClient =
          oidcClientId ||
          clientOidcList[0]?.client_id ||
          clients[0]?.id ||
          '';
        hydrateOidcForm('client', nextClient);
      }
    } catch (err) {
      oidcErr = err instanceof Error ? err.message : 'Failed to load SSO settings.';
    } finally {
      oidcLoading = false;
    }
  }

  onMount(() => {
    void loadSMTP();
    void loadOIDC();
  });

  function applyPreset(id: string): void {
    preset = id;
    const found = presets.find((p) => p.id === id);
    if (found && found.host) {
      host = found.host;
      port = String(found.port);
      tlsMode = found.tls_mode;
    }
  }

  async function handleSaveSMTP(e: Event): Promise<void> {
    e.preventDefault();
    saving = true;
    notice = '';
    errMsg = '';
    try {
      const smtpPayload = {
        preset,
        host: host.trim(),
        port: parseInt(port, 10),
        tls_mode: tlsMode,
        username: username.trim(),
        password: password || undefined,
        from_name: fromName.trim(),
        from_address: fromAddress.trim(),
      };
      // Must match Go stepUpSMTPConfigV1 after canonicalSMTPTarget.
      const stepUpPayload = {
        preset: smtpPayload.preset.trim(),
        host: smtpPayload.host.toLowerCase().trim(),
        port: smtpPayload.port,
        tls_mode: smtpPayload.tls_mode.toLowerCase().trim(),
        username: smtpPayload.username.trim(),
        from_name: smtpPayload.from_name.trim(),
        from_address: smtpPayload.from_address.toLowerCase().trim(),
      };
      const stepup = await performPasskeyStepUp('settings.smtp', stepUpPayload);
      const saved: ApiSMTPSettings = await ruruApi.saveSMTP(smtpPayload, stepup);
      hasPassword = saved.has_password;
      password = '';
      notice = `Saved installation SMTP (${saved.host}:${saved.port}, ${saved.tls_mode}).`;
    } catch (err) {
      errMsg = stepUpErrorMessage(err);
    } finally {
      saving = false;
    }
  }

  async function handleTestSMTP(): Promise<void> {
    testing = true;
    smtpTestOk = '';
    smtpTestErr = '';
    try {
      const res = await ruruApi.testSMTP(testTo.trim());
      smtpTestOk = `Test passed. Delivered to ${res.to}.`;
    } catch (err) {
      smtpTestErr = `Test failed. ${err instanceof Error ? err.message : 'The test email could not be sent.'}`;
    } finally {
      testing = false;
    }
  }

  async function copyCallbackUrl(): Promise<void> {
    if (!oidcCallbackUrl) return;
    try {
      await navigator.clipboard.writeText(oidcCallbackUrl);
      copiedCallback = true;
      setTimeout(() => {
        copiedCallback = false;
      }, 2000);
    } catch {
      copiedCallback = false;
    }
  }

  function parseEntraTenants(raw: string): string[] {
    return raw
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  }

  async function computeClientSecretSHA256(secret: string): Promise<string> {
    const trimmed = secret.trim();
    if (!trimmed) return '';
    const encoder = new TextEncoder();
    const data = encoder.encode(trimmed);
    const hash = await crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(hash)).map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  async function handleSaveOIDC(e: Event): Promise<void> {
    e.preventDefault();
    if (!canWriteSelectedOidcScope) return;
    oidcSaving = true;
    oidcNotice = '';
    oidcErr = '';
    try {
      const entraTenants = parseEntraTenants(oidcEntraTenants);
      const clientSecretSHA256 = await computeClientSecretSHA256(oidcClientSecret);
      const stepUpPayload: Record<string, unknown> = {
        scope: oidcScope,
        preset: oidcPreset,
        name: oidcName.trim(),
        issuer: oidcIssuer.trim(),
        client_app_id: oidcClientAppId.trim(),
        scopes: oidcScopes.trim() || 'openid email profile',
        enabled: oidcEnabled,
      };
      if (oidcScope === 'client') {
        stepUpPayload.client_id = oidcClientId;
      }
      if (entraTenants.length > 0) {
        stepUpPayload.allowed_entra_tenants = entraTenants;
      }
      if (oidcGoogleHD.trim()) {
        stepUpPayload.required_google_hd = oidcGoogleHD.trim().toLowerCase();
      }
      if (clientSecretSHA256) {
        stepUpPayload.client_secret_sha256 = clientSecretSHA256;
      }

      const stepup = await performPasskeyStepUp('settings.oidc', stepUpPayload);
      const saved = await ruruApi.saveOIDCProvider({
        scope: oidcScope,
        client_id: oidcScope === 'client' ? oidcClientId : undefined,
        preset: oidcPreset,
        name: oidcName.trim(),
        issuer: oidcIssuer.trim(),
        client_app_id: oidcClientAppId.trim(),
        client_secret: oidcClientSecret.trim() || undefined,
        scopes: oidcScopes.trim() || 'openid email profile',
        allowed_entra_tenants: entraTenants.length > 0 ? entraTenants : undefined,
        required_google_hd: oidcGoogleHD.trim().toLowerCase() || undefined,
        enabled: oidcEnabled,
        stepup,
      });

      if (saved.scope === 'installation') {
        installationOidc = saved;
      } else {
        const idx = clientOidcList.findIndex((p) => p.client_id === saved.client_id);
        if (idx >= 0) {
          clientOidcList = [
            ...clientOidcList.slice(0, idx),
            saved,
            ...clientOidcList.slice(idx + 1),
          ];
        } else {
          clientOidcList = [...clientOidcList, saved];
        }
      }
      oidcHasSecret = saved.has_client_secret;
      oidcClientSecret = '';
      oidcConfigured = true;
      const scopeLabel =
        saved.scope === 'installation'
          ? 'Installation (MSP staff)'
          : `Client ${clientNameById(saved.client_id)}`;
      oidcNotice = `Saved SSO provider for ${scopeLabel} (${saved.name}).`;
    } catch (err) {
      oidcErr = stepUpErrorMessage(err);
    } finally {
      oidcSaving = false;
    }
  }

  async function handleDeleteOIDC(): Promise<void> {
    if (!canWriteSelectedOidcScope || !oidcConfigured) return;
    oidcDeleting = true;
    oidcNotice = '';
    oidcErr = '';
    try {
      const targetPayload: Record<string, unknown> = {
        scope: oidcScope,
      };
      if (oidcScope === 'client') {
        targetPayload.client_id = oidcClientId;
      }
      const stepup = await performPasskeyStepUp('settings.oidc.delete', targetPayload);
      await ruruApi.deleteOIDCProvider({
        scope: oidcScope,
        client_id: oidcScope === 'client' ? oidcClientId : undefined,
        stepup,
      });
      if (oidcScope === 'installation') {
        installationOidc = null;
        hydrateOidcForm('installation', '');
        oidcNotice = 'Removed installation SSO provider.';
      } else {
        const removedClient = oidcClientId;
        clientOidcList = clientOidcList.filter((p) => p.client_id !== removedClient);
        hydrateOidcForm('client', removedClient);
        oidcNotice = `Removed SSO provider for ${clientNameById(removedClient)}.`;
      }
    } catch (err) {
      oidcErr = stepUpErrorMessage(err);
    } finally {
      oidcDeleting = false;
    }
  }
</script>

<PageHeader
  title="Server and email settings"
  detail="Configure installation-wide settings including server addresses, SMTP, SSO, feature flags, and vault extension."
  help={settingsPageHelp}
>
  {#snippet actions()}
    {#if isMSP || currentAdmin?.role === 'owner'}
      <Button variant="secondary" onclick={() => { helpOpen = true; }}>
        Help
      </Button>
    {/if}
  {/snippet}
</PageHeader>

<HelpDrawer open={helpOpen} content={settingsHelp} onclose={() => { helpOpen = false; }} />

<nav class="settings-jump" aria-label="Jump to a settings section">
  <a href="#smtp-section">Email (SMTP)</a>
  <a href="#sso-section">Staff sign in (SSO)</a>
  <a href="#feature-flags">Feature flags</a>
  <a href="#vault-extension">Vault extension</a>
</nav>

<Card heading="Installation Configuration">
  <dl class="glass-kv-list">
    <dt>Installation name</dt>
    <dd>{setupStatus?.installation_name ?? 'Ruru Server'}</dd>
    <dt>Server version</dt>
    <dd>{setupStatus?.version ?? '0.1.0'}</dd>
    <dt>Canonical console origin</dt>
    <dd>{setupStatus?.canonical_origin ?? window.location.origin}</dd>
    <dt>Configured agent gateway addresses</dt>
    <dd>{(setupStatus?.server_addresses ?? []).join(', ') || 'https://127.0.0.1:8443'}</dd>
    {#if setupStatus?.detected_agent_addresses && setupStatus.detected_agent_addresses.length > 0}
      <dt>Detected LAN / host gateways</dt>
      <dd><code>{setupStatus.detected_agent_addresses.join(', ')}</code></dd>
    {/if}
  </dl>
</Card>

<Card heading="Certificates">
  <p>Compare this Console CA SHA-256 fingerprint on a trusted <code>localhost</code> session before trusting the Console CA on another LAN workstation.</p>
  <dl class="glass-kv-list">
    <dt>Console CA SHA-256 fingerprint</dt>
    <dd>
      {#if setupStatus?.console_ca_sha256}
        <code style="word-break:break-all;">{setupStatus.console_ca_sha256}</code>
        <Button variant="secondary" size="sm" onclick={() => void copyCAFingerprint()} style="margin-left: var(--glass-space-3);">
          {copiedCAFingerprint ? 'Copied' : 'Copy fingerprint'}
        </Button>
      {:else}
        Not reported
      {/if}
    </dd>
    <dt>Console CA public certificate (DER)</dt>
    <dd><code>/api/v1/ca/console.crt</code></dd>
  </dl>
</Card>

<div id="sso-section"></div>
<Card heading="MSP staff sign in (OpenID Connect / SSO)">
  <p>Configure OpenID Connect identity provider for MSP staff (installation level). Accounts bind strictly on verified issuer plus subject, and saving changes requires passkey step-up confirmation.</p>

  <div class="glass-sso-callback-box">
    <div class="glass-sso-callback-meta">
      <span class="glass-sso-callback-label">Redirect URI (Callback URL)</span>
      <code>{oidcCallbackUrl || `${window.location.origin}/api/v1/auth/oidc/callback`}</code>
    </div>
    <Button variant="secondary" size="sm" onclick={copyCallbackUrl}>
      {copiedCallback ? 'Copied' : 'Copy URL'}
    </Button>
  </div>

  <div class="glass-notice glass-notice--info" style="margin-top: var(--glass-space-4);">
    <strong>MSP staff sign in</strong> — Configure OpenID Connect for your MSP staff here.
    Per-Client SSO providers are configured under <strong>Clients → select a Client → Users &amp; SSO</strong>.
  </div>

  {#if oidcLoading}
    <p class="glass-text-muted">Loading MSP staff sign in settings...</p>
  {/if}
  {#if oidcNotice}
    <div class="glass-notice glass-notice--success" role="status">{oidcNotice}</div>
  {/if}
  {#if oidcErr}
    <div class="glass-notice glass-notice--warning" role="alert">{oidcErr}</div>
  {/if}

  {#if !canManageInstallation}
    <p class="glass-text-muted">Only MSP Owners and MSP Admins can configure MSP staff sign in.</p>
  {:else}
    <div class="glass-notice glass-notice--warning" style="margin-top: var(--glass-space-4);">
      <strong>SSO sign in is not yet enabled in this build.</strong> You can configure the provider
      settings below so they are ready when the feature ships. Sign in will continue to use email
      and passkey.
    </div>

    <form onsubmit={handleSaveOIDC}>
      <div class="glass-provider-grid" role="group" aria-label="Identity provider">
        {#each SSO_PRESETS as presetItem (presetItem.id)}
          <div
            class="glass-provider-card {oidcPreset === presetItem.id ? 'selected' : ''}"
            role="button"
            tabindex="0"
            aria-pressed={oidcPreset === presetItem.id}
            onclick={() => applyOidcPreset(presetItem.id)}
            onkeydown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); applyOidcPreset(presetItem.id); } }}
          >
            <h3 class="glass-provider-name">{presetItem.label}</h3>
            <p class="glass-provider-hint">{presetItem.hint}</p>
            <ol class="glass-provider-steps">
              {#each presetItem.steps as step (step)}
                <li>{step}</li>
              {/each}
            </ol>
            {#if oidcPreset === presetItem.id}
              <div class="glass-provider-fields">
                <Input
                  id="oidc-name"
                  label="Display name"
                  required
                  bind:value={oidcName}
                  disabled={!canWriteSelectedOidcScope}
                  help="A display name for this SSO provider."
                />

                <Input
                  id="oidc-issuer"
                  label="Issuer URL (HTTPS required)"
                  type="url"
                  required
                  placeholder={presetItem.issuer || 'https://example.com'}
                  bind:value={oidcIssuer}
                  disabled={!canWriteSelectedOidcScope}
                  help="The OIDC issuer URL, must use HTTPS."
                />

                <Input
                  id="oidc-app-id"
                  label="Client Application ID"
                  required
                  placeholder="Registered OIDC client_id"
                  bind:value={oidcClientAppId}
                  disabled={!canWriteSelectedOidcScope}
                  help="The client_id registered with your identity provider."
                />

                <Input
                  id="oidc-secret"
                  label="Client Secret {oidcHasSecret ? '(saved; leave blank to keep)' : '(optional for PKCE)'}"
                  type="password"
                  autocomplete="new-password"
                  bind:value={oidcClientSecret}
                  disabled={!canWriteSelectedOidcScope}
                  help="Client secret for confidential clients. Leave blank to keep existing or use PKCE."
                />

                <Input
                  id="oidc-scopes"
                  label="Scopes"
                  bind:value={oidcScopes}
                  disabled={!canWriteSelectedOidcScope}
                  help="OIDC scopes to request. Default is openid email profile."
                />

                {#if presetItem.id === 'entra' || oidcIssuer.includes('microsoftonline.com')}
                  <Input
                    id="oidc-entra-tenants"
                    label="Allowed Entra Tenant IDs (comma separated; required for /common)"
                    placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                    bind:value={oidcEntraTenants}
                    disabled={!canWriteSelectedOidcScope}
                    help="Comma-separated list of Azure AD tenant IDs allowed to sign in."
                  />
                {/if}

                {#if presetItem.id === 'google' || oidcIssuer.includes('accounts.google.com')}
                  <Input
                    id="oidc-google-hd"
                    label="Required Google Workspace domain (hd)"
                    placeholder="company.co.nz"
                    bind:value={oidcGoogleHD}
                    disabled={!canWriteSelectedOidcScope}
                    help="Restrict sign-in to this Google Workspace domain."
                  />
                {/if}

                <Toggle
                  id="oidc-enabled"
                  label="Enable this SSO provider for sign in"
                  bind:checked={oidcEnabled}
                  disabled={!canWriteSelectedOidcScope}
                  help="When enabled, this provider will be offered on the sign-in page."
                />
              </div>
            {/if}
          </div>
        {/each}
      </div>

      {#if canWriteSelectedOidcScope}
        <div class="glass-action-row">
          <Button type="submit" loading={oidcSaving || oidcDeleting} disabled={oidcSaving || oidcDeleting}>
            {oidcSaving ? 'Waiting for passkey step-up...' : 'Save SSO settings (Passkey required)'}
          </Button>
          {#if oidcConfigured}
            <Button
              variant="secondary"
              type="button"
              loading={oidcSaving || oidcDeleting}
              disabled={oidcSaving || oidcDeleting}
              onclick={handleDeleteOIDC}
            >
              {oidcDeleting ? 'Removing...' : 'Remove SSO provider'}
            </Button>
          {/if}
        </div>
      {:else}
        <p class="glass-text-muted">Read-only view. Only admins with write access can change SSO settings.</p>
      {/if}
    </form>
  {/if}
</Card>

{#if isMSP}
  <div id="smtp-section"></div>
<Card heading="Email sending (SMTP)" subheading="Choose your email provider, enter your sending address and password or app password, and send a test email. Ruru uses this for invites, password resets, and alert emails.">
    {#if testing && !notice && !errMsg}
      <div class="glass-notice glass-notice--info" role="status">Sending test email...</div>
    {:else if notice}
      <div class="glass-notice glass-notice--success" role="status">{notice}</div>
    {/if}
    {#if errMsg}
      <div class="glass-notice glass-notice--warning" role="alert">{errMsg}</div>
    {/if}

    <form onsubmit={handleSaveSMTP}>
      <div class="glass-form-grid">
        <Select
          id="smtp-preset"
          label="Email provider"
          options={[
            { value: 'microsoft365', label: 'Microsoft 365' },
            { value: 'google_workspace', label: 'Google Workspace' },
            { value: 'gmail_app_password', label: 'Gmail with an app password' },
            { value: 'generic', label: 'Other' },
          ]}
          bind:value={preset}
          onchange={(e) => applyPreset((e.currentTarget as HTMLSelectElement).value)}
          help="Fills in the server host, port, and TLS security for you. Choose Other only if you run a custom mail server."
        />

        {#if preset === 'generic'}
          <p class="glass-text-muted" id="smtp-other-hint">Use the host and port your email provider documents, usually port 587 with STARTTLS.</p>
        {/if}

        <Input
          id="smtp-from-addr"
          label="Sending email address"
          type="email"
          required
          bind:value={fromAddress}
          help="The email address Ruru sends from, such as alerts@yourbusiness.co.nz. Also used as the sign in username when Username is left blank."
        />

        <Input
          id="smtp-pass"
          label="Password or app password {hasPassword ? '(saved; leave blank to keep)' : ''}"
          type="password"
          bind:value={password}
          help="For Gmail and Google Workspace, create a 16 character app password in your Google account security settings. Never stored in logs."
        />

        <Input
          id="smtp-from-name"
          label="Display name"
          bind:value={fromName}
          help="The friendly sender name shown in your inbox. Safe default is Ruru."
        />
      </div>

      <details class="glass-details" open={preset === 'generic'}>
        <summary>Advanced mail server settings</summary>
        <div class="glass-form-grid" style="margin-top: var(--glass-space-4);">
          <Input
            id="smtp-host"
            label="SMTP host"
            type="text"
            required
            bind:value={host}
            help="Mail server hostname, filled automatically by presets (for example smtp.office365.com or smtp.gmail.com)."
          />
          <Input
            id="smtp-port"
            label="Port"
            type="number"
            min="1"
            max="65535"
            required
            bind:value={port}
            help="Safe default is 587 (STARTTLS). Use 465 only if your provider requires Implicit TLS."
          />
          <Select
            id="smtp-tls"
            label="Security"
            options={[
              { value: 'starttls', label: 'STARTTLS (port 587)' },
              { value: 'implicit_tls', label: 'Implicit TLS (port 465)' },
            ]}
            bind:value={tlsMode}
            help="Encrypted delivery is always required. Safe default is STARTTLS on port 587."
          />
          <Input
            id="smtp-user"
            label="SMTP username (optional)"
            type="text"
            bind:value={username}
            help="Leave blank if your sign in username is the same as your sending email address."
          />
        </div>
      </details>

      <div class="glass-action-row" style="margin-top: var(--glass-space-4);">
        <Button type="submit" variant="primary" loading={saving}>
          Save email settings
        </Button>
      </div>
    </form>

    <div class="glass-form-grid" style="margin-top: var(--glass-space-4);">
      <Input
        id="smtp-test-to"
        label="Send a test email to"
        type="email"
        placeholder="owner@example.com"
        bind:value={testTo}
        help="Sends 1 short test message using your saved settings and reports in plain words if it arrived, or whether the password, app password, or port needs attention."
      />
    </div>
    <div class="glass-action-row">
      <Button variant="secondary" loading={testing} disabled={!testTo.includes('@')} onclick={handleTestSMTP}>
        Send test email
      </Button>
    </div>
    {#if smtpTestOk}
      <div class="glass-notice glass-notice--success" role="status">{smtpTestOk}</div>
    {/if}
    {#if smtpTestErr}
      <div class="glass-notice glass-notice--warning" role="alert">{smtpTestErr}</div>
    {/if}
  </Card>
{/if}

{#if !isHomeEdition && currentAdmin?.role === 'owner'}
  <Card heading="Public sign up" subheading="Let families sign up for Ruru Security Home from the sign up page. Off by default: no public sign up until you turn it on.">
    {#if publicSignUpNotice}
      <div class="glass-notice glass-notice--success" role="status">{publicSignUpNotice}</div>
    {/if}
    {#if publicSignUpErr}
      <div class="glass-notice glass-notice--warning" role="alert">{publicSignUpErr}</div>
    {/if}
    <Toggle
      id="public-sign-up"
      label={publicSignUp ? 'Enabled' : 'Disabled'}
      bind:checked={publicSignUp}
      disabled={publicSignUpSaving}
      onchange={(checked) => void handleSetPublicSignUp(checked)}
      help="When enabled, anyone can create a Home account at the sign up page. Sign up is rate limited and email verified before an account is created. When disabled, the sign up page is not available. Changing this requires passkey confirmation."
    />
  </Card>

  <div id="feature-flags"></div>
  <Card heading="Feature flags: preview and beta features" subheading="These features are under active development. Enabling them may change APIs, behaviour, or data formats. Test in a non-production environment first.">
    <Button variant="secondary" onclick={() => { loadFeatureFlags(); }}>
      Refresh
    </Button>

    {#if ffNotice}
      <div class="glass-notice glass-notice--success" role="status">{ffNotice}</div>
    {/if}
    {#if ffErr}
      <div class="glass-notice glass-notice--warning" role="alert">{ffErr}</div>
    {/if}

    {#if ffLoading}
      <Skeleton lines={6} label="Loading feature flags" />
    {:else if featureFlagMetas.length > 0}
      <div class="glass-feature-flags-grid">
        {#each featureFlagMetas as meta (meta.key)}
          <div class="glass-feature-flag-card">
            <div class="glass-feature-flag-header">
              <div>
                <h3>{meta.label}</h3>
                <Badge tone={meta.status.toLowerCase() === 'preview' ? 'warning' : meta.status.toLowerCase() === 'beta' ? 'info' : 'default'}>{meta.status}</Badge>
              </div>
            </div>
            <p class="glass-feature-flag-description">{meta.description}</p>
            <div class="glass-feature-flag-warning" role="note">
              <strong>Warning:</strong> {meta.warning}
            </div>
            <Toggle
              id={`feature-flag-${meta.key}`}
              label={meta.enabled ? 'Enabled' : 'Disabled'}
              bind:checked={meta.enabled}
              disabled={ffSaving}
              onchange={(checked) => void handleSetFeatureFlag(meta, checked)}
              help="Enabling this feature may change APIs, behaviour, or data formats. Test in a non-production environment first."
            />
          </div>
        {/each}
      </div>
    {/if}
  </Card>
{/if}

{#if !isHomeEdition && currentAdmin?.role === 'owner'}
  <div id="vault-extension"></div>
<Card heading="Vault browser extension" subheading="Configure the Chrome Web Store and Edge Add-ons extension IDs for automatic deployment of the Ruru password vault browser extension via enterprise policy. Requires the Password Vault feature flag to be enabled.">
    <Button variant="secondary" onclick={() => { loadVaultExtensionSettings(); }}>
      Refresh
    </Button>

    {#if vaultExtNotice}
      <div class="glass-notice glass-notice--success" role="status">{vaultExtNotice}</div>
    {/if}
    {#if vaultExtErr}
      <div class="glass-notice glass-notice--warning" role="alert">{vaultExtErr}</div>
    {/if}

    {#if vaultExtLoading}
      <Skeleton lines={4} label="Loading vault extension settings" />
    {:else}
      <div class="glass-form-grid">
        <Input
          id="vault-ext-chrome"
          label="Chrome extension ID"
          type="text"
          maxlength={32}
          placeholder="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          bind:value={vaultExtChromeId}
          disabled={vaultExtSaving}
          help="The 32-character extension ID from the Chrome Web Store. Format: 32 lowercase characters a-p. Leave empty to skip Chrome deployment."
        />
        <Input
          id="vault-ext-edge"
          label="Edge extension ID"
          type="text"
          maxlength={32}
          placeholder="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          bind:value={vaultExtEdgeId}
          disabled={vaultExtSaving}
          help="The 32-character extension ID from the Edge Add-ons store. Format: 32 lowercase characters a-p. Leave empty to skip Edge deployment."
        />
      </div>

      <div class="glass-action-row" style="margin-top: var(--glass-space-4);">
        <Button variant="primary" loading={vaultExtSaving} onclick={handleSaveVaultExtensionSettings}>
          {vaultExtSaving ? 'Waiting for passkey step-up...' : 'Save vault extension settings (Passkey required)'}
        </Button>
      </div>
    {/if}
  </Card>
{/if}

{#if !isHomeEdition}
  <ServerAddressesSection {currentAdmin} />
  <AgentUpdatesSection {currentAdmin} {clients} />
{/if}

<style>
  .glass-kv-list {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: var(--glass-space-3) var(--glass-space-5);
    margin-top: var(--glass-space-3);
  }
  .glass-kv-list dt {
    color: var(--glass-text-secondary);
    font-weight: var(--glass-weight-medium);
  }
  .glass-kv-list dd {
    margin: 0;
    color: var(--glass-text-primary);
    word-break: break-word;
  }

  .glass-sso-callback-box {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: var(--glass-space-3);
    padding: var(--glass-space-3) var(--glass-space-4);
    margin: var(--glass-space-3) 0 var(--glass-space-4);
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    border-radius: var(--glass-radius-sm);
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
  }
  .glass-sso-callback-meta {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
    min-width: 0;
    word-break: break-all;
  }
  .glass-sso-callback-label {
    font-size: var(--glass-type-xs);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-muted);
  }

  .glass-notice {
    padding: var(--glass-space-3) var(--glass-space-4);
    border-radius: var(--glass-radius-sm);
    font-size: var(--glass-type-sm);
    line-height: 1.5;
  }
  .glass-notice--success {
    background: var(--glass-status-protected-bg);
    border: 1px solid var(--glass-status-protected-border);
    color: var(--glass-status-protected);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-protected-glow);
  }
  .glass-notice--warning {
    background: var(--glass-status-warning-bg);
    border: 1px solid var(--glass-status-warning-border);
    color: var(--glass-status-warning);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-warning-glow);
  }
  .glass-notice--info {
    background: var(--glass-status-info-bg);
    border: 1px solid var(--glass-status-info-border);
    color: var(--glass-status-info);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-info-glow);
  }

  .glass-text-muted {
    color: var(--glass-text-muted);
    font-size: var(--glass-type-sm);
  }

  .glass-provider-grid {
    display: grid;
    grid-template-columns: 1fr;
    gap: var(--glass-space-4);
    margin-top: var(--glass-space-4);
  }

  .glass-provider-card {
    border: 2px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    border-radius: var(--glass-radius-md);
    padding: var(--glass-space-4);
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    cursor: pointer;
    transition: border-color var(--glass-transition-fast) var(--glass-easing), box-shadow var(--glass-transition-fast) var(--glass-easing);
  }
  .glass-provider-card:hover {
    border-color: rgba(255, 255, 255, 0.3);
    box-shadow: var(--glass-highlight), var(--glass-shadow-md), var(--glass-shadow-glow);
  }
  .glass-provider-card:focus-visible {
    outline: none;
    border-color: var(--glass-aurora-teal);
    box-shadow: var(--glass-focus-ring);
  }
  .glass-provider-card.selected {
    border-color: var(--glass-aurora-teal);
    box-shadow: var(--glass-highlight), var(--glass-shadow-md), var(--glass-shadow-glow);
  }

  .glass-provider-name {
    margin: 0 0 var(--glass-space-2);
    font-size: var(--glass-type-lg);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
  }
  .glass-provider-hint {
    margin: 0 0 var(--glass-space-3);
    font-size: var(--glass-type-base);
    color: var(--glass-text-secondary);
    line-height: 1.4;
  }
  .glass-provider-steps {
    margin: 0 0 var(--glass-space-4);
    padding-left: var(--glass-space-5);
    font-size: var(--glass-type-base);
    color: var(--glass-text-secondary);
    line-height: 1.6;
  }
  .glass-provider-steps li {
    margin-bottom: var(--glass-space-2);
  }
  .glass-provider-steps li:last-child {
    margin-bottom: 0;
  }
  .glass-provider-fields {
    border-top: 1px solid rgba(255, 255, 255, 0.1);
    padding-top: var(--glass-space-4);
    margin-top: var(--glass-space-3);
  }

  .glass-action-row {
    display: flex;
    gap: var(--glass-space-3);
    align-items: center;
    flex-wrap: wrap;
  }

  .glass-form-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: var(--glass-space-4);
    margin-bottom: var(--glass-space-4);
  }

  .glass-details {
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    border-radius: var(--glass-radius-md);
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    padding: var(--glass-space-4);
    margin-top: var(--glass-space-4);
  }
  .glass-details summary {
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
    cursor: pointer;
    margin-bottom: var(--glass-space-3);
  }
  .glass-details[open] summary {
    margin-bottom: var(--glass-space-3);
  }

  .glass-feature-flags-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(320px, 1fr));
    gap: var(--glass-space-5);
    margin-top: var(--glass-space-4);
  }
  .glass-feature-flag-card {
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    border-radius: var(--glass-radius-md);
    padding: var(--glass-space-4);
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
  }
  .glass-feature-flag-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: var(--glass-space-2);
  }
  .glass-feature-flag-header h3 {
    margin: 0;
    font-size: var(--glass-type-lg);
    font-weight: var(--glass-weight-semibold);
  }
  .glass-feature-flag-description {
    margin: 0 0 var(--glass-space-3);
    color: var(--glass-text-secondary);
    font-size: var(--glass-type-base);
  }
  .glass-feature-flag-warning {
    font-size: var(--glass-type-xs);
    color: var(--glass-status-warning);
    background: var(--glass-status-warning-bg);
    border: 1px solid var(--glass-status-warning-border);
    border-radius: var(--glass-radius-sm);
    padding: var(--glass-space-3);
    margin-bottom: var(--glass-space-3);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-warning-glow);
  }
  .settings-jump {
    display: flex;
    flex-wrap: wrap;
    gap: var(--glass-space-3);
    margin-bottom: var(--glass-space-4);
  }
  .settings-jump a {
    color: var(--glass-accent);
  }
</style>