<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ruruApi,
    type ApiServerAddressProbeResult,
    type ApiServerAddressSettings,
    type AuthMeResponse,
  } from '../lib/api';

  interface Props {
    currentAdmin: AuthMeResponse['admin'] | null;
  }

  let { currentAdmin }: Props = $props();

  let isMSP = $derived(
    currentAdmin?.role === 'owner' || currentAdmin?.role === 'msp_admin'
  );
  let isOwner = $derived(currentAdmin?.role === 'owner');

  let publicName = $state('');
  let publicAgentPort = $state(8443);
  let extraNamesText = $state('');
  let confirmBareIP = $state(false);
  let detectedLAN = $state<string[]>([]);
  let effectiveAddresses = $state<string[]>([]);

  let loading = $state(false);
  let saving = $state(false);
  let testing = $state(false);
  let notice = $state('');
  let errMsg = $state('');
  let probeResults = $state<ApiServerAddressProbeResult[]>([]);

  function looksLikeBareIP(host: string): boolean {
    const trimmed = host.trim();
    if (!trimmed) return false;
    // IPv4 literal or IPv6 literal
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(trimmed)) return true;
    if (trimmed.includes(':')) return true;
    return false;
  }

  let showBareIPConfirm = $derived(looksLikeBareIP(publicName));

  async function loadSettings(): Promise<void> {
    if (!isMSP) return;
    loading = true;
    errMsg = '';
    try {
      const data: ApiServerAddressSettings = await ruruApi.getServerAddresses();
      publicName = data.public_name ?? '';
      publicAgentPort = data.public_agent_port || 8443;
      extraNamesText = (data.extra_names ?? []).join('\n');
      detectedLAN = data.detected_lan_addresses ?? [];
      effectiveAddresses = data.effective_addresses ?? [];
    } catch (e) {
      errMsg = e instanceof Error ? e.message : 'Could not load server addresses.';
    } finally {
      loading = false;
    }
  }

  async function handleSave(): Promise<void> {
    if (!isOwner) return;
    saving = true;
    notice = '';
    errMsg = '';
    try {
      const extraNames = extraNamesText
        .split(/[\r\n,]+/)
        .map((s) => s.trim().toLowerCase())
        .filter((s) => s.length > 0);
      const saved = await ruruApi.saveServerAddresses({
        public_name: publicName.trim().toLowerCase(),
        public_agent_port: Number(publicAgentPort) || 8443,
        extra_names: extraNames,
        confirm_bare_ip: showBareIPConfirm ? confirmBareIP : false,
      });
      publicName = saved.public_name ?? '';
      publicAgentPort = saved.public_agent_port || 8443;
      extraNamesText = (saved.extra_names ?? []).join('\n');
      detectedLAN = saved.detected_lan_addresses ?? [];
      effectiveAddresses = saved.effective_addresses ?? [];
      notice =
        'Saved server addresses, reissued the agent certificate, and queued the updated list for connected devices.';
    } catch (e) {
      errMsg = e instanceof Error ? e.message : 'Could not save server addresses.';
    } finally {
      saving = false;
    }
  }

  async function handleTestReachability(): Promise<void> {
    testing = true;
    errMsg = '';
    try {
      const resp = await ruruApi.testServerAddresses();
      probeResults = resp.results ?? [];
    } catch (e) {
      errMsg = e instanceof Error ? e.message : 'Reachability test failed.';
    } finally {
      testing = false;
    }
  }

  onMount(() => {
    void loadSettings();
  });
</script>

{#if isMSP}
  <section class="card" aria-labelledby="server-addresses-heading">
    <div class="card-header">
      <div>
        <h2 id="server-addresses-heading">Server addresses</h2>
        <p class="muted">
          Tell Ruru how devices outside your office can reach this server. Only the agent port
          needs to be reachable from the internet; the Console stays on your local network or VPN by
          default. Note: if you later change the Console web address (origin), existing agents
          require a root-signed origin update before accepting passkey-signed commands from the new
          origin.
        </p>
      </div>
    </div>

    {#if notice}
      <div class="banner banner-success" role="status">{notice}</div>
    {/if}
    {#if errMsg}
      <div class="banner banner-error" role="alert">{errMsg}</div>
    {/if}

    <div class="form-grid">
      <label class="field">
        <span>Public DNS name (recommended)</span>
        <input
          type="text"
          bind:value={publicName}
          placeholder="ruru.example.com"
          disabled={!isOwner || loading || saving}
        />
        <small class="muted">
          Hostname only, without https:// or a port. Leave blank if all devices stay on your local
          network.
        </small>
      </label>

      <label class="field">
        <span>Public agent port</span>
        <input
          type="number"
          min="1"
          max="65535"
          bind:value={publicAgentPort}
          disabled={!isOwner || loading || saving}
        />
        <small class="muted">
          Default is 8443. Set to 443 if you forward public port 443 through a router or TCP proxy.
        </small>
      </label>
    </div>

    {#if showBareIPConfirm}
      <div class="banner banner-warning">
        <p>
          You entered a bare IP address instead of a DNS name. If your public IP changes later,
          remote devices may lose contact until updated. A DNS name (or dynamic DNS name) is
          strongly recommended.
        </p>
        <label class="checkbox-row">
          <input
            type="checkbox"
            bind:checked={confirmBareIP}
            disabled={!isOwner || saving}
          />
          <span>I understand my IP is static and want to save this bare IP address</span>
        </label>
      </div>
    {/if}

    <label class="field">
      <span>Extra hostnames (optional, 1 per line)</span>
      <textarea
        rows="3"
        bind:value={extraNamesText}
        placeholder="ruru-backup.example.com"
        disabled={!isOwner || loading || saving}
      ></textarea>
      <small class="muted">
        Optional backup DNS names included in the agent certificate and sent to devices (up to 16
        names total).
      </small>
    </label>

    <div class="detected-box">
      <h3>Detected local network addresses (read-only)</h3>
      {#if detectedLAN.length === 0}
        <p class="muted">No local addresses detected.</p>
      {:else}
        <ul>
          {#each detectedLAN as addr (addr)}
            <li><code>{addr}</code></li>
          {/each}
        </ul>
      {/if}
      {#if effectiveAddresses.length > 0}
        <p class="muted">
          Devices will try these addresses in order (public first, local fallback last):
          {#each effectiveAddresses as addr, idx (addr)}
            {#if idx > 0}, {/if}<code>{addr}</code>
          {/each}
        </p>
      {/if}
    </div>

    <div class="action-row">
      {#if isOwner}
        <button
          type="button"
          class="btn btn-primary"
          disabled={saving || loading || (showBareIPConfirm && !confirmBareIP)}
          onclick={handleSave}
        >
          {saving ? 'Saving and reissuing certificate...' : 'Save server addresses'}
        </button>
      {:else}
        <span class="muted">Only the installation owner can change server addresses.</span>
      {/if}
      <button
        type="button"
        class="btn btn-secondary"
        disabled={testing || loading}
        onclick={handleTestReachability}
      >
        {testing ? 'Testing saved addresses...' : 'Test reachability'}
      </button>
    </div>

    {#if probeResults.length > 0}
      <div class="probe-results">
        <h3>Reachability check results</h3>
        <table>
          <thead>
            <tr>
              <th>Address</th>
              <th>Status</th>
              <th>Latency</th>
              <th>Advice</th>
            </tr>
          </thead>
          <tbody>
            {#each probeResults as r (r.address)}
              <tr>
                <td><code>{r.address}</code></td>
                <td>
                  {#if r.reachable && r.ruru_ca_verified}
                    <span class="pill pill-ok">Verified</span>
                  {:else if r.reachable}
                    <span class="pill pill-warn">Wrong certificate</span>
                  {:else}
                    <span class="pill pill-err">Unreachable</span>
                  {/if}
                </td>
                <td>{r.latency_ms} ms</td>
                <td>{r.advice}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </section>
{/if}

<style>
  .detected-box {
    margin: 14px 0;
    padding: 12px 14px;
    border: 1px solid var(--border, #d8dee6);
    border-radius: 8px;
    background: var(--surface-subtle, #f6f8fa);
  }
  .detected-box h3,
  .probe-results h3 {
    margin: 0 0 8px;
    font-size: 0.95rem;
  }
  .detected-box ul {
    margin: 0 0 8px;
    padding-left: 18px;
  }
  .checkbox-row {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    margin-top: 8px;
    cursor: pointer;
  }
  .field {
    display: block;
    font-size: var(--glass-type-sm);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
    margin-bottom: var(--glass-space-1);
  }
  .probe-results {
    margin-top: 16px;
  }
  .probe-results table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.9rem;
  }
  .probe-results th,
  .probe-results td {
    text-align: left;
    padding: 8px 10px;
    border-bottom: 1px solid var(--border, #d8dee6);
  }
  .pill {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 0.8rem;
    font-weight: 600;
  }
  .pill-ok {
    background: #dcfce7;
    color: #166534;
  }
  .pill-warn {
    background: #fef3c7;
    color: #92400e;
  }
  .pill-err {
    background: #fee2e2;
    color: #991b1b;
  }
  .banner {
    padding: var(--glass-space-3) var(--glass-space-4);
    margin-top: var(--glass-space-3);
    border-radius: var(--glass-radius-sm);
    font-size: var(--glass-type-sm);
    line-height: 1.5;
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    background: var(--glass-surface-fill);
    color: var(--glass-text-primary);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm);
  }
  .banner-error {
    border-color: var(--glass-status-danger-border);
    background: var(--glass-status-danger-bg);
    color: var(--glass-status-danger);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-danger-glow);
  }
  .banner-success {
    border-color: var(--glass-status-protected-border);
    background: var(--glass-status-protected-bg);
    color: var(--glass-status-protected);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-protected-glow);
  }
  .banner-warning {
    border-color: var(--glass-status-warning-border);
    background: var(--glass-status-warning-bg);
    color: var(--glass-status-warning);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm), var(--glass-status-warning-glow);
  }
  .btn-primary {
    color: var(--glass-text-inverse);
    background: var(--glass-btn-primary-from);
    border: 1px solid transparent;
    border-radius: var(--glass-radius-sm);
    padding: 0 var(--glass-space-4);
    min-height: 38px;
    font-family: var(--glass-font);
    font-size: var(--glass-type-sm);
    font-weight: var(--glass-weight-medium);
    cursor: pointer;
  }
  .card-header {
    font-size: var(--glass-type-lg);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
    margin-bottom: var(--glass-space-3);
  }
</style>
