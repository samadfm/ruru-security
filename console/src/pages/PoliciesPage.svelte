<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { MODULE_CATALOG } from '../lib/catalog';
  import { ruruApi, type ApiClient, type ApiPolicy } from '../lib/api';
  import { Badge, Button, Card, PageHeader, Table } from '../lib/ui';

  interface Props {
    client: ApiClient;
    policy: ApiPolicy | null;
    onSaved: () => Promise<void>;
  }

  let { client, policy, onSaved }: Props = $props();

  let saving = $state(false);
  let statusMsg = $state('');

  const policyComparison = [
    {
      control: 'Microsoft Defender & Real-Time Protection',
      recommended: 'Enforced ON, cloud-delivered protection active, daily signature checks.',
      strict: 'Enforced ON with maximum cloud block level + PUA blocking enabled.',
    },
    {
      control: 'Attack Surface Reduction (ASR) Rules',
      recommended: 'High-confidence rules in Block mode; Office/macro borderline rules in Audit mode (zero breakage).',
      strict: 'All 16 supported ASR rules enforced in Block mode (may block unsigned Office macros or legacy scripts).',
    },
    {
      control: 'Windows Firewall & Network Hardening',
      recommended: 'Domain, Private, and Public profiles ON; SMBv1 disabled.',
      strict: 'All profiles ON, SMBv1 disabled, SMB signing required, unsolicited inbound RPC restricted.',
    },
    {
      control: 'BitLocker Disk Encryption',
      recommended: 'Monitors OS volume encryption and flags unencrypted laptops in posture score.',
      strict: 'Enforces BitLocker compliance check on OS and fixed data volumes.',
    },
    {
      control: 'Identity & Credential Protection (LSA / UAC)',
      recommended: 'UAC enforced at default secure prompt; RDP requires Network Level Authentication.',
      strict: 'UAC set to Always Notify, LSA RunAsPPL enabled, Credential Guard audited/enforced where supported.',
    },
    {
      control: 'Weakening Guardrail (2-Admin WebAuthn)',
      recommended: 'Disabling Defender RTP, enabling SMBv1, or turning off UAC requires 2-admin passkey approval.',
      strict: 'Same 2-admin WebAuthn approval plus strict drift reversion on every 60 second policy sync.',
    },
  ];

  async function switchTemplate(next: 'recommended' | 'strict'): Promise<void> {
    saving = true;
    statusMsg = '';
    try {
      await ruruApi.savePolicy(client.id, {
        name: policy?.name ?? 'Default Policy',
        template: next,
        modules: policy?.modules ?? client.default_modules,
      });
      statusMsg = `Saved ${next} template for ${client.name}. Agents apply the updated baseline on their next 60 second sync.`;
      await onSaved();
    } catch (err) {
      statusMsg = err instanceof Error ? err.message : 'Save failed.';
    } finally {
      saving = false;
    }
  }

  type PolicyRow = Record<string, string | number | boolean | undefined | null>;

  const comparisonColumns = [
    { key: 'control', label: 'Security control' },
    { key: 'recommended', label: 'Recommended (Default)' },
    { key: 'strict', label: 'Strict' },
  ];

  const comparisonRows: PolicyRow[] = policyComparison.map((row) => ({
    control: row.control,
    recommended: row.recommended,
    strict: row.strict,
  }));

  type ModuleRow = Record<string, string | number | boolean | undefined | null>;

  const moduleColumns = [
    { key: 'module', label: 'Module' },
    { key: 'state', label: 'State' },
    { key: 'notes', label: 'Notes' },
  ];

  const moduleRows: ModuleRow[] = MODULE_CATALOG.map((mod) => {
    const enabled = (policy?.modules ?? client.default_modules)[mod.id] === true;
    return {
      module: mod.name,
      state: enabled ? 'Enabled' : 'Disabled',
      notes: mod.description,
    };
  });
</script>

<PageHeader
  title="Desired State Policy"
  detail={`Current baseline for ${client.name}: ${policy?.template ?? 'recommended'}.`}
/>

<Card
  heading={`Desired State Policy for ${client.name}`}
  subheading="Compare the two security baselines below before switching. Weakening core controls (disabling Defender real time protection, enabling SMBv1, or disabling UAC) always requires 2-admin WebAuthn approval verified on the agent."
>
  {#if statusMsg}
    <div class="glass-notice glass-notice--success" role="status">{statusMsg}</div>
  {/if}

  <div class="glass-action-row">
    <Button
      variant={(policy?.template ?? 'recommended') === 'recommended' ? 'primary' : 'secondary'}
      disabled={saving}
      onclick={() => void switchTemplate('recommended')}
    >
      Apply Recommended (Zero-Breakage SMB)
    </Button>
    <Button
      variant={policy?.template === 'strict' ? 'primary' : 'secondary'}
      disabled={saving}
      onclick={() => void switchTemplate('strict')}
    >
      Apply Strict (High-Security / Regulated)
    </Button>
  </div>
</Card>

<Card heading="Recommended vs Strict baseline comparison">
  <Table
    columns={comparisonColumns}
    rows={comparisonRows}
    caption="Recommended versus Strict baseline for each security control"
  >
    {#snippet cell(row, col)}
      {#if col === 'control'}
        <strong>{row['control'] ?? ''}</strong>
      {:else}
        {row[col] ?? ''}
      {/if}
    {/snippet}
  </Table>
</Card>

<Card heading="Default Client protection modules">
  <Table
    columns={moduleColumns}
    rows={moduleRows}
    caption="Default Client protection modules state"
  >
    {#snippet cell(row, col)}
      {#if col === 'state'}
        <Badge tone={row.state === 'Enabled' ? 'protected' : 'default'}>{row.state}</Badge>
      {:else}
        {row[col] ?? ''}
      {/if}
    {/snippet}
  </Table>
</Card>

<style>
  .glass-action-row {
    display: flex;
    gap: var(--glass-space-3);
    align-items: center;
    flex-wrap: wrap;
    margin-top: var(--glass-space-4);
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
</style>
