<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { MODULE_CATALOG } from '../lib/catalog';
  import { ruruApi, type ApiClient, type ApiPolicy } from '../lib/api';
  import { Button, Card, Table } from '../lib/ui';

  interface Props {
    client: ApiClient;
    policy: ApiPolicy | null;
    onBack: () => void;
    onSaved: () => Promise<void>;
  }

  let { client, policy, onBack, onSaved }: Props = $props();

  let template = $state<'recommended' | 'strict'>('recommended');
  let enabledModules = $state<Record<string, boolean>>({});
  let initialized = $state(false);
  let saving = $state(false);
  let errMsg = $state('');

  $effect(() => {
    if (!initialized) {
      template = policy?.template ?? 'recommended';
      enabledModules = { ...(policy?.modules ?? client.default_modules) };
      initialized = true;
    }
  });

  async function handleSave(): Promise<void> {
    saving = true;
    errMsg = '';
    try {
      await ruruApi.savePolicy(client.id, {
        name: policy?.name ?? 'Client Protection Policy',
        template,
        modules: enabledModules,
      });
      await onSaved();
    } catch (err) {
      errMsg = err instanceof Error ? err.message : 'Failed to save protection policy.';
    } finally {
      saving = false;
    }
  }
</script>

<div class="glass-action-row">
  <Button variant="secondary" size="sm" onclick={onBack}>Back</Button>
</div>

<Card heading={`Choose protection for ${client.name}`} subheading="All core modules default to On (Recommended). Untick any module you wish to opt out of.">
  {#if errMsg}
    <div class="glass-notice glass-notice--warning" role="alert">{errMsg}</div>
  {/if}

  <div class="protection-filter-bar">
    <Button variant={template === 'recommended' ? 'primary' : 'secondary'} onclick={() => (template = 'recommended')}>
      Recommended template
    </Button>
    <Button variant={template === 'strict' ? 'primary' : 'secondary'} onclick={() => (template = 'strict')}>
      Strict template
    </Button>
  </div>

  <Table
    columns={[
      { key: 'enable', label: 'Enable', sortable: false },
      { key: 'name', label: 'Module', sortable: false },
      { key: 'description', label: 'Description', sortable: false },
    ]}
    rows={MODULE_CATALOG.map((mod) => ({ id: mod.id, name: mod.name, description: mod.description }))}
    caption={`Protection modules for ${client.name}`}
  >
    {#snippet cell(row, col)}
      {#if col === 'enable'}
        <input
          type="checkbox"
          checked={enabledModules[String(row.id)] === true}
          aria-label={`Enable ${row.name}`}
          onchange={(e) => {
            const id = String(row.id);
            enabledModules = {
              ...enabledModules,
              [id]: (e.target as HTMLInputElement).checked,
            };
          }}
        />
      {:else if col === 'name'}
        <strong>{row.name}</strong>
      {:else}
        {row.description}
      {/if}
    {/snippet}
  </Table>

  <div class="glass-action-row">
    <Button variant="primary" loading={saving} disabled={saving} onclick={handleSave}>
      {saving ? 'Saving...' : 'Save protection policy'}
    </Button>
  </div>
</Card>

<style>
  .protection-filter-bar {
    display: flex;
    gap: var(--glass-space-3);
    flex-wrap: wrap;
    margin: var(--glass-space-4) 0;
  }
</style>
