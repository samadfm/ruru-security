<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { Button, Card, PageHeader, Skeleton, Badge, Table } from '../lib/ui';
  import help from '../lib/help/protection';
  import {
    ruruApi,
    type ApiClient,
    type ApiPolicy,
    type ApiPolicyTemplate,
  } from '../lib/api';
  import type { PageId } from '../lib/types';

  interface Props {
    client: ApiClient;
    onNavigate: (page: PageId) => void;
  }

  let { client, onNavigate }: Props = $props();

  let policy = $state<ApiPolicy | null>(null);
  let templates = $state<ApiPolicyTemplate[]>([]);
  let loading = $state(true);

  const protectionSections = [
    { id: 'protection-antivirus', label: 'Antivirus', icon: 'M12 3v18M19 12H5', settings: ['Real time protection', 'Cloud protection', 'PUA blocking', 'Scheduled scans'] },
    { id: 'protection-web', label: 'Web protection', icon: 'M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z', settings: ['Network Protection', 'SmartScreen'] },
    { id: 'protection-ransomware', label: 'Ransomware protection', icon: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM9 12l2 2 4-4', settings: ['Controlled folder access'] },
    { id: 'protection-asr', label: 'Attack surface reduction', icon: 'M12 5v14M19 12H5', settings: ['ASR rules (5 managed)'] },
    { id: 'protection-firewall', label: 'Firewall', icon: 'M12 3v18M19 12H5', settings: ['Domain profile', 'Private profile', 'Public profile'] },
    { id: 'protection-device-control', label: 'Device control', icon: 'M12 3v18M19 12H5', settings: ['Removable storage'] },
    { id: 'protection-application-control', label: 'Application control', icon: 'M12 3v18M19 12H5', settings: ['AppLocker / WDAC'] },
    { id: 'protection-exclusions', label: 'Exclusions', icon: 'M12 3v18M19 12H5', settings: ['Paths', 'Extensions', 'Processes'] },
  ];

  onMount(() => {
    void load();
  });

  async function load(): Promise<void> {
    loading = true;
    try {
      policy = await ruruApi.getPolicy(client.id);
    } catch {
      // getPolicy returns a default policy when none is assigned; on any other
      // failure keep policy null so the page still renders the protection grid.
      policy = null;
    }
    try {
      const res = await ruruApi.listPolicyTemplates();
      templates = res.templates ?? [];
    } catch {
      // listPolicyTemplates is MSP-scoped (installation-wide). A client-scoped
      // session cannot list templates, so degrade gracefully instead of failing
      // the whole protection overview.
      templates = [];
    } finally {
      loading = false;
    }
  }

  function goToSection(pageId: string): void {
    onNavigate(pageId as PageId);
  }
</script>

{#if loading}
  <PageHeader title="Protection overview" detail="Active policy template and protection summary." {help} />
  <div class="glass-protection-skeleton">
    <Card><Skeleton lines={2} label="Loading policy" /></Card>
    {#each protectionSections as section (section.id)}
      <Card><Skeleton lines={3} label={`Loading ${section.label}`} /></Card>
    {/each}
  </div>
{:else}
  <PageHeader title="Protection overview" detail="Active policy template and protection summary." {help} />

  <Card heading="Active policy template" subheading={policy?.template ?? 'recommended'}>
    <div class="glass-policy-meta">
      {policy ? `Policy: ${policy.name} · Updated ${new Date(policy.updated_at).toLocaleString()}` : 'No policy assigned'}
    </div>
    <div class="glass-action-row">
      <Button variant="secondary" onclick={() => goToSection('protection-templates')}>Manage templates</Button>
      <Button onclick={() => goToSection('protection-templates')}>Create custom template</Button>
    </div>
  </Card>

  <div class="glass-protection-grid">
    {#each protectionSections as section (section.id)}
      <Button variant="ghost" size="lg" full onclick={() => goToSection(section.id)}>
        <Card>
          <div class="glass-card-header">
            <div class="glass-card-icon">
              <svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true">
                <path d={section.icon} fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
              </svg>
            </div>
            <div class="glass-card-title">
              <h4 class="glass-card-title-text">{section.label}</h4>
              <p class="glass-card-settings">{section.settings.length} setting{section.settings.length !== 1 ? 's' : ''}</p>
            </div>
          </div>
          <ul class="glass-settings-list">
            {#each section.settings as setting (setting)}
              <li>{setting}</li>
            {/each}
          </ul>
          <div class="glass-card-footer">
            <span class="glass-go-link">View details</span>
          </div>
        </Card>
      </Button>
    {/each}
  </div>

  <Card heading="Policy templates">
    {#if templates.length === 0}
      <p class="glass-muted">No policy templates available. Built in templates are read only; copy one to create your own.</p>
    {:else}
      <p class="glass-muted">Built in templates are read only. Copy to create your own.</p>
      <Table
        columns={[
          { key: 'name', label: 'Name', sortable: false },
          { key: 'type', label: 'Type', sortable: false },
          { key: 'version', label: 'Version', sortable: false },
          { key: 'description', label: 'Description', sortable: false },
          { key: 'updated', label: 'Updated', sortable: false, nowrap: true },
        ]}
        rows={templates.map((template) => ({
          id: template.id,
          name: template.name,
          type: template.is_builtin ? 'Built in' : 'Custom',
          typeTone: template.is_builtin ? 'info' : 'protected',
          version: `v${template.version}`,
          description: template.description || '-',
          updated: new Date(template.updated_at).toLocaleString(),
        }))}
        caption="Policy templates with name, type, version, description, and updated time"
      >
        {#snippet cell(row, col)}
          {#if col === 'type'}
            <Badge tone={row.typeTone === 'info' ? 'info' : 'protected'}>{row.type}</Badge>
          {:else}
            {row[col] ?? ''}
          {/if}
        {/snippet}
      </Table>
      <div class="glass-action-row">
        <Button variant="secondary" onclick={() => goToSection('protection-templates')}>View all templates</Button>
      </div>
    {/if}
  </Card>
{/if}

<style>
  .glass-protection-skeleton {
    display: grid;
    gap: var(--glass-space-4);
  }
  .glass-policy-meta {
    margin: var(--glass-space-1) 0 var(--glass-space-4);
    color: var(--glass-text-secondary);
    font-size: var(--glass-type-base);
  }
  .glass-action-row {
    display: flex;
    gap: var(--glass-space-3);
    align-items: center;
    flex-wrap: wrap;
  }
  .glass-muted {
    color: var(--glass-text-muted);
    font-size: var(--glass-type-sm);
  }
  .glass-protection-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: var(--glass-space-4);
    margin-top: var(--glass-space-4);
  }
  .glass-card-header {
    display: flex;
    align-items: flex-start;
    gap: var(--glass-space-3);
    margin-bottom: var(--glass-space-3);
  }
  .glass-card-icon {
    flex-shrink: 0;
    width: 40px;
    height: 40px;
    border-radius: var(--glass-radius-sm);
    background: var(--glass-surface-fill-dense);
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .glass-card-title {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
    min-width: 0;
  }
  .glass-card-title-text {
    margin: 0;
    font-size: var(--glass-type-base);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-primary);
  }
  .glass-card-settings {
    margin: 0;
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
  }
  .glass-settings-list {
    margin: 0;
    padding-left: var(--glass-space-5);
    font-size: var(--glass-type-xs);
    color: var(--glass-text-secondary);
    list-style: disc;
  }
  .glass-settings-list li {
    margin-top: 4px;
  }
  .glass-card-footer {
    margin-top: var(--glass-space-3);
    padding-top: var(--glass-space-3);
    border-top: 1px solid rgba(255, 255, 255, 0.08);
  }
  .glass-go-link {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-primary);
    font-weight: var(--glass-weight-medium);
  }
</style>
