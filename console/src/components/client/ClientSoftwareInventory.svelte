<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { Button, Card, EmptyState, InfoTip, Table } from '../../lib/ui';
  import {
    ruruApi,
    type ApiClientSoftwareCatalogueEntry,
    type ApiDevice,
    type ApiSoftwareCatalogueEntry,
  } from '../../lib/api';
  import {
    resolveWingetPackageId,
    uninstallUnavailableReason,
    type InstalledProgram,
  } from '../../lib/software';
  import SoftwareUninstallDialog from '../SoftwareUninstallDialog.svelte';

  interface Props {
    clientId: string;
    devices: ApiDevice[];
    onOpenDevice?: (deviceId: string) => void;
  }

  let { clientId, devices, onOpenDevice }: Props = $props();

  interface UninstallTarget {
    deviceId: string;
    deviceName: string;
    programName: string;
    programVersion: string;
    publisher: string;
    source: 'msi' | 'winget';
    msiProductCode: string;
    packageId: string;
  }

  interface SoftwareRow {
    [key: string]: string | number | boolean | undefined | null;
    id: string;
    deviceId: string;
    deviceName: string;
    name: string;
    version: string;
    publisher: string;
    registry_key: string;
    msi_product_code: string;
    install_source: string;
    system_component: boolean;
    reason: string;
    online: boolean;
  }

  type TableRow = Record<string, string | number | boolean | undefined | null>;

  let catalogue = $state<ApiSoftwareCatalogueEntry[]>([]);
  let clientCatalogue = $state<ApiClientSoftwareCatalogueEntry[]>([]);
  let catalogueError = $state('');
  let actionError = $state('');
  let target = $state<UninstallTarget | null>(null);

  onMount(() => {
    void loadCatalogue();
  });

  async function loadCatalogue(): Promise<void> {
    catalogueError = '';
    try {
      const [catalogueResponse, clientResponse] = await Promise.all([
        ruruApi.listSoftwareCatalogue(),
        ruruApi.listClientSoftwareCatalogue(clientId),
      ]);
      catalogue = (catalogueResponse.entries ?? []).filter((entry) => entry.is_enabled);
      clientCatalogue = clientResponse.entries ?? [];
    } catch (err) {
      catalogueError =
        err instanceof Error ? err.message : 'Failed to load the software catalogue.';
      catalogue = [];
      clientCatalogue = [];
    }
  }

  const rows = $derived.by(() => {
    const list: SoftwareRow[] = [];
    for (const device of devices) {
      const programs = device.software ?? [];
      for (const [index, program] of programs.entries()) {
        list.push({
          id: `${device.id}-${index}-${program.name}`,
          deviceId: device.id,
          deviceName: device.hostname,
          name: program.name,
          version: program.version,
          publisher: program.publisher,
          registry_key: program.registry_key ?? '',
          msi_product_code: program.msi_product_code ?? '',
          install_source: program.install_source ?? '',
          system_component: Boolean(program.system_component),
          reason: uninstallUnavailableReason(program, device.online),
          online: device.online,
        });
      }
    }
    return list.sort(
      (left, right) =>
        left.deviceName.localeCompare(right.deviceName) || left.name.localeCompare(right.name)
    );
  });

  function openUninstall(row: TableRow): void {
    actionError = '';
    const program: InstalledProgram = {
      name: String(row.name ?? ''),
      version: String(row.version ?? ''),
      publisher: String(row.publisher ?? ''),
      registry_key: String(row.registry_key ?? ''),
      msi_product_code: String(row.msi_product_code ?? ''),
      install_source: String(row.install_source ?? ''),
      system_component: Boolean(row.system_component),
    };
    const reason = uninstallUnavailableReason(program, Boolean(row.online));
    if (reason) {
      actionError = reason;
      return;
    }
    const source = program.install_source?.toLowerCase() === 'msi' ? 'msi' : 'winget';
    const packageId =
      source === 'winget' ? resolveWingetPackageId(program, catalogue, clientCatalogue) : '';
    target = {
      deviceId: String(row.deviceId ?? ''),
      deviceName: String(row.deviceName ?? ''),
      programName: program.name,
      programVersion: program.version,
      publisher: program.publisher,
      source,
      msiProductCode: program.msi_product_code ?? '',
      packageId,
    };
  }
</script>

<Card heading="Installed software" subheading="Programs reported by devices in your Company.">
  <p class="card-desc">
    Select Uninstall next to a program. Ruru asks for your passkey and sends a signed command to the
    device.
    <InfoTip
      text="MSI and winget programs can be uninstalled remotely. The agent verifies the signed command and local registry before removing anything and reports the result here."
    />
  </p>
  {#if catalogueError}
    <div class="glass-notice glass-notice--warning" role="alert">{catalogueError}</div>
  {/if}
  {#if actionError}
    <div class="glass-notice glass-notice--warning" role="alert">{actionError}</div>
  {/if}
  {#if rows.length === 0}
    <EmptyState
      title="No installed software reported yet"
      detail="Devices send their software inventory after their next check in."
    />
  {:else}
    <Table
      columns={[
        { key: 'device', label: 'Device', sortable: false },
        { key: 'name', label: 'Program', sortable: false },
        { key: 'version', label: 'Version', sortable: false },
        { key: 'publisher', label: 'Publisher', sortable: false },
        { key: 'action', label: 'Actions', sortable: false },
      ]}
      rows={rows}
      caption="Installed software across devices in your Company with an uninstall action for each program"
    >
      {#snippet cell(row, key)}
        {#if key === 'device'}
          {#if onOpenDevice}
            <Button variant="ghost" size="sm" onclick={() => onOpenDevice?.(String(row.deviceId))}>
              {String(row.deviceName)}
            </Button>
          {:else}
            {String(row.deviceName)}
          {/if}
        {:else if key === 'name'}
          <strong>{String(row.name)}</strong>
        {:else if key === 'action'}
          {#if row.reason}
            <span class="glass-text-secondary" title={String(row.reason)}>{row.reason}</span>
          {:else}
            <Button
              variant="secondary"
              size="sm"
              disabled={!row.online}
              onclick={() => openUninstall(row)}
            >
              Uninstall
            </Button>
          {/if}
        {:else}
          {row[key] ?? ''}
        {/if}
      {/snippet}
    </Table>
  {/if}
</Card>

{#if target}
  <SoftwareUninstallDialog
    open={true}
    {clientId}
    deviceId={target.deviceId}
    deviceName={target.deviceName}
    programName={target.programName}
    programVersion={target.programVersion}
    publisher={target.publisher}
    source={target.source}
    msiProductCode={target.msiProductCode}
    packageId={target.packageId}
    onclose={() => {
      target = null;
    }}
    onerror={(err) => {
      actionError = err instanceof Error ? err.message : 'Software uninstall failed';
    }}
  />
{/if}

<style>
  .card-desc {
    color: var(--glass-text-secondary);
    margin-bottom: var(--glass-space-4);
    font-size: var(--glass-type-sm);
  }
</style>
