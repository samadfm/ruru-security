<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { MODULE_CATALOG } from './catalog';
  import { isLinux } from './device';
  import type { ApiDevice } from './api';

  interface Props {
    modules: Record<string, boolean>;
    device: Pick<ApiDevice, 'os_name'>;
  }

  let { modules, device }: Props = $props();
  const linux = $derived(isLinux(device));
  const visibleModules = $derived(MODULE_CATALOG.filter((mod) => !linux || !mod.windowsOnly));
</script>

<div class="module-strip" role="list" aria-label="Security module statuses">
  {#each visibleModules as mod (mod.id)}
    {@const enabled = modules[mod.id] === true}
    {@const name = linux ? (mod.linuxName ?? mod.name) : mod.name}
    {@const simpleName = linux ? (mod.linuxSimpleName ?? mod.simpleName) : mod.simpleName}
    {@const subtitle = linux ? mod.linuxStatusSubtitle : mod.statusSubtitle}
    <span
      role="listitem"
      class={enabled ? 'mod-chip mod-on' : 'mod-chip mod-off'}
      title={`${name}: ${enabled ? 'On' : 'Off'}${subtitle ? ` · ${subtitle}` : ''}`}
    >
      <span class="mod-dot" aria-hidden="true"></span>
      <span>
        {simpleName}
        {#if subtitle}<small class="mod-subtitle">{subtitle}</small>{/if}
      </span>
    </span>
  {/each}
</div>

<style>
  .module-strip {
    display: flex;
    flex-wrap: wrap;
    gap: var(--glass-space-2);
  }
  .mod-subtitle {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
  }
</style>
