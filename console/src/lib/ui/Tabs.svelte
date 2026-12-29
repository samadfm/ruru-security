<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  interface Tab { id: string; label: string; }
  interface Props { tabs: Tab[]; active: string; onchange: (id: string) => void; class?: string; }
  let { tabs, active, onchange, class: className = '' }: Props = $props();
  function keydown(event: KeyboardEvent, index: number): void {
    if (!tabs.length || !['ArrowRight', 'ArrowLeft', 'Home', 'End'].includes(event.key)) return;
    event.preventDefault();
    const next = event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : (index + (event.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length;
    const tab = tabs[next];
    if (!tab) return;
    onchange(tab.id);
    document.getElementById(`glass-tab-${tab.id}`)?.focus();
  }
</script>

<div class="glass-tabs {className}" role="tablist">
  {#each tabs as tab, i (tab.id)}
    <button
      id="glass-tab-{tab.id}"
      type="button"
      role="tab"
      aria-selected={active === tab.id}
      tabindex={active === tab.id ? 0 : -1}
      onclick={() => onchange(tab.id)}
      onkeydown={(event) => keydown(event, i)}
      class="glass-tabs__btn"
    >
      {tab.label}
    </button>
  {/each}
</div>