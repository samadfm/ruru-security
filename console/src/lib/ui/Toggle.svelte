<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  interface Props {
    id: string;
    label: string;
    checked?: boolean;
    disabled?: boolean;
    help?: string;
    class?: string;
    style?: string;
    onchange?: (checked: boolean) => void;
  }
  let { id, label, checked = $bindable(false), disabled = false, help, class: className = '', style = '', onchange }: Props = $props();
</script>

<label class="glass-toggle {className}" for={id} style={style}>
  <input
    {id}
    type="checkbox"
    bind:checked
    {disabled}
    aria-describedby={help ? `${id}-help` : undefined}
    onchange={() => onchange?.(checked)}
  />
  <span class="glass-toggle__track" aria-hidden="true"></span>
  <span class="glass-toggle__state" aria-hidden="true">{checked ? 'On' : 'Off'}</span>
  <span class="glass-toggle__label">{label}</span>
</label>
{#if help}
  <span class="glass-field__help" id="{id}-help">{help}</span>
{/if}

<style>
  .glass-toggle {
    display: inline-flex;
    align-items: center;
    gap: var(--glass-space-3);
    cursor: pointer;
    color: var(--glass-text-primary);
  }
  .glass-toggle input {
    position: absolute;
    opacity: 0;
    width: 0;
    height: 0;
  }
  .glass-toggle__track {
    position: relative;
    width: 48px;
    height: 28px;
    background: var(--glass-surface-fill);
    backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    -webkit-backdrop-filter: blur(var(--glass-blur)) saturate(var(--glass-saturate));
    border: 1px solid transparent;
    background-image: var(--glass-border);
    background-origin: border-box;
    border-radius: var(--glass-radius-full);
    box-shadow: var(--glass-highlight), var(--glass-shadow-sm);
    transition: background var(--glass-transition-base) var(--glass-easing), box-shadow var(--glass-transition-base) var(--glass-easing);
  }
  .glass-toggle__track::after {
    content: "";
    position: absolute;
    top: 2px;
    left: 2px;
    width: 22px;
    height: 22px;
    background: var(--glass-text-inverse);
    border-radius: 50%;
    box-shadow: var(--glass-shadow-sm);
    transition: transform var(--glass-transition-base) var(--glass-easing), background var(--glass-transition-base) var(--glass-easing);
  }
  .glass-toggle input:checked + .glass-toggle__track {
    background: linear-gradient(135deg, var(--glass-btn-primary-from), var(--glass-btn-primary-to));
    background-image: none;
    box-shadow: var(--glass-highlight), var(--glass-shadow-md), var(--glass-btn-primary-hover-glow);
  }
  .glass-toggle input:checked + .glass-toggle__track::after {
    transform: translateX(20px);
  }
  .glass-toggle input:focus-visible + .glass-toggle__track {
    box-shadow: var(--glass-highlight), var(--glass-shadow-md), var(--glass-focus-ring);
  }
  .glass-toggle input:disabled + .glass-toggle__track {
    opacity: var(--glass-disabled-opacity);
    cursor: not-allowed;
  }
  .glass-toggle__state {
    font-size: var(--glass-type-xs);
    font-weight: var(--glass-weight-semibold);
    color: var(--glass-text-secondary);
    min-width: 24px;
  }
  .glass-toggle__label {
    font-size: var(--glass-type-base);
    font-weight: var(--glass-weight-medium);
  }
  .glass-field__help {
    font-size: var(--glass-type-xs);
    color: var(--glass-text-muted);
  }
</style>