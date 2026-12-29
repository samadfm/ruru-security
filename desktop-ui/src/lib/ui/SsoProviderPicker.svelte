<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import type { SSOPreset } from '../sso-presets';
  import { SSO_PRESETS } from '../sso-presets';

  interface Props {
    value: string;
    onselect?: (id: string) => void;
    disabled?: boolean;
  }

  let { value = $bindable(), onselect, disabled = false }: Props = $props();

  function handleSelect(preset: SSOPreset) {
    if (disabled) return;
    value = preset.id;
    onselect?.(preset.id);
  }
</script>

<div class="sso-provider-picker" role="group" aria-label="Identity provider">
  {#each SSO_PRESETS as preset (preset.id)}
    <button
      type="button"
      class="sso-card {value === preset.id ? 'selected' : ''} {disabled ? 'disabled' : ''}"
      aria-pressed={value === preset.id}
      aria-disabled={disabled}
      disabled={disabled}
      onclick={() => handleSelect(preset)}
    >
      <h3 class="sso-card__name">{preset.label}</h3>
      <p class="sso-card__desc">{preset.hint}</p>
      <ol class="sso-card__steps">
        {#each preset.steps as step (step)}
          <li>{step}</li>
        {/each}
      </ol>
    </button>
  {/each}
</div>

<style>
  .sso-provider-picker {
    display: grid;
    grid-template-columns: 1fr;
    gap: var(--ui-space-4, 16px);
  }
  @media (min-width: 720px) {
    .sso-provider-picker {
      grid-template-columns: repeat(2, 1fr);
    }
  }
  .sso-card {
    display: flex;
    flex-direction: column;
    padding: var(--ui-space-4, 16px);
    border: 2px solid var(--ui-neutral-200, #d9dde3);
    border-radius: var(--ui-radius-md, 12px);
    background: var(--ui-neutral-0, #ffffff);
    text-align: left;
    cursor: pointer;
    transition: border-color 160ms ease, box-shadow 160ms ease;
  }
  .sso-card:hover {
    border-color: var(--ui-neutral-300, #b8c0ca);
  }
  .sso-card:focus-visible {
    outline: none;
    border-color: var(--ui-accent, #1d6f7a);
    box-shadow: var(--ui-focus, 0 0 0 3px rgb(29 111 122 / 38%));
  }
  .sso-card.disabled {
    opacity: 0.6;
    cursor: not-allowed;
    pointer-events: none;
  }
  .sso-card.selected {
    border-color: var(--ui-accent, #1d6f7a);
    box-shadow: 0 0 0 2px var(--ui-accent, #1d6f7a);
  }
  @media (prefers-color-scheme: dark) {
    .sso-card {
      border-color: var(--ui-neutral-200, #3a4654);
      background: var(--ui-neutral-50, #1d242d);
    }
    .sso-card:hover {
      border-color: var(--ui-neutral-300, #566476);
    }
    .sso-card.selected {
      border-color: var(--ui-accent, #72c7d1);
      box-shadow: 0 0 0 2px var(--ui-accent, #72c7d1);
    }
  }
  :root[data-theme='dark'] .sso-card {
    border-color: var(--ui-neutral-200, #3a4654);
    background: var(--ui-neutral-50, #1d242d);
  }
  :root[data-theme='dark'] .sso-card:hover {
    border-color: var(--ui-neutral-300, #566476);
  }
  :root[data-theme='dark'] .sso-card.selected {
    border-color: var(--ui-accent, #72c7d1);
    box-shadow: 0 0 0 2px var(--ui-accent, #72c7d1);
  }
  .sso-card__name {
    margin: 0 0 var(--ui-space-2, 8px);
    font-size: var(--ui-type-16, 16px);
    font-weight: 600;
    color: var(--ui-neutral-900, #17202c);
  }
  .sso-card__desc {
    margin: 0 0 var(--ui-space-3, 12px);
    font-size: var(--ui-type-14, 14px);
    color: var(--ui-neutral-700, #394352);
    line-height: 1.4;
  }
  .sso-card__steps {
    margin: 0;
    padding-left: var(--ui-space-5, 20px);
    font-size: var(--ui-type-14, 14px);
    color: var(--ui-neutral-700, #394352);
    line-height: 1.6;
  }
  .sso-card__steps li {
    margin-bottom: var(--ui-space-2, 8px);
  }
  .sso-card__steps li:last-child {
    margin-bottom: 0;
  }
  @media (prefers-color-scheme: dark) {
    .sso-card__name {
      color: var(--ui-neutral-900, #f5f7fa);
    }
    .sso-card__desc,
    .sso-card__steps {
      color: var(--ui-neutral-700, #d1d8e0);
    }
  }
  :root[data-theme='dark'] .sso-card__name {
    color: var(--ui-neutral-900, #f5f7fa);
  }
  :root[data-theme='dark'] .sso-card__desc,
  :root[data-theme='dark'] .sso-card__steps {
    color: var(--ui-neutral-700, #d1d8e0);
  }
</style>
