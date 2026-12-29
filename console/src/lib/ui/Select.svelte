<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import InfoTip from './InfoTip.svelte';
  interface Option { value: string; label: string; }
  interface Props {
    id: string;
    label: string;
    options: Option[];
    value?: string;
    help?: string;
    tip?: string;
    disabled?: boolean;
    onchange?: (event: Event) => void;
    required?: boolean;
    error?: string;
    class?: string;
  }
  let {
    id,
    label,
    options,
    value = $bindable(''),
    help,
    tip,
    disabled = false,
    onchange,
    required = false,
    error,
    class: className = '',
  }: Props = $props();
</script>

<div class="glass-field {className}">
  <span class="glass-field__label">
    <label for={id}>{label}{#if required} <span class="glass-field__label--required" aria-hidden="true">*</span>{/if}</label>
    {#if tip}<InfoTip text={tip} />{/if}
  </span>
  <select
    class="glass-select"
    {id}
    bind:value
    {disabled}
    {required}
    {onchange}
    aria-describedby={help ? `${id}-help` : error ? `${id}-error` : undefined}
    aria-invalid={!!error}
  >
    {#each options as option (option.value)}
      <option value={option.value}>{option.label}</option>
    {/each}
  </select>
  {#if help}<span class="glass-field__help" id="{id}-help">{help}</span>{/if}
  {#if error}<span class="glass-field__error" id="{id}-error" role="alert">{error}</span>{/if}
</div>