<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import type { HTMLInputAttributes } from 'svelte/elements';
  import InfoTip from './InfoTip.svelte';
  interface Props {
    id: string;
    label: string;
    value?: string;
    type?: string;
    help?: string;
    tip?: string;
    required?: boolean;
    disabled?: boolean;
    readonly?: boolean;
    autocomplete?: HTMLInputAttributes['autocomplete'];
    oninput?: (event: Event) => void;
    maxlength?: number;
    minlength?: number;
    min?: number | string;
    max?: number | string;
    placeholder?: string;
    pattern?: string;
    error?: string;
    class?: string;
    style?: string;
    inputmode?: 'search' | 'none' | 'email' | 'text' | 'tel' | 'url' | 'numeric' | 'decimal' | null;
    'aria-describedby'?: string;
  }
  let {
    id,
    label,
    value = $bindable(''),
    type = 'text',
    help,
    tip,
    required = false,
    disabled = false,
    readonly = false,
    autocomplete,
    oninput,
    maxlength,
    minlength,
    min,
    max,
    placeholder,
    pattern,
    error,
    class: className = '',
    style = '',
    inputmode,
    'aria-describedby': ariaDescribedBy,
  }: Props = $props();
</script>

<div class="glass-field {className}">
  <span class="glass-field__label">
    <label for={id}>
      {label}
      {#if required}
        <span class="glass-field__label--required" aria-hidden="true">*</span>
      {/if}
    </label>
    {#if tip}
      <InfoTip text={tip} />
    {/if}
  </span>
  <input
    class="glass-input"
    {id}
    {type}
    bind:value
    {required}
    {disabled}
    {readonly}
    {autocomplete}
    {maxlength}
    {minlength}
    {min}
    {max}
    {placeholder}
    {pattern}
    {inputmode}
    aria-describedby={ariaDescribedBy ?? (help ? `${id}-help` : error ? `${id}-error` : undefined)}
    aria-invalid={!!error}
    {oninput}
    style={style}
  />
  {#if help}
    <span class="glass-field__help" id="{id}-help">{help}</span>
  {/if}
  {#if error}
    <span class="glass-field__error" id="{id}-error" role="alert">{error}</span>
  {/if}
</div>