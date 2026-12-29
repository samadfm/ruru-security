<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import InfoTip from './InfoTip.svelte';
  interface Props {
    id: string;
    value: string;
    placeholder?: string;
    rows?: number;
    maxlength?: number;
    minlength?: number;
    disabled?: boolean;
    readonly?: boolean;
    required?: boolean;
    label?: string;
    help?: string;
    tip?: string;
    error?: string;
    ariaDescribedBy?: string;
    oninput?: (e: Event) => void;
    onblur?: (e: FocusEvent) => void;
    class?: string;
  }
  let {
    id,
    value = $bindable(),
    placeholder = '',
    rows = 4,
    maxlength,
    minlength,
    disabled = false,
    readonly = false,
    required = false,
    label,
    help,
    tip,
    error,
    ariaDescribedBy,
    oninput,
    onblur,
    class: className = '',
  }: Props = $props();

</script>

<div class="glass-field {className}">
  {#if label}
    <span class="glass-field__label">
      <label for={id}>{label}{#if required} <span class="glass-field__label--required" aria-hidden="true">*</span>{/if}</label>
      {#if tip}<InfoTip text={tip} />{/if}
    </span>
  {/if}
  <textarea
    class="glass-textarea"
    {id}
    bind:value
    {placeholder}
    {rows}
    {maxlength}
    {minlength}
    {disabled}
    {readonly}
    {required}
    aria-describedby={[help ? `${id}-help` : '', error ? `${id}-error` : '', ariaDescribedBy].filter(Boolean).join(' ') || undefined}
    aria-invalid={!!error}
    {oninput}
    {onblur}
  ></textarea>
  {#if help}<span class="glass-field__help" id="{id}-help">{help}</span>{/if}
  {#if error}<span class="glass-field__error" id="{id}-error" role="alert">{error}</span>{/if}
</div>