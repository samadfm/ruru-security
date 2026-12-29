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
    autocomplete?: HTMLInputAttributes['autocomplete'];
    oninput?: (event: Event) => void;
    maxlength?: number;
    minlength?: number;
    min?: number | string;
    max?: number | string;
    placeholder?: string;
    pattern?: string;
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
    autocomplete,
    oninput,
    maxlength,
    minlength,
    min,
    max,
    placeholder,
    pattern,
  }: Props = $props();
</script>
<div class="ui-field"><span class="ui-field__label"><label for={id}>{label}{#if required} <span aria-hidden="true">*</span>{/if}</label>{#if tip}<InfoTip text={tip} />{/if}</span>
  <input class="ui-input" {id} {type} bind:value {required} {disabled} {autocomplete} {maxlength} {minlength} {min} {max} {placeholder} {pattern} aria-describedby={help ? `${id}-help` : undefined} {oninput} />
  {#if help}<span class="ui-field__help" id="{id}-help">{help}</span>{/if}
</div>

