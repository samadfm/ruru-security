<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  interface Option { value: string; label: string; }
  interface Props { id: string; label: string; options: Option[]; value?: string; help?: string; disabled?: boolean; onchange?: (event: Event) => void; }
  let { id, label, options, value = $bindable(''), help, disabled = false, onchange }: Props = $props();
</script>
<label class="ui-field" for={id}><span class="ui-field__label">{label}</span><select class="ui-select" {id} bind:value {disabled} {onchange} aria-describedby={help ? `${id}-help` : undefined}>
  {#each options as option (option.value)}<option value={option.value}>{option.label}</option>{/each}
</select>{#if help}<span class="ui-field__help" id="{id}-help">{help}</span>{/if}</label>
