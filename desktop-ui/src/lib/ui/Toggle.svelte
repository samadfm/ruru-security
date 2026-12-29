<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  interface Props { id: string; label: string; checked?: boolean; disabled?: boolean; }
  let { id, label, checked = $bindable(false), disabled = false }: Props = $props();
</script>
<label class="ui-toggle" for={id}><input {id} type="checkbox" bind:checked {disabled} /><span>{label}</span></label>
