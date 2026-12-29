<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  interface Props {
    id?: string;
    text: string;
    label?: string;
  }
  let { id: givenId, text, label = 'More information' }: Props = $props();
  const fallbackId = `infotip-${Math.random().toString(36).slice(2, 10)}`;
  const id = $derived(givenId ?? fallbackId);
  let open = $state(false);
</script>

<span class="ui-infotip">
  <button
    type="button"
    class="ui-infotip__btn"
    aria-label={label}
    aria-describedby={id}
    aria-expanded={open}
    onmouseenter={() => {
      open = true;
    }}
    onmouseleave={() => {
      open = false;
    }}
    onfocus={() => {
      open = true;
    }}
    onblur={() => {
      open = false;
    }}
    onclick={() => {
      open = !open;
    }}
  >
    i
  </button>
  <span {id} role="tooltip" class="ui-infotip__tip" class:ui-infotip__tip--open={open}>
    {text}
  </span>
</span>

<style>
  .ui-infotip {
    position: relative;
    display: inline-flex;
    align-items: center;
    margin-left: 6px;
    vertical-align: middle;
  }
  .ui-infotip__btn {
    width: 18px;
    height: 18px;
    border-radius: 999px;
    border: 1px solid var(--ui-neutral-300);
    background: var(--ui-neutral-100);
    color: var(--ui-neutral-700);
    font-size: 11px;
    font-weight: 700;
    line-height: 1;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    padding: 0;
  }
  .ui-infotip__btn:focus-visible {
    outline: none;
    box-shadow: var(--ui-focus);
  }
  .ui-infotip__tip {
    position: absolute;
    left: 50%;
    bottom: calc(100% + 8px);
    transform: translateX(-50%);
    width: 240px;
    padding: 8px 10px;
    border-radius: var(--ui-radius-sm);
    background: var(--ui-neutral-900);
    color: var(--ui-neutral-0);
    font-size: var(--ui-type-12);
    font-weight: 400;
    line-height: 1.45;
    box-shadow: var(--ui-shadow-md);
    pointer-events: none;
    opacity: 0;
    visibility: hidden;
    transition: opacity 150ms ease;
    z-index: 60;
  }
  .ui-infotip__tip--open {
    opacity: 1;
    visibility: visible;
  }
</style>
