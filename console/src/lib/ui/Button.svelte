<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import type { Snippet } from 'svelte';
  type ButtonVariant = 'primary' | 'secondary' | 'danger' | 'ghost' | 'quiet';
  interface Props {
    variant?: ButtonVariant;
    size?: 'sm' | 'md' | 'lg';
    full?: boolean;
    loading?: boolean;
    disabled?: boolean;
    type?: 'button' | 'submit' | 'reset';
    children: Snippet;
    onclick?: (event: MouseEvent) => void;
    class?: string;
    style?: string;
    ariaLabel?: string;
    ariaPressed?: boolean;
    title?: string;
  }
  let {
    variant = 'primary',
    size = 'md',
    full = false,
    loading = false,
    disabled = false,
    type = 'button',
    children,
    onclick,
    class: className = '',
    style = '',
    ariaLabel,
    ariaPressed,
    title = '',
  }: Props = $props();

  const variantMap: Record<ButtonVariant, string> = {
    primary: 'primary',
    secondary: 'secondary',
    danger: 'danger',
    ghost: 'ghost',
    quiet: 'ghost',
  };
  const variantClass = $derived(`glass-button--${variantMap[variant]}`);
  const sizeClass = $derived(size === 'md' ? '' : `glass-button--${size}`);
  const fullClass = $derived(full ? 'glass-button--full' : '');
</script>

<button
  class="glass-button {variantClass} {sizeClass} {fullClass} {className}"
  {type}
  {onclick}
  disabled={disabled || loading}
  aria-busy={loading}
  aria-disabled={disabled || loading}
  aria-label={ariaLabel}
  aria-pressed={ariaPressed}
  title={title}
  style={style}
>
  {#if loading}
    <span class="glass-button__loader" aria-hidden="true"></span>
  {/if}
  {@render children()}
</button>