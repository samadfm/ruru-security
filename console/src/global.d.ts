// SPDX-License-Identifier: AGPL-3.0-only
// TypeScript declarations for Svelte components
declare module '*.svelte' {
  import type { ComponentProps, SvelteComponent } from 'svelte';
  const component: SvelteComponent<ComponentProps<Record<string, unknown>>>;
  export default component;
}