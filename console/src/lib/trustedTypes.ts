// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Trusted Types documentation and static-only policy registration (B-006).
 *
 * The console CSP enforces `require-trusted-types-for 'script'` with
 * `trusted-types svelte-trusted-html ruru`:
 * - Svelte 5 uses `svelte-trusted-html` solely for compile-time static HTML
 *   component templates (raw `{@html}` is banned by ESLint `svelte/no-at-html-tags`).
 * - The `ruru` policy below accepts only explicitly allowlisted static strings
 *   (no dynamic HTML interpolation is ever permitted).
 */

interface TrustedTypePolicyFactoryLike {
  createPolicy(
    name: string,
    rules: {
      createHTML?: (input: string) => string;
    }
  ): unknown;
}

const ALLOWED_STATIC_HTML: ReadonlySet<string> = new Set<string>(['']);

export function initTrustedTypesPolicy(): void {
  const tt = (globalThis as { trustedTypes?: TrustedTypePolicyFactoryLike }).trustedTypes;
  if (!tt || typeof tt.createPolicy !== 'function') {
    return;
  }
  try {
    tt.createPolicy('ruru', {
      createHTML(input: string): string {
        if (!ALLOWED_STATIC_HTML.has(input)) {
          throw new TypeError('ruru Trusted Types policy permits only allowlisted static strings');
        }
        return input;
      },
    });
  } catch {
    // Policy already registered in hot-reload/test contexts.
  }
}
