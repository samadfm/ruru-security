<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { Button, Modal, Tabs, Badge } from '../lib/ui';
  import {
    generatePassword,
    generateRandomPassphrase,
    passwordStrengthLabel,
  } from '../lib/vault/generator';
  import { passwordStrength } from '../lib/vault/health';
  import { copySecretWithAutoClear } from '../lib/vault/clipboard';

  interface Props {
    readonly open: boolean;
    readonly onclose: () => void;
    readonly onuse?: (value: string) => void;
  }

  let { open, onclose, onuse }: Props = $props();

  let mode = $state<'password' | 'passphrase'>('password');
  let length = $state(20);
  let uppercase = $state(true);
  let lowercase = $state(true);
  let digits = $state(true);
  let symbols = $state(true);
  let excludeAmbiguous = $state(false);

  let wordCount = $state(5);
  let separator = $state('-');

  let generated = $state('');
  let errorMsg = $state('');
  let copiedMsg = $state('');

  const strengthScore = $derived(passwordStrength(generated));
  const strengthText = $derived(passwordStrengthLabel(strengthScore));

  function regenerate(): void {
    errorMsg = '';
    copiedMsg = '';
    try {
      if (mode === 'password') {
        generated = generatePassword({
          length,
          uppercase,
          lowercase,
          digits,
          symbols,
          excludeAmbiguous,
        });
      } else {
        generated = generateRandomPassphrase(wordCount, separator);
      }
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Unable to generate password.';
      generated = '';
    }
  }

  $effect(() => {
    if (open) {
      regenerate();
    }
  });

  async function handleCopy(): Promise<void> {
    if (!generated) return;
    const ok = await copySecretWithAutoClear(generated, 30_000, () => {
      copiedMsg = 'Clipboard cleared.';
    });
    copiedMsg = ok ? 'Copied. Clipboard clears in 30 seconds.' : 'Clipboard access is unavailable.';
  }

  function handleUse(): void {
    if (!generated || !onuse) return;
    onuse(generated);
    onclose();
  }
</script>

<Modal {open} title="Password generator" {onclose}>
  <div class="gen-stack">
    <Tabs
      tabs={[
        { id: 'password', label: 'Random password' },
        { id: 'passphrase', label: 'Passphrase' },
      ]}
      active={mode}
      onchange={(id) => {
        mode = id as 'password' | 'passphrase';
        regenerate();
      }}
    />

    {#if errorMsg}
      <div class="glass-notice glass-notice--warning" role="alert">{errorMsg}</div>
    {/if}

    <div class="gen-output-box glass-surface-dense">
      <output class="gen-value" aria-label="Generated password">{generated || 'Select at least one character set'}</output>
      <div class="gen-strength-row">
        <div class="gen-bars" aria-label="Password strength: {strengthText}">
          {#each [1, 2, 3, 4] as bar (bar)}
            <span
              class="gen-bar"
              class:gen-bar--weak={strengthScore <= 1 && bar <= Math.max(1, strengthScore)}
              class:gen-bar--fair={strengthScore === 2 && bar <= 2}
              class:gen-bar--strong={strengthScore >= 3 && bar <= strengthScore}
            ></span>
          {/each}
        </div>
        <Badge tone={strengthScore <= 1 ? 'danger' : strengthScore === 2 ? 'warning' : 'good'}>
          {strengthText}
        </Badge>
      </div>
    </div>

    {#if copiedMsg}
      <div class="glass-notice glass-notice--success" role="status">{copiedMsg}</div>
    {/if}

    {#if mode === 'password'}
      <div class="gen-field">
        <label for="vault-gen-length" class="gen-label">Length: {length} characters</label>
        <input
          id="vault-gen-length"
          type="range"
          min="8"
          max="64"
          bind:value={length}
          oninput={regenerate}
          class="gen-range"
        />
      </div>

      <div class="gen-options">
        <label class="gen-check">
          <input type="checkbox" bind:checked={uppercase} onchange={regenerate} />
          <span>Uppercase (A to Z)</span>
        </label>
        <label class="gen-check">
          <input type="checkbox" bind:checked={lowercase} onchange={regenerate} />
          <span>Lowercase (a to z)</span>
        </label>
        <label class="gen-check">
          <input type="checkbox" bind:checked={digits} onchange={regenerate} />
          <span>Digits (0 to 9)</span>
        </label>
        <label class="gen-check">
          <input type="checkbox" bind:checked={symbols} onchange={regenerate} />
          <span>Symbols (!@#$%...)</span>
        </label>
        <label class="gen-check">
          <input type="checkbox" bind:checked={excludeAmbiguous} onchange={regenerate} />
          <span>Exclude similar characters (0, O, o, 1, l, I)</span>
        </label>
      </div>
    {:else}
      <div class="gen-field">
        <label for="vault-gen-words" class="gen-label">Words: {wordCount}</label>
        <input
          id="vault-gen-words"
          type="range"
          min="3"
          max="10"
          bind:value={wordCount}
          oninput={regenerate}
          class="gen-range"
        />
      </div>
      <div class="gen-field">
        <label for="vault-gen-sep" class="gen-label">Word separator</label>
        <select id="vault-gen-sep" class="gen-select" bind:value={separator} onchange={regenerate}>
          <option value="-">Hyphen (-)</option>
          <option value=".">Dot (.)</option>
          <option value="_">Underscore (_)</option>
          <option value=" ">Space</option>
        </select>
      </div>
    {/if}

    <div class="glass-action-row" style="justify-content: flex-end; gap: var(--glass-space-2);">
      <Button variant="secondary" onclick={regenerate}>Regenerate</Button>
      <Button variant="secondary" onclick={handleCopy} disabled={!generated}>Copy</Button>
      {#if onuse}
        <Button onclick={handleUse} disabled={!generated}>Use password</Button>
      {:else}
        <Button onclick={onclose}>Done</Button>
      {/if}
    </div>
  </div>
</Modal>

<style>
  .gen-stack {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-4);
  }
  .gen-output-box {
    padding: var(--glass-space-4);
    border-radius: var(--glass-radius-md);
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-3);
  }
  .gen-value {
    font-family: var(--glass-font-mono);
    font-size: var(--glass-type-md);
    word-break: break-all;
    color: var(--glass-text-primary);
  }
  .gen-strength-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--glass-space-3);
  }
  .gen-bars {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: var(--glass-space-1);
    flex: 1;
  }
  .gen-bar {
    height: 6px;
    border-radius: var(--glass-radius-pill);
    background: var(--glass-surface-fill);
  }
  .gen-bar--weak {
    background: var(--glass-danger);
  }
  .gen-bar--fair {
    background: var(--glass-warning);
  }
  .gen-bar--strong {
    background: var(--glass-success);
  }
  .gen-field {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-2);
  }
  .gen-label {
    font-size: var(--glass-type-sm);
    font-weight: var(--glass-weight-medium);
    color: var(--glass-text-primary);
  }
  .gen-range {
    width: 100%;
    accent-color: var(--glass-accent);
  }
  .gen-select {
    padding: var(--glass-space-2) var(--glass-space-3);
    border-radius: var(--glass-radius-sm);
    background: var(--glass-surface-fill);
    color: var(--glass-text-primary);
    border: 1px solid var(--glass-border-subtle);
    font-size: var(--glass-type-sm);
  }
  .gen-options {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: var(--glass-space-2);
  }
  .gen-check {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
    font-size: var(--glass-type-sm);
    color: var(--glass-text-primary);
    cursor: pointer;
  }
</style>
