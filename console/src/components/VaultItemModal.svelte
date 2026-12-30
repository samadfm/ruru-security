<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
  import { Button, Modal, Input, Textarea, Badge } from '../lib/ui';
  import type { DecryptedVaultItem, VaultItemKind, VaultItemPayload } from '../lib/vault/crypto';
  import { passwordStrength } from '../lib/vault/health';
  import { passwordStrengthLabel } from '../lib/vault/generator';

  interface Props {
    readonly open: boolean;
    readonly mode: 'add' | 'edit';
    readonly initialItem?: DecryptedVaultItem | null;
    readonly existingFolders: readonly string[];
    readonly saving?: boolean;
    readonly onclose: () => void;
    readonly onsave: (type: VaultItemKind, payload: VaultItemPayload) => Promise<void>;
    readonly onOpenGenerator: (callback: (pw: string) => void) => void;
  }

  let {
    open,
    mode,
    initialItem = null,
    existingFolders,
    saving = false,
    onclose,
    onsave,
    onOpenGenerator,
  }: Props = $props();

  let itemType = $state<VaultItemKind>('password');
  let name = $state('');
  let folder = $state('');
  let favourite = $state(false);
  let notes = $state('');

  // Login fields
  let username = $state('');
  let password = $state('');
  let showPassword = $state(false);
  let website = $state('');
  let totpSecret = $state('');

  // Card fields
  let cardholderName = $state('');
  let cardNumber = $state('');
  let cardExpiry = $state('');
  let cardCvv = $state('');
  let cardBrand = $state('');

  // Identity fields
  let fullName = $state('');
  let email = $state('');
  let phone = $state('');
  let address = $state('');
  let company = $state('');

  let formError = $state('');

  const pwScore = $derived(passwordStrength(password));
  const pwLabel = $derived(passwordStrengthLabel(pwScore));

  $effect(() => {
    if (!open) return;
    formError = '';
    showPassword = false;
    if (mode === 'edit' && initialItem) {
      itemType = initialItem.type;
      name = initialItem.payload.name ?? '';
      folder = initialItem.payload.folder ?? '';
      favourite = initialItem.payload.favourite === true;
      notes = initialItem.payload.notes ?? '';
      username = initialItem.payload.username ?? '';
      password = initialItem.payload.password ?? '';
      website = initialItem.payload.url ?? '';
      totpSecret = initialItem.payload.totp_secret ?? '';
      cardholderName = initialItem.payload.card?.cardholder_name ?? '';
      cardNumber = initialItem.payload.card?.number ?? '';
      cardExpiry = initialItem.payload.card?.expiry ?? '';
      cardCvv = initialItem.payload.card?.cvv ?? '';
      cardBrand = initialItem.payload.card?.brand ?? '';
      fullName = initialItem.payload.identity?.full_name ?? '';
      email = initialItem.payload.identity?.email ?? '';
      phone = initialItem.payload.identity?.phone ?? '';
      address = initialItem.payload.identity?.address ?? '';
      company = initialItem.payload.identity?.company ?? '';
    } else {
      itemType = 'password';
      name = '';
      folder = '';
      favourite = false;
      notes = '';
      username = '';
      password = '';
      website = '';
      totpSecret = '';
      cardholderName = '';
      cardNumber = '';
      cardExpiry = '';
      cardCvv = '';
      cardBrand = '';
      fullName = '';
      email = '';
      phone = '';
      address = '';
      company = '';
    }
  });

  async function handleSubmit(e: SubmitEvent): Promise<void> {
    e.preventDefault();
    formError = '';
    const cleanName = name.trim();
    if (!cleanName) {
      formError = 'Enter a name for this item.';
      return;
    }

    const cleanFolder = folder.trim();
    const cleanNotes = notes.trim();
    let payload: VaultItemPayload;

    if (itemType === 'password') {
      payload = {
        name: cleanName,
        ...(cleanFolder ? { folder: cleanFolder } : {}),
        ...(favourite ? { favourite: true } : {}),
        username: username.trim(),
        password,
        url: website.trim(),
        totp_secret: totpSecret.trim(),
        notes: cleanNotes,
      };
    } else if (itemType === 'note') {
      payload = {
        name: cleanName,
        ...(cleanFolder ? { folder: cleanFolder } : {}),
        ...(favourite ? { favourite: true } : {}),
        notes: cleanNotes,
      };
    } else if (itemType === 'card') {
      payload = {
        name: cleanName,
        ...(cleanFolder ? { folder: cleanFolder } : {}),
        ...(favourite ? { favourite: true } : {}),
        notes: cleanNotes,
        card: {
          cardholder_name: cardholderName.trim(),
          number: cardNumber.trim(),
          expiry: cardExpiry.trim(),
          cvv: cardCvv.trim(),
          brand: cardBrand.trim(),
        },
      };
    } else {
      payload = {
        name: cleanName,
        ...(cleanFolder ? { folder: cleanFolder } : {}),
        ...(favourite ? { favourite: true } : {}),
        notes: cleanNotes,
        identity: {
          full_name: fullName.trim(),
          email: email.trim(),
          phone: phone.trim(),
          address: address.trim(),
          company: company.trim(),
        },
      };
    }

    try {
      await onsave(itemType, payload);
    } catch (err) {
      formError = err instanceof Error ? err.message : 'Unable to save vault item.';
    }
  }
</script>

<Modal {open} title={mode === 'add' ? 'Add vault item' : 'Edit vault item'} {onclose}>
  <form class="item-form" onsubmit={handleSubmit}>
    {#if formError}
      <div class="glass-notice glass-notice--warning" role="alert">{formError}</div>
    {/if}

    <div class="item-field">
      <label for="vault-item-type" class="item-label">Item type</label>
      <select
        id="vault-item-type"
        class="item-select"
        bind:value={itemType}
        disabled={mode === 'edit'}
      >
        <option value="password">Login</option>
        <option value="note">Secure note</option>
        <option value="card">Card</option>
        <option value="identity">Identity</option>
      </select>
    </div>

    <Input id="vault-item-name" label="Name" bind:value={name} placeholder="e.g. Work email or Company card" required />

    <div class="item-row">
      <div class="item-field" style="flex: 1;">
        <label for="vault-item-folder" class="item-label">Folder (optional)</label>
        <input
          id="vault-item-folder"
          class="item-input"
          list="vault-folder-suggestions"
          bind:value={folder}
          placeholder="e.g. Finance, Hosting"
        />
        <datalist id="vault-folder-suggestions">
          {#each existingFolders as f (f)}
            <option value={f}></option>
          {/each}
        </datalist>
      </div>
      <label class="item-fav">
        <input type="checkbox" bind:checked={favourite} />
        <span>Favourite</span>
      </label>
    </div>

    {#if itemType === 'password'}
      <Input id="vault-item-username" label="Username or email" bind:value={username} placeholder="name@example.com" />

      <div class="item-field">
        <div class="item-pw-header">
          <label for="vault-item-password" class="item-label">Password</label>
          {#if password}
            <Badge tone={pwScore <= 1 ? 'danger' : pwScore === 2 ? 'warning' : 'good'}>{pwLabel}</Badge>
          {/if}
        </div>
        <div class="item-pw-row">
          <input
            id="vault-item-password"
            class="item-input"
            type={showPassword ? 'text' : 'password'}
            bind:value={password}
            autocomplete="new-password"
          />
          <Button variant="secondary" onclick={() => { showPassword = !showPassword; }}>
            {showPassword ? 'Hide' : 'Show'}
          </Button>
          <Button
            variant="secondary"
            onclick={() => onOpenGenerator((pw) => { password = pw; showPassword = true; })}
          >
            Generate
          </Button>
        </div>
      </div>

      <Input id="vault-item-url" label="Website" bind:value={website} placeholder="https://example.com" />
      <Input id="vault-item-totp" label="Authenticator secret (TOTP base32, optional)" bind:value={totpSecret} placeholder="JBSWY3DPEHPK3PXP" />
    {:else if itemType === 'card'}
      <Input id="vault-card-holder" label="Cardholder name" bind:value={cardholderName} />
      <Input id="vault-card-number" label="Card number" bind:value={cardNumber} />
      <div class="item-row">
        <div style="flex: 1;">
          <Input id="vault-card-expiry" label="Expiry (MM/YY)" bind:value={cardExpiry} placeholder="08/29" />
        </div>
        <div style="flex: 1;">
          <Input id="vault-card-cvv" label="Security code" bind:value={cardCvv} type="password" />
        </div>
      </div>
      <Input id="vault-card-brand" label="Card brand (optional)" bind:value={cardBrand} placeholder="Visa, Mastercard" />
    {:else if itemType === 'identity'}
      <Input id="vault-id-fullname" label="Full name" bind:value={fullName} />
      <Input id="vault-id-email" label="Email" bind:value={email} type="email" />
      <Input id="vault-id-phone" label="Phone" bind:value={phone} />
      <Input id="vault-id-company" label="Company (optional)" bind:value={company} />
      <Textarea id="vault-id-address" label="Address" bind:value={address} rows={2} />
    {/if}

    <Textarea id="vault-item-notes" label="Notes" bind:value={notes} rows={itemType === 'note' ? 6 : 3} />

    <div class="glass-action-row" style="justify-content: flex-end; gap: var(--glass-space-2);">
      <Button variant="secondary" onclick={onclose} disabled={saving}>Cancel</Button>
      <Button type="submit" disabled={saving}>{saving ? 'Saving...' : mode === 'add' ? 'Save item' : 'Update item'}</Button>
    </div>
  </form>
</Modal>

<style>
  .item-form {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-3);
  }
  .item-field {
    display: flex;
    flex-direction: column;
    gap: var(--glass-space-1);
  }
  .item-label {
    font-size: var(--glass-type-sm);
    font-weight: var(--glass-weight-medium);
    color: var(--glass-text-primary);
  }
  .item-input,
  .item-select {
    width: 100%;
    padding: var(--glass-space-2) var(--glass-space-3);
    border-radius: var(--glass-radius-sm);
    background: var(--glass-surface-fill);
    color: var(--glass-text-primary);
    border: 1px solid var(--glass-border-subtle);
    font-size: var(--glass-type-sm);
  }
  .item-row {
    display: flex;
    gap: var(--glass-space-3);
    align-items: flex-end;
    flex-wrap: wrap;
  }
  .item-fav {
    display: flex;
    align-items: center;
    gap: var(--glass-space-2);
    padding-bottom: var(--glass-space-2);
    font-size: var(--glass-type-sm);
    color: var(--glass-text-primary);
    cursor: pointer;
  }
  .item-pw-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  .item-pw-row {
    display: flex;
    gap: var(--glass-space-2);
    align-items: center;
  }
</style>
