<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script lang="ts">
	import { onMount } from 'svelte';
	import { Button } from './index';
	import { ruruApi } from '../api';
	import { getBrowserPasskeyAssertion } from '../api';
	import {
		deriveUnwrappingKey,
		unwrapClientPrivateKey,
		deriveSharedSecret,
		decryptWithChaCha20Poly1305,
	} from '../api';

	interface Props {
		key: {
			id: string;
			client_id: string;
			device_id: string;
			mount: string;
			key_id: string;
			escrowed_at: string;
			rotation_due_at?: string;
			client_public_key: string;
		};
		onClose: () => void;
	}

	let { key, onClose }: Props = $props();

	let loading = $state(false);
	let error = $state('');
	let decryptedKey = $state<string | null>(null);
	let stepupId = $state('');
	let challenge = $state('');

	async function startStepUp(): Promise<void> {
		loading = true;
		error = '';
		try {
			const res = await ruruApi.stepUpBegin('bitlocker.key.reveal', {
				client_id: key.client_id,
				key_id: key.id,
				device_id: key.device_id,
				mount: key.mount,
			});
			stepupId = res.stepup_id;
			challenge = res.challenge;
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to start passkey verification';
			loading = false;
		}
	}

	async function verifyStepUp(): Promise<void> {
		if (!challenge) {
			await startStepUp();
			if (error) return;
		}

		try {
			const assertion = await getBrowserPasskeyAssertion(challenge);
			// Now reveal the key with the assertion
			const res = await ruruApi.revealBitlockerRecoveryKey(
				key.client_id,
				key.device_id,
				key.id,
				{
					stepup_id: stepupId,
					assertion: {
						credential_id: assertion.credential_id,
						authenticator_data: assertion.authenticator_data,
						client_data_json: assertion.client_data_json,
						signature: assertion.signature,
					},
				},
				'Audit: BitLocker recovery key revealed for device recovery'
			);

			// Fetch the wrapped Client private key for this tenant
			// In a full implementation, this would come from a dedicated API endpoint
			const wrappedClientPrivateKeyB64 = await fetchWrappedClientPrivateKey(key.client_id);
			if (!wrappedClientPrivateKeyB64) {
				throw new Error('Client private key not available. The tenant may not have a key pair configured.');
			}

			// Step 1: Use WebAuthn PRF to derive the unwrapping key
			const unwrappingKey = await deriveUnwrappingKey(assertion.credential_id, challenge);

			// Step 2: Unwrap your Company's private key
			const clientPrivateKey = await unwrapClientPrivateKey(wrappedClientPrivateKeyB64, unwrappingKey);

			// Step 3: Derive shared secret using X25519 ECDH with server's ephemeral public key
			if (!res.server_ephemeral_public_key) {
				throw new Error('Server ephemeral public key not provided in response');
			}
			const sharedSecretKey = await deriveSharedSecret(clientPrivateKey, res.server_ephemeral_public_key);

			// Step 4: Decrypt the recovery key with ChaCha20-Poly1305
			const plaintext = await decryptWithChaCha20Poly1305(sharedSecretKey, res.nonce, res.ciphertext);

			decryptedKey = plaintext;
			loading = false;
		} catch (e) {
			error = e instanceof Error ? e.message : 'Failed to verify passkey or decrypt key';
			loading = false;
		}
	}

	async function fetchWrappedClientPrivateKey(_clientId: string): Promise<string | null> {
		// Placeholder: In a full implementation, this would call an API endpoint
		// that returns the wrapped Client private key for the tenant.
		// For now, return null to indicate the key is not configured.
		// TODO: Implement GET /api/v1/clients/{clientId}/bitlocker/wrapped-key
		return null;
	}

	function copyToClipboard(): void {
		if (decryptedKey) {
			navigator.clipboard.writeText(decryptedKey);
		}
	}

	function formatDate(dateStr: string): string {
		const d = new Date(dateStr);
		return d.toLocaleString();
	}

	onMount(() => {
		void verifyStepUp();
	});
</script>

<div class="bitlocker-key-reveal">
	{#if loading}
		<div class="notice">Verifying passkey and decrypting recovery key...</div>
	{:else if error}
		<div class="notice notice-warn" role="alert">{error}</div>
		<Button variant="secondary" size="sm" onclick={verifyStepUp}>Retry</Button>
	{:else if decryptedKey}
		<div class="key-display">
			<h4>Recovery key for {key.mount}</h4>
			<p class="key-meta">Key ID: {key.key_id} | Escrowed: {formatDate(key.escrowed_at)}</p>
			<div class="key-value">
				<code>{decryptedKey}</code>
				<Button variant="secondary" size="sm" onclick={copyToClipboard}>
					Copy
				</Button>
			</div>
			<div class="notice notice-warn mt-16">
				<strong>Security reminder:</strong> This recovery key has been revealed and logged in the audit trail.
				Consider rotating the BitLocker key on the device after use.
			</div>
			<Button variant="primary" size="sm" onclick={onClose}>Done</Button>
		</div>
	{/if}
</div>

<style>
	.bitlocker-key-reveal {
		display: flex;
		flex-direction: column;
		gap: 16px;
	}

	.key-display {
		display: flex;
		flex-direction: column;
		gap: 12px;
	}

	.key-meta {
		color: var(--text-muted);
		font-size: 0.875rem;
	}

	.key-value {
		display: flex;
		gap: 8px;
		align-items: center;
		flex-wrap: wrap;
	}

	.key-value code {
		background: var(--bg-elevated);
		padding: 12px 16px;
		border-radius: 4px;
		font-family: monospace;
		font-size: 0.875rem;
		word-break: break-all;
		flex: 1;
		min-width: 0;
	}
</style>