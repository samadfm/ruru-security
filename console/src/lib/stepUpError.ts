// SPDX-License-Identifier: AGPL-3.0-only

// Maps a failed passkey step up error to plain English. The raw server code
// (for example step_up_verification_failed) must never reach the user; every
// other message passes through unchanged.
export function stepUpErrorMessage(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error ?? '');
  if (message === 'step_up_verification_failed') {
    return 'Passkey check failed. Choose your sign in passkey, not the remote actions one, and try again.';
  }
  return message;
}
