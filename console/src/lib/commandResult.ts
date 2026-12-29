// SPDX-License-Identifier: AGPL-3.0-only

// Plain English for what a computer reported about a signed command. A refused
// command is not a cancelled one: the computer looked at it and said no.
export function commandStatusLabel(status: string): string {
  switch (status) {
    case 'executed': return 'Done';
    case 'refused': return 'Refused by the computer';
    case 'failed': return 'Failed';
    case 'timeout': return 'Timed out';
    case 'cancelled': return 'Cancelled by an admin';
    case 'expired': return 'Expired before it ran';
    default: return status;
  }
}

// Turns the raw refusal text from the agent into a sentence an admin can act on.
export function commandRefusalHint(detail: string | undefined): string {
  const text = (detail ?? '').toLowerCase();
  if (text.includes('no pinned root')) {
    return 'This computer does not hold your owner passkey yet, so it refuses signed actions. Press Approve owner key on this device page and confirm with your passkey. The computer takes the key by itself within a minute.';
  }
  if (text.includes('is not a pinned root authenticator')) {
    return 'This command is not signed by your owner passkey.';
  }
  if (text.includes('feature required')) {
    return 'This feature is switched off for this Client. Turn it on in the Client Features tab.';
  }
  if (text.includes('already executed')) {
    return 'This command has already run on this computer. It cannot be run again.';
  }
  if (text.includes('not in command targets')) {
    return 'This command was not sent to this computer.';
  }
  if (text.includes('does not match agent enrollment')) {
    return 'This command is for a different computer or Client.';
  }
  if (text.includes('no signatures attached')) {
    return 'This command has no signatures and cannot run.';
  }
  if (text.includes('distinct admin signatures')) {
    return 'This command needs more admin approvals before it can run.';
  }
  if (text.includes('is not implemented on this agent version')) {
    return 'This computer does not support this action yet. Update the agent.';
  }
  if (text.includes('nonce')) {
    return 'The computer has already seen this request. Start the action again.';
  }
  if (text.includes('expired')) {
    return 'The approval ran out of time. Start the action again and approve it quickly.';
  }
  return '';
}