# B-100 BitLocker turn on and recovery key escrow

Status: design, agreed direction from the product owner on 27 Dec 2026. No code written yet.

## Goal
A Client admin turns BitLocker on or off for a computer from the console. When it is turned on, the recovery key is stored in Ruru before encryption starts, so the admin still has the key if a disk locks later.

## What exists today (checked in the code)
- Server: bitlocker.go has drive status, recovery key list, key reveal with passkey step up, a key access audit trail, and POST /api/v1/clients/{clientID}/bitlocker/enable that builds a signed bitlocker.enable command.
- Store: CreateBitLockerRecoveryKey exists (table bitlocker_recovery_keys with ciphertext, nonce, client_public_key) but nothing calls it. No agent facing endpoint receives a key.
- Agent: inventory reports BitLocker status per drive. There is no bitlocker.enable handler in cmd/ruru-agent.
- Console: api.ts has the BitLocker calls and the key reveal component, but no screen has a Turn on button, so the key list is always empty.

## Build order
1. Agent (Windows only): bitlocker.enable handler. Check the mount is a fixed local drive. Add a TPM protector for the OS drive, then a recovery password protector. Read the recovery password, send it to the server, wait for the server to confirm it is stored, and only then start encryption. If the upload fails, remove the new protectors and report the failure. The recovery password must never appear in logs, command results or error text.
2. Server: an agent authenticated endpoint that stores the encrypted key, tied to the device tenant, one row per device, mount and key id, with an audit event. Rate limited and size limited.
3. Console: a Turn on BitLocker button on the device BitLocker tab, a Turn off button for Owner only, a progress line from the drive status, and the existing key list with Reveal. Both buttons need the passkey step up, like other signed commands.
4. Policy: later, a policy option to turn BitLocker on for every computer of a Client that does not have it.

## Decision needed before step 2
How the key is encrypted at rest. The existing table and reveal flow expect encryption to a Client public key (X25519), which means somebody must create and keep a private key per Client. The simpler option is to encrypt with the server key hierarchy (see vault-key-hierarchy.md) and reveal only with passkey step up and an audit record. Recommended for the first release: the simpler option, with the table kept as it is so the stronger option can be added later.

## Safety rules
- Never start encryption before the key is stored.
- Turning off needs Owner role and a step up, and is audited.
- Revealing a key needs Owner or MSP Admin and a step up, and is audited (already built).
- Test on a disposable Windows virtual machine before any live computer.
