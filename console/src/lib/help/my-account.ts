// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';
const help: PageHelp = { title: 'My account', what: 'Lets you manage your own sign in methods, password, authenticator, recovery codes, and active sessions.', how: 'Passkeys and other account changes protect access to the console. Some actions ask you to confirm with a passkey.', tasks: ['Add a passkey and keep it available for future sign ins.', 'Store recovery codes somewhere private and safe.', 'End sessions you no longer recognize or use.'], learnMore: { label: 'View team access', href: '#/team' } };
export default help;
