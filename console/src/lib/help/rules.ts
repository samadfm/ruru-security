// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';
const help: PageHelp = { title: 'Protection rules', what: 'Shows the protection module settings available for a Client.', how: 'Recommended settings are the default for newly enrolled devices. A change may require a device to check in before it appears there.', tasks: ['Choose the Client whose settings you are reviewing.', 'Review the recommended and strict settings shown for each control.', 'Check with your security administrator before changing a setting.'], learnMore: { label: 'Open Client settings', href: '#/clients' } };
export default help;
