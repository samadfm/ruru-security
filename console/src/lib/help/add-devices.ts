// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';
const help: PageHelp = { title: 'Add devices', what: 'Prepares a Windows installer or Linux install command for enrolling computers into a Client.', how: 'An enrollment token controls the Client, allowed use count, expiry, approval setting, and server addresses used by the installer.', tasks: ['Choose the target Client and computer type.', 'Review the token limits and server addresses.', 'Prepare the installer or command and run it on the computer.'], learnMore: { label: 'View enrolled devices', href: '#/devices' } };
export default help;
