// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';
const help: PageHelp = { title: 'Server addresses', what: 'Shows the addresses agents use to connect to this Ruru server and their reported connection status.', how: 'Agents use the configured HTTPS gateway addresses to check in. Address changes affect how computers reach the server.', tasks: ['Review the listed address and connection status.', 'Use a DNS name that computers can reach from their networks.', 'Check network and certificate settings before changing an address.'], learnMore: { label: 'Open installation settings', href: '#/settings' } };
export default help;
