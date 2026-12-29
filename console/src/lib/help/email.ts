// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';
const help: PageHelp = { title: 'Email', what: 'Shows the email protection connection options currently available in this installation.', how: 'Email connectors depend on external provider setup. This page does not provide an email gateway.', tasks: ['Review the connection status shown on the page.', 'Use the displayed setup controls only if your organisation has configured a supported provider.', 'Contact your administrator if you are unsure which account to connect.'], learnMore: { label: 'Open installation settings', href: '#/settings' } };
export default help;
