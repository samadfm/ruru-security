// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';
const help: PageHelp = { title: 'Alerts', what: 'Shows security alerts reported for the current Client.', how: 'Open lists alerts that have not been acknowledged. All includes acknowledged alerts too. Acknowledging records that someone has reviewed the alert.', tasks: ['Select an alert title to read its details.', 'Open the related computer when one is listed.', 'Acknowledge an alert after reviewing it.'], learnMore: { label: 'Review device health', href: '#/health' } };
export default help;
