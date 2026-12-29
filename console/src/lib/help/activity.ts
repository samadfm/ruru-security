// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';
const help: PageHelp = { title: 'Activity', what: 'Shows sign ins and changes recorded by the console for the installation or current Client.', how: 'Use the search and activity type controls to narrow the entries. Older entries can be loaded when available.', tasks: ['Search for a person, action, email, or target.', 'Choose Sign ins or Changes to filter the list.', 'Load older activity to view earlier entries.'], learnMore: { label: 'Manage your account', href: '#/account' } };
export default help;
