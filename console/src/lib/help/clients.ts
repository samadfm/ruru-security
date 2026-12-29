// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';
const help: PageHelp = { title: 'Clients', what: 'Lists the organisations managed by this Ruru installation and lets you add another organisation.', how: 'Each Client keeps its computers, contacts, alerts, and settings grouped together.', tasks: ['Enter an organisation name and contact email, then select Create Client.', 'Open a Client to review its computers and activity.', 'Choose Add devices beside a Client to prepare its enrollment installer.'], learnMore: { label: 'Add computers', href: '#/add-devices' } };
export default help;
