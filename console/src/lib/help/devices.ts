// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';
const help: PageHelp = { title: 'Devices', what: 'Lists enrolled computers, their connection status, protection summary, and reported security score.', how: 'The agent sends device details to the server when it checks in. Linux protection status describes posture checks only.', tasks: ['Search by computer name, address, or operating system.', 'Filter by status: All, Online, Offline, or Pending approval.', 'Select a computer name to open its details.', 'Review pending devices and approve only computers you recognize.'], learnMore: { label: 'Prepare an installer', href: '#/add-devices' } };
export default help;
