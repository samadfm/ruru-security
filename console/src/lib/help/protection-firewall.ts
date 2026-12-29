// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';

const help: PageHelp = {
  title: 'Firewall',
  what: 'View and manage Windows Firewall profiles and rules on each device. Configure profile state (Domain, Private, Public), default inbound and outbound actions, and create Ruru-owned allow or block rules.',
  how: 'Select a device to see its current firewall profile configuration and rules. Profile settings (enabled state, default inbound/outbound) come from the active policy template. You can override profile defaults per device. Custom allow and block rules are created as Ruru-owned rules (prefixed with "Ruru_") and are managed exclusively by Ruru — rules not created by Ruru are never modified or deleted.',
  tasks: [
    'View the current firewall profile state and default actions for each profile on the selected device.',
    'Override profile enabled state and default inbound/outbound actions per device.',
    'Add Ruru-owned allow or block rules for inbound or outbound traffic on any profile.',
    'Delete Ruru-owned rules that are no longer needed.',
    'On Linux devices, view read-only nftables, ufw, or firewalld status.',
  ],
  learnMore: { label: 'Edit policy template', href: '#/protection-templates' },
};

export default help;