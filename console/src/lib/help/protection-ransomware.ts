// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';

const help: PageHelp = {
  title: 'Ransomware protection',
  what: 'Configures Controlled Folder Access to protect documents and folders from unauthorized encryption by ransomware.',
  how: 'Audit mode logs violations without blocking. Block mode prevents unauthorized changes. Built in templates use Audit by default; Block requires 7 days of audit first.',
  tasks: [
    'View the current ransomware protection settings from the active template.',
    'See per device state showing audit hits or blocked events.',
    'Edit the policy template to change between Audit and Block mode.',
  ],
  learnMore: { label: 'Edit policy template', href: '#/protection-templates' },
};

export default help;