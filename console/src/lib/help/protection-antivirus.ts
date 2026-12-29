// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';

const help: PageHelp = {
  title: 'Antivirus',
  what: 'Configures Microsoft Defender real time protection, cloud delivered protection, potentially unwanted app blocking, and scheduled scans.',
  how: 'Settings come from the active policy template. Real time protection is always enforced on. Other settings can be changed by editing the template.',
  tasks: [
    'View the current antivirus settings from the active template.',
    'See per device state for each setting (Applied, Pending, Not effective, etc.).',
    'Create a policy for this Client from the Recommended or Strict template.',
    'Edit the policy template to change antivirus settings.',
  ],
  learnMore: { label: 'Edit policy template', href: '#/protection-templates' },
};

export default help;