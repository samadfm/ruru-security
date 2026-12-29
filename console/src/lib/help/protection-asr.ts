// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';

const help: PageHelp = {
  title: 'Attack surface reduction',
  what: 'Configures Attack Surface Reduction rules to block or audit common exploit techniques such as credential theft, vulnerable drivers, and malicious Office macros.',
  how: 'Each rule can be Off, Audit, or Block. Recommended template blocks high confidence rules and audits others. Strict template blocks all after audit periods.',
  tasks: [
    'View the current ASR rule settings from the active template.',
    'See per device state for each rule.',
    'Edit the policy template to change rule states.',
  ],
  learnMore: { label: 'Edit policy template', href: '#/protection-templates' },
};

export default help;