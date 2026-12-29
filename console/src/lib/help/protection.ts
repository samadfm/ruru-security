// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';

const help: PageHelp = {
  title: 'Protection overview',
  what: 'Shows the active policy template for the selected Client and a summary of protection settings across all managed devices.',
  how: 'Each section shows the current template setting and how many devices have applied it. Use the sub pages to view or edit individual protection areas.',
  tasks: [
    'Review the policy template assigned to this Client.',
    'Click a section to see per device status and adjust settings.',
    'Use Policy templates to create or edit templates.',
  ],
  learnMore: { label: 'View policy templates', href: '#/protection-templates' },
};

export default help;