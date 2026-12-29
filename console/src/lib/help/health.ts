// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';

const help: PageHelp = {
  title: 'Business health',
  what: 'Summarizes the health checks reported for your computers, highlights checks that need attention, and lists any time bounded risk exemptions.',
  how: 'The score uses measured checks only. Recording an exemption documents why a gap is temporarily accepted for up to 90 days, while the score still counts the gap.',
  tasks: [
    'Read Fix these first to see the checks with the largest impact.',
    'Use the manual steps shown for a check to address it.',
    'As the Ruru owner, use Exempt to record a temporary risk acceptance (up to 90 days) with a clear reason and passkey approval.',
  ],
  learnMore: { label: 'View enrolled computers', href: '#/devices' },
};

export default help;
