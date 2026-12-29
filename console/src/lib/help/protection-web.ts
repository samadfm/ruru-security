// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';

const help: PageHelp = {
  title: 'Web protection',
  what: 'Configures Network Protection and Microsoft Edge SmartScreen to block malicious websites and downloads across browsers and applications.',
  how: 'Network Protection covers Chrome, Firefox and other apps. SmartScreen covers Edge and Windows shell. Both are managed together by one switch in the template.',
  tasks: [
    'View the current web protection settings from the active template.',
    'See per device state showing which protection is active.',
    'Edit the policy template to enable or disable web protection.',
  ],
  learnMore: { label: 'Edit policy template', href: '#/protection-templates' },
};

export default help;