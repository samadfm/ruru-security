// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';

const help: PageHelp = {
  title: 'AI posture',
  what: 'Shows AI risk controls grouped by risk domain for the selected Client. Each control shows pass, fail or not checked, how it is checked, and what to do.',
  how: 'Automatic checks come from the agent report on each computer. Manual checks are shown as not checked so you know to review them yourself. The control list is Ruru wording based on the MIT AI Risk Repository domains.',
  tasks: [
    'Read the controls marked Fail first and follow the what to do text.',
    'Check the controls marked Not checked to see if they are manual or have not reported yet.',
    'Use the source links to read more about the MIT AI Risk Repository.',
  ],
};

export default help;
