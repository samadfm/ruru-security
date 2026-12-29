// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';
const help: PageHelp = {
  title: 'Agent updates',
  what: 'Shows agent update packages, rollout settings, and which computers report each version and update status.',
  how: 'The server uses signed update packages. Automatic updates are enabled by default. Each computer shows its agent version and update status: Up to date, Update pending, or Unknown with a Refresh button. Windows and Mac computers use the same statuses.',
  tasks: [
    'Review uploaded package version and validity.',
    'Check the selected rollout settings before changing them.',
    'Review computer versions and update status to see which agents have reported an update.',
    'Use Refresh on any computer showing Unknown to fetch the latest status.',
  ],
  learnMore: { label: 'Open installation settings', href: '#/settings' },
};
export default help;