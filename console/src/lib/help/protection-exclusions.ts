// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';

const help: PageHelp = {
  title: 'Exclusions',
  what: 'Configures Defender exclusions for paths, file extensions, and processes. Each exclusion requires a reason and expires within 90 days.',
  how: 'The agent enforces a safety floor: it refuses drive roots, user profiles, Windows folders, temp folders, wildcards, and process names without full paths. Expired exclusions are removed automatically.',
  tasks: [
    'View current exclusions from the active template.',
    'See per device state for each exclusion.',
    'Edit the policy template to add or remove exclusions.',
  ],
  learnMore: { label: 'Edit policy template', href: '#/protection-templates' },
};

export default help;