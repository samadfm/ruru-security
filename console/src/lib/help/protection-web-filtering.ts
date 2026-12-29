// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';

const help: PageHelp = {
  title: 'Web filtering',
  what: 'Configure block and allow lists, category presets, and review access requests for web filtering per Client and per device.',
  how: 'Web filtering uses the Ruru DNS filter on the agent to block or allow domains. The client policy applies to all devices unless a device override is set. Categories use vetted open source lists. When a site is blocked, the user sees a tray toast and can request access (Business) or allow locally with Windows Hello (Home).',
  tasks: [
    'Set the client-wide web filtering mode (Off, Audit, Block).',
    'Manage the block list and allow list (one domain per line, maximum 5,000 entries each).',
    'Enable category presets to block entire groups of sites (malware, phishing, social media, video, adult, gambling).',
    'Create device-specific policy overrides for exceptions.',
    'Review and approve or decline web access requests from users on managed devices.',
  ],
  learnMore: { label: 'Web protection design', href: 'https://github.com/ruru-security/ruru/blob/main/docs/design/B-043-web-protection.md' },
};

export default help;
