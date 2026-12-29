// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';
const help: PageHelp = {
  title: 'Dashboard',
  what: 'Shows a summary of enrolled computers, security scores, alerts, updates, and reported device health. First time users see a getting started checklist with four steps: create a Client, enroll a device, set up email for alerts, and verify posture reporting.',
  how: 'The page uses the latest information reported by enrolled agents and the server. Some checks are not available for every operating system. The onboarding checklist tracks progress from real data and can be dismissed per user.',
  tasks: [
    'Open a Client or device to see its details.',
    'Review open alerts and follow up with the person responsible.',
    'Use Add devices to prepare an installer for another computer.',
    'Complete the onboarding steps to finish initial setup.',
  ],
  learnMore: { label: 'View device health', href: '#/health' },
};
export default help;
