// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';
const help: PageHelp = { title: 'Updates', what: 'Shows update information reported by supported computers and available update management details.', how: 'The information depends on what the device agent and operating system report. It does not install updates from this page unless an action is shown.', tasks: ['Review computers with reported missing updates.', 'Open a computer to check its reported update details.', 'Follow your normal update process to apply changes.'], learnMore: { label: 'View device health', href: '#/health' } };
export default help;
