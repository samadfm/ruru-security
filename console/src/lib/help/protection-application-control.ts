// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';

const help: PageHelp = {
  title: 'Application control',
  what: 'Manages which applications are allowed to run on Windows devices using Windows Defender Application Control (WDAC) supplemental policies. Application control uses allow lists (publisher certificates, file paths, and file hashes) to permit trusted applications while blocking unknown or untrusted executables.',
  how: 'Application control operates in three modes: Off (disabled), Audit (logs what would be blocked without preventing execution), and Enforce (actively blocks unlisted applications). Start with Audit mode for at least 7 days to observe what would be blocked. Review the audit events and add legitimate applications to the allow list. Only then enable Enforce mode, which requires a passkey step-up for confirmation. The allow list supports three types: Publisher (code signing certificate thumbprint), Path (full file system path with wildcards), and Hash (SHA-256 of the executable). Windows system components and the Ruru agent are never blocked.',
  tasks: [
    'View the current application control mode and settings for the active policy template.',
    'Switch between Off, Audit, and Enforce modes.',
    'Set the minimum audit period (1-30 days) before Enforce can be enabled.',
    'Manage the allow list: add publisher certificates, file paths, or file hashes.',
    'Review audit events showing what would have been blocked on each device.',
    'Monitor per-device WDAC policy deployment status.',
  ],
  learnMore: { label: 'View policy templates', href: '#/protection-templates' },
};

export default help;