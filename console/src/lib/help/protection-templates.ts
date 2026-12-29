// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';

const help: PageHelp = {
  title: 'Policy templates',
  what: 'Creates and edits policy templates that define protection settings for Clients and devices. Templates have sections for each protection area, version history, and require passkey approval to save changes.',
  how: 'Built in templates (Ruru Recommended, Ruru Strict, Monitor only) are read only. Copy a built in template to create a custom one. Each change creates a new version with a diff. Saving requires a passkey step up for the owner.',
  tasks: [
    'View all policy templates and which Clients or devices use them.',
    'Create a custom template by copying a built in one.',
    'Edit a template using tabs for each protection section.',
    'Review the Summary of changes before saving.',
    'Approve the change with your passkey.',
    'Assign a template to a Client or override for a specific device.',
  ],
  learnMore: { label: 'Protection overview', href: '#/protection' },
};

export default help;