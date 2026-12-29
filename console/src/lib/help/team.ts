// SPDX-License-Identifier: AGPL-3.0-only
import type { HelpContent } from '../ui';

export const teamHelp: HelpContent = {
  title: 'Team and access help',
  summary:
    'Invite administrators or client viewers, manage roles, and create 15 minute password reset links when email is not set up.',
  howItWorks:
    'Every person who signs in to Ruru joins by a single use invite link and must set up a passkey or authenticator app code. When email (SMTP) is configured, Ruru emails the invite link automatically. Otherwise, copy the link and send it securely.',
  tasks: [
    {
      title: 'Invite a new team member',
      steps: [
        'Enter their email address and choose their role.',
        'Select which clients they can access if they are not an MSP administrator.',
        'Select Send invite and approve with your passkey.',
        'If email is not set up, copy the invite link and share it with them.',
      ],
    },
    {
      title: 'Help someone who forgot their password',
      steps: [
        'Find the person in the Administrators table and select Reset password link.',
        'Copy the 15 minute single use link and send it to them.',
        'They choose a new password and still sign in with their passkey or authenticator app code.',
      ],
    },
  ],
  docPath: 'docs/design/UX-STANDARD.md',
};
