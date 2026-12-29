// SPDX-License-Identifier: AGPL-3.0-only
import type { HelpContent } from '../ui';

export const setupHelp: HelpContent = {
  title: 'First start setup help',
  summary:
    'This wizard creates the first owner account for a new Ruru installation and permanently locks setup afterwards.',
  howItWorks:
    'A self hosted security console never allows open public sign up. Only someone with the bootstrap code printed on the server computer can create the owner account. After setup, new team members join by invite link from the Team page.',
  tasks: [
    {
      title: 'Complete first start setup',
      steps: [
        'Copy the single use bootstrap code printed by the Ruru Server installer or service log.',
        'Enter your business name, owner email, display name, and an optional backup password of at least 12 characters.',
        'Select Complete setup and confirm your passkey (Windows Hello, hardware security key, or phone passkey).',
        'Save the 8 single use recovery codes offline before continuing to sign in.',
      ],
    },
  ],
  docPath: 'docs/design/UX-STANDARD.md',
};
