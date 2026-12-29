// SPDX-License-Identifier: AGPL-3.0-only
import type { HelpContent } from '../ui';

export const settingsHelp: HelpContent = {
  title: 'Server and email settings help',
  summary:
    'Configure outbound email (SMTP), single sign on, public server addresses for remote computers, and agent updates.',
  howItWorks:
    'Choose an email preset (Microsoft 365, Google Workspace, Gmail with an app password, or Other) to fill host, port, and security automatically. Enter your sending address and password, save with your passkey, and run Send test email to verify delivery.',
  tasks: [
    {
      title: 'Set up outbound email',
      steps: [
        'Select your email provider preset.',
        'Enter your sending email address and password or app password.',
        'Select Save email settings and approve with your passkey.',
        'Enter your own email address and select Send test email to confirm it arrives.',
      ],
    },
    {
      title: 'Configure MSP staff single sign on',
      steps: [
        'Copy the Redirect URI shown at the top of the SSO section into your identity provider as a redirect URI.',
        'Select your identity provider (Microsoft Entra ID, Google Workspace, Okta, or Generic OIDC).',
        'Enter the issuer URL, client application ID, and client secret from your provider.',
        'For Entra ID, list allowed tenant IDs if using /common. For Google Workspace, enter the required domain (hd).',
        'Select Enable this SSO provider for sign in, then Save SSO settings and approve with your passkey.',
        'Note: SSO sign in is not yet enabled in this build. Settings are saved for when the feature ships.',
      ],
    },
  ],
  docPath: 'docs/deploy/README.md',
};