// SPDX-License-Identifier: AGPL-3.0-only
export interface SSOPreset {
  id: 'entra' | 'google' | 'okta' | 'generic';
  label: string;
  name: string;
  issuer: string;
  hint: string;
  steps: string[];
}

export const SSO_PRESETS: SSOPreset[] = [
  {
    id: 'entra',
    label: 'Microsoft Entra ID',
    name: 'Microsoft Entra ID',
    issuer: 'https://login.microsoftonline.com/<tenant-id>/v2.0',
    hint: 'Use your tenant UUID in the issuer URL, or list Allowed Entra Tenant IDs when using /common/v2.0.',
    steps: [
      'Register an app in the Entra admin centre.',
      'Add the callback URL shown below as a Web redirect URI.',
      'Copy the tenant ID, client ID and a client secret into the form.',
    ],
  },
  {
    id: 'google',
    label: 'Google Workspace',
    name: 'Google Workspace',
    issuer: 'https://accounts.google.com',
    hint: 'Pin your Google Workspace domain (hd) below so only accounts in your organisation can sign in.',
    steps: [
      'Create an OAuth client in the Google Cloud Console.',
      'Add the callback URL shown below as an Authorized redirect URI.',
      'Copy the client ID and client secret into the form.',
    ],
  },
  {
    id: 'okta',
    label: 'Okta',
    name: 'Okta',
    issuer: 'https://<your-domain>.okta.com/oauth2/default',
    hint: 'Use your Okta Authorization Server HTTPS issuer URL.',
    steps: [
      'Create an OIDC Web app in your Okta Admin Console.',
      'Add the callback URL shown below as a Sign-in redirect URI.',
      'Copy the client ID and client secret into the form.',
    ],
  },
  {
    id: 'generic',
    label: 'Generic OpenID Connect',
    name: 'OpenID Connect',
    issuer: '',
    hint: 'Any standard OpenID Connect provider with an HTTPS discovery issuer URL.',
    steps: [
      'Create an OIDC client in your identity provider.',
      'Add the callback URL shown below as a redirect URI.',
      'Copy the issuer URL, client ID and client secret into the form.',
    ],
  },
] as const;