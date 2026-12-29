// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';
const help: PageHelp = {
  title: 'Email connectors',
  what: 'Shows read-only connections to your mail platform (Microsoft 365 or cPanel) so Ruru can display your email security posture. Ruru does not send or read mail.',
  how: '1. Add a connector for Microsoft 365 or cPanel.\n2. For Microsoft 365: create an Entra app registration with Graph API read permissions (Policy.Read.All, Domain.Read.All), then paste the app ID and client secret.\n3. For cPanel: create an API token in WHM or cPanel with the smallest feature list, then paste the token.\n4. The secret is sealed at creation and never returned by any API. If you lose it, create a new connector.\n5. Use Test to verify read-only connectivity without changing any settings.',
  tasks: [
    'Review the connection status shown for each connector.',
    'Add a connector if your organisation uses Microsoft 365 or cPanel hosting.',
    'Use Test to verify connectivity after adding a connector.',
    'Rotate secrets regularly and remove connectors you no longer use.',
  ],
  learnMore: { label: 'Email security design', href: '#/docs/email-security' }
};
export default help;
