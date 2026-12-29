// SPDX-License-Identifier: AGPL-3.0-only
import type { PageHelp } from '../ui/PageHelpButton.svelte';

const help: PageHelp = {
  title: 'Device control',
  what: 'Controls removable storage access (USB drives, phones, cameras) with Allow, Read only, or Block modes and time limited exceptions.',
  how: 'Uses Windows Device Installation restrictions. Does not disable the USBSTOR driver. Time limited exceptions require passkey approval.',
  tasks: [
    'View the current device control settings from the active template.',
    'See per device state and any active exceptions.',
    'Edit the policy template to change device control mode.',
  ],
  learnMore: { label: 'Edit policy template', href: '#/protection-templates' },
};

export default help;