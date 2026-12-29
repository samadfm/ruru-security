// SPDX-License-Identifier: AGPL-3.0-only
// Static metadata catalog for Ruru agent security modules (not mock tenant data).

export interface ModuleDefinition {
  readonly id: string;
  readonly name: string;
  readonly simpleName: string;
  readonly description: string;
  readonly defaultOn: boolean;
  readonly linuxName?: string;
  readonly linuxSimpleName?: string;
  readonly linuxDescription?: string;
  readonly linuxStatusSubtitle?: string;
  readonly statusSubtitle?: string;
  readonly windowsOnly?: boolean;
}

export const MODULE_CATALOG: readonly ModuleDefinition[] = [
  {
    id: 'posture',
    name: 'Security Posture',
    simpleName: 'Security Score',
    description: 'Evaluates BitLocker, UAC, Firewall, SMBv1, RDP, and Windows updates every 15 minutes.',
    defaultOn: true,
  },
  {
    id: 'antivirus',
    name: 'Microsoft Defender',
    simpleName: 'Virus Protection',
    description: 'Monitors Defender real time protection, tamper protection, and signature freshness.',
    defaultOn: true,
    linuxName: 'Protection',
    linuxSimpleName: 'Posture checks',
    linuxDescription: 'Linux protection checks security settings. An antivirus engine is planned.',
    linuxStatusSubtitle: 'Posture checks only, antivirus engine planned',
  },
  {
    id: 'inventory',
    name: 'Hardware and Software Inventory',
    simpleName: 'Device Inventory',
    description: 'Tracks OS version, disks, network adapters, and installed applications with delta updates.',
    defaultOn: true,
  },
  {
    id: 'health',
    name: 'Agent Health and Budget',
    simpleName: 'Performance Health',
    description: 'Reports memory load, uptime, and agent budget compliance every 5 minutes.',
    defaultOn: true,
  },
  {
    id: 'settings',
    name: 'Desired State Settings',
    simpleName: 'Security Settings',
    description: 'Enforces firewall, UAC, SMBv1, and USB policies with automatic drift repair.',
    defaultOn: true,
    windowsOnly: true,
  },
  {
    id: 'patching',
    name: 'OS updates',
    simpleName: 'OS updates',
    description: 'Tracks operating system updates.',
    defaultOn: true,
    statusSubtitle: 'Windows Update',
    linuxStatusSubtitle: "The distribution's security updates",
  },
];
