// SPDX-License-Identifier: AGPL-3.0-only
export type PageId =
  | 'dashboard'
  | 'home'
  | 'home-customer'
  | 'setup-wizard'
  | 'clients'
  | 'health'
  | 'client-detail'
  | 'devices'
  | 'monitoring'
  | 'device-detail'
  | 'add-devices'
  | 'choose-protection'
  | 'policies'
  | 'alerts'
  | 'patches'
  | 'vulnerabilities'
  | 'ai-posture'
  | 'email'
  | 'activity'
  | 'usage'
  | 'team'
  | 'account'
  | 'settings'
  | 'protection'
  | 'protection-antivirus'
  | 'protection-web'
  | 'protection-web-filtering'
  | 'protection-ransomware'
  | 'protection-asr'
  | 'protection-firewall'
  | 'protection-device-control'
  | 'protection-application-control'
  | 'protection-exclusions'
  | 'protection-templates'
  | 'vault'
  | 'script-library';

export type UIMode = 'simple' | 'expert';

export type Severity = 'all' | 'critical' | 'high' | 'medium' | 'low';

export type AlertPriority = Exclude<Severity, 'all'>;

export type ModuleId =
  | 'antivirus'
  | 'posture'
  | 'edr'
  | 'usb'
  | 'web'
  | 'firewall'
  | 'patching'
  | 'email'
  | 'xdr'
  | 'itdr'
  | 'data_guard';

export type ModuleStatus = 'on' | 'turning_on' | 'needs_attention' | 'off';

export type PolicyTemplate = 'Recommended' | 'Strict' | 'Custom';

export interface ModuleDefinition {
  readonly id: ModuleId;
  readonly name: string;
  readonly shortCode: string;
  readonly description: string;
  readonly tier: 'Included' | 'Paid';
  readonly deviceSide: boolean;
}

export interface ClientRecord {
  readonly id: string;
  readonly name: string;
  readonly country: string;
  readonly contactEmail: string;
  readonly planName: string;
  readonly securityScore: number;
  readonly groups: readonly string[];
  readonly planModules: readonly ModuleId[];
}

export interface DeviceRecord {
  readonly id: string;
  readonly clientId: string;
  readonly name: string;
  readonly group: string;
  readonly os: string;
  readonly platform: 'Windows' | 'Linux' | 'macOS';
  readonly online: boolean;
  readonly lastSeen: string;
  readonly securityScore: number;
  readonly virusProtection: 'Protected' | 'Needs attention';
  readonly tamperProtected: boolean;
  readonly pendingPatches: number;
  readonly effectivePolicy: string;
  readonly agentVersion: string;
  readonly ipAddress: string;
  readonly primaryUser: string;
  readonly modules: Record<ModuleId, ModuleStatus>;
  readonly checks: readonly DeviceCheckItem[];
}

export interface DeviceCheckItem {
  readonly id: string;
  readonly title: string;
  readonly group: string;
  readonly state: 'pass' | 'fail' | 'not_applicable';
  readonly fixHint: string;
}

export interface PolicyRecord {
  readonly id: string;
  readonly name: string;
  readonly scope: 'Company' | 'Group' | 'Device';
  readonly target: string;
  readonly devicesCovered: number;
  readonly usbControl: 'Allow' | 'Read only' | 'Block' | 'Approved serials only';
  readonly webFiltering: string;
  readonly firewallPreset: 'Office' | 'Public Wi Fi' | 'Server';
  readonly scanSchedule: string;
  readonly patchRing: 'Test' | 'Early' | 'Everyone';
  readonly updatedAt: string;
}

export interface AlertRecord {
  readonly id: string;
  readonly severity: AlertPriority;
  readonly deviceId: string;
  readonly deviceName: string;
  readonly title: string;
  readonly whatHappened: string;
  readonly whatRuruDid: string;
  readonly recommendedAction: string;
  readonly detectedAt: string;
  readonly status: 'new' | 'acknowledged' | 'resolved' | 'false_positive';
  readonly ruleId: string;
  readonly attackTechnique: string;
}

export interface PatchItem {
  readonly id: string;
  readonly title: string;
  readonly category: 'Windows update' | 'App update' | 'Linux package';
  readonly ring: 'Test' | 'Early' | 'Everyone';
  readonly devicesMissing: number;
  readonly devicesInstalled: number;
  readonly cveCount: number;
  readonly deadline: string;
  readonly approval: 'Approved' | 'Waiting approval' | 'Scheduled';
}

export interface EmailThreatRecord {
  readonly id: string;
  readonly receivedAt: string;
  readonly recipient: string;
  readonly senderDomain: string;
  readonly subject: string;
  readonly category: 'Phishing' | 'Spoofed sender' | 'Dangerous attachment' | 'Spam';
  readonly authSummary: string;
  readonly actionTaken: string;
}

export interface ActivityRecord {
  readonly id: string;
  readonly time: string;
  readonly actor: string;
  readonly action: string;
  readonly target: string;
  readonly approver: string;
  readonly result: 'Allowed' | 'Pending second approval' | 'Blocked';
}

export interface TeamMember {
  readonly id: string;
  readonly name: string;
  readonly email: string;
  readonly role: 'Owner' | 'Admin' | 'Analyst' | 'Viewer';
  readonly mfaMethod: 'Passkey' | 'Authenticator app' | 'Company SSO';
  readonly lastSignIn: string;
}

export interface BootstrapResponse {
  readonly csrfToken: string;
}

/**
 * Returns the alert severity label in detailed mode (capitalized).
 */
export function severityLabel(severity: AlertPriority): string {
  return severity.charAt(0).toUpperCase() + severity.slice(1);
}

export function moduleStatusLabel(status: ModuleStatus): string {
  switch (status) {
    case 'on':
      return 'On';
    case 'turning_on':
      return 'Turning on';
    case 'needs_attention':
      return 'Needs attention';
    case 'off':
      return 'Off';
  }
}
