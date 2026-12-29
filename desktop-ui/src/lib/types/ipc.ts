// SPDX-License-Identifier: AGPL-3.0-only
// Types matching internal/ipc/status.go SystemStatus and related types

export type ProtectionState =
  | 'protected'
  | 'scanning'
  | 'action_needed'
  | 'attention'
  | 'at_risk'
  | 'unreachable';

export interface ScanProgress {
  scan_id: string;
  scan_type: 'quick' | 'full' | 'custom' | 'signature_update';
  target?: string;
  started_at: string;
  status: 'running' | 'cancelling';
  phase?: string;
}

export interface ScanResult {
  scan_id: string;
  scan_type: 'quick' | 'full' | 'custom' | 'signature_update';
  target?: string;
  started_at: string;
  finished_at: string;
  duration_sec?: number;
  outcome: 'clean' | 'threats_found' | 'updated' | 'cancelled' | 'error';
  items_scanned?: number;
  items_known?: boolean;
  threats_found: number;
  action_taken?: string;
  summary?: string;
  detections?: ThreatDetection[];
}

export interface ThreatDetection {
  detected_at: string;
  threat_name: string;
  resource_path: string;
  action_taken: string;
  severity?: string;
}

export interface HistoryEvent {
  timestamp: string;
  event_id: number;
  kind: 'scan' | 'signature_update' | 'threat';
  scan_type?: string;
  outcome: string;
  duration_sec?: number;
  summary: string;
}

export interface ScanAck {
  scan_id: string;
  scan_type: string;
  target?: string;
  message: string;
  attached?: boolean;
}

export interface RebootNotice {
  notice_minutes: number;
  force_after_minutes: number;
  message: string;
  issued_at: string;
}

export interface SystemStatus {
  version: string;
  hostname: string;
  state: ProtectionState;
  posture_score: number;
  has_posture_score: boolean;
  last_check_in?: string;
  defender_state: string;
  defender_real_time: boolean;
  defender_tamper: boolean;
  defender_signature_age_days: number;
  engine_version?: string;
  signature_version?: string;
  last_scan?: ScanResult;
  active_scan?: ScanProgress;
  cooldowns?: Record<string, string>;
  threats: ThreatDetection[];
  history: HistoryEvent[];
  console_url?: string;
  enrolled: boolean;
  restart_required?: boolean;
  manual_steps_required?: boolean;
  isolated_by_it?: boolean;
  support_name?: string;
  support_phone?: string;
  support_url?: string;
  updated_at: string;
  reboot_notice?: RebootNotice;
}
