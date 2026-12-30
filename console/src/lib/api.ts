// SPDX-License-Identifier: AGPL-3.0-only
// Typed client for Ruru Server REST API v1 (/api/v1/* on port 9443, T-085 / T-087).

export interface ApiClientContact {
  name: string;
  role: string;
  email: string;
  phone: string;
}

export interface ApiClientContacts {
  primary: ApiClientContact;
  technical: ApiClientContact;
  billing: ApiClientContact;
}

export interface ApiClient {
  id: string;
  name: string;
  legal_name?: string;
  country: string;
  nzbn?: string;
  industry?: string;
  website?: string;
  address?: string;
  phone?: string;
  timezone?: string;
  contacts?: ApiClientContacts;
  contact_person?: string;
  contact_email: string;
  support_email?: string;
  alert_email?: string;
  is_self: boolean;
  plan: string;
  device_limit: number;
  start_date?: string;
  tags?: string[];
  default_modules: Record<string, boolean>;
  device_count: number;
  online_count: number;
  posture_score: number;
  measured_device_count: number;
  created_at: string;
  edition?: string;
  support_notes?: string;
  licence_status?: string;
  licence_expires_at?: string;
  subscription_provider?: string;
  subscription_reference?: string;
  email_verified?: boolean;
}

export interface ApiHomeCustomer {
  id: string;
  name: string;
  country: string;
  contact_email: string;
  device_count: number;
  online_count: number;
  posture_score: number;
  measured_device_count: number;
  last_seen: string;
  licence_status: string;
  licence_expires_at?: string;
  subscription_provider?: string;
  subscription_reference?: string;
  support_notes?: string;
  alerts: ApiAlert[];
  created_at: string;
}

export interface ApiDiskSummary {
  mount: string;
  file_system: string;
  size_gb: number;
  free_gb: number;
  free_percent: number;
  bitlocker_status?: string;
  bitlocker_type?: string;
  bitlocker_enc_method?: string;
  bitlocker_tpm?: boolean;
  bitlocker_protectors?: string[];
}

export interface ApiSoftwareSummary {
  name: string;
  version: string;
  publisher: string;
  architecture?: string;
  registry_key?: string;
  msi_product_code?: string;
  install_source?: string;
  system_component?: boolean;
}

export interface ApiDefenderSummary {
  real_time_protection: boolean;
  tamper_protected: boolean;
  signature_age_days: number;
  last_quick_scan?: string;
}

export interface ApiHardwareSummary {
  arch?: string;
  edition?: string;
  cpu_cores?: number;
  total_ram_mb?: number;
  uptime_seconds?: number;
}

export interface ApiAgentHealthSummary {
  memory_load_pct?: number;
  avail_ram_mb?: number;
  agent_heap_mb?: number;
  agent_goroutines?: number;
  within_budget: boolean;
}

export interface ApiPostureCheckSummary {
  id: string;
  title: string;
  group: string;
  state: 'pass' | 'fail' | 'unknown' | 'not_applicable' | string;
  weight: number;
  deduction: number;
  reason?: string;
}

export interface ApiPostureCatalogueCheck {
  id: string;
  version: number;
  title: string;
  group: string;
  platforms: string[];
  reason: string;
  fix: { manual: string[] };
}

export interface ApiPostureCatalogue {
  checks: ApiPostureCatalogueCheck[];
}

export interface ApiAIPostureControl {
  id: string;
  title: string;
  group: string;
  weight: number;
  fix_text: string;
  reference: string;
}

export interface ApiAIPostureControlResult {
  control_id: string;
  state: 'pass' | 'fail' | 'unknown' | string;
  reason?: string;
}

export interface ApiAIPostureDevice {
  device_id: string;
  hostname: string;
  results: ApiAIPostureControlResult[];
}

export interface ApiAIPostureResponse {
  controls: ApiAIPostureControl[];
  devices: ApiAIPostureDevice[];
}

export interface ApiAIRiskControl {
  id: string;
  title: string;
  risk_domain: string;
  severity: 'low' | 'medium' | 'high' | string;
  check: string;
  remediation: string;
}

export interface ApiAIRiskControlsResponse {
  risk_domains: string[];
  controls: ApiAIRiskControl[];
  source_name: string;
  source_url: string;
}

export interface ApiHealthCounts {
  in_scope: number;
  measured: number;
  passing: number;
  stale: number;
}

export interface ApiHealthExemption {
  id: string;
  client_id: string;
  client_name?: string;
  device_id?: string;
  device_hostname?: string;
  rule_id: string;
  rule_title?: string;
  reason: string;
  compensating_control?: string;
  created_by: string;
  created_by_id?: string;
  created_at: string;
  expires_at: string;
}

export interface ApiUSBException {
  id: string;
  client_id: string;
  client_name?: string;
  device_id?: string;
  device_hostname?: string;
  mode: 'allow' | 'read_only';
  reason: string;
  compensating_control?: string;
  created_by: string;
  created_by_id?: string;
  created_at: string;
  expires_at: string;
}

export interface ApiWebPolicy {
  id: string;
  client_id: string;
  client_name?: string;
  device_id?: string;
  device_hostname?: string;
  scope: 'client' | 'device';
  mode: 'off' | 'audit' | 'block';
  feeds: string[];
  block_list: string[];
  allow_list: string[];
  categories: Record<string, boolean>;
  allow_local_exceptions: boolean;
  version: number;
  updated_by: string;
  updated_by_id?: string;
  updated_at: string;
}

export interface ApiWebAccessRequest {
  id: string;
  client_id: string;
  client_name?: string;
  device_id: string;
  device_hostname?: string;
  requester: string;
  domain: string;
  reason: string;
  source: 'feed' | 'list' | 'category';
  status: 'pending' | 'approved' | 'declined' | 'expired';
  decided_by?: string;
  scope?: 'device' | 'client';
  expires_at?: string;
  created_at: string;
}

export interface ApiFirewallRule {
  id: string;
  client_id: string;
  device_id: string;
  profile: 'domain' | 'private' | 'public';
  direction: 'inbound' | 'outbound';
  action: 'allow' | 'block';
  name: string;
  description: string;
  local_address: string;
  remote_address: string;
  protocol: 'tcp' | 'udp' | 'any' | 'icmpv4' | 'icmpv6';
  local_port: string;
  remote_port: string;
  interface_types: string;
  enabled: boolean;
  ruru_owned: boolean;
  created_by: string;
  created_by_id?: string;
  created_at: string;
  updated_at: string;
}

export interface ApiFirewallProfile {
  profile_id: string;
  client_id: string;
  device_id: string;
  profile: 'domain' | 'private' | 'public';
  enabled: boolean;
  default_inbound: 'allow' | 'block';
  default_outbound: 'allow' | 'block';
  ruru_managed: boolean;
  created_by: string;
  created_by_id?: string;
  created_at: string;
  updated_at: string;
}

export interface ApiFirewallStatus {
  backend: string;
  active: boolean;
  profiles?: Record<string, { enabled: boolean; default_inbound: string; default_outbound: string }>;
  tables?: Record<string, unknown>;
  rules?: string[];
  zones?: Record<string, unknown>;
  error?: string;
}

export interface ApiHealthRule {
  id: string;
  status: 'passing' | 'warning' | 'failing' | 'not_measured' | 'planned' | string;
  plain_title: string;
  business_risk: string;
  severity: string;
  category: string;
  manual_from_check?: string;
  counts: ApiHealthCounts;
  affected_device_ids: string[];
  insurer_question?: string;
  exemptions?: ApiHealthExemption[];
}

export interface ApiHealthReport {
  score: number;
  formula: {
    inputs: Array<{ rule_id: string; severity: string; weight: number; status: string; credit: number }>;
    earned: number;
    possible: number;
  };
  rules: ApiHealthRule[];
  coverage: { devices_total: number; measured: number; rules_active: number; planned: number };
  exemptions?: ApiHealthExemption[];
}

export interface ApiNetworkAdapter {
  name: string;
  mac?: string;
  up: boolean;
  primary?: boolean;
  virtual?: boolean;
  primary_ip?: string;
  addresses?: string[];
}

export interface ApiDevice {
  id: string;
  tenant_id: string;
  site_id?: string;
  site_name?: string;
  hostname: string;
  os_name: string;
  os_version: string;
  agent_version?: string;
  primary_ip?: string;
  primary_egress_ip?: string;
  physical_lan_ips?: string[];
  network?: ApiNetworkAdapter[];
  status: string;
  online: boolean;
  last_seen: string;
  posture_score: number;
  posture_measured: boolean;
  posture_checks?: ApiPostureCheckSummary[];
  hardware?: ApiHardwareSummary;
  health?: ApiAgentHealthSummary;
  defender: ApiDefenderSummary;
  disks?: ApiDiskSummary[];
  fixed_drives?: string[];
  software?: ApiSoftwareSummary[];
  modules: Record<string, boolean>;
  pending_updates: number;
  pending_update_items?: ApiPendingUpdateItem[];
  detections?: ApiDetectionSummary[];
  cert_serial?: string;
  owner_key_approval_pending?: boolean;
}

export interface ApiRemoteSession {
  id: string;
  tenant_id: string;
  device_id: string;
  admin_id: string;
  admin_email?: string;
  mode: string;
  status?: string;
  started_at: string;
  expires_at?: string;
  session_key?: string;
  command_id?: string;
  challenge_b64url?: string;
  command_envelope?: ApiSignedCommand['envelope'];
  ended_at?: string;
  end_reason?: string;
}

export interface ApiPendingUpdateItem {
  kb: string;
  title: string;
  severity: string;
  published_at?: string;
  age_days: number;
}

export interface ApiDetectionSummary {
  detected_at: string;
  threat_name: string;
  resource_path?: string;
  action_taken: string;
  severity?: string;
}

export interface ApiDetectionReportItem {
  client_id: string;
  client_name: string;
  device_id: string;
  hostname: string;
  detected_at: string;
  threat_name: string;
  resource_path?: string;
  action_taken: string;
  severity: string;
}

export interface ApiAuditEntry {
  id: number;
  client_id?: string;
  actor: string;
  action: string;
  target?: string;
  details?: Record<string, string>;
  at: string;
}

export interface ApiAuditListResponse {
  items: ApiAuditEntry[];
  next_before?: number;
}

export interface ApiDetectionsResponse {
  scope: 'client' | 'fleet';
  total: number;
  items: ApiDetectionReportItem[];
}

export interface ApiPolicy {
  id: string;
  tenant_id: string;
  name: string;
  template: 'recommended' | 'strict';
  modules: Record<string, boolean>;
  updated_at: string;
}

export interface ApiPolicyTemplate {
  id: string;
  tenant_id: string;
  name: string;
  description: string;
  is_builtin: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
  version: number;
  settings: Record<string, unknown>;
}

export interface ApiPolicyTemplateVersion {
  id: string;
  template_id: string;
  tenant_id: string;
  version: number;
  settings_json: Record<string, unknown>;
  diff_json: Record<string, unknown>;
  change_summary: string;
  created_by: string;
  created_at: string;
}

export interface ApiClientPolicyAssignment {
  client_id: string;
  tenant_id: string;
  template_id: string;
  template_version: number;
  assigned_by: string;
  assigned_at: string;
}

export interface ApiDevicePolicyOverride {
  device_id: string;
  tenant_id: string;
  template_id: string;
  template_version: number;
  assigned_by: string;
  assigned_at: string;
}

export type AppControlMode = 'off' | 'audit' | 'enforce';

export interface ApiAppControlAllowListEntry {
  id: string;
  type: 'publisher' | 'path' | 'hash';
  value: string;
  friendly_name: string;
}

export interface ApiAppControlSettings {
  template_id: string;
  template_version: number;
  mode: AppControlMode;
  audit_period_days: number;
  audit_started_at?: string;
  enforce_requested: boolean;
  allow_list: ApiAppControlAllowListEntry[];
  created_at: string;
  updated_at: string;
}

export interface ApiAppControlAuditEvent {
  id: string;
  device_id: string;
  device_hostname: string;
  template_id: string;
  template_version: number;
  file_path: string;
  file_hash_sha256?: string;
  publisher_thumbprint?: string;
  rule_type: string;
  action: string;
  reported_at: string;
}

export interface ApiDeviceAppControlState {
  device_id: string;
  device_hostname: string;
  template_id: string;
  template_version: number;
  mode: AppControlMode;
  wdac_policy_id?: string;
  wdac_status: string;
  last_reported_at: string;
}

export interface ApiAlert {
  id: string;
  tenant_id: string;
  device_id?: string;
  device_name?: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  category: string;
  title: string;
  detail: string;
  acknowledged: boolean;
  created_at: string;
}

export interface ApiScoreHistoryPoint {
  recorded_at: string;
  average_score: number;
  device_count: number;
}

export interface ApiInstallationDashboard {
  installation_name: string;
  setup_done: boolean;
  total_clients: number;
  total_devices: number;
  online_devices: number;
  average_posture_score: number;
  open_alerts_by_severity: Record<string, number>;
  clients: ApiClient[];
}

export interface ApiClientDashboard {
  client: ApiClient;
  total_devices: number;
  online_devices: number;
  average_posture_score: number;
  defender_protected_count: number;
  open_alerts_by_severity: Record<string, number>;
  module_coverage: Record<string, number>;
  devices: ApiDevice[];
}

export interface ApiPendingUpdate {
  kb: string;
  title: string;
  severity: string;
  published_at?: string;
  age_days: number;
}

export interface ApiPatchReportItem {
  client_id: string;
  client_name: string;
  device_id: string;
  hostname: string;
  os_name: string;
  os_version: string;
  online: boolean;
  kb: string;
  title: string;
  severity: string;
  published_at?: string;
  age_days: number;
}

export interface ApiClientPatchTotals {
  client_id: string;
  client_name: string;
  devices_total: number;
  devices_needing_patches: number;
  pending_updates_total: number;
  critical_count: number;
  important_count: number;
  oldest_age_days: number;
}

export interface ApiPatchSummaryTotals {
  devices_total: number;
  devices_needing_patches: number;
  pending_updates_total: number;
  critical_count: number;
  important_count: number;
  moderate_count: number;
  low_count: number;
  oldest_age_days: number;
}

export interface ApiPatchesResponse {
  scope: 'client' | 'fleet';
  totals: ApiPatchSummaryTotals;
  clients: ApiClientPatchTotals[];
  items: ApiPatchReportItem[];
}

// Usage export per Client for MSP billing
export interface ApiUsageExport {
  id: string;
  client_id: string;
  client_name?: string;
  period_year: number;
  period_month: number;
  protected_devices_peak: number;
  protected_devices_avg: number;
  edition_type: 'home' | 'business';
  features_in_use: string[];
  total_devices: number;
  computed_at: string;
}

export interface ApiUsageExportsResponse {
  exports: ApiUsageExport[];
}

export interface ApiComputeUsageExportRequest {
  year: number;
  month: number;
}

// Third party app vulnerability management (OSV database)
export interface ApiCVESnapshotInfo {
  snapshot_version: string;
  snapshot_sha256: string;
  entry_count: number;
  downloaded_at: string;
  is_active: boolean;
}

export interface ApiDeviceCVEMatch {
  id: string;
  tenant_id: string;
  device_id: string;
  package_name: string;
  package_version: string;
  package_publisher: string;
  cve_id: string;
  osv_id: string;
  severity: string; // Critical, High, Medium, Low, None
  cvss_score?: number;
  cvss_vector?: string;
  exploited: boolean;
  summary: string;
  osv_snapshot_version: string;
  detected_at: string;
  last_matched_at: string;
  version_affected: boolean;
}

export interface ApiClientCVESummary {
  id: string;
  tenant_id: string;
  client_id: string;
  cve_id: string;
  osv_id: string;
  max_severity: string;
  any_exploited: boolean;
  affected_device_count: number;
  updatable_device_count: number;
  summary: string;
  osv_snapshot_version: string;
  updated_at: string;
}

export interface ApiCVEAffectedDevice {
  device_id: string;
  hostname: string;
  package_name: string;
  package_version: string;
  package_publisher: string;
  severity: string;
  exploited: boolean;
  updatable: boolean;
}

export interface ApiCVEDeviceTotals {
  total_cve_matches: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  exploited_count: number;
  updatable_count: number;
}

export interface ApiCVEClientTotals {
  devices_total: number;
  devices_with_cves: number;
  total_cve_matches: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  exploited_count: number;
  updatable_count: number;
}

export interface ApiCVEFleetTotals {
  devices_total: number;
  devices_with_cves: number;
  total_cve_matches: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  exploited_count: number;
  updatable_count: number;
  clients_with_cves: number;
}

export interface ApiCVEDeviceReportItem {
  client_id: string;
  client_name: string;
  device_id: string;
  hostname: string;
  os_name: string;
  os_version: string;
  online: boolean;
  package_name: string;
  package_version: string;
  package_publisher: string;
  cve_id: string;
  osv_id: string;
  severity: string;
  cvss_score?: number;
  exploited: boolean;
  summary: string;
  detected_at: string;
  updatable: boolean;
}

export interface ApiCVEClientReportItem {
  client_id: string;
  client_name: string;
  cve_id: string;
  osv_id: string;
  max_severity: string;
  any_exploited: boolean;
  affected_device_count: number;
  updatable_device_count: number;
  summary: string;
}

export interface ApiCVEDeviceResponse {
  device_id: string;
  hostname: string;
  os_name: string;
  os_version: string;
  online: boolean;
  totals: ApiCVEDeviceTotals;
  items: ApiCVEDeviceReportItem[];
  snapshot: ApiCVESnapshotInfo;
}

export interface ApiCVEClientResponse {
  scope: 'client' | 'fleet';
  totals: ApiCVEClientTotals;
  items: ApiCVEClientReportItem[];
  snapshot: ApiCVESnapshotInfo;
}

export interface ApiCVEFleetResponse {
  scope: 'fleet';
  totals: ApiCVEFleetTotals;
  items: ApiCVEClientReportItem[];
  snapshot: ApiCVESnapshotInfo;
}

export interface ApiCVEAffectedDevicesResponse {
  cve_id: string;
  osv_id: string;
  severity: string;
  exploited: boolean;
  summary: string;
  devices: ApiCVEAffectedDevice[];
  snapshot: ApiCVESnapshotInfo;
}

// B-024 Windows Update types
export type UpdateDecision = 'pending' | 'approved' | 'declined';

export interface ApiUpdateApproval {
  id: string;
  client_id: string;
  kb: string;
  title: string;
  severity: string;
  decision: UpdateDecision;
  decided_by?: string;
  decided_at: string;
}

export interface ApiUpdateRing {
  id: string;
  client_id: string;
  name: string;
  description: string;
  order_index: number;
  site_id?: string;
  tags: string[];
  device_ids: string[];
  created_at: string;
  updated_at: string;
}

export type MaintenanceWindowScheduleType = 'weekly' | 'cron';
export type RebootPolicy = 'never' | 'if_required' | 'always';

export interface ApiMaintenanceWindow {
  id: string;
  client_id: string;
  name: string;
  description: string;
  schedule_type: MaintenanceWindowScheduleType;
  weekly_days: number[];
  window_start_utc: string;
  window_end_utc: string;
  cron_expression?: string;
  reboot_policy: RebootPolicy;
  reboot_notice_minutes: number;
  reboot_force_after_minutes: number;
  deadline_days: number;
  ring_id?: string;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export type DeviceUpdateStatus =
  | 'pending_approval'
  | 'approved'
  | 'declined'
  | 'scheduled'
  | 'downloading'
  | 'installing'
  | 'installed'
  | 'failed'
  | 'reboot_pending'
  | 'rebooting';

export interface ApiDeviceUpdateStatus {
  id: string;
  client_id: string;
  device_id: string;
  kb: string;
  title: string;
  severity: string;
  status: DeviceUpdateStatus;
  ring_id?: string;
  window_id?: string;
  scheduled_at?: string;
  started_at?: string;
  completed_at?: string;
  reboot_requested_at?: string;
  reboot_completed_at?: string;
  error_detail?: string;
  result_detail?: string;
  last_reported_at: string;
  created_at: string;
  updated_at: string;
  device_hostname?: string;
}

export interface ApiDeviceRingAssignment {
  device_id: string;
  client_id: string;
  ring_id?: string;
  assigned_at: string;
  assigned_by?: string;
}

export interface ApiUpdateStatusFilter {
  device_id?: string;
  kb?: string;
  status?: string;
  ring_id?: string;
  limit?: number;
  offset?: number;
}

export interface ApiSMTPPreset {
  id: string;
  name: string;
  host: string;
  port: number;
  tls_mode: 'starttls' | 'implicit_tls';
  notes: string;
}

export interface ApiSMTPSettings {
  preset: string;
  host: string;
  port: number;
  tls_mode: 'starttls' | 'implicit_tls';
  username: string;
  password?: string;
  from_name: string;
  from_address: string;
  configured: boolean;
  has_password: boolean;
}

export interface ApiClientEmailSettings {
  client_id: string;
  mode: string;
  display_name: string;
  reply_to: string;
  effective_from_name: string;
  effective_from_address: string;
  msp_smtp_configured: boolean;
  updated_at?: string;
}

export interface ApiClientSite {
  id: string;
  client_id: string;
  name: string;
  device_count: number;
  created_at: string;
}

export interface ApiClientRecipient {
  id: string;
  client_id: string;
  name: string;
  email: string;
  alert_categories: string[];
  report_types: string[];
  min_severity: string;
  created_at: string;
}

export interface ApiClientMSPNotes {
  client_id: string;
  notes: string;
  updated_by?: string;
  updated_at?: string;
}

// White label branding
export interface ApiMSPBranding {
  name: string;
  colour: string;
  has_logo: boolean;
}

export interface ApiClientBranding {
  has_logo: boolean;
}

export interface ApiUploadLogoResponse {
  has_logo: boolean;
  format: string;
  size_kb: number;
}

export interface ApiDeleteLogoResponse {
  deleted: boolean;
}

export interface ApiOIDCProvider {
  id?: string;
  scope: 'installation' | 'client';
  client_id?: string;
  preset?: string;
  name: string;
  issuer: string;
  client_app_id: string;
  has_client_secret: boolean;
  scopes: string;
  allowed_entra_tenants?: string[];
  required_google_hd?: string;
  allow_lan_host?: string;
  enabled: boolean;
  configured: boolean;
  updated_at?: string;
}

export interface ApiOIDCSettingsResponse {
  callback_url: string;
  can_manage_installation: boolean;
  installation: ApiOIDCProvider | null;
  clients: ApiOIDCProvider[];
}

export interface ApiSaveOIDCRequest {
  scope: 'installation' | 'client';
  client_id?: string;
  preset?: string;
  name?: string;
  issuer: string;
  client_app_id: string;
  client_secret?: string;
  scopes?: string;
  allowed_entra_tenants?: string[];
  required_google_hd?: string;
  allow_lan_host?: string;
  enabled?: boolean;
  stepup: ApiStepUpProof;
}

export interface ApiEnrollmentToken {
  id: string;
  id_prefix: string;
  tenant_id: string;
  label: string;
  max_uses: number;
  uses: number;
  remaining_uses: number;
  require_approval: boolean;
  revoked: boolean;
  expires_at: string;
  created_at: string;
}

export interface ApiInstallerBundle {
  client_id: string;
  client_name: string;
  token_id: string;
  expires_at: string;
  ca_pin: string;
  bundle_format?: number;
  agent_sha256?: Record<string, string>;
  servers?: string[];
  has_loopback?: boolean;
  loopback_only?: boolean;
  enrollment_bundle?: { token?: string; expires_at?: string; [key: string]: unknown };
  powershell_command: string;
  shell_command: string;
}

export interface ApiInstallCodeResponse {
  id: string;
  client_id: string;
  client_name: string;
  token_id: string;
  kind: 'windows' | 'linux';
  code: string;
  max_uses: number;
  expires_at: string;
  ca_pin: string;
  servers: string[];
  windows_filename?: string;
  windows_download_url?: string;
  linux_command?: string;
  spki_pin_sha256?: string;
}

export interface ApiAgentRelease {
  id: string;
  key_id: string;
  release_counter: number;
  version: string;
  created_at: string;
  expires_at: string;
  retire_key_id?: string;
  bundle_sha256: string;
  paused: boolean;
  uploaded_at: string;
  expiry_warning: boolean;
}

export interface ApiClientRolloutPolicy {
  client_id: string;
  mode: 'automatic' | 'pinned' | 'paused';
  pinned_release_id?: string;
  updated_at?: string;
}

export interface SetupStatusResponse {
  setup_done: boolean;
  installation_name: string;
  server_addresses: string[];
  detected_agent_addresses?: string[];
  canonical_origin: string;
  allowed_origins?: string[];
  console_mode?: 'localhost' | 'lan' | string;
  install_mode?: 'single_company' | 'provider';
  console_rp_id?: string;
  console_ca_sha256?: string;
  smtp_configured?: boolean;
  home_signup_enabled?: boolean;
  version: string;
}

export interface ApiServerAddressSettings {
  public_name: string;
  public_agent_port: number;
  extra_names: string[];
  detected_lan_addresses: string[];
  effective_addresses: string[];
}

export interface ApiVaultExtensionSettings {
  chrome_extension_id: string;
  edge_extension_id: string;
}

export interface ApiServerAddressProbeResult {
  address: string;
  reachable: boolean;
  ruru_ca_verified: boolean;
  latency_ms: number;
  advice: string;
}

export interface ApiSignedCommandResult {
  command_id: string;
  client_id: string;
  device_id: string;
  status: 'executed' | 'refused' | 'failed';
  detail?: string;
  reported_at: string;
}

export interface ApiSignedCommand {
  command_id: string;
  client_id: string;
  action: string;
  targets: string[];
  required_signatures: number;
  created_by?: string;
  status: 'pending_signatures' | 'ready' | 'completed' | 'cancelled' | 'expired';
  created_at: string;
  expires_at: string;
  challenge_b64url?: string;
  results?: ApiSignedCommandResult[];
  envelope: {
    [field: string]: unknown;
    issued_at?: string;
    not_before?: string;
    signatures?: Array<{ key_id: string; admin_id?: string }>;
  };
}

export interface ApiCreateSignedCommandResponse {
  command: ApiSignedCommand;
  canonical_payload: string;
  challenge_b64url: string;
}

// Diagnostic bundle types (B-059)
export interface ApiDiagBundleRequest {
  targets: string[];
  upload: boolean;
}

export interface ApiSupportBundleResponse {
  blob: Blob;
  filename: string;
}

// BitLocker types
export interface ApiBitLockerDriveStatus {
  id: string;
  client_id: string;
  device_id: string;
  mount: string;
  drive_type: 'fixed' | 'removable' | 'os';
  protection_status: 'on' | 'off' | 'encrypting' | 'decrypting' | 'suspended' | 'locked' | 'unknown';
  encryption_method?: string;
  conversion_status?: string;
  tpm_protector?: boolean;
  key_protector_types?: string[];
  reported_at: string;
}

export interface ApiBitLockerRecoveryKey {
  id: string;
  client_id: string;
  device_id: string;
  mount: string;
  key_id: string;
  escrowed_at: string;
  rotation_due_at?: string;
  client_public_key: string;
}

export interface ApiBitLockerKeyRevealResponse {
  id: string;
  ciphertext: string;
  nonce: string;
  client_public_key: string;
  server_ephemeral_public_key: string;
  key_id: string;
  mount: string;
  device_id: string;
  accessed_at: string;
  stepup_verified: boolean;
}

export interface ApiBitLockerKeyAccessAudit {
  id: string;
  client_id: string;
  key_id: string;
  device_id: string;
  admin_id: string;
  admin_email: string;
  reason: string;
  stepup_verified: boolean;
  accessed_at: string;
  client_ip?: string;
}

export interface ApiTeamAdmin {
  id: string;
  email: string;
  display_name: string;
  role: string;
  tenant_roles?: Record<string, string>;
  tenant_ids?: string[];
  disabled: boolean;
  created_at: string;
}

export interface ApiClientUserListResponse {
  users: ApiTeamAdmin[];
  invites: ApiTeamInvite[];
}

export interface ApiCreateClientUserPayload {
  email: string;
  display_name: string;
  role: string;
  console_access: boolean;
  password?: string;
}

export interface ApiTeamInvite {
  id: string;
  email: string;
  role: string;
  tenant_ids?: string[];
  invited_by: string;
  created_at: string;
  expires_at: string;
  used_at?: string;
}

export interface ApiCreateInviteResponse {
  invite: ApiTeamInvite;
  invite_url: string;
  email_sent: boolean;
  email_error?: string;
}

export interface ApiSessionSummary {
  id: string;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  source_ip: string;
}

export interface AuthMeResponse {
  admin: {
    id: string;
    email: string;
    display_name: string;
    role: string;
    tenant_roles?: Record<string, string>;
    tenant_ids?: string[];
  };
  session_id: string;
  expires_at: string;
  csrf_token: string;
  install_mode?: 'single_company' | 'provider';
}

let csrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

function assertLocalApiPath(path: string): void {
  if (!path.startsWith('/api/v1/')) {
    throw new Error('Only relative /api/v1/ paths are allowed.');
  }
  if (path.includes('://') || path.startsWith('//')) {
    throw new Error('Absolute URLs are not allowed.');
  }
}

async function requestJSON<T>(
  method: string,
  path: string,
  body?: unknown,
  extraHeaders?: Record<string, string>
): Promise<T> {
  assertLocalApiPath(path);
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'X-Ruru-Request': '1',
    ...extraHeaders,
  };
  const isFormData = body instanceof FormData;
  if (body !== undefined && !isFormData) {
    headers['Content-Type'] = 'application/json';
  }
  if (method !== 'GET' && method !== 'HEAD' && csrfToken !== null) {
    headers['X-Ruru-CSRF'] = csrfToken;
  }

  const response = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers,
    body: body !== undefined ? (isFormData ? body : JSON.stringify(body)) : undefined,
  });

  const rotatedCsrf = response.headers.get('X-Ruru-CSRF');
  if (rotatedCsrf) {
    setCsrfToken(rotatedCsrf);
  }

  if (!response.ok) {
    let msg = `Request failed (${response.status})`;
    try {
      const errBody = (await response.json()) as { error?: string };
      if (typeof errBody.error === 'string' && errBody.error.length > 0) {
        msg = errBody.error;
      }
    } catch {
      // ignore non-JSON error body
    }
    const err = new Error(msg);
    (err as Error & { status?: number }).status = response.status;
    throw err;
  }
  return (await response.json()) as T;
}

async function requestBlob(
  method: string,
  path: string,
  body?: unknown,
  extraHeaders?: Record<string, string>
): Promise<Blob> {
  assertLocalApiPath(path);
  const headers: Record<string, string> = {
    Accept: '*/*',
    'X-Ruru-Request': '1',
    ...extraHeaders,
  };
  const isFormData = body instanceof FormData;
  if (body !== undefined && !isFormData) {
    headers['Content-Type'] = 'application/json';
  }
  if (method !== 'GET' && method !== 'HEAD' && csrfToken !== null) {
    headers['X-Ruru-CSRF'] = csrfToken;
  }

  const response = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers,
    body: body !== undefined ? (isFormData ? body : JSON.stringify(body)) : undefined,
  });

  const rotatedCsrf = response.headers.get('X-Ruru-CSRF');
  if (rotatedCsrf) {
    setCsrfToken(rotatedCsrf);
  }

  if (!response.ok) {
    let msg = `Request failed (${response.status})`;
    try {
      const errBody = (await response.json()) as { error?: string };
      if (typeof errBody.error === 'string' && errBody.error.length > 0) {
        msg = errBody.error;
      }
    } catch {
      // ignore non-JSON error body
    }
    const err = new Error(msg);
    (err as Error & { status?: number }).status = response.status;
    throw err;
  }
  return response.blob();
}

export function apiGet<T>(path: string): Promise<T> {
  return requestJSON<T>('GET', path);
}

export function apiGetBlob(path: string, extraHeaders?: Record<string, string>): Promise<Blob> {
  return requestBlob('GET', path, undefined, extraHeaders);
}

let postureCatalogueRequest: Promise<ApiPostureCatalogue> | undefined;

export function getPostureCatalogue(): Promise<ApiPostureCatalogue> {
  postureCatalogueRequest ??= apiGet<ApiPostureCatalogue>('/api/v1/posture/catalogue');
  return postureCatalogueRequest;
}

export function getHealth(clientID?: string): Promise<ApiHealthReport> {
  const path = clientID
    ? `/api/v1/clients/${encodeURIComponent(clientID)}/health`
    : '/api/v1/health';
  return apiGet<ApiHealthReport>(path);
}

export function getClientAIPosture(clientID: string): Promise<ApiAIPostureResponse> {
  return apiGet<ApiAIPostureResponse>(`/api/v1/clients/${encodeURIComponent(clientID)}/ai-posture`);
}

export function getAIRiskControls(): Promise<ApiAIRiskControlsResponse> {
  return apiGet<ApiAIRiskControlsResponse>('/api/v1/ai-posture/controls');
}

export function apiPost<T>(
  path: string,
  body: unknown,
  extraHeaders?: Record<string, string>
): Promise<T> {
  return requestJSON<T>('POST', path, body, extraHeaders);
}

export function apiPut<T>(path: string, body: unknown): Promise<T> {
  return requestJSON<T>('PUT', path, body);
}

export function apiPatch<T>(path: string, body: unknown): Promise<T> {
  return requestJSON<T>('PATCH', path, body);
}

function base64UrlToBytes(b64u: string): Uint8Array<ArrayBuffer> {
  const padded = b64u.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  const bin = atob(padded + '='.repeat(padLen));
  const buf = new ArrayBuffer(bin.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function bytesToBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(bin);
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const buf = new ArrayBuffer(bin.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Compact JSON with sorted object keys. Must match the server's canonical params encoding.
export function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value) ?? 'null';
  }
  if (Array.isArray(value)) {
    return '[' + value.map((v) => stableStringify(v)).join(',') + ']';
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + stableStringify(obj[k])).join(',') + '}';
}

export async function sha256Hex(text: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function normalizeTargetIds(targets: string[]): string[] {
  if (!targets || targets.length === 0) {
    return [];
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const t of targets) {
    const s = t.trim().toLowerCase();
    if (!s) {
      continue;
    }
    if (!UUID_REGEX.test(s)) {
      continue;
    }
    if (!seen.has(s)) {
      seen.add(s);
      out.push(s);
    }
  }
  out.sort();
  return out;
}

export async function deriveUnwrappingKey(_credentialId: string, challenge: string): Promise<CryptoKey> {
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: base64UrlToBytes(challenge),
      rpId: window.location.hostname,
      userVerification: 'required',
      timeout: 60000,
      extensions: {
        prf: {
          eval: {
            first: new TextEncoder().encode('ruru-bitlocker-unwrap-v1'),
          },
        },
      },
    },
  })) as PublicKeyCredential | null;

  if (!cred) {
    throw new Error('Passkey PRF evaluation was cancelled.');
  }

  const prfResults = cred.getClientExtensionResults?.()?.prf as { first?: ArrayBuffer } | undefined;
  if (!prfResults || !prfResults.first) {
    throw new Error('Passkey PRF extension not supported or failed.');
  }

  const prfOutput = prfResults.first;
  const key = await crypto.subtle.importKey(
    'raw',
    prfOutput,
    { name: 'HKDF' },
    false,
    ['deriveBits']
  );
  return key;
}

export async function unwrapClientPrivateKey(_wrappedKeyB64: string, unwrappingKey: CryptoKey): Promise<CryptoKey> {
  const salt = new TextEncoder().encode('ruru-bitlocker-unwrap-salt-v1');
  const derivedKey = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt,
      info: new TextEncoder().encode('x25519-private-key'),
    },
    unwrappingKey,
    256
  );

  const privateKey = await crypto.subtle.importKey(
    'raw',
    derivedKey,
    { name: 'ECDH', namedCurve: 'X25519' },
    false,
    ['deriveBits']
  );
  return privateKey;
}

export async function deriveSharedSecret(privateKey: CryptoKey, serverPublicKeyB64: string): Promise<CryptoKey> {
  const serverPublicKey = base64ToBytes(serverPublicKeyB64);
  const peerPublicKey = await crypto.subtle.importKey(
    'raw',
    serverPublicKey as BufferSource,
    { name: 'ECDH', namedCurve: 'X25519' },
    false,
    []
  );
  const sharedSecret = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: peerPublicKey },
    privateKey,
    256
  );
  return crypto.subtle.importKey(
    'raw',
    sharedSecret,
    { name: 'CHACHA20-POLY1305' },
    false,
    ['decrypt']
  );
}

export async function decryptWithChaCha20Poly1305(key: CryptoKey, nonceB64: string, ciphertextB64: string): Promise<string> {
  const iv = base64ToBytes(nonceB64);
  const ciphertext = base64ToBytes(ciphertextB64);
  const plaintext = await crypto.subtle.decrypt(
    { name: 'CHACHA20-POLY1305', iv: iv as BufferSource },
    key,
    ciphertext as BufferSource
  );
  return new TextDecoder().decode(plaintext);
}

export interface ApiPasskeySummary {
  credential_id: string;
  id_prefix: string;
  algorithm: string;
}

export interface ApiAccountSecuritySummary {
  admin_id: string;
  email: string;
  display_name: string;
  role: string;
  has_password: boolean;
  password_peppered: boolean;
  totp_enabled: boolean;
  passkeys: ApiPasskeySummary[];
  total_mfa_factors: number;
  can_remove_passkey: boolean;
  can_disable_totp: boolean;
  recovery_codes_remaining: number;
  is_owner: boolean;
}

export interface ApiStepUpProof {
  stepup_id: string;
  assertion: {
    credential_id: string;
    authenticator_data: string;
    client_data_json: string;
    signature: string;
  };
}

export interface WebAuthnAssertion {
  credential_id: string;
  authenticator_data: string;
  client_data_json: string;
  signature: string;
}

/**
 * Runs a browser WebAuthn passkey registration ceremony (navigator.credentials.create)
 * returning the exact JSON payload expected by Go internal/approval.VerifyRegistration.
 * Pass authenticatorAttachment='platform' to invoke Windows Hello / Touch ID directly.
 */
export async function createBrowserPasskey(
  challengeB64Url: string,
  email: string,
  displayName: string,
  authenticatorAttachment?: 'platform' | 'cross-platform'
): Promise<{ client_data_json: string; attestation_object: string }> {
  if (!navigator.credentials || typeof PublicKeyCredential === 'undefined') {
    throw new Error('This browser does not support WebAuthn passkeys.');
  }
  const userIdBytes = new TextEncoder().encode(email);
  const authSel: AuthenticatorSelectionCriteria = {
    residentKey: 'preferred',
    userVerification: 'required',
  };
  if (authenticatorAttachment) {
    authSel.authenticatorAttachment = authenticatorAttachment;
  }
  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge: base64UrlToBytes(challengeB64Url),
      rp: { name: 'Ruru', id: window.location.hostname },
      user: {
        id: userIdBytes,
        name: email,
        displayName,
      },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -8 },
      ],
      authenticatorSelection: authSel,
      attestation: 'none',
      timeout: 60000,
    },
  })) as PublicKeyCredential | null;

  if (!cred) {
    throw new Error('Passkey registration was cancelled.');
  }
  const resp = cred.response as AuthenticatorAttestationResponse;
  return {
    client_data_json: bytesToBase64(resp.clientDataJSON),
    attestation_object: bytesToBase64(resp.attestationObject),
  };
}

/**
 * Creates a new passkey that this admin uses to approve remote actions and returns
 * its credential id and public key (SPKI, unpadded base64url). The caller then pins it
 * as a root with a fresh step up, so the server never trusts a key on its own say so.
 */
export async function createRemoteActionPasskey(
  challengeB64Url: string,
  email: string,
  displayName: string
): Promise<{ key_id: string; public_key_spki: string }> {
  if (!navigator.credentials || typeof PublicKeyCredential === 'undefined') {
    throw new Error('This browser does not support WebAuthn passkeys.');
  }
  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge: base64UrlToBytes(challengeB64Url),
      rp: { name: 'Ruru', id: window.location.hostname },
      // A separate user handle and a non discoverable credential, so this key can never replace the login passkey of the same account.
      user: { id: new TextEncoder().encode('ruru-remote-actions:' + email), name: `${email} (remote actions)`, displayName },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection: { residentKey: 'discouraged', userVerification: 'required' },
      attestation: 'none',
      timeout: 60000,
    },
  })) as PublicKeyCredential | null;
  if (!cred) {
    throw new Error('Passkey registration was cancelled.');
  }
  const resp = cred.response as AuthenticatorAttestationResponse;
  const spki = resp.getPublicKey();
  if (!spki) {
    throw new Error('This browser did not return the public key of the new passkey.');
  }
  // The server and agents read the key as unpadded base64url.
  const spkiB64Url = bytesToBase64(spki).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  return { key_id: cred.id, public_key_spki: spkiB64Url };
}

/**
 * Runs a browser WebAuthn sign-in ceremony (navigator.credentials.get)
 * returning the exact JSON payload expected by Go internal/approval.Verify.
 */
export async function getBrowserPasskeyAssertion(challengeB64Url: string, allowCredentialIds?: string[]): Promise<{
  credential_id: string;
  authenticator_data: string;
  client_data_json: string;
  signature: string;
}> {
  if (!navigator.credentials || typeof PublicKeyCredential === 'undefined') {
    throw new Error('This browser does not support WebAuthn passkeys.');
  }
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: base64UrlToBytes(challengeB64Url),
      rpId: window.location.hostname,
      userVerification: 'required',
      timeout: 60000,
      // When the caller names the credentials, only those are offered.
      allowCredentials: (allowCredentialIds ?? []).map((id) => ({ type: 'public-key' as const, id: base64UrlToBytes(id) })),
    },
  })) as PublicKeyCredential | null;

  if (!cred) {
    throw new Error('Passkey sign in was cancelled.');
  }
  const resp = cred.response as AuthenticatorAssertionResponse;
  return {
    credential_id: bytesToBase64(cred.rawId),
    authenticator_data: bytesToBase64(resp.authenticatorData),
    client_data_json: bytesToBase64(resp.clientDataJSON),
    signature: bytesToBase64(resp.signature),
  };
}

/**
 * Performs an action-bound WebAuthn passkey step-up ceremony
 * against server-computed canonical target payload.
 */
export async function performPasskeyStepUp(
  actionType: string,
  payload: Record<string, unknown>
): Promise<ApiStepUpProof> {
  const begin = await ruruApi.stepUpBegin(actionType, payload);
  let assertion: Awaited<ReturnType<typeof getBrowserPasskeyAssertion>>;
  try {
    assertion = await getBrowserPasskeyAssertion(begin.challenge, begin.allow_credentials);
  } catch (err) {
    if (err instanceof DOMException && (err.name === 'AbortError' || err.name === 'NotAllowedError')) {
      throw new Error('Passkey confirmation was cancelled. No changes were made.', { cause: err });
    }
    throw err;
  }
  return {
    stepup_id: begin.stepup_id,
    assertion,
  };
}

export async function performHomePasskeyStepUp(
  actionType: string,
  payload: Record<string, unknown>
): Promise<ApiStepUpProof> {
  const begin = await ruruApi.homeStepUpBegin(actionType, payload);
  let assertion: Awaited<ReturnType<typeof getBrowserPasskeyAssertion>>;
  try {
    assertion = await getBrowserPasskeyAssertion(begin.challenge);
  } catch (err) {
    if (err instanceof DOMException && (err.name === 'AbortError' || err.name === 'NotAllowedError')) {
      throw new Error('Passkey confirmation was cancelled. No changes were made.', { cause: err });
    }
    throw err;
  }
  return {
    stepup_id: begin.stepup_id,
    assertion,
  };
}

export interface ApiShadowCopySchedule {
  id: string;
  tenant_id: string;
  device_id: string;
  volume_path: string;
  schedule_cron: string;
  enabled: boolean;
  max_storage_pct: number;
  created_at: string;
  updated_at: string;
}

export interface ApiShadowCopy {
  id: string;
  tenant_id: string;
  device_id: string;
  schedule_id: string;
  volume_path: string;
  vss_snapshot_id: string;
  created_at: string;
  expires_at: string;
  size_bytes: number;
}

export interface ApiFileToRestore {
  path: string;
  size: number;
  modified_at: string;
}

export interface ApiRansomwareRestoreRequest {
  id: string;
  tenant_id: string;
  device_id: string;
  alert_id: string;
  shadow_copy_id: string;
  process_guid: string;
  process_name: string;
  files_to_restore: ApiFileToRestore[];
  status: string;
  requested_by?: string;
  approved_by?: string;
  approved_at?: string;
  started_at?: string;
  completed_at?: string;
  result_detail?: string;
  created_at: string;
}

export interface ApiRansomwareRestoreResult {
  request_id: string;
  tenant_id: string;
  file_path: string;
  original_size: number;
  restored_size: number;
  status: string;
  error_detail?: string;
  completed_at?: string;
}

export interface ApiFeatureFlags {
  vault: boolean;
  ransomware_restore: boolean;
  software_install: boolean;
  application_control: boolean;
  mac_agent_enrollment: boolean;
  home_signup: boolean;
  updated_at: string;
  updated_by?: string;
}

export interface ApiFeatureFlagInfo {
  key: string;
  label: string;
  description: string;
  status: 'Preview' | 'Beta';
  warning: string;
  enabled: boolean;
}

export function FeatureFlagMetadata(): ApiFeatureFlagInfo[] {
  return [
    {
      key: 'vault',
      label: 'Password Vault',
      description: 'End-to-end encrypted password manager with browser extension sync.',
      status: 'Preview',
      warning: 'Preview feature: the vault API and extension sync protocol may change. Data migration between versions is not guaranteed.',
      enabled: false,
    },
    {
      key: 'ransomware_restore',
      label: 'Ransomware Restore',
      description: 'Automatic file restoration from shadow copies after ransomware detection.',
      status: 'Preview',
      warning: 'Preview feature: restore accuracy depends on shadow copy availability and may not recover all files. Test in a non-production environment first.',
      enabled: false,
    },
    {
      key: 'software_install',
      label: 'Software Install',
      description: 'Install vetted winget packages on managed devices via signed commands.',
      status: 'Preview',
      warning: 'Preview feature: software installation runs code on devices. Verify packages in the catalogue before deploying to production.',
      enabled: false,
    },
    {
      key: 'application_control',
      label: 'Application Control',
      description: 'WDAC supplemental policies to allow or block applications by publisher, path, or hash.',
      status: 'Preview',
      warning: 'Preview feature: application control can prevent legitimate software from running. Start in audit mode and verify before enforcing.',
      enabled: false,
    },
    {
      key: 'mac_agent_enrollment',
      label: 'macOS Agent Enrollment',
      description: 'Enroll and manage macOS endpoints with the Ruru agent.',
      status: 'Beta',
      warning: 'Beta feature: macOS agent has limited module support compared to Windows. Parity with Windows agent is not guaranteed in this release.',
      enabled: false,
    },
  ];
}

// A backdated issued_at would let a server skip the safety delay of a delayed command,
// so the browser refuses to sign an envelope that was not issued just now.
export function assertFreshEnvelope(created: ApiCreateSignedCommandResponse): void {
  const env = created.command?.envelope;
  if (!env?.issued_at) {
    throw new Error('This command has no issue time, so it will not be signed. Create it again.');
  }
  const issued = Date.parse(env.issued_at);
  if (Number.isNaN(issued) || Math.abs(Date.now() - issued) > 2 * 60 * 1000) {
    throw new Error('This command was not issued just now, so it will not be signed. Create it again.');
  }
}

async function signRmmCommand(clientId: string, created: ApiCreateSignedCommandResponse): Promise<ApiCreateSignedCommandResponse> {
  // A new command stays pending until the admin passkey signs it.
  assertFreshEnvelope(created);
  const signed = await ruruApi.signCommandWithPasskey(clientId, created.command.command_id, created.challenge_b64url, created.command.envelope);
  return { ...created, command: signed };
}

// A second admin signs a command that is already waiting. Its envelope is older than 2 minutes by design, so there is no freshness check here.
export async function coSignPendingCommand(
  clientId: string,
  commandId: string,
  challengeB64url: string,
  envelope: ApiSignedCommand['envelope']
): Promise<ApiSignedCommand> {
  return ruruApi.signCommandWithPasskey(clientId, commandId, challengeB64url, envelope);
}

// The challenge a passkey signs must be the SHA-256 of the canonical (RFC 8785) envelope without its
// signatures. The browser recomputes it, so a server cannot make the admin sign something other than
// the command shown on screen.
export async function assertChallengeMatchesEnvelope(envelope: ApiSignedCommand['envelope'], challengeB64url: string): Promise<void> {
  const e = { ...(envelope as Record<string, unknown>) };
  delete e.signatures;
  if (e.params === undefined || e.params === null || e.params === '') e.params = {};
  if (!e.bundle_sha256) delete e.bundle_sha256;
  if (!e.policy_version) delete e.policy_version;
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(stableStringify(e))));
  const expected = bytesToBase64(digest.buffer).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  if (!challengeB64url || expected !== challengeB64url) {
    throw new Error('The signing request does not match the command shown, so it will not be signed.');
  }
}

function ringStepUpExtras(p: { site_id?: string; tags?: string[]; device_ids?: string[] }) {
  return {
    ...(p.site_id?.trim() ? { site_id: p.site_id.trim() } : {}),
    ...(p.tags && p.tags.length > 0 ? { tags: p.tags } : {}),
    ...(p.device_ids && p.device_ids.length > 0 ? { device_ids: p.device_ids } : {}),
  };
}

function windowStepUpOptional(p: Record<string, unknown>) {
  const days = Array.isArray(p.weekly_days) ? (p.weekly_days as number[]) : [];
  const cron = typeof p.cron_expression === 'string' ? p.cron_expression.trim() : '';
  const ring = typeof p.ring_id === 'string' ? p.ring_id.trim() : '';
  return {
    ...(days.length > 0 ? { weekly_days: days } : {}),
    ...(cron ? { cron_expression: cron } : {}),
    ...(ring ? { ring_id: ring } : {}),
  };
}
export interface ApiClientFeature {
  key: string;
  offered: boolean;
  enabled: boolean;
  override?: boolean;
}

export interface ApiDeviceMetricDisk {
  mount: string;
  used_bytes: number;
  total_bytes: number;
}

export interface ApiDeviceMetricProcess {
  name: string;
  pid: number;
}

export interface ApiDeviceMetricSample {
  sampled_at: string;
  resolution: '30s' | '5m';
  cpu_pct: number;
  ram_used_bytes: number;
  ram_total_bytes: number;
  disk_used_pct: number;
  disks?: ApiDeviceMetricDisk[];
  disk_read_bps: number;
  disk_write_bps: number;
  net_in_bps: number;
  net_out_bps: number;
  uptime_seconds: number;
  top_cpu_processes?: ApiDeviceMetricProcess[];
  top_mem_processes?: ApiDeviceMetricProcess[];
}

export interface ApiFleetFilterOption {
  id: string;
  name: string;
}

export interface ApiFleetMonitoringDevice {
  device_id: string;
  tenant_id: string;
  hostname: string;
  os_name: string;
  online: boolean;
  last_seen: string;
  site_id?: string;
  site_name?: string;
  group_id?: string;
  group_name?: string;
  live_until?: string;
  latest?: ApiDeviceMetricSample;
}

export interface ApiFleetMonitoringResponse {
  devices: ApiFleetMonitoringDevice[];
  sites: ApiFleetFilterOption[];
  groups: ApiFleetFilterOption[];
}

export interface ApiDeviceMetricsResponse {
  device_id: string;
  range: '1h' | '24h' | '7d';
  live_until?: string;
  samples: ApiDeviceMetricSample[];
}

export interface ApiDeviceMetricsLiveResponse {
  device_id: string;
  metrics_interval_seconds: number;
  live_until: string;
}

export const ruruApi = {
  getFleetMonitoring: (params?: { site_id?: string; group_id?: string }) => {
    const qs = new URLSearchParams();
    if (params?.site_id) qs.set('site_id', params.site_id);
    if (params?.group_id) qs.set('group_id', params.group_id);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiGet<ApiFleetMonitoringResponse>(`/api/v1/monitoring/fleet${suffix}`);
  },
  getDeviceMetrics: (deviceId: string, range: '1h' | '24h' | '7d' = '1h') =>
    apiGet<ApiDeviceMetricsResponse>(
      `/api/v1/devices/${encodeURIComponent(deviceId)}/metrics?range=${encodeURIComponent(range)}`
    ),
  startDeviceMetricsLive: (deviceId: string, durationSeconds = 300) =>
    apiPost<ApiDeviceMetricsLiveResponse>(
      `/api/v1/devices/${encodeURIComponent(deviceId)}/metrics/live`,
      { duration_seconds: durationSeconds }
    ),
  setupStatus: () => apiGet<SetupStatusResponse>('/api/v1/setup/status'),
  setupBeginRegister: (email: string, setupCode: string) =>
    apiPost<{ challenge_id: string; challenge: string }>(
      '/api/v1/setup/register/begin',
      { email },
      { 'X-Ruru-Setup-Code': setupCode }
    ),
  setupComplete: (payload: Record<string, unknown>, setupCode: string) =>
    apiPost<{ setup_done: boolean; recovery_codes: string[]; first_client: ApiClient }>(
      '/api/v1/setup/complete',
      payload,
      { 'X-Ruru-Setup-Code': setupCode }
    ),
  loginBegin: (email: string) =>
    apiPost<{ challenge_id: string; challenge: string }>('/api/v1/auth/login/begin', { email }),
  loginComplete: (payload: Record<string, unknown>) =>
    apiPost<{ session_id: string; expires_at: string; csrf_token: string }>(
      '/api/v1/auth/login/complete',
      payload
    ),
  loginPasswordTOTP: (email: string, password: string, totpCode: string) =>
    apiPost<{ session_id: string; expires_at: string; csrf_token: string }>(
      '/api/v1/auth/login/password-totp',
      { email, password, totp_code: totpCode }
    ),
  recoveryBegin: (email: string) =>
    apiPost<{ challenge_id: string; challenge: string }>('/api/v1/auth/recovery/begin', { email }),
  recoveryComplete: (payload: {
    challenge_id: string;
    email: string;
    recovery_code: string;
    registration: { client_data_json: string; attestation_object: string };
  }) => apiPost<{ recovered: boolean; email: string }>('/api/v1/auth/recovery/complete', payload),
  stepUpBegin: (actionType: string, payload: Record<string, unknown>) =>
    apiPost<{ stepup_id: string; challenge: string; allow_credentials?: string[] }>('/api/v1/auth/stepup/begin', {
      action_type: actionType,
      payload,
    }),
  accountSecurity: () =>
    apiGet<{ security: ApiAccountSecuritySummary; sessions: ApiSessionSummary[] }>(
      '/api/v1/account/security'
    ),
  accountSetPassword: async (newPassword: string, stepup: ApiStepUpProof) => {
    const res = await apiPost<{
      password_set: boolean;
      session_id?: string;
      csrf_token?: string;
    }>('/api/v1/account/password', { new_password: newPassword, stepup });
    if (res.csrf_token) {
      setCsrfToken(res.csrf_token);
    }
    return res;
  },
  accountPasskeyBegin: () =>
    apiPost<{ challenge_id: string; challenge: string; email: string; display_name: string }>(
      '/api/v1/account/passkeys/begin',
      {}
    ),
  accountPasskeyComplete: (
    challengeId: string,
    registration: { client_data_json: string; attestation_object: string }
  ) =>
    apiPost<{ passkey: ApiPasskeySummary }>('/api/v1/account/passkeys/complete', {
      challenge_id: challengeId,
      registration,
    }),
  accountRemovePasskey: (credId: string, stepup: ApiStepUpProof) =>
    requestJSON<{ removed: boolean }>(
      'DELETE',
      `/api/v1/account/passkeys/${encodeURIComponent(credId)}`,
      { stepup }
    ),
  accountDisableTOTP: (stepup: ApiStepUpProof) =>
    requestJSON<{ totp_enabled: boolean }>('DELETE', '/api/v1/account/totp', { stepup }),
  accountRegenerateRecoveryCodes: (stepup: ApiStepUpProof) =>
    apiPost<{ recovery_codes: string[]; remaining: number }>(
      '/api/v1/account/recovery-codes/regenerate',
      { stepup }
    ),
  totpBegin: () =>
    apiPost<{ secret: string; otpauth_uri: string }>('/api/v1/auth/mfa/totp/begin', {}),
  totpConfirm: async (code: string) => {
    const res = await apiPost<{
      totp_enabled: boolean;
      session_id?: string;
      expires_at?: string;
      csrf_token?: string;
    }>('/api/v1/auth/mfa/totp/confirm', { code });
    if (res.csrf_token) {
      setCsrfToken(res.csrf_token);
    }
    return res;
  },
  listSessions: () => apiGet<{ sessions: ApiSessionSummary[] }>('/api/v1/auth/sessions'),
  revokeSession: (sessionId: string) =>
    requestJSON<{ revoked: boolean }>(
      'DELETE',
      `/api/v1/auth/sessions/${encodeURIComponent(sessionId)}`
    ),
  logout: () => apiPost<{ logged_out: boolean }>('/api/v1/auth/logout', {}),
  me: () => apiGet<AuthMeResponse>('/api/v1/auth/me'),
  listTeam: () => apiGet<{ admins: ApiTeamAdmin[]; invites: ApiTeamInvite[] }>('/api/v1/team'),
  listClientUsers: (clientId: string) =>
    apiGet<ApiClientUserListResponse>(`/api/v1/clients/${encodeURIComponent(clientId)}/users`),
  createClientUser: (
    clientId: string,
    payload: ApiCreateClientUserPayload,
    stepup: ApiStepUpProof
  ) =>
    apiPost<{ user: ApiTeamAdmin }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/users`,
      { ...payload, stepup }
    ),
  updateClientUserRole: (
    clientId: string,
    userId: string,
    role: string,
    stepup: ApiStepUpProof
  ) =>
    requestJSON<{ user_id: string; client_id: string; role: string }>(
      'PATCH',
      `/api/v1/clients/${encodeURIComponent(clientId)}/users/${encodeURIComponent(userId)}/role`,
      { role, stepup }
    ),
  disableClientUser: (clientId: string, userId: string, stepup: ApiStepUpProof) =>
    apiPost<{ disabled: boolean }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/users/${encodeURIComponent(userId)}/disable`,
      { stepup }
    ),
  createInvite: (payload: { email: string; role: string; tenant_ids?: string[] }, stepup: ApiStepUpProof) =>
    apiPost<ApiCreateInviteResponse>('/api/v1/team/invites', { ...payload, stepup }),
  revokeInvite: (inviteId: string) =>
    requestJSON<{ revoked: boolean }>(
      'DELETE',
      `/api/v1/team/invites/${encodeURIComponent(inviteId)}`
    ),
  disableAdmin: (adminId: string, stepup: ApiStepUpProof) =>
    apiPost<{ disabled: boolean }>(`/api/v1/team/${encodeURIComponent(adminId)}/disable`, { stepup }),
  updateAdminRole: async (adminId: string, payload: { role: string; tenant_ids?: string[] }) => {
    // Must match Go stepUpRoleChangeV1 after canonicalRoleTarget.
    const stepUpPayload = {
      target_admin_id: adminId.trim(),
      role: payload.role.trim(),
      tenant_ids: [...(payload.tenant_ids ?? [])].map((id) => id.trim()).filter(Boolean).sort(),
    };
    const stepup = await performPasskeyStepUp('team.role_change', stepUpPayload);
    return requestJSON<{ admin_id: string; role: string; tenant_ids: string[] }>(
      'PATCH', `/api/v1/team/${encodeURIComponent(adminId)}/role`, { ...payload, stepup }
    );
  },
  inviteBegin: (inviteToken: string) =>
    apiPost<{ challenge_id: string; challenge: string; email: string; role: string }>(
      '/api/v1/auth/invites/begin',
      { invite_token: inviteToken }
    ),
  inviteAccept: (payload: Record<string, unknown>) =>
    apiPost<{ admin: AuthMeResponse['admin'] }>('/api/v1/auth/invites/accept', payload),
  requestPasswordReset: (email: string) =>
    apiPost<{ smtp_configured: boolean; message: string }>('/api/v1/auth/password-reset/request', {
      email,
    }),
  completePasswordReset: (token: string, newPassword: string) =>
    apiPost<{ ok: boolean; message: string }>('/api/v1/auth/password-reset/complete', {
      token,
      new_password: newPassword,
    }),
  createOwnerPasswordReset: async (adminId: string) => {
    const stepup = await performPasskeyStepUp('team.password_reset', {
      target_admin_id: adminId.trim(),
    });
    return apiPost<{ reset_url: string; expires_at: string }>(
      `/api/v1/team/${encodeURIComponent(adminId)}/password-reset`,
      { stepup }
    );
  },
  installationDashboard: () => apiGet<ApiInstallationDashboard>('/api/v1/dashboards/installation'),
  dashboardTrends: (clientId?: string) =>
    apiGet<{ points: ApiScoreHistoryPoint[] }>(
      clientId
        ? `/api/v1/dashboards/trends?client_id=${encodeURIComponent(clientId)}`
        : '/api/v1/dashboards/trends'
    ),
  listClients: () => apiGet<{ clients: ApiClient[] }>('/api/v1/clients'),
  listHomeCustomers: () => apiGet<{ customers: ApiHomeCustomer[] }>('/api/v1/home/customers'),
  getHomeCustomer: (customerId: string) =>
    apiGet<ApiHomeCustomer>(`/api/v1/home/customers/${encodeURIComponent(customerId)}`),
  updateHomeCustomer: (customerId: string, payload: {
    support_notes?: string;
    licence_status?: string;
    licence_expires_at?: string;
    subscription_provider?: string;
  }) => apiPatch<ApiHomeCustomer>(`/api/v1/home/customers/${encodeURIComponent(customerId)}`, payload),
  createHomeCustomer: (payload: {
    name: string;
    contact_email: string;
  }) => apiPost<ApiHomeCustomer>('/api/v1/home/customers', payload),

  // Home customer authentication (Critical #1)
  homeAuthLoginBegin: (email: string) =>
    apiPost<{ challenge_id: string; challenge: string }>('/api/v1/home/auth/login/begin', { email }),
  homeAuthLoginComplete: (payload: { challenge_id: string; email: string; password?: string; assertion: WebAuthnAssertion }) =>
    apiPost<{ session_id: string; expires_at: string; csrf_token: string }>('/api/v1/home/auth/login/complete', payload),
  homeAuthPasswordTOTPLogin: (payload: { email: string; password: string; totp_code: string }) =>
    apiPost<{ session_id: string; expires_at: string; csrf_token: string }>('/api/v1/home/auth/login/password-totp', payload),
  homeAuthLogout: () => apiPost<{ logged_out: boolean }>('/api/v1/home/auth/logout', {}),
  homeAuthMe: () => apiGet<{ tenant_id: string; session_id: string; expires_at: string; csrf_token: string }>('/api/v1/home/auth/me'),
  homePortalGetCustomer: () => apiGet<ApiHomeCustomer>('/api/v1/home/portal/customer'),
  homePortalListDevices: () => apiGet<{ devices: ApiDevice[] }>('/api/v1/home/portal/devices'),
  homeStepUpBegin: (actionType: string, payload: Record<string, unknown>) =>
    apiPost<{ stepup_id: string; challenge: string }>('/api/v1/home/portal/stepup/begin', {
      action_type: actionType,
      payload,
    }),
  homePortalUpdateWindows: async (deviceId: string, customerId: string, payload: {
    kb: string;
    title?: string;
    severity?: string;
    reboot_policy?: 'never' | 'if_required' | 'always';
    ttl_seconds?: number;
    stepup?: ApiStepUpProof;
  }) => {
    const stepup = payload.stepup ?? await performHomePasskeyStepUp('home.windows_update.install', {
      tenant_id: customerId.trim(),
      device_id: deviceId.trim(),
      kb: payload.kb.trim().toUpperCase(),
      target_count: 1,
      target_ids: [deviceId.trim()],
    });
    return apiPost<ApiCreateSignedCommandResponse>(
      `/api/v1/home/portal/devices/${encodeURIComponent(deviceId)}/update-windows`,
      { ...payload, kb: payload.kb.trim().toUpperCase(), stepup },
    );
  },
  homePortalRemoveApp: async (deviceId: string, customerId: string, payload: {
    package_id: string;
    version: string;
    ttl_seconds?: number;
    stepup?: ApiStepUpProof;
  }) => {
    const stepup = payload.stepup ?? await performHomePasskeyStepUp('home.software.uninstall', {
      tenant_id: customerId.trim(),
      device_id: deviceId.trim(),
      package_id: payload.package_id.trim(),
      version: payload.version.trim(),
      target_count: 1,
      target_ids: [deviceId.trim()],
    });
    return apiPost<ApiCreateSignedCommandResponse>(
      `/api/v1/home/portal/devices/${encodeURIComponent(deviceId)}/remove-app`,
      { package_id: payload.package_id.trim(), version: payload.version.trim(), stepup },
    );
  },
  createClient: (payload: {
    name: string;
    country: string;
    contact_person?: string;
    contact_email: string;
    support_email?: string;
    alert_email?: string;
    is_self: boolean;
  }) => apiPost<ApiClient>('/api/v1/clients', payload),
  updateClient: (
    clientId: string,
    payload: {
      name?: string;
      country?: string;
      contact_person?: string;
      contact_email?: string;
      support_email?: string;
      alert_email?: string;
      default_modules?: Record<string, boolean>;
    }
  ) => apiPatch<ApiClient>(`/api/v1/clients/${encodeURIComponent(clientId)}`, payload),
  clientDashboard: (clientId: string) =>
    apiGet<ApiClientDashboard>(`/api/v1/clients/${encodeURIComponent(clientId)}/dashboard`),
  getClientPatches: (clientId: string) =>
    apiGet<ApiPatchesResponse>(`/api/v1/clients/${encodeURIComponent(clientId)}/patches`),
  getFleetPatches: () => apiGet<ApiPatchesResponse>('/api/v1/patches'),
  getClientCVEs: (clientId: string, severity?: string, exploited?: boolean) => {
    const params = new URLSearchParams();
    if (severity) params.set('severity', severity);
    if (exploited) params.set('exploited', 'true');
    const query = params.toString() ? `?${params.toString()}` : '';
    return apiGet<ApiCVEClientResponse>(`/api/v1/clients/${encodeURIComponent(clientId)}/cves${query}`);
  },
  getFleetCVEs: (severity?: string, exploited?: boolean) => {
    const params = new URLSearchParams();
    if (severity) params.set('severity', severity);
    if (exploited) params.set('exploited', 'true');
    const query = params.toString() ? `?${params.toString()}` : '';
    return apiGet<ApiCVEFleetResponse>(`/api/v1/cves${query}`);
  },
  getDeviceCVEs: (clientId: string, deviceId: string, severity?: string, exploited?: boolean) => {
    const params = new URLSearchParams();
    if (severity) params.set('severity', severity);
    if (exploited) params.set('exploited', 'true');
    const query = params.toString() ? `?${params.toString()}` : '';
    return apiGet<ApiCVEDeviceResponse>(`/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/cves${query}`);
  },
  getCVEAffectedDevices: (clientId: string, cveId: string) =>
    apiGet<ApiCVEAffectedDevicesResponse>(`/api/v1/clients/${encodeURIComponent(clientId)}/cves/${encodeURIComponent(cveId)}/devices`),
  createSoftwareUpgradeCommand: async (clientId: string, payload: {
    targets: string[];
    package_id: string;
    source: string;
    target_version: string;
    installer_sha256: string;
    ttl_seconds?: number;
  }) => {
    const stepup = await performPasskeyStepUp('software.upgrade', {
      client_id: clientId.trim(),
      package_id: payload.package_id.trim(),
      source: payload.source,
      target_version: payload.target_version.trim(),
      target_count: payload.targets.length,
    });
    return apiPost<ApiCreateSignedCommandResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/commands/software-upgrade`,
      { ...payload, stepup }
    );
  },
  getClientDetections: (clientId: string) =>
    apiGet<ApiDetectionsResponse>(`/api/v1/clients/${encodeURIComponent(clientId)}/detections`),
  getFleetDetections: () => apiGet<ApiDetectionsResponse>('/api/v1/detections'),
  getAudit: (before?: number) =>
    apiGet<ApiAuditListResponse>(before ? `/api/v1/audit?before=${encodeURIComponent(String(before))}` : '/api/v1/audit'),
  getClientAudit: (clientId: string, before?: number) =>
    apiGet<ApiAuditListResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/audit${before ? `?before=${encodeURIComponent(String(before))}` : ''}`
    ),
  listTokens: (clientId: string) =>
    apiGet<{ tokens: ApiEnrollmentToken[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/tokens`
    ),
  revokeToken: (clientId: string, tokenId: string) =>
    apiPost<ApiEnrollmentToken>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/tokens/${encodeURIComponent(tokenId)}/revoke`,
      {}
    ),
  generateInstaller: (
    clientId: string,
    label: string,
    maxUses: number,
    ttlHours: number,
    requireApproval: boolean,
    stepup: ApiStepUpProof,
    servers?: string[]
  ) =>
    apiPost<ApiInstallerBundle>(`/api/v1/clients/${encodeURIComponent(clientId)}/installer`, {
      label,
      max_uses: maxUses,
      ttl_hours: ttlHours,
      require_approval: requireApproval,
      ...(servers && servers.length > 0 ? { servers } : {}),
      stepup,
    }),
  createInstallCode: (
    clientId: string,
    kind: 'windows' | 'linux',
    label: string,
    maxUses: number,
    ttlHours: number,
    requireApproval: boolean,
    stepup: ApiStepUpProof,
    servers?: string[]
  ) =>
    apiPost<ApiInstallCodeResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/install-codes`,
      {
        kind,
        label,
        max_uses: maxUses,
        ttl_hours: ttlHours,
        require_approval: requireApproval,
        ...(servers && servers.length > 0 ? { servers } : {}),
        stepup,
      }
    ),
  listDevices: (clientId: string) =>
    apiGet<{ devices: ApiDevice[] }>(`/api/v1/clients/${encodeURIComponent(clientId)}/devices`),
  getDevice: (clientId: string, deviceId: string) =>
    apiGet<ApiDevice>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}`
    ),
  approveDevice: (clientId: string, deviceId: string, stepup: ApiStepUpProof) =>
    apiPost<ApiDevice>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/approve`,
      { stepup }
    ),
  requestOwnerKeyApproval: (clientId: string, deviceId: string, stepup: ApiStepUpProof) =>
    apiPost<{ pending: boolean; request_id: string; device_id: string; expires_at: string }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/owner-key-approval`,
      { stepup }
    ),
  revokeDevice: (clientId: string, deviceId: string, stepup: ApiStepUpProof) =>
    apiPost<ApiDevice>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/revoke`,
      { stepup }
    ),
  updateDeviceModules: (clientId: string, deviceId: string, modules: Record<string, boolean>) =>
    apiPatch<ApiDevice>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/modules`,
      { modules }
    ),
  listReleases: () => apiGet<{ releases: ApiAgentRelease[] }>('/api/v1/releases'),
  getClientRollout: (clientId: string) =>
    apiGet<ApiClientRolloutPolicy>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/rollout`
    ),
  saveClientRollout: (
    clientId: string,
    mode: 'automatic' | 'pinned' | 'paused',
    pinnedReleaseId?: string
  ) =>
    apiPut<ApiClientRolloutPolicy>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/rollout`,
      {
        mode,
        ...(mode === 'pinned' && pinnedReleaseId ? { pinned_release_id: pinnedReleaseId } : {}),
      }
    ),
  uploadReleaseBundle: async (bundleB64: string, bundleSha256: string) => {
    const stepup = await performPasskeyStepUp('release.upload', { bundle_sha256: bundleSha256 });
    return apiPost<ApiAgentRelease>('/api/v1/releases', {
      bundle_b64: bundleB64,
      stepup,
    });
  },
  getPolicy: (clientId: string) =>
    apiGet<ApiPolicy>(`/api/v1/clients/${encodeURIComponent(clientId)}/policies`),
  savePolicy: (clientId: string, payload: { name: string; template: 'recommended' | 'strict'; modules: Record<string, boolean> }) =>
    apiPut<ApiPolicy>(`/api/v1/clients/${encodeURIComponent(clientId)}/policies`, payload),

  // Policy template APIs (B-055)
  listPolicyTemplates: () =>
    apiGet<{ templates: ApiPolicyTemplate[] }>('/api/v1/policy-templates'),
  getPolicyTemplate: (templateId: string) =>
    apiGet<ApiPolicyTemplate>(`/api/v1/policy-templates/${encodeURIComponent(templateId)}`),
  createPolicyTemplate: (payload: { name: string; description: string; settings: Record<string, unknown> }, stepup: ApiStepUpProof) =>
    apiPost<ApiPolicyTemplate>('/api/v1/policy-templates', { ...payload, stepup }),
  updatePolicyTemplate: (templateId: string, payload: { name: string; description: string; settings: Record<string, unknown> }, changeSummary: string, stepup: ApiStepUpProof) =>
    apiPatch<ApiPolicyTemplate>(`/api/v1/policy-templates/${encodeURIComponent(templateId)}?change_summary=${encodeURIComponent(changeSummary)}`, { ...payload, stepup }),
  deletePolicyTemplate: (templateId: string, stepup: ApiStepUpProof) =>
    requestJSON<{ ok: boolean }>('DELETE', `/api/v1/policy-templates/${encodeURIComponent(templateId)}`, { stepup }),
  listPolicyTemplateVersions: (templateId: string) =>
    apiGet<{ versions: ApiPolicyTemplateVersion[] }>(`/api/v1/policy-templates/${encodeURIComponent(templateId)}/versions`),
  getPolicyTemplateVersion: (templateId: string, version: number) =>
    apiGet<ApiPolicyTemplateVersion>(`/api/v1/policy-templates/${encodeURIComponent(templateId)}/versions/${encodeURIComponent(String(version))}`),
  rollbackPolicyTemplate: (templateId: string, payload: { target_version: number; change_summary: string }) =>
    apiPost<ApiPolicyTemplate>(`/api/v1/policy-templates/${encodeURIComponent(templateId)}/rollback`, payload),

  // Application control with WDAC supplemental policies
  getAppControlSettings: (templateId: string) =>
    apiGet<ApiAppControlSettings>(`/api/v1/policy-templates/${encodeURIComponent(templateId)}/app-control`),
  updateAppControlSettings: (templateId: string, payload: { mode: AppControlMode; audit_period_days?: number; allow_list?: ApiAppControlAllowListEntry[]; change_summary: string; stepup?: ApiStepUpProof }) =>
    apiPatch<ApiAppControlSettings>(`/api/v1/policy-templates/${encodeURIComponent(templateId)}/app-control`, payload),
  listAppControlAllowList: (templateId: string) =>
    apiGet<{ entries: ApiAppControlAllowListEntry[] }>(`/api/v1/policy-templates/${encodeURIComponent(templateId)}/app-control/allow-list`),
  addAppControlAllowListEntry: (templateId: string, entry: ApiAppControlAllowListEntry) =>
    apiPost<ApiAppControlAllowListEntry>(`/api/v1/policy-templates/${encodeURIComponent(templateId)}/app-control/allow-list`, entry),
  deleteAppControlAllowListEntry: (templateId: string, entryId: string) =>
    requestJSON<{ ok: boolean }>('DELETE', `/api/v1/policy-templates/${encodeURIComponent(templateId)}/app-control/allow-list/${encodeURIComponent(entryId)}`, {}),

  // Client-scoped application control
  listAppControlAuditEvents: (clientId: string, params?: { template_id?: string; device_id?: string; limit?: number }) => {
    const search = new URLSearchParams();
    if (params?.template_id) search.set('template_id', params.template_id);
    if (params?.device_id) search.set('device_id', params.device_id);
    if (params?.limit) search.set('limit', String(params.limit));
    const query = search.toString() ? `?${search.toString()}` : '';
    return apiGet<{ events: ApiAppControlAuditEvent[] }>(`/api/v1/clients/${encodeURIComponent(clientId)}/app-control/audit${query}`);
  },
  listDeviceAppControlState: (clientId: string) =>
    apiGet<{ states: ApiDeviceAppControlState[] }>(`/api/v1/clients/${encodeURIComponent(clientId)}/app-control/state`),

  // Client policy assignment
  getClientPolicyAssignment: (clientId: string) =>
    apiGet<{ assigned: boolean; assignment?: ApiClientPolicyAssignment }>(`/api/v1/clients/${encodeURIComponent(clientId)}/policy-assignment`),
  setClientPolicyAssignment: async (clientId: string, payload: { template_id: string; template_version: number }, deviceIds: string[]) => {
    const sortedDeviceIds = deviceIds.map((d) => d.trim().toLowerCase()).sort();
    const encoder = new TextEncoder();
    const deviceIdsJson = JSON.stringify(sortedDeviceIds);
    const hashBuffer = await crypto.subtle.digest('SHA-256', encoder.encode(deviceIdsJson));
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    const deviceIdsSha256 = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
    const stepup = await performPasskeyStepUp('policy.assign', {
      client_id: clientId.trim(),
      template_id: payload.template_id.trim(),
      template_version: payload.template_version,
      device_ids_sha256: deviceIdsSha256,
    });
    return apiPut<ApiClientPolicyAssignment>(`/api/v1/clients/${encodeURIComponent(clientId)}/policy-assignment`, { ...payload, stepup });
  },

  // Device policy override
  getDevicePolicyOverride: (clientId: string, deviceId: string) =>
    apiGet<{ overridden: boolean; override?: ApiDevicePolicyOverride }>(`/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/policy-override`),
  setDevicePolicyOverride: async (clientId: string, deviceId: string, payload: { template_id: string; template_version: number }) => {
    const stepup = await performPasskeyStepUp('policy.override.set', {
      client_id: clientId.trim(),
      device_id: deviceId.trim(),
      template_id: payload.template_id.trim(),
      template_version: payload.template_version,
    });
    return apiPut<ApiDevicePolicyOverride>(`/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/policy-override`, { ...payload, stepup });
  },
  deleteDevicePolicyOverride: async (clientId: string, deviceId: string) => {
    const stepup = await performPasskeyStepUp('policy.override.delete', {
      client_id: clientId.trim(),
      device_id: deviceId.trim(),
    });
    return requestJSON<{ ok: boolean }>('DELETE', `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/policy-override`, { stepup });
  },

  listAlerts: (clientId: string) =>
    apiGet<{ alerts: ApiAlert[] }>(`/api/v1/clients/${encodeURIComponent(clientId)}/alerts`),
  ackAlert: (clientId: string, alertId: string) =>
    apiPost<ApiAlert>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/alerts/${encodeURIComponent(alertId)}/ack`,
      {}
    ),
  smtpPresets: () => apiGet<{ presets: ApiSMTPPreset[] }>('/api/v1/settings/smtp/presets'),
  getServerAddresses: () => apiGet<ApiServerAddressSettings>('/api/v1/settings/server-addresses'),
  saveServerAddresses: async (payload: {
    public_name: string;
    public_agent_port: number;
    extra_names: string[];
    confirm_bare_ip: boolean;
  }) => {
    const stepup = await performPasskeyStepUp('settings.server_addresses', {
      public_name: payload.public_name.trim().toLowerCase(),
      public_agent_port: payload.public_agent_port,
      ...(payload.extra_names.length > 0
        ? { extra_names: [...payload.extra_names].sort() }
        : {}),
      ...(payload.confirm_bare_ip ? { confirm_bare_ip: true } : {}),
    });
    return apiPut<ApiServerAddressSettings>('/api/v1/settings/server-addresses', {
      ...payload,
      stepup,
    });
  },
  testServerAddresses: () =>
    apiPost<{ results: ApiServerAddressProbeResult[] }>('/api/v1/settings/server-addresses/test', {}),
  listSignedCommands: (clientId: string) =>
    apiGet<{ commands: ApiSignedCommand[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/commands`
    ),
  createSignedCommand: (
    clientId: string,
    payload: { targets: string[]; action: string; params?: Record<string, unknown> }
  ) =>
    apiPost<ApiCreateSignedCommandResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/commands`,
      {
        targets: payload.targets,
        action: payload.action,
        params: payload.params ?? {},
      }
    ),
  listRemoteActionPasskeys: async (): Promise<string[]> => {
    const trust = await apiGet<{ root_authenticators?: Array<{ key_id: string }> }>('/api/v1/commands/trust');
    return (trust.root_authenticators ?? []).map((r) => r.key_id);
  },
  hasRemoteActionPasskey: async (): Promise<boolean> => {
    try {
      const trust = await apiGet<{ root_authenticators?: Array<{ key_id: string }> }>('/api/v1/commands/trust');
      return (trust.root_authenticators ?? []).length > 0;
    } catch {
      return true;
    }
  },
  signCommandWithPasskey: async (
    clientId: string,
    commandId: string,
    challengeB64URL: string,
    envelope: ApiSignedCommand['envelope']
  ): Promise<ApiSignedCommand> => {
    await assertChallengeMatchesEnvelope(envelope, challengeB64URL);
    if (!window.PublicKeyCredential || !navigator.credentials) {
      throw new Error('Passkey signing is not available in this browser.');
    }
    // The remote action key is not discoverable, so name the registered keys explicitly.
    let allow: PublicKeyCredentialDescriptor[];
    try {
      const trust = await apiGet<{ root_authenticators?: Array<{ key_id: string }> }>('/api/v1/commands/trust');
      allow = (trust.root_authenticators ?? []).map((r) => ({ type: 'public-key' as const, id: base64UrlToBytes(r.key_id) }));
    } catch {
      allow = [];
    }
    if (allow.length === 0) {
      throw new Error('No remote action passkey is registered yet. Open Account (top right menu), find Remote action passkey, register one, then enrol the computers again.');
    }
    const assertion = (await navigator.credentials.get({
      publicKey: {
        challenge: base64UrlToBytes(challengeB64URL),
        allowCredentials: allow,
        userVerification: 'required',
        timeout: 60000,
      },
    })) as PublicKeyCredential | null;
    if (!assertion) {
      throw new Error('Passkey signing was cancelled.');
    }
    const resp = assertion.response as AuthenticatorAssertionResponse;
    const toB64Url = (buf: ArrayBuffer): string =>
      bytesToBase64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    return apiPost<ApiSignedCommand>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/commands/${encodeURIComponent(commandId)}/sign`,
      {
        key_id: assertion.id,
        authenticator_data: toB64Url(resp.authenticatorData),
        client_data_json: toB64Url(resp.clientDataJSON),
        signature: toB64Url(resp.signature),
      }
    );
  },
  registerRootAuthenticator: (payload: { key_id: string; public_key_spki: string; stepup: ApiStepUpProof }) =>
    apiPost<{ key_id: string }>('/api/v1/commands/roots', payload),
  cancelSignedCommand: (clientId: string, commandId: string) =>
    apiPost<ApiSignedCommand>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/commands/${encodeURIComponent(commandId)}/cancel`,
      {}
    ),
  requestDiagBundle: (clientId: string, deviceId: string, upload: boolean) =>
    apiPost<ApiSignedCommand>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/commands`,
      {
        targets: [deviceId],
        action: 'diag.bundle',
        params: { upload },
      }
    ),
  downloadSupportBundle: () =>
    apiGetBlob('/api/v1/support-bundle'),
  getClientEmailSettings: (clientId: string) =>
    apiGet<ApiClientEmailSettings>(`/api/v1/clients/${encodeURIComponent(clientId)}/email`),
  saveClientEmailSettings: (clientId: string, payload: { display_name: string; reply_to: string }) =>
    apiPut<ApiClientEmailSettings>(`/api/v1/clients/${encodeURIComponent(clientId)}/email`, payload),
  listClientSites: (clientId: string) =>
    apiGet<{ sites: ApiClientSite[] }>(`/api/v1/clients/${encodeURIComponent(clientId)}/sites`),
  createClientSite: (clientId: string, name: string) =>
    apiPost<ApiClientSite>(`/api/v1/clients/${encodeURIComponent(clientId)}/sites`, { name }),
  renameClientSite: (clientId: string, siteId: string, name: string) =>
    apiPatch<ApiClientSite>(`/api/v1/clients/${encodeURIComponent(clientId)}/sites/${encodeURIComponent(siteId)}`, { name }),
  deleteClientSite: async (clientId: string, siteId: string) => {
    const stepup = await performPasskeyStepUp('site.delete', {
      client_id: clientId,
      site_id: siteId
    });
    return requestJSON<{ deleted: boolean; id: string }>(
      'DELETE',
      `/api/v1/clients/${encodeURIComponent(clientId)}/sites/${encodeURIComponent(siteId)}`,
      { stepup }
    );
  },
  listClientRecipients: (clientId: string) =>
    apiGet<{ recipients: ApiClientRecipient[] }>(`/api/v1/clients/${encodeURIComponent(clientId)}/recipients`),
  createClientRecipient: (clientId: string, payload: { name: string; email: string; alert_categories: string[]; report_types: string[]; min_severity: string }) =>
    apiPost<ApiClientRecipient>(`/api/v1/clients/${encodeURIComponent(clientId)}/recipients`, payload),
  updateClientRecipient: (clientId: string, recipientId: string, payload: { name?: string; email?: string; alert_categories?: string[]; report_types?: string[]; min_severity?: string }) =>
    apiPatch<ApiClientRecipient>(`/api/v1/clients/${encodeURIComponent(clientId)}/recipients/${encodeURIComponent(recipientId)}`, payload),
  deleteClientRecipient: (clientId: string, recipientId: string) =>
    requestJSON<{ deleted: boolean; id: string }>(
      'DELETE',
      `/api/v1/clients/${encodeURIComponent(clientId)}/recipients/${encodeURIComponent(recipientId)}`,
      {}
    ),
  getClientMSPNotes: (clientId: string) =>
    apiGet<ApiClientMSPNotes>(`/api/v1/clients/${encodeURIComponent(clientId)}/msp-notes`),
  saveClientMSPNotes: (clientId: string, notes: string) =>
    apiPut<ApiClientMSPNotes>(`/api/v1/clients/${encodeURIComponent(clientId)}/msp-notes`, { notes }),

  // Usage export per Client for MSP billing
  listClientUsageExports: (clientId: string) =>
    apiGet<ApiUsageExportsResponse>(`/api/v1/clients/${encodeURIComponent(clientId)}/usage`),
  computeUsageExport: (clientId: string, year: number, month: number) =>
    apiPost<ApiUsageExport>(`/api/v1/clients/${encodeURIComponent(clientId)}/usage/compute`, { year, month }),
  exportUsageCSV: (year?: number, month?: number) => {
    const params = new URLSearchParams();
    if (year) params.set('year', String(year));
    if (month) params.set('month', String(month));
    const query = params.toString() ? `?${params.toString()}` : '';
    return apiGetBlob(`/api/v1/usage/export${query}`, { Accept: 'text/csv' });
  },

  // White label branding
  getMSPBranding: () =>
    apiGet<ApiMSPBranding>('/api/v1/branding/msp'),
  saveMSPBranding: (payload: { name?: string; colour?: string }, stepup: ApiStepUpProof) =>
    apiPut<ApiMSPBranding>('/api/v1/branding/msp', { ...payload, stepup }),
  uploadMSPLogo: (file: File, stepup: ApiStepUpProof, logoSHA256: string) => {
    const formData = new FormData();
    formData.append('logo', file);
    formData.append('stepup', JSON.stringify(stepup));
    formData.append('target', JSON.stringify({ logo_sha256: logoSHA256 }));
    return requestJSON<ApiUploadLogoResponse>('POST', '/api/v1/branding/msp/logo', formData, {
      // Don't set Content-Type, let browser set it with boundary
    });
  },
  deleteMSPLogo: (stepup: ApiStepUpProof) =>
    requestJSON<ApiDeleteLogoResponse>('DELETE', '/api/v1/branding/msp/logo', { stepup }),

  getClientFeatures: (clientId: string) =>
    apiGet<{ features: ApiClientFeature[] }>(`/api/v1/clients/${encodeURIComponent(clientId)}/features`),
  setClientFeature: (clientId: string, flag: string, enabled: boolean) =>
    apiPut<{ features: ApiClientFeature[] }>(`/api/v1/clients/${encodeURIComponent(clientId)}/features`, { flag, enabled }),
  getClientBranding: (clientId: string) =>
    apiGet<ApiClientBranding>(`/api/v1/clients/${encodeURIComponent(clientId)}/branding`),
  uploadClientLogo: (clientId: string, file: File, stepup: ApiStepUpProof, logoSHA256: string) => {
    const formData = new FormData();
    formData.append('logo', file);
    formData.append('stepup', JSON.stringify(stepup));
    formData.append('target', JSON.stringify({ client_id: clientId, logo_sha256: logoSHA256 }));
    return requestJSON<ApiUploadLogoResponse>('POST', `/api/v1/clients/${encodeURIComponent(clientId)}/branding/logo`, formData, {});
  },
  deleteClientLogo: (clientId: string, stepup: ApiStepUpProof) =>
    requestJSON<ApiDeleteLogoResponse>('DELETE', `/api/v1/clients/${encodeURIComponent(clientId)}/branding/logo`, { stepup }),

  getSMTP: () => apiGet<ApiSMTPSettings>('/api/v1/settings/smtp'),
  saveSMTP: (payload: Partial<ApiSMTPSettings>, stepup: ApiStepUpProof) =>
    apiPut<ApiSMTPSettings>('/api/v1/settings/smtp', { ...payload, stepup }),
  testSMTP: (to: string) =>
    apiPost<{ sent: boolean; to: string }>('/api/v1/settings/smtp/test', { to }),

  // Feature flags (installation-scoped, Owner only with step-up)
  getFeatureFlags: () => apiGet<ApiFeatureFlags>('/api/v1/settings/feature-flags'),
  setFeatureFlag: (flag: string, enabled: boolean, stepup: ApiStepUpProof) =>
    apiPut<ApiFeatureFlags>('/api/v1/settings/feature-flags', { flag, enabled, stepup }),

  getOIDCSettings: () => apiGet<ApiOIDCSettingsResponse>('/api/v1/settings/oidc'),
  saveOIDCProvider: (payload: ApiSaveOIDCRequest) =>
    apiPut<ApiOIDCProvider>('/api/v1/settings/oidc', payload),
  deleteOIDCProvider: (payload: {
    scope: 'installation' | 'client';
    client_id?: string;
    stepup: ApiStepUpProof;
  }) =>
    requestJSON<{ deleted: boolean; scope: string; client_id?: string }>(
      'DELETE',
      '/api/v1/settings/oidc',
      payload
    ),
  listHealthExemptions: (clientId?: string) =>
    apiGet<{ exemptions: ApiHealthExemption[] }>(
      clientId
        ? `/api/v1/clients/${encodeURIComponent(clientId)}/health/exemptions`
        : '/api/v1/health/exemptions'
    ),
  createHealthExemption: async (payload: {
    client_id: string;
    device_id?: string;
    rule_id: string;
    reason: string;
    compensating_control?: string;
    expires_days: number;
  }): Promise<ApiHealthExemption> => {
    const stepupTarget: Record<string, unknown> = {
      client_id: payload.client_id.trim(),
      rule_id: payload.rule_id.trim(),
      expires_days: payload.expires_days,
    };
    if (payload.device_id && payload.device_id.trim() !== '') {
      stepupTarget.device_id = payload.device_id.trim();
    }
    const stepup = await performPasskeyStepUp('health.exempt.create', stepupTarget);
    return apiPost<ApiHealthExemption>(
      `/api/v1/clients/${encodeURIComponent(payload.client_id)}/health/exemptions`,
      {
        device_id: payload.device_id?.trim() || undefined,
        rule_id: payload.rule_id.trim(),
        reason: payload.reason.trim(),
        compensating_control: payload.compensating_control?.trim() || undefined,
        expires_days: payload.expires_days,
        stepup,
      }
    );
  },
  revokeHealthExemption: (clientId: string, exemptionId: string) =>
    requestJSON<{ revoked: boolean; id: string }>(
      'DELETE',
      `/api/v1/clients/${encodeURIComponent(clientId)}/health/exemptions/${encodeURIComponent(exemptionId)}`,
      {}
    ),
  listUSBExceptions: (clientId?: string) =>
    apiGet<{ exceptions: ApiUSBException[] }>(
      clientId
        ? `/api/v1/clients/${encodeURIComponent(clientId)}/usb/exceptions`
        : '/api/v1/usb/exceptions'
    ),
  createUSBException: async (payload: {
    client_id: string;
    device_id?: string;
    mode: 'allow' | 'read_only';
    reason: string;
    compensating_control?: string;
    expires_days: number;
  }): Promise<ApiUSBException> => {
    const stepupTarget: Record<string, unknown> = {
      client_id: payload.client_id.trim(),
      mode: payload.mode,
      expires_days: payload.expires_days,
    };
    if (payload.device_id && payload.device_id.trim() !== '') {
      stepupTarget.device_id = payload.device_id.trim();
    }
    const stepup = await performPasskeyStepUp('usb.exception.create', stepupTarget);
    return apiPost<ApiUSBException>(
      `/api/v1/clients/${encodeURIComponent(payload.client_id)}/usb/exceptions`,
      {
        device_id: payload.device_id?.trim() || undefined,
        mode: payload.mode,
        reason: payload.reason.trim(),
        compensating_control: payload.compensating_control?.trim() || undefined,
        expires_days: payload.expires_days,
        stepup,
      }
    );
  },
  revokeUSBException: (clientId: string, exceptionId: string) =>
    requestJSON<{ revoked: boolean; id: string }>(
      'DELETE',
      `/api/v1/clients/${encodeURIComponent(clientId)}/usb/exceptions/${encodeURIComponent(exceptionId)}`,
      {}
    ),

  // B-036 B-043 Web filtering policies
  getClientWebPolicy: (clientId: string) =>
    apiGet<ApiWebPolicy>(`/api/v1/clients/${encodeURIComponent(clientId)}/web-policy`),
  getDeviceWebPolicy: (clientId: string, deviceId: string) =>
    apiGet<ApiWebPolicy>(`/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/web-policy`),
  listClientWebPolicies: (clientId: string) =>
    apiGet<{ policies: ApiWebPolicy[] }>(`/api/v1/clients/${encodeURIComponent(clientId)}/web-policies`),
  upsertClientWebPolicy: async (clientId: string, payload: {
    mode: 'off' | 'audit' | 'block';
    feeds?: string[];
    block_list?: string[];
    allow_list?: string[];
    categories?: Record<string, boolean>;
    allow_local_exceptions?: boolean;
    version: number;
  }): Promise<ApiWebPolicy> => {
    const stepupTarget = {
      client_id: clientId.trim(),
      scope: 'client',
      mode: payload.mode,
      version: payload.version,
    };
    const stepup = await performPasskeyStepUp('web.policy.update', stepupTarget);
    return apiPut<ApiWebPolicy>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/web-policy`,
      {
        ...payload,
        stepup,
      }
    );
  },
  upsertDeviceWebPolicy: async (clientId: string, deviceId: string, payload: {
    mode: 'off' | 'audit' | 'block';
    feeds?: string[];
    block_list?: string[];
    allow_list?: string[];
    categories?: Record<string, boolean>;
    allow_local_exceptions?: boolean;
    version: number;
  }): Promise<ApiWebPolicy> => {
    const stepupTarget = {
      client_id: clientId.trim(),
      device_id: deviceId.trim(),
      scope: 'device',
      mode: payload.mode,
      version: payload.version,
    };
    const stepup = await performPasskeyStepUp('web.policy.update', stepupTarget);
    return apiPut<ApiWebPolicy>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/web-policy`,
      {
        ...payload,
        stepup,
      }
    );
  },

  // B-036 B-043 Web access requests
  listWebAccessRequests: (clientId: string, status?: string) =>
    apiGet<{ requests: ApiWebAccessRequest[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/web-requests${status ? `?status=${encodeURIComponent(status)}` : ''}`
    ),
  listFleetWebAccessRequests: (status?: string) =>
    apiGet<{ requests: ApiWebAccessRequest[] }>(
      `/api/v1/web-requests${status ? `?status=${encodeURIComponent(status)}` : ''}`
    ),
  getWebPolicyCategories: () =>
    apiGet<{ categories: Array<{ id: string; label: string; description: string }> }>(
      `/api/v1/web-policy/categories`
    ),
  approveWebAccessRequest: async (clientId: string, requestId: string, payload: {
    scope: 'device' | 'client';
    expires_days: number;
  }): Promise<ApiWebAccessRequest> => {
    const stepupTarget = {
      client_id: clientId.trim(),
      request_id: requestId.trim(),
      scope: payload.scope,
      expires_days: payload.expires_days,
    };
    const stepup = await performPasskeyStepUp('web.request.approve', stepupTarget);
    return apiPost<ApiWebAccessRequest>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/web-requests/${encodeURIComponent(requestId)}/approve`,
      { ...payload, stepup }
    );
  },
  declineWebAccessRequest: async (clientId: string, requestId: string): Promise<ApiWebAccessRequest> => {
    const stepupTarget = {
      client_id: clientId.trim(),
      request_id: requestId.trim(),
    };
    const stepup = await performPasskeyStepUp('web.request.decline', stepupTarget);
    return apiPost<ApiWebAccessRequest>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/web-requests/${encodeURIComponent(requestId)}/decline`,
      { stepup }
    );
  },

  // B-035 firewall profiles and rules
  listDeviceFirewallRules: (clientId: string, deviceId: string) =>
    apiGet<{ rules: ApiFirewallRule[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/firewall/rules`
    ),
  createDeviceFirewallRule: async (clientId: string, deviceId: string, payload: {
    profile: 'domain' | 'private' | 'public';
    direction: 'inbound' | 'outbound';
    action: 'allow' | 'block';
    name: string;
    description?: string;
    local_address?: string;
    remote_address?: string;
    protocol: 'tcp' | 'udp' | 'any' | 'icmpv4' | 'icmpv6';
    local_port?: string;
    remote_port?: string;
    interface_types?: string;
    enabled?: boolean;
    ruru_owned?: boolean;
  }) => {
    const stepupTarget = {
      client_id: clientId.trim(),
      device_id: deviceId.trim(),
      profile: payload.profile,
      direction: payload.direction,
      action: payload.action,
      name: payload.name.trim(),
    };
    const stepup = await performPasskeyStepUp('firewall.rule.create', stepupTarget);
    return apiPost<ApiFirewallRule>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/firewall/rules`,
      {
        ...payload,
        stepup,
      }
    );
  },
  updateDeviceFirewallRule: async (clientId: string, deviceId: string, ruleId: string, payload: Partial<{
    profile: 'domain' | 'private' | 'public';
    direction: 'inbound' | 'outbound';
    action: 'allow' | 'block';
    name: string;
    description: string;
    local_address: string;
    remote_address: string;
    protocol: 'tcp' | 'udp' | 'any' | 'icmpv4' | 'icmpv6';
    local_port: string;
    remote_port: string;
    interface_types: string;
    enabled: boolean;
  }>) => {
    const stepupTarget = {
      client_id: clientId.trim(),
      device_id: deviceId.trim(),
      rule_id: ruleId.trim(),
      profile: payload.profile,
      direction: payload.direction,
      action: payload.action,
      name: payload.name?.trim(),
    };
    const stepup = await performPasskeyStepUp('firewall.rule.update', stepupTarget);
    return apiPatch<ApiFirewallRule>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/firewall/rules/${encodeURIComponent(ruleId)}`,
      {
        ...payload,
        stepup,
      }
    );
  },
  deleteDeviceFirewallRule: async (clientId: string, deviceId: string, ruleId: string) => {
    const stepupTarget = {
      client_id: clientId.trim(),
      device_id: deviceId.trim(),
      rule_id: ruleId.trim(),
    };
    const stepup = await performPasskeyStepUp('firewall.rule.delete', stepupTarget);
    return requestJSON<{ deleted: boolean; id: string }>(
      'DELETE',
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/firewall/rules/${encodeURIComponent(ruleId)}`,
      { stepup }
    );
  },
  listDeviceFirewallProfiles: (clientId: string, deviceId: string) =>
    apiGet<{ profiles: ApiFirewallProfile[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/firewall/profiles`
    ),
  upsertDeviceFirewallProfile: async (clientId: string, deviceId: string, payload: {
    profile: 'domain' | 'private' | 'public';
    enabled: boolean;
    default_inbound: 'allow' | 'block';
    default_outbound: 'allow' | 'block';
    ruru_managed?: boolean;
  }) => {
    const stepupTarget = {
      client_id: clientId.trim(),
      device_id: deviceId.trim(),
      profile: payload.profile,
      enabled: payload.enabled,
      default_inbound: payload.default_inbound,
      default_outbound: payload.default_outbound,
    };
    const stepup = await performPasskeyStepUp('firewall.profile.update', stepupTarget);
    return apiPut<ApiFirewallProfile>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/firewall/profiles`,
      {
        ...payload,
        stepup,
      }
    );
  },

  // B-024 Windows Update approval, rings, maintenance windows
  listUpdateApprovals: (clientId: string) =>
    apiGet<{ approvals: ApiUpdateApproval[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/updates/approvals`
    ),
  setUpdateApproval: async (clientId: string, payload: { kb: string; title?: string; severity?: string; decision: UpdateDecision }) => {
    const stepupTarget = {
      client_id: clientId.trim(),
      kb: payload.kb.trim().toUpperCase(),
      decision: payload.decision,
    };
    const stepup = await performPasskeyStepUp('update.approval', stepupTarget);
    return apiPut<ApiUpdateApproval>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/updates/approvals`,
      {
        kb: payload.kb.trim().toUpperCase(),
        title: payload.title?.trim(),
        severity: payload.severity?.trim(),
        decision: payload.decision,
        stepup,
      }
    );
  },
  listUpdateRings: (clientId: string) =>
    apiGet<{ rings: ApiUpdateRing[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/updates/rings`
    ),
  createUpdateRing: async (clientId: string, payload: { name: string; description?: string; order_index?: number; site_id?: string; tags?: string[]; device_ids?: string[] }) => {
    const stepupTarget = {
      client_id: clientId.trim(),
      name: payload.name.trim(),
      description: (payload.description ?? '').trim().slice(0, 512),
      order_index: payload.order_index ?? 0,
      ...ringStepUpExtras(payload),
    };
    const stepup = await performPasskeyStepUp('update.ring.create', stepupTarget);
    return apiPost<ApiUpdateRing>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/updates/rings`,
      { ...payload, stepup }
    );
  },
  updateUpdateRing: async (clientId: string, ringId: string, payload: Partial<ApiUpdateRing>) => {
    const p = payload as { name?: string; description?: string; order_index?: number; site_id?: string; tags?: string[]; device_ids?: string[] };
    const stepupTarget = {
      client_id: clientId.trim(),
      ring_id: ringId.trim(),
      ...(p.name?.trim() ? { name: p.name.trim() } : {}),
      ...(p.description?.trim() ? { description: p.description.trim().slice(0, 512) } : {}),
      ...(p.order_index ? { order_index: p.order_index } : {}),
      ...ringStepUpExtras(p),
    };
    const stepup = await performPasskeyStepUp('update.ring.update', stepupTarget);
    return apiPatch<ApiUpdateRing>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/updates/rings/${encodeURIComponent(ringId)}`,
      { ...payload, stepup }
    );
  },
  deleteUpdateRing: async (clientId: string, ringId: string) => {
    const stepup = await performPasskeyStepUp('update.ring.delete', {
      client_id: clientId.trim(),
      ring_id: ringId.trim(),
    });
    return requestJSON<{ deleted: boolean; id: string }>(
      'DELETE',
      `/api/v1/clients/${encodeURIComponent(clientId)}/updates/rings/${encodeURIComponent(ringId)}`,
      { stepup }
    );
  },
  listMaintenanceWindows: (clientId: string) =>
    apiGet<{ windows: ApiMaintenanceWindow[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/updates/windows`
    ),
  createMaintenanceWindow: async (clientId: string, payload: Omit<ApiMaintenanceWindow, 'id' | 'client_id' | 'created_at' | 'updated_at'>) => {
    const p = payload as Record<string, unknown>;
    const stepupTarget = {
      client_id: clientId.trim(),
      name: payload.name.trim(),
      description: String(p.description ?? '').trim().slice(0, 512),
      schedule_type: p.schedule_type ?? '',
      window_start_utc: String(p.window_start_utc ?? '').trim(),
      window_end_utc: String(p.window_end_utc ?? '').trim(),
      reboot_policy: p.reboot_policy ?? '',
      reboot_notice_minutes: Number(p.reboot_notice_minutes ?? 0),
      reboot_force_after_minutes: Number(p.reboot_force_after_minutes ?? 0),
      deadline_days: Number(p.deadline_days ?? 0),
      enabled: Boolean(p.enabled),
      ...windowStepUpOptional(p),
    };
    const stepup = await performPasskeyStepUp('update.window.create', stepupTarget);
    return apiPost<ApiMaintenanceWindow>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/updates/windows`,
      { ...payload, stepup }
    );
  },
  updateMaintenanceWindow: async (clientId: string, windowId: string, payload: Partial<ApiMaintenanceWindow>) => {
    const p = payload as Record<string, unknown>;
    const str = (k: string) => (typeof p[k] === 'string' ? (p[k] as string).trim() : '');
    const num = (k: string) => (typeof p[k] === 'number' ? (p[k] as number) : 0);
    const stepupTarget = {
      client_id: clientId.trim(),
      window_id: windowId.trim(),
      ...(str('name') ? { name: str('name') } : {}),
      ...(str('description') ? { description: str('description').slice(0, 512) } : {}),
      ...(str('schedule_type') ? { schedule_type: str('schedule_type') } : {}),
      ...(str('window_start_utc') ? { window_start_utc: str('window_start_utc') } : {}),
      ...(str('window_end_utc') ? { window_end_utc: str('window_end_utc') } : {}),
      ...(str('reboot_policy') ? { reboot_policy: str('reboot_policy') } : {}),
      ...(num('reboot_notice_minutes') ? { reboot_notice_minutes: num('reboot_notice_minutes') } : {}),
      ...(num('reboot_force_after_minutes') ? { reboot_force_after_minutes: num('reboot_force_after_minutes') } : {}),
      ...(num('deadline_days') ? { deadline_days: num('deadline_days') } : {}),
      ...(typeof p.enabled === 'boolean' ? { enabled: p.enabled } : {}),
      ...windowStepUpOptional(p),
    };
    const stepup = await performPasskeyStepUp('update.window.update', stepupTarget);
    return apiPatch<ApiMaintenanceWindow>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/updates/windows/${encodeURIComponent(windowId)}`,
      { ...payload, stepup }
    );
  },
  deleteMaintenanceWindow: async (clientId: string, windowId: string) => {
    const stepup = await performPasskeyStepUp('update.window.delete', {
      client_id: clientId.trim(),
      window_id: windowId.trim(),
    });
    return requestJSON<{ deleted: boolean; id: string }>(
      'DELETE',
      `/api/v1/clients/${encodeURIComponent(clientId)}/updates/windows/${encodeURIComponent(windowId)}`,
      { stepup }
    );
  },
  listDeviceUpdateStatus: (clientId: string, filter?: ApiUpdateStatusFilter) => {
    const params = new URLSearchParams();
    if (filter?.device_id) params.set('device_id', filter.device_id);
    if (filter?.kb) params.set('kb', filter.kb);
    if (filter?.status) params.set('status', filter.status);
    if (filter?.ring_id) params.set('ring_id', filter.ring_id);
    const query = params.toString() ? `?${params.toString()}` : '';
    return apiGet<{ statuses: ApiDeviceUpdateStatus[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/updates/status${query}`
    );
  },
  recalculateRingAssignments: (clientId: string) =>
    apiPost<{ devices_updated: number }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/updates/ring-assignments/recalculate`,
      {}
    ),
  createWindowsUpdateCommand: async (clientId: string, payload: {
    targets: string[];
    kb: string;
    title?: string;
    severity?: string;
    reboot_policy?: 'never' | 'if_required' | 'always';
    ttl_seconds?: number;
  }) => {
    const targetIds = normalizeTargetIds(payload.targets);
    const stepup = await performPasskeyStepUp('windows_update.install', {
      client_id: clientId.trim(),
      device_id: targetIds[0],
      kb: payload.kb.trim().toUpperCase(),
      title: (payload.title ?? '').trim(),
      severity: (payload.severity ?? '').trim(),
      target_count: targetIds.length,
      target_ids: targetIds,
    });
    const created = await apiPost<ApiCreateSignedCommandResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/updates/install`,
      {
        ...payload,
        kb: payload.kb.trim().toUpperCase(),
        stepup,
      }
    );
    // A new command stays pending until the admin passkey signs it, so sign it now.
    assertFreshEnvelope(created);
    const signed = await ruruApi.signCommandWithPasskey(
      clientId,
      created.command.command_id,
      created.challenge_b64url,
      created.command.envelope
    );
    return { ...created, command: signed };
  },

  // Software catalogue
  listSoftwareCatalogue: () =>
    apiGet<{ entries: ApiSoftwareCatalogueEntry[] }>('/api/v1/software-catalogue'),
  createSoftwareCatalogueEntry: async (payload: {
    package_id: string;
    source: 'winget' | 'msstore';
    version: string;
    installer_sha256: string;
    display_name: string;
    publisher?: string;
    description?: string;
    is_enabled?: boolean;
  }) => {
    const stepup = await performPasskeyStepUp('software.catalogue.create', {
      package_id: payload.package_id.trim(),
      source: payload.source,
      version: payload.version.trim(),
    });
    return apiPost<ApiSoftwareCatalogueEntry>('/api/v1/software-catalogue', { ...payload, stepup });
  },
  getSoftwareCatalogueEntry: (entryId: string) =>
    apiGet<ApiSoftwareCatalogueEntry>(`/api/v1/software-catalogue/${encodeURIComponent(entryId)}`),
  updateSoftwareCatalogueEntry: (entryId: string, payload: Partial<ApiSoftwareCatalogueEntry>) =>
    apiPatch<ApiSoftwareCatalogueEntry>(`/api/v1/software-catalogue/${encodeURIComponent(entryId)}`, payload),
  deleteSoftwareCatalogueEntry: (entryId: string) =>
    requestJSON<{ deleted: boolean; id: string }>(
      'DELETE',
      `/api/v1/software-catalogue/${encodeURIComponent(entryId)}`,
      {}
    ),

  // Per-Client allowed catalogue entries
  listClientSoftwareCatalogue: (clientId: string) =>
    apiGet<{ entries: ApiClientSoftwareCatalogueEntry[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/software-catalogue`
    ),
  addClientSoftwareCatalogueEntry: async (clientId: string, catalogueId: string) => {
    const stepup = await performPasskeyStepUp('software.catalogue.client_add', {
      client_id: clientId.trim(),
      catalogue_id: catalogueId.trim(),
    });
    return apiPost<ApiClientSoftwareCatalogueEntry>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/software-catalogue`,
      { catalogue_id: catalogueId, stepup }
    );
  },
  removeClientSoftwareCatalogueEntry: (clientId: string, entryId: string) =>
    requestJSON<{ deleted: boolean; id: string }>(
      'DELETE',
      `/api/v1/clients/${encodeURIComponent(clientId)}/software-catalogue/${encodeURIComponent(entryId)}`,
      {}
    ),

  // Software install/uninstall signed commands
  createSoftwareInstallCommand: async (clientId: string, payload: {
    targets: string[];
    package_id: string;
    source: 'winget' | 'msstore';
    version: string;
    installer_sha256: string;
    ttl_seconds?: number;
  }) => {
    const targetIds = normalizeTargetIds(payload.targets);
    const stepup = await performPasskeyStepUp('software.install', {
      client_id: clientId.trim(),
      package_id: payload.package_id.trim(),
      source: payload.source,
      version: payload.version.trim(),
      installer_sha256: payload.installer_sha256.trim().toLowerCase(),
      target_count: targetIds.length,
      target_ids: targetIds,
    });
    return apiPost<ApiCreateSignedCommandResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/software/install`,
      { ...payload, stepup }
    );
  },
  createSoftwareUninstallCommand: async (clientId: string, payload: {
    targets: string[];
    source?: 'msi' | 'winget';
    msi_product_code?: string;
    package_id?: string;
    display_name?: string;
    publisher?: string;
    version: string;
    uninstall_string?: string;
    ttl_seconds?: number;
  }) => {
    const targetIds = normalizeTargetIds(payload.targets);
    const stepUpPackageId = (payload.source === 'msi' ? payload.msi_product_code : payload.package_id) ?? '';
    const stepup = await performPasskeyStepUp('software.uninstall', {
      client_id: clientId.trim(),
      package_id: stepUpPackageId.trim(),
      version: payload.version.trim(),
      target_count: targetIds.length,
      target_ids: targetIds,
    });
    const created = await apiPost<ApiCreateSignedCommandResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/software/uninstall`,
      { ...payload, stepup }
    );
    // A new command stays pending until the admin passkey signs it, so sign it now.
    assertFreshEnvelope(created);
    const signed = await ruruApi.signCommandWithPasskey(
      clientId,
      created.command.command_id,
      created.challenge_b64url,
      created.command.envelope
    );
    return { ...created, command: signed };
  },
  listSoftwareCommandResults: (clientId: string, deviceId: string) =>
    apiGet<{ results: ApiSoftwareCommandResult[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/software-results`
    ),

  // B-060 Password Vault
  listVaultHeaders: () =>
    apiGet<{ personal: ApiVaultHeader[]; client: ApiVaultHeader[] }>('/api/v1/vault/headers'),
  createVaultHeader: (payload: {
    vault_type: 'personal' | 'client';
    client_id?: string;
    device_key_id: string;
    argon2_params: Record<string, unknown>;
    master_key_salt: string;
    recovery_salt: string;
    vek_nonce: string;
    wrapped_vek: string;
    recovery_wrapped_vek?: string;
  }) =>
    apiPost<ApiVaultHeader>('/api/v1/vault/headers', payload),
  getVaultHeader: (id: string) =>
    apiGet<ApiVaultHeader>(`/api/v1/vault/headers/${encodeURIComponent(id)}`),
  listVaultItems: (
    vaultHeaderId: string,
    vaultType: 'personal' | 'client' = 'personal',
    includeDeleted = false,
  ) => {
    const params = new URLSearchParams({
      vault_header_id: vaultHeaderId,
      vault_type: vaultType,
    });
    if (includeDeleted) params.set('include_deleted', 'true');
    return apiGet<{ items: ApiVaultItem[] }>(`/api/v1/vault/items?${params.toString()}`);
  },
  createVaultItem: (item: Omit<ApiVaultItem, 'tenant_id' | 'user_id' | 'created_at' | 'updated_at' | 'deleted_at'>) =>
    apiPost<ApiVaultItem>('/api/v1/vault/items', item),
  deleteVaultItem: (
    itemId: string,
    vaultHeaderId: string,
    vaultType: 'personal' | 'client',
    permanent = false,
  ) => {
    const params = new URLSearchParams({
      vault_header_id: vaultHeaderId,
      vault_type: vaultType,
    });
    if (permanent) params.set('permanent', 'true');
    return requestJSON<{ deleted?: boolean; permanent?: boolean; id: string }>(
      'DELETE',
      `/api/v1/vault/items/${encodeURIComponent(itemId)}?${params.toString()}`,
      {},
    );
  },
  syncVault: (payload: {
    vault_header_id: string;
    vault_type: 'personal' | 'client';
    since_version: number;
    items?: ApiVaultItemSyncEntry[];
    personal_header?: Partial<ApiVaultHeader>;
    client_header?: Partial<ApiVaultHeader>;
  }) =>
    apiPost<{
      items: ApiVaultItem[];
      personal_header?: ApiVaultHeader;
      client_header?: ApiVaultHeader;
      server_version: number;
    }>('/api/v1/vault/sync', payload),
  authorizeVaultPlainExport: async (
    vaultHeaderId: string,
    vaultType: 'personal' | 'client',
  ) => {
    const stepup = await performPasskeyStepUp('vault.plain_export', {
      vault_header_id: vaultHeaderId,
    });
    return apiPost<{ authorized: boolean }>('/api/v1/vault/export/plain-authorize', {
      vault_header_id: vaultHeaderId,
      vault_type: vaultType,
      stepup,
    });
  },
  auditRecoveryUse: (vaultHeaderId: string, vaultType: 'personal' | 'client' = 'personal') =>
    apiPost<{ ok: boolean }>('/api/v1/vault/recovery/audit', {
      vault_header_id: vaultHeaderId,
      vault_type: vaultType,
    }),
  listClientVaultMembers: (clientVaultId: string) =>
    apiGet<ApiListClientVaultMembersResponse>(`/api/v1/vault/client/${encodeURIComponent(clientVaultId)}/members`),
  removeClientVaultMember: async (clientVaultId: string, userId: string, stepup: ApiStepUpProof) => {
    const res = await requestJSON<ApiAddClientVaultMemberResponse>(
      'DELETE',
      `/api/v1/vault/client/${encodeURIComponent(clientVaultId)}/members/${encodeURIComponent(userId)}`,
      { stepup }
    );
    return res.member;
  },
  rotateClientVaultCVKWithMembers: async (clientVaultId: string, payload: ApiRotateClientVaultCVKWithMembersRequest) => {
    return apiPost<{ items: ApiVaultItem[]; header?: ApiVaultHeader; server_version: number }>(
      `/api/v1/vault/client/${encodeURIComponent(clientVaultId)}/rotate-cvk`,
      payload
    );
  },

  // Device monitoring and alerting
  // Monitor templates (installation-scoped)
  listMonitorTemplates: () =>
    apiGet<{ templates: ApiMonitorTemplate[] }>('/api/v1/monitor-templates'),
  getMonitorTemplate: (templateId: string) =>
    apiGet<{ template: ApiMonitorTemplate; monitors: ApiTemplateMonitor[] }>(
      `/api/v1/monitor-templates/${encodeURIComponent(templateId)}`
    ),
  createMonitorTemplate: async (payload: { name: string; description: string }) => {
    const stepup = await performPasskeyStepUp('monitor.template.create', {
      name: payload.name.trim(),
    });
    return apiPost<ApiMonitorTemplate>('/api/v1/monitor-templates', { ...payload, stepup });
  },
  updateMonitorTemplate: async (templateId: string, payload: { name: string; description: string }) => {
    const stepup = await performPasskeyStepUp('monitor.template.update', {
      template_id: templateId.trim(),
      name: payload.name.trim(),
    });
    return apiPatch<ApiMonitorTemplate>(
      `/api/v1/monitor-templates/${encodeURIComponent(templateId)}`,
      { ...payload, stepup }
    );
  },
  deleteMonitorTemplate: async (templateId: string) => {
    const stepup = await performPasskeyStepUp('monitor.template.delete', {
      template_id: templateId.trim(),
    });
    return requestJSON<{ deleted: boolean; id: string }>(
      'DELETE',
      `/api/v1/monitor-templates/${encodeURIComponent(templateId)}`,
      { stepup }
    );
  },

  // Template monitors (installation-scoped)
  listTemplateMonitors: (templateId: string) =>
    apiGet<{ monitors: ApiTemplateMonitor[] }>(
      `/api/v1/monitor-templates/${encodeURIComponent(templateId)}/monitors`
    ),
  createTemplateMonitor: async (templateId: string, payload: Omit<ApiTemplateMonitor, 'id' | 'template_id' | 'created_at' | 'updated_at'>) => {
    const stepup = await performPasskeyStepUp('monitor.template.monitor_create', {
      template_id: templateId.trim(),
      kind: payload.kind,
    });
    return apiPost<ApiTemplateMonitor>(
      `/api/v1/monitor-templates/${encodeURIComponent(templateId)}/monitors`,
      { ...payload, stepup }
    );
  },
  updateTemplateMonitor: async (templateId: string, monitorId: string, payload: Partial<ApiTemplateMonitor>) => {
    const stepup = await performPasskeyStepUp('monitor.template.monitor_update', {
      template_id: templateId.trim(),
      monitor_id: monitorId.trim(),
    });
    return apiPatch<ApiTemplateMonitor>(
      `/api/v1/monitor-templates/${encodeURIComponent(templateId)}/monitors/${encodeURIComponent(monitorId)}`,
      { ...payload, stepup }
    );
  },
  deleteTemplateMonitor: async (templateId: string, monitorId: string) => {
    const stepup = await performPasskeyStepUp('monitor.template.monitor_delete', {
      template_id: templateId.trim(),
      monitor_id: monitorId.trim(),
    });
    return requestJSON<{ deleted: boolean; id: string }>(
      'DELETE',
      `/api/v1/monitor-templates/${encodeURIComponent(templateId)}/monitors/${encodeURIComponent(monitorId)}`,
      { stepup }
    );
  },

  // Notification channels
  listNotificationChannels: (clientId: string) =>
    apiGet<{ channels: ApiNotificationChannel[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/notification-channels`
    ),
  createNotificationChannel: async (clientId: string, payload: Omit<ApiNotificationChannel, 'id' | 'tenant_id' | 'created_at' | 'updated_at'>) => {
    const stepup = await performPasskeyStepUp('notification.channel.create', {
      client_id: clientId.trim(),
      channel_type: payload.channel_type,
      name: payload.name.trim(),
    });
    return apiPost<ApiNotificationChannel>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/notification-channels`,
      { ...payload, stepup }
    );
  },
  updateNotificationChannel: async (clientId: string, channelId: string, payload: Partial<ApiNotificationChannel>) => {
    const stepup = await performPasskeyStepUp('notification.channel.update', {
      client_id: clientId.trim(),
      channel_id: channelId.trim(),
    });
    return apiPatch<ApiNotificationChannel>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/notification-channels/${encodeURIComponent(channelId)}`,
      { ...payload, stepup }
    );
  },
  deleteNotificationChannel: async (clientId: string, channelId: string) => {
    const stepup = await performPasskeyStepUp('notification.channel.delete', {
      client_id: clientId.trim(),
      channel_id: channelId.trim(),
    });
    return requestJSON<{ deleted: boolean; id: string }>(
      'DELETE',
      `/api/v1/clients/${encodeURIComponent(clientId)}/notification-channels/${encodeURIComponent(channelId)}`,
      { stepup }
    );
  },
  testNotificationChannel: async (clientId: string, channelId: string) => {
    const stepup = await performPasskeyStepUp('notification.channel.test', {
      client_id: clientId.trim(),
      channel_id: channelId.trim(),
    });
    return apiPost<{ success: boolean; message: string }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/notification-channels/${encodeURIComponent(channelId)}/test`,
      { stepup }
    );
  },

  // Email connectors (read-only mail security posture)
  listEmailConnectors: (clientId: string) =>
    apiGet<{ connectors: ApiEmailConnector[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/email-connectors`
    ),
  getEmailConnector: (clientId: string, connectorId: string) =>
    apiGet<ApiEmailConnector>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/email-connectors/${encodeURIComponent(connectorId)}`
    ),
  createEmailConnector: async (clientId: string, payload: Omit<ApiEmailConnector, 'id' | 'tenant_id' | 'created_at' | 'updated_at' | 'has_secret' | 'secret_last4'> & { secret?: string }) => {
    const stepup = await performPasskeyStepUp('email.connector.create', {
      tenant_id: clientId.trim(),
      connector_type: payload.connector_type,
      name: payload.name.trim(),
    });
    return apiPost<ApiEmailConnector>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/email-connectors`,
      { ...payload, stepup }
    );
  },
  updateEmailConnector: async (clientId: string, connectorId: string, payload: Partial<ApiEmailConnector> & { secret?: string }) => {
    // The server asks for a passkey only when the secret or the enabled flag changes, and binds it to the saved type and secret state.
    let stepup: ApiStepUpProof | undefined;
    if (payload.secret || payload.enabled !== undefined) {
      const existing = await ruruApi.getEmailConnector(clientId, connectorId);
      stepup = await performPasskeyStepUp('email.connector.update', {
        tenant_id: clientId.trim(),
        connector_id: connectorId.trim(),
        connector_type: existing.connector_type,
        has_secret: existing.has_secret,
      });
    }
    return apiPatch<ApiEmailConnector>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/email-connectors/${encodeURIComponent(connectorId)}`,
      { ...payload, stepup }
    );
  },
  deleteEmailConnector: async (clientId: string, connectorId: string) => {
    const stepup = await performPasskeyStepUp('email.connector.delete', {
      tenant_id: clientId.trim(),
      connector_id: connectorId.trim(),
    });
    return requestJSON<{ deleted: boolean; id: string }>(
      'DELETE',
      `/api/v1/clients/${encodeURIComponent(clientId)}/email-connectors/${encodeURIComponent(connectorId)}`,
      { stepup }
    );
  },
  testEmailConnector: async (clientId: string, connectorId: string) => {
    const stepup = await performPasskeyStepUp('email.connector.test', {
      tenant_id: clientId.trim(),
      connector_id: connectorId.trim(),
    });
    return apiPost<{ ok: boolean; result: string }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/email-connectors/${encodeURIComponent(connectorId)}/test`,
      { stepup }
    );
  },

  // Alert rules
  listAlertRules: (clientId: string) =>
    apiGet<{ rules: ApiAlertRule[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/alert-rules`
    ),
  createAlertRule: async (clientId: string, payload: Omit<ApiAlertRule, 'id' | 'tenant_id' | 'created_at' | 'updated_at'>) => {
    const stepup = await performPasskeyStepUp('alert.rule.create', {
      client_id: clientId.trim(),
      name: payload.name.trim(),
    });
    return apiPost<ApiAlertRule>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/alert-rules`,
      { ...payload, stepup }
    );
  },
  updateAlertRule: async (clientId: string, ruleId: string, payload: Partial<ApiAlertRule>) => {
    const stepup = await performPasskeyStepUp('alert.rule.update', {
      client_id: clientId.trim(),
      rule_id: ruleId.trim(),
    });
    return apiPatch<ApiAlertRule>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/alert-rules/${encodeURIComponent(ruleId)}`,
      { ...payload, stepup }
    );
  },
  deleteAlertRule: async (clientId: string, ruleId: string) => {
    const stepup = await performPasskeyStepUp('alert.rule.delete', {
      client_id: clientId.trim(),
      rule_id: ruleId.trim(),
    });
    return requestJSON<{ deleted: boolean; id: string }>(
      'DELETE',
      `/api/v1/clients/${encodeURIComponent(clientId)}/alert-rules/${encodeURIComponent(ruleId)}`,
      { stepup }
    );
  },

  // Alert rule matches
  listAlertRuleMatches: (clientId: string, params?: { status?: string; limit?: number }) => {
    const search = new URLSearchParams();
    if (params?.status) search.set('status', params.status);
    if (params?.limit) search.set('limit', String(params.limit));
    const query = search.toString() ? `?${search.toString()}` : '';
    return apiGet<{ matches: ApiAlertRuleMatch[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/alert-rule-matches${query}`
    );
  },

  // Notification deliveries
  listNotificationDeliveries: (clientId: string, limit?: number) => {
    const params = limit ? `?limit=${encodeURIComponent(String(limit))}` : '';
    return apiGet<{ deliveries: ApiNotificationDelivery[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/notification-deliveries${params}`
    );
  },

  // B-065 Script library (MSP-scoped, Owner only)
  listScriptLibrary: () =>
    apiGet<{ scripts: ApiScriptLibrary[] }>('/api/v1/script-library'),
  createScriptLibrary: (payload: {
    name: string;
    description?: string;
    script_type: ScriptType;
    tenant_id: string;
  }) =>
    apiPost<ApiScriptLibrary>('/api/v1/script-library', {
      name: payload.name.trim(),
      description: payload.description?.trim() ?? '',
      script_type: payload.script_type,
      tenant_id: payload.tenant_id.trim(),
    }),
  getScriptLibrary: (scriptId: string) =>
    apiGet<ApiScriptLibrary>(`/api/v1/script-library/${encodeURIComponent(scriptId)}`),
  updateScriptLibrary: (scriptId: string, payload: { name?: string; description?: string }) =>
    apiPatch<ApiScriptLibrary>(`/api/v1/script-library/${encodeURIComponent(scriptId)}`, {
      ...(payload.name !== undefined ? { name: payload.name.trim() } : {}),
      ...(payload.description !== undefined ? { description: payload.description.trim() } : {}),
    }),
  deleteScriptLibrary: (scriptId: string) =>
    requestJSON<{ deleted: boolean; id: string }>(
      'DELETE',
      `/api/v1/script-library/${encodeURIComponent(scriptId)}`
    ),
  listScriptVersions: (scriptId: string) =>
    apiGet<{ versions: ApiScriptVersion[] }>(`/api/v1/script-library/${encodeURIComponent(scriptId)}/versions`),
  createScriptVersion: (scriptId: string, payload: { content: string; params_schema?: Record<string, unknown> }) =>
    apiPost<ApiScriptVersion>(`/api/v1/script-library/${encodeURIComponent(scriptId)}/versions`, {
      content: payload.content,
      ...(payload.params_schema !== undefined ? { params_schema: payload.params_schema } : {}),
    }),
  getScriptVersion: (scriptId: string, version: number) =>
    apiGet<ApiScriptVersion>(`/api/v1/script-library/${encodeURIComponent(scriptId)}/versions/${encodeURIComponent(String(version))}`),
  listClientScriptLibrary: (clientId: string) =>
    apiGet<{ scripts: ApiScriptLibrary[] }>(`/api/v1/clients/${encodeURIComponent(clientId)}/script-library`),

  // B-065 Script execution (Client-scoped)
  createScriptRunCommand: async (clientId: string, payload: {
    targets: string[];
    script_id: string;
    version: number;
    params?: Record<string, unknown>;
    ttl_seconds?: number;
  }) => {
    const targetIds = normalizeTargetIds(payload.targets);
    const paramsSha256 = await sha256Hex(stableStringify(payload.params ?? {}));
    const stepup = await performPasskeyStepUp('script.run', {
      client_id: clientId.trim(),
      script_id: payload.script_id.trim(),
      version: payload.version,
      target_count: targetIds.length,
      target_ids: targetIds,
      params_sha256: paramsSha256,
    });
    const created = await apiPost<ApiCreateScriptRunResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/scripts/run`,
      { ...payload, stepup }
    );
    // A new command stays pending until the admin passkey signs it, so sign it now.
    assertFreshEnvelope(created);
    const signed = await ruruApi.signCommandWithPasskey(
      clientId,
      created.command.command_id,
      created.challenge_b64url,
      created.command.envelope
    );
    return { ...created, command: signed };
  },
  listScriptExecutions: (clientId: string, limit?: number) =>
    apiGet<{ executions: ApiScriptExecution[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/scripts/executions${limit ? `?limit=${encodeURIComponent(String(limit))}` : ''}`
    ),
  listDeviceScriptExecutions: (clientId: string, deviceId: string, limit?: number) =>
    apiGet<{ executions: ApiScriptExecution[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/scripts/executions${limit ? `?limit=${encodeURIComponent(String(limit))}` : ''}`
    ),

  // RMM remote background tools (Client-scoped). Kill and restart require a
  // passkey step-up; list, read and browse are read-only signed commands.
  rmmListProcesses: async (clientId: string, payload: {
    targets: string[];
    process_name_filter?: string;
    ttl_seconds?: number;
  }) => {
    const targetIds = normalizeTargetIds(payload.targets);
    return signRmmCommand(clientId, await apiPost<ApiCreateSignedCommandResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/rmm/processes/list`,
      { targets: targetIds, process_name_filter: payload.process_name_filter, ttl_seconds: payload.ttl_seconds }
    ));
  },
  rmmKillProcess: async (clientId: string, payload: {
    targets: string[];
    process_name: string;
    ttl_seconds?: number;
  }) => {
    const targetIds = normalizeTargetIds(payload.targets);
    const stepup = await performPasskeyStepUp('process.kill', {
      client_id: clientId.trim(),
      process_name: payload.process_name.trim(),
      target_count: targetIds.length,
      target_ids: targetIds,
    });
    return signRmmCommand(clientId, await apiPost<ApiCreateSignedCommandResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/rmm/processes/kill`,
      { targets: targetIds, process_name: payload.process_name.trim(), ttl_seconds: payload.ttl_seconds, stepup }
    ));
  },
  rmmListServices: async (clientId: string, payload: {
    targets: string[];
    service_name_filter?: string;
    ttl_seconds?: number;
  }) => {
    const targetIds = normalizeTargetIds(payload.targets);
    return signRmmCommand(clientId, await apiPost<ApiCreateSignedCommandResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/rmm/services/list`,
      { targets: targetIds, service_name_filter: payload.service_name_filter, ttl_seconds: payload.ttl_seconds }
    ));
  },
  rmmRestartService: async (clientId: string, payload: {
    targets: string[];
    service_name: string;
    ttl_seconds?: number;
  }) => {
    const targetIds = normalizeTargetIds(payload.targets);
    const stepup = await performPasskeyStepUp('service.restart', {
      client_id: clientId.trim(),
      service_name: payload.service_name.trim(),
      target_count: targetIds.length,
      target_ids: targetIds,
    });
    return signRmmCommand(clientId, await apiPost<ApiCreateSignedCommandResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/rmm/services/restart`,
      { targets: targetIds, service_name: payload.service_name.trim(), ttl_seconds: payload.ttl_seconds, stepup }
    ));
  },
  rmmReadEventLog: async (clientId: string, payload: {
    targets: string[];
    log_name: string;
    max_entries?: number;
    ttl_seconds?: number;
  }) => {
    const targetIds = normalizeTargetIds(payload.targets);
    return signRmmCommand(clientId, await apiPost<ApiCreateSignedCommandResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/rmm/eventlog/read`,
      { targets: targetIds, log_name: payload.log_name.trim(), max_entries: payload.max_entries, ttl_seconds: payload.ttl_seconds }
    ));
  },
  rmmBrowseFiles: async (clientId: string, payload: {
    targets: string[];
    path: string;
    ttl_seconds?: number;
  }) => {
    const targetIds = normalizeTargetIds(payload.targets);
    return signRmmCommand(clientId, await apiPost<ApiCreateSignedCommandResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/rmm/files/browse`,
      { targets: targetIds, path: payload.path.trim(), ttl_seconds: payload.ttl_seconds }
    ));
  },
  rmmListResults: (clientId: string, deviceId: string, limit?: number) =>
    apiGet<{ results: ApiRMMCommandResult[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/rmm/results${limit ? `?limit=${encodeURIComponent(String(limit))}` : ''}`
    ),

  // BitLocker (Client-scoped)
  listBitlockerDriveStatus: (clientId: string, deviceId: string) =>
    apiGet<{ drives: ApiBitLockerDriveStatus[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/bitlocker/drives`
    ),
  listBitlockerRecoveryKeys: (clientId: string, deviceId: string) =>
    apiGet<{ keys: ApiBitLockerRecoveryKey[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/bitlocker/keys`
    ),
  revealBitlockerRecoveryKey: async (clientId: string, deviceId: string, keyId: string, stepup: ApiStepUpProof, reason: string) =>
    apiPost<ApiBitLockerKeyRevealResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/bitlocker/keys/${encodeURIComponent(keyId)}/reveal`,
      { reason, stepup }
    ),
  listBitlockerKeyAccessAudit: (clientId: string, deviceId: string, keyId: string) =>
    apiGet<{ audit: ApiBitLockerKeyAccessAudit[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/bitlocker/keys/${encodeURIComponent(keyId)}/audit`
    ),
  createBitlockerEnableCommand: (clientId: string, payload: {
    targets: string[];
    mount: string;
    encryption_method: string;
    tpm_required: boolean;
    warning_days: number;
    recovery_key_escrow: boolean;
  }) =>
    apiPost<ApiCreateSignedCommandResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/bitlocker/enable`,
      {
        targets: payload.targets,
        params: {
          mount: payload.mount,
          encryption_method: payload.encryption_method,
          tpm_required: payload.tpm_required,
          warning_days: payload.warning_days,
          recovery_key_escrow: payload.recovery_key_escrow,
        },
      }
    ),
  createBitlockerDisableCommand: async (clientId: string, deviceId: string, mount: string) => {
    const normMount = mount.trim().toUpperCase();
    const stepup = await performPasskeyStepUp('bitlocker.disable', {
      client_id: clientId,
      device_id: deviceId,
      mount: normMount,
    });
    return apiPost<ApiCreateSignedCommandResponse>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/bitlocker/disable`,
      {
        device_id: deviceId,
        mount: normMount,
        stepup,
      }
    );
  },
  listRemoteSessions: (clientId: string, deviceId: string) =>
    apiGet<{ sessions: ApiRemoteSession[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/remote-sessions?device_id=${encodeURIComponent(deviceId)}`
    ),
  createRemoteSession: async (
    clientId: string,
    payload: { device_id: string; mode: 'attended' | 'unattended' }
  ) => {
    const stepup = await performPasskeyStepUp('device.remote_session', {
      client_id: clientId,
      device_id: payload.device_id,
      mode: payload.mode,
    });
    return apiPost<ApiRemoteSession>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/remote-sessions`,
      {
        device_id: payload.device_id,
        mode: payload.mode,
        stepup,
      }
    );
  },
  endRemoteSession: (clientId: string, sessionId: string, endReason = 'ended_by_admin') =>
    apiPost<ApiRemoteSession>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/remote-sessions/${encodeURIComponent(sessionId)}/end`,
      { end_reason: endReason }
    ),

  // B-058 Shadow copy schedules and ransomware restore
  listShadowCopySchedules: (clientId: string) =>
    apiGet<{ schedules: ApiShadowCopySchedule[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/shadow-copy/schedules`
    ),
  createShadowCopySchedule: (clientId: string, payload: {
    device_id: string;
    volume_path: string;
    schedule_cron: string;
    max_storage_pct?: number;
  }) =>
    apiPost<ApiShadowCopySchedule>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/shadow-copy/schedules`,
      payload
    ),
  getShadowCopySchedule: (clientId: string, scheduleId: string) =>
    apiGet<ApiShadowCopySchedule>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/shadow-copy/schedules/${encodeURIComponent(scheduleId)}`
    ),
  updateShadowCopySchedule: (clientId: string, scheduleId: string, payload: {
    schedule_cron?: string;
    enabled?: boolean;
    max_storage_pct?: number;
  }) =>
    apiPatch<ApiShadowCopySchedule>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/shadow-copy/schedules/${encodeURIComponent(scheduleId)}`,
      payload
    ),
  deleteShadowCopySchedule: (clientId: string, scheduleId: string) =>
    requestJSON<{ status: string }>('DELETE',
      `/api/v1/clients/${encodeURIComponent(clientId)}/shadow-copy/schedules/${encodeURIComponent(scheduleId)}`,
      {}
    ),
  listShadowCopies: (clientId: string, deviceId: string, limit?: number) => {
    const params = new URLSearchParams();
    if (limit) params.set('limit', String(limit));
    const query = params.toString() ? `?${params.toString()}` : '';
    return apiGet<{ shadow_copies: ApiShadowCopy[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/${encodeURIComponent(deviceId)}/shadow-copies${query}`
    );
  },
  getShadowCopy: (clientId: string, copyId: string) =>
    apiGet<ApiShadowCopy>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/devices/{deviceId}/shadow-copies/${encodeURIComponent(copyId)}`
    ),
  createRansomwareRestoreRequest: async (clientId: string, payload: {
    alert_id: string;
    shadow_copy_id: string;
    process_guid: string;
    process_name: string;
    files_to_restore: Array<{ path: string; size: number; modified_at: string }>;
    device_id: string;
  }) => {
    const params = new URLSearchParams();
    params.set('device_id', payload.device_id);
    return apiPost<ApiRansomwareRestoreRequest>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/ransomware-restore?${params.toString()}`,
      {
        alert_id: payload.alert_id,
        shadow_copy_id: payload.shadow_copy_id,
        process_guid: payload.process_guid,
        process_name: payload.process_name,
        files_to_restore: payload.files_to_restore,
      }
    );
  },
  listRansomwareRestoreRequests: (clientId: string, limit?: number) => {
    const params = new URLSearchParams();
    if (limit) params.set('limit', String(limit));
    const query = params.toString() ? `?${params.toString()}` : '';
    return apiGet<{ requests: ApiRansomwareRestoreRequest[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/ransomware-restore${query}`
    );
  },
  getRansomwareRestoreRequest: (clientId: string, requestId: string) =>
    apiGet<ApiRansomwareRestoreRequest>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/ransomware-restore/${encodeURIComponent(requestId)}`
    ),
  approveRansomwareRestoreRequest: async (clientId: string, requestId: string, stepup: ApiStepUpProof) =>
    apiPost<ApiRansomwareRestoreRequest>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/ransomware-restore/${encodeURIComponent(requestId)}/approve`,
      { stepup }
    ),
  getRansomwareRestoreResults: (clientId: string, requestId: string) =>
    apiGet<{ results: ApiRansomwareRestoreResult[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/ransomware-restore/${encodeURIComponent(requestId)}/results`
    ),

  // Home sign-up, onboarding, privacy, retention
  getHomeSignupOIDCProviders: () =>
    apiGet<{ providers: ApiHomeSignupOIDCProvider[] }>('/api/v1/home/signup/oidc/providers'),
  homeSignupPasskeyBegin: (email: string) =>
    apiPost<{ challenge_id: string; challenge: string }>('/api/v1/home/signup/passkey/begin', { email }),
  homeSignupTOTPBegin: (email: string) =>
    apiPost<{ secret: string; otpauth_uri: string }>('/api/v1/home/signup/totp/begin', { email }),
  createHomeCustomerWithPassword: (payload: {
    email: string;
    family_name: string;
    country: string;
    password: string;
    passkey?: { challenge_id: string; client_data_json: string; attestation_object: string };
    totp_code?: string;
    recaptcha_token?: string;
  }) =>
    apiPost<{ message: string; tenant_id: string }>('/api/v1/home/signup/password', payload),
  listConsentRecords: (tenantId: string) =>
    apiGet<{ records: ApiConsentRecord[] }>(`/api/v1/clients/${encodeURIComponent(tenantId)}/consent`),
  createConsentRecord: (tenantId: string, payload: { version: string; kind: 'privacy' | 'terms' | 'marketing' | 'dpa' }) =>
    apiPost<ApiConsentRecord>(`/api/v1/clients/${encodeURIComponent(tenantId)}/consent`, payload),
  listKidsProfiles: (tenantId: string, deviceId: string) =>
    apiGet<{ profiles: ApiKidsProfile[] }>(`/api/v1/clients/${encodeURIComponent(tenantId)}/kids-profiles?device_id=${encodeURIComponent(deviceId)}`),
  createKidsProfile: (tenantId: string, payload: {
    device_id: string;
    windows_user: string;
    display_name: string;
    birth_year?: number;
    web_policy_mode?: 'off' | 'audit' | 'block';
    block_categories?: string[];
    allow_list?: string[];
    block_list?: string[];
    safe_search?: boolean;
    youtube_restrict?: boolean;
  }) =>
    apiPost<ApiKidsProfile>(`/api/v1/clients/${encodeURIComponent(tenantId)}/kids-profiles`, payload),
  getKidsProfile: (tenantId: string, profileId: string) =>
    apiGet<ApiKidsProfile>(`/api/v1/clients/${encodeURIComponent(tenantId)}/kids-profiles/${encodeURIComponent(profileId)}`),
  updateKidsProfile: (tenantId: string, profileId: string, payload: Partial<ApiKidsProfile>) =>
    apiPatch<ApiKidsProfile>(`/api/v1/clients/${encodeURIComponent(tenantId)}/kids-profiles/${encodeURIComponent(profileId)}`, payload),
  deleteKidsProfile: (tenantId: string, profileId: string) =>
    requestJSON<{ deleted: boolean }>('DELETE', `/api/v1/clients/${encodeURIComponent(tenantId)}/kids-profiles/${encodeURIComponent(profileId)}`, {}),
  listDataExportRequests: (tenantId: string) =>
    apiGet<{ requests: ApiDataExportRequest[] }>(`/api/v1/clients/${encodeURIComponent(tenantId)}/data-export`),
  createDataExportRequest: (tenantId: string) =>
    apiPost<ApiDataExportRequest>(`/api/v1/clients/${encodeURIComponent(tenantId)}/data-export`, {}),
  getDataExportRequest: (tenantId: string, requestId: string) =>
    apiGet<ApiDataExportRequest>(`/api/v1/clients/${encodeURIComponent(tenantId)}/data-export/${encodeURIComponent(requestId)}`),
  listAccountDeletionRequests: (tenantId: string) =>
    apiGet<{ requests: ApiAccountDeletionRequest[] }>(`/api/v1/clients/${encodeURIComponent(tenantId)}/account-deletion`),
  createAccountDeletionRequest: (tenantId: string) =>
    apiPost<ApiAccountDeletionRequest>(`/api/v1/clients/${encodeURIComponent(tenantId)}/account-deletion`, {}),
  getAccountDeletionRequest: (tenantId: string, requestId: string) =>
    apiGet<ApiAccountDeletionRequest>(`/api/v1/clients/${encodeURIComponent(tenantId)}/account-deletion/${encodeURIComponent(requestId)}`),
  confirmAccountDeletion: (token: string) =>
    apiPost<{ message: string }>('/api/v1/account-deletion/confirm', { token }),
  cancelAccountDeletion: (tenantId: string, requestId: string) =>
    apiPost<{ cancelled: boolean }>(`/api/v1/clients/${encodeURIComponent(tenantId)}/account-deletion/${encodeURIComponent(requestId)}/cancel`, {}),
  listRetentionJobRuns: (jobName: string, limit?: number) => {
    const params = new URLSearchParams();
    if (limit) params.set('limit', String(limit));
    const query = params.toString() ? `?${params.toString()}` : '';
    return apiGet<{ runs: ApiRetentionJobRun[] }>(`/api/v1/retention/jobs/${encodeURIComponent(jobName)}/runs${query}`);
  },
  getPrivacySettings: (tenantId: string) =>
    apiGet<ApiTenantPrivacySettings>(`/api/v1/clients/${encodeURIComponent(tenantId)}/privacy`),
  updatePrivacySettings: (tenantId: string, settings: ApiTenantPrivacySettings) =>
    apiPut<ApiTenantPrivacySettings>(`/api/v1/clients/${encodeURIComponent(tenantId)}/privacy`, settings),

  // Monthly compliance report
  getMonthlyReportSettings: (clientId: string) =>
    apiGet<ApiMonthlyReportSettings>(`/api/v1/clients/${encodeURIComponent(clientId)}/reports/monthly/settings`),
  updateMonthlyReportSettings: (clientId: string, payload: {
    enabled: boolean;
    cadence: 'monthly' | 'weekly';
    day_of_month: number;
    detail_level: 'executive' | 'technical';
    recipient_ids: string[];
    msp_branding_override: boolean;
  }) =>
    apiPut<ApiMonthlyReportSettings>(`/api/v1/clients/${encodeURIComponent(clientId)}/reports/monthly/settings`, payload),
  listMonthlyReportSnapshots: (clientId: string) =>
    apiGet<{ snapshots: ApiMonthlyReportSnapshot[] }>(`/api/v1/clients/${encodeURIComponent(clientId)}/reports/monthly/snapshots`),
  getMonthlyReportSnapshotPDF: (clientId: string, snapshotId: string) =>
    requestBlob('GET', `/api/v1/clients/${encodeURIComponent(clientId)}/reports/monthly/snapshots/${encodeURIComponent(snapshotId)}`),
  getMonthlyReportSnapshotJSON: (clientId: string, snapshotId: string) =>
    apiGet<ApiMonthlyReportSnapshot>(`/api/v1/clients/${encodeURIComponent(clientId)}/reports/monthly/snapshots/${encodeURIComponent(snapshotId)}/json`),
  getMonthlyReportDeliveryLog: (clientId: string, snapshotId: string) =>
    apiGet<{ delivery_log: ApiMonthlyReportDeliveryLog[] }>(`/api/v1/clients/${encodeURIComponent(clientId)}/reports/monthly/snapshots/${encodeURIComponent(snapshotId)}/delivery`),
  generateMonthlyInterimReport: (clientId: string) =>
    apiPost<ApiMonthlyReportSnapshot>(`/api/v1/clients/${encodeURIComponent(clientId)}/reports/monthly/generate`, {}),

  // B-064 External exposure monitoring
  listClientDomains: (clientId: string) =>
    apiGet<{ domains: ApiClientDomain[] }>(`/api/v1/clients/${encodeURIComponent(clientId)}/domains`),
  createClientDomain: (clientId: string, payload: { domain: string; display_name?: string; check_interval?: 'daily' | 'weekly' }) =>
    apiPost<ApiClientDomain>(`/api/v1/clients/${encodeURIComponent(clientId)}/domains`, payload),
  getClientDomain: (clientId: string, domainId: string) =>
    apiGet<ApiClientDomain>(`/api/v1/clients/${encodeURIComponent(clientId)}/domains/${encodeURIComponent(domainId)}`),
  updateClientDomain: (clientId: string, domainId: string, payload: { display_name?: string; check_interval?: 'daily' | 'weekly' }) =>
    apiPatch<ApiClientDomain>(`/api/v1/clients/${encodeURIComponent(clientId)}/domains/${encodeURIComponent(domainId)}`, payload),
  deleteClientDomain: (clientId: string, domainId: string) =>
    requestJSON<{ deleted: boolean; id: string }>('DELETE', `/api/v1/clients/${encodeURIComponent(clientId)}/domains/${encodeURIComponent(domainId)}`, {}),
  verifyClientDomain: (clientId: string, domainId: string) =>
    apiPost<{ domain: ApiClientDomain; verified: boolean; token_found: boolean; record?: string }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/domains/${encodeURIComponent(domainId)}/verify`,
      {}
    ),
  scanClientDomain: (clientId: string, domainId: string) =>
    apiPost<{ results: ApiDomainCheckResult[]; alerts: ApiExposureAlert[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/domains/${encodeURIComponent(domainId)}/scan`,
      {}
    ),
  runExposureCheckNow: (clientId: string, domainId: string) =>
    apiPost<{ results: ApiDomainCheckResult[]; alerts: ApiExposureAlert[] }>(
      `/api/v1/clients/${encodeURIComponent(clientId)}/domains/${encodeURIComponent(domainId)}/check-now`,
      {}
    ),
  listDomainCheckResults: (clientId: string, domainId: string) =>
    apiGet<{ checks: ApiDomainCheckResult[] }>(`/api/v1/clients/${encodeURIComponent(clientId)}/domains/${encodeURIComponent(domainId)}/checks`),

  listExposureConnectors: (clientId: string) =>
    apiGet<{ connectors: ApiExternalBreachConnector[] }>(`/api/v1/clients/${encodeURIComponent(clientId)}/exposure/connectors`),
  createExposureConnector: (clientId: string, payload: { connector_type: 'hibp' | 'hudsonrock'; name: string; api_key: string; config?: Record<string, unknown> }) =>
    apiPost<ApiExternalBreachConnector>(`/api/v1/clients/${encodeURIComponent(clientId)}/exposure/connectors`, payload),
  getExposureConnector: (clientId: string, connectorId: string) =>
    apiGet<ApiExternalBreachConnector>(`/api/v1/clients/${encodeURIComponent(clientId)}/exposure/connectors/${encodeURIComponent(connectorId)}`),
  updateExposureConnector: (clientId: string, connectorId: string, payload: Partial<ApiExternalBreachConnector>) =>
    apiPatch<ApiExternalBreachConnector>(`/api/v1/clients/${encodeURIComponent(clientId)}/exposure/connectors/${encodeURIComponent(connectorId)}`, payload),
  deleteExposureConnector: (clientId: string, connectorId: string) =>
    requestJSON<{ deleted: boolean; id: string }>('DELETE', `/api/v1/clients/${encodeURIComponent(clientId)}/exposure/connectors/${encodeURIComponent(connectorId)}`, {}),
  testExposureConnector: (clientId: string, connectorId: string) =>
    apiPost<{ success: boolean; breach_count?: number; error?: string }>(`/api/v1/clients/${encodeURIComponent(clientId)}/exposure/connectors/${encodeURIComponent(connectorId)}/test`, {}),

  listExposureAlerts: (clientId: string, includeAcknowledged?: boolean, limit?: number) => {
    const params = new URLSearchParams();
    if (includeAcknowledged) params.set('include_acknowledged', 'true');
    if (limit) params.set('limit', String(limit));
    const query = params.toString() ? `?${params.toString()}` : '';
    return apiGet<{ alerts: ApiExposureAlert[] }>(`/api/v1/clients/${encodeURIComponent(clientId)}/exposure/alerts${query}`);
  },
  acknowledgeExposureAlert: (clientId: string, alertId: string) =>
    apiPost<{ acknowledged: boolean; id: string }>(`/api/v1/clients/${encodeURIComponent(clientId)}/exposure/alerts/${encodeURIComponent(alertId)}/acknowledge`, {}),

  // Vault browser extension settings
  getVaultExtensionSettings: () =>
    apiGet<ApiVaultExtensionSettings>('/api/v1/settings/vault-extension'),
  saveVaultExtensionSettings: async (chromeExtID: string, edgeExtID: string, stepup: ApiStepUpProof) => {
    return apiPut<ApiVaultExtensionSettings>('/api/v1/settings/vault-extension', {
      chrome_extension_id: chromeExtID,
      edge_extension_id: edgeExtID,
      stepup,
    });
  },
};

// Software catalogue types
export type SoftwareSource = 'winget' | 'msstore';

export interface ApiSoftwareCatalogueEntry {
  id: string;
  tenant_id: string;
  package_id: string;
  source: SoftwareSource;
  version: string;
  installer_sha256: string;
  display_name: string;
  publisher: string;
  description: string;
  is_enabled: boolean;
  created_by?: string;
  created_at: string;
  updated_at: string;
}

export interface ApiClientSoftwareCatalogueEntry {
  id: string;
  tenant_id: string;
  client_id: string;
  catalogue_id: string;
  allowed_by?: string;
  allowed_at: string;
}

export interface ApiSoftwareCommandResult {
  command_id: string;
  tenant_id: string;
  device_id: string;
  package_id: string;
  source: string;
  version: string;
  operation: 'install' | 'uninstall';
  exit_code?: number;
  stdout?: string;
  stderr?: string;
  started_at: string;
  completed_at?: string;
  status?: 'executed' | 'refused' | 'failed';
}

// B-060 Password Vault types
export type VaultItemType = 'password' | 'note' | 'card' | 'identity' | 'totp';

export interface ApiVaultHeader {
  id: string;
  tenant_id: string;
  user_id: string;
  client_id?: string;
  device_key_id: string;
  argon2_params: Record<string, unknown>;
  master_key_salt: string;
  recovery_salt?: string;
  vek_nonce: string;
  wrapped_vek: string;
  recovery_wrapped_vek?: string;
  wrapped_cvks?: Record<string, string>;
  sync_version: number;
  item_count: number;
  created_at: string;
  updated_at: string;
}

export interface ApiVaultItem {
  id: string;
  tenant_id: string;
  client_id?: string;
  vault_header_id: string;
  user_id: string;
  type: VaultItemType;
  title?: string;
  ciphertext: string;
  nonce: string;
  wrapped_key: string;
  aad_version: number;
  sync_version: number;
  deleted_at?: string;
  created_at: string;
  updated_at: string;
}

export interface ApiVaultItemSyncEntry {
  id: string;
  client_id: string;
  vault_header_id: string;
  type: VaultItemType;
  ciphertext: string;
  nonce: string;
  wrapped_key: string;
  aad_version: number;
  sync_version: number;
  deleted_at?: string;
  created_at: string;
  updated_at: string;
}

export interface ApiClientVaultMember {
  id: string;
  tenant_id: string;
  client_vault_id: string;
  user_id: string;
  x25519_pubkey: string;
  added_by: string;
  added_at: string;
  removed_at?: string;
  removed_by?: string;
}

export interface ApiListClientVaultMembersResponse {
  members: ApiClientVaultMember[];
}

export interface ApiAddClientVaultMemberResponse {
  member: ApiClientVaultMember;
}

export interface ApiRotateClientVaultCVKWithMembersRequest {
  client_vault_id: string;
  new_cvk_nonce: string;
  new_wrapped_cvk: string;
  new_wrapped_cvks: Record<string, { wrapped_cvk: string; nonce: string }>;
  reencrypted_items: Omit<ApiVaultItem, 'id' | 'tenant_id' | 'created_at' | 'updated_at' | 'deleted_at'>[];
  removed_user_id: string;
}

// Device monitoring and alerting types
export type MonitorKind = 'offline' | 'disk' | 'cpu' | 'memory' | 'service' | 'failed_signins' | 'defender';

export interface ApiMonitorTemplate {
  id: string;
  tenant_id: string;
  name: string;
  description: string;
  is_builtin: boolean;
  created_by: string;
  created_by_id?: string;
  created_at: string;
  updated_at: string;
  version: number;
}

export interface ApiTemplateMonitor {
  id: string;
  template_id: string;
  kind: MonitorKind;
  label: string;
  offline_minutes?: number;
  offline_grace_minutes?: number;
  disk_mount?: string;
  disk_free_pct?: number;
  cpu_pct?: number;
  cpu_duration_min?: number;
  memory_pct?: number;
  memory_duration_min?: number;
  service_name?: string;
  failed_signins_count?: number;
  failed_signins_window_m?: number;
  severity: 'low' | 'medium' | 'high' | 'critical';
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export type NotificationChannelType = 'email' | 'teams' | 'slack' | 'webhook' | 'halopsa' | 'connectwise' | 'autotask';

export interface ApiNotificationChannel {
  id: string;
  tenant_id: string;
  channel_type: NotificationChannelType;
  name: string;
  webhook_url_enc?: string;
  psa_config_enc?: string;
  hmac_secret_enc?: string;
  enabled: boolean;
  created_by: string;
  created_by_id?: string;
  created_at: string;
  updated_at: string;
}

export type EmailConnectorType = 'microsoft365' | 'cpanel';

export interface ApiEmailConnector {
  id: string;
  tenant_id: string;
  connector_type: EmailConnectorType;
  name: string;
  app_id?: string;
  config?: Record<string, unknown>;
  enabled: boolean;
  last_tested_at?: string;
  last_test_result?: string;
  created_by?: string;
  created_at: string;
  updated_at: string;
  has_secret: boolean;
  secret_last4?: string;
}

export interface ApiAlertRule {
  id: string;
  tenant_id: string;
  monitor_template_id: string;
  template_version: number;
  name: string;
  description: string;
  monitor_kinds: string[];
  min_severity: 'low' | 'medium' | 'high' | 'critical';
  channel_ids: string[];
  email_recipient_ids: string[];
  quiet_start_utc?: string;
  quiet_end_utc?: string;
  auto_resolve_minutes: number;
  cooldown_minutes: number;
  enabled: boolean;
  created_by: string;
  created_by_id?: string;
  created_at: string;
  updated_at: string;
}

export interface ApiAlertRuleMatch {
  id: string;
  tenant_id: string;
  alert_rule_id: string;
  device_id: string;
  monitor_kind: string;
  fingerprint: string;
  status: 'firing' | 'resolved' | 'suppressed';
  first_fired_at: string;
  last_fired_at: string;
  resolved_at?: string;
  notified_at?: string;
  fire_count: number;
  flap_count: number;
  flap_window_start?: string;
  flap_suppressed_until?: string;
  last_state?: string;
  created_at: string;
}

export interface ApiNotificationDelivery {
  id: string;
  tenant_id: string;
  alert_rule_id: string;
  channel_id: string;
  match_id: string;
  channel_type: NotificationChannelType;
  status: 'sent' | 'failed' | 'rate_limited';
  error_message: string;
  response_status: number;
  response_body: string;
  sent_at: string;
}

// B-065 Script library types
export type ScriptType = 'powershell' | 'bash';

// Mirrors the server validation in internal/server/api/scripts.go so the
// console stops the user before the request instead of after a round trip.
export const SCRIPT_LIMITS = {
  name: 128,
  description: 2000,
  content: 200000,
} as const;

export interface ApiScriptLibrary {
  id: string;
  tenant_id: string;
  name: string;
  description: string;
  script_type: ScriptType;
  is_builtin: boolean;
  created_by: string;
  created_by_id?: string;
  created_at: string;
}

export interface ApiScriptVersion {
  id: string;
  script_id: string;
  tenant_id: string;
  version: number;
  content: string;
  content_sha256: string;
  params_schema: Record<string, unknown>;
  created_by: string;
  created_by_id?: string;
  created_at: string;
}

export interface ApiScriptExecution {
  id: string;
  tenant_id: string;
  script_id: string;
  script_version: number;
  device_id: string;
  command_id: string;
  params_json: Record<string, unknown>;
  status: 'pending' | 'running' | 'executed' | 'refused' | 'failed' | 'timeout';
  exit_code?: number;
  stdout?: string;
  stderr?: string;
  started_at?: string;
  completed_at?: string;
  created_at: string;
}

export interface ApiCreateScriptRunResponse {
  command: ApiSignedCommand;
  canonical_payload: string;
  challenge_b64url: string;
}

// RMM remote background tool result (one endpoint's execution report).
export interface ApiRMMCommandResult {
  command_id: string;
  device_id: string;
  status: 'executed' | 'refused' | 'failed';
  detail?: string;
  action?: string;
  reported_at: string;
}

// Monthly compliance report types
export interface ApiMonthlyReportSettings {
  id: string;
  client_id: string;
  enabled: boolean;
  cadence: 'monthly' | 'weekly';
  day_of_month: number;
  detail_level: 'executive' | 'technical';
  recipient_ids: string[];
  msp_branding_override: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface ApiMonthlyReportSnapshot {
  id: string;
  client_id: string;
  period_start: string;
  period_end: string;
  detail_level: 'executive' | 'technical';
  interim: boolean;
  json_data: Record<string, unknown>;
  pdf_sha256: string;
  pdf_size_bytes: number;
  signature: string;
  signed_by: string;
  signed_at: string;
  generated_at: string;
}

export interface ApiMonthlyReportDeliveryLog {
  id: string;
  client_id: string;
  snapshot_id: string;
  recipient_id: string;
  recipient_email: string;
  status: 'pending' | 'sent' | 'failed' | 'bounced' | 'portal_link';
  message_id?: string;
  error_detail?: string;
  pdf_attached: boolean;
  portal_link_sent: boolean;
  attempted_at: string;
  delivered_at?: string;
}

// B-064 External exposure monitoring
export interface ApiClientDomain {
  id: string;
  client_id: string;
  domain: string;
  display_name: string;
  verification_status: 'pending' | 'verified' | 'failed' | 'expired';
  verification_token?: string;
  verified_at?: string;
  verified_by?: string;
  last_check_at?: string;
  next_check_at?: string;
  check_interval: 'daily' | 'weekly';
  created_by?: string;
  created_at: string;
  updated_at: string;
}

export type ApiDomainCheckType =
  | 'ct_subdomains'
  | 'ct_lookalikes'
  | 'dns_spf'
  | 'dns_dkim'
  | 'dns_dmarc'
  | 'dns_bimi'
  | 'dns_mx_tls'
  | 'tls_web_expiry'
  | 'tls_web_weak'
  | 'tls_mail_expiry'
  | 'tls_mail_weak'
  | 'hibp_breach'
  | 'hudsonrock_infostealer';

export type ApiDomainCheckStatus = 'pending' | 'running' | 'completed' | 'failed' | 'skipped_unverified';

export interface ApiDomainCheckResult {
  id: string;
  client_id: string;
  domain_id: string;
  check_type: ApiDomainCheckType;
  status: ApiDomainCheckStatus;
  summary: Record<string, unknown>;
  detail?: Record<string, unknown>;
  error_message?: string;
  started_at: string;
  completed_at?: string;
  cache_until?: string;
  created_at: string;
}

export interface ApiExternalBreachConnector {
  id: string;
  client_id: string;
  connector_type: 'hibp' | 'hudsonrock';
  name: string;
  config: Record<string, unknown>;
  enabled: boolean;
  last_used_at?: string;
  last_error?: string;
  created_by?: string;
  created_at: string;
  updated_at: string;
}

export interface ApiExposureAlert {
  id: string;
  client_id: string;
  domain_id: string;
  alert_type: 'new_breach' | 'new_lookalike' | 'cert_expiring_web' | 'cert_expiring_mail' | 'weak_tls_detected';
  severity: 'low' | 'medium' | 'high' | 'critical';
  title: string;
  detail: Record<string, unknown>;
  acknowledged: boolean;
  acknowledged_by?: string;
  acknowledged_at?: string;
  created_at: string;
}

// Home sign-up, onboarding, privacy, retention
export interface ApiHomeSignupOIDCProvider {
  id: string;
  scope: 'installation';
  preset?: string;
  name: string;
  issuer: string;
  client_app_id: string;
  has_client_secret: boolean;
  scopes: string;
  allowed_entra_tenants?: string[];
  required_google_hd?: string;
  allow_lan_host?: string;
  enabled: boolean;
  configured: boolean;
  updated_at?: string;
}

export interface ApiConsentRecord {
  id: string;
  tenant_id: string;
  admin_id?: string;
  version: string;
  kind: 'privacy' | 'terms' | 'marketing' | 'dpa';
  accepted_at: string;
  ip_address?: string;
  user_agent?: string;
}

export interface ApiKidsProfile {
  id: string;
  tenant_id: string;
  device_id: string;
  windows_user: string;
  display_name: string;
  birth_year?: number;
  web_policy_mode: 'off' | 'audit' | 'block';
  block_categories: string[];
  allow_list: string[];
  block_list: string[];
  safe_search: boolean;
  youtube_restrict: boolean;
  created_by?: string;
  created_at: string;
  updated_at: string;
}

export interface ApiDataExportRequest {
  id: string;
  tenant_id: string;
  requested_by: string;
  status: 'pending' | 'ready' | 'downloaded' | 'expired' | 'failed';
  download_token?: string;
  expires_at: string;
  created_at: string;
  completed_at?: string;
  file_size_bytes?: number;
}

export interface ApiAccountDeletionRequest {
  id: string;
  tenant_id: string;
  requested_by: string;
  status: 'pending' | 'confirmed' | 'processing' | 'completed' | 'cancelled';
  confirmation_token?: string;
  scheduled_erasure_at: string;
  cancelled_at?: string;
  completed_at?: string;
  created_at: string;
}

export interface ApiRetentionJobRun {
  id: string;
  job_name: 'web_blocks_30d' | 'deleted_accounts_30d' | 'deleted_accounts_backups_90d';
  started_at: string;
  completed_at?: string;
  rows_affected: number;
  status: 'running' | 'completed' | 'failed';
  error_message?: string;
}

export interface ApiTenantPrivacySettings {
  data_collection: Record<string, unknown>;
  data_sharing: Record<string, unknown>;
  retention_override: Record<string, unknown>;
  last_reviewed_at?: string;
}

// The ruruApi object is defined above with all methods including Home sign-up features.
// This section intentionally left blank to avoid duplicate declaration.

