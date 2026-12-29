-- SPDX-License-Identifier: AGPL-3.0-only
-- T-098: Add UNIQUE (tenant_id, id) to parent tables where missing and change child
-- tables to use composite foreign keys (tenant_id, ref_col) REFERENCES parent (tenant_id, id).
-- Applies to migrations 0022..0047 tables.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Ensure parent tables have UNIQUE (tenant_id, id) for composite FK targets.
-- devices already has it from 0001 (devices_tenant_id_key)
-- device_groups already has it from 0001 (device_groups_tenant_id_key)
-- policies already has it from 0001 (policies_tenant_id_key)
-- command_requests already has it from 0001 (command_requests_tenant_id_key)
-- cases already has it from 0001 (cases_tenant_id_key)
-- policy_templates already has it from 0022
-- monitor_templates already has it from 0037
-- tenants needs it
ALTER TABLE tenants ADD CONSTRAINT tenants_tenant_id_key UNIQUE (id);

-- enrollment_tokens needs UNIQUE (tenant_id, id)
ALTER TABLE enrollment_tokens ADD CONSTRAINT enrollment_tokens_tenant_id_key UNIQUE (tenant_id, id);

-- signed_commands needs UNIQUE (tenant_id, command_id) for composite FK from command_results, software_command_results
ALTER TABLE signed_commands ADD CONSTRAINT signed_commands_tenant_id_key UNIQUE (tenant_id, command_id);

-- client_sites (from 0018) needs UNIQUE (tenant_id, id)
ALTER TABLE client_sites ADD CONSTRAINT client_sites_tenant_id_key UNIQUE (tenant_id, id);

-- client_recipients (from 0020) needs UNIQUE (tenant_id, id)
ALTER TABLE client_recipients ADD CONSTRAINT client_recipients_tenant_id_key UNIQUE (tenant_id, id);

-- policy_template_versions (from 0022) needs UNIQUE (tenant_id, id)
ALTER TABLE policy_template_versions ADD CONSTRAINT policy_template_versions_tenant_id_key UNIQUE (tenant_id, id);

-- tenant_policy_assignment (from 0022) needs UNIQUE (tenant_id, template_id) already has PRIMARY KEY (tenant_id)
-- but we need to reference it so add UNIQUE (tenant_id, id) - but it uses tenant_id as PK, so no id column
-- This table uses tenant_id as PK, so composite FK to it would be (tenant_id) which is the same.
-- Skip - it's already tenant-scoped with tenant_id as PK.

-- device_policy_override (from 0022) needs UNIQUE (tenant_id, device_id) already has it
-- but also needs UNIQUE (tenant_id, id) for referencing - no id column, uses device_id as PK
-- Skip - composite FK to devices covers it.

-- usb_exceptions (from 0023) needs UNIQUE (tenant_id, id) - already has it from 0023 line 22

-- firewall_rules (from 0024) needs UNIQUE (tenant_id, rule_id) - has rule_id as PK
ALTER TABLE firewall_rules ADD CONSTRAINT firewall_rules_tenant_id_key UNIQUE (tenant_id, rule_id);

-- firewall_profiles (from 0024) needs UNIQUE (tenant_id, profile_id) - has profile_id as PK
ALTER TABLE firewall_profiles ADD CONSTRAINT firewall_profiles_tenant_id_key UNIQUE (tenant_id, profile_id);

-- policy_template_app_control (from 0025) needs UNIQUE (tenant_id, template_id) - already has it
-- but also needs UNIQUE (tenant_id, id) for referencing - no id column, uses template_id as PK
-- Skip.

-- app_control_allow_list (from 0025) needs UNIQUE (tenant_id, id)
ALTER TABLE app_control_allow_list ADD CONSTRAINT app_control_allow_list_tenant_id_key UNIQUE (tenant_id, id);

-- app_control_audit_events (from 0025) needs UNIQUE (tenant_id, id)
ALTER TABLE app_control_audit_events ADD CONSTRAINT app_control_audit_events_tenant_id_key UNIQUE (tenant_id, id);

-- device_app_control_state (from 0025) needs UNIQUE (tenant_id, device_id) - already has it
-- but also needs UNIQUE (tenant_id, id) for referencing - no id column, uses device_id as PK
-- Skip.

-- client_update_approvals (from 0026) needs UNIQUE (tenant_id, id)
ALTER TABLE client_update_approvals ADD CONSTRAINT client_update_approvals_tenant_id_key UNIQUE (tenant_id, id);

-- client_update_rings (from 0026) needs UNIQUE (tenant_id, id)
ALTER TABLE client_update_rings ADD CONSTRAINT client_update_rings_tenant_id_key UNIQUE (tenant_id, id);

-- client_maintenance_windows (from 0026) needs UNIQUE (tenant_id, id)
ALTER TABLE client_maintenance_windows ADD CONSTRAINT client_maintenance_windows_tenant_id_key UNIQUE (tenant_id, id);

-- device_update_status (from 0026) needs UNIQUE (tenant_id, id)
ALTER TABLE device_update_status ADD CONSTRAINT device_update_status_tenant_id_key UNIQUE (tenant_id, id);

-- device_ring_assignments (from 0026) needs UNIQUE (tenant_id, device_id) - already has it (device_id is PK)
-- but also needs UNIQUE (tenant_id, id) for referencing - no id column, uses device_id as PK
-- Skip.

-- software_catalogue (from 0027) needs UNIQUE (tenant_id, id)
ALTER TABLE software_catalogue ADD CONSTRAINT software_catalogue_tenant_id_key UNIQUE (tenant_id, id);

-- client_software_catalogue (from 0027) needs UNIQUE (tenant_id, id)
ALTER TABLE client_software_catalogue ADD CONSTRAINT client_software_catalogue_tenant_id_key UNIQUE (tenant_id, id);

-- software_command_results (from 0027) needs UNIQUE (tenant_id, command_id, device_id) - already has PK (command_id, device_id)
-- but also needs UNIQUE (tenant_id, id) for referencing - no id column
-- Skip.

-- web_policies (from 0028) needs UNIQUE (tenant_id, id) - already has it from 0028 line 24

-- web_access_requests (from 0029) needs UNIQUE (tenant_id, id) - already has it from 0029 line 22

-- report_templates (from 0031) needs UNIQUE (tenant_id, id)
ALTER TABLE report_templates ADD CONSTRAINT report_templates_tenant_id_key UNIQUE (tenant_id, id);

-- generated_reports (from 0031) needs UNIQUE (tenant_id, id)
ALTER TABLE generated_reports ADD CONSTRAINT generated_reports_tenant_id_key UNIQUE (tenant_id, id);

-- report_delivery_log (from 0031) needs UNIQUE (tenant_id, id)
ALTER TABLE report_delivery_log ADD CONSTRAINT report_delivery_log_tenant_id_key UNIQUE (tenant_id, id);

-- compliance_evidence (from 0031) needs UNIQUE (tenant_id, id)
ALTER TABLE compliance_evidence ADD CONSTRAINT compliance_evidence_tenant_id_key UNIQUE (tenant_id, id);

-- accepted_risks (from 0031) needs UNIQUE (tenant_id, id)
ALTER TABLE accepted_risks ADD CONSTRAINT accepted_risks_tenant_id_key UNIQUE (tenant_id, id);

-- vault_headers (from 0032) needs UNIQUE (tenant_id, id)
ALTER TABLE vault_headers ADD CONSTRAINT vault_headers_tenant_id_key UNIQUE (tenant_id, id);

-- vault_items (from 0032) needs UNIQUE (tenant_id, id)
ALTER TABLE vault_items ADD CONSTRAINT vault_items_tenant_id_key UNIQUE (tenant_id, id);

-- vault_sync_cursors (from 0032) needs UNIQUE (tenant_id, id)
ALTER TABLE vault_sync_cursors ADD CONSTRAINT vault_sync_cursors_tenant_id_key UNIQUE (tenant_id, id);

-- osv_database_snapshots (from 0036) needs UNIQUE (tenant_id, id)
ALTER TABLE osv_database_snapshots ADD CONSTRAINT osv_database_snapshots_tenant_id_key UNIQUE (tenant_id, id);

-- device_cve_matches (from 0036) needs UNIQUE (tenant_id, id)
ALTER TABLE device_cve_matches ADD CONSTRAINT device_cve_matches_tenant_id_key UNIQUE (tenant_id, id);

-- client_cve_summary (from 0036) needs UNIQUE (tenant_id, id)
ALTER TABLE client_cve_summary ADD CONSTRAINT client_cve_summary_tenant_id_key UNIQUE (tenant_id, id);

-- notification_channels (from 0037) needs UNIQUE (tenant_id, id) - already has it from 0037 line 91

-- alert_rules (from 0037) needs UNIQUE (tenant_id, id) - already has it from 0037 line 131

-- alert_rule_matches (from 0037) needs UNIQUE (tenant_id, id)
ALTER TABLE alert_rule_matches ADD CONSTRAINT alert_rule_matches_tenant_id_key UNIQUE (tenant_id, id);

-- notification_deliveries (from 0037) needs UNIQUE (tenant_id, id)
ALTER TABLE notification_deliveries ADD CONSTRAINT notification_deliveries_tenant_id_key UNIQUE (tenant_id, id);

-- script_library (from 0038) needs UNIQUE (tenant_id, id) - but tenant_id can be NULL for built-ins
-- We'll handle this in the script library migration (0052)

-- script_versions (from 0038) needs UNIQUE (tenant_id, id) - but tenant_id can be NULL for built-ins
-- We'll handle this in the script library migration (0052)

-- script_executions (from 0038) needs UNIQUE (tenant_id, id)
ALTER TABLE script_executions ADD CONSTRAINT script_executions_tenant_id_key UNIQUE (tenant_id, id);

-- remote_shell_sessions (from 0038) needs UNIQUE (tenant_id, id)
ALTER TABLE remote_shell_sessions ADD CONSTRAINT remote_shell_sessions_tenant_id_key UNIQUE (tenant_id, id);

-- remote_shell_commands (from 0038) needs UNIQUE (tenant_id, id)
ALTER TABLE remote_shell_commands ADD CONSTRAINT remote_shell_commands_tenant_id_key UNIQUE (tenant_id, id);

-- bitlocker_drive_status (from 0039) needs UNIQUE (tenant_id, id) - has PK id
ALTER TABLE bitlocker_drive_status ADD CONSTRAINT bitlocker_drive_status_tenant_id_key UNIQUE (tenant_id, id);

-- bitlocker_recovery_keys (from 0039) needs UNIQUE (tenant_id, id)
ALTER TABLE bitlocker_recovery_keys ADD CONSTRAINT bitlocker_recovery_keys_tenant_id_key UNIQUE (tenant_id, id);

-- bitlocker_key_access_audit (from 0039) needs UNIQUE (tenant_id, id)
ALTER TABLE bitlocker_key_access_audit ADD CONSTRAINT bitlocker_key_access_audit_tenant_id_key UNIQUE (tenant_id, id);

-- shadow_copy_schedules (from 0041) needs UNIQUE (tenant_id, id)
ALTER TABLE shadow_copy_schedules ADD CONSTRAINT shadow_copy_schedules_tenant_id_key UNIQUE (tenant_id, id);

-- shadow_copies (from 0041) needs UNIQUE (tenant_id, id)
ALTER TABLE shadow_copies ADD CONSTRAINT shadow_copies_tenant_id_key UNIQUE (tenant_id, id);

-- ransomware_restore_requests (from 0041) needs UNIQUE (tenant_id, id)
ALTER TABLE ransomware_restore_requests ADD CONSTRAINT ransomware_restore_requests_tenant_id_key UNIQUE (tenant_id, id);

-- ransomware_restore_results (from 0041) needs UNIQUE (tenant_id, request_id, file_path) - already has PK (request_id, file_path)
-- but also needs UNIQUE (tenant_id, id) for referencing - no id column
-- Skip.

-- client_domains (from 0047) needs UNIQUE (tenant_id, id) - has PK id
ALTER TABLE client_domains ADD CONSTRAINT client_domains_tenant_id_key UNIQUE (tenant_id, id);

-- domain_check_results (from 0047) needs UNIQUE (tenant_id, id)
ALTER TABLE domain_check_results ADD CONSTRAINT domain_check_results_tenant_id_key UNIQUE (tenant_id, id);

-- external_breach_connectors (from 0047) needs UNIQUE (tenant_id, id)
ALTER TABLE external_breach_connectors ADD CONSTRAINT external_breach_connectors_tenant_id_key UNIQUE (tenant_id, id);

-- exposure_alerts (from 0047) needs UNIQUE (tenant_id, id)
ALTER TABLE exposure_alerts ADD CONSTRAINT exposure_alerts_tenant_id_key UNIQUE (tenant_id, id);

-- monthly_report_settings (from 0044) needs UNIQUE (tenant_id) - already has it (tenant_id is PK)
-- but also needs UNIQUE (tenant_id, id) for referencing - no id column, uses tenant_id as PK
-- Skip.

-- monthly_report_snapshots (from 0044) needs UNIQUE (tenant_id, id)
ALTER TABLE monthly_report_snapshots ADD CONSTRAINT monthly_report_snapshots_tenant_id_key UNIQUE (tenant_id, id);

-- monthly_report_delivery_log (from 0044) needs UNIQUE (tenant_id, id)
ALTER TABLE monthly_report_delivery_log ADD CONSTRAINT monthly_report_delivery_log_tenant_id_key UNIQUE (tenant_id, id);

-- usage_exports (from 0043) needs UNIQUE (tenant_id, id)
ALTER TABLE usage_exports ADD CONSTRAINT usage_exports_tenant_id_key UNIQUE (tenant_id, id);

-- Now change child tables to use composite foreign keys.
-- Each ALTER TABLE drops the old FK and adds the new composite one.

-- enrollment_tokens.group_id -> device_groups (tenant_id, id)
ALTER TABLE enrollment_tokens DROP CONSTRAINT IF EXISTS enrollment_tokens_group_id_fkey;
ALTER TABLE enrollment_tokens ADD CONSTRAINT enrollment_tokens_group_fk
    FOREIGN KEY (tenant_id, group_id) REFERENCES device_groups (tenant_id, id) ON DELETE SET NULL (group_id);

-- devices.group_id -> device_groups (tenant_id, id)
ALTER TABLE devices DROP CONSTRAINT IF EXISTS devices_group_id_fkey;
ALTER TABLE devices ADD CONSTRAINT devices_group_fk
    FOREIGN KEY (tenant_id, group_id) REFERENCES device_groups (tenant_id, id) ON DELETE SET NULL (group_id);

-- device_certs.device_id -> devices (tenant_id, id)
ALTER TABLE device_certs DROP CONSTRAINT IF EXISTS device_certs_device_id_fkey;
ALTER TABLE device_certs ADD CONSTRAINT device_certs_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- effective_policies.device_id -> devices (tenant_id, id)
ALTER TABLE effective_policies DROP CONSTRAINT IF EXISTS effective_policies_device_id_fkey;
ALTER TABLE effective_policies ADD CONSTRAINT effective_policies_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- commands.device_id -> devices (tenant_id, id)
ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_device_id_fkey;
ALTER TABLE commands ADD CONSTRAINT commands_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- commands.request_id -> command_requests (tenant_id, id)
ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_request_id_fkey;
ALTER TABLE commands ADD CONSTRAINT commands_request_fk
    FOREIGN KEY (tenant_id, request_id) REFERENCES command_requests (tenant_id, id);

-- command_approvals.request_id -> command_requests (tenant_id, id)
ALTER TABLE command_approvals DROP CONSTRAINT IF EXISTS command_approvals_request_id_fkey;
ALTER TABLE command_approvals ADD CONSTRAINT command_approvals_request_fk
    FOREIGN KEY (tenant_id, request_id) REFERENCES command_requests (tenant_id, id) ON DELETE CASCADE;

-- policy_history.policy_id -> policies (tenant_id, id)
ALTER TABLE policy_history DROP CONSTRAINT IF EXISTS policy_history_policy_id_fkey;
ALTER TABLE policy_history ADD CONSTRAINT policy_history_policy_fk
    FOREIGN KEY (tenant_id, policy_id) REFERENCES policies (tenant_id, id) ON DELETE CASCADE;

-- policy_assignments.policy_id -> policies (tenant_id, id)
ALTER TABLE policy_assignments DROP CONSTRAINT IF EXISTS policy_assignments_policy_id_fkey;
ALTER TABLE policy_assignments ADD CONSTRAINT policy_assignments_policy_fk
    FOREIGN KEY (tenant_id, policy_id) REFERENCES policies (tenant_id, id) ON DELETE CASCADE;

-- alerts.device_id -> devices (tenant_id, id)
ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_device_id_fkey;
ALTER TABLE alerts ADD CONSTRAINT alerts_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE SET NULL (device_id);

-- alerts.case_id -> cases (tenant_id, id)
ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_case_id_fkey;
ALTER TABLE alerts ADD CONSTRAINT alerts_case_fk
    FOREIGN KEY (tenant_id, case_id) REFERENCES cases (tenant_id, id) ON DELETE SET NULL (case_id);

-- software_inventory.device_id -> devices (tenant_id, id)
ALTER TABLE software_inventory DROP CONSTRAINT IF EXISTS software_inventory_device_id_fkey;
ALTER TABLE software_inventory ADD CONSTRAINT software_inventory_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- usb_exceptions.device_id -> devices (tenant_id, id)
ALTER TABLE usb_exceptions DROP CONSTRAINT IF EXISTS usb_exceptions_device_id_fkey;
ALTER TABLE usb_exceptions ADD CONSTRAINT usb_exceptions_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- policy_template_versions.template_id -> policy_templates (tenant_id, id)
ALTER TABLE policy_template_versions DROP CONSTRAINT IF EXISTS policy_template_versions_template_id_fkey;
ALTER TABLE policy_template_versions ADD CONSTRAINT policy_template_versions_template_fk
    FOREIGN KEY (tenant_id, template_id) REFERENCES policy_templates (tenant_id, id) ON DELETE CASCADE;

-- tenant_policy_assignment.template_id -> policy_templates (tenant_id, id)
-- tenant_policy_assignment uses tenant_id as PK, so this is a self-referential composite FK
-- The template_id column references policy_templates within the same tenant
-- (kept single column FK, built in templates are owned by another tenant) ALTER TABLE tenant_policy_assignment DROP CONSTRAINT IF EXISTS tenant_policy_assignment_template_id_fkey;
-- (kept single column FK, built in templates are owned by another tenant) ALTER TABLE tenant_policy_assignment ADD CONSTRAINT tenant_policy_assignment_template_fk
-- (kept single column FK, built in templates are owned by another tenant)     FOREIGN KEY (tenant_id, template_id) REFERENCES policy_templates (tenant_id, id) ON DELETE RESTRICT;

-- device_policy_override.template_id -> policy_templates (tenant_id, id)
-- (kept single column FK, built in templates are owned by another tenant) ALTER TABLE device_policy_override DROP CONSTRAINT IF EXISTS device_policy_override_template_id_fkey;
-- (kept single column FK, built in templates are owned by another tenant) ALTER TABLE device_policy_override ADD CONSTRAINT device_policy_override_template_fk
-- (kept single column FK, built in templates are owned by another tenant)     FOREIGN KEY (tenant_id, template_id) REFERENCES policy_templates (tenant_id, id) ON DELETE RESTRICT;

-- device_policy_override.device_id -> devices (tenant_id, id)
ALTER TABLE device_policy_override DROP CONSTRAINT IF EXISTS device_policy_override_device_id_fkey;
ALTER TABLE device_policy_override ADD CONSTRAINT device_policy_override_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- policy_template_app_control.template_id -> policy_templates (tenant_id, id)
-- This table uses template_id as PK
ALTER TABLE policy_template_app_control DROP CONSTRAINT IF EXISTS policy_template_app_control_template_id_fkey;
ALTER TABLE policy_template_app_control ADD CONSTRAINT policy_template_app_control_template_fk
    FOREIGN KEY (tenant_id, template_id) REFERENCES policy_templates (tenant_id, id) ON DELETE CASCADE;

-- app_control_allow_list.template_id -> policy_templates (tenant_id, id)
ALTER TABLE app_control_allow_list DROP CONSTRAINT IF EXISTS app_control_allow_list_template_id_fkey;
ALTER TABLE app_control_allow_list ADD CONSTRAINT app_control_allow_list_template_fk
    FOREIGN KEY (tenant_id, template_id) REFERENCES policy_templates (tenant_id, id) ON DELETE CASCADE;

-- app_control_audit_events.template_id -> policy_templates (tenant_id, id)
-- (kept single column FK, built in templates are owned by another tenant) ALTER TABLE app_control_audit_events DROP CONSTRAINT IF EXISTS app_control_audit_events_template_id_fkey;
-- (kept single column FK, built in templates are owned by another tenant) ALTER TABLE app_control_audit_events ADD CONSTRAINT app_control_audit_events_template_fk
-- (kept single column FK, built in templates are owned by another tenant)     FOREIGN KEY (tenant_id, template_id) REFERENCES policy_templates (tenant_id, id) ON DELETE RESTRICT;

-- app_control_audit_events.device_id -> devices (tenant_id, id)
ALTER TABLE app_control_audit_events DROP CONSTRAINT IF EXISTS app_control_audit_events_device_id_fkey;
ALTER TABLE app_control_audit_events ADD CONSTRAINT app_control_audit_events_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- device_app_control_state.template_id -> policy_templates (tenant_id, id)
-- (kept single column FK, built in templates are owned by another tenant) ALTER TABLE device_app_control_state DROP CONSTRAINT IF EXISTS device_app_control_state_template_id_fkey;
-- (kept single column FK, built in templates are owned by another tenant) ALTER TABLE device_app_control_state ADD CONSTRAINT device_app_control_state_template_fk
-- (kept single column FK, built in templates are owned by another tenant)     FOREIGN KEY (tenant_id, template_id) REFERENCES policy_templates (tenant_id, id) ON DELETE RESTRICT;

-- device_app_control_state.device_id -> devices (tenant_id, id)
ALTER TABLE device_app_control_state DROP CONSTRAINT IF EXISTS device_app_control_state_device_id_fkey;
ALTER TABLE device_app_control_state ADD CONSTRAINT device_app_control_state_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- client_maintenance_windows.ring_id -> client_update_rings (tenant_id, id)
ALTER TABLE client_maintenance_windows DROP CONSTRAINT IF EXISTS client_maintenance_windows_ring_id_fkey;
ALTER TABLE client_maintenance_windows ADD CONSTRAINT client_maintenance_windows_ring_fk
    FOREIGN KEY (tenant_id, ring_id) REFERENCES client_update_rings (tenant_id, id) ON DELETE SET NULL (ring_id);

-- device_update_status.device_id -> devices (tenant_id, id)
ALTER TABLE device_update_status DROP CONSTRAINT IF EXISTS device_update_status_device_id_fkey;
ALTER TABLE device_update_status ADD CONSTRAINT device_update_status_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- device_update_status.ring_id -> client_update_rings (tenant_id, id)
ALTER TABLE device_update_status DROP CONSTRAINT IF EXISTS device_update_status_ring_id_fkey;
ALTER TABLE device_update_status ADD CONSTRAINT device_update_status_ring_fk
    FOREIGN KEY (tenant_id, ring_id) REFERENCES client_update_rings (tenant_id, id) ON DELETE SET NULL (ring_id);

-- device_update_status.window_id -> client_maintenance_windows (tenant_id, id)
ALTER TABLE device_update_status DROP CONSTRAINT IF EXISTS device_update_status_window_id_fkey;
ALTER TABLE device_update_status ADD CONSTRAINT device_update_status_window_fk
    FOREIGN KEY (tenant_id, window_id) REFERENCES client_maintenance_windows (tenant_id, id) ON DELETE SET NULL (window_id);

-- device_ring_assignments.device_id -> devices (tenant_id, id)
ALTER TABLE device_ring_assignments DROP CONSTRAINT IF EXISTS device_ring_assignments_device_id_fkey;
ALTER TABLE device_ring_assignments ADD CONSTRAINT device_ring_assignments_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- device_ring_assignments.ring_id -> client_update_rings (tenant_id, id)
ALTER TABLE device_ring_assignments DROP CONSTRAINT IF EXISTS device_ring_assignments_ring_id_fkey;
ALTER TABLE device_ring_assignments ADD CONSTRAINT device_ring_assignments_ring_fk
    FOREIGN KEY (tenant_id, ring_id) REFERENCES client_update_rings (tenant_id, id) ON DELETE SET NULL (ring_id);

-- client_software_catalogue.catalogue_id -> software_catalogue (tenant_id, id)
ALTER TABLE client_software_catalogue DROP CONSTRAINT IF EXISTS client_software_catalogue_catalogue_id_fkey;
ALTER TABLE client_software_catalogue ADD CONSTRAINT client_software_catalogue_catalogue_fk
    FOREIGN KEY (tenant_id, catalogue_id) REFERENCES software_catalogue (tenant_id, id) ON DELETE CASCADE;

-- client_software_catalogue.client_id -> tenants (tenant_id, id)
-- This is a cross-tenant reference (MSP tenant -> Client tenant), both have tenant_id
-- The client_id is a tenant ID, so we need a self-referential FK on tenants
-- But tenants is installation-scoped... Actually client_software_catalogue.tenant_id is the MSP tenant,
-- and client_id is the Client tenant. This is a cross-tenant reference within the installation.
-- We cannot use a standard FK here because they're different tenants.
-- This is checked by the application. Skip FK.

-- software_command_results.command_id -> signed_commands (tenant_id, command_id)
ALTER TABLE software_command_results DROP CONSTRAINT IF EXISTS software_command_results_command_id_fkey;
ALTER TABLE software_command_results ADD CONSTRAINT software_command_results_command_fk
    FOREIGN KEY (tenant_id, command_id) REFERENCES signed_commands (tenant_id, command_id) ON DELETE CASCADE;

-- software_command_results.device_id -> devices (tenant_id, id)
ALTER TABLE software_command_results DROP CONSTRAINT IF EXISTS software_command_results_device_id_fkey;
ALTER TABLE software_command_results ADD CONSTRAINT software_command_results_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- web_access_requests.device_id -> devices (tenant_id, id)
ALTER TABLE web_access_requests DROP CONSTRAINT IF EXISTS web_access_requests_device_id_fkey;
ALTER TABLE web_access_requests ADD CONSTRAINT web_access_requests_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- generated_reports.template_id -> report_templates (tenant_id, id)
ALTER TABLE generated_reports DROP CONSTRAINT IF EXISTS generated_reports_template_id_fkey;
ALTER TABLE generated_reports ADD CONSTRAINT generated_reports_template_fk
    FOREIGN KEY (tenant_id, template_id) REFERENCES report_templates (tenant_id, id) ON DELETE SET NULL (template_id);

-- report_delivery_log.report_id -> generated_reports (tenant_id, id)
ALTER TABLE report_delivery_log DROP CONSTRAINT IF EXISTS report_delivery_log_report_id_fkey;
ALTER TABLE report_delivery_log ADD CONSTRAINT report_delivery_log_report_fk
    FOREIGN KEY (tenant_id, report_id) REFERENCES generated_reports (tenant_id, id) ON DELETE CASCADE;

-- report_delivery_log.recipient_id -> client_recipients (tenant_id, id)
ALTER TABLE report_delivery_log DROP CONSTRAINT IF EXISTS report_delivery_log_recipient_id_fkey;
ALTER TABLE report_delivery_log ADD CONSTRAINT report_delivery_log_recipient_fk
    FOREIGN KEY (tenant_id, recipient_id) REFERENCES client_recipients (tenant_id, id) ON DELETE CASCADE;

-- compliance_evidence.device_id -> devices (tenant_id, id)
ALTER TABLE compliance_evidence DROP CONSTRAINT IF EXISTS compliance_evidence_device_id_fkey;
ALTER TABLE compliance_evidence ADD CONSTRAINT compliance_evidence_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- accepted_risks.health_exemption_id -> health_exemptions (tenant_id, id)
-- health_exemptions has id as PK, need to add UNIQUE (tenant_id, id) first
ALTER TABLE health_exemptions ADD CONSTRAINT health_exemptions_tenant_id_key UNIQUE (tenant_id, id);
ALTER TABLE accepted_risks DROP CONSTRAINT IF EXISTS accepted_risks_health_exemption_id_fkey;
ALTER TABLE accepted_risks ADD CONSTRAINT accepted_risks_exemption_fk
    FOREIGN KEY (tenant_id, health_exemption_id) REFERENCES health_exemptions (tenant_id, id) ON DELETE CASCADE;

-- vault_items.vault_header_id -> vault_headers (tenant_id, id)
ALTER TABLE vault_items DROP CONSTRAINT IF EXISTS vault_items_vault_header_id_fkey;
ALTER TABLE vault_items ADD CONSTRAINT vault_items_header_fk
    FOREIGN KEY (tenant_id, vault_header_id) REFERENCES vault_headers (tenant_id, id) ON DELETE CASCADE;

-- vault_sync_cursors.vault_header_id -> vault_headers (tenant_id, id)
ALTER TABLE vault_sync_cursors DROP CONSTRAINT IF EXISTS vault_sync_cursors_vault_header_id_fkey;
ALTER TABLE vault_sync_cursors ADD CONSTRAINT vault_sync_cursors_header_fk
    FOREIGN KEY (tenant_id, vault_header_id) REFERENCES vault_headers (tenant_id, id) ON DELETE CASCADE;

-- vault_sync_cursors.device_id -> devices (tenant_id, id)
ALTER TABLE vault_sync_cursors DROP CONSTRAINT IF EXISTS vault_sync_cursors_device_id_fkey;
ALTER TABLE vault_sync_cursors ADD CONSTRAINT vault_sync_cursors_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- device_cve_matches.device_id -> devices (tenant_id, id)
ALTER TABLE device_cve_matches DROP CONSTRAINT IF EXISTS device_cve_matches_device_id_fkey;
ALTER TABLE device_cve_matches ADD CONSTRAINT device_cve_matches_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- device_cve_matches.osv_snapshot_version -> osv_database_snapshots (tenant_id, snapshot_version)
-- osv_database_snapshots uses snapshot_version as unique key per tenant
ALTER TABLE device_cve_matches DROP CONSTRAINT IF EXISTS device_cve_matches_osv_snapshot_version_fkey;
-- No direct FK on version string, skip

-- client_cve_summary.client_id -> tenants (tenant_id, id) - cross-tenant within installation
-- Skip FK, application enforces

-- template_monitors.template_id -> monitor_templates (tenant_id, id)
-- This will be handled in migration 0051 which adds tenant_id to template_monitors

-- alert_rules.monitor_template_id -> monitor_templates (tenant_id, id)
ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_monitor_template_id_fkey;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_template_fk
    FOREIGN KEY (tenant_id, monitor_template_id) REFERENCES monitor_templates (tenant_id, id) ON DELETE RESTRICT;

-- alert_rule_matches.alert_rule_id -> alert_rules (tenant_id, id)
ALTER TABLE alert_rule_matches DROP CONSTRAINT IF EXISTS alert_rule_matches_alert_rule_id_fkey;
ALTER TABLE alert_rule_matches ADD CONSTRAINT alert_rule_matches_rule_fk
    FOREIGN KEY (tenant_id, alert_rule_id) REFERENCES alert_rules (tenant_id, id) ON DELETE CASCADE;

-- alert_rule_matches.device_id -> devices (tenant_id, id)
ALTER TABLE alert_rule_matches DROP CONSTRAINT IF EXISTS alert_rule_matches_device_id_fkey;
ALTER TABLE alert_rule_matches ADD CONSTRAINT alert_rule_matches_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- notification_deliveries.alert_rule_id -> alert_rules (tenant_id, id)
ALTER TABLE notification_deliveries DROP CONSTRAINT IF EXISTS notification_deliveries_alert_rule_id_fkey;
ALTER TABLE notification_deliveries ADD CONSTRAINT notification_deliveries_rule_fk
    FOREIGN KEY (tenant_id, alert_rule_id) REFERENCES alert_rules (tenant_id, id) ON DELETE CASCADE;

-- notification_deliveries.channel_id -> notification_channels (tenant_id, id)
ALTER TABLE notification_deliveries DROP CONSTRAINT IF EXISTS notification_deliveries_channel_id_fkey;
ALTER TABLE notification_deliveries ADD CONSTRAINT notification_deliveries_channel_fk
    FOREIGN KEY (tenant_id, channel_id) REFERENCES notification_channels (tenant_id, id) ON DELETE CASCADE;

-- notification_deliveries.match_id -> alert_rule_matches (tenant_id, id)
ALTER TABLE notification_deliveries DROP CONSTRAINT IF EXISTS notification_deliveries_match_id_fkey;
ALTER TABLE notification_deliveries ADD CONSTRAINT notification_deliveries_match_fk
    FOREIGN KEY (tenant_id, match_id) REFERENCES alert_rule_matches (tenant_id, id) ON DELETE CASCADE;

-- script_versions.script_id -> script_library (tenant_id, id)
-- Handled in migration 0052

-- script_executions.script_id -> script_library (tenant_id, id)
-- Handled in migration 0052

-- script_executions.(script_id, script_version) -> script_versions (script_id, version)
-- Handled in migration 0052

-- script_executions.device_id -> devices (tenant_id, id)
ALTER TABLE script_executions DROP CONSTRAINT IF EXISTS script_executions_device_id_fkey;
ALTER TABLE script_executions ADD CONSTRAINT script_executions_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- script_executions.command_id -> signed_commands (tenant_id, command_id)
ALTER TABLE script_executions DROP CONSTRAINT IF EXISTS script_executions_command_id_fkey;
ALTER TABLE script_executions ADD CONSTRAINT script_executions_command_fk
    FOREIGN KEY (tenant_id, command_id) REFERENCES signed_commands (tenant_id, command_id) ON DELETE CASCADE;

-- remote_shell_sessions.device_id -> devices (tenant_id, id)
ALTER TABLE remote_shell_sessions DROP CONSTRAINT IF EXISTS remote_shell_sessions_device_id_fkey;
ALTER TABLE remote_shell_sessions ADD CONSTRAINT remote_shell_sessions_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- remote_shell_sessions.command_id -> signed_commands (tenant_id, command_id)
ALTER TABLE remote_shell_sessions DROP CONSTRAINT IF EXISTS remote_shell_sessions_command_id_fkey;
ALTER TABLE remote_shell_sessions ADD CONSTRAINT remote_shell_sessions_command_fk
    FOREIGN KEY (tenant_id, command_id) REFERENCES signed_commands (tenant_id, command_id) ON DELETE CASCADE;

-- remote_shell_commands.session_id -> remote_shell_sessions (tenant_id, id)
ALTER TABLE remote_shell_commands DROP CONSTRAINT IF EXISTS remote_shell_commands_session_id_fkey;
ALTER TABLE remote_shell_commands ADD CONSTRAINT remote_shell_commands_session_fk
    FOREIGN KEY (tenant_id, session_id) REFERENCES remote_shell_sessions (tenant_id, id) ON DELETE CASCADE;

-- bitlocker_drive_status.device_id -> devices (tenant_id, id)
ALTER TABLE bitlocker_drive_status DROP CONSTRAINT IF EXISTS bitlocker_drive_status_device_id_fkey;
ALTER TABLE bitlocker_drive_status ADD CONSTRAINT bitlocker_drive_status_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- bitlocker_recovery_keys.device_id -> devices (tenant_id, id)
ALTER TABLE bitlocker_recovery_keys DROP CONSTRAINT IF EXISTS bitlocker_recovery_keys_device_id_fkey;
ALTER TABLE bitlocker_recovery_keys ADD CONSTRAINT bitlocker_recovery_keys_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- bitlocker_key_access_audit.key_id -> bitlocker_recovery_keys (tenant_id, id)
ALTER TABLE bitlocker_key_access_audit DROP CONSTRAINT IF EXISTS bitlocker_key_access_audit_key_id_fkey;
ALTER TABLE bitlocker_key_access_audit ADD CONSTRAINT bitlocker_key_access_audit_key_fk
    FOREIGN KEY (tenant_id, key_id) REFERENCES bitlocker_recovery_keys (tenant_id, id) ON DELETE CASCADE;

-- bitlocker_key_access_audit.device_id -> devices (tenant_id, id)
ALTER TABLE bitlocker_key_access_audit DROP CONSTRAINT IF EXISTS bitlocker_key_access_audit_device_id_fkey;
ALTER TABLE bitlocker_key_access_audit ADD CONSTRAINT bitlocker_key_access_audit_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- shadow_copy_schedules.device_id -> devices (tenant_id, id)
ALTER TABLE shadow_copy_schedules DROP CONSTRAINT IF EXISTS shadow_copy_schedules_device_id_fkey;
ALTER TABLE shadow_copy_schedules ADD CONSTRAINT shadow_copy_schedules_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- shadow_copies.schedule_id -> shadow_copy_schedules (tenant_id, id)
ALTER TABLE shadow_copies DROP CONSTRAINT IF EXISTS shadow_copies_schedule_id_fkey;
ALTER TABLE shadow_copies ADD CONSTRAINT shadow_copies_schedule_fk
    FOREIGN KEY (tenant_id, schedule_id) REFERENCES shadow_copy_schedules (tenant_id, id) ON DELETE CASCADE;

-- shadow_copies.device_id -> devices (tenant_id, id)
ALTER TABLE shadow_copies DROP CONSTRAINT IF EXISTS shadow_copies_device_id_fkey;
ALTER TABLE shadow_copies ADD CONSTRAINT shadow_copies_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- ransomware_restore_requests.device_id -> devices (tenant_id, id)
ALTER TABLE ransomware_restore_requests DROP CONSTRAINT IF EXISTS ransomware_restore_requests_device_id_fkey;
ALTER TABLE ransomware_restore_requests ADD CONSTRAINT ransomware_restore_requests_device_fk
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- ransomware_restore_requests.shadow_copy_id -> shadow_copies (tenant_id, id)
ALTER TABLE ransomware_restore_requests DROP CONSTRAINT IF EXISTS ransomware_restore_requests_shadow_copy_id_fkey;
ALTER TABLE ransomware_restore_requests ADD CONSTRAINT ransomware_restore_requests_copy_fk
    FOREIGN KEY (tenant_id, shadow_copy_id) REFERENCES shadow_copies (tenant_id, id) ON DELETE RESTRICT;

-- ransomware_restore_requests.alert_id -> alerts (tenant_id, id)
-- alerts has id as PK, not (tenant_id, id)
-- Need to add UNIQUE (tenant_id, id) to alerts first
ALTER TABLE alerts ADD CONSTRAINT alerts_tenant_id_key UNIQUE (tenant_id, id);
ALTER TABLE ransomware_restore_requests DROP CONSTRAINT IF EXISTS ransomware_restore_requests_alert_id_fkey;
ALTER TABLE ransomware_restore_requests ADD CONSTRAINT ransomware_restore_requests_alert_fk
    FOREIGN KEY (tenant_id, alert_id) REFERENCES alerts (tenant_id, id) ON DELETE CASCADE;

-- ransomware_restore_results.request_id -> ransomware_restore_requests (tenant_id, id)
ALTER TABLE ransomware_restore_results DROP CONSTRAINT IF EXISTS ransomware_restore_results_request_id_fkey;
ALTER TABLE ransomware_restore_results ADD CONSTRAINT ransomware_restore_results_request_fk
    FOREIGN KEY (tenant_id, request_id) REFERENCES ransomware_restore_requests (tenant_id, id) ON DELETE CASCADE;

-- domain_check_results.domain_id -> client_domains (tenant_id, id)
ALTER TABLE domain_check_results DROP CONSTRAINT IF EXISTS domain_check_results_domain_id_fkey;
ALTER TABLE domain_check_results ADD CONSTRAINT domain_check_results_domain_fk
    FOREIGN KEY (tenant_id, domain_id) REFERENCES client_domains (tenant_id, id) ON DELETE CASCADE;

-- exposure_alerts.domain_id -> client_domains (tenant_id, id)
ALTER TABLE exposure_alerts DROP CONSTRAINT IF EXISTS exposure_alerts_domain_id_fkey;
ALTER TABLE exposure_alerts ADD CONSTRAINT exposure_alerts_domain_fk
    FOREIGN KEY (tenant_id, domain_id) REFERENCES client_domains (tenant_id, id) ON DELETE CASCADE;

-- monthly_report_snapshots.signed_by -> admins (id) - installation scoped, skip
-- monthly_report_delivery_log.snapshot_id -> monthly_report_snapshots (tenant_id, id)
ALTER TABLE monthly_report_delivery_log DROP CONSTRAINT IF EXISTS monthly_report_delivery_log_snapshot_id_fkey;
ALTER TABLE monthly_report_delivery_log ADD CONSTRAINT monthly_report_delivery_log_snapshot_fk
    FOREIGN KEY (tenant_id, snapshot_id) REFERENCES monthly_report_snapshots (tenant_id, id) ON DELETE CASCADE;

-- monthly_report_delivery_log.recipient_id -> client_recipients (tenant_id, id)
ALTER TABLE monthly_report_delivery_log DROP CONSTRAINT IF EXISTS monthly_report_delivery_log_recipient_id_fkey;
ALTER TABLE monthly_report_delivery_log ADD CONSTRAINT monthly_report_delivery_log_recipient_fk
    FOREIGN KEY (tenant_id, recipient_id) REFERENCES client_recipients (tenant_id, id) ON DELETE CASCADE;

COMMIT;
