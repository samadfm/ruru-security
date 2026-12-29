-- SPDX-License-Identifier: AGPL-3.0-only
-- A2 audit findings forward fixes for migrations 0050, 0057, 0058, and related issues.
-- Run as ruru_owner after 0062.

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- ============================================================
-- 1. Fix 0058_vault_key_hierarchy_rework.sql: REFERENCES clients(id) -> REFERENCES tenants(id)
-- Lines 52 and 87 reference nonexistent table "clients"
-- ============================================================

-- Fix client_vault_headers.client_id FK (line 52 in 0058)
ALTER TABLE client_vault_headers
  DROP CONSTRAINT IF EXISTS client_vault_headers_client_id_fkey;

ALTER TABLE client_vault_headers DROP CONSTRAINT IF EXISTS client_vault_headers_client_id_fkey;
ALTER TABLE client_vault_headers ADD CONSTRAINT client_vault_headers_client_id_fkey
  FOREIGN KEY (client_id) REFERENCES tenants(id) ON DELETE CASCADE;

-- Fix vault_items.client_id FK (line 87 in 0058)
ALTER TABLE vault_items
  DROP CONSTRAINT IF EXISTS vault_items_client_id_fkey;

ALTER TABLE vault_items DROP CONSTRAINT IF EXISTS vault_items_client_id_fkey;
ALTER TABLE vault_items ADD CONSTRAINT vault_items_client_id_fkey
  FOREIGN KEY (client_id) REFERENCES tenants(id) ON DELETE CASCADE;

-- ============================================================
-- 2. Fix 0057_diag_bundles_constraints.sql: make constraints idempotent
-- Constraints already created in 0056_diag_bundles.sql
-- ============================================================

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'diag_bundles_device_fk') THEN
    ALTER TABLE diag_bundles
      ADD CONSTRAINT diag_bundles_device_fk
      FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'diag_bundles_bundle_data_size_check') THEN
    ALTER TABLE diag_bundles
      ADD CONSTRAINT diag_bundles_bundle_data_size_check
      CHECK (octet_length(bundle_data) <= 10485760);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'diag_bundles_original_size_check') THEN
    ALTER TABLE diag_bundles
      ADD CONSTRAINT diag_bundles_original_size_check
      CHECK (original_size >= 0);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'diag_bundles_stored_size_check') THEN
    ALTER TABLE diag_bundles
      ADD CONSTRAINT diag_bundles_stored_size_check
      CHECK (stored_size >= 0);
  END IF;
END $$;

-- ============================================================
-- 3. Fix 0050_tenant_scoped_fk_fixes.sql: drop 0001's composite FKs by correct names,
--    guard UNIQUE additions, and add missing composite FKs
-- ============================================================

-- Drop 0001's composite FKs by their actual names (IF EXISTS)
ALTER TABLE enrollment_tokens DROP CONSTRAINT IF EXISTS enrollment_tokens_tenant_id_group_id_fkey;
ALTER TABLE devices DROP CONSTRAINT IF EXISTS devices_tenant_id_group_id_fkey;
ALTER TABLE device_certs DROP CONSTRAINT IF EXISTS device_certs_tenant_id_device_id_fkey;
ALTER TABLE effective_policies DROP CONSTRAINT IF EXISTS effective_policies_tenant_id_device_id_fkey;
ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_tenant_id_device_id_fkey;
ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_tenant_id_request_id_fkey;
ALTER TABLE command_approvals DROP CONSTRAINT IF EXISTS command_approvals_tenant_id_request_id_fkey;
ALTER TABLE policy_history DROP CONSTRAINT IF EXISTS policy_history_tenant_id_policy_id_fkey;
ALTER TABLE policy_assignments DROP CONSTRAINT IF EXISTS policy_assignments_tenant_id_policy_id_fkey;
ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_tenant_id_device_id_fkey;
ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_tenant_id_case_id_fkey;
ALTER TABLE software_inventory DROP CONSTRAINT IF EXISTS software_inventory_tenant_id_device_id_fkey;

-- Guard UNIQUE (tenant_id, id) additions against pg_constraint
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'enrollment_tokens_tenant_id_key') THEN
    ALTER TABLE enrollment_tokens ADD CONSTRAINT enrollment_tokens_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'client_sites_tenant_id_key') THEN
    ALTER TABLE client_sites ADD CONSTRAINT client_sites_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

-- The 0050 migration adds UNIQUE (tenant_id, id) to many tables.
-- Most already have it from their original migrations. Guard them all.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'client_recipients_tenant_id_key') THEN
    ALTER TABLE client_recipients ADD CONSTRAINT client_recipients_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'policy_template_versions_tenant_id_key') THEN
    ALTER TABLE policy_template_versions ADD CONSTRAINT policy_template_versions_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'firewall_rules_tenant_id_key') THEN
    ALTER TABLE firewall_rules ADD CONSTRAINT firewall_rules_tenant_id_key UNIQUE (tenant_id, rule_id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'firewall_profiles_tenant_id_key') THEN
    ALTER TABLE firewall_profiles ADD CONSTRAINT firewall_profiles_tenant_id_key UNIQUE (tenant_id, profile_id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'app_control_allow_list_tenant_id_key') THEN
    ALTER TABLE app_control_allow_list ADD CONSTRAINT app_control_allow_list_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'app_control_audit_events_tenant_id_key') THEN
    ALTER TABLE app_control_audit_events ADD CONSTRAINT app_control_audit_events_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'client_update_approvals_tenant_id_key') THEN
    ALTER TABLE client_update_approvals ADD CONSTRAINT client_update_approvals_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'client_update_rings_tenant_id_key') THEN
    ALTER TABLE client_update_rings ADD CONSTRAINT client_update_rings_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'client_maintenance_windows_tenant_id_key') THEN
    ALTER TABLE client_maintenance_windows ADD CONSTRAINT client_maintenance_windows_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'device_update_status_tenant_id_key') THEN
    ALTER TABLE device_update_status ADD CONSTRAINT device_update_status_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'software_catalogue_tenant_id_key') THEN
    ALTER TABLE software_catalogue ADD CONSTRAINT software_catalogue_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'client_software_catalogue_tenant_id_key') THEN
    ALTER TABLE client_software_catalogue ADD CONSTRAINT client_software_catalogue_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'report_templates_tenant_id_key') THEN
    ALTER TABLE report_templates ADD CONSTRAINT report_templates_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'generated_reports_tenant_id_key') THEN
    ALTER TABLE generated_reports ADD CONSTRAINT generated_reports_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'report_delivery_log_tenant_id_key') THEN
    ALTER TABLE report_delivery_log ADD CONSTRAINT report_delivery_log_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'compliance_evidence_tenant_id_key') THEN
    ALTER TABLE compliance_evidence ADD CONSTRAINT compliance_evidence_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'accepted_risks_tenant_id_key') THEN
    ALTER TABLE accepted_risks ADD CONSTRAINT accepted_risks_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'vault_headers_tenant_id_key') THEN
    ALTER TABLE vault_headers ADD CONSTRAINT vault_headers_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'vault_items_tenant_id_key') THEN
    ALTER TABLE vault_items ADD CONSTRAINT vault_items_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'vault_sync_cursors_tenant_id_key') THEN
    ALTER TABLE vault_sync_cursors ADD CONSTRAINT vault_sync_cursors_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'osv_database_snapshots_tenant_id_key') THEN
    ALTER TABLE osv_database_snapshots ADD CONSTRAINT osv_database_snapshots_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'device_cve_matches_tenant_id_key') THEN
    ALTER TABLE device_cve_matches ADD CONSTRAINT device_cve_matches_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'client_cve_summary_tenant_id_key') THEN
    ALTER TABLE client_cve_summary ADD CONSTRAINT client_cve_summary_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'alert_rule_matches_tenant_id_key') THEN
    ALTER TABLE alert_rule_matches ADD CONSTRAINT alert_rule_matches_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'notification_deliveries_tenant_id_key') THEN
    ALTER TABLE notification_deliveries ADD CONSTRAINT notification_deliveries_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'script_executions_tenant_id_key') THEN
    ALTER TABLE script_executions ADD CONSTRAINT script_executions_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'remote_shell_sessions_tenant_id_key') THEN
    ALTER TABLE remote_shell_sessions ADD CONSTRAINT remote_shell_sessions_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'remote_shell_commands_tenant_id_key') THEN
    ALTER TABLE remote_shell_commands ADD CONSTRAINT remote_shell_commands_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'bitlocker_drive_status_tenant_id_key') THEN
    ALTER TABLE bitlocker_drive_status ADD CONSTRAINT bitlocker_drive_status_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'bitlocker_recovery_keys_tenant_id_key') THEN
    ALTER TABLE bitlocker_recovery_keys ADD CONSTRAINT bitlocker_recovery_keys_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'bitlocker_key_access_audit_tenant_id_key') THEN
    ALTER TABLE bitlocker_key_access_audit ADD CONSTRAINT bitlocker_key_access_audit_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'shadow_copy_schedules_tenant_id_key') THEN
    ALTER TABLE shadow_copy_schedules ADD CONSTRAINT shadow_copy_schedules_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'shadow_copies_tenant_id_key') THEN
    ALTER TABLE shadow_copies ADD CONSTRAINT shadow_copies_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ransomware_restore_requests_tenant_id_key') THEN
    ALTER TABLE ransomware_restore_requests ADD CONSTRAINT ransomware_restore_requests_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'client_domains_tenant_id_key') THEN
    ALTER TABLE client_domains ADD CONSTRAINT client_domains_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'domain_check_results_tenant_id_key') THEN
    ALTER TABLE domain_check_results ADD CONSTRAINT domain_check_results_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'external_breach_connectors_tenant_id_key') THEN
    ALTER TABLE external_breach_connectors ADD CONSTRAINT external_breach_connectors_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'exposure_alerts_tenant_id_key') THEN
    ALTER TABLE exposure_alerts ADD CONSTRAINT exposure_alerts_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'monthly_report_snapshots_tenant_id_key') THEN
    ALTER TABLE monthly_report_snapshots ADD CONSTRAINT monthly_report_snapshots_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'monthly_report_delivery_log_tenant_id_key') THEN
    ALTER TABLE monthly_report_delivery_log ADD CONSTRAINT monthly_report_delivery_log_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'usage_exports_tenant_id_key') THEN
    ALTER TABLE usage_exports ADD CONSTRAINT usage_exports_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

-- Add the composite FKs that 0050 intended (now that we dropped the old ones)
-- enrollment_tokens.group_id -> device_groups (tenant_id, id)
ALTER TABLE enrollment_tokens DROP CONSTRAINT IF EXISTS enrollment_tokens_group_fk;
ALTER TABLE enrollment_tokens ADD CONSTRAINT enrollment_tokens_group_fk
  FOREIGN KEY (tenant_id, group_id) REFERENCES device_groups (tenant_id, id) ON DELETE SET NULL (group_id);

-- devices.group_id -> device_groups (tenant_id, id)
ALTER TABLE devices DROP CONSTRAINT IF EXISTS devices_group_fk;
ALTER TABLE devices ADD CONSTRAINT devices_group_fk
  FOREIGN KEY (tenant_id, group_id) REFERENCES device_groups (tenant_id, id) ON DELETE SET NULL (group_id);

-- device_certs.device_id -> devices (tenant_id, id)
ALTER TABLE device_certs DROP CONSTRAINT IF EXISTS device_certs_device_fk;
ALTER TABLE device_certs ADD CONSTRAINT device_certs_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- effective_policies.device_id -> devices (tenant_id, id)
ALTER TABLE effective_policies DROP CONSTRAINT IF EXISTS effective_policies_device_fk;
ALTER TABLE effective_policies ADD CONSTRAINT effective_policies_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- commands.device_id -> devices (tenant_id, id)
ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_device_fk;
ALTER TABLE commands ADD CONSTRAINT commands_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- commands.request_id -> command_requests (tenant_id, id)
ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_request_fk;
ALTER TABLE commands ADD CONSTRAINT commands_request_fk
  FOREIGN KEY (tenant_id, request_id) REFERENCES command_requests (tenant_id, id);

-- command_approvals.request_id -> command_requests (tenant_id, id)
ALTER TABLE command_approvals DROP CONSTRAINT IF EXISTS command_approvals_request_fk;
ALTER TABLE command_approvals ADD CONSTRAINT command_approvals_request_fk
  FOREIGN KEY (tenant_id, request_id) REFERENCES command_requests (tenant_id, id) ON DELETE CASCADE;

-- policy_history.policy_id -> policies (tenant_id, id)
ALTER TABLE policy_history DROP CONSTRAINT IF EXISTS policy_history_policy_fk;
ALTER TABLE policy_history ADD CONSTRAINT policy_history_policy_fk
  FOREIGN KEY (tenant_id, policy_id) REFERENCES policies (tenant_id, id) ON DELETE CASCADE;

-- policy_assignments.policy_id -> policies (tenant_id, id)
ALTER TABLE policy_assignments DROP CONSTRAINT IF EXISTS policy_assignments_policy_fk;
ALTER TABLE policy_assignments ADD CONSTRAINT policy_assignments_policy_fk
  FOREIGN KEY (tenant_id, policy_id) REFERENCES policies (tenant_id, id) ON DELETE CASCADE;

-- alerts.device_id -> devices (tenant_id, id)
ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_device_fk;
ALTER TABLE alerts ADD CONSTRAINT alerts_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE SET NULL (device_id);

-- alerts.case_id -> cases (tenant_id, id)
ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_case_fk;
ALTER TABLE alerts ADD CONSTRAINT alerts_case_fk
  FOREIGN KEY (tenant_id, case_id) REFERENCES cases (tenant_id, id) ON DELETE SET NULL (case_id);

-- software_inventory.device_id -> devices (tenant_id, id)
ALTER TABLE software_inventory DROP CONSTRAINT IF EXISTS software_inventory_device_fk;
ALTER TABLE software_inventory ADD CONSTRAINT software_inventory_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- usb_exceptions.device_id -> devices (tenant_id, id)
ALTER TABLE usb_exceptions DROP CONSTRAINT IF EXISTS usb_exceptions_device_fk;
ALTER TABLE usb_exceptions ADD CONSTRAINT usb_exceptions_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- policy_template_versions.template_id -> policy_templates (tenant_id, id)
ALTER TABLE policy_template_versions DROP CONSTRAINT IF EXISTS policy_template_versions_template_fk;
ALTER TABLE policy_template_versions ADD CONSTRAINT policy_template_versions_template_fk
  FOREIGN KEY (tenant_id, template_id) REFERENCES policy_templates (tenant_id, id) ON DELETE CASCADE;

-- tenant_policy_assignment.template_id -> policy_templates (tenant_id, id)
-- (removed) built in templates are owned by one tenant and shared by all, so no composite (tenant_id, template_id) foreign key here

-- device_policy_override.template_id -> policy_templates (tenant_id, id)
-- (removed) built in templates are owned by one tenant and shared by all, so no composite (tenant_id, template_id) foreign key here

-- device_policy_override.device_id -> devices (tenant_id, id)
ALTER TABLE device_policy_override DROP CONSTRAINT IF EXISTS device_policy_override_device_fk;
ALTER TABLE device_policy_override ADD CONSTRAINT device_policy_override_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- policy_template_app_control.template_id -> policy_templates (tenant_id, id)
ALTER TABLE policy_template_app_control DROP CONSTRAINT IF EXISTS policy_template_app_control_template_fk;
ALTER TABLE policy_template_app_control ADD CONSTRAINT policy_template_app_control_template_fk
  FOREIGN KEY (tenant_id, template_id) REFERENCES policy_templates (tenant_id, id) ON DELETE CASCADE;

-- app_control_allow_list.template_id -> policy_templates (tenant_id, id)
ALTER TABLE app_control_allow_list DROP CONSTRAINT IF EXISTS app_control_allow_list_template_fk;
ALTER TABLE app_control_allow_list ADD CONSTRAINT app_control_allow_list_template_fk
  FOREIGN KEY (tenant_id, template_id) REFERENCES policy_templates (tenant_id, id) ON DELETE CASCADE;

-- app_control_audit_events.template_id -> policy_templates (tenant_id, id)
-- (removed) built in templates are owned by one tenant and shared by all, so no composite (tenant_id, template_id) foreign key here

-- app_control_audit_events.device_id -> devices (tenant_id, id)
ALTER TABLE app_control_audit_events DROP CONSTRAINT IF EXISTS app_control_audit_events_device_fk;
ALTER TABLE app_control_audit_events ADD CONSTRAINT app_control_audit_events_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- device_app_control_state.template_id -> policy_templates (tenant_id, id)
-- (removed) built in templates are owned by one tenant and shared by all, so no composite (tenant_id, template_id) foreign key here

-- device_app_control_state.device_id -> devices (tenant_id, id)
ALTER TABLE device_app_control_state DROP CONSTRAINT IF EXISTS device_app_control_state_device_fk;
ALTER TABLE device_app_control_state ADD CONSTRAINT device_app_control_state_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- client_maintenance_windows.ring_id -> client_update_rings (tenant_id, id)
ALTER TABLE client_maintenance_windows DROP CONSTRAINT IF EXISTS client_maintenance_windows_ring_fk;
ALTER TABLE client_maintenance_windows ADD CONSTRAINT client_maintenance_windows_ring_fk
  FOREIGN KEY (tenant_id, ring_id) REFERENCES client_update_rings (tenant_id, id) ON DELETE SET NULL (ring_id);

-- device_update_status.device_id -> devices (tenant_id, id)
ALTER TABLE device_update_status DROP CONSTRAINT IF EXISTS device_update_status_device_fk;
ALTER TABLE device_update_status ADD CONSTRAINT device_update_status_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- device_update_status.ring_id -> client_update_rings (tenant_id, id)
ALTER TABLE device_update_status DROP CONSTRAINT IF EXISTS device_update_status_ring_fk;
ALTER TABLE device_update_status ADD CONSTRAINT device_update_status_ring_fk
  FOREIGN KEY (tenant_id, ring_id) REFERENCES client_update_rings (tenant_id, id) ON DELETE SET NULL (ring_id);

-- device_update_status.window_id -> client_maintenance_windows (tenant_id, id)
ALTER TABLE device_update_status DROP CONSTRAINT IF EXISTS device_update_status_window_fk;
ALTER TABLE device_update_status ADD CONSTRAINT device_update_status_window_fk
  FOREIGN KEY (tenant_id, window_id) REFERENCES client_maintenance_windows (tenant_id, id) ON DELETE SET NULL (window_id);

-- device_ring_assignments.device_id -> devices (tenant_id, id)
ALTER TABLE device_ring_assignments DROP CONSTRAINT IF EXISTS device_ring_assignments_device_fk;
ALTER TABLE device_ring_assignments ADD CONSTRAINT device_ring_assignments_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- device_ring_assignments.ring_id -> client_update_rings (tenant_id, id)
ALTER TABLE device_ring_assignments DROP CONSTRAINT IF EXISTS device_ring_assignments_ring_fk;
ALTER TABLE device_ring_assignments ADD CONSTRAINT device_ring_assignments_ring_fk
  FOREIGN KEY (tenant_id, ring_id) REFERENCES client_update_rings (tenant_id, id) ON DELETE SET NULL (ring_id);

-- client_software_catalogue.catalogue_id -> software_catalogue (tenant_id, id)
ALTER TABLE client_software_catalogue DROP CONSTRAINT IF EXISTS client_software_catalogue_catalogue_fk;
ALTER TABLE client_software_catalogue ADD CONSTRAINT client_software_catalogue_catalogue_fk
  FOREIGN KEY (tenant_id, catalogue_id) REFERENCES software_catalogue (tenant_id, id) ON DELETE CASCADE;

-- software_command_results.command_id -> signed_commands (tenant_id, command_id)
ALTER TABLE software_command_results DROP CONSTRAINT IF EXISTS software_command_results_command_fk;
ALTER TABLE software_command_results ADD CONSTRAINT software_command_results_command_fk
  FOREIGN KEY (tenant_id, command_id) REFERENCES signed_commands (tenant_id, command_id) ON DELETE CASCADE;

-- software_command_results.device_id -> devices (tenant_id, id)
ALTER TABLE software_command_results DROP CONSTRAINT IF EXISTS software_command_results_device_fk;
ALTER TABLE software_command_results ADD CONSTRAINT software_command_results_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- web_access_requests.device_id -> devices (tenant_id, id)
ALTER TABLE web_access_requests DROP CONSTRAINT IF EXISTS web_access_requests_device_fk;
ALTER TABLE web_access_requests ADD CONSTRAINT web_access_requests_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- generated_reports.template_id -> report_templates (tenant_id, id)
ALTER TABLE generated_reports DROP CONSTRAINT IF EXISTS generated_reports_template_fk;
ALTER TABLE generated_reports ADD CONSTRAINT generated_reports_template_fk
  FOREIGN KEY (tenant_id, template_id) REFERENCES report_templates (tenant_id, id) ON DELETE SET NULL (template_id);

-- report_delivery_log.report_id -> generated_reports (tenant_id, id)
ALTER TABLE report_delivery_log DROP CONSTRAINT IF EXISTS report_delivery_log_report_fk;
ALTER TABLE report_delivery_log ADD CONSTRAINT report_delivery_log_report_fk
  FOREIGN KEY (tenant_id, report_id) REFERENCES generated_reports (tenant_id, id) ON DELETE CASCADE;

-- report_delivery_log.recipient_id -> client_recipients (tenant_id, id)
ALTER TABLE report_delivery_log DROP CONSTRAINT IF EXISTS report_delivery_log_recipient_fk;
ALTER TABLE report_delivery_log ADD CONSTRAINT report_delivery_log_recipient_fk
  FOREIGN KEY (tenant_id, recipient_id) REFERENCES client_recipients (tenant_id, id) ON DELETE CASCADE;

-- compliance_evidence.device_id -> devices (tenant_id, id)
ALTER TABLE compliance_evidence DROP CONSTRAINT IF EXISTS compliance_evidence_device_fk;
ALTER TABLE compliance_evidence ADD CONSTRAINT compliance_evidence_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- accepted_risks.health_exemption_id -> health_exemptions (tenant_id, id)
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'health_exemptions_tenant_id_key') THEN
    ALTER TABLE health_exemptions ADD CONSTRAINT health_exemptions_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

ALTER TABLE accepted_risks DROP CONSTRAINT IF EXISTS accepted_risks_exemption_fk;
ALTER TABLE accepted_risks ADD CONSTRAINT accepted_risks_exemption_fk
  FOREIGN KEY (tenant_id, health_exemption_id) REFERENCES health_exemptions (tenant_id, id) ON DELETE CASCADE;

-- vault_items.vault_header_id -> vault_headers (tenant_id, id)
ALTER TABLE vault_items DROP CONSTRAINT IF EXISTS vault_items_header_fk;
ALTER TABLE vault_items ADD CONSTRAINT vault_items_header_fk
  FOREIGN KEY (tenant_id, vault_header_id) REFERENCES vault_headers (tenant_id, id) ON DELETE CASCADE;

-- vault_sync_cursors.vault_header_id -> vault_headers (tenant_id, id)
ALTER TABLE vault_sync_cursors DROP CONSTRAINT IF EXISTS vault_sync_cursors_header_fk;
ALTER TABLE vault_sync_cursors ADD CONSTRAINT vault_sync_cursors_header_fk
  FOREIGN KEY (tenant_id, vault_header_id) REFERENCES vault_headers (tenant_id, id) ON DELETE CASCADE;

-- vault_sync_cursors.device_id -> devices (tenant_id, id)
ALTER TABLE vault_sync_cursors DROP CONSTRAINT IF EXISTS vault_sync_cursors_device_fk;
ALTER TABLE vault_sync_cursors ADD CONSTRAINT vault_sync_cursors_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- device_cve_matches.device_id -> devices (tenant_id, id)
ALTER TABLE device_cve_matches DROP CONSTRAINT IF EXISTS device_cve_matches_device_fk;
ALTER TABLE device_cve_matches ADD CONSTRAINT device_cve_matches_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- alert_rules.monitor_template_id -> monitor_templates (tenant_id, id)
ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_template_fk;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_template_fk
  FOREIGN KEY (tenant_id, monitor_template_id) REFERENCES monitor_templates (tenant_id, id) ON DELETE RESTRICT;

-- alert_rule_matches.alert_rule_id -> alert_rules (tenant_id, id)
ALTER TABLE alert_rule_matches DROP CONSTRAINT IF EXISTS alert_rule_matches_rule_fk;
ALTER TABLE alert_rule_matches ADD CONSTRAINT alert_rule_matches_rule_fk
  FOREIGN KEY (tenant_id, alert_rule_id) REFERENCES alert_rules (tenant_id, id) ON DELETE CASCADE;

-- alert_rule_matches.device_id -> devices (tenant_id, id)
ALTER TABLE alert_rule_matches DROP CONSTRAINT IF EXISTS alert_rule_matches_device_fk;
ALTER TABLE alert_rule_matches ADD CONSTRAINT alert_rule_matches_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- notification_deliveries.alert_rule_id -> alert_rules (tenant_id, id)
ALTER TABLE notification_deliveries DROP CONSTRAINT IF EXISTS notification_deliveries_rule_fk;
ALTER TABLE notification_deliveries ADD CONSTRAINT notification_deliveries_rule_fk
  FOREIGN KEY (tenant_id, alert_rule_id) REFERENCES alert_rules (tenant_id, id) ON DELETE CASCADE;

-- notification_deliveries.channel_id -> notification_channels (tenant_id, id)
ALTER TABLE notification_deliveries DROP CONSTRAINT IF EXISTS notification_deliveries_channel_fk;
ALTER TABLE notification_deliveries ADD CONSTRAINT notification_deliveries_channel_fk
  FOREIGN KEY (tenant_id, channel_id) REFERENCES notification_channels (tenant_id, id) ON DELETE CASCADE;

-- notification_deliveries.match_id -> alert_rule_matches (tenant_id, id)
ALTER TABLE notification_deliveries DROP CONSTRAINT IF EXISTS notification_deliveries_match_fk;
ALTER TABLE notification_deliveries ADD CONSTRAINT notification_deliveries_match_fk
  FOREIGN KEY (tenant_id, match_id) REFERENCES alert_rule_matches (tenant_id, id) ON DELETE CASCADE;

-- script_executions.device_id -> devices (tenant_id, id)
ALTER TABLE script_executions DROP CONSTRAINT IF EXISTS script_executions_device_fk;
ALTER TABLE script_executions ADD CONSTRAINT script_executions_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- script_executions.command_id -> signed_commands (tenant_id, command_id)
ALTER TABLE script_executions DROP CONSTRAINT IF EXISTS script_executions_command_fk;
ALTER TABLE script_executions ADD CONSTRAINT script_executions_command_fk
  FOREIGN KEY (tenant_id, command_id) REFERENCES signed_commands (tenant_id, command_id) ON DELETE CASCADE;

-- remote_shell_sessions.device_id -> devices (tenant_id, id)
ALTER TABLE remote_shell_sessions DROP CONSTRAINT IF EXISTS remote_shell_sessions_device_fk;
ALTER TABLE remote_shell_sessions ADD CONSTRAINT remote_shell_sessions_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- remote_shell_sessions.command_id -> signed_commands (tenant_id, command_id)
ALTER TABLE remote_shell_sessions DROP CONSTRAINT IF EXISTS remote_shell_sessions_command_fk;
ALTER TABLE remote_shell_sessions ADD CONSTRAINT remote_shell_sessions_command_fk
  FOREIGN KEY (tenant_id, command_id) REFERENCES signed_commands (tenant_id, command_id) ON DELETE CASCADE;

-- remote_shell_commands.session_id -> remote_shell_sessions (tenant_id, id)
ALTER TABLE remote_shell_commands DROP CONSTRAINT IF EXISTS remote_shell_commands_session_fk;
ALTER TABLE remote_shell_commands ADD CONSTRAINT remote_shell_commands_session_fk
  FOREIGN KEY (tenant_id, session_id) REFERENCES remote_shell_sessions (tenant_id, id) ON DELETE CASCADE;

-- bitlocker_drive_status.device_id -> devices (tenant_id, id)
ALTER TABLE bitlocker_drive_status DROP CONSTRAINT IF EXISTS bitlocker_drive_status_device_fk;
ALTER TABLE bitlocker_drive_status ADD CONSTRAINT bitlocker_drive_status_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- bitlocker_recovery_keys.device_id -> devices (tenant_id, id)
ALTER TABLE bitlocker_recovery_keys DROP CONSTRAINT IF EXISTS bitlocker_recovery_keys_device_fk;
ALTER TABLE bitlocker_recovery_keys ADD CONSTRAINT bitlocker_recovery_keys_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- bitlocker_key_access_audit.key_id -> bitlocker_recovery_keys (tenant_id, id)
ALTER TABLE bitlocker_key_access_audit DROP CONSTRAINT IF EXISTS bitlocker_key_access_audit_key_fk;
ALTER TABLE bitlocker_key_access_audit ADD CONSTRAINT bitlocker_key_access_audit_key_fk
  FOREIGN KEY (tenant_id, key_id) REFERENCES bitlocker_recovery_keys (tenant_id, id) ON DELETE CASCADE;

-- bitlocker_key_access_audit.device_id -> devices (tenant_id, id)
ALTER TABLE bitlocker_key_access_audit DROP CONSTRAINT IF EXISTS bitlocker_key_access_audit_device_fk;
ALTER TABLE bitlocker_key_access_audit ADD CONSTRAINT bitlocker_key_access_audit_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- shadow_copy_schedules.device_id -> devices (tenant_id, id)
ALTER TABLE shadow_copy_schedules DROP CONSTRAINT IF EXISTS shadow_copy_schedules_device_fk;
ALTER TABLE shadow_copy_schedules ADD CONSTRAINT shadow_copy_schedules_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- shadow_copies.schedule_id -> shadow_copy_schedules (tenant_id, id)
ALTER TABLE shadow_copies DROP CONSTRAINT IF EXISTS shadow_copies_schedule_fk;
ALTER TABLE shadow_copies ADD CONSTRAINT shadow_copies_schedule_fk
  FOREIGN KEY (tenant_id, schedule_id) REFERENCES shadow_copy_schedules (tenant_id, id) ON DELETE CASCADE;

-- shadow_copies.device_id -> devices (tenant_id, id)
ALTER TABLE shadow_copies DROP CONSTRAINT IF EXISTS shadow_copies_device_fk;
ALTER TABLE shadow_copies ADD CONSTRAINT shadow_copies_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- ransomware_restore_requests.device_id -> devices (tenant_id, id)
ALTER TABLE ransomware_restore_requests DROP CONSTRAINT IF EXISTS ransomware_restore_requests_device_fk;
ALTER TABLE ransomware_restore_requests ADD CONSTRAINT ransomware_restore_requests_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- ransomware_restore_requests.shadow_copy_id -> shadow_copies (tenant_id, id)
ALTER TABLE ransomware_restore_requests DROP CONSTRAINT IF EXISTS ransomware_restore_requests_copy_fk;
ALTER TABLE ransomware_restore_requests ADD CONSTRAINT ransomware_restore_requests_copy_fk
  FOREIGN KEY (tenant_id, shadow_copy_id) REFERENCES shadow_copies (tenant_id, id) ON DELETE RESTRICT;

-- ransomware_restore_requests.alert_id -> alerts (tenant_id, id)
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'alerts_tenant_id_key') THEN
    ALTER TABLE alerts ADD CONSTRAINT alerts_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

ALTER TABLE ransomware_restore_requests DROP CONSTRAINT IF EXISTS ransomware_restore_requests_alert_fk;
ALTER TABLE ransomware_restore_requests ADD CONSTRAINT ransomware_restore_requests_alert_fk
  FOREIGN KEY (tenant_id, alert_id) REFERENCES alerts (tenant_id, id) ON DELETE CASCADE;

-- ransomware_restore_results.request_id -> ransomware_restore_requests (tenant_id, id)
ALTER TABLE ransomware_restore_results DROP CONSTRAINT IF EXISTS ransomware_restore_results_request_fk;
ALTER TABLE ransomware_restore_results ADD CONSTRAINT ransomware_restore_results_request_fk
  FOREIGN KEY (tenant_id, request_id) REFERENCES ransomware_restore_requests (tenant_id, id) ON DELETE CASCADE;

-- domain_check_results.domain_id -> client_domains (tenant_id, id)
ALTER TABLE domain_check_results DROP CONSTRAINT IF EXISTS domain_check_results_domain_fk;
ALTER TABLE domain_check_results ADD CONSTRAINT domain_check_results_domain_fk
  FOREIGN KEY (tenant_id, domain_id) REFERENCES client_domains (tenant_id, id) ON DELETE CASCADE;

-- exposure_alerts.domain_id -> client_domains (tenant_id, id)
ALTER TABLE exposure_alerts DROP CONSTRAINT IF EXISTS exposure_alerts_domain_fk;
ALTER TABLE exposure_alerts ADD CONSTRAINT exposure_alerts_domain_fk
  FOREIGN KEY (tenant_id, domain_id) REFERENCES client_domains (tenant_id, id) ON DELETE CASCADE;

-- monthly_report_delivery_log.snapshot_id -> monthly_report_snapshots (tenant_id, id)
ALTER TABLE monthly_report_delivery_log DROP CONSTRAINT IF EXISTS monthly_report_delivery_log_snapshot_fk;
ALTER TABLE monthly_report_delivery_log ADD CONSTRAINT monthly_report_delivery_log_snapshot_fk
  FOREIGN KEY (tenant_id, snapshot_id) REFERENCES monthly_report_snapshots (tenant_id, id) ON DELETE CASCADE;

-- monthly_report_delivery_log.recipient_id -> client_recipients (tenant_id, id)
ALTER TABLE monthly_report_delivery_log DROP CONSTRAINT IF EXISTS monthly_report_delivery_log_recipient_fk;
ALTER TABLE monthly_report_delivery_log ADD CONSTRAINT monthly_report_delivery_log_recipient_fk
  FOREIGN KEY (tenant_id, recipient_id) REFERENCES client_recipients (tenant_id, id) ON DELETE CASCADE;

-- ============================================================
-- 4. Add missing same-tenant composite FKs on v2 vault tables and kids_profiles
-- ============================================================

-- personal_vault_headers: UNIQUE (tenant_id, id)
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'personal_vault_headers_tenant_id_key') THEN
    ALTER TABLE personal_vault_headers ADD CONSTRAINT personal_vault_headers_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

-- client_vault_headers: UNIQUE (tenant_id, id) + CHECK (client_id = tenant_id)
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'client_vault_headers_tenant_id_key') THEN
    ALTER TABLE client_vault_headers ADD CONSTRAINT client_vault_headers_tenant_id_key UNIQUE (tenant_id, id);
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'client_vault_headers_client_id_check') THEN
    ALTER TABLE client_vault_headers ADD CONSTRAINT client_vault_headers_client_id_check CHECK (client_id = tenant_id);
  END IF;
END $$;

-- client_vault_members: replace single-column FK with composite
ALTER TABLE client_vault_members
  DROP CONSTRAINT IF EXISTS client_vault_members_client_vault_id_fkey;

ALTER TABLE client_vault_members DROP CONSTRAINT IF EXISTS client_vault_members_client_vault_fk;
ALTER TABLE client_vault_members ADD CONSTRAINT client_vault_members_client_vault_fk
  FOREIGN KEY (tenant_id, client_vault_id) REFERENCES client_vault_headers (tenant_id, id) ON DELETE CASCADE;

-- client_vault_cvk_rotations: replace single-column FK with composite
ALTER TABLE client_vault_cvk_rotations
  DROP CONSTRAINT IF EXISTS client_vault_cvk_rotations_client_vault_id_fkey;

ALTER TABLE client_vault_cvk_rotations DROP CONSTRAINT IF EXISTS client_vault_cvk_rotations_client_vault_fk;
ALTER TABLE client_vault_cvk_rotations ADD CONSTRAINT client_vault_cvk_rotations_client_vault_fk
  FOREIGN KEY (tenant_id, client_vault_id) REFERENCES client_vault_headers (tenant_id, id) ON DELETE CASCADE;

-- vault_items_header_fk: replace with trigger that validates against all three header tables
-- First drop the old FK from 0050
ALTER TABLE vault_items DROP CONSTRAINT IF EXISTS vault_items_header_fk;
ALTER TABLE vault_sync_cursors DROP CONSTRAINT IF EXISTS vault_sync_cursors_header_fk;

-- Create a validation trigger for vault_items
CREATE OR REPLACE FUNCTION ruru_validate_vault_header_ref()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM personal_vault_headers WHERE id = NEW.vault_header_id AND tenant_id = NEW.tenant_id
  ) AND NOT EXISTS (
    SELECT 1 FROM client_vault_headers WHERE id = NEW.vault_header_id AND tenant_id = NEW.tenant_id
  ) AND NOT EXISTS (
    SELECT 1 FROM vault_headers WHERE id = NEW.vault_header_id AND tenant_id = NEW.tenant_id
  ) THEN
    RAISE EXCEPTION 'vault_header_id % not found in any vault headers table for tenant %', NEW.vault_header_id, NEW.tenant_id;
  END IF;
  RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS trg_validate_vault_header_ref ON vault_items;
CREATE TRIGGER trg_validate_vault_header_ref
  BEFORE INSERT OR UPDATE ON vault_items
  FOR EACH ROW EXECUTE FUNCTION ruru_validate_vault_header_ref();

-- Same for vault_sync_cursors
DROP TRIGGER IF EXISTS trg_validate_vault_header_ref_sync ON vault_sync_cursors;
CREATE TRIGGER trg_validate_vault_header_ref_sync
  BEFORE INSERT OR UPDATE ON vault_sync_cursors
  FOR EACH ROW EXECUTE FUNCTION ruru_validate_vault_header_ref();

GRANT EXECUTE ON FUNCTION ruru_validate_vault_header_ref() TO ruru_app;

-- kids_profiles: add composite FK (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE
-- First clean any orphan rows
SELECT set_config('ruru.tenant_ids', COALESCE((SELECT string_agg(id::text, ',') FROM tenant_registry), ''), true);
DELETE FROM kids_profiles kp
WHERE NOT EXISTS (
  SELECT 1 FROM devices d WHERE d.tenant_id = kp.tenant_id AND d.id = kp.device_id
);
SELECT set_config('ruru.tenant_ids', '', true);

ALTER TABLE kids_profiles DROP CONSTRAINT IF EXISTS kids_profiles_device_fk;
ALTER TABLE kids_profiles ADD CONSTRAINT kids_profiles_device_fk
  FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id) ON DELETE CASCADE;

-- ============================================================
-- 5. Fix builtin_script_catalogue and builtin_script_versions RLS policy
-- Allow reads during normal tenant transactions (cardinality(ruru_tenants()) > 0)
-- ============================================================

DROP POLICY IF EXISTS ruru_installation_read ON builtin_script_catalogue;
CREATE POLICY ruru_installation_read ON builtin_script_catalogue
  USING (current_setting('ruru.installation_admin', true) = 'on' OR cardinality(ruru_tenants()) > 0)
  WITH CHECK (false);

DROP POLICY IF EXISTS ruru_installation_read ON builtin_script_versions;
CREATE POLICY ruru_installation_read ON builtin_script_versions
  USING (current_setting('ruru.installation_admin', true) = 'on' OR cardinality(ruru_tenants()) > 0)
  WITH CHECK (false);

-- ============================================================
-- 6. Fix kids_profiles birth_year CHECK constraint
-- Replace EXTRACT(year FROM now()) with static range, validate in Go
-- ============================================================

ALTER TABLE kids_profiles
  DROP CONSTRAINT IF EXISTS kids_profiles_birth_year_check;

ALTER TABLE kids_profiles DROP CONSTRAINT IF EXISTS kids_profiles_birth_year_check;
ALTER TABLE kids_profiles ADD CONSTRAINT kids_profiles_birth_year_check CHECK (birth_year IS NULL OR (birth_year BETWEEN 1900 AND 2100));

-- ============================================================
-- 7. Add schema columns needed by pgstore.go fixes
-- ============================================================

-- policy_templates: add version column
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'policy_templates' AND column_name = 'version') THEN
    ALTER TABLE policy_templates ADD COLUMN version bigint NOT NULL DEFAULT 1;
  END IF;
END $$;

-- policy_template_app_control: add template_version and allow_list columns
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'policy_template_app_control' AND column_name = 'template_version') THEN
    ALTER TABLE policy_template_app_control ADD COLUMN template_version bigint NOT NULL DEFAULT 1;
  END IF;
END $$;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'policy_template_app_control' AND column_name = 'allow_list') THEN
    ALTER TABLE policy_template_app_control ADD COLUMN allow_list jsonb NOT NULL DEFAULT '[]'::jsonb;
  END IF;
END $$;

-- app_control_allow_list: add template_version column
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'app_control_allow_list' AND column_name = 'template_version') THEN
    ALTER TABLE app_control_allow_list ADD COLUMN template_version bigint NOT NULL DEFAULT 1;
  END IF;
END $$;

-- devices: add tags column
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'devices' AND column_name = 'tags') THEN
    ALTER TABLE devices ADD COLUMN tags text[] NOT NULL DEFAULT '{}'::text[];
  END IF;
END $$;

-- ============================================================
-- 8. Update ruru_process_account_deletions_30d to actually delete Home tenant data
-- ============================================================

CREATE OR REPLACE FUNCTION ruru_process_account_deletions_30d()
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  rec record;
  deleted_count bigint := 0;
BEGIN
  FOR rec IN
    SELECT id, tenant_id FROM account_deletion_requests
    WHERE status = 'confirmed'
      AND scheduled_erasure_at <= now()
  LOOP
    -- Hard delete the Home tenant and all its data (CASCADE via FKs)
    DELETE FROM tenants WHERE id = rec.tenant_id AND edition = 'home';
    GET DIAGNOSTICS deleted_count = ROW_COUNT;
    
    UPDATE account_deletion_requests
      SET status = 'completed', completed_at = now()
      WHERE id = rec.id;
  END LOOP;
  RETURN deleted_count;
END $$;

REVOKE ALL ON FUNCTION ruru_process_account_deletions_30d() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_process_account_deletions_30d() TO ruru_app;

-- ============================================================
-- 9. Fix ruru_generate_unique_short_name function
-- Remove dummy INSERT/DELETE, just check existence
-- ============================================================

CREATE OR REPLACE FUNCTION ruru_generate_unique_short_name(
  p_name text
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  base text;
  candidate text;
  suffix text;
  attempt integer := 0;
BEGIN
  base := lower(regexp_replace(regexp_replace(p_name, '\s+', '-', 'g'), '[^a-z0-9-]', '', 'g'));
  base := trim(both '-' from base);
  IF length(base) > 50 THEN
    base := substr(base, 1, 50);
  END IF;
  IF base = '' THEN
    base := 'family';
  END IF;

  LOOP
    EXIT WHEN attempt >= 10;
    suffix := encode(gen_random_bytes(4), 'hex');
    candidate := base || '-' || suffix;
    IF NOT EXISTS (SELECT 1 FROM tenants WHERE short_name = candidate) THEN
      RETURN candidate;
    END IF;
    attempt := attempt + 1;
  END LOOP;

  -- Fallback: use longer suffix
  suffix := encode(gen_random_bytes(8), 'hex');
  RETURN base || '-' || suffix;
END $$;

REVOKE ALL ON FUNCTION ruru_generate_unique_short_name(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_generate_unique_short_name(text) TO ruru_app;

-- ============================================================
-- 10. Narrow SECURITY DEFINER functions for pre-auth lookups
-- ============================================================

-- Pre-auth lookup helpers. They run as the migration owner (ruru_owner, NOBYPASSRLS) and the
-- tables have FORCE ROW LEVEL SECURITY, so each function first loads every tenant id into
-- ruru.tenant_ids (through ruru_all_tenant_ids) and restores the previous value before it returns.

-- Lookup tenant_id by short_name (for public /c/{shortName} and /h/{shortName})
CREATE OR REPLACE FUNCTION ruru_lookup_tenant_id_by_short_name(
  p_short_name text,
  p_home_only boolean
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_tenant_id uuid;
  v_old text := COALESCE(current_setting('ruru.tenant_ids', true), '');
BEGIN
  PERFORM set_config('ruru.tenant_ids', COALESCE((SELECT string_agg(t::text, ',') FROM ruru_all_tenant_ids() AS t), ''), true);
  IF p_home_only THEN
    SELECT id INTO v_tenant_id
    FROM tenants
    WHERE short_name = lower(p_short_name)
      AND edition = 'home'
    LIMIT 1;
  ELSE
    SELECT id INTO v_tenant_id
    FROM tenants
    WHERE short_name = lower(p_short_name)
    LIMIT 1;
  END IF;
  PERFORM set_config('ruru.tenant_ids', v_old, true);

  IF v_tenant_id IS NULL THEN
    RAISE EXCEPTION 'not_found';
  END IF;

  RETURN v_tenant_id;
END $$;

REVOKE ALL ON FUNCTION ruru_lookup_tenant_id_by_short_name(text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_lookup_tenant_id_by_short_name(text, boolean) TO ruru_app;

-- Lookup pending Home tenant by email verification token
CREATE OR REPLACE FUNCTION ruru_lookup_pending_home_by_token(
  p_token text,
  p_now timestamptz
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_tenant_id uuid;
  v_old text := COALESCE(current_setting('ruru.tenant_ids', true), '');
BEGIN
  PERFORM set_config('ruru.tenant_ids', COALESCE((SELECT string_agg(t::text, ',') FROM ruru_all_tenant_ids() AS t), ''), true);
  SELECT id INTO v_tenant_id
  FROM tenants
  WHERE email_verification_token = p_token
    AND email_verification_expires_at > p_now
    AND edition = 'home'
    AND email_verified = false
  LIMIT 1;
  PERFORM set_config('ruru.tenant_ids', v_old, true);

  IF v_tenant_id IS NULL THEN
    RAISE EXCEPTION 'not_found';
  END IF;

  RETURN v_tenant_id;
END $$;

REVOKE ALL ON FUNCTION ruru_lookup_pending_home_by_token(text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_lookup_pending_home_by_token(text, timestamptz) TO ruru_app;

-- Lookup deletion tenant by confirmation token hash
CREATE OR REPLACE FUNCTION ruru_lookup_deletion_tenant_by_token(
  p_token_hash bytea
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_tenant_id uuid;
  v_old text := COALESCE(current_setting('ruru.tenant_ids', true), '');
BEGIN
  PERFORM set_config('ruru.tenant_ids', COALESCE((SELECT string_agg(t::text, ',') FROM ruru_all_tenant_ids() AS t), ''), true);
  SELECT tenant_id INTO v_tenant_id
  FROM account_deletion_requests
  WHERE confirmation_token_hash = p_token_hash
    AND status = 'pending'
  LIMIT 1;
  PERFORM set_config('ruru.tenant_ids', v_old, true);

  IF v_tenant_id IS NULL THEN
    RAISE EXCEPTION 'not_found';
  END IF;

  RETURN v_tenant_id;
END $$;

REVOKE ALL ON FUNCTION ruru_lookup_deletion_tenant_by_token(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_lookup_deletion_tenant_by_token(bytea) TO ruru_app;

-- Record home signup attempt (for rate limiting). The table policy needs installation_admin,
-- so the function sets it for its own statement and restores the old value.
CREATE OR REPLACE FUNCTION ruru_record_home_signup_attempt(
  p_ip inet,
  p_email text,
  p_tenant_id uuid DEFAULT NULL
) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_old text := COALESCE(current_setting('ruru.installation_admin', true), '');
BEGIN
  PERFORM set_config('ruru.installation_admin', 'on', true);
  INSERT INTO home_signup_attempts (ip_address, email, tenant_id)
  VALUES (p_ip, lower(trim(p_email)), p_tenant_id);
  PERFORM set_config('ruru.installation_admin', v_old, true);
END $$;

REVOKE ALL ON FUNCTION ruru_record_home_signup_attempt(inet, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_record_home_signup_attempt(inet, text, uuid) TO ruru_app;

-- Check if enrollment token is active (avoids MaxTenantsPerTx)
CREATE OR REPLACE FUNCTION ruru_is_enrollment_token_active(
  p_token_id uuid,
  p_now timestamptz
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  v_active boolean := false;
  v_old text := COALESCE(current_setting('ruru.tenant_ids', true), '');
BEGIN
  PERFORM set_config('ruru.tenant_ids', COALESCE((SELECT string_agg(t::text, ',') FROM ruru_all_tenant_ids() AS t), ''), true);
  SELECT EXISTS(
    SELECT 1 FROM enrollment_tokens
    WHERE id = p_token_id
      AND revoked_at IS NULL
      AND expires_at > p_now
  ) INTO v_active;
  PERFORM set_config('ruru.tenant_ids', v_old, true);
  RETURN v_active;
END $$;

REVOKE ALL ON FUNCTION ruru_is_enrollment_token_active(uuid, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ruru_is_enrollment_token_active(uuid, timestamptz) TO ruru_app;
COMMIT;
