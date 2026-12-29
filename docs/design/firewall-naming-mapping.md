# Firewall Naming Mapping Across Layers

This document describes the field name and type mappings between the three layers that handle firewall data:

| Concept | Agent Types (`internal/agent/settings/types.go`) | Server Store (`internal/server/api/firewall.go`) | Console API (`console/src/lib/api.ts`) |
|---------|--------------------------------------------------|--------------------------------------------------|----------------------------------------|
| Rule ID | `FirewallRule.ID` (string) | `FirewallRuleRecord.ID` (string) | `ApiFirewallRule.id` (string) |
| Tenant/Client ID | N/A (device-scoped) | `FirewallRuleRecord.ClientID` / `FirewallRuleRecord.TenantID` | `ApiFirewallRule.client_id` (string) |
| Device ID | `FirewallRule.DeviceID` (via Engine) | `FirewallRuleRecord.DeviceID` (string) | `ApiFirewallRule.device_id` (string) |
| Profile | `FirewallRule.Profile` ("domain"\|"private"\|"public") | `FirewallRuleRecord.Profile` (string) | `ApiFirewallRule.profile` ('domain'\|'private'\|'public') |
| Direction | `FirewallRule.Direction` ("inbound"\|"outbound") | `FirewallRuleRecord.Direction` (string) | `ApiFirewallRule.direction` ('inbound'\|'outbound') |
| Action | `FirewallRule.Action` ("allow"\|"block") | `FirewallRuleRecord.Action` (string) | `ApiFirewallRule.action` ('allow'\|'block') |
| Name | `FirewallRule.Name` (string) | `FirewallRuleRecord.Name` (string) | `ApiFirewallRule.name` (string) |
| Description | `FirewallRule.Description` (string) | `FirewallRuleRecord.Description` (string) | `ApiFirewallRule.description` (string) |
| Local Address | `FirewallRule.LocalAddress` (string) | `FirewallRuleRecord.LocalAddress` (string) | `ApiFirewallRule.local_address` (string) |
| Remote Address | `FirewallRule.RemoteAddress` (string) | `FirewallRuleRecord.RemoteAddress` (string) | `ApiFirewallRule.remote_address` (string) |
| Protocol | `FirewallRule.Protocol` ("tcp"\|"udp"\|"any"\|"icmpv4"\|"icmpv6") | `FirewallRuleRecord.Protocol` (string) | `ApiFirewallRule.protocol` ('tcp'\|'udp'\|'any'\|'icmpv4'\|'icmpv6') |
| Local Port | `FirewallRule.LocalPort` (string) | `FirewallRuleRecord.LocalPort` (string) | `ApiFirewallRule.local_port` (string) |
| Remote Port | `FirewallRule.RemotePort` (string) | `FirewallRuleRecord.RemotePort` (string) | `ApiFirewallRule.remote_port` (string) |
| Interface Types | `FirewallRule.InterfaceTypes` ("lan"\|"wireless"\|"ras"\|"any") | `FirewallRuleRecord.InterfaceTypes` (string) | `ApiFirewallRule.interface_types` (string) |
| Enabled | `FirewallRule.Enabled` (bool) | `FirewallRuleRecord.Enabled` (bool) | `ApiFirewallRule.enabled` (boolean) |
| Ruru Owned | `FirewallRule.RuruOwned` (bool) | `FirewallRuleRecord.RuruOwned` (bool) | `ApiFirewallRule.ruru_owned` (boolean) |
| Created By | N/A | `FirewallRuleRecord.CreatedBy` (string) | `ApiFirewallRule.created_by` (string) |
| Created By ID | N/A | `FirewallRuleRecord.CreatedByID` (string) | `ApiFirewallRule.created_by_id?` (string) |
| Created At | N/A | `FirewallRuleRecord.CreatedAt` (time.Time) | `ApiFirewallRule.created_at` (string) |
| Updated At | N/A | `FirewallRuleRecord.UpdatedAt` (time.Time) | `ApiFirewallRule.updated_at` (string) |

| Concept | Agent Types | Server Store | Console API |
|---------|-------------|--------------|-------------|
| Profile ID | N/A | `FirewallProfileRecord.ProfileID` (string) | `ApiFirewallProfile.profile_id` (string) |
| Tenant/Client ID | N/A | `FirewallProfileRecord.ClientID` / `FirewallProfileRecord.TenantID` | `ApiFirewallProfile.client_id` (string) |
| Device ID | N/A | `FirewallProfileRecord.DeviceID` (string) | `ApiFirewallProfile.device_id` (string) |
| Profile | N/A | `FirewallProfileRecord.Profile` (string) | `ApiFirewallProfile.profile` ('domain'\|'private'\|'public') |
| Enabled | N/A | `FirewallProfileRecord.Enabled` (bool) | `ApiFirewallProfile.enabled` (boolean) |
| Default Inbound | N/A | `FirewallProfileRecord.DefaultInbound` (string) | `ApiFirewallProfile.default_inbound` ('allow'\|'block') |
| Default Outbound | N/A | `FirewallProfileRecord.DefaultOutbound` (string) | `ApiFirewallProfile.default_outbound` ('allow'\|'block') |
| Ruru Managed | N/A | `FirewallProfileRecord.RuruManaged` (bool) | `ApiFirewallProfile.ruru_managed` (boolean) |
| Created By | N/A | `FirewallProfileRecord.CreatedBy` (string) | `ApiFirewallProfile.created_by` (string) |
| Created By ID | N/A | `FirewallProfileRecord.CreatedByID` (string) | `ApiFirewallProfile.created_by_id?` (string) |
| Created At | N/A | `FirewallProfileRecord.CreatedAt` (time.Time) | `ApiFirewallProfile.created_at` (string) |
| Updated At | N/A | `FirewallProfileRecord.UpdatedAt` (time.Time) | `ApiFirewallProfile.updated_at` (string) |

## Notes

1. **Agent Layer**: Uses `FirewallRule` and `FirewallSettings` with `FirewallProfileState` for profile config. The agent only manages rules where `RuruOwned=true`.

2. **Server Layer**: Uses `FirewallRuleRecord` and `FirewallProfileRecord` with PostgreSQL storage. All fields are tenant-scoped with FORCE ROW LEVEL SECURITY.

3. **Console Layer**: Uses `ApiFirewallRule` and `ApiFirewallProfile` TypeScript interfaces. Field names use snake_case to match JSON serialization from the server.

4. **Interface Types Mapping**: The console uses lowercase values ("lan", "wireless", "ras", "any") which are mapped to netsh expected values ("LAN", "Wireless", "RAS", "All") in the agent's `applyFirewallRule` function via `interfaceTypeMap`.

5. **Ruru Owned**: Always forced to `true` on the server side for create and update operations. The console UI no longer exposes this field.