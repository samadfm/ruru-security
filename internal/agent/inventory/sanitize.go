// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Schema-aligned UTF-8 byte limits for untrusted host and registry strings
// (docs/DATA_MODEL.md & review fix).
const (
	MaxNameBytes        = 256
	MaxPublisherBytes   = 256
	MaxVersionBytes     = 64
	MaxInstallDateBytes = 32
	MaxShortFieldBytes  = 64
	MaxAddressBytes     = 128
	MaxAddressesPerNIC  = 32
)

// SanitizeString cleans an untrusted OS or registry string so it cannot inject
// control characters, Trojan Source bidirectional override characters (Unicode
// category Cf), invalid UTF-8 sequences, or over-length payloads into the
// Server database or console UI.
func SanitizeString(s string, maxBytes int) string {
	if s == "" || maxBytes <= 0 {
		return ""
	}
	valid := strings.ToValidUTF8(s, "")
	var b strings.Builder
	b.Grow(min(len(valid), maxBytes))

	for _, r := range valid {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.TrimSpace(b.String())
	return truncateUTF8(cleaned, maxBytes)
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) == 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// SanitizeSnapshot returns a deep-sanitized copy of snap with every OS,
// hardware, disk, network, and software string cleaned and length-capped.
func SanitizeSnapshot(snap Snapshot) Snapshot {
	out := Snapshot{
		CollectedAt: snap.CollectedAt,
		System: SystemInfo{
			Hostname:      SanitizeString(snap.System.Hostname, MaxNameBytes),
			OSName:        SanitizeString(snap.System.OSName, MaxNameBytes),
			OSVersion:     SanitizeString(snap.System.OSVersion, MaxVersionBytes),
			OSBuild:       SanitizeString(snap.System.OSBuild, MaxVersionBytes),
			Edition:       SanitizeString(snap.System.Edition, MaxShortFieldBytes),
			Arch:          SanitizeString(snap.System.Arch, MaxShortFieldBytes),
			InstallDate:   SanitizeString(snap.System.InstallDate, MaxInstallDateBytes),
			UptimeSeconds: snap.System.UptimeSeconds,
			DomainOrGroup: SanitizeString(snap.System.DomainOrGroup, MaxNameBytes),
		},
		Hardware: HardwareInfo{
			Manufacturer: SanitizeString(snap.Hardware.Manufacturer, MaxNameBytes),
			Model:        SanitizeString(snap.Hardware.Model, MaxNameBytes),
			Serial:       SanitizeString(snap.Hardware.Serial, MaxNameBytes),
			CPUModel:     SanitizeString(snap.Hardware.CPUModel, MaxNameBytes),
			CPUCores:     snap.Hardware.CPUCores,
			TotalRAMMB:   snap.Hardware.TotalRAMMB,
			SecureBoot:   snap.Hardware.SecureBoot,
		},
	}

	if len(snap.Disks) > 0 {
		out.Disks = make([]DiskInfo, len(snap.Disks))
		for i, d := range snap.Disks {
			out.Disks[i] = DiskInfo{
				Mount:       SanitizeString(d.Mount, MaxNameBytes),
				FileSystem:  SanitizeString(d.FileSystem, MaxShortFieldBytes),
				SizeBytes:   d.SizeBytes,
				FreeBytes:   d.FreeBytes,
				FreePercent: d.FreePercent,
			}
		}
	}

	out.PrimaryEgressIP = SanitizeString(snap.PrimaryEgressIP, MaxAddressBytes)
	if len(snap.PhysicalLANIPs) > 0 {
		limit := min(len(snap.PhysicalLANIPs), MaxAddressesPerNIC)
		out.PhysicalLANIPs = make([]string, 0, limit)
		for i := 0; i < limit; i++ {
			if ip := SanitizeString(snap.PhysicalLANIPs[i], MaxAddressBytes); ip != "" {
				out.PhysicalLANIPs = append(out.PhysicalLANIPs, ip)
			}
		}
	}

	if len(snap.Network) > 0 {
		out.Network = make([]AdapterInfo, len(snap.Network))
		for i, nic := range snap.Network {
			var addrs []string
			if len(nic.Addresses) > 0 {
				limit := min(len(nic.Addresses), MaxAddressesPerNIC)
				addrs = make([]string, 0, limit)
				for j := 0; j < limit; j++ {
					if a := SanitizeString(nic.Addresses[j], MaxAddressBytes); a != "" {
						addrs = append(addrs, a)
					}
				}
			}
			out.Network[i] = AdapterInfo{
				Name:      SanitizeString(nic.Name, MaxNameBytes),
				MAC:       SanitizeString(nic.MAC, MaxShortFieldBytes),
				Up:        nic.Up,
				Primary:   nic.Primary,
				Virtual:   nic.Virtual,
				PrimaryIP: SanitizeString(nic.PrimaryIP, MaxAddressBytes),
				Addresses: addrs,
			}
		}
	}

	if len(snap.Software) > 0 {
		limit := min(len(snap.Software), MaxSoftwareItems)
		out.Software = make([]SoftwareItem, 0, limit)
		for i := 0; i < limit; i++ {
			sw := snap.Software[i]
			name := SanitizeString(sw.Name, MaxNameBytes)
			if name == "" {
				continue
			}
			out.Software = append(out.Software, SoftwareItem{
				Name:            name,
				Version:         SanitizeString(sw.Version, MaxVersionBytes),
				Architecture:    SanitizeString(sw.Architecture, MaxShortFieldBytes),
				Publisher:       SanitizeString(sw.Publisher, MaxPublisherBytes),
				InstallDate:     SanitizeString(sw.InstallDate, MaxInstallDateBytes),
				RegistryKey:     SanitizeString(sw.RegistryKey, MaxNameBytes),
				MSIProductCode:  SanitizeString(sw.MSIProductCode, MaxShortFieldBytes),
				InstallSource:   SanitizeString(sw.InstallSource, MaxShortFieldBytes),
				SystemComponent: sw.SystemComponent,
			})
		}
	}

	if len(snap.PendingUpdates) > 0 {
		limit := min(len(snap.PendingUpdates), 100)
		out.PendingUpdates = make([]PendingUpdate, 0, limit)
		for i := 0; i < limit; i++ {
			u := snap.PendingUpdates[i]
			title := SanitizeString(u.Title, MaxNameBytes)
			if title == "" {
				continue
			}
			age := u.AgeDays
			if age < 0 {
				age = 0
			} else if age > 36500 {
				age = 36500
			}
			out.PendingUpdates = append(out.PendingUpdates, PendingUpdate{
				KB:          SanitizeString(u.KB, MaxShortFieldBytes),
				Title:       title,
				Severity:    SanitizeString(u.Severity, MaxShortFieldBytes),
				PublishedAt: SanitizeString(u.PublishedAt, MaxInstallDateBytes),
				AgeDays:     age,
			})
		}
	}

	return out
}

// SanitizeHealth returns a sanitized copy of a HealthSummary.
func SanitizeHealth(h HealthSummary) HealthSummary {
	h.CollectedAt = SanitizeString(h.CollectedAt, MaxInstallDateBytes)
	h.Hostname = SanitizeString(h.Hostname, MaxNameBytes)
	return h
}
