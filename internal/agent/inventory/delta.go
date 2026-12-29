// SPDX-License-Identifier: AGPL-3.0-only
package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/ruru-security/ruru/internal/res"
)

// DeltaTracker retains compact section hashes and software keys so only changes
// are emitted after the first full inventory report (DEVICE_MANAGEMENT.md §4).
type DeltaTracker struct {
	seq         uint64
	initialized bool
	systemHash  string
	hwHash      string
	disksHash   string
	netHash     string
	software    map[string]SoftwareItem
}

// Reset clears all tracked state (called when the inventory module stops).
func (d *DeltaTracker) Reset() {
	d.seq = 0
	d.initialized = false
	d.systemHash = ""
	d.hwHash = ""
	d.disksHash = ""
	d.netHash = ""
	d.software = nil
}

// Compute compares snap against the previous snapshot. It returns (report, true)
// when either this is the first full report or at least one section changed, and
// (zero, false) when nothing changed.
func (d *DeltaTracker) Compute(snap Snapshot) (Report, bool) {
	snap = SanitizeSnapshot(snap)
	ts := snap.CollectedAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	// Exclude volatile uptime_seconds when hashing SystemInfo so uptime ticks
	// alone do not force daily/delta churn.
	sysForHash := snap.System
	sysForHash.UptimeSeconds = 0
	sysHash := hashValue(sysForHash)
	hwHash := hashValue(snap.Hardware)
	disksHash := hashValue(snap.Disks)
	netHash := hashValue(snap.Network)

	softMap := make(map[string]SoftwareItem, len(snap.Software))
	for _, item := range snap.Software {
		softMap[softwareKey(item)] = item
	}

	if !d.initialized {
		d.initialized = true
		d.seq = 1
		d.systemHash = sysHash
		d.hwHash = hwHash
		d.disksHash = disksHash
		d.netHash = netHash
		d.software = softMap

		sysCopy := snap.System
		hwCopy := snap.Hardware
		return Report{
			Mode:        "full",
			Sequence:    d.seq,
			CollectedAt: ts.Format(time.RFC3339),
			System:      &sysCopy,
			Hardware:    &hwCopy,
			Disks:       snap.Disks,
			Network:     snap.Network,
			Software:    snap.Software,
		}, true
	}

	var rep Report
	var changed bool

	if sysHash != d.systemHash {
		sysCopy := snap.System
		rep.System = &sysCopy
		d.systemHash = sysHash
		changed = true
	}
	if hwHash != d.hwHash {
		hwCopy := snap.Hardware
		rep.Hardware = &hwCopy
		d.hwHash = hwHash
		changed = true
	}
	if disksHash != d.disksHash {
		rep.Disks = snap.Disks
		d.disksHash = disksHash
		changed = true
	}
	if netHash != d.netHash {
		rep.Network = snap.Network
		d.netHash = netHash
		changed = true
	}

	var added, removed []SoftwareItem
	for k, item := range softMap {
		if _, existed := d.software[k]; !existed {
			added = append(added, item)
		}
	}
	for k, item := range d.software {
		if _, stillPresent := softMap[k]; !stillPresent {
			removed = append(removed, item)
		}
	}
	if len(added) > 0 || len(removed) > 0 {
		sortSoftware(added)
		sortSoftware(removed)
		rep.SoftDelta = &SoftwareDelta{
			Added:   added,
			Removed: removed,
		}
		d.software = softMap
		changed = true
	}

	if !changed {
		return Report{}, false
	}

	d.seq++
	rep.Mode = "delta"
	rep.Sequence = d.seq
	rep.CollectedAt = ts.Format(time.RFC3339)
	return rep, true
}

// ToRESEvent converts an inventory Report into a normalized Ruru Event Schema record.
func ToRESEvent(hostID, hostname, osBuild string, rep Report) res.Event {
	detail := fmt.Sprintf("mode=%s seq=%d", rep.Mode, rep.Sequence)
	ev := res.Event{
		RESVersion: res.Version,
		EventID:    fmt.Sprintf("inv-%d-%s", rep.Sequence, rep.CollectedAt),
		Time:       rep.CollectedAt,
		IngestTime: rep.CollectedAt,
		Category:   res.CategoryRuru,
		Action:     "inventory." + rep.Mode,
		Outcome:    res.OutcomeSuccess,
		Host: res.Host{
			ID:      hostID,
			Name:    hostname,
			OSBuild: osBuild,
		},
		Source: res.Source{
			Collector: InventoryModuleName,
			Provider:  "ruru-agent",
		},
		Ruru: &res.RuruInfo{
			Component: InventoryModuleName,
			Detail:    detail,
		},
		Tags: []string{"inventory", rep.Mode},
	}
	res.NormalizeEvent(&ev)
	return ev
}

// HealthToRESEvent converts a HealthSummary into a normalized RES event.
func HealthToRESEvent(hostID, osBuild string, h HealthSummary) res.Event {
	outcome := res.OutcomeSuccess
	if !h.WithinBudget {
		outcome = res.OutcomeFailure
	}
	ev := res.Event{
		RESVersion: res.Version,
		EventID:    fmt.Sprintf("health-%s", h.CollectedAt),
		Time:       h.CollectedAt,
		IngestTime: h.CollectedAt,
		Category:   res.CategoryRuru,
		Action:     "health.summary",
		Outcome:    outcome,
		Host: res.Host{
			ID:      hostID,
			Name:    h.Hostname,
			OSBuild: osBuild,
		},
		Source: res.Source{
			Collector: HealthModuleName,
			Provider:  "ruru-agent",
		},
		Ruru: &res.RuruInfo{
			Component: HealthModuleName,
			Detail: fmt.Sprintf("mem_load=%d%% heap=%d goroutines=%d within_budget=%v",
				h.MemoryLoadPct, h.AgentHeapBytes, h.AgentGoroutines, h.WithinBudget),
		},
		Tags: []string{"health", "performance"},
	}
	res.NormalizeEvent(&ev)
	return ev
}

func hashValue(v any) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func softwareKey(s SoftwareItem) string {
	return s.Name + "\x00" + s.Version + "\x00" + s.Publisher + "\x00" + s.Architecture
}

func sortSoftware(items []SoftwareItem) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Name != items[j].Name {
			return items[i].Name < items[j].Name
		}
		return items[i].Version < items[j].Version
	})
}
