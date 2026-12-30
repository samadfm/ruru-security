// SPDX-License-Identifier: AGPL-3.0-only
package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// MonitorEvaluator evaluates monitor rules against device data and manages alert rule matches.
type MonitorEvaluator struct {
	store Store
	now   func() time.Time
}

// NewMonitorEvaluator creates a new monitor evaluator.
func NewMonitorEvaluator(store Store, now func() time.Time) *MonitorEvaluator {
	if now == nil {
		now = time.Now
	}
	return &MonitorEvaluator{store: store, now: now}
}

// EvaluateAll runs monitor evaluation for all tenants with alert rules.
func (e *MonitorEvaluator) EvaluateAll(ctx context.Context) error {
	// Get all tenant IDs using installation-scoped query (preserves cancellation from ctx)
	tenantIDs, err := e.store.ListTenantIDs(ctx)
	if err != nil {
		return fmt.Errorf("list tenant IDs: %w", err)
	}

	for _, tenantID := range tenantIDs {
		// Pass tenant-scoped context so PgStore.scope binds ruru.tenant_ids to tenantID
		tCtx := WithAgentTenant(ctx, tenantID)
		if err := e.evaluateClient(tCtx, tenantID); err != nil {
			slog.Error("monitor evaluation failed for client", "client_id", tenantID, "error", err)
			// Continue with other clients
		}
	}
	return nil
}

func (e *MonitorEvaluator) evaluateClient(ctx context.Context, clientID string) error {
	// Get alert rules for this client
	rules, err := e.store.ListAlertRules(ctx, clientID)
	if err != nil {
		return fmt.Errorf("list alert rules: %w", err)
	}

	if len(rules) == 0 {
		return nil
	}

	// Get devices for this client
	devices, err := e.store.ListDevices(ctx, clientID)
	if err != nil {
		return fmt.Errorf("list devices: %w", err)
	}

	// Get monitor templates for the rules
	templateIDs := make(map[string]bool)
	for _, r := range rules {
		templateIDs[r.MonitorTemplateID] = true
	}

	templates := make(map[string]MonitorTemplate)
	monitors := make(map[string][]TemplateMonitor)
	for id := range templateIDs {
		t, err := e.store.GetMonitorTemplate(ctx, []string{clientID}, id)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			return fmt.Errorf("get monitor template %s: %w", id, err)
		}
		templates[id] = t
		ms, err := e.store.ListTemplateMonitors(ctx, id)
		if err != nil {
			return fmt.Errorf("list template monitors: %w", err)
		}
		monitors[id] = ms
	}

	now := e.now().UTC()

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}

		templateMonitors := monitors[rule.MonitorTemplateID]
		if len(templateMonitors) == 0 {
			continue
		}

		// Check quiet hours
		if rule.QuietStartUTC != nil && rule.QuietEndUTC != nil {
			if isInQuietHours(now, *rule.QuietStartUTC, *rule.QuietEndUTC) {
				continue
			}
		}

		for _, device := range devices {
			if device.Status != "active" && device.Status != "isolated" {
				// Device is not active, check offline monitors
				e.evaluateOfflineMonitor(ctx, rule, device, templateMonitors, now)
				continue
			}

			// Evaluate each monitor kind in the rule
			for _, monitor := range templateMonitors {
				if !monitor.Enabled {
					continue
				}
				if !stringSliceContains(rule.MonitorKinds, string(monitor.Kind)) {
					continue
				}
				if !severityMeetsMin(monitor.Severity, rule.MinSeverity) {
					continue
				}

				switch monitor.Kind {
				case MonitorKindOffline:
					e.evaluateOfflineMonitor(ctx, rule, device, []TemplateMonitor{monitor}, now)
				case MonitorKindDisk:
					e.evaluateDiskMonitor(ctx, rule, device, monitor, now)
				case MonitorKindCPU:
					e.evaluateCPUMonitor(ctx, rule, device, monitor, now)
				case MonitorKindMemory:
					e.evaluateMemoryMonitor(ctx, rule, device, monitor, now)
				case MonitorKindService:
					e.evaluateServiceMonitor(ctx, rule, device, monitor, now)
				case MonitorKindFailedSignIns:
					e.evaluateFailedSignInsMonitor(ctx, rule, device, monitor, now)
				case MonitorKindDefender:
					e.evaluateDefenderMonitor(ctx, rule, device, monitor, now)
				}
			}
		}

		// Check for auto-resolve on existing matches
		e.checkAutoResolve(ctx, rule, now)
	}

	return nil
}

func (e *MonitorEvaluator) evaluateOfflineMonitor(ctx context.Context, rule AlertRule, device Device, monitors []TemplateMonitor, now time.Time) {
	// Find the offline monitor config
	var monitor *TemplateMonitor
	for i := range monitors {
		if monitors[i].Kind == MonitorKindOffline {
			monitor = &monitors[i]
			break
		}
	}
	if monitor == nil || monitor.OfflineMinutes == nil {
		return
	}

	// Determine grace period (default 10 minutes)
	graceMinutes := 10
	if monitor.OfflineGraceMinutes != nil {
		graceMinutes = *monitor.OfflineGraceMinutes
	}

	// Check if device has a recent heartbeat
	// The device is offline if last heartbeat is older than (offline_minutes + grace_minutes)
	// But we only alert after the grace period has passed since the offline threshold
	offlineThreshold := *monitor.OfflineMinutes
	totalThreshold := offlineThreshold + graceMinutes

	// Get device last seen time (from heartbeat)
	lastSeen := device.LastSeen
	if lastSeen.IsZero() {
		// No heartbeat ever, device is offline
		lastSeen = time.Time{}
	}

	minutesSinceLastSeen := int(now.Sub(lastSeen).Minutes())

	fingerprint := fmt.Sprintf("offline:%d:%d", offlineThreshold, graceMinutes)
	isOffline := minutesSinceLastSeen >= totalThreshold

	e.handleMonitorResult(ctx, rule, device, monitor.Kind, fingerprint, isOffline, now, map[string]any{
		"offline_minutes":       offlineThreshold,
		"offline_grace_minutes": graceMinutes,
		"minutes_since_seen":    minutesSinceLastSeen,
	})
}

func (e *MonitorEvaluator) evaluateDiskMonitor(ctx context.Context, rule AlertRule, device Device, monitor TemplateMonitor, now time.Time) {
	if monitor.DiskMount == "" || monitor.DiskFreePct == nil {
		return
	}

	fingerprint := fmt.Sprintf("disk:%s:%d", monitor.DiskMount, *monitor.DiskFreePct)

	// Check latest device metrics first when a recent sample is available.
	isBad := false
	var detail string
	checkedMetric := false
	if latest, err := e.store.GetLatestDeviceMetric(ctx, device.TenantID, device.ID); err == nil && latest != nil && now.Sub(latest.SampledAt) <= 10*time.Minute && len(latest.Disks) > 0 {
		for _, disk := range latest.Disks {
			if strings.EqualFold(disk.Mount, monitor.DiskMount) && disk.TotalBytes > 0 {
				checkedMetric = true
				freeBytes := uint64(0)
				if disk.TotalBytes > disk.UsedBytes {
					freeBytes = disk.TotalBytes - disk.UsedBytes
				}
				freePct := int((freeBytes * 100) / disk.TotalBytes) // #nosec G115 -- freeBytes is at most TotalBytes here, so the result is 0 to 100.
				if freePct <= *monitor.DiskFreePct {
					isBad = true
					detail = fmt.Sprintf("Disk %s has %d%% free (threshold: %d%%)", disk.Mount, freePct, *monitor.DiskFreePct)
				}
				break
			}
		}
	}
	if !checkedMetric {
		for _, disk := range device.Disks {
			if strings.EqualFold(disk.Mount, monitor.DiskMount) {
				if disk.FreePercent <= *monitor.DiskFreePct {
					isBad = true
					detail = fmt.Sprintf("Disk %s has %d%% free (threshold: %d%%)", disk.Mount, disk.FreePercent, *monitor.DiskFreePct)
				}
				break
			}
		}
	}

	e.handleMonitorResult(ctx, rule, device, monitor.Kind, fingerprint, isBad, now, map[string]any{
		"mount":              monitor.DiskMount,
		"free_pct_threshold": *monitor.DiskFreePct,
		"detail":             detail,
	})
}

func (e *MonitorEvaluator) evaluateCPUMonitor(ctx context.Context, rule AlertRule, device Device, monitor TemplateMonitor, now time.Time) {
	if monitor.CPUPct == nil || monitor.CPUDurationMin == nil {
		return
	}

	fingerprint := fmt.Sprintf("cpu:%d:%d", *monitor.CPUPct, *monitor.CPUDurationMin)

	// Check latest device metrics first; fall back to posture checks when no recent sample exists.
	isBad := false
	var detail string
	if latest, err := e.store.GetLatestDeviceMetric(ctx, device.TenantID, device.ID); err == nil && latest != nil && now.Sub(latest.SampledAt) <= 10*time.Minute {
		if latest.CPUPct >= float64(*monitor.CPUPct) {
			isBad = true
			detail = fmt.Sprintf("CPU usage at %.1f%% (threshold: %d%%)", latest.CPUPct, *monitor.CPUPct)
		}
	} else {
		for _, pc := range device.PostureChecks {
			if strings.EqualFold(pc.ID, "cpu") || strings.Contains(strings.ToLower(pc.Title), "cpu") {
				if pc.State == "fail" && pc.Deduction >= *monitor.CPUPct {
					isBad = true
					detail = fmt.Sprintf("CPU usage high: %s", pc.Reason)
				}
				break
			}
		}
	}

	e.handleMonitorResult(ctx, rule, device, monitor.Kind, fingerprint, isBad, now, map[string]any{
		"cpu_pct_threshold": *monitor.CPUPct,
		"duration_minutes":  *monitor.CPUDurationMin,
		"detail":            detail,
	})
}

func (e *MonitorEvaluator) evaluateMemoryMonitor(ctx context.Context, rule AlertRule, device Device, monitor TemplateMonitor, now time.Time) {
	if monitor.MemoryPct == nil || monitor.MemoryDurationMin == nil {
		return
	}

	fingerprint := fmt.Sprintf("memory:%d:%d", *monitor.MemoryPct, *monitor.MemoryDurationMin)

	isBad := false
	var detail string
	if latest, err := e.store.GetLatestDeviceMetric(ctx, device.TenantID, device.ID); err == nil && latest != nil && now.Sub(latest.SampledAt) <= 10*time.Minute && latest.RAMTotalBytes > 0 {
		usedPct := (float64(latest.RAMUsedBytes) * 100.0) / float64(latest.RAMTotalBytes)
		if usedPct >= float64(*monitor.MemoryPct) {
			isBad = true
			detail = fmt.Sprintf("Memory usage at %.1f%% (threshold: %d%%)", usedPct, *monitor.MemoryPct)
		}
	} else {
		for _, pc := range device.PostureChecks {
			if strings.EqualFold(pc.ID, "memory") || strings.Contains(strings.ToLower(pc.Title), "memory") {
				if pc.State == "fail" && pc.Deduction >= *monitor.MemoryPct {
					isBad = true
					detail = fmt.Sprintf("Memory usage high: %s", pc.Reason)
				}
				break
			}
		}
	}

	e.handleMonitorResult(ctx, rule, device, monitor.Kind, fingerprint, isBad, now, map[string]any{
		"memory_pct_threshold": *monitor.MemoryPct,
		"duration_minutes":     *monitor.MemoryDurationMin,
		"detail":               detail,
	})
}

func (e *MonitorEvaluator) evaluateServiceMonitor(ctx context.Context, rule AlertRule, device Device, monitor TemplateMonitor, now time.Time) {
	if monitor.ServiceName == "" {
		return
	}

	fingerprint := fmt.Sprintf("service:%s", monitor.ServiceName)

	isBad := false
	var detail string
	for _, pc := range device.PostureChecks {
		if strings.EqualFold(pc.ID, "service:"+monitor.ServiceName) || strings.Contains(strings.ToLower(pc.Title), strings.ToLower(monitor.ServiceName)) {
			if pc.State == "fail" {
				isBad = true
				detail = fmt.Sprintf("Service %s is not running: %s", monitor.ServiceName, pc.Reason)
			}
			break
		}
	}

	e.handleMonitorResult(ctx, rule, device, monitor.Kind, fingerprint, isBad, now, map[string]any{
		"service_name": monitor.ServiceName,
		"detail":       detail,
	})
}

func (e *MonitorEvaluator) evaluateFailedSignInsMonitor(ctx context.Context, rule AlertRule, device Device, monitor TemplateMonitor, now time.Time) {
	if monitor.FailedSignInsCount == nil || monitor.FailedSignInsWindowM == nil {
		return
	}

	fingerprint := fmt.Sprintf("failed_signins:%d:%d", *monitor.FailedSignInsCount, *monitor.FailedSignInsWindowM)

	isBad := false
	var detail string
	for _, pc := range device.PostureChecks {
		if strings.EqualFold(pc.ID, "failed_signins") || strings.Contains(strings.ToLower(pc.Title), "sign") {
			if pc.State == "fail" && pc.Deduction >= *monitor.FailedSignInsCount {
				isBad = true
				detail = fmt.Sprintf("Failed sign-ins detected: %s", pc.Reason)
			}
			break
		}
	}

	e.handleMonitorResult(ctx, rule, device, monitor.Kind, fingerprint, isBad, now, map[string]any{
		"count_threshold": *monitor.FailedSignInsCount,
		"window_minutes":  *monitor.FailedSignInsWindowM,
		"detail":          detail,
	})
}

func (e *MonitorEvaluator) evaluateDefenderMonitor(ctx context.Context, rule AlertRule, device Device, monitor TemplateMonitor, now time.Time) {
	fingerprint := "defender"

	isBad := false
	var detail string
	if !device.Defender.RealTimeProtection {
		isBad = true
		detail = "Defender real-time protection is disabled"
	} else if device.Defender.SignatureAgeDays > 7 {
		isBad = true
		detail = fmt.Sprintf("Defender signatures are %d days old", device.Defender.SignatureAgeDays)
	}

	e.handleMonitorResult(ctx, rule, device, monitor.Kind, fingerprint, isBad, now, map[string]any{
		"real_time_protection": device.Defender.RealTimeProtection,
		"signature_age_days":   device.Defender.SignatureAgeDays,
		"detail":               detail,
	})
}

// handleMonitorResult processes the result of a monitor check with deduplication, flap suppression, and auto-resolve.
func (e *MonitorEvaluator) handleMonitorResult(ctx context.Context, rule AlertRule, device Device, kind MonitorKind, fingerprint string, isBad bool, now time.Time, meta map[string]any) {
	// Get or create alert rule match
	match, err := e.store.GetAlertRuleMatch(ctx, rule.TenantID, rule.ID, device.ID, fingerprint)
	if err != nil && !errors.Is(err, ErrNotFound) {
		slog.Error("get alert rule match failed", "error", err)
		return
	}

	cooldownMinutes := rule.CooldownMinutes
	if cooldownMinutes == 0 {
		cooldownMinutes = 60
	}

	if isBad {
		// Condition is firing
		if errors.Is(err, ErrNotFound) {
			// New match
			match = AlertRuleMatch{
				TenantID:     rule.TenantID,
				AlertRuleID:  rule.ID,
				DeviceID:     device.ID,
				MonitorKind:  string(kind),
				Fingerprint:  fingerprint,
				Status:       "firing",
				FirstFiredAt: now,
				LastFiredAt:  now,
				FireCount:    1,
				FlapCount:    0,
				LastState:    "firing",
				CreatedAt:    now,
			}
			_, err = e.store.CreateAlertRuleMatch(ctx, match)
			if err != nil {
				slog.Error("create alert rule match failed", "error", err)
				return
			}
			// Send notification
			e.sendNotification(ctx, rule, match, now, meta)
			return
		}

		// Existing match
		if match.Status == "resolved" {
			// State transition: resolved -> firing (flap)
			e.handleStateTransition(ctx, rule, &match, "firing", now, cooldownMinutes)
		} else if match.Status == "firing" {
			// Still firing, check cooldown
			if now.Sub(match.LastFiredAt) >= time.Duration(cooldownMinutes)*time.Minute {
				// Cooldown expired, increment fire count and notify
				match.FireCount++
				match.LastFiredAt = now
				_, err = e.store.UpdateAlertRuleMatch(ctx, match)
				if err != nil {
					slog.Error("update alert rule match failed", "error", err)
					return
				}
				e.sendNotification(ctx, rule, match, now, meta)
			} else {
				// Within cooldown, just increment fire count
				match.FireCount++
				match.LastFiredAt = now
				_, err = e.store.UpdateAlertRuleMatch(ctx, match)
				if err != nil {
					slog.Error("update alert rule match failed", "error", err)
					return
				}
			}
		} else if match.Status == "suppressed" {
			// Check if suppression period has ended
			if match.FlapSuppressedUntil != nil && now.After(*match.FlapSuppressedUntil) {
				// Suppression ended, re-evaluate
				match.Status = "firing"
				match.LastFiredAt = now
				match.LastState = "firing"
				_, err = e.store.UpdateAlertRuleMatch(ctx, match)
				if err != nil {
					slog.Error("update alert rule match failed", "error", err)
					return
				}
				e.sendNotification(ctx, rule, match, now, meta)
			}
		}
	} else {
		// Condition is good (resolved)
		if match.Status == "firing" {
			// State transition: firing -> resolved (flap)
			e.handleStateTransition(ctx, rule, &match, "resolved", now, cooldownMinutes)
		} else if match.Status == "resolved" {
			// Already resolved, nothing to do
		} else if match.Status == "suppressed" {
			// Suppressed and now good, mark resolved
			match.Status = "resolved"
			nowResolved := now
			match.ResolvedAt = &nowResolved
			match.LastState = "resolved"
			_, err = e.store.UpdateAlertRuleMatch(ctx, match)
			if err != nil {
				slog.Error("update alert rule match failed", "error", err)
				return
			}
		}
	}
}

// handleStateTransition handles state changes and flap detection.
func (e *MonitorEvaluator) handleStateTransition(ctx context.Context, rule AlertRule, match *AlertRuleMatch, newState string, now time.Time, cooldownMinutes int) {
	// Check for flap: count transitions in 30-minute window
	flapWindow := 30 * time.Minute
	flapThreshold := 4

	if match.LastState != "" && match.LastState != newState {
		// State changed
		if match.FlapWindowStart == nil || now.Sub(*match.FlapWindowStart) > flapWindow {
			// Start new flap window
			match.FlapWindowStart = &now
			match.FlapCount = 1
		} else {
			// Within flap window
			match.FlapCount++
		}

		// Check if flapping detected
		if match.FlapCount >= flapThreshold {
			// Flapping detected: suppress for 30 minutes of stability
			suppressedUntil := now.Add(30 * time.Minute)
			match.FlapSuppressedUntil = &suppressedUntil
			match.Status = "suppressed"
			match.LastState = newState
			_, err := e.store.UpdateAlertRuleMatch(ctx, *match)
			if err != nil {
				slog.Error("update alert rule match failed", "error", err)
				return
			}
			// Send flapping alert notification
			e.sendFlappingNotification(ctx, rule, *match, now)
			return
		}
	}

	// Normal state transition
	match.Status = newState
	match.LastState = newState
	match.LastFiredAt = now
	if newState == "resolved" {
		match.ResolvedAt = &now
		// Send resolved notification if this was previously notified
		if match.NotifiedAt != nil {
			e.sendResolvedNotification(ctx, rule, *match, now)
		}
	} else if newState == "firing" {
		// Check cooldown before notifying
		if match.NotifiedAt == nil || now.Sub(*match.NotifiedAt) >= time.Duration(cooldownMinutes)*time.Minute {
			match.FireCount++
			// Notification will be sent by caller
		}
	}
	_, err := e.store.UpdateAlertRuleMatch(ctx, *match)
	if err != nil {
		slog.Error("update alert rule match failed", "error", err)
		return
	}
}

func (e *MonitorEvaluator) sendNotification(ctx context.Context, rule AlertRule, match AlertRuleMatch, now time.Time, meta map[string]any) {
	nowNotified := now
	match.NotifiedAt = &nowNotified
	_, err := e.store.UpdateAlertRuleMatch(ctx, match)
	if err != nil {
		slog.Error("update alert rule match notified_at failed", "error", err)
		return
	}

	// Create notification deliveries for each channel
	for _, channelID := range rule.ChannelIDs {
		channel, err := e.store.GetNotificationChannel(ctx, rule.TenantID, channelID)
		if err != nil {
			slog.Error("get notification channel failed", "channel_id", channelID, "error", err)
			continue
		}
		if !channel.Enabled {
			continue
		}

		delivery := NotificationDelivery{
			TenantID:    rule.TenantID,
			AlertRuleID: rule.ID,
			ChannelID:   channel.ID,
			MatchID:     match.ID,
			ChannelType: string(channel.ChannelType),
			Status:      "sent", // Actual sending happens elsewhere
			SentAt:      now,
		}
		_, err = e.store.CreateNotificationDelivery(ctx, delivery)
		if err != nil {
			slog.Error("create notification delivery failed", "error", err)
		}
	}
}

func (e *MonitorEvaluator) sendFlappingNotification(ctx context.Context, rule AlertRule, match AlertRuleMatch, now time.Time) {
	// Create notification deliveries for each channel with flapping notice
	for _, channelID := range rule.ChannelIDs {
		channel, err := e.store.GetNotificationChannel(ctx, rule.TenantID, channelID)
		if err != nil {
			slog.Error("get notification channel failed", "channel_id", channelID, "error", err)
			continue
		}
		if !channel.Enabled {
			continue
		}

		delivery := NotificationDelivery{
			TenantID:     rule.TenantID,
			AlertRuleID:  rule.ID,
			ChannelID:    channel.ID,
			MatchID:      match.ID,
			ChannelType:  string(channel.ChannelType),
			Status:       "sent",
			ErrorMessage: "flapping detected - alerts suppressed for 30 minutes",
			SentAt:       now,
		}
		_, err = e.store.CreateNotificationDelivery(ctx, delivery)
		if err != nil {
			slog.Error("create flapping notification delivery failed", "error", err)
		}
	}
}

func (e *MonitorEvaluator) sendResolvedNotification(ctx context.Context, rule AlertRule, match AlertRuleMatch, now time.Time) {
	for _, channelID := range rule.ChannelIDs {
		channel, err := e.store.GetNotificationChannel(ctx, rule.TenantID, channelID)
		if err != nil {
			slog.Error("get notification channel failed", "channel_id", channelID, "error", err)
			continue
		}
		if !channel.Enabled {
			continue
		}

		delivery := NotificationDelivery{
			TenantID:     rule.TenantID,
			AlertRuleID:  rule.ID,
			ChannelID:    channel.ID,
			MatchID:      match.ID,
			ChannelType:  string(channel.ChannelType),
			Status:       "sent",
			ErrorMessage: "resolved",
			SentAt:       now,
		}
		_, err = e.store.CreateNotificationDelivery(ctx, delivery)
		if err != nil {
			slog.Error("create resolved notification delivery failed", "error", err)
		}
	}
}

func (e *MonitorEvaluator) checkAutoResolve(ctx context.Context, rule AlertRule, now time.Time) {
	if rule.AutoResolveMinutes == 0 {
		return
	}

	// Find firing matches older than auto_resolve_minutes
	matches, err := e.store.ListAlertRuleMatches(ctx, rule.TenantID, "firing", 1000)
	if err != nil {
		slog.Error("list alert rule matches for auto-resolve failed", "error", err)
		return
	}

	for _, match := range matches {
		if match.AlertRuleID != rule.ID {
			continue
		}
		if now.Sub(match.LastFiredAt) >= time.Duration(rule.AutoResolveMinutes)*time.Minute {
			// Auto-resolve
			match.Status = "resolved"
			match.ResolvedAt = &now
			match.LastState = "resolved"
			_, err = e.store.UpdateAlertRuleMatch(ctx, match)
			if err != nil {
				slog.Error("auto-resolve update failed", "error", err)
				continue
			}
			if match.NotifiedAt != nil {
				e.sendResolvedNotification(ctx, rule, match, now)
			}
		}
	}
}

// Helper functions

func isInQuietHours(now time.Time, startUTC, endUTC string) bool {
	start, err1 := time.Parse("15:04:05", startUTC)
	end, err2 := time.Parse("15:04:05", endUTC)
	if err1 != nil || err2 != nil {
		return false
	}
	nowTime := time.Date(0, 1, 1, now.Hour(), now.Minute(), now.Second(), 0, time.UTC)
	startTime := time.Date(0, 1, 1, start.Hour(), start.Minute(), start.Second(), 0, time.UTC)
	endTime := time.Date(0, 1, 1, end.Hour(), end.Minute(), end.Second(), 0, time.UTC)

	if startTime.Equal(endTime) {
		return false
	}

	if startTime.Before(endTime) {
		return !nowTime.Before(startTime) && nowTime.Before(endTime)
	}
	// Overnight quiet hours
	return !nowTime.Before(startTime) || nowTime.Before(endTime)
}

func stringSliceContains(slice []string, val string) bool {
	for _, s := range slice {
		if s == val {
			return true
		}
	}
	return false
}

func severityMeetsMin(severity, minSeverity string) bool {
	levels := map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}
	return levels[severity] >= levels[minSeverity]
}
