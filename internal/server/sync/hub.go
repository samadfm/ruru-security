// SPDX-License-Identifier: AGPL-3.0-only
package sync

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

// DefaultRecheckInterval controls how frequently an active console subscriber's
// tenant permission is re-verified against the database authorizer (T-056).
const DefaultRecheckInterval = 30 * time.Second

// Sentinel errors for tenant-scoped event streaming.
var (
	ErrTenantForbidden = errors.New("sync: admin is not authorized for requested tenant")
	ErrInvalidEvent    = errors.New("sync: event requires valid tenant_id and topic")
	ErrInvalidSub      = errors.New("sync: subscription requires admin_id, valid tenant_id, and topic")
)

// Event is a real-time update scoped strictly to 1 tenant and 1 topic.
type Event struct {
	ID        string          `json:"id,omitempty"`
	TenantID  string          `json:"tenant_id"`
	Topic     string          `json:"topic"`
	DeviceID  string          `json:"device_id,omitempty"`
	Timestamp time.Time       `json:"timestamp"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

// TenantAuthorizer checks against the database whether adminID is currently
// allowed to view live events for tenantID.
type TenantAuthorizer interface {
	CanAccessTenant(ctx context.Context, adminID, tenantID string) (bool, error)
}

type topicKey struct {
	tenantID string
	topic    string
}

type subscriber struct {
	id          uint64
	adminID     string
	tenantID    string
	topic       string
	ch          chan Event
	lastChecked time.Time
	closed      bool
}

// EventHub fans out real-time device and alert updates to console SSE clients
// with strict per-tenant topic isolation and live permission re-checking.
// Cross-tenant wildcard subscriptions are structurally impossible.
type EventHub struct {
	auth            TenantAuthorizer
	recheckInterval time.Duration
	now             func() time.Time

	mu      sync.Mutex
	nextID  uint64
	byTopic map[topicKey]map[uint64]*subscriber
	byAdmin map[string]map[uint64]*subscriber
}

// NewEventHub creates a tenant-scoped EventHub backed by auth.
func NewEventHub(auth TenantAuthorizer, recheckInterval time.Duration) *EventHub {
	if recheckInterval <= 0 {
		recheckInterval = DefaultRecheckInterval
	}
	return &EventHub{
		auth:            auth,
		recheckInterval: recheckInterval,
		now:             time.Now,
		byTopic:         make(map[topicKey]map[uint64]*subscriber),
		byAdmin:         make(map[string]map[uint64]*subscriber),
	}
}

// Subscribe authorizes adminID against tenantID via the database authorizer and
// returns a channel receiving only events published to (tenantID, topic).
// Topic "*" subscribes to all topics strictly within tenantID, never other tenants.
func (h *EventHub) Subscribe(ctx context.Context, adminID, tenantID, topic string, bufSize int) (<-chan Event, func(), error) {
	adminID = strings.TrimSpace(adminID)
	tenantID = strings.ToLower(strings.TrimSpace(tenantID))
	topic = strings.TrimSpace(topic)
	if adminID == "" || !IsValidUUID(tenantID) || topic == "" {
		return nil, nil, ErrInvalidSub
	}
	if h.auth == nil {
		return nil, nil, ErrTenantForbidden
	}
	allowed, err := h.auth.CanAccessTenant(ctx, adminID, tenantID)
	if err != nil || !allowed {
		return nil, nil, ErrTenantForbidden
	}
	if bufSize <= 0 {
		bufSize = 64
	}

	h.mu.Lock()
	h.nextID++
	sub := &subscriber{
		id:          h.nextID,
		adminID:     adminID,
		tenantID:    tenantID,
		topic:       topic,
		ch:          make(chan Event, bufSize),
		lastChecked: h.now().UTC(),
	}
	tk := topicKey{tenantID: tenantID, topic: topic}
	if h.byTopic[tk] == nil {
		h.byTopic[tk] = make(map[uint64]*subscriber)
	}
	h.byTopic[tk][sub.id] = sub

	if h.byAdmin[adminID] == nil {
		h.byAdmin[adminID] = make(map[uint64]*subscriber)
	}
	h.byAdmin[adminID][sub.id] = sub
	h.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			h.removeSubscriber(sub)
		})
	}
	return sub.ch, unsub, nil
}

// Publish delivers ev strictly to subscribers bound to ev.TenantID and either
// ev.Topic or tenant-local "*". Subscribers whose recheck interval elapsed are
// re-authorized against the database before delivery and evicted if revoked.
func (h *EventHub) Publish(ctx context.Context, ev Event) error {
	ev.TenantID = strings.ToLower(strings.TrimSpace(ev.TenantID))
	ev.Topic = strings.TrimSpace(ev.Topic)
	if !IsValidUUID(ev.TenantID) || ev.Topic == "" || ev.Topic == "*" {
		return ErrInvalidEvent
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = h.now().UTC()
	}

	now := h.now().UTC()

	// Snapshot candidate subscribers strictly from this tenant's buckets only.
	h.mu.Lock()
	var targets []*subscriber
	var needRecheck []*subscriber
	for _, tk := range []topicKey{
		{tenantID: ev.TenantID, topic: ev.Topic},
		{tenantID: ev.TenantID, topic: "*"},
	} {
		for _, sub := range h.byTopic[tk] {
			if sub.closed {
				continue
			}
			targets = append(targets, sub)
			if now.Sub(sub.lastChecked) >= h.recheckInterval {
				needRecheck = append(needRecheck, sub)
			}
		}
	}
	h.mu.Unlock()

	// Re-check permissions outside mutex so DB latency never blocks other tenants.
	revoked := make(map[uint64]bool)
	for _, sub := range needRecheck {
		allowed, err := h.auth.CanAccessTenant(ctx, sub.adminID, sub.tenantID)
		if err != nil || !allowed {
			revoked[sub.id] = true
			h.removeSubscriber(sub)
		} else {
			h.mu.Lock()
			if !sub.closed {
				sub.lastChecked = now
			}
			h.mu.Unlock()
		}
	}

	// Deliver strictly to verified subscribers of ev.TenantID.
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, sub := range targets {
		if revoked[sub.id] || sub.closed || sub.tenantID != ev.TenantID {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			// Slow consumer: drop event rather than blocking other tenants.
		}
	}
	return nil
}

// RevokeAdmin immediately terminates all active subscriptions belonging to adminID.
func (h *EventHub) RevokeAdmin(adminID string) {
	h.mu.Lock()
	subs := h.byAdmin[adminID]
	list := make([]*subscriber, 0, len(subs))
	for _, s := range subs {
		list = append(list, s)
	}
	h.mu.Unlock()

	for _, s := range list {
		h.removeSubscriber(s)
	}
}

// SubscriberCount returns the total number of live subscriptions.
func (h *EventHub) SubscriberCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	total := 0
	for _, m := range h.byTopic {
		total += len(m)
	}
	return total
}

func (h *EventHub) removeSubscriber(sub *subscriber) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if sub.closed {
		return
	}
	sub.closed = true
	tk := topicKey{tenantID: sub.tenantID, topic: sub.topic}
	if m, ok := h.byTopic[tk]; ok {
		delete(m, sub.id)
		if len(m) == 0 {
			delete(h.byTopic, tk)
		}
	}
	if m, ok := h.byAdmin[sub.adminID]; ok {
		delete(m, sub.id)
		if len(m) == 0 {
			delete(h.byAdmin, sub.adminID)
		}
	}
	close(sub.ch)
}
