// SPDX-License-Identifier: AGPL-3.0-only
package modules

import (
	"sync"
	"sync/atomic"
	"time"
)

const defaultSubscriberBuffer = 64

// Event is an in-process message exchanged between agent modules through the
// internal event bus so modules never call one another directly.
type Event struct {
	Topic     string
	Source    string
	Timestamp time.Time
	Payload   any
}

// EventBus is a bounded, non-blocking publish/subscribe bus for agent modules.
type EventBus struct {
	mu      sync.RWMutex
	nextID  uint64
	subs    map[string]map[uint64]chan Event
	dropped atomic.Uint64
}

// NewEventBus creates a ready-to-use in-process EventBus.
func NewEventBus() *EventBus {
	return &EventBus{
		subs: make(map[string]map[uint64]chan Event),
	}
}

// Subscribe registers a buffered channel for topic and returns the read-only
// channel plus an idempotent unsubscribe function that releases resources.
func (b *EventBus) Subscribe(topic string, bufSize int) (<-chan Event, func()) {
	if bufSize <= 0 {
		bufSize = defaultSubscriberBuffer
	}
	ch := make(chan Event, bufSize)

	b.mu.Lock()
	b.nextID++
	id := b.nextID
	if b.subs[topic] == nil {
		b.subs[topic] = make(map[uint64]chan Event)
	}
	b.subs[topic][id] = ch
	b.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			b.mu.Lock()
			if topicSubs, ok := b.subs[topic]; ok {
				if subCh, exists := topicSubs[id]; exists {
					delete(topicSubs, id)
					close(subCh)
				}
				if len(topicSubs) == 0 {
					delete(b.subs, topic)
				}
			}
			b.mu.Unlock()
		})
	}
	return ch, unsub
}

// Publish fans out ev to all subscribers of ev.Topic without blocking. If a
// subscriber's buffer is full, the event is dropped for that subscriber and
// counted.
func (b *EventBus) Publish(ev Event) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	b.mu.RLock()
	defer b.mu.RUnlock()

	topicSubs := b.subs[ev.Topic]
	for _, ch := range topicSubs {
		select {
		case ch <- ev:
		default:
			b.dropped.Add(1)
		}
	}
}

// SubscriberCount returns the total number of active subscriptions across all topics.
func (b *EventBus) SubscriberCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	total := 0
	for _, m := range b.subs {
		total += len(m)
	}
	return total
}
