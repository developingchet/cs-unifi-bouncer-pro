package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/logger"
	"github.com/rs/zerolog"
)

const (
	// queueSize bounds how many events wait for delivery. Events are rare
	// (circuit breaker transitions, reconcile drift), so a full queue means
	// the endpoint is stuck and dropping is preferable to blocking callers.
	queueSize = 64
	// requestTimeout bounds a single delivery.
	requestTimeout = 5 * time.Second
	// drainBudget bounds delivery of queued events after shutdown begins.
	drainBudget = 5 * time.Second
)

// Event names, the values WEBHOOK_EVENTS accepts.
const (
	EventCircuitBreakerOpen  = "circuit_breaker_open"
	EventCircuitBreakerClose = "circuit_breaker_close"
	EventReconcileDrift      = "reconcile_drift"
	// EventFirewallModeChanged fires when the daemon exits so that its
	// supervisor restarts it in zone mode.
	EventFirewallModeChanged = "firewall_mode_changed"
	// EventShardCreateFailed fires when a shard object could not be created,
	// leaving the bans assigned to it unenforced.
	EventShardCreateFailed = "shard_create_failed"
	// EventBanEntryRefused fires when the controller refuses a ban entry,
	// which is then left out of its shard.
	EventBanEntryRefused = "ban_entry_refused"
	// EventCloudflareSyncFailed fires when a Cloudflare whitelist sync fails.
	EventCloudflareSyncFailed = "cloudflare_whitelist_sync_failed"
	// EventFeedRefused fires when a blocklist feed answered but its content was
	// refused, so the bans of the previous fetch stay.
	EventFeedRefused = "feed_refused"
	// EventReportingPaused fires when nothing is reported to AbuseIPDB because
	// the daily limit is used up, the key was rejected or the report database
	// cannot be used.
	EventReportingPaused = "abuseipdb_reporting_paused"
)

// Events lists every event the bouncer fires.
var Events = []string{
	EventCircuitBreakerOpen, EventCircuitBreakerClose, EventReconcileDrift,
	EventFirewallModeChanged, EventShardCreateFailed, EventBanEntryRefused, EventCloudflareSyncFailed,
	EventFeedRefused, EventReportingPaused,
}

// Event is the JSON payload sent to the webhook endpoint.
type Event struct {
	Event     string    `json:"event"`
	Timestamp time.Time `json:"timestamp"`
	Detail    any       `json:"detail,omitempty"`
}

// queuedEvent is an event waiting for delivery. onLost, when set, is called if
// the event is dropped or its delivery fails.
type queuedEvent struct {
	Event
	onLost func()
}

func (e queuedEvent) lost() {
	if e.onLost != nil {
		e.onLost()
	}
}

// Notifier sends webhook notifications for configured events.
// It is a no-op when the URL is empty or the event is not in the allowed set.
// Fire only enqueues; Run performs delivery so callers (circuit breaker
// callbacks, the reconcile loop) never wait on a slow endpoint.
type Notifier struct {
	url     string
	display string              // host only: webhook paths often embed tokens
	events  map[string]struct{} // allowed event names; nil = all
	queue   chan queuedEvent
	client  *http.Client
	log     zerolog.Logger
	repeats *repeatLimiter
}

// New creates a Notifier. If rawURL is empty, all calls to Fire are no-ops.
// events is the list of event names to deliver (empty = all events).
func New(rawURL string, events []string, log zerolog.Logger) *Notifier {
	var allowed map[string]struct{}
	if len(events) > 0 {
		allowed = make(map[string]struct{}, len(events))
		for _, e := range events {
			allowed[e] = struct{}{}
		}
	}
	n := &Notifier{
		url:     rawURL,
		display: logger.SafeHost(rawURL),
		events:  allowed,
		queue:   make(chan queuedEvent, queueSize),
		client: &http.Client{
			Timeout: requestTimeout,
			// A redirect would re-send the event payload to a host the
			// operator did not configure.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		log:     log,
		repeats: newRepeatLimiter(repeatInterval, time.Now),
	}
	if isPlainHTTP(rawURL) {
		log.Warn().Str("host", n.display).Msg("webhook: URL uses http://, event payloads are sent unencrypted; use https://")
	}
	return n
}

// isPlainHTTP reports whether raw is an http:// URL.
func isPlainHTTP(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && strings.EqualFold(u.Scheme, "http")
}

// Fire queues an event for delivery and returns immediately.
// If the URL is empty or the event name is not in the allowed set, it is a no-op.
// When the queue is full the event is dropped with a warning.
func (n *Notifier) Fire(event string, detail any) {
	if !n.wants(event) {
		return
	}
	n.enqueue(event, detail, nil)
}

// wants reports whether event is delivered at all. A nil Notifier delivers
// nothing.
func (n *Notifier) wants(event string) bool {
	if n == nil || n.url == "" {
		return false
	}
	if n.events != nil {
		if _, ok := n.events[event]; !ok {
			return false
		}
	}
	return true
}

func (n *Notifier) enqueue(event string, detail any, onLost func()) {
	ev := queuedEvent{Event{Event: event, Timestamp: time.Now().UTC(), Detail: detail}, onLost}
	select {
	case n.queue <- ev:
	default:
		n.log.Warn().Str("event", event).Str("host", n.display).Msg("webhook: queue full, event dropped")
		ev.lost()
	}
}

// Run delivers queued events until ctx is cancelled, then makes a bounded
// attempt to deliver whatever is still queued.
func (n *Notifier) Run(ctx context.Context) {
	if n.url == "" {
		return
	}
	for {
		select {
		case <-ctx.Done():
			n.drain()
			return
		case ev := <-n.queue:
			// Shutdown must not abort an in-flight event (a circuit breaker
			// alert is most useful exactly then); the client timeout bounds it.
			n.deliver(context.WithoutCancel(ctx), ev)
		}
	}
}

func (n *Notifier) drain() {
	ctx, cancel := context.WithTimeout(context.Background(), drainBudget)
	defer cancel()
	for {
		select {
		case ev := <-n.queue:
			n.deliver(ctx, ev)
		default:
			return
		}
	}
}

// deliver posts one event and tells it when that failed. Errors are logged
// and never returned.
func (n *Notifier) deliver(ctx context.Context, ev queuedEvent) {
	if !n.post(ctx, ev.Event) {
		ev.lost()
	}
}

// post reports whether the endpoint accepted ev.
func (n *Notifier) post(ctx context.Context, ev Event) bool {
	data, err := json.Marshal(ev)
	if err != nil {
		n.log.Warn().Err(err).Str("event", ev.Event).Msg("webhook: failed to marshal payload")
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.url, bytes.NewReader(data))
	if err != nil {
		n.log.Warn().Err(logger.SafeURLError(err, n.display)).Str("event", ev.Event).Msg("webhook: failed to create request")
		return false
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := n.client.Do(req)
	if err != nil {
		n.log.Warn().Err(logger.SafeURLError(err, n.display)).Str("event", ev.Event).Msg("webhook: delivery failed")
		return false
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		n.log.Warn().Str("event", ev.Event).Str("host", n.display).
			Str("status", fmt.Sprintf("%d", resp.StatusCode)).
			Msg("webhook: redirect not followed; set WEBHOOK_URL to the final endpoint")
		return false
	case resp.StatusCode >= 400:
		n.log.Warn().Str("event", ev.Event).Str("host", n.display).
			Str("status", fmt.Sprintf("%d", resp.StatusCode)).
			Msg("webhook: server returned error status")
		return false
	}
	return true
}
