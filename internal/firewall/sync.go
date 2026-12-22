package firewall

import (
	"context"
	"errors"
	"fmt"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"sync"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/metrics"
)

// circuitBreakerState is the state of the circuit breaker.
type circuitBreakerState int32

const (
	circuitClosed   circuitBreakerState = iota // normal: requests allowed
	circuitOpen                                // tripped: requests blocked
	circuitHalfOpen                            // probing: one request allowed
)

// circuitBreaker is a minimal three-state circuit breaker embedded in managerImpl.
// It opens after N consecutive failures and resets to half-open after a timeout.
type circuitBreaker struct {
	mu         sync.Mutex
	state      circuitBreakerState
	failures   int
	threshold  int
	resetAfter time.Duration
	openedAt   time.Time
}

func newCircuitBreaker(threshold int, resetAfter time.Duration) *circuitBreaker {
	if threshold < 1 {
		threshold = 5
	}
	if resetAfter <= 0 {
		resetAfter = 60 * time.Second
	}
	return &circuitBreaker{threshold: threshold, resetAfter: resetAfter}
}

// allow returns true if the request should be allowed through.
func (cb *circuitBreaker) allow() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	switch cb.state {
	case circuitClosed:
		return true
	case circuitOpen:
		if time.Since(cb.openedAt) >= cb.resetAfter {
			cb.state = circuitHalfOpen
			return true
		}
		return false
	default: // circuitHalfOpen — probe already in progress, block concurrent callers
		return false
	}
}

// recordSuccess resets the breaker to closed state.
// Returns true if the breaker was previously open or half-open (i.e. just recovered).
func (cb *circuitBreaker) recordSuccess() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	wasOpen := cb.state != circuitClosed
	cb.state = circuitClosed
	cb.failures = 0
	return wasOpen
}

// recordFailure increments the failure counter and opens the breaker when the threshold is crossed.
// Returns true if the breaker just opened.
func (cb *circuitBreaker) recordFailure() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.failures++
	if cb.state != circuitOpen && cb.failures >= cb.threshold {
		cb.state = circuitOpen
		cb.openedAt = time.Now()
		return true
	}
	return false
}

func (cb *circuitBreaker) isHalfOpen() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return cb.state == circuitHalfOpen
}

func (cb *circuitBreaker) isOpen() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return cb.state == circuitOpen
}

// reopen ends a failed half-open probe: the breaker opens again and waits a
// full reset interval before the next probe. It returns false, changing
// nothing, when no probe was in progress.
func (cb *circuitBreaker) reopen() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.state != circuitHalfOpen {
		return false
	}
	cb.state = circuitOpen
	cb.openedAt = time.Now()
	return true
}

// setRateLimitUntil records when the rate-limit window expires. A deadline
// earlier than the one already recorded is ignored: flushes that fail
// together can report different Retry-After values, and the longest wait
// has to hold.
func (m *managerImpl) setRateLimitUntil(t time.Time) {
	for {
		cur := m.rateLimitUntil.Load()
		if cur == nil {
			if m.rateLimitUntil.CompareAndSwap(nil, t) {
				return
			}
			continue
		}
		if !t.After(cur.(time.Time)) || m.rateLimitUntil.CompareAndSwap(cur, t) {
			return
		}
	}
}

// isRateLimited returns true if we are still inside a rate-limit window.
func (m *managerImpl) isRateLimited() (bool, time.Time) {
	v := m.rateLimitUntil.Load()
	if v == nil {
		return false, time.Time{}
	}
	t := v.(time.Time)
	return time.Now().Before(t), t
}

// attachShardCallbacks wires rate-limit and circuit-breaker callbacks onto mgr.
// Called for both v4 and v6 ShardManagers to avoid duplicating the callback logic.
func (m *managerImpl) attachShardCallbacks(mgr *ShardManager) {
	mgr.SetRateLimitCallback(func(retryAfter time.Duration) {
		m.setRateLimitUntil(time.Now().Add(retryAfter))
	})
	mgr.SetWritesPausedCheck(func() bool { return m.writesPaused() != nil })
	mgr.SetEvents(m.cfg.ShardEvents)
	mgr.SetSyncCallbacks(
		func() { // onSyncSuccess
			m.recordControllerSuccess()
		},
		m.recordControllerFailure, // onSyncError
	)
}

// recordControllerFailure counts one failed controller request toward the
// circuit breaker and opens it at the threshold.
func (m *managerImpl) recordControllerFailure() {
	if tripped := m.cb.recordFailure(); tripped {
		m.log.Error().Msg("circuit breaker opened: too many consecutive sync failures")
		metrics.CircuitBreakerState.Set(1)
		if m.cfg.OnCircuitBreakerOpen != nil {
			m.cfg.OnCircuitBreakerOpen()
		}
	}
}

func (m *managerImpl) recordControllerSuccess() {
	if m.cb.recordSuccess() {
		m.log.Info().Msg("circuit breaker closed: controller reachable again")
		metrics.CircuitBreakerState.Set(0)
		if m.cfg.OnCircuitBreakerClose != nil {
			m.cfg.OnCircuitBreakerClose()
		}
	}
}

// dirtyFamily pairs a family's ShardManager with its name (for log fields and
// error messages) and records whether its shards were flushed cleanly.
var ErrSyncDeferred = errors.New("controller writes queued for retry")

// ErrSyncBusy is the ErrSyncDeferred of a site that SyncDirty skipped because
// a reconcile or another flush was running.
var ErrSyncBusy = fmt.Errorf("%w: another sync is running", ErrSyncDeferred)

type dirtyFamily struct {
	name   string
	sm     *ShardManager
	synced bool
}

// SyncDirty flushes all dirty shards to the UniFi API for the given sites.
// Errors are logged per-shard and those shards remain dirty for retry on the next call.
// Updates the DirtyShards gauge with the pre-sync dirty count before flushing.
// If the controller previously signalled rate-limiting, SyncDirty skips all flushes
// until the Retry-After window has elapsed. A rate limit or an open circuit
// breaker that appears mid-pass ends the pass; the remaining shards wait for
// the next tick.
func (m *managerImpl) SyncDirty(ctx context.Context, sites []string) error {
	// The shard gauges follow membership even while writes are held back,
	// when unsynced_ips matters most.
	m.refreshShardMetrics(sites)
	if m.cfg.DryRun {
		m.log.Debug().Msg("[DRY-RUN] skipping shard sync")
		return nil
	}
	if err := m.admitWrites(); err != nil {
		m.log.Info().Err(err).Msg("SyncDirty skipped")
		return err
	}

	// First pass: snapshot dirty-shard counts per site so the Prometheus gauge
	// reflects pre-sync state and we know whether to emit a per-site Info log.
	siteDirty := make(map[string]int, len(sites))
	var totalDirty int
	var syncErrors []error
	for _, site := range sites {
		v4, v6 := m.siteShardMgrs(site)
		n := 0
		if v4 != nil {
			n += v4.countDirty()
		}
		if v6 != nil {
			n += v6.countDirty()
		}
		siteDirty[site] = n
		totalDirty += n
	}
	metrics.DirtyShards.Set(float64(totalDirty))

	// Second pass: flush and emit a per-site Info summary when work was done.
	for _, site := range sites {
		if m.writesPaused() != nil {
			syncErrors = append(syncErrors, ErrSyncDeferred)
			break
		}
		v4, v6 := m.siteShardMgrs(site)

		// Rebalance, flush, and drain must be one serialized operation. A
		// concurrent reconcile must not see a Draining donor before its target
		// has been written successfully.
		if !m.syncMu.TryLock() {
			// Reconcile flushes dirty shards itself, and anything it misses is
			// flushed on the next tick, so this is routine rather than an error.
			m.log.Debug().Str("site", site).Msg("SyncDirty: deferring site flush while reconcile runs")
			syncErrors = append(syncErrors, fmt.Errorf("site %s: %w", site, ErrSyncBusy))
			continue
		}
		synced, errs := m.flushSite(ctx, site, v4, v6)
		if (!synced || v4 == nil || v4.outstanding() || (v6 != nil && v6.outstanding())) && len(errs) == 0 {
			errs = append(errs, fmt.Errorf("site %s: %w", site, ErrSyncDeferred))
		}
		syncErrors = append(syncErrors, errs...)

		if siteDirty[site] > 0 && synced && len(errs) == 0 {
			if err := m.noteWrite(site); err != nil {
				syncErrors = append(syncErrors, err)
			}
			v4Total := 0
			v6Total := 0
			if v4 != nil {
				v4Total = v4.Len()
			}
			if v6 != nil {
				v6Total = v6.Len()
			}
			m.log.Info().
				Str("site", site).
				Int("v4_total", v4Total).
				Int("v6_total", v6Total).
				Int("dirty_shards_flushed", siteDirty[site]).
				Msg("firewall sync complete")
		}
		m.syncMu.Unlock()
	}

	remaining := 0
	for _, site := range sites {
		v4, v6 := m.siteShardMgrs(site)
		for _, sm := range []*ShardManager{v4, v6} {
			if sm != nil {
				remaining += sm.countDirty()
			}
		}
	}
	metrics.DirtyShards.Set(float64(remaining))
	syncErrors = m.settleProbe(ctx, syncErrors)
	if len(syncErrors) == 0 {
		metrics.LastSyncTimestamp.Set(float64(time.Now().Unix()))
	}
	return errors.Join(syncErrors...)
}

// refreshShardMetrics brings the shard gauges and active_bans of sites up
// to date.
func (m *managerImpl) refreshShardMetrics(sites []string) {
	for _, site := range sites {
		v4, v6 := m.siteShardMgrs(site)
		for _, sm := range []*ShardManager{v4, v6} {
			if sm != nil {
				sm.refreshMetrics()
			}
		}
	}
	m.updateActiveBansMetric(sites)
}

// siteShardMgrs returns the IPv4 and IPv6 shard managers of site; either may be nil.
func (m *managerImpl) siteShardMgrs(site string) (v4, v6 *ShardManager) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.v4Mgrs[site], m.v6Mgrs[site]
}

// flushSite rebalances, flushes and drains the shards of one site. The caller
// holds syncMu. It reports whether every family was flushed, and the errors
// of the families that were not.
func (m *managerImpl) flushSite(ctx context.Context, site string, v4, v6 *ShardManager) (bool, []error) {
	var families []*dirtyFamily
	if v4 != nil {
		families = append(families, &dirtyFamily{name: "v4", sm: v4, synced: true})
	}
	if v6 != nil {
		families = append(families, &dirtyFamily{name: "v6", sm: v6, synced: true})
	}

	var errs []error
	for _, f := range families {
		if n := f.sm.Rebalance(ctx); n > 0 {
			m.log.Info().Str("site", site).Int("merged", n).Str("family", f.name).Msg("shard rebalance complete")
		}
	}
	for _, f := range families {
		if m.writesPaused() != nil {
			f.synced = false
			continue
		}
		if err := f.sm.syncAllFamilies(ctx); err != nil {
			f.synced = false
			errs = append(errs, fmt.Errorf("sync %s shards for site %s: %w", f.name, site, err))
		}
	}
	// Drain only after each family's target shards reached the API.
	for _, f := range families {
		if !f.synced || m.writesPaused() != nil {
			continue
		}
		if err := f.sm.drainDraining(ctx); err != nil {
			errs = append(errs, fmt.Errorf("drain %s shards for site %s: %w", f.name, site, err))
		}
	}
	synced := true
	for _, f := range families {
		synced = synced && f.synced
	}
	return synced, errs
}

// pruneEmptyTailShards deletes empty trailing shards (group + rule/policy) for both families.
func (m *managerImpl) pruneEmptyTailShards(ctx context.Context, site string, v4, v6 *ShardManager) {
	if m.cfg.DryRun {
		return
	}

	mode := m.cachedMode(site)

	type entry struct {
		sm   *ShardManager
		ipv6 bool
	}

	for _, e := range []entry{{v4, false}, {v6, true}} {
		if e.sm == nil {
			continue
		}
	pruneLoop:
		for {
			unifiID, shardIdx, ok := e.sm.PrunableTail()
			if !ok {
				break
			}

			// Delete rule/policy first (must succeed before deleting the group).
			// UniFi will reject group deletion if policies/rules still reference it.
			switch mode {
			case "legacy":
				if err := m.legacyMgr.DeleteRuleForShard(ctx, site, unifiID, e.ipv6, shardIdx); err != nil {
					m.noteRateLimit(err)
					m.log.Error().Err(err).Str("site", site).Bool("ipv6", e.ipv6).Int("shard", shardIdx).
						Msg("failed to delete rule for pruned shard; aborting group delete to avoid orphans")
					break pruneLoop // stop pruning on error to avoid orphaning the group
				}
			case "zone":
				err := errors.Join(m.zoneMgr.DeletePoliciesForShard(ctx, site, unifiID, e.ipv6, shardIdx),
					m.deleteConvertedRulesForList(ctx, site, unifiID))
				if err != nil {
					m.noteRateLimit(err)
					m.log.Error().Err(err).Str("site", site).Bool("ipv6", e.ipv6).Int("shard", shardIdx).
						Msg("failed to delete policies for pruned shard; aborting group delete to avoid orphans")
					break pruneLoop // stop pruning on error to avoid orphaning the group
				}
			}

			// Apply delay before group delete
			if m.cfg.APIShardDelay > 0 {
				select {
				case <-time.After(m.cfg.APIShardDelay):
				case <-ctx.Done():
					return
				}
			}

			// A ban may have been applied to the tail while its rule or policy
			// was being deleted. Deleting the group would drop it, so keep the
			// shard and have its rule or policy provisioned again.
			if id, idx, ok := e.sm.PrunableTail(); !ok || id != unifiID || idx != shardIdx {
				e.sm.MarkUnprovisioned(shardIdx)
				m.log.Warn().Str("site", site).Bool("ipv6", e.ipv6).Int("shard", shardIdx).
					Msg("shard received a ban while being pruned; keeping it")
				break pruneLoop
			}

			// Delete backing shard object from UniFi.
			if err := e.sm.DeleteShardObject(ctx, unifiID); err != nil {
				m.noteRateLimit(err)
				e.sm.MarkUnprovisioned(shardIdx)
				m.log.Error().Err(err).Str("site", site).Bool("ipv6", e.ipv6).Int("shard", shardIdx).
					Msg("failed to delete pruned shard object")
				break // stop pruning on error to avoid inconsistency
			}

			// Finalize: remove from in-memory + bbolt
			if err := e.sm.removeDeleted(unifiID, shardIdx); err != nil {
				m.log.Warn().Err(err).Msg("failed to remove the record of a pruned shard")
			}

			m.log.Info().Str("site", site).Bool("ipv6", e.ipv6).Int("shard", shardIdx).
				Msg("pruned empty shard and its firewall rule/policy")
		}
	}
}

func (m *managerImpl) noteWrite(site string) error {
	now := time.Now().UTC()
	metrics.SiteWrite.WithLabelValues(site).Set(float64(now.Unix()))
	return m.store.SaveCheckpoint("write:"+site, storage.Checkpoint{At: now})
}
