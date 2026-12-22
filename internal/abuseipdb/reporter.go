// Package abuseipdb reports the bans of the local CrowdSec installation to
// AbuseIPDB.
//
// Submit filters decisions and hands them to Run, the one goroutine that owns
// the state. Run queues a report per address in a bbolt file and sends the
// reports one at a time within the daily limit. A report is public and spends
// quota, so the state is written before a report is sent and after its outcome
// is known, and nothing is sent while the state cannot be written.
package abuseipdb

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
)

const (
	// blockBuffer is how many submitted blocks wait for Run.
	blockBuffer         = 16
	maintenanceInterval = time.Hour

	keyRejectedPause = time.Hour
	backoffMin       = time.Minute
	backoffMax       = 30 * time.Minute
)

// Config holds the settings of a Reporter.
type Config struct {
	Path       string // bbolt file for the state; not used by a dry run
	APIKey     string // not used by a dry run
	Version    string // version of the bouncer, sent as part of the User-Agent
	BaseURL    string // replaces the address of the AbuseIPDB API; empty = default
	DailyLimit int    // reports per UTC day
	DryRun     bool   // log the reports instead of sending them

	ReportManual    bool           // also report bans added with cscli
	Whitelist       []netip.Prefix // addresses that are never reported
	ScenarioExclude []string       // substrings of scenarios that are not reported, in any case
	MinDuration     time.Duration  // shortest ban that is reported; 0 = any

	// OnPause is called in its own goroutine when sending pauses, with one of
	// the Pause reasons. Further pauses for the same reason are part of the
	// same episode until AbuseIPDB processes a report again.
	OnPause func(reason string, until time.Time)
}

func (c Config) validate() error {
	if c.DailyLimit < 1 {
		return errors.New("the daily report limit must be at least 1")
	}
	if c.DryRun {
		return nil
	}
	if strings.TrimSpace(c.APIKey) == "" {
		return errors.New("the API key is empty")
	}
	if c.Path == "" {
		return errors.New("the database path is empty")
	}
	return nil
}

// block is what one Submit or Ended call leaves for Run.
type block struct {
	candidates []candidate
	ended      []string // keys of decisions that are over
	at         time.Time
	snapshot   bool
}

// Reporter reports decisions to AbuseIPDB. Submit, Status and Unreport are safe
// for concurrent use; Run must be called once.
type Reporter struct {
	cfg    Config
	log    zerolog.Logger
	filter *filter
	client *Client
	store  *store  // nil in a dry run
	dry    *dryRun // nil unless a dry run

	now func() time.Time
	// alarm returns a channel that receives once the given time is reached.
	alarm func(time.Time) <-chan time.Time

	blocks   chan block
	stopped  atomic.Bool
	dropping atomic.Bool // the buffer was full at the last Submit
	// sending holds a token while a report or a deletion is on its way, so that
	// Unreport never overtakes a report about the same address.
	sending chan struct{}
	// stateError is the text of the last failed database write, nil once one
	// has succeeded.
	stateError atomic.Pointer[string]

	// The fields below belong to the Run goroutine.
	pause         pause
	episode       string // the pause reason that was last announced
	apiFailures   int
	stateFailures int
	heldUntil     time.Time   // no database write is tried for sending before this
	unsaved       *settlement // an outcome that could not be written yet
}

// Open prepares a reporter and its database. It sends nothing. The error wraps
// ErrLocked while another process holds the database.
func Open(cfg Config, log zerolog.Logger) (*Reporter, error) {
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("AbuseIPDB reporting: %w", err)
	}
	r := &Reporter{
		cfg:     cfg,
		log:     log,
		filter:  newFilter(cfg),
		client:  NewClient(ClientConfig{APIKey: strings.TrimSpace(cfg.APIKey), Version: cfg.Version, BaseURL: cfg.BaseURL}),
		now:     time.Now,
		alarm:   func(at time.Time) <-chan time.Time { return time.After(time.Until(at)) },
		blocks:  make(chan block, blockBuffer),
		sending: make(chan struct{}, 1),
	}
	if cfg.DryRun {
		r.dry = newDryRun(log)
	} else {
		store, err := openStore(cfg.Path)
		if err != nil {
			return nil, err
		}
		r.store = store
	}
	registerMetrics()
	r.publish()
	return r, nil
}

// Close closes the database. Call it after Run has returned.
func (r *Reporter) Close() error {
	r.stopped.Store(true)
	if r.store == nil {
		return nil
	}
	if err := r.store.close(); err != nil {
		return fmt.Errorf("close report database: %w", err)
	}
	return nil
}

// Submit takes the new decisions of one LAPI answer, received at the given
// time. snapshot marks an answer that lists every active decision; submit an
// empty one too, because the first snapshot of a new database is the baseline
// whose decisions are not reported.
//
// Submit does no disk I/O and never waits. While Run is too far behind,
// decisions are dropped; the next snapshot delivers them again.
func (r *Reporter) Submit(decisions []Decision, at time.Time, snapshot bool) {
	if r.stopped.Load() {
		return
	}
	b := block{at: at, snapshot: snapshot}
	for i := range decisions {
		d := &decisions[i]
		if !LocalOrigin(d.Origin) {
			continue
		}
		c, reason := r.filter.admit(d, at)
		if c.key == "" {
			skippedTotal.WithLabelValues(reason).Inc()
			continue
		}
		b.candidates = append(b.candidates, c)
	}
	if len(b.candidates) > 0 || snapshot {
		r.hand(b)
	}
}

// Ended takes the decisions the LAPI listed as over at the given time. The
// queued report of one that was lifted before it ran out is withdrawn. Like
// Submit it never waits; the next snapshot makes up for a call that is dropped.
func (r *Reporter) Ended(decisions []Decision, at time.Time) {
	if r.stopped.Load() || r.dry != nil {
		return
	}
	b := block{at: at}
	for i := range decisions {
		d := &decisions[i]
		if !LocalOrigin(d.Origin) {
			continue
		}
		if addr, err := parseAddr(d.Value); err == nil {
			b.ended = append(b.ended, decisionKey(d, addr))
		}
	}
	if len(b.ended) > 0 {
		r.hand(b)
	}
}

// hand passes a block to Run, or drops it while Run is too far behind.
func (r *Reporter) hand(b block) {
	select {
	case r.blocks <- b:
		r.dropping.Store(false)
	default:
		skippedTotal.WithLabelValues(skipBufferFull).Add(float64(len(b.candidates)))
		if !r.dropping.Swap(true) {
			r.log.Warn().Int("decisions", len(b.candidates)).
				Msg("AbuseIPDB reporting is behind, dropping decisions until it catches up")
		}
	}
}

// Run records submitted decisions and sends reports until ctx ends. It does not
// send what is still queued then; the next Run continues with it.
func (r *Reporter) Run(ctx context.Context) error {
	defer r.stopped.Store(true)
	if err := r.resume(); err != nil {
		return err
	}
	r.maintain()
	maintenance := r.alarm(r.now().Add(maintenanceInterval))

	outcomes := make(chan outcome, 1)
	var current *reservation // the report on its way
	for ctx.Err() == nil {
		var wake <-chan time.Time
		if current == nil {
			next, wakeAt := r.next()
			switch {
			case next != nil:
				current = next
				go func() { outcomes <- r.deliver(ctx, *next) }()
			case !wakeAt.IsZero():
				wake = r.alarm(wakeAt)
			}
		}
		select {
		case <-ctx.Done():
		case b := <-r.blocks:
			r.record(ctx, b)
		case o := <-outcomes:
			r.settle(*current, o)
			current = nil
		case <-wake:
			r.publish()
		case <-maintenance:
			r.maintain()
			maintenance = r.alarm(r.now().Add(maintenanceInterval))
		}
	}
	if current != nil {
		// The request ends with ctx, so its outcome is at most moments away.
		r.settle(*current, <-outcomes)
	} else if r.unsaved != nil {
		r.save(*r.unsaved)
	}
	return nil
}

// resume restores the pause a previous Run left behind, and starts over with a
// baseline when that was too long ago.
func (r *Reporter) resume() error {
	if r.store == nil {
		return nil
	}
	forgot, err := r.store.forgetBaseline(r.now())
	if err != nil {
		return fmt.Errorf("resume AbuseIPDB reporting: %w", err)
	}
	if forgot {
		r.log.Info().Stringer("max_gap", maxGap).
			Msg("AbuseIPDB reporting was off for too long to date the bans made meanwhile; they are not reported")
	}
	p, err := r.store.resume(r.now(), r.cfg.DailyLimit)
	if err != nil {
		return fmt.Errorf("resume AbuseIPDB reporting: %w", err)
	}
	if p.active(r.now()) {
		r.pause, r.episode = p, p.Reason
		r.log.Info().Str("reason", p.Reason).Time("until", p.Until).Msg("AbuseIPDB reporting is still paused")
	}
	return nil
}

// record stores the decisions of a block. It stops between two transactions
// when ctx ends; the rest is delivered again with the snapshot after a restart.
func (r *Reporter) record(ctx context.Context, b block) {
	// A detection names the attack, while a manual decision carries whatever
	// the operator wrote, so for one address the detection makes the report.
	slices.SortStableFunc(b.candidates, func(x, y candidate) int {
		switch {
		case x.manual == y.manual:
			return 0
		case y.manual:
			return -1
		default:
			return 1
		}
	})
	if r.dry != nil {
		r.dry.record(b)
		return
	}
	baselineDone, err := r.store.baselineDone()
	if err != nil {
		r.loseDecisions(len(b.candidates), err)
		return
	}
	if b.snapshot && !baselineDone {
		r.recordBaseline(ctx, b)
	} else {
		r.enqueue(ctx, b)
		r.withdrawEnded(b)
	}
	if b.snapshot {
		r.maintain()
	}
	r.publish()
}

func (r *Reporter) recordBaseline(ctx context.Context, b block) {
	rest := b.candidates
	for {
		n := min(len(rest), chunkSize)
		last := n == len(rest)
		if err := r.store.markHandled(rest[:n], b.at, last); err != nil {
			r.loseDecisions(len(rest), err)
			return
		}
		r.stateWritten()
		rest = rest[n:]
		if last {
			r.log.Info().Int("decisions", len(b.candidates)).
				Msg("AbuseIPDB reporting starts with new bans; existing local bans are not reported")
			return
		}
		if ctx.Err() != nil {
			return
		}
	}
}

func (r *Reporter) enqueue(ctx context.Context, b block) {
	for rest := b.candidates; len(rest) > 0 && ctx.Err() == nil; {
		n := min(len(rest), chunkSize)
		skipped, err := r.store.enqueue(rest[:n], b.at, r.now())
		if err != nil {
			r.loseDecisions(len(rest), err)
			return
		}
		r.stateWritten()
		countSkipped(skipped)
		if full := skipped[skipQueueFull]; full > 0 {
			r.log.Warn().Int("decisions", full).Int("queue_size", maxQueue).Msg("the AbuseIPDB report queue is full, skipping decisions")
		}
		rest = rest[n:]
	}
}

// withdrawEnded drops the queued reports of the decisions that b says were
// lifted: those it names, and for a snapshot those it does not list. An empty
// snapshot says nothing, because a LAPI that lost its database sends one too.
func (r *Reporter) withdrawEnded(b block) {
	if len(b.ended) == 0 && (!b.snapshot || len(b.candidates) == 0) {
		return
	}
	named := make(map[string]struct{}, len(b.ended)+len(b.candidates))
	for _, key := range b.ended {
		named[key] = struct{}{}
	}
	for _, c := range b.candidates {
		named[c.key] = struct{}{}
	}
	n, err := r.store.withdrawEnded(func(key string) bool {
		_, ok := named[key]
		return ok != b.snapshot
	}, b.at)
	if err != nil {
		r.stateFailed(err)
		return
	}
	if n > 0 {
		countSkipped(map[string]int{skipDeleted: n})
		r.log.Info().Int("reports", n).Msg("withdrew queued AbuseIPDB reports whose ban was lifted in CrowdSec")
	}
}

// next returns the report to send now, already paid for and leased. Without
// one it returns when to ask again; the zero time means once something else has
// happened.
func (r *Reporter) next() (*reservation, time.Time) {
	if r.store == nil {
		return nil, time.Time{}
	}
	now := r.now()
	if r.heldUntil.After(now) {
		return nil, r.heldUntil
	}
	if r.unsaved != nil && !r.save(*r.unsaved) {
		return nil, r.heldUntil
	}
	if r.pause.active(now) {
		return nil, r.pause.Until
	}
	res, err := r.store.reserve(now, r.cfg.DailyLimit, func(addr netip.Addr, e queueEntry) string {
		return r.filter.recheck(addr, e.Scenario, e.Manual)
	})
	if err != nil {
		r.stateFailed(err)
		return nil, r.heldUntil
	}
	countSkipped(res.skipped)
	if n := res.skipped[skipExpired]; n > 0 {
		r.logExpired(n)
	}
	if res.pause != (pause{}) {
		r.startPause(res.pause, "")
	}
	if res.addr.IsValid() || res.pause != (pause{}) || len(res.skipped) > 0 {
		r.stateWritten()
		r.publish()
	}
	switch {
	case res.addr.IsValid():
		return &res, time.Time{}
	case res.pause != (pause{}):
		return nil, res.pause.Until
	default:
		return nil, res.dueAt
	}
}

// deliver sends one report. It runs outside the Run goroutine.
func (r *Reporter) deliver(ctx context.Context, res reservation) outcome {
	select {
	case r.sending <- struct{}{}:
		defer func() { <-r.sending }()
	case <-ctx.Done():
		return outcome{result: resultNotSent}
	}
	// Unreport may have withdrawn the report since it was picked.
	if queued, err := r.store.queued(res.addr); err != nil || !queued {
		return outcome{result: resultNotSent}
	}
	return r.client.send(ctx, report{
		addr:       res.addr,
		categories: formatCategories(MapScenario(res.entry.Scenario)),
		comment:    reportComment(res.entry.Scenario),
		receivedAt: res.entry.ReceivedAt,
	})
}

// settle records what became of a report.
func (r *Reporter) settle(res reservation, o outcome) {
	reportsTotal.WithLabelValues(string(o.result)).Inc()
	now := r.now()
	s := settlement{addr: res.addr, at: now, lastError: &o.detail}
	if o.result != resultUnavailable && o.result != resultNotSent {
		r.apiFailures = 0
	}
	switch o.result {
	case resultAccepted:
		s.remove, s.cooldown, s.accepted = true, true, true
		if o.wait > 0 {
			s.pause = pause{Reason: PauseRateLimited, Until: now.Add(o.wait)}
		}
	case resultDuplicate:
		s.remove, s.cooldown, s.refundDay = true, true, res.day
	case resultRejected:
		s.remove = true
	case resultRateLimited:
		s.refundDay = res.day
		s.pause = pause{Reason: PauseRateLimited, Until: now.Add(o.wait)}
	case resultKeyRejected:
		s.refundDay = res.day
		s.pause = pause{Reason: PauseKeyRejected, Until: now.Add(keyRejectedPause)}
	case resultUnavailable:
		r.apiFailures++
		s.refundDay = res.day
		s.pause = pause{Reason: PauseAPIUnavailable, Until: now.Add(backoff(r.apiFailures))}
	case resultNotSent:
		s.refundDay = res.day
		s.lastError = nil
	}
	r.logOutcome(res, o)

	r.save(s)
	if s.remove && r.episode != "" {
		r.log.Info().Str("reason", r.episode).Msg("AbuseIPDB reporting has resumed")
		r.episode = ""
	}
	if s.pause != (pause{}) {
		r.startPause(s.pause, o.detail)
	}
	r.publish()
}

func (r *Reporter) logOutcome(res reservation, o outcome) {
	var event *zerolog.Event
	switch o.result {
	case resultAccepted:
		event = r.log.Info()
	case resultRejected:
		event = r.log.Error()
	default:
		// The start of a pause is logged once for the whole episode.
		event = r.log.Debug()
	}
	event = event.Stringer("ip", res.addr).Str("scenario", stripAuthor(res.entry.Scenario)).Str("result", string(o.result))
	if o.detail != "" {
		event = event.Str("detail", o.detail)
	}
	event.Msg("AbuseIPDB report")
}

// save writes the outcome of a report. An outcome that cannot be written is
// kept and tried again before anything else is sent.
func (r *Reporter) save(s settlement) bool {
	if err := r.store.settle(s); err != nil {
		r.unsaved = &s
		r.stateFailed(err)
		return false
	}
	r.unsaved = nil
	r.stateWritten()
	return true
}

// startPause holds sending back and announces the first pause of an episode.
func (r *Reporter) startPause(p pause, detail string) {
	r.pause = p
	level := zerolog.DebugLevel
	if p.Reason != r.episode {
		level = zerolog.WarnLevel
		if r.cfg.OnPause != nil {
			go r.cfg.OnPause(p.Reason, p.Until)
		}
	}
	r.episode = p.Reason
	event := r.log.WithLevel(level).Str("reason", p.Reason).Time("until", p.Until)
	if detail != "" {
		event = event.Str("detail", detail)
	}
	event.Msg("AbuseIPDB reporting is paused")
}

// stateFailed holds sending back after a failed database write.
func (r *Reporter) stateFailed(err error) {
	r.stateFailures++
	r.heldUntil = r.now().Add(backoff(r.stateFailures))
	text := err.Error()
	r.stateError.Store(&text)
	reportsTotal.WithLabelValues(string(resultStateError)).Inc()
	r.log.Error().Err(err).Time("retry_at", r.heldUntil).Msg("AbuseIPDB reports are held back, their state cannot be saved")
}

func (r *Reporter) stateWritten() {
	r.stateFailures = 0
	r.stateError.Store(nil)
}

// loseDecisions counts decisions that could not be recorded. They are not
// marked as handled, so the next snapshot delivers them again.
func (r *Reporter) loseDecisions(n int, err error) {
	skippedTotal.WithLabelValues(skipStateError).Add(float64(n))
	r.stateFailed(err)
}

// maintain drops state that has expired.
func (r *Reporter) maintain() {
	if r.dry != nil {
		r.dry.prune(r.now())
		return
	}
	dropped, err := r.store.prune(r.now())
	if err == nil {
		err = r.store.seen(r.now())
	}
	if err != nil {
		r.stateFailed(err)
		return
	}
	if dropped > 0 {
		countSkipped(map[string]int{skipExpired: dropped})
		r.logExpired(dropped)
	}
	r.publish()
}

func (r *Reporter) logExpired(n int) {
	r.log.Warn().Int("reports", n).Dur("max_age", maxReportAge).Msg("dropped AbuseIPDB reports that waited too long")
}

func (r *Reporter) publish() { setGauges(r.Status()) }

// Status returns the current state of reporting.
func (r *Reporter) Status() Status {
	if r.dry != nil {
		return Status{DryRun: true, QuotaLimit: r.cfg.DailyLimit, BaselineDone: r.dry.baselineDone.Load()}
	}
	status, err := r.store.status(r.now(), r.cfg.DailyLimit)
	if err != nil {
		return Status{QuotaLimit: r.cfg.DailyLimit, LastError: err.Error()}
	}
	if text := r.stateError.Load(); text != nil {
		status.LastError = *text
	}
	return status
}

// UnreportResult is what Unreport did.
type UnreportResult struct {
	Withdrawn bool `json:"withdrawn"` // a report was still in the queue
	Deleted   int  `json:"deleted"`   // reports AbuseIPDB deleted
}

// Unreport withdraws a queued report about addr and deletes the reports this
// account made about it. It works whether or not Run is running. A decision made
// after the cooldown of the address is reported again unless a filter excludes
// it.
func (r *Reporter) Unreport(ctx context.Context, addr netip.Addr) (UnreportResult, error) {
	var result UnreportResult
	if r.store == nil {
		return result, errors.New("a dry run has no AbuseIPDB reports to delete")
	}
	if !addr.IsValid() || addr.Zone() != "" {
		return result, fmt.Errorf("%q is not a reportable address", addr)
	}
	addr = addr.Unmap()
	select {
	case r.sending <- struct{}{}:
		defer func() { <-r.sending }()
	case <-ctx.Done():
		return result, fmt.Errorf("wait for the report being sent: %w", ctx.Err())
	}
	var err error
	if result.Withdrawn, err = r.store.withdraw(addr); err != nil {
		return result, err
	}
	if result.Deleted, err = r.client.ClearAddress(ctx, addr); err != nil && result.Withdrawn {
		err = fmt.Errorf("the queued report was withdrawn, but not the ones already sent: %w", err)
	}
	return result, err
}

// backoff returns the wait after the given number of consecutive failures.
func backoff(failures int) time.Duration {
	wait := backoffMin
	for i := 1; i < failures && wait < backoffMax; i++ {
		wait *= 2
	}
	return min(wait, backoffMax)
}
