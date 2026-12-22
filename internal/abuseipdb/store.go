package abuseipdb

import (
	"cmp"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
	berrors "go.etcd.io/bbolt/errors"
)

const (
	// maxQueue bounds how many reports wait to be sent.
	maxQueue = 10_000
	// maxHandled bounds how many handled decisions are remembered, which is
	// about 10 MB of the database.
	maxHandled = 100_000
	// chunkSize bounds how many decisions one transaction records.
	chunkSize = 5_000

	// cooldown is how long an address is not reported again after a report.
	// AbuseIPDB merges reports with the same comment and categories within 24
	// hours, so an earlier repeat only spends quota.
	cooldown = 24 * time.Hour
	// maxReportAge is how long a report waits in the queue before it is dropped.
	maxReportAge = 24 * time.Hour
	// minHandledTime is how long a handled decision is remembered at least,
	// which covers decisions that are short or carry no usable duration.
	minHandledTime = 24 * time.Hour
	// handledMargin is how long a handled decision is remembered past its end.
	// The LAPI rounds the time that is left, and a list answered just before
	// the end of a ban may be processed after it.
	handledMargin = time.Hour
	// maxGap is how long reporting may have been off for the bans made meanwhile
	// to be reported. The LAPI does not say when a decision was made, and a
	// report of an older one would carry a date that is wrong by days.
	maxGap = 24 * time.Hour
	// sendLease keeps a report whose outcome was never recorded, because the
	// process died while it was sent, from being sent again in a restart loop.
	sendLease = 5 * time.Minute
	// maxPause is the longest pause there is. One that ends later was stored
	// under a wrong clock and is ignored.
	maxPause = 24 * time.Hour

	openTimeout     = 2 * time.Second
	readOnlyTimeout = time.Second
)

var (
	bucketQueue    = []byte("queue")    // address -> queueEntry
	bucketHandled  = []byte("handled")  // decision key -> time to forget it
	bucketCooldown = []byte("cooldown") // address -> end of its cooldown
	bucketQuota    = []byte("quota")    // keyToday -> quotaRecord
	bucketMeta     = []byte("meta")

	keyToday       = []byte("today")
	keyBaseline    = []byte("baseline_at")
	keySeen        = []byte("seen_at") // when reporting last ran
	keyPause       = []byte("pause")
	keyLastSuccess = []byte("last_success")
	keyLastError   = []byte("last_error")
)

// ErrLocked means another process, normally the running bouncer, holds the
// report database.
var ErrLocked = errors.New("report database is locked by another process")

// errUnchanged rolls a transaction back that has nothing to write, which saves
// the disk sync of a commit.
var errUnchanged = errors.New("nothing to write")

// queueEntry is a report that waits to be sent.
type queueEntry struct {
	Key        string    `json:"key"` // decision key
	Scenario   string    `json:"scenario"`
	Manual     bool      `json:"manual,omitempty"`
	ReceivedAt time.Time `json:"received_at"`
	EndsAt     time.Time `json:"ends_at"`             // when the decision runs out
	NotBefore  time.Time `json:"not_before,omitzero"` // end of the lease of an interrupted send
}

type quotaRecord struct {
	Day   string `json:"day"` // UTC, YYYY-MM-DD
	Count int    `json:"count"`
}

// pause holds all sending back until a time.
type pause struct {
	Reason string    `json:"reason"`
	Until  time.Time `json:"until"`
}

func (p pause) active(now time.Time) bool {
	return p.Until.After(now) && p.Until.Sub(now) <= maxPause
}

// store keeps the state of the reporter in a bbolt file.
type store struct{ db *bolt.DB }

func openStore(path string) (*store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create report database directory: %w", err)
	}
	db, err := openDB(path, &bolt.Options{Timeout: openTimeout})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{bucketQueue, bucketHandled, bucketCooldown, bucketQuota, bucketMeta} {
			if _, err := tx.CreateBucketIfNotExists(name); err != nil {
				return fmt.Errorf("create bucket %s: %w", name, err)
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("prepare report database: %w", err)
	}
	return &store{db: db}, nil
}

func openDB(path string, options *bolt.Options) (*bolt.DB, error) {
	db, err := bolt.Open(path, 0o600, options)
	if errors.Is(err, berrors.ErrTimeout) {
		return nil, fmt.Errorf("open report database %s: %w", path, ErrLocked)
	}
	if err != nil {
		return nil, fmt.Errorf("open report database %s: %w", path, err)
	}
	return db, nil
}

func (s *store) close() error { return s.db.Close() }

func (s *store) update(fn func(tx *bolt.Tx) error) error {
	if err := s.db.Update(fn); err != nil && !errors.Is(err, errUnchanged) {
		return fmt.Errorf("write report database: %w", err)
	}
	return nil
}

// resume returns the pause that is still in force after a restart. A pause for
// a rejected key ends here, because a new key needs a restart, and so does one
// for a used up quota when the limit has been raised.
func (s *store) resume(now time.Time, dailyLimit int) (pause, error) {
	var p pause
	err := s.update(func(tx *bolt.Tx) error {
		if !getJSON(tx.Bucket(bucketMeta), keyPause, &p) {
			return errUnchanged
		}
		ended := p.Reason == PauseKeyRejected ||
			(p.Reason == PauseQuotaExhausted && quotaUsed(tx, now) < dailyLimit)
		if !ended {
			return errUnchanged
		}
		p = pause{}
		return tx.Bucket(bucketMeta).Delete(keyPause)
	})
	return p, err
}

// forgetBaseline makes the next snapshot a new baseline when reporting has not
// run for longer than maxGap before now. It reports whether it did.
func (s *store) forgetBaseline(now time.Time) (bool, error) {
	var forgot bool
	err := s.update(func(tx *bolt.Tx) error {
		meta := tx.Bucket(bucketMeta)
		if meta.Get(keyBaseline) == nil || now.Sub(getTime(meta, keySeen)) <= maxGap {
			return errUnchanged
		}
		forgot = true
		return meta.Delete(keyBaseline)
	})
	return forgot && err == nil, err
}

// seen records that reporting runs.
func (s *store) seen(now time.Time) error {
	return s.update(func(tx *bolt.Tx) error { return putTime(tx.Bucket(bucketMeta), keySeen, now) })
}

func (s *store) baselineDone() (bool, error) {
	var done bool
	err := s.db.View(func(tx *bolt.Tx) error {
		done = tx.Bucket(bucketMeta).Get(keyBaseline) != nil
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("read report database: %w", err)
	}
	return done, nil
}

// markHandled remembers the candidates as handled without queueing a report.
// completesBaseline also records that the baseline is done.
func (s *store) markHandled(candidates []candidate, at time.Time, completesBaseline bool) error {
	return s.update(func(tx *bolt.Tx) error {
		for _, c := range candidates {
			if err := putHandled(tx, c, at); err != nil {
				return err
			}
		}
		if completesBaseline {
			return putTime(tx.Bucket(bucketMeta), keyBaseline, at)
		}
		return nil
	})
}

// enqueue queues a report for each candidate that needs one and marks the
// candidate handled, in one transaction. It returns how many candidates were
// not queued, by reason. A candidate the full queue has no room for is not
// marked, so that a later resync delivers it again.
func (s *store) enqueue(candidates []candidate, at, now time.Time) (map[string]int, error) {
	skipped := map[string]int{}
	err := s.update(func(tx *bolt.Tx) error {
		queue, handled := tx.Bucket(bucketQueue), tx.Bucket(bucketHandled)
		queued := queue.Stats().KeyN
		changed := false
		for _, c := range candidates {
			if getTime(handled, []byte(c.key)).After(now) {
				continue
			}
			addr := []byte(c.addr.String())
			switch {
			case c.skip != "":
				skipped[c.skip]++
			case coolingDown(tx, addr, now):
				skipped[skipCooldown]++
			case queue.Get(addr) != nil:
				skipped[skipQueued]++
			case queued >= maxQueue:
				skipped[skipQueueFull]++
				continue
			default:
				entry := queueEntry{Key: c.key, Scenario: c.scenario, Manual: c.manual, ReceivedAt: at, EndsAt: c.endsAt}
				if err := putJSON(queue, addr, entry); err != nil {
					return err
				}
				queued++
			}
			if err := putHandled(tx, c, at); err != nil {
				return err
			}
			changed = true
		}
		if !changed {
			return errUnchanged
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return skipped, nil
}

// withdrawEnded removes the queued reports whose decision ended before its time,
// by what the LAPI said at the given time: someone lifted the ban, so it was
// probably a mistake. A report of a decision that ran its course stays. It
// returns how many were removed.
func (s *store) withdrawEnded(ended func(decisionKey string) bool, at time.Time) (int, error) {
	withdrawn := 0
	err := s.update(func(tx *bolt.Tx) error {
		queue := tx.Bucket(bucketQueue)
		var remove [][]byte
		err := queue.ForEach(func(key, value []byte) error {
			_, entry, err := decodeEntry(key, value)
			// A report queued after the LAPI answered is not covered by the answer.
			if err == nil && entry.ReceivedAt.Before(at) && entry.EndsAt.After(at.Add(durationSlack)) && ended(entry.Key) {
				remove = append(remove, key)
			}
			return nil
		})
		if err != nil {
			return err
		}
		if len(remove) == 0 {
			return errUnchanged
		}
		withdrawn = len(remove)
		return deleteKeys(queue, remove)
	})
	if err != nil {
		return 0, err
	}
	return withdrawn, nil
}

// reservation is the result of store.reserve.
type reservation struct {
	addr    netip.Addr // the report to send; invalid when there is none
	entry   queueEntry
	day     string         // the UTC day whose quota paid for the report
	pause   pause          // set when the quota is used up
	dueAt   time.Time      // when the next leased entry is due; zero = none
	skipped map[string]int // entries that were removed, by reason
}

// reserve picks the oldest report that is due, charges one unit of today's
// quota for it and leases it, in one transaction. refuse is asked about a
// report before it is picked; one it names a reason for is removed.
func (s *store) reserve(now time.Time, dailyLimit int, refuse func(netip.Addr, queueEntry) string) (reservation, error) {
	r := reservation{skipped: map[string]int{}}
	err := s.update(func(tx *bolt.Tx) error {
		queue := tx.Bucket(bucketQueue)
		var remove [][]byte
		drop := func(key []byte, reason string) {
			remove = append(remove, key)
			r.skipped[reason]++
		}
		cursor := queue.Cursor()
		for key, value := cursor.First(); key != nil; key, value = cursor.Next() {
			addr, entry, err := decodeEntry(key, value)
			if err != nil {
				drop(key, skipCorrupt)
				continue
			}
			if expired(entry, now) {
				drop(key, skipExpired)
				continue
			}
			// A lease longer than sendLease was stored under a wrong clock.
			if entry.NotBefore.After(now) && entry.NotBefore.Sub(now) <= sendLease {
				if r.dueAt.IsZero() || entry.NotBefore.Before(r.dueAt) {
					r.dueAt = entry.NotBefore
				}
				continue
			}
			if r.addr.IsValid() && !entry.ReceivedAt.Before(r.entry.ReceivedAt) {
				continue
			}
			if reason := refuse(addr, entry); reason != "" {
				drop(key, reason)
				continue
			}
			r.addr, r.entry = addr, entry
		}
		for _, key := range remove {
			if err := queue.Delete(key); err != nil {
				return err
			}
		}
		if !r.addr.IsValid() {
			if len(remove) == 0 {
				return errUnchanged
			}
			return nil
		}

		used := quotaUsed(tx, now)
		if used >= dailyLimit {
			r.addr = netip.Addr{}
			r.pause = pause{Reason: PauseQuotaExhausted, Until: nextUTCDay(now)}
			return putJSON(tx.Bucket(bucketMeta), keyPause, r.pause)
		}
		r.day = utcDay(now)
		if err := putJSON(tx.Bucket(bucketQuota), keyToday, quotaRecord{Day: r.day, Count: used + 1}); err != nil {
			return err
		}
		r.entry.NotBefore = now.Add(sendLease)
		return putJSON(queue, []byte(r.addr.String()), r.entry)
	})
	if err != nil {
		return reservation{}, err
	}
	return r, nil
}

// settlement is what the outcome of a send changes in the database.
type settlement struct {
	addr      netip.Addr
	at        time.Time
	remove    bool    // the report leaves the queue; otherwise it is due again at once
	cooldown  bool    // the address starts its cooldown
	accepted  bool    // the report was accepted
	refundDay string  // UTC day that gets its quota unit back; "" = none
	pause     pause   // zero = none
	lastError *string // nil keeps the recorded error, "" clears it
}

func (s *store) settle(c settlement) error {
	return s.update(func(tx *bolt.Tx) error {
		addr := []byte(c.addr.String())
		queue, meta := tx.Bucket(bucketQueue), tx.Bucket(bucketMeta)
		var entry queueEntry
		if c.remove {
			if err := queue.Delete(addr); err != nil {
				return err
			}
		} else if getJSON(queue, addr, &entry) {
			// The entry is gone when it was withdrawn in the meantime.
			entry.NotBefore = time.Time{}
			if err := putJSON(queue, addr, entry); err != nil {
				return err
			}
		}
		if c.cooldown {
			if err := putTime(tx.Bucket(bucketCooldown), addr, c.at.Add(cooldown)); err != nil {
				return err
			}
		}
		if used := quotaUsed(tx, c.at); c.refundDay == utcDay(c.at) && used > 0 {
			if err := putJSON(tx.Bucket(bucketQuota), keyToday, quotaRecord{Day: c.refundDay, Count: used - 1}); err != nil {
				return err
			}
		}
		if c.pause != (pause{}) {
			if err := putJSON(meta, keyPause, c.pause); err != nil {
				return err
			}
		}
		if c.accepted {
			if err := putTime(meta, keyLastSuccess, c.at); err != nil {
				return err
			}
		}
		if c.lastError == nil {
			return nil
		}
		return meta.Put(keyLastError, []byte(*c.lastError))
	})
}

func (s *store) queued(addr netip.Addr) (bool, error) {
	var queued bool
	err := s.db.View(func(tx *bolt.Tx) error {
		queued = tx.Bucket(bucketQueue).Get([]byte(addr.String())) != nil
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("read report database: %w", err)
	}
	return queued, nil
}

// withdraw removes the queued report about addr and reports whether there was
// one.
func (s *store) withdraw(addr netip.Addr) (bool, error) {
	var found bool
	err := s.update(func(tx *bolt.Tx) error {
		queue := tx.Bucket(bucketQueue)
		key := []byte(addr.String())
		if found = queue.Get(key) != nil; !found {
			return errUnchanged
		}
		return queue.Delete(key)
	})
	return found && err == nil, err
}

// prune forgets handled decisions and cooldowns that have ended, and drops
// queued reports that are too old. When more than maxHandled decisions remain,
// the ones that end first are forgotten too. It returns how many reports were
// dropped.
func (s *store) prune(now time.Time) (int, error) {
	expiredReports := 0
	err := s.update(func(tx *bolt.Tx) error {
		type record struct {
			key []byte
			end time.Time
		}
		var active []record
		var forget, ended, dropped [][]byte
		handled, cooldowns, queue := tx.Bucket(bucketHandled), tx.Bucket(bucketCooldown), tx.Bucket(bucketQueue)
		err := errors.Join(
			handled.ForEach(func(key, value []byte) error {
				if end := decodeTime(value); end.After(now) {
					active = append(active, record{key, end})
				} else {
					forget = append(forget, key)
				}
				return nil
			}),
			cooldowns.ForEach(func(key, _ []byte) error {
				if !coolingDown(tx, key, now) {
					ended = append(ended, key)
				}
				return nil
			}),
			queue.ForEach(func(key, value []byte) error {
				if _, entry, err := decodeEntry(key, value); err != nil || expired(entry, now) {
					dropped = append(dropped, key)
				}
				return nil
			}),
		)
		if err != nil {
			return err
		}
		if excess := len(active) - maxHandled; excess > 0 {
			slices.SortFunc(active, func(a, b record) int { return cmp.Compare(a.end.Unix(), b.end.Unix()) })
			for _, r := range active[:excess] {
				forget = append(forget, r.key)
			}
		}
		if len(forget)+len(ended)+len(dropped) == 0 {
			return errUnchanged
		}
		expiredReports = len(dropped)
		return errors.Join(deleteKeys(handled, forget), deleteKeys(cooldowns, ended), deleteKeys(queue, dropped))
	})
	if err != nil {
		return 0, err
	}
	return expiredReports, nil
}

func deleteKeys(b *bolt.Bucket, keys [][]byte) error {
	for _, key := range keys {
		if err := b.Delete(key); err != nil {
			return err
		}
	}
	return nil
}

func (s *store) status(now time.Time, dailyLimit int) (Status, error) {
	var status Status
	err := s.db.View(func(tx *bolt.Tx) error {
		status = readStatus(tx, now, dailyLimit)
		return nil
	})
	if err != nil {
		return Status{}, fmt.Errorf("read report database: %w", err)
	}
	return status, nil
}

// readStatus also reads a database that a crash left without its buckets.
func readStatus(tx *bolt.Tx, now time.Time, dailyLimit int) Status {
	status := Status{QuotaLimit: dailyLimit, QuotaUsed: quotaUsed(tx, now)}
	if queue := tx.Bucket(bucketQueue); queue != nil {
		status.Queued = queue.Stats().KeyN
	}
	meta := tx.Bucket(bucketMeta)
	if meta == nil {
		return status
	}
	status.LastSuccess = getTime(meta, keyLastSuccess)
	status.LastError = string(meta.Get(keyLastError))
	status.BaselineDone = meta.Get(keyBaseline) != nil
	var p pause
	if getJSON(meta, keyPause, &p) && p.active(now) {
		status.PausedUntil, status.PauseReason = p.Until.UTC(), p.Reason
	}
	return status
}

func decodeEntry(key, value []byte) (netip.Addr, queueEntry, error) {
	addr, err := netip.ParseAddr(string(key))
	if err != nil {
		return netip.Addr{}, queueEntry{}, fmt.Errorf("decode queued address: %w", err)
	}
	var entry queueEntry
	if err := json.Unmarshal(value, &entry); err != nil {
		return netip.Addr{}, queueEntry{}, fmt.Errorf("decode queued report: %w", err)
	}
	return addr, entry, nil
}

func expired(e queueEntry, now time.Time) bool { return now.Sub(e.ReceivedAt) > maxReportAge }

func putHandled(tx *bolt.Tx, c candidate, at time.Time) error {
	return putTime(tx.Bucket(bucketHandled), []byte(c.key), forgetAt(c, at))
}

// forgetAt returns until when a decision received at the given time is
// remembered as handled.
func forgetAt(c candidate, at time.Time) time.Time {
	return latest(c.endsAt, at.Add(minHandledTime)).Add(handledMargin)
}

// coolingDown reports whether the cooldown of an address is running. One that
// ends later than a cooldown lasts was stored under a wrong clock.
func coolingDown(tx *bolt.Tx, addr []byte, now time.Time) bool {
	end := getTime(tx.Bucket(bucketCooldown), addr)
	return end.After(now) && end.Sub(now) <= cooldown
}

// quotaUsed returns how much of the quota of now's UTC day is used.
func quotaUsed(tx *bolt.Tx, now time.Time) int {
	var q quotaRecord
	if bucket := tx.Bucket(bucketQuota); bucket == nil || !getJSON(bucket, keyToday, &q) || q.Day != utcDay(now) {
		return 0
	}
	return q.Count
}

func utcDay(t time.Time) string { return t.UTC().Format(time.DateOnly) }

func nextUTCDay(now time.Time) time.Time {
	year, month, day := now.UTC().Date()
	return time.Date(year, month, day+1, 0, 0, 0, 0, time.UTC)
}

// getJSON decodes the value of key into v and reports whether there was one.
func getJSON(b *bolt.Bucket, key []byte, v any) bool {
	return json.Unmarshal(b.Get(key), v) == nil
}

func putJSON(b *bolt.Bucket, key []byte, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode %s: %w", key, err)
	}
	return b.Put(key, data)
}

// getTime returns the time stored under key, or the zero time.
func getTime(b *bolt.Bucket, key []byte) time.Time { return decodeTime(b.Get(key)) }

func decodeTime(value []byte) time.Time {
	if len(value) != 8 {
		return time.Time{}
	}
	return time.Unix(int64(binary.BigEndian.Uint64(value)), 0).UTC()
}

func putTime(b *bolt.Bucket, key []byte, t time.Time) error {
	return b.Put(key, binary.BigEndian.AppendUint64(nil, uint64(t.Unix())))
}
