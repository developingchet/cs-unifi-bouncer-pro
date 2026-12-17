package storage

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/rs/zerolog"
	"github.com/vmihailenco/msgpack/v5"
	bolt "go.etcd.io/bbolt"
	berrors "go.etcd.io/bbolt/errors"
)

const (
	bucketBans     = "bans"
	bucketGroups   = "groups"
	bucketPolicies = "policies"
	bucketEvents   = "events"

	defaultMaxEvents = 10000
)

type bboltStore struct {
	db        *bolt.DB
	log       zerolog.Logger
	maxEvents int // ring-buffer cap for the events bucket; 0 = defaultMaxEvents
}

// NewBboltStore opens (or creates) a bbolt database at dataDir/bouncer.db.
// maxEvents controls the event audit-trail ring-buffer size (0 = default 10000).
func NewBboltStore(dataDir string, log zerolog.Logger, maxEvents int) (Store, error) {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	path := filepath.Join(dataDir, "bouncer.db")
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open bbolt at %s (stop the running bouncer before offline commands): %w", path, err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		for _, name := range []string{bucketBans, bucketGroups, bucketPolicies, bucketEvents, "checkpoints"} {
			if _, err := tx.CreateBucketIfNotExists([]byte(name)); err != nil {
				return fmt.Errorf("create bucket %s: %w", name, err)
			}
		}
		return nil
	}); err != nil {
		_ = db.Close()
		return nil, err
	}
	if maxEvents <= 0 {
		maxEvents = defaultMaxEvents
	}
	return &bboltStore{db: db, log: log, maxEvents: maxEvents}, nil
}

// ErrDatabaseLocked is returned by a read-only open while another process,
// normally the running bouncer, holds the database lock.
var ErrDatabaseLocked = errors.New("database is locked by another process")

// NewBboltStoreReadOnly opens an existing bbolt database in read-only mode.
// It does not create the file or buckets. While the daemon holds its exclusive
// lock the open fails with ErrDatabaseLocked.
func NewBboltStoreReadOnly(dataDir string) (Store, error) {
	return OpenBboltFileReadOnlyTimeout(filepath.Join(dataDir, "bouncer.db"), 3*time.Second)
}

// NewBboltStoreReadOnlyTimeout opens an existing bbolt database in read-only
// mode, failing with ErrDatabaseLocked if the file lock is not acquired within
// timeout.
func NewBboltStoreReadOnlyTimeout(dataDir string, timeout time.Duration) (Store, error) {
	return OpenBboltFileReadOnlyTimeout(filepath.Join(dataDir, "bouncer.db"), timeout)
}

// OpenBboltFileReadOnly opens the bbolt database file at path read-only.
func OpenBboltFileReadOnly(path string) (Store, error) {
	return OpenBboltFileReadOnlyTimeout(path, 3*time.Second)
}

// OpenBboltFileReadOnlyTimeout opens the bbolt database file at path read-only
// with a caller-specified lock timeout.
func OpenBboltFileReadOnlyTimeout(path string, timeout time.Duration) (Store, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{
		ReadOnly: true,
		Timeout:  timeout,
	})
	if errors.Is(err, berrors.ErrTimeout) {
		return nil, fmt.Errorf("open bbolt (read-only) at %s: %w", path, ErrDatabaseLocked)
	}
	if err != nil {
		return nil, fmt.Errorf("open bbolt (read-only) at %s: %w", path, err)
	}
	return &bboltStore{db: db, log: zerolog.Nop()}, nil
}

// ---- Ban operations --------------------------------------------------------

func (s *bboltStore) BanExists(ip string) (bool, error) {
	var exists bool
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketBans))
		exists = b.Get([]byte(ip)) != nil
		return nil
	})
	return exists, err
}

func (s *bboltStore) BanGet(ip string) (*BanEntry, error) {
	var entry *BanEntry
	err := s.db.View(func(tx *bolt.Tx) error {
		value := tx.Bucket([]byte(bucketBans)).Get([]byte(ip))
		if value == nil {
			return nil
		}
		var decoded BanEntry
		if err := msgpack.Unmarshal(value, &decoded); err != nil {
			return fmt.Errorf("decode ban for %s: %w", ip, err)
		}
		entry = &decoded
		return nil
	})
	return entry, err
}

func (s *bboltStore) readBans(keys []string) (map[string]BanEntry, error) {
	entries := make(map[string]BanEntry, len(keys))
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketBans))
		if b == nil {
			return nil
		}
		for _, ip := range keys {
			if _, seen := entries[ip]; seen {
				continue
			}
			value := b.Get([]byte(ip))
			if value == nil {
				continue
			}
			var entry BanEntry
			if err := msgpack.Unmarshal(value, &entry); err != nil {
				return fmt.Errorf("decode ban for %s: %w", ip, err)
			}
			entries[ip] = entry
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

func (s *bboltStore) BanPut(ip string, entry BanEntry) error {
	data, err := msgpack.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal BanEntry: %w", err)
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(bucketBans)).Put([]byte(ip), data)
	})
}

func (s *bboltStore) BanPutMany(entries map[string]BanEntry) error {
	return s.BanUpdate(entries, nil)
}

func (s *bboltStore) BanUpdate(entries map[string]BanEntry, deletes []string) error {
	if len(entries) == 0 && len(deletes) == 0 {
		return nil
	}
	type record struct{ key, value []byte }
	encoded := make([]record, 0, len(entries))
	for ip, entry := range entries {
		data, err := msgpack.Marshal(entry)
		if err != nil {
			return fmt.Errorf("marshal BanEntry for %s: %w", ip, err)
		}
		encoded = append(encoded, record{[]byte(ip), data})
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte(bucketBans))
		for _, ip := range deletes {
			if err := bucket.Delete([]byte(ip)); err != nil {
				return err
			}
		}
		for _, rec := range encoded {
			if err := bucket.Put(rec.key, rec.value); err != nil {
				return fmt.Errorf("put ban %s: %w", rec.key, err)
			}
		}
		return nil
	})
}

func (s *bboltStore) BanDelete(ip string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(bucketBans)).Delete([]byte(ip))
	})
}

func (s *bboltStore) BanList() (map[string]BanEntry, error) {
	result := make(map[string]BanEntry)
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(bucketBans)).ForEach(func(k, v []byte) error {
			var entry BanEntry
			if err := msgpack.Unmarshal(v, &entry); err != nil {
				return fmt.Errorf("unmarshal BanEntry for %s: %w", k, err)
			}
			result[string(k)] = entry
			return nil
		})
	})
	return result, err
}

// BanCount returns the number of stored bans without decoding them.
func (s *bboltStore) BanCount() (int, error) {
	var n int
	err := s.db.View(func(tx *bolt.Tx) error {
		n = tx.Bucket([]byte(bucketBans)).Stats().KeyN
		return nil
	})
	return n, err
}

// BanKeys returns the address of every stored ban without decoding them.
func (s *bboltStore) BanKeys() (map[string]struct{}, error) {
	keys := make(map[string]struct{})
	err := s.db.View(func(tx *bolt.Tx) error {
		cursor := tx.Bucket([]byte(bucketBans)).Cursor()
		for k, _ := cursor.First(); k != nil; k, _ = cursor.Next() {
			keys[string(k)] = struct{}{}
		}
		return nil
	})
	return keys, err
}

// ---- Group cache -----------------------------------------------------------

func (s *bboltStore) GetGroup(name string) (*GroupRecord, error) {
	var rec GroupRecord
	var found bool
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket([]byte(bucketGroups)).Get([]byte(name))
		if v == nil {
			return nil
		}
		found = true
		return msgpack.Unmarshal(v, &rec)
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	return &rec, nil
}

func (s *bboltStore) SetGroup(name string, rec GroupRecord) error {
	rec.UpdatedAt = time.Now().UTC()
	data, err := msgpack.Marshal(rec)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(bucketGroups)).Put([]byte(name), data)
	})
}

func (s *bboltStore) DeleteGroup(name string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(bucketGroups)).Delete([]byte(name))
	})
}

func (s *bboltStore) ListGroups() (map[string]GroupRecord, error) {
	result := make(map[string]GroupRecord)
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(bucketGroups)).ForEach(func(k, v []byte) error {
			var rec GroupRecord
			if err := msgpack.Unmarshal(v, &rec); err != nil {
				return err
			}
			result[string(k)] = rec
			return nil
		})
	})
	return result, err
}

// ---- Policy cache ----------------------------------------------------------

func (s *bboltStore) GetPolicy(name string) (*PolicyRecord, error) {
	var rec PolicyRecord
	var found bool
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket([]byte(bucketPolicies)).Get([]byte(name))
		if v == nil {
			return nil
		}
		found = true
		return msgpack.Unmarshal(v, &rec)
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	return &rec, nil
}

func (s *bboltStore) SetPolicy(name string, rec PolicyRecord) error {
	data, err := msgpack.Marshal(rec)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(bucketPolicies)).Put([]byte(name), data)
	})
}

func (s *bboltStore) DeletePolicy(name string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(bucketPolicies)).Delete([]byte(name))
	})
}

func (s *bboltStore) ListPolicies() (map[string]PolicyRecord, error) {
	result := make(map[string]PolicyRecord)
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(bucketPolicies)).ForEach(func(k, v []byte) error {
			var rec PolicyRecord
			if err := msgpack.Unmarshal(v, &rec); err != nil {
				return err
			}
			result[string(k)] = rec
			return nil
		})
	})
	return result, err
}

// ---- Event history (audit trail) -------------------------------------------

// encodeSeq converts a uint64 sequence to a big-endian 8-byte key.
// bbolt stores keys in byte-sorted order, so this gives chronological iteration.
func encodeSeq(seq uint64) []byte {
	key := make([]byte, 8)
	binary.BigEndian.PutUint64(key, seq)
	return key
}

// RecordEvent appends an audit event to the events ring buffer.
// Oldest entries are pruned when the count exceeds s.maxEvents.
func (s *bboltStore) RecordEvent(e EventEntry) error {
	return s.RecordEvents([]EventEntry{e})
}

// RecordEvents appends events in order in one transaction, pruning the
// oldest entries once, after the last append.
func (s *bboltStore) RecordEvents(events []EventEntry) error {
	if len(events) == 0 {
		return nil
	}
	encoded := make([][]byte, len(events))
	for i, e := range events {
		data, err := msgpack.Marshal(e)
		if err != nil {
			return fmt.Errorf("marshal EventEntry: %w", err)
		}
		encoded[i] = data
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketEvents))
		var seq uint64
		for _, data := range encoded {
			var err error
			if seq, err = b.NextSequence(); err != nil {
				return err
			}
			if err := b.Put(encodeSeq(seq), data); err != nil {
				return err
			}
		}
		return s.pruneEvents(b, seq)
	})
}

// pruneEvents deletes the entries more than maxEvents older than seq, the
// newest key. Sequence keys are ordered, so only entries older than the cap
// need inspection. cursor.Delete keeps the cursor in step; bucket deletes
// during a walk skip keys.
func (s *bboltStore) pruneEvents(b *bolt.Bucket, seq uint64) error {
	if seq <= uint64(s.maxEvents) {
		return nil
	}
	cutoff := encodeSeq(seq - uint64(s.maxEvents))
	cursor := b.Cursor()
	for key, _ := cursor.First(); key != nil && bytes.Compare(key, cutoff) <= 0; key, _ = cursor.First() {
		if err := cursor.Delete(); err != nil {
			return err
		}
	}
	return nil
}

// ListEvents returns up to limit events newest-first (limit=0 = all).
func (s *bboltStore) ListEvents(limit int) ([]EventEntry, error) {
	var events []EventEntry
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketEvents))
		c := b.Cursor()
		for k, v := c.Last(); k != nil; k, v = c.Prev() {
			var e EventEntry
			if err := msgpack.Unmarshal(v, &e); err != nil {
				continue
			}
			events = append(events, e)
			if limit > 0 && len(events) >= limit {
				break
			}
		}
		return nil
	})
	return events, err
}

// ListEventsForIP returns up to limit events for a specific IP, newest-first (limit=0 = all).
func (s *bboltStore) ListEventsForIP(ip string, limit int) ([]EventEntry, error) {
	var events []EventEntry
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketEvents))
		c := b.Cursor()
		for k, v := c.Last(); k != nil; k, v = c.Prev() {
			var e EventEntry
			if err := msgpack.Unmarshal(v, &e); err != nil {
				continue
			}
			if e.IP == ip {
				events = append(events, e)
				if limit > 0 && len(events) >= limit {
					break
				}
			}
		}
		return nil
	})
	return events, err
}

// ---- Utility ---------------------------------------------------------------

func (s *bboltStore) SizeBytes() (int64, error) {
	info, err := os.Stat(s.db.Path())
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

func (s *bboltStore) Close() error {
	return s.db.Close()
}

// WriteSnapshot writes a consistent copy of the database file to w, taken in
// one read transaction, so it can be opened while this process holds the lock.
func (s *bboltStore) WriteSnapshot(w io.Writer) (int64, error) {
	var n int64
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		n, err = tx.WriteTo(w)
		return err
	})
	return n, err
}

func (s *bboltStore) Checkpoints() (map[string]Checkpoint, error) {
	out := map[string]Checkpoint{}
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("checkpoints"))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var c Checkpoint
			if err := msgpack.Unmarshal(v, &c); err != nil {
				return fmt.Errorf("decode checkpoint: %w", err)
			}
			out[string(k)] = c
			return nil
		})
	})
	return out, err
}
func (s *bboltStore) SaveCheckpoint(key string, c Checkpoint) error {
	data, err := msgpack.Marshal(c)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte("checkpoints")).Put([]byte(key), data) })
}

// VisitBans streams one record at a time. The visitor must never write to
// this store while the read transaction is open.
func (s *bboltStore) VisitBans(visit func(string, BanEntry)) error {
	return s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucketBans))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var e BanEntry
			if err := msgpack.Unmarshal(v, &e); err != nil {
				return fmt.Errorf("read ban %s: %w", k, err)
			}
			visit(string(k), e)
			return nil
		})
	})
}

// StatusCounts avoids materializing the claim maps, group members and
// policy records in a live summary.
func (s *bboltStore) StatusCounts(now time.Time) (counts Counts, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		if b := tx.Bucket([]byte(bucketPolicies)); b != nil {
			counts.Policies = b.Stats().KeyN
		}
		if b := tx.Bucket([]byte(bucketGroups)); b != nil {
			err := b.ForEach(func(_, v []byte) error {
				var rec struct{ UpdatedAt time.Time }
				if e := msgpack.Unmarshal(v, &rec); e != nil {
					return e
				}
				counts.Groups++
				if rec.UpdatedAt.After(counts.LastGroupUpdate) {
					counts.LastGroupUpdate = rec.UpdatedAt
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		b := tx.Bucket([]byte(bucketBans))
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			var e struct {
				ExpiresAt time.Time
				Pending   bool
			}
			if err := msgpack.Unmarshal(v, &e); err != nil {
				return err
			}
			if !e.ExpiresAt.IsZero() && !e.ExpiresAt.After(now) {
				counts.Expired++
			} else {
				counts.Active++
			}
			if e.Pending {
				counts.Pending++
			}
			return nil
		})
	})
	return counts, err
}
