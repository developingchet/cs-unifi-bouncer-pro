package storage

import (
	"time"
)

// BanEntry holds metadata about a tracked ban.
type BanEntry struct {
	RecordedAt time.Time
	ExpiresAt  time.Time // zero = never expires
	IPv6       bool
	Claims     map[string]time.Time
	Pending    bool
	// DecisionEnds holds, for each claim that is meant to outlive its
	// CrowdSec decision, when that decision ends. Other claims have none.
	DecisionEnds map[string]time.Time `msgpack:",omitempty"`
}

// EventEntry records a single ban/unban audit event.
type EventEntry struct {
	Action     string // "ban" | "unban" | "expire"
	Origin     string // e.g. "CAPI", "crowdsec", "manual", "expired"
	Scenario   string
	IP         string
	RecordedAt time.Time
}

// GroupRecord is the write-through cache of a UniFi firewall group shard.
type GroupRecord struct {
	UnifiID   string
	Site      string
	Index     int
	Members   []string
	IPv6      bool
	UpdatedAt time.Time
}

// PolicyRecord tracks managed firewall rules and zone policies.
type PolicyRecord struct {
	UnifiID string
	Site    string
	Mode    string // "legacy" or "zone"
}

// Checkpoint records a durable import or write boundary. Keys never contain URLs.
type Checkpoint struct {
	At          time.Time `json:"at"`
	Size        int       `json:"size,omitempty"`
	Failures    int       `json:"failures,omitempty"`
	FailedSince time.Time `json:"failed_since,omitzero"`
}

const StartupKey = "startup"

// Store is the persistence interface for the bouncer.
type Store interface {
	Checkpoints() (map[string]Checkpoint, error)
	SaveCheckpoint(string, Checkpoint) error
	BanUpdate(map[string]BanEntry, []string) error
	// Ban operations
	BanExists(ip string) (bool, error)
	BanGet(ip string) (*BanEntry, error)
	BanPut(ip string, entry BanEntry) error
	// BanPutMany writes every entry in one transaction.
	BanPutMany(entries map[string]BanEntry) error
	BanDelete(ip string) error
	BanList() (map[string]BanEntry, error)
	// BanCount and BanKeys read the ban bucket without decoding its entries.
	BanCount() (int, error)
	BanKeys() (map[string]struct{}, error)

	// Group cache
	GetGroup(name string) (*GroupRecord, error)
	SetGroup(name string, rec GroupRecord) error
	DeleteGroup(name string) error
	ListGroups() (map[string]GroupRecord, error)

	// Policy cache
	GetPolicy(name string) (*PolicyRecord, error)
	SetPolicy(name string, rec PolicyRecord) error
	DeletePolicy(name string) error
	ListPolicies() (map[string]PolicyRecord, error)

	// Event history (audit trail)
	RecordEvent(e EventEntry) error
	// RecordEvents appends events in order in one transaction.
	RecordEvents(events []EventEntry) error
	ListEvents(limit int) ([]EventEntry, error)
	ListEventsForIP(ip string, limit int) ([]EventEntry, error)

	// Utility
	SizeBytes() (int64, error)
	Close() error
}

type Counts struct {
	Active, Expired, Pending, Groups, Policies int
	LastGroupUpdate                            time.Time
}

// WalkBans prefers a streaming read for stores that support it.
func WalkBans(s Store, visit func(string, BanEntry)) error {
	if db, ok := s.(interface {
		VisitBans(func(string, BanEntry)) error
	}); ok {
		return db.VisitBans(visit)
	}
	bans, err := s.BanList()
	if err != nil {
		return err
	}
	for k, e := range bans {
		visit(k, e)
	}
	return nil
}

// ReadBans returns only existing keys. A bbolt store serves the entire bounded
// batch in one snapshot. The returned map can be reused for pending writes.
func ReadBans(s Store, keys []string) (map[string]BanEntry, error) {
	if db, ok := s.(interface {
		readBans([]string) (map[string]BanEntry, error)
	}); ok {
		return db.readBans(keys)
	}
	entries := make(map[string]BanEntry, len(keys))
	for _, ip := range keys {
		entry, err := s.BanGet(ip)
		if err != nil {
			return nil, err
		}
		if entry != nil {
			entries[ip] = *entry
		}
	}
	return entries, nil
}
