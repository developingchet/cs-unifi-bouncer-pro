package abuseipdb

import (
	"time"

	bolt "go.etcd.io/bbolt"
)

// Reasons for a pause of all sending, as they appear in Status and in the
// calls of Config.OnPause.
const (
	PauseQuotaExhausted = "quota_exhausted" // Config.DailyLimit is used up
	PauseRateLimited    = "rate_limited"    // AbuseIPDB asked to wait
	PauseKeyRejected    = "key_rejected"
	PauseAPIUnavailable = "api_unavailable"
)

// Status describes the state of reporting.
type Status struct {
	DryRun       bool      `json:"dry_run"`
	QuotaLimit   int       `json:"quota_limit"`
	QuotaUsed    int       `json:"quota_used"` // in the current UTC day
	Queued       int       `json:"queued"`
	LastSuccess  time.Time `json:"last_success,omitzero"`
	PausedUntil  time.Time `json:"paused_until,omitzero"`
	PauseReason  string    `json:"pause_reason,omitempty"`
	LastError    string    `json:"last_error,omitempty"` // empty once AbuseIPDB took a report
	BaselineDone bool      `json:"baseline_done"`
}

// ReadStatus reads the status from the database of a daemon that is not
// running. The error wraps ErrLocked while a running one holds the file, and
// fs.ErrNotExist when there is no database.
func ReadStatus(path string, dailyLimit int) (Status, error) {
	db, err := openDB(path, &bolt.Options{ReadOnly: true, Timeout: readOnlyTimeout})
	if err != nil {
		return Status{}, err
	}
	defer db.Close()
	return (&store{db: db}).status(time.Now(), dailyLimit)
}
