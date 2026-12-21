package banstate

import (
	"maps"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
)

// decisionEndTolerance is how much earlier than its recorded end a decision
// may be reported as ended and still count as having run out. Both times are
// worked out from the remaining duration in a LAPI response, so they differ
// by its rounding and by the time the response took to arrive.
const decisionEndTolerance = time.Minute

// Outlives reports whether source's claim on entry stays although CrowdSec
// ended its decision at endedAt: the claim was recorded as outliving the
// decision, and the decision was not ended before its time.
func Outlives(entry storage.BanEntry, source string, endedAt time.Time) bool {
	return RanOut(entry.DecisionEnds[source], endedAt)
}

// RanOut reports whether a decision recorded to end at decisionEnd and
// reported as ended at endedAt has run out, rather than been ended before its
// time. It reports false when either time is not known.
func RanOut(decisionEnd, endedAt time.Time) bool {
	return !decisionEnd.IsZero() && !endedAt.IsZero() && !endedAt.Before(decisionEnd.Add(-decisionEndTolerance))
}

// withDecisionEnd returns a copy of ends with the decision end of claim c
// set, or removed when c does not outlive its decision.
func withDecisionEnd(ends map[string]time.Time, c Claim) map[string]time.Time {
	if len(ends) == 0 && c.DecisionEnd.IsZero() {
		return nil
	}
	out := make(map[string]time.Time, len(ends)+1)
	maps.Copy(out, ends)
	if c.DecisionEnd.IsZero() {
		delete(out, c.Source)
	} else {
		out[c.Source] = c.DecisionEnd.UTC()
	}
	return out
}

// decisionEndsFor returns a copy of entry's decision ends without those of
// claims entry no longer holds.
func decisionEndsFor(entry storage.BanEntry) map[string]time.Time {
	var out map[string]time.Time
	for source, end := range entry.DecisionEnds {
		if _, held := entry.Claims[source]; !held {
			continue
		}
		if out == nil {
			out = make(map[string]time.Time, len(entry.DecisionEnds))
		}
		out[source] = end
	}
	return out
}
