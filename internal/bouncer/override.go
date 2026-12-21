package bouncer

import (
	"maps"
	"sync"
	"time"
)

// shortOverrides remembers the decisions whose BLOCK_SCENARIO_DURATION_MAP
// override ends the ban before CrowdSec ends the decision. Once such a ban has
// run out, the decision is still active and unclaimed, which is also how a
// decision the stream skipped looks to the resync; the record tells them
// apart. It lives in memory: the first stream response after a start claims
// every active decision again.
type shortOverrides struct {
	mu   sync.Mutex
	bans map[string]shortOverride // by claim source
}

type shortOverride struct {
	banEnd, decisionEnd time.Time
}

// note records that source's ban ends at banEnd and its decision at
// decisionEnd.
func (s *shortOverrides) note(source string, banEnd, decisionEnd time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bans == nil {
		s.bans = make(map[string]shortOverride)
	}
	s.bans[source] = shortOverride{banEnd: banEnd, decisionEnd: decisionEnd}
}

// ranOut reports whether source's ban has served its override by now.
func (s *shortOverrides) ranOut(source string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	ban, ok := s.bans[source]
	return ok && !now.Before(ban.banEnd)
}

// forgetEnded drops the decisions that ended over a minute ago, which the LAPI
// no longer lists. Their recorded ends are rounded, so one may still be listed
// right after its own.
func (s *shortOverrides) forgetEnded(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	maps.DeleteFunc(s.bans, func(_ string, ban shortOverride) bool {
		return ban.decisionEnd.Before(now.Add(-time.Minute))
	})
}
