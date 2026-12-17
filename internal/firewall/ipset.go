package firewall

import "sync"

// IPSet is a goroutine-safe set of IP/CIDR strings for a single shard.
// It tracks whether the set has changed since the last successful sync.
type IPSet struct {
	mu          sync.RWMutex
	members     map[string]struct{}
	dirty       bool
	lastFlushed map[string]struct{} // snapshot of members at the last successful PUT
}

// NewIPSet creates an empty IPSet.
func NewIPSet() *IPSet {
	return &IPSet{members: make(map[string]struct{})}
}

// Add adds ip to the set and marks it dirty. Returns true if ip was not already present.
func (s *IPSet) Add(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.members[ip]; exists {
		return false
	}
	s.members[ip] = struct{}{}
	s.dirty = true
	return true
}

// Remove removes ip from the set and marks it dirty. Returns true if ip was present.
func (s *IPSet) Remove(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.members[ip]; !exists {
		return false
	}
	delete(s.members, ip)
	s.dirty = true
	return true
}

// Contains returns true if ip is in the set. Does not affect the dirty flag.
func (s *IPSet) Contains(ip string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.members[ip]
	return ok
}

// Len returns the current number of members.
func (s *IPSet) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.members)
}

// Capacity returns how many more IPs can fit given the shard limit.
func (s *IPSet) Capacity(shardLimit int) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := shardLimit - len(s.members)
	if c < 0 {
		return 0
	}
	return c
}

// Members returns a copy of all members regardless of dirty state.
// Use this for reconciliation/diffing. Does not affect the dirty flag.
func (s *IPSet) Members() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.members))
	for ip := range s.members {
		out = append(out, ip)
	}
	return out
}

// Replace replaces the entire set with ips and marks dirty.
// Used to load existing TML content as baseline.
func (s *IPSet) Replace(ips []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.members = make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		s.members[ip] = struct{}{}
	}
	s.dirty = true
}

// IsDirty returns whether the set has changed since it was last marked clean.
func (s *IPSet) IsDirty() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dirty
}

// PeekDirty returns the current members if dirty, or nil if clean.
// Does NOT clear the dirty flag — use CommitFlushed after a successful write.
func (s *IPSet) PeekDirty() ([]string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.dirty {
		return nil, false
	}
	out := make([]string, 0, len(s.members))
	for ip := range s.members {
		out = append(out, ip)
	}
	return out, true
}

// MarkClean clears the dirty flag for state that already matches the controller.
func (s *IPSet) MarkClean() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dirty = false
}

// MarkStale forces the next sync to write the full member set, for when the
// controller's copy was changed out of band and no longer matches the last write.
func (s *IPSet) MarkStale() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dirty = true
	s.lastFlushed = nil
}

// HasChangedFromFlushed returns true if the current member set differs from the
// last successfully flushed snapshot. Returns true when no flush has occurred yet.
func (s *IPSet) HasChangedFromFlushed() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lastFlushed == nil || !sameMembers(s.members, s.lastFlushed)
}

// SkipUnchanged atomically clears dirty only when the current members match the
// last successful API write. A concurrent Add or Remove must remain dirty.
func (s *IPSet) SkipUnchanged() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastFlushed == nil || !sameMembers(s.members, s.lastFlushed) {
		return false
	}
	s.dirty = false
	return true
}

// CommitFlushed records exactly the members sent in a successful API write.
// Changes made while that write was in flight remain dirty for the next flush.
func (s *IPSet) CommitFlushed(sent []string) {
	s.CommitFlushedExcept(sent, nil)
}

// CommitFlushedExcept is CommitFlushed for a write that left out members the
// controller refused. Those stay in the set but are never sent, so they count
// as accounted for: without that, the set would differ from the flushed
// snapshot forever and the whole shard would be written again on every sync.
func (s *IPSet) CommitFlushedExcept(sent, refused []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastFlushed = make(map[string]struct{}, len(sent)+len(refused))
	for _, ip := range sent {
		s.lastFlushed[ip] = struct{}{}
	}
	for _, ip := range refused {
		s.lastFlushed[ip] = struct{}{}
	}
	s.dirty = !sameMembers(s.members, s.lastFlushed)
}

func sameMembers(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for ip := range a {
		if _, ok := b[ip]; !ok {
			return false
		}
	}
	return true
}

func (s *IPSet) pendingAdds() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.dirty {
		return 0
	}
	n := 0
	for ip := range s.members {
		if _, ok := s.lastFlushed[ip]; !ok {
			n++
		}
	}
	return n
}
