package firewall

// Evidence describes local placement and the last acknowledged membership.
// It does not imply a fresh controller read or a packet-level test.
func (m *managerImpl) Evidence(site, ip string, v6 bool) string {
	v4mgr, v6mgr := m.siteShardMgrs(site)
	sm := v4mgr
	if v6 {
		sm = v6mgr
	}
	if sm == nil {
		return "disabled"
	}
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	idx, ok := sm.fam.ipOwner[ip]
	if !ok {
		return "absent"
	}
	s := sm.findShardByIndexLocked(sm.fam, idx)
	if s == nil {
		return "absent"
	}
	if s.isRefused(ip, sm.now()) {
		return "refused"
	}
	if s.State != ShardStateActive || s.ID == "" || s.activationPending {
		return "pending"
	}
	s.IPs.mu.RLock()
	defer s.IPs.mu.RUnlock()
	if _, ok := s.IPs.lastFlushed[ip]; !ok {
		return "pending"
	}
	return "acknowledged"
}
