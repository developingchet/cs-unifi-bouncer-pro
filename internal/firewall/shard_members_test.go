package firewall

import "github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"

// shardMembers returns the members of every shard of sm, in shard order.
func shardMembers(sm *ShardManager) []string {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	var members []string
	for _, s := range sm.fam.Shards {
		members = append(members, s.IPs.Members()...)
	}
	return members
}

// groupRecord returns the group record stored under key, or nil if there is none.
func groupRecord(store storage.Store, key string) (*storage.GroupRecord, error) {
	groups, err := store.ListGroups()
	if err != nil {
		return nil, err
	}
	rec, ok := groups[key]
	if !ok {
		return nil, nil
	}
	return &rec, nil
}
