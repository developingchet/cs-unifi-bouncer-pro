package config

import "fmt"

// maxShardLimit is the most entries a UniFi address list holds.
const maxShardLimit = 10000

// validateShardLimits checks the per-family shard limits.
func (c *Config) validateShardLimits() error {
	for _, setting := range []struct {
		name  string
		value int
	}{
		{"SHARD_LIMIT_V4", c.ShardLimitV4},
		{"SHARD_LIMIT_V6", c.ShardLimitV6},
	} {
		if setting.value < 0 || setting.value > maxShardLimit {
			return fmt.Errorf("%s must be between 1 and %d, or 0 to use SHARD_LIMIT (got %d)", setting.name, maxShardLimit, setting.value)
		}
	}
	return nil
}

// ShardCapacities returns the most IPs one IPv4 and one IPv6 shard hold: the
// family's SHARD_LIMIT_V4 or _V6, capped at SHARD_LIMIT, or SHARD_LIMIT when it
// is unset. A zero SHARD_LIMIT stands for defaultLimit.
func (c *Config) ShardCapacities(defaultLimit int) (v4, v6 int) {
	limit := c.ShardLimit
	if limit == 0 {
		limit = defaultLimit
	}
	return capped(c.ShardLimitV4, limit), capped(c.ShardLimitV6, limit)
}

// capped returns value, or limit when value is zero or above it.
func capped(value, limit int) int {
	if value == 0 || value > limit {
		return limit
	}
	return value
}
