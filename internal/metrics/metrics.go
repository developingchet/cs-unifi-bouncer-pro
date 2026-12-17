package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

const namespace = "crowdsec_unifi"

var (
	// DecisionsProcessed counts decisions that passed the full filter pipeline.
	DecisionsProcessed = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "decisions_processed_total",
		Help:      "Decisions that passed the full filter pipeline.",
	}, []string{"action", "source"})

	// DecisionsFiltered counts decisions rejected per filter stage.
	DecisionsFiltered = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "decisions_filtered_total",
		Help:      "Decisions rejected per filter stage.",
	}, []string{"stage", "reason"})

	// ZoneBlockPolicies counts the zone block policies the bouncer keeps on the
	// controller, by direction: inbound (ZONE_PAIRS) or egress (EGRESS_ZONE_PAIRS).
	ZoneBlockPolicies = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "zone_block_policies",
		Help:      "Zone block policies the bouncer keeps on the controller, by direction (inbound or egress) and site.",
	}, []string{"direction", "site"})

	// APICalls counts raw UniFi API calls. site is empty for calls that
	// belong to no site, such as a ping or the site list.
	APICalls = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "api_calls_total",
		Help:      "Raw UniFi API call counts, by endpoint, status class and site.",
	}, []string{"endpoint", "status", "site"})

	// APIDuration records UniFi API latency, by endpoint and site.
	APIDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace,
		Name:      "api_duration_seconds",
		Help:      "UniFi API call latency in seconds, by endpoint and site.",
		Buckets:   []float64{0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0},
	}, []string{"endpoint", "site"})

	// AuthErrors counts re-auth calls that failed.
	AuthErrors = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "auth_errors_total",
		Help:      "Re-auth calls that failed.",
	})

	// ReauthTotal counts successful re-auth events.
	ReauthTotal = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "reauth_total",
		Help:      "Successful re-auth events.",
	})

	// ActiveBans is a gauge for current banned IPs per site and family.
	ActiveBans = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "active_bans",
		Help:      "Bans the bouncer tracks per site, whether or not they are on the controller yet; see unsynced_ips.",
	}, []string{"family", "site"})

	// FirewallGroupSize tracks IPs per group shard in UniFi.
	FirewallGroupSize = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "firewall_group_size",
		Help:      "IPs per firewall group shard in UniFi.",
	}, []string{"family", "shard", "site"})

	// DBSizeBytes tracks bbolt on-disk file size.
	DBSizeBytes = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "db_size_bytes",
		Help:      "bbolt on-disk file size in bytes.",
	})

	// ReconcileDuration records full reconcile duration.
	ReconcileDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace,
		Name:      "reconcile_duration_seconds",
		Help:      "Full reconcile duration in seconds.",
		Buckets:   []float64{0.1, 0.5, 1.0, 5.0, 15.0, 60.0, 300.0},
	}, []string{"trigger"})

	// ReconcileDelta tracks IPs changed in last reconcile.
	ReconcileDelta = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "reconcile_delta",
		Help:      "IPs changed in last reconcile.",
	}, []string{"direction", "site"})

	// ShardIPCount tracks current IP count per shard.
	ShardIPCount = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "shard_ip_count",
		Help:      "IPs written to each firewall shard at its last successful sync.",
	}, []string{"family", "shard", "site"})

	// UnsyncedIPs counts bans held in shards that do not exist on the
	// controller yet, so they are not enforced.
	UnsyncedIPs = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "unsynced_ips",
		Help:      "Bans not enforced yet: the shard or its block policy/rule is missing on the controller, or the controller refused the entry.",
	}, []string{"family", "site"})

	// ShardCreateFailures counts failed attempts to create a shard object.
	ShardCreateFailures = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "shard_create_failures_total",
		Help:      "Failed attempts to create a shard object on the controller.",
	}, []string{"family", "site"})

	// ShardSyncTotal counts shard sync attempts.
	ShardSyncTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "shard_sync_total",
		Help:      "Shard sync attempts by family, shard, site, and result.",
	}, []string{"family", "shard", "site", "result"})

	// ShardSyncDuration records shard sync latency.
	ShardSyncDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: namespace,
		Name:      "shard_sync_duration_seconds",
		Help:      "Shard sync duration in seconds.",
		Buckets:   []float64{0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0},
	}, []string{"family", "shard", "site"})

	// DirtyShards counts shards pending sync.
	DirtyShards = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "dirty_shards",
		Help:      "Number of shards pending sync at last tick.",
	})

	// LastSyncTimestamp records the Unix timestamp of the last completed SyncDirty call.
	// Use this to alert when no sync has occurred for an extended period (e.g. > 5 minutes).
	LastSyncTimestamp = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "last_sync_timestamp_seconds",
		Help:      "Unix timestamp of the last completed firewall sync (SyncDirty).",
	})

	// ShardOccupancy tracks the fraction of shard capacity used (0.0–1.0).
	// Alert when this exceeds 0.9 to anticipate shard overflow.
	ShardOccupancy = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "shard_occupancy_ratio",
		Help:      "Fraction of shard capacity used (ip_count / shard_limit). Alert at > 0.9.",
	}, []string{"family", "shard", "site"})

	// DecisionLatency measures time from a decision passing the filter to a successful UniFi write.
	DecisionLatency = promauto.NewHistogram(prometheus.HistogramOpts{
		Namespace: namespace,
		Name:      "decision_latency_seconds",
		Help:      "Time from a ban decision being received to its ban being recorded in the database and its shard, before the controller write.",
		Buckets:   []float64{0.1, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0},
	})

	// CircuitBreakerState tracks whether the circuit breaker is open (1) or closed (0).
	CircuitBreakerState = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "circuit_breaker_open",
		Help:      "1 when the firewall sync circuit breaker is open (controller unreachable), 0 when closed.",
	})

	// ShardsRebalanced counts shards drained by the rebalance pass.
	ShardsRebalanced = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "shards_rebalanced_total",
		Help:      "Number of shards drained by the rebalance pass, by family and site.",
	}, []string{"family", "site"})

	// DecisionsInFlight tracks decisions currently being processed by the job handler.
	DecisionsInFlight = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: namespace,
		Name:      "decisions_in_flight",
		Help:      "Decisions currently being processed by the job handler.",
	})

	// CloudflareWhitelistSyncErrors counts Cloudflare whitelist sync failures.
	CloudflareWhitelistSyncErrors = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: namespace,
		Name:      "cloudflare_whitelist_sync_errors_total",
		Help:      "Total Cloudflare whitelist sync failures.",
	})
)

var (
	StartupSnapshot = promauto.NewGauge(prometheus.GaugeOpts{Namespace: namespace, Name: "startup_snapshot_timestamp_seconds", Help: "Last durably ingested complete startup snapshot."})
	StreamPull      = promauto.NewGauge(prometheus.GaugeOpts{Namespace: namespace, Name: "stream_pull_timestamp_seconds", Help: "Last successfully processed stream response."})
	SiteWrite       = promauto.NewGaugeVec(prometheus.GaugeOpts{Namespace: namespace, Name: "site_write_timestamp_seconds", Help: "Last completed membership write for a site."}, []string{"site"})
	FeedFailures    = promauto.NewGaugeVec(prometheus.GaugeOpts{Namespace: namespace, Name: "feed_consecutive_failures", Help: "Consecutive incomplete imports for this feed."}, []string{"source"})
)
