package abuseipdb

import (
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	metricsNamespace = "crowdsec_unifi"
	metricsSubsystem = "abuseipdb"
)

var (
	reportsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: metricsSubsystem,
		Name:      "reports_total",
		Help:      "Attempts to send a report to AbuseIPDB, by result. state_error counts failed database writes, which hold sending back.",
	}, []string{"result"})

	// skippedTotal leaves out decisions of other origins: the community
	// blocklist alone would drown every other reason.
	skippedTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: metricsNamespace,
		Subsystem: metricsSubsystem,
		Name:      "skipped_total",
		Help:      "Local decisions and queued reports that were not reported to AbuseIPDB, by reason.",
	}, []string{"reason"})

	queueSize = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Subsystem: metricsSubsystem,
		Name:      "queue_size",
		Help:      "Reports waiting to be sent to AbuseIPDB.",
	})

	quotaRemaining = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Subsystem: metricsSubsystem,
		Name:      "quota_remaining",
		Help:      "Reports left in the configured daily limit, which renews at 00:00 UTC.",
	})

	paused = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Subsystem: metricsSubsystem,
		Name:      "paused",
		Help:      "1 while sending to AbuseIPDB is paused, 0 otherwise.",
	})

	lastSuccess = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Subsystem: metricsSubsystem,
		Name:      "last_success_timestamp_seconds",
		Help:      "Unix timestamp of the last report AbuseIPDB accepted, 0 before the first.",
	})
)

// resultStateError and resultDryRun complete the results a send can have as
// values of the result label.
const (
	resultStateError result = "state_error"
	resultDryRun     result = "dry_run"
)

// registerMetrics adds the metrics to the default registry. Open calls it, so
// a bouncer that does not report exposes none of them: a quota_remaining of 0
// would look like a used up quota.
var registerMetrics = sync.OnceFunc(func() {
	prometheus.MustRegister(reportsTotal, skippedTotal, queueSize, quotaRemaining, paused, lastSuccess)
})

func countSkipped(reasons map[string]int) {
	for reason, n := range reasons {
		skippedTotal.WithLabelValues(reason).Add(float64(n))
	}
}

func setGauges(s Status) {
	queueSize.Set(float64(s.Queued))
	quotaRemaining.Set(float64(max(0, s.QuotaLimit-s.QuotaUsed)))
	paused.Set(0)
	if s.PauseReason != "" {
		paused.Set(1)
	}
	if !s.LastSuccess.IsZero() {
		lastSuccess.Set(float64(s.LastSuccess.Unix()))
	}
}
