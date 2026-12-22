package bouncer

import (
	"context"
	"net/http"
	"net/netip"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/abuseipdb"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
)

// DecisionReporter reports decisions to an abuse database.
type DecisionReporter interface {
	// Submit takes decisions the LAPI listed at the given time without
	// waiting. snapshot marks a list of every active decision.
	Submit(decisions []abuseipdb.Decision, at time.Time, snapshot bool)
	// Ended takes decisions the LAPI listed as over, without waiting.
	Ended(decisions []abuseipdb.Decision, at time.Time)
}

// report hands the decisions this CrowdSec installation made to the reporter.
func (b *Bouncer) report(decisions []*decision.Decision, at time.Time, snapshot bool) {
	if b.Reporter != nil {
		b.Reporter.Submit(localDecisions(decisions), at, snapshot)
	}
}

// reportEnded tells the reporter which decisions of this CrowdSec installation
// are over.
func (b *Bouncer) reportEnded(decisions []*decision.Decision, at time.Time) {
	if b.Reporter == nil {
		return
	}
	if ended := localDecisions(decisions); len(ended) > 0 {
		b.Reporter.Ended(ended, at)
	}
}

// localDecisions converts the decisions this CrowdSec installation made.
func localDecisions(decisions []*decision.Decision) []abuseipdb.Decision {
	var local []abuseipdb.Decision
	for _, d := range decisions {
		if d == nil || !abuseipdb.LocalOrigin(deref(d.Origin)) {
			continue
		}
		local = append(local, abuseipdb.Decision{
			ID:       d.ID,
			UUID:     d.UUID,
			Origin:   deref(d.Origin),
			Scenario: deref(d.Scenario),
			Scope:    deref(d.Scope),
			Type:     deref(d.Type),
			Value:    deref(d.Value),
			Duration: deref(d.Duration),
		})
	}
	return local
}

// ReportActions is what the report endpoints act on.
type ReportActions interface {
	Status() abuseipdb.Status
	Unreport(ctx context.Context, addr netip.Addr) (abuseipdb.UnreportResult, error)
}

// ControlUnreportRequest is the body of a POST to ControlUnreportPath.
type ControlUnreportRequest struct {
	IP string `json:"ip"`
}

// readyReports returns the report actions, or answers the request when
// reporting is off or the daemon is still starting.
func (c *control) readyReports(w http.ResponseWriter) ReportActions {
	if reports := c.reports.Load(); reports != nil {
		return *reports
	}
	if c.ready(w) != nil {
		writeJSON(w, http.StatusNotFound, ErrorResponse{Error: "AbuseIPDB reporting is not running"})
	}
	return nil
}

func (c *control) reportStatus(w http.ResponseWriter, _ *http.Request) {
	if reports := c.readyReports(w); reports != nil {
		writeJSON(w, http.StatusOK, reports.Status())
	}
}

func (c *control) unreport(w http.ResponseWriter, r *http.Request) {
	reports := c.readyReports(w)
	if reports == nil {
		return
	}
	var req ControlUnreportRequest
	if !decodeControlRequest(w, r, &req) {
		return
	}
	addr, err := netip.ParseAddr(req.IP)
	if err != nil || addr.Zone() != "" {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: "ip must be a single IP address"})
		return
	}
	ctx, cancel := c.extendDeadline(w, r, ControlBanTimeout)
	defer cancel()
	result, err := reports.Unreport(ctx, addr)
	if err != nil {
		c.writeActionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
