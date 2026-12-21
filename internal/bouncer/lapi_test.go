package bouncer

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/models"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/banstate"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/config"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

// lapiDecision is one row of the fake LAPI's decision table.
type lapiDecision struct {
	id       int64
	ip       string
	origin   string
	scenario string
	until    time.Time
}

// fakeLAPI answers decision requests the way the CrowdSec LAPI does: the
// stream leaves out a decision when a longer one exists for the same value,
// unless the request has dedup=false; new decisions are found by a stream
// cursor and ended ones by the last pull time, which a GET of the decision
// list moves as well when it is a minute old.
type fakeLAPI struct {
	mu         sync.Mutex
	decisions  []*lapiDecision
	nextID     int64
	cursor     int64
	lastPull   time.Time
	ignoreFlag bool // a LAPI that does not know the dedup parameter
	list       http.HandlerFunc
}

func (l *fakeLAPI) add(ip, origin, scenario string, duration time.Duration) *lapiDecision {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.nextID++
	d := &lapiDecision{id: l.nextID, ip: ip, origin: origin, scenario: scenario, until: time.Now().Add(duration)}
	l.decisions = append(l.decisions, d)
	return d
}

// delete ends d as "cscli decisions delete" does.
func (l *fakeLAPI) delete(d *lapiDecision) {
	l.mu.Lock()
	defer l.mu.Unlock()
	d.until = time.Now()
}

func (l *fakeLAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	switch r.URL.Path {
	case "/v1/decisions":
		if r.Method == http.MethodHead {
			return
		}
		if l.list != nil {
			l.list(w, r)
			return
		}
		if now.Sub(l.lastPull) >= time.Minute {
			l.lastPull = now
		}
		_ = json.NewEncoder(w).Encode(l.selectDecisions(now, false, func(d *lapiDecision) bool { return d.until.After(now) }))
	case "/v1/decisions/stream":
		dedup := l.ignoreFlag || r.URL.Query().Get("dedup") != "false"
		since, cursor := l.lastPull.Add(-2*time.Second), l.cursor
		if r.URL.Query().Get("startup") == "true" {
			since, cursor = time.Time{}, 0
		}
		_ = json.NewEncoder(w).Encode(models.DecisionsStreamResponse{
			New: l.selectDecisions(now, dedup, func(d *lapiDecision) bool { return d.until.After(now) && d.id > cursor }),
			Deleted: l.selectDecisions(now, dedup, func(d *lapiDecision) bool {
				return !d.until.After(now) && d.until.After(since)
			}),
		})
		l.lastPull, l.cursor = now, l.nextID
	default:
		http.NotFound(w, r)
	}
}

func (l *fakeLAPI) selectDecisions(now time.Time, dedup bool, match func(*lapiDecision) bool) []*models.Decision {
	var out []*models.Decision
	for _, d := range l.decisions {
		longer := slices.ContainsFunc(l.decisions, func(o *lapiDecision) bool {
			return o.ip == d.ip && o.until.After(d.until)
		})
		if !match(d) || (dedup && longer) {
			continue
		}
		scope, kind, duration := "Ip", "ban", d.until.Sub(now).Round(time.Second).String()
		out = append(out, &models.Decision{ID: d.id, Value: &d.ip, Scope: &scope, Type: &kind,
			Origin: &d.origin, Scenario: &d.scenario, Duration: &duration})
	}
	return out
}

// lapiSession is a bouncer connected to a fakeLAPI through its real stream
// client, with a bbolt ban database.
type lapiSession struct {
	*Bouncer
	t       *testing.T
	lapi    *fakeLAPI
	polled  bool
	janitor *Janitor
}

func newLAPISession(t *testing.T, cfg config.Config) *lapiSession {
	t.Helper()
	lapi := &fakeLAPI{}
	srv := httptest.NewServer(lapi)
	t.Cleanup(srv.Close)
	return newLAPISessionAt(t, cfg, lapi, srv.URL)
}

func newLAPISessionAt(t *testing.T, cfg config.Config, lapi *fakeLAPI, lapiURL string) *lapiSession {
	t.Helper()
	store, err := storage.NewBboltStore(t.TempDir(), zerolog.Nop(), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cfg.UnifiSites = []string{"default"}
	cfg.BanTTL = 168 * time.Hour
	cfg.CrowdSecLAPIURL = lapiURL
	cfg.CrowdSecLAPIKey = "test-key"
	cfg.CrowdSecPollInterval = 30 * time.Second
	cfg.CrowdSecResyncInterval = time.Hour
	fwMgr := &mockFirewallManager{}
	claims := banstate.New(store, fwMgr, cfg.UnifiSites, false)
	b, err := New(&cfg, testutil.NewMockController(), store, fwMgr, claims, nopRecorder{}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	if err := b.initStream(); err != nil {
		t.Fatal(err)
	}
	return &lapiSession{Bouncer: b, t: t, lapi: lapi, janitor: NewJanitor(store, claims, time.Hour, zerolog.Nop())}
}

// poll requests the stream once and applies the answer.
func (s *lapiSession) poll() {
	s.t.Helper()
	block, err := s.requestStream(context.Background(), !s.polled)
	if err != nil {
		s.t.Fatalf("poll: %v", err)
	}
	s.polled = true
	if !s.handleDecisionBlock(context.Background(), block.decisions, "stream", block.at) {
		s.t.Fatal("decision block not applied in full")
	}
}

// sync runs one resync.
func (s *lapiSession) sync() {
	s.t.Helper()
	if err := s.resync(context.Background()); err != nil {
		s.t.Fatalf("resync: %v", err)
	}
}

// elapse lets d pass by moving every recorded time back by d, then lifts the
// bans that have run out.
func (s *lapiSession) elapse(d time.Duration) {
	s.t.Helper()
	s.lapi.mu.Lock()
	s.lapi.lastPull = s.lapi.lastPull.Add(-d)
	for _, dec := range s.lapi.decisions {
		dec.until = dec.until.Add(-d)
	}
	s.lapi.mu.Unlock()
	for source, ban := range s.shortOverrides.bans {
		s.shortOverrides.bans[source] = shortOverride{ban.banEnd.Add(-d), ban.decisionEnd.Add(-d)}
	}
	bans, err := s.store.BanList()
	if err != nil {
		s.t.Fatal(err)
	}
	for ip, entry := range bans {
		entry.ExpiresAt = entry.ExpiresAt.Add(-d)
		for source, expiry := range entry.Claims {
			entry.Claims[source] = expiry.Add(-d)
		}
		for source, end := range entry.DecisionEnds {
			entry.DecisionEnds[source] = end.Add(-d)
		}
		if err := s.store.BanPut(ip, entry); err != nil {
			s.t.Fatal(err)
		}
	}
	s.janitor.tick(context.Background())
}

// wantBan checks that ip is banned for about the given time from now.
func (s *lapiSession) wantBan(ip string, remaining time.Duration) {
	s.t.Helper()
	entry, err := s.store.BanGet(ip)
	if err != nil {
		s.t.Fatal(err)
	}
	if entry == nil {
		s.t.Fatalf("%s is not banned, want a ban for %s", ip, remaining)
	}
	if got := time.Until(entry.ExpiresAt); (got - remaining).Abs() > time.Minute {
		s.t.Fatalf("%s is banned for %s, want about %s", ip, got.Round(time.Second), remaining)
	}
}

func (s *lapiSession) wantNoBan(ip string) {
	s.t.Helper()
	if banned, err := s.store.BanExists(ip); err != nil || banned {
		s.t.Fatalf("%s: banned = %v, err = %v; want no ban", ip, banned, err)
	}
}

const testIP = "203.0.113.9"

// The longest decision on an address may be one the filters reject. The
// shorter one they accept must still be applied, and lifted when it ends.
func TestStreamAppliesDecisionShadowedByRejectedOne(t *testing.T) {
	tests := []struct {
		name string
		cfg  config.Config
	}{
		{"origin not allowed", config.Config{CrowdSecOrigins: []string{"crowdsec"}}},
		{"scenario excluded", config.Config{BlockScenarioExclude: []string{"community"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newLAPISession(t, tt.cfg)
			s.lapi.add(testIP, "CAPI", "community", 168*time.Hour)
			s.poll()
			s.wantNoBan(testIP)

			local := s.lapi.add(testIP, "crowdsec", "ssh-bf", 4*time.Hour)
			s.poll()
			s.wantBan(testIP, 4*time.Hour)

			s.lapi.delete(local)
			s.poll()
			s.wantNoBan(testIP)
		})
	}
}

// While one decision on an address is active the ban stays, until the latest
// end among the decisions left.
func TestStreamKeepsBanUntilLastDecisionEnds(t *testing.T) {
	setup := func(t *testing.T) (s *lapiSession, short, long *lapiDecision) {
		s = newLAPISession(t, config.Config{})
		short = s.lapi.add(testIP, "crowdsec", "ssh-bf", 4*time.Hour)
		long = s.lapi.add(testIP, "lists", "blocklist", 48*time.Hour)
		s.poll()
		s.wantBan(testIP, 48*time.Hour)
		return s, short, long
	}
	t.Run("longest deleted first", func(t *testing.T) {
		s, short, long := setup(t)
		s.lapi.delete(long)
		s.poll()
		s.wantBan(testIP, 4*time.Hour)
		s.lapi.delete(short)
		s.poll()
		s.wantNoBan(testIP)
	})
	t.Run("shortest deleted first", func(t *testing.T) {
		s, short, long := setup(t)
		s.lapi.delete(short)
		s.poll()
		s.wantBan(testIP, 48*time.Hour)
		s.lapi.delete(long)
		s.poll()
		s.wantNoBan(testIP)
	})
	t.Run("both run out", func(t *testing.T) {
		s, _, _ := setup(t)
		s.elapse(5 * time.Hour)
		s.poll()
		s.wantBan(testIP, 43*time.Hour)
		s.elapse(44 * time.Hour)
		s.poll()
		s.wantNoBan(testIP)
	})
}

// A LAPI that ignores the dedup parameter hides the shorter decision and the
// end of the longer one from the stream. The resync recovers both.
func TestResyncCoversLAPIThatAlwaysDeduplicates(t *testing.T) {
	s := newLAPISession(t, config.Config{})
	s.lapi.ignoreFlag = true
	s.lapi.add("203.0.113.10", "crowdsec", "ssh-bf", 72*time.Hour)
	short := s.lapi.add(testIP, "crowdsec", "ssh-bf", 4*time.Hour)
	long := s.lapi.add(testIP, "lists", "blocklist", 48*time.Hour)
	s.poll()
	s.sync()
	s.wantBan(testIP, 48*time.Hour)

	s.lapi.delete(long)
	s.poll()
	s.sync()
	s.wantBan(testIP, 4*time.Hour)

	s.lapi.delete(short)
	s.poll()
	s.sync()
	s.wantNoBan(testIP)
}

// The resync's own request moves the last pull time, so the stream no longer
// reports a deletion made before it.
func TestResyncReleasesDeletionTheStreamMissed(t *testing.T) {
	s := newLAPISession(t, config.Config{})
	gone := s.lapi.add(testIP, "crowdsec", "ssh-bf", 4*time.Hour)
	s.lapi.add("203.0.113.10", "crowdsec", "ssh-bf", 4*time.Hour)
	s.poll()
	s.lapi.delete(gone)
	s.elapse(5 * time.Minute)
	s.sync()
	s.poll()
	s.wantNoBan(testIP)
	s.wantBan("203.0.113.10", 4*time.Hour-5*time.Minute)
}

// Only claims of CrowdSec decisions follow the decision list.
func TestResyncKeepsClaimsOfOtherSources(t *testing.T) {
	s := newLAPISession(t, config.Config{})
	s.lapi.add("203.0.113.10", "crowdsec", "ssh-bf", 4*time.Hour)
	in := time.Now().Add(2 * time.Hour)
	for ip, source := range map[string]string{
		"203.0.113.20": ManualOrigin,
		"203.0.113.21": "blocklist:0123",
		"203.0.113.22": banstate.LegacyClaim,
		"203.0.113.23": "crowdsec:uuid:5f0c",
	} {
		if err := s.store.BanPut(ip, storage.BanEntry{ExpiresAt: in, Claims: map[string]time.Time{source: in}}); err != nil {
			t.Fatal(err)
		}
	}
	s.sync()
	for _, ip := range []string{"203.0.113.20", "203.0.113.21", "203.0.113.22", "203.0.113.23"} {
		s.wantBan(ip, 2*time.Hour)
	}
}

// A decision ID that now names another address, as after the LAPI's database
// was recreated, does not hold the old address.
func TestResyncReleasesClaimWhoseIDMovedToAnotherAddress(t *testing.T) {
	s := newLAPISession(t, config.Config{})
	s.lapi.add("203.0.113.10", "crowdsec", "ssh-bf", 4*time.Hour)
	in := time.Now().Add(2 * time.Hour)
	if err := s.store.BanPut(testIP, storage.BanEntry{ExpiresAt: in, Claims: map[string]time.Time{"crowdsec:id:1": in}}); err != nil {
		t.Fatal(err)
	}
	s.sync()
	s.wantNoBan(testIP)
}

// A decision the stream delivers while the list is being read may be newer
// than the list.
func TestResyncKeepsDecisionStreamedWhileListing(t *testing.T) {
	s := newLAPISession(t, config.Config{})
	s.lapi.add("203.0.113.10", "crowdsec", "ssh-bf", 4*time.Hour)
	s.poll()
	s.lapi.list = func(w http.ResponseWriter, _ *http.Request) {
		scope, kind, ip, duration := "ip", "ban", testIP, "4h"
		s.handleDecisionBlock(context.Background(), &models.DecisionsStreamResponse{New: []*models.Decision{
			{ID: 77, Scope: &scope, Type: &kind, Value: &ip, Duration: &duration}}}, "stream", time.Now())
		_, _ = w.Write([]byte(`[{"id":1,"origin":"crowdsec","scenario":"ssh-bf","scope":"Ip","type":"ban","value":"203.0.113.10","duration":"4h"}]`))
	}
	s.sync()
	s.wantBan(testIP, 4*time.Hour)
}

// Nothing is released on a list that is not known to be complete.
func TestResyncReleasesNothingWithoutCompleteList(t *testing.T) {
	const other = `{"id":50,"origin":"crowdsec","scenario":"ssh-bf","scope":"Ip","type":"ban","value":"203.0.113.50","duration":"4h"}`
	tests := []struct {
		name    string
		status  int
		body    string
		length  string
		wantErr bool
	}{
		{name: "server error", status: http.StatusInternalServerError, body: "query failed", wantErr: true},
		{name: "server error with a list", status: http.StatusBadGateway, body: "[" + other + "]", wantErr: true},
		{name: "empty body", status: http.StatusOK, wantErr: true},
		{name: "list cut off", status: http.StatusOK, body: "[" + other + ",", wantErr: true},
		{name: "connection cut off", status: http.StatusOK, body: "[" + other + "]", length: "5000", wantErr: true},
		{name: "null list", status: http.StatusOK, body: "null"},
		{name: "empty list", status: http.StatusOK, body: "[]"},
		{name: "null entry", status: http.StatusOK, body: "[null," + other + "]"},
		{name: "entry without ID", status: http.StatusOK, body: strings.Replace("["+other+"]", `"id":50,`, "", 1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newLAPISession(t, config.Config{})
			s.lapi.add(testIP, "crowdsec", "ssh-bf", 4*time.Hour)
			s.poll()
			s.lapi.list = func(w http.ResponseWriter, _ *http.Request) {
				if tt.length != "" {
					w.Header().Set("Content-Length", tt.length)
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			}
			if err := s.resync(context.Background()); (err != nil) != tt.wantErr {
				t.Fatalf("resync error = %v, want an error: %v", err, tt.wantErr)
			}
			s.wantBan(testIP, 4*time.Hour)
		})
	}
}

// An empty list is believed once the next resync gets one as well.
func TestResyncReleasesOnSecondEmptyList(t *testing.T) {
	s := newLAPISession(t, config.Config{})
	only := s.lapi.add(testIP, "crowdsec", "ssh-bf", 4*time.Hour)
	s.poll()
	s.lapi.delete(only)
	s.elapse(5 * time.Minute)
	s.sync()
	s.wantBan(testIP, 4*time.Hour-5*time.Minute)
	s.sync()
	s.wantNoBan(testIP)
}

// An empty list while no claim is held says nothing about a LAPI that loses its
// database later.
func TestResyncCountsEmptyListsOnlyWhileClaimsAreHeld(t *testing.T) {
	s := newLAPISession(t, config.Config{})
	s.sync()
	s.lapi.add(testIP, "crowdsec", "ssh-bf", 4*time.Hour)
	s.poll()
	s.lapi.list = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("[]")) }
	s.sync()
	s.wantBan(testIP, 4*time.Hour)
	s.sync()
	s.wantNoBan(testIP)
}

// An override longer than the decision keeps the ban after the decision has
// run out, whichever path reports that, and ends it itself.
func TestDurationOverrideOutlivesDecision(t *testing.T) {
	s := newLAPISession(t, config.Config{BlockScenarioDurationMap: map[string]time.Duration{"ssh-bf": 168 * time.Hour}})
	s.lapi.add(testIP, "crowdsec", "ssh-bf", 4*time.Hour)
	s.lapi.add("203.0.113.10", "crowdsec", "http-probing", 72*time.Hour)
	s.poll()
	s.wantBan(testIP, 168*time.Hour)

	s.elapse(4*time.Hour + 10*time.Second)
	s.poll()
	s.sync()
	s.wantBan(testIP, 164*time.Hour)

	// After a restart the LAPI reports every ended decision it still stores.
	s.polled = false
	s.poll()
	s.wantBan(testIP, 164*time.Hour)

	s.elapse(165 * time.Hour)
	s.wantNoBan(testIP)
}

// Deleting the decision in CrowdSec before its time lifts the ban although
// the override would have kept it longer.
func TestDurationOverrideEndsWithDeletedDecision(t *testing.T) {
	overrides := config.Config{BlockScenarioDurationMap: map[string]time.Duration{"ssh-bf": 168 * time.Hour}}
	t.Run("reported by the stream", func(t *testing.T) {
		s := newLAPISession(t, overrides)
		d := s.lapi.add(testIP, "crowdsec", "ssh-bf", 4*time.Hour)
		s.poll()
		s.elapse(time.Hour)
		s.lapi.delete(d)
		s.poll()
		s.wantNoBan(testIP)
	})
	t.Run("reported after the decision's own end", func(t *testing.T) {
		s := newLAPISession(t, overrides)
		d := s.lapi.add(testIP, "crowdsec", "ssh-bf", 4*time.Hour)
		s.poll()
		s.elapse(3 * time.Hour)
		s.lapi.delete(d)
		s.elapse(2 * time.Hour)
		s.poll()
		s.wantNoBan(testIP)
	})
	t.Run("found by the resync", func(t *testing.T) {
		s := newLAPISession(t, overrides)
		d := s.lapi.add(testIP, "crowdsec", "ssh-bf", 4*time.Hour)
		s.lapi.add("203.0.113.10", "crowdsec", "http-probing", 72*time.Hour)
		s.poll()
		s.elapse(time.Hour)
		s.lapi.delete(d)
		s.sync()
		s.wantNoBan(testIP)
	})
}

// A ban recorded without the end of its decision, as earlier releases stored
// it, ends when CrowdSec reports the decision gone.
func TestDurationOverrideWithoutRecordedEndFollowsDecision(t *testing.T) {
	s := newLAPISession(t, config.Config{BlockScenarioDurationMap: map[string]time.Duration{"ssh-bf": 168 * time.Hour}})
	d := s.lapi.add(testIP, "crowdsec", "ssh-bf", 4*time.Hour)
	s.poll()
	entry, err := s.store.BanGet(testIP)
	if err != nil {
		t.Fatal(err)
	}
	entry.DecisionEnds = nil
	if err := s.store.BanPut(testIP, *entry); err != nil {
		t.Fatal(err)
	}
	s.lapi.delete(d)
	s.poll()
	s.wantNoBan(testIP)
}

// An override shorter than the decision ends the ban, and the resync does not
// start it again while the decision lasts.
func TestResyncDoesNotRepeatShortOverride(t *testing.T) {
	s := newLAPISession(t, config.Config{BlockScenarioDurationMap: map[string]time.Duration{"http-probing": 24 * time.Hour}})
	s.lapi.add(testIP, "crowdsec", "http-probing", 96*time.Hour)
	s.poll()
	s.sync()
	s.wantBan(testIP, 24*time.Hour)

	s.elapse(25 * time.Hour)
	s.wantNoBan(testIP)
	s.sync()
	s.wantNoBan(testIP)

	// A new decision on the address is banned in its own right.
	s.lapi.add(testIP, "crowdsec", "http-probing", 96*time.Hour)
	s.sync()
	s.wantBan(testIP, 24*time.Hour)

	s.elapse(100 * time.Hour)
	s.sync()
	if n := len(s.shortOverrides.bans); n != 0 {
		t.Errorf("%d ended decisions still remembered, want none", n)
	}
}

// The LAPI reports durations in whole seconds, so it can still list a decision
// just after the end worked out from them.
func TestShortOverrideIsRememberedPastItsDecision(t *testing.T) {
	var s shortOverrides
	end := time.Now()
	s.note("crowdsec:id:1", end.Add(-time.Hour), end)
	s.forgetEnded(end.Add(time.Second))
	if !s.ranOut("crowdsec:id:1", end.Add(time.Second)) {
		t.Error("forgotten a second after the decision's end")
	}
	s.forgetEnded(end.Add(2 * time.Minute))
	if len(s.bans) != 0 {
		t.Error("still remembered two minutes after the decision's end")
	}
}

// A ban lifted by hand before its override ran out is one the resync restores,
// as it does for any other active decision.
func TestResyncRestoresShortOverrideLiftedByHand(t *testing.T) {
	s := newLAPISession(t, config.Config{BlockScenarioDurationMap: map[string]time.Duration{"http-probing": 24 * time.Hour}})
	s.lapi.add(testIP, "crowdsec", "http-probing", 96*time.Hour)
	s.poll()
	if err := s.store.BanDelete(testIP); err != nil {
		t.Fatal(err)
	}
	s.sync()
	s.wantBan(testIP, 24*time.Hour)
}

// Without deduplication a block carries every decision on an address. The
// ban is applied and recorded once, in batches of the usual size.
func TestStreamHandlesManyDecisionsPerAddress(t *testing.T) {
	const addresses, perAddress = 700, 4
	b, store, fwMgr := newBatchBouncer(t)
	block := &models.DecisionsStreamResponse{}
	for i := range perAddress {
		part := banBlock(1, addresses)
		for _, d := range part.New {
			d.ID += int64(i * addresses)
		}
		block.New = append(block.New, part.New...)
	}
	apply, largest := b.handler, 0
	b.handler = func(ctx context.Context, jobs []SyncJob) []error {
		largest = max(largest, len(jobs))
		return apply(ctx, jobs)
	}
	ctx := context.Background()
	if !b.handleDecisionBlock(ctx, block, "stream", time.Now()) {
		t.Fatal("block not applied in full")
	}
	events, err := store.ListEvents(0)
	if err != nil {
		t.Fatal(err)
	}
	if fwMgr.applyBanCalls != addresses || len(events) != addresses || largest != decisionBatchSize {
		t.Fatalf("%d firewall bans, %d history events, largest batch %d; want %d, %d and %d",
			fwMgr.applyBanCalls, len(events), largest, addresses, addresses, decisionBatchSize)
	}

	last := len(block.New) - 1
	if !b.handleDecisionBlock(ctx, &models.DecisionsStreamResponse{Deleted: block.New[:last]}, "stream", time.Now()) {
		t.Fatal("deletions not applied in full")
	}
	bans, err := store.BanList()
	if err != nil {
		t.Fatal(err)
	}
	if _, kept := bans[*block.New[last].Value]; len(bans) != 1 || !kept {
		t.Fatalf("%d bans left, want only the address with a decision left", len(bans))
	}
}
