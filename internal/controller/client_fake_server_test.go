package controller_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/controller"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/testutil"
	"github.com/rs/zerolog"
)

// newFakeBackedClient returns an API-key client of a new fake server with one
// site named "default".
func newFakeBackedClient(t *testing.T, urlSuffix string) (*testutil.FakeUnifiServer, controller.Controller) {
	t.Helper()
	server := testutil.NewFakeUnifiServer()
	t.Cleanup(server.Close)
	server.AddSite("default", "site-uuid", "Default")
	client, err := controller.NewClient(context.Background(), controller.ClientConfig{
		BaseURL: server.URL() + urlSuffix, APIKey: server.APIKey(), Timeout: 5 * time.Second,
	}, zerolog.Nop())
	if err != nil {
		t.Fatal(err)
	}
	return server, client
}

// TestReadsRecoverFromAnExpiredSession covers the retry after a 401: it has to
// carry the new session's cookie only, because a server that reads the first
// cookie of that name would otherwise see the expired session again.
func TestReadsRecoverFromAnExpiredSession(t *testing.T) {
	reads := map[string]func(context.Context, controller.Controller) error{
		"ping": func(ctx context.Context, c controller.Controller) error { return c.Ping(ctx) },
		"classic listing": func(ctx context.Context, c controller.Controller) error {
			_, err := c.ListFirewallGroups(ctx, "default")
			return err
		},
		"integration listing": func(ctx context.Context, c controller.Controller) error {
			_, err := c.ListZonePolicies(ctx, "default")
			return err
		},
	}
	for name, read := range reads {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			server := testutil.NewFakeUnifiServerWithAuth("admin", "secret")
			defer server.Close()
			server.AddSite("default", "site-uuid", "Default")
			client, err := controller.NewClient(ctx, controller.ClientConfig{
				BaseURL: server.URL(), Username: "admin", Password: "secret",
				Timeout: 5 * time.Second, ReauthTimeout: 5 * time.Second,
			}, zerolog.Nop())
			if err != nil {
				t.Fatal(err)
			}
			if err := read(ctx, client); err != nil {
				t.Fatalf("read with a valid session: %v", err)
			}
			server.ExpireSessions()
			if err := read(ctx, client); err != nil {
				t.Errorf("read after the session expired: %v", err)
			}
		})
	}
}

func TestClientAcceptsATrailingSlashInTheBaseURL(t *testing.T) {
	server, client := newFakeBackedClient(t, "/")
	if err := client.Ping(context.Background()); err != nil {
		t.Errorf("Ping: %v", err)
	}
	for _, r := range server.Requests() {
		if strings.HasPrefix(r.Path, "//") {
			t.Errorf("request path %q has a doubled slash", r.Path)
		}
	}
}

// TestUpdateOfADeletedObjectIsNotFound covers the classic API, which answers
// an ID it does not hold with a 400 rather than a 404.
func TestUpdateOfADeletedObjectIsNotFound(t *testing.T) {
	ctx := context.Background()
	_, client := newFakeBackedClient(t, "")
	for name, err := range map[string]error{
		"group": client.UpdateFirewallGroup(ctx, "default", controller.FirewallGroup{ID: "gone", Name: "g"}),
		"rule":  client.UpdateFirewallRule(ctx, "default", controller.FirewallRule{ID: "gone", Name: "r"}),
	} {
		var missing *controller.ErrNotFound
		if !errors.As(err, &missing) {
			t.Errorf("update of a deleted %s: %T %v, want *ErrNotFound", name, err, err)
		}
	}
}

func TestCreatedRuleIsReturnedWhole(t *testing.T) {
	_, client := newFakeBackedClient(t, "")
	want := controller.FirewallRule{
		Name: "crowdsec-drop-v4-0", Enabled: true, RuleIndex: 22000, Action: "drop", Ruleset: "WAN_IN",
		Description: "managed", Logging: true, Protocol: "all", SrcFirewallGroupIDs: []string{"group-1"},
	}
	got, err := client.CreateFirewallRule(context.Background(), "default", want)
	if err != nil {
		t.Fatal(err)
	}
	want.ID = got.ID
	if got.ID == "" || !reflect.DeepEqual(got, want) {
		t.Errorf("created rule = %+v, want %+v", got, want)
	}
}

// TestRuleIndexIsUniqueInItsRuleset covers the fake server's version of the
// classic API's rule, and its translation to an ErrConflict.
func TestRuleIndexIsUniqueInItsRuleset(t *testing.T) {
	ctx := context.Background()
	_, client := newFakeBackedClient(t, "")
	create := func(name, ruleset string, index int) (controller.FirewallRule, error) {
		return client.CreateFirewallRule(ctx, "default", controller.FirewallRule{Name: name, Ruleset: ruleset, RuleIndex: index})
	}
	if _, err := create("first", "WAN_IN", 22000); err != nil {
		t.Fatal(err)
	}
	if _, err := create("other ruleset", "LAN_IN", 22000); err != nil {
		t.Errorf("same index in another ruleset: %v", err)
	}
	second, err := create("second", "WAN_IN", 22001)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.UpdateFirewallRule(ctx, "default", second); err != nil {
		t.Errorf("update that keeps the index: %v", err)
	}
	second.RuleIndex = 22000
	_, createErr := create("third", "WAN_IN", 22000)
	for name, err := range map[string]error{"create": createErr, "update": client.UpdateFirewallRule(ctx, "default", second)} {
		var conflict *controller.ErrConflict
		if !errors.As(err, &conflict) {
			t.Errorf("%s with a taken index: %T %v, want *ErrConflict", name, err, err)
		}
	}
}
