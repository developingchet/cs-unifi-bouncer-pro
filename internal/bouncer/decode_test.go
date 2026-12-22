package bouncer

import (
	"strings"
	"testing"
)

func TestDecodeStream(t *testing.T) {
	const item = `{"id":7,"origin":"CAPI","scenario":"ssh-bf","scope":"Ip","type":"ban","value":"203.0.113.7","duration":"4h"}`
	tests := []struct {
		name, body   string
		wantNew      int
		wantDeleted  int
		wantErr      string
		limitedBody  int64
		limitedCount int
	}{
		{name: "both lists", body: `{"new":[` + item + `,` + item + `],"deleted":[` + item + `]}`, wantNew: 2, wantDeleted: 1},
		{name: "deleted first", body: `{"deleted":[` + item + `],"new":[]}`, wantDeleted: 1},
		{name: "null lists", body: `{"new":null,"deleted":null}`},
		{name: "empty object", body: `{}`},
		{name: "unknown member", body: `{"links":{"next":[1,2]},"new":[` + item + `]}`, wantNew: 1},
		{name: "trailing newline", body: `{"new":[],"deleted":[]}` + "\n"},
		{name: "not an object", body: `[]`, wantErr: "expected a JSON object"},
		{name: "null", body: `null`, wantErr: "expected a JSON object"},
		{name: "list is an object", body: `{"new":{}}`, wantErr: "expected a JSON array"},
		{name: "empty body", body: ``, wantErr: "unexpected EOF"},
		{name: "cut short in a list", body: `{"new":[` + item, wantErr: "unexpected end of JSON"},
		{name: "cut short between lists", body: `{"new":[` + item + `]`, wantErr: "unexpected end of JSON"},
		{name: "data after the object", body: `{"new":[]}{"new":[]}`, wantErr: "unexpected data"},
		{name: "too many bytes", body: `{"new":[` + item + `]}`, limitedBody: 20, wantErr: "exceeds"},
		{name: "too many decisions", body: `{"new":[{},{},{}]}`, limitedCount: 2, wantErr: "more than 2 decisions"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			limits := streamLimits
			if tt.limitedBody > 0 {
				limits.body = tt.limitedBody
			}
			if tt.limitedCount > 0 {
				limits.decisions = tt.limitedCount
			}
			got, err := decodeStream(strings.NewReader(tt.body), limits)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got.New) != tt.wantNew || len(got.Deleted) != tt.wantDeleted {
				t.Errorf("decoded %d new and %d deleted, want %d and %d", len(got.New), len(got.Deleted), tt.wantNew, tt.wantDeleted)
			}
		})
	}
}

func TestDecodeSharesRepeatedStrings(t *testing.T) {
	got, err := decodeDecisions(strings.NewReader(`[
		{"id":1,"origin":"CAPI","scenario":"ssh-bf","scope":"Ip","type":"ban","value":"203.0.113.7","duration":"4h"},
		{"id":2,"origin":"CAPI","scenario":"http-probing","scope":"Ip","type":"ban","value":"203.0.113.8","duration":"3h"},
		{"id":3,"origin":"cscli","value":"203.0.113.9"}]`), resyncLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Origin != got[1].Origin || got[0].Type != got[1].Type || got[0].Scope != got[1].Scope {
		t.Error("equal strings are stored twice")
	}
	if *got[0].Scenario != "ssh-bf" || *got[1].Scenario != "http-probing" || *got[2].Origin != "cscli" {
		t.Errorf("scenarios or origins mixed up: %q, %q, %q", *got[0].Scenario, *got[1].Scenario, *got[2].Origin)
	}
	if *got[0].Value != "203.0.113.7" || *got[1].Duration != "3h" {
		t.Errorf("value %q or duration %q wrong", *got[0].Value, *got[1].Duration)
	}
	if got[2].Scope != nil || got[2].Type != nil {
		t.Error("a field the LAPI left out is not nil")
	}
}
