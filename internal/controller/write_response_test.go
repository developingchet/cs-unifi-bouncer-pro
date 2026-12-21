package controller

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWritesReadTheClassicResultCode(t *testing.T) {
	accepted := func(err error) bool { return err == nil }
	refused := func(err error) bool {
		var e *ErrBadRequest
		return errors.As(err, &e) && e.Arg == "203.0.113.9"
	}
	notFound := func(err error) bool {
		var e *ErrNotFound
		return errors.As(err, &e)
	}
	tests := []struct {
		name, body  string
		put, delete func(error) bool
	}{
		{"accepted", `{"meta":{"rc":"ok"},"data":[]}`, accepted, accepted},
		{"empty body", ``, accepted, accepted},
		{"integration object", `{"id":"1","metadata":{"origin":"USER_DEFINED"}}`, accepted, accepted},
		{"refused member", `{"meta":{"rc":"error","args":"203.0.113.9","msg":"api.err.FirewallGroupInvalidArgs"},"data":[]}`, refused, refused},
		{"unknown ID", `{"meta":{"rc":"error","msg":"api.err.IdInvalid"},"data":[]}`, notFound, classicIDInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tt.body))
			}))
			defer srv.Close()
			c := newTestClient(srv.URL, "api-key")
			if err := doPUT(context.Background(), c, srv.URL+"/x", "update", struct{}{}); !tt.put(err) {
				t.Errorf("PUT error = %T %v", err, err)
			}
			if err := doDELETE(context.Background(), c, srv.URL+"/x", "delete"); !tt.delete(err) {
				t.Errorf("DELETE error = %T %v", err, err)
			}
		})
	}
}
