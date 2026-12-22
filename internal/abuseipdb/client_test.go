package abuseipdb

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

const testKey = "secret-test-key"

func testClient(baseURL string) *Client {
	c := NewClient(ClientConfig{APIKey: testKey, Version: "1.2.3", BaseURL: baseURL})
	c.now = func() time.Time { return testStart }
	return c
}

func testReport(age time.Duration) report {
	return report{
		addr:       netip.MustParseAddr("198.51.100.1"),
		categories: "22,18",
		comment:    "CrowdSec detection | scenario: ssh-bf",
		receivedAt: testStart.Add(-age),
	}
}

func TestNewClient_Defaults(t *testing.T) {
	c := NewClient(ClientConfig{APIKey: testKey})
	wantEqual(t, "base URL", c.baseURL, "https://api.abuseipdb.com/api/v2")
	transport, ok := c.http.Transport.(*http.Transport)
	if !ok || transport.Proxy == nil {
		t.Fatal("the client does not use the proxy of the environment")
	}
	wantEqual(t, "minimum TLS version", transport.TLSClientConfig.MinVersion, uint16(0x0303))
}

func TestSend_Request(t *testing.T) {
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		got = r
	}))
	defer srv.Close()

	wantEqual(t, "outcome", testClient(srv.URL).send(t.Context(), testReport(0)), outcome{result: resultAccepted})
	wantEqual(t, "method", got.Method, http.MethodPost)
	wantEqual(t, "path", got.URL.Path, "/report")
	wantEqual(t, "Key", got.Header.Get("Key"), testKey)
	wantEqual(t, "Accept", got.Header.Get("Accept"), "application/json")
	wantEqual(t, "User-Agent", got.Header.Get("User-Agent"), "cs-unifi-bouncer-pro/1.2.3")
	wantEqual(t, "form", got.PostForm, url.Values{
		"ip":         {"198.51.100.1"},
		"categories": {"22,18"},
		"comment":    {"CrowdSec detection | scenario: ssh-bf"},
	})
}

func TestSend_Outcomes(t *testing.T) {
	const duplicate = `{"errors":[{"detail":"You can only report the same IP address (` + "`198.51.100.1`" + `) once in 15 minutes."}]}`
	tests := []struct {
		name   string
		status int
		header map[string]string
		body   string
		want   outcome
	}{
		{"accepted", 200, nil, `{"data":{}}`, outcome{result: resultAccepted}},
		{"accepted with quota left", 200, map[string]string{"X-RateLimit-Remaining": "1"}, ``, outcome{result: resultAccepted}},
		{
			"accepted as the last of the day", 200,
			map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": epoch(testStart.Add(2 * time.Hour))}, ``,
			outcome{result: resultAccepted, wait: 2 * time.Hour},
		},
		{"duplicate", 429, nil, duplicate, outcome{result: resultDuplicate}},
		{
			"rate limited", 429, map[string]string{"Retry-After": "3600"}, `{"errors":[{"detail":"Daily rate limit of 1000 requests exceeded."}]}`,
			outcome{result: resultRateLimited, wait: time.Hour, detail: "HTTP 429: Daily rate limit of 1000 requests exceeded."},
		},
		{"key rejected", 401, nil, ``, outcome{result: resultKeyRejected, detail: "HTTP 401: no detail"}},
		{"account suspended", 403, nil, ``, outcome{result: resultKeyRejected, detail: "HTTP 403: no detail"}},
		{"invalid", 422, nil, `{"errors":[{"detail":"The ip is invalid."}]}`, outcome{result: resultRejected, detail: "HTTP 422: The ip is invalid."}},
		{"payment required", 402, nil, ``, outcome{result: resultRejected, detail: "HTTP 402: no detail"}},
		{"server error", 503, nil, `<html>`, outcome{result: resultUnavailable, detail: "HTTP 503: no detail"}},
		{"unexpected success", 204, nil, ``, outcome{result: resultUnavailable, detail: "HTTP 204: no detail"}},
		{"detail that repeats the key", 401, nil, `{"errors":[{"detail":"Bad key ` + testKey + `"}]}`, outcome{result: resultKeyRejected, detail: "HTTP 401: Bad key [redacted]"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				for name, value := range tt.header {
					w.Header().Set(name, value)
				}
				w.WriteHeader(tt.status)
				if tt.body != "" {
					_, _ = io.WriteString(w, tt.body)
				}
			}))
			defer srv.Close()
			wantEqual(t, "outcome", testClient(srv.URL).send(t.Context(), testReport(0)), tt.want)
		})
	}
}

func TestSend_NetworkErrorAndCancel(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()

	got := testClient(srv.URL).send(t.Context(), testReport(0))
	wantEqual(t, "result", got.result, resultUnavailable)
	if got.detail == "" || strings.Contains(got.detail, testKey) {
		t.Errorf("detail = %q, want an error without the key", got.detail)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	wantEqual(t, "cancelled", testClient(srv.URL).send(ctx, testReport(0)), outcome{result: resultNotSent})
}

func TestSend_RedirectKeepsKey(t *testing.T) {
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer other.Close()
	for _, status := range []int{301, 302, 307, 308} {
		srv := httptest.NewServer(http.RedirectHandler(other.URL, status))
		got := testClient(srv.URL).send(t.Context(), testReport(0))
		srv.Close()
		wantEqual(t, "result", got.result, resultUnavailable)
	}
	wantEqual(t, "the second host got a request", reached, false)
}

func TestSend_Timestamp(t *testing.T) {
	tests := []struct {
		name      string
		age       time.Duration
		refuse    func(form url.Values) bool
		want      result
		wantTimes []string // the timestamp of each request
	}{
		{"recent", time.Minute, nil, resultAccepted, []string{""}},
		{"queued", time.Hour, nil, resultAccepted, []string{"2026-03-10T11:00:00+00:00"}},
		{"timestamp refused", time.Hour, func(f url.Values) bool { return f.Has("timestamp") }, resultAccepted, []string{"2026-03-10T11:00:00+00:00", ""}},
		{"report refused", time.Hour, func(url.Values) bool { return true }, resultRejected, []string{"2026-03-10T11:00:00+00:00", ""}},
		{"recent report refused", 0, func(url.Values) bool { return true }, resultRejected, []string{""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var times []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				times = append(times, r.FormValue("timestamp"))
				if tt.refuse != nil && tt.refuse(r.PostForm) {
					w.WriteHeader(http.StatusUnprocessableEntity)
				}
			}))
			defer srv.Close()
			wantEqual(t, "result", testClient(srv.URL).send(t.Context(), testReport(tt.age)).result, tt.want)
			wantEqual(t, "timestamps", times, tt.wantTimes)
		})
	}
}

func TestReportTimestamp(t *testing.T) {
	now := time.Date(2026, 2, 17, 20, 30, 0, 0, time.UTC)
	tests := []struct {
		name       string
		receivedAt time.Time
		want       string
	}{
		{"not known", time.Time{}, ""},
		{"a minute ago", now.Add(-time.Minute), ""},
		{"an hour ago", now.Add(-time.Hour), "2026-02-17T19:30:00+00:00"},
		{"another time zone", time.Date(2026, 2, 17, 15, 0, 0, 0, time.FixedZone("", -5*60*60)), "2026-02-17T20:00:00+00:00"},
		{"in the future", now.Add(time.Hour), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantEqual(t, "timestamp", reportTimestamp(tt.receivedAt, now), tt.want)
		})
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	detail := func(s string) string { return `{"errors":[{"detail":"` + s + `"}]}` }
	tests := []struct {
		name       string
		retryAfter string
		reset      string
		body       string
		want       time.Duration
	}{
		{"retry-after header", "120", "", "", 2 * time.Minute},
		{"retry-after before reset", "120", "1700000300", "", 2 * time.Minute},
		{"reset header", "", "1700000300", "", 5 * time.Minute},
		{"reset in the past", "", "1600000000", "", time.Minute},
		{"invalid retry-after", "soon", "1700000030", "", 30 * time.Second},
		{"negative retry-after", "-5", "", "", time.Minute},
		{"hint in the message", "", "", detail("Daily rate limit of 1000 requests exceeded. Try again in 42 seconds."), 42 * time.Second},
		{"zero hint", "", "", detail("Try again in 0 seconds."), time.Minute},
		{"no hint", "", "", detail("Rate limit exceeded"), time.Minute},
		{"not JSON", "", "", "in 42 seconds", time.Minute},
		{"capped retry-after", "9223372036854775807", "", "", maxRetryAfter},
		{"capped reset", "", "9999999999", "", maxRetryAfter},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			h.Set("Retry-After", tt.retryAfter)
			h.Set("X-RateLimit-Reset", tt.reset)
			wantEqual(t, "wait", retryAfter(h, []byte(tt.body), now), tt.want)
		})
	}
}

func TestDo_ReusesConnectionAndCapsBody(t *testing.T) {
	remotes := map[string]bool{}
	size := 10_000
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remotes[r.RemoteAddr] = true
		_, _ = w.Write(make([]byte, size))
	}))
	defer srv.Close()
	c := testClient(srv.URL)
	for range 3 {
		c.send(t.Context(), testReport(0))
	}
	wantEqual(t, "connections", len(remotes), 1)

	size = 4 * maxResponseSize
	resp, err := c.do(t.Context(), http.MethodGet, "/check", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantEqual(t, "bytes read", len(resp.body), maxResponseSize)
}

func TestCheckKey(t *testing.T) {
	tests := []struct {
		status int
		want   error
	}{
		{200, nil},
		{429, nil},
		{401, ErrKeyRejected},
		{403, ErrKeyRejected},
		{500, ErrUnavailable},
		{302, ErrUnavailable},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			var target, key string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				target, key = r.Method+" "+r.URL.String(), r.Header.Get("Key")
				w.WriteHeader(tt.status)
			}))
			defer srv.Close()
			err := testClient(srv.URL).CheckKey(t.Context())
			if !errors.Is(err, tt.want) {
				t.Errorf("CheckKey() = %v, want %v", err, tt.want)
			}
			wantEqual(t, "request", target, "GET /check?ipAddress=127.0.0.1&maxAgeInDays=1")
			wantEqual(t, "Key", key, testKey)
		})
	}

	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	if err := testClient(srv.URL).CheckKey(t.Context()); !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), testKey) {
		t.Errorf("CheckKey() without a server = %v, want ErrUnavailable without the key", err)
	}
}

func TestClearAddress(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		body    string
		want    int
		wantErr string
	}{
		{"deleted", 200, `{"data":{"numReportsDeleted":3}}`, 3, ""},
		{"nothing to delete", 200, `{"data":{"numReportsDeleted":0}}`, 0, ""},
		{"no count", 200, `{"data":{}}`, 0, "no numReportsDeleted"},
		{"not JSON", 200, `<html>`, 0, "decode answer"},
		{"refused", 422, `{"errors":[{"detail":"The ip address is invalid."}]}`, 0, "The ip address is invalid."},
		{"key rejected", 401, ``, 0, ErrKeyRejected.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var target string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				target = r.Method + " " + r.URL.String()
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			defer srv.Close()
			n, err := testClient(srv.URL).ClearAddress(t.Context(), netip.MustParseAddr("2001:db8::1"))
			wantEqual(t, "deleted", n, tt.want)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("error = %v, want one with %q", err, tt.wantErr)
			}
			wantEqual(t, "request", target, "DELETE /clear-address?ipAddress=2001%3Adb8%3A%3A1")
		})
	}
}
