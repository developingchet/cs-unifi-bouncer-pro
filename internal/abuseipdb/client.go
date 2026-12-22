package abuseipdb

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultBaseURL = "https://api.abuseipdb.com/api/v2"
	requestTimeout = 15 * time.Second
	// maxResponseSize caps how much of a response is read. AbuseIPDB's answers
	// are far smaller, so they are read to the end and the connection is reused.
	maxResponseSize = 64 << 10
	// maxDetailLength caps the error text taken from a response.
	maxDetailLength = 300

	defaultRetryAfter = time.Minute
	maxRetryAfter     = 24 * time.Hour

	// timestampFormat is ISO 8601 with a numeric offset, also for UTC.
	timestampFormat = "2006-01-02T15:04:05-07:00"
	// timestampMinAge is the age from which a report carries its own time.
	// AbuseIPDB dates a report without one to the time of the request.
	timestampMinAge = time.Minute
)

var (
	// ErrKeyRejected means AbuseIPDB answered but refused the API key.
	ErrKeyRejected = errors.New("AbuseIPDB rejected the API key")
	// ErrUnavailable means AbuseIPDB could not be reached or gave no usable
	// answer, which says nothing about the API key.
	ErrUnavailable = errors.New("AbuseIPDB is unavailable")
)

// ClientConfig holds the settings of a Client.
type ClientConfig struct {
	APIKey  string
	Version string // version of the bouncer, sent as part of the User-Agent
	BaseURL string // replaces the address of the AbuseIPDB API; empty = default
}

// Client talks to the AbuseIPDB API. It is safe for concurrent use.
type Client struct {
	apiKey    string
	baseURL   string
	userAgent string
	http      *http.Client
	now       func() time.Time
}

// NewClient creates a client. It sends nothing.
func NewClient(cfg ClientConfig) *Client {
	baseURL := strings.TrimRight(cfg.BaseURL, "/")
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	version := cfg.Version
	if version == "" {
		version = "dev"
	}
	return &Client{
		apiKey:    cfg.APIKey,
		baseURL:   baseURL,
		userAgent: "cs-unifi-bouncer-pro/" + version,
		http: &http.Client{
			Transport: &http.Transport{
				Proxy:             http.ProxyFromEnvironment,
				TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
				ForceAttemptHTTP2: true,
				IdleConnTimeout:   90 * time.Second,
			},
			// The Key header would follow a redirect to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now: time.Now,
	}
}

// response is an answer of the API, whatever its status.
type response struct {
	status int
	header http.Header
	body   []byte
}

func (c *Client) do(ctx context.Context, method, path string, query, form url.Values) (response, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	target := c.baseURL + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return response{}, fmt.Errorf("build AbuseIPDB request: %w", err)
	}
	req.Header.Set("Key", c.apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return response{}, fmt.Errorf("send AbuseIPDB request: %w", err)
	}
	defer resp.Body.Close()
	// The status alone decides the outcome, so a body that breaks off is used
	// as far as it was read.
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	return response{status: resp.StatusCode, header: resp.Header, body: data}, nil
}

// detail returns the error text of an answer for logs and errors.
func (c *Client) detail(r response) string {
	detail := errorDetail(r.body)
	if c.apiKey != "" {
		detail = strings.ReplaceAll(detail, c.apiKey, "[redacted]")
	}
	if len(detail) > maxDetailLength {
		detail = strings.ToValidUTF8(detail[:maxDetailLength], "")
	}
	return fmt.Sprintf("HTTP %d: %s", r.status, detail)
}

// result is what became of a report, the label values of the reports_total
// metric.
type result string

const (
	resultAccepted    result = "accepted"
	resultDuplicate   result = "duplicate"
	resultRateLimited result = "rate_limited"
	resultKeyRejected result = "key_rejected"
	resultRejected    result = "rejected"    // the report itself was refused
	resultUnavailable result = "unavailable" // no usable answer
	resultNotSent     result = "not_sent"    // interrupted by a shutdown or withdrawn
)

// outcome is the result of sending one report.
type outcome struct {
	result result
	wait   time.Duration // how long AbuseIPDB asks to wait; 0 = not at all
	detail string
}

// report is one report as it is sent.
type report struct {
	addr       netip.Addr
	categories string
	comment    string
	receivedAt time.Time
}

// send delivers a report. When AbuseIPDB refuses one that carries a timestamp
// as invalid, it is sent once more without: a host clock that runs ahead puts
// the time in AbuseIPDB's future, and the report matters more than its date.
func (c *Client) send(ctx context.Context, r report) outcome {
	form := url.Values{
		"ip":         {r.addr.String()},
		"categories": {r.categories},
		"comment":    {r.comment},
	}
	if timestamp := reportTimestamp(r.receivedAt, c.now()); timestamp != "" {
		form.Set("timestamp", timestamp)
	}
	resp, err := c.do(ctx, http.MethodPost, "/report", nil, form)
	if err == nil && resp.status == http.StatusUnprocessableEntity && form.Has("timestamp") {
		form.Del("timestamp")
		resp, err = c.do(ctx, http.MethodPost, "/report", nil, form)
	}
	switch {
	case err == nil:
		return c.classify(resp)
	case ctx.Err() != nil:
		return outcome{result: resultNotSent}
	default:
		return outcome{result: resultUnavailable, detail: err.Error()}
	}
}

func (c *Client) classify(r response) outcome {
	switch {
	case r.status == http.StatusOK:
		o := outcome{result: resultAccepted}
		if strings.TrimSpace(r.header.Get("X-RateLimit-Remaining")) == "0" {
			o.wait = retryAfter(r.header, r.body, c.now())
		}
		return o
	case r.status == http.StatusTooManyRequests && isDuplicateReport(errorDetail(r.body)):
		return outcome{result: resultDuplicate}
	case r.status == http.StatusTooManyRequests:
		return outcome{result: resultRateLimited, wait: retryAfter(r.header, r.body, c.now()), detail: c.detail(r)}
	case r.status == http.StatusUnauthorized, r.status == http.StatusForbidden:
		return outcome{result: resultKeyRejected, detail: c.detail(r)}
	case r.status >= 400 && r.status < 500:
		return outcome{result: resultRejected, detail: c.detail(r)}
	default:
		// 5xx, and answers the API never gives, such as a proxy's redirect.
		return outcome{result: resultUnavailable, detail: c.detail(r)}
	}
}

// CheckKey asks AbuseIPDB about 127.0.0.1 to find out whether it accepts the
// API key. The error wraps ErrKeyRejected for a refused key and ErrUnavailable
// when there was no usable answer. A rate limit counts as accepted, because
// AbuseIPDB counts requests per key.
func (c *Client) CheckKey(ctx context.Context) error {
	query := url.Values{"ipAddress": {"127.0.0.1"}, "maxAgeInDays": {"1"}}
	resp, err := c.do(ctx, http.MethodGet, "/check", query, nil)
	if err != nil {
		return fmt.Errorf("check API key: %w: %w", ErrUnavailable, err)
	}
	if resp.status == http.StatusTooManyRequests {
		return nil
	}
	if err := c.statusError(resp); err != nil {
		return fmt.Errorf("check API key: %w", err)
	}
	return nil
}

// ClearAddress deletes the reports the API key's account made about addr and
// returns how many there were. Reports of other accounts are not affected.
func (c *Client) ClearAddress(ctx context.Context, addr netip.Addr) (int, error) {
	query := url.Values{"ipAddress": {addr.Unmap().String()}}
	resp, err := c.do(ctx, http.MethodDelete, "/clear-address", query, nil)
	if err != nil {
		return 0, fmt.Errorf("clear address: %w: %w", ErrUnavailable, err)
	}
	if err := c.statusError(resp); err != nil {
		return 0, fmt.Errorf("clear address: %w", err)
	}
	var answer struct {
		Data struct {
			Deleted *int `json:"numReportsDeleted"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.body, &answer); err != nil {
		return 0, fmt.Errorf("clear address: decode answer: %w", err)
	}
	if answer.Data.Deleted == nil {
		return 0, errors.New("clear address: the answer has no numReportsDeleted")
	}
	return *answer.Data.Deleted, nil
}

// statusError returns nil for a 200 and an error that describes any other
// answer.
func (c *Client) statusError(r response) error {
	switch {
	case r.status == http.StatusOK:
		return nil
	case r.status == http.StatusUnauthorized, r.status == http.StatusForbidden:
		return fmt.Errorf("%w: %s", ErrKeyRejected, c.detail(r))
	case r.status >= 400 && r.status < 500:
		return errors.New(c.detail(r))
	default:
		return fmt.Errorf("%w: %s", ErrUnavailable, c.detail(r))
	}
}

// reportTimestamp formats the time a decision was received as the timestamp of
// its report. It returns "" for a report that is too recent to need one and for
// a time in the future, which AbuseIPDB refuses.
func reportTimestamp(receivedAt, now time.Time) string {
	if receivedAt.IsZero() || now.Sub(receivedAt) <= timestampMinAge {
		return ""
	}
	return receivedAt.UTC().Format(timestampFormat)
}

// retryAfterHint extracts the seconds from messages such as "Try again in 42
// seconds.". Matching on "in N second" skips other numbers in the message, such
// as "rate limit of 1000 requests".
var retryAfterHint = regexp.MustCompile(`\bin\s+(\d+)\s+second`)

// retryAfter returns how long to wait once a rate limit is reached. AbuseIPDB
// sends Retry-After (seconds) with a 429 and X-RateLimit-Reset (epoch seconds)
// with every metered answer; the message is the last resort.
func retryAfter(h http.Header, body []byte, now time.Time) time.Duration {
	if wait := positiveSeconds(h.Get("Retry-After")); wait > 0 {
		return wait
	}
	reset, err := strconv.ParseInt(strings.TrimSpace(h.Get("X-RateLimit-Reset")), 10, 64)
	if err == nil && reset > now.Unix() {
		return min(time.Unix(reset, 0).Sub(now), maxRetryAfter)
	}
	if match := retryAfterHint.FindStringSubmatch(errorDetail(body)); match != nil {
		if wait := positiveSeconds(match[1]); wait > 0 {
			return wait
		}
	}
	return defaultRetryAfter
}

// positiveSeconds parses a number of seconds, capped at maxRetryAfter. It
// returns 0 when s is not a positive number.
func positiveSeconds(s string) time.Duration {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return time.Duration(min(n, int64(maxRetryAfter/time.Second))) * time.Second
}

// isDuplicateReport reports whether the text of a 429 is AbuseIPDB's refusal of
// a second report about one address within 15 minutes, rather than a rate limit
// of the account.
func isDuplicateReport(detail string) bool {
	return strings.Contains(strings.ToLower(detail), "same ip address")
}

func errorDetail(body []byte) string {
	var answer struct {
		Errors []struct {
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(body, &answer); err != nil || len(answer.Errors) == 0 || answer.Errors[0].Detail == "" {
		return "no detail"
	}
	return answer.Errors[0].Detail
}
