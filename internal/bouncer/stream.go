package bouncer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/lapihttp"
)

// streamRetryDelay is the wait before another attempt at the first stream
// request.
const streamRetryDelay = 10 * time.Second

// The time one stream request may take, its body included. The first response
// carries every active decision, which a small LAPI host can need minutes for.
const (
	streamPollTimeout    = 2 * time.Minute
	streamStartupTimeout = 10 * time.Minute
)

// errAnswerLost marks a stream answer that arrived in part. The LAPI may count
// it as delivered, and then never repeats the changes it held.
var errAnswerLost = errors.New("incomplete LAPI answer")

// decisionBlock is one response of the decision stream. The remaining
// durations in it count from at, when the LAPI answered. A block can wait for
// minutes behind one that is slow to apply, so it carries that time along.
type decisionBlock struct {
	decisions *decision.StreamResponse
	at        time.Time
}

// pollStream requests the decision stream every CROWDSEC_POLL_INTERVAL and
// passes the responses to blocks until ctx ends. The next request waits until
// the last response was taken, so at most one is held, and the full list is
// requested until one was delivered.
func (b *Bouncer) pollStream(ctx context.Context, blocks chan<- decisionBlock) error {
	ticker := time.NewTicker(b.cfg.CrowdSecPollInterval)
	defer ticker.Stop()
	startup := true
	for {
		next := ticker.C
		block, err := b.requestStream(ctx, startup)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil && startup:
			b.log.Error().Err(err).Msg("failed to connect to LAPI, retrying in 10s")
			next = time.After(streamRetryDelay)
		case err != nil:
			b.log.Error().Err(err).Msg("LAPI stream request failed, retrying at the next poll")
			if errors.Is(err, errAnswerLost) {
				select {
				case b.answerLost <- struct{}{}:
				default:
				}
			}
		default:
			select {
			case <-ctx.Done():
				return ctx.Err()
			case blocks <- block:
			}
			startup = false
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-next:
		}
	}
}

// requestStream sends one decision stream request. With startup set the LAPI
// answers with every active decision instead of the changes since the last
// request.
func (b *Bouncer) requestStream(ctx context.Context, startup bool) (decisionBlock, error) {
	timeout := streamPollTimeout
	if startup {
		timeout = streamStartupTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	body, answered, err := b.getDecisions(ctx, "/v1/decisions/stream", url.Values{"startup": {strconv.FormatBool(startup)}})
	if err != nil {
		return decisionBlock{}, err
	}
	defer body.Close()
	decisions, err := decodeStream(body, streamLimits)
	if err != nil {
		return decisionBlock{}, fmt.Errorf("%w: %w", errAnswerLost, err)
	}
	return decisionBlock{decisions: decisions, at: answered}, nil
}

// getDecisions requests decisions from path and returns the response body and
// the time the LAPI answered.
//
// It asks for every decision. By default the stream reports only the longest
// one per scope, type and value, so a shorter one on the same address is never
// announced, and the end of either can go unreported while the other is
// active. The filters may reject the longest one and accept another, and each
// decision holds its own claim, which only a report of its own deletion
// releases. A LAPI older than 1.4.2 ignores the parameter.
func (b *Bouncer) getDecisions(ctx context.Context, path string, query url.Values) (io.ReadCloser, time.Time, error) {
	query.Set("dedup", "false")
	endpoint := strings.TrimRight(b.cfg.CrowdSecLAPIURL, "/") + path + "?" + query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("build decision request: %w", err)
	}
	req.Header.Set("X-Api-Key", b.cfg.CrowdSecLAPIKey)
	req.Header.Set("User-Agent", lapihttp.UserAgent(BinaryVersion))
	resp, err := b.lapiHTTP.Do(req)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("request decisions: %w", err)
	}
	// Do returns with the headers, before a large body has arrived.
	answered := time.Now()
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, time.Time{}, fmt.Errorf("request decisions: LAPI returned %s", resp.Status)
	}
	return resp.Body, answered, nil
}
