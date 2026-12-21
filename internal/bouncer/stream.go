package bouncer

import (
	"context"
	"net/http/httptrace"
	"time"

	"github.com/crowdsecurity/crowdsec/pkg/apiclient"
	"github.com/crowdsecurity/crowdsec/pkg/models"
)

// streamRetryDelay is the wait before another attempt at the first stream
// request.
const streamRetryDelay = 10 * time.Second

// decisionBlock is one response of the decision stream. The remaining
// durations in it count from at, when the LAPI answered. A block can wait for
// minutes behind one that is slow to apply, so it carries that time along.
type decisionBlock struct {
	decisions *models.DecisionsStreamResponse
	at        time.Time
}

// pollStream requests the decision stream every CROWDSEC_POLL_INTERVAL and
// passes the responses to blocks until ctx ends. It is used instead of
// StreamBouncer.Run, which does not say when a response arrived, and behaves
// like it: the next request waits until the last response was taken, so at
// most one is held, and the full list is requested until one was delivered.
func (b *Bouncer) pollStream(ctx context.Context, blocks chan<- decisionBlock) error {
	ticker := time.NewTicker(b.streamBnc.TickerIntervalDuration)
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
	var answered time.Time
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotFirstResponseByte: func() { answered = time.Now() },
	})
	decisions, _, err := b.streamBnc.APIClient.Decisions.GetStream(ctx, apiclient.DecisionsStreamOpts{Startup: startup})
	if err != nil {
		return decisionBlock{}, err
	}
	return decisionBlock{decisions: decisions, at: answered}, nil
}
