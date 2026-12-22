package bouncer

import (
	"time"

	"github.com/rs/zerolog"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/metrics"
	"github.com/developingchet/cs-unifi-bouncer-pro/internal/storage"
)

// streamCheckpoint is the key of the checkpoint for the last stream response.
const streamCheckpoint = "stream"

// pullSaveInterval is how long an unchanged ban database goes without a write
// for the time of the last stream response. Each write costs a disk sync, and
// most polls bring no decisions.
const pullSaveInterval = 10 * time.Minute

// pullCheckpoint records when a stream response was last processed: always in
// the metric, and in the database after a response with decisions, every
// pullSaveInterval, and at shutdown.
type pullCheckpoint struct {
	store  storage.Store
	log    zerolog.Logger
	dryRun bool

	last, saved time.Time
}

func (p *pullCheckpoint) done(changed bool) {
	metrics.StreamPull.SetToCurrentTime()
	p.last = time.Now()
	if changed || p.last.Sub(p.saved) >= pullSaveInterval {
		p.save()
	}
}

func (p *pullCheckpoint) save() {
	if p.dryRun || p.last.Equal(p.saved) {
		return
	}
	if err := p.store.SaveCheckpoint(streamCheckpoint, storage.Checkpoint{At: p.last.UTC()}); err != nil {
		p.log.Warn().Err(err).Msg("save stream timestamp")
		return
	}
	p.saved = p.last
}

// liveCheckpoints returns the stored checkpoints with the time of the last
// stream response, which the database can hold an older value of.
func liveCheckpoints(store storage.Store) (map[string]storage.Checkpoint, error) {
	checkpoints, err := store.Checkpoints()
	if err != nil {
		return nil, err
	}
	pull, err := metrics.LastStreamPull()
	if err != nil {
		return nil, err
	}
	if stored := checkpoints[streamCheckpoint]; pull.After(stored.At) {
		stored.At = pull
		checkpoints[streamCheckpoint] = stored
	}
	return checkpoints, nil
}
