package blocklist

import (
	"errors"
	"fmt"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/logger"
)

// Refusal describes a feed response whose content was refused.
type Refusal struct {
	Host   string // host of the feed URL, which may carry a token elsewhere
	Source string // claim source, as in the feed metrics
	Reason string
}

// refusedError marks a response that arrived but cannot be used, as opposed to
// a failed download, which the next fetch usually repairs by itself.
type refusedError struct{ reason string }

func (e refusedError) Error() string { return e.reason }

func refuse(format string, args ...any) error {
	return refusedError{fmt.Sprintf(format, args...)}
}

// reportRefusal passes err to OnRefused when it is about the feed's content.
func (m *Manager) reportRefusal(feed Feed, err error) {
	var refused refusedError
	if m.OnRefused == nil || !errors.As(err, &refused) {
		return
	}
	m.OnRefused(Refusal{Host: logger.SafeHost(feed.URL), Source: feed.sourceKey(), Reason: refused.reason})
}
