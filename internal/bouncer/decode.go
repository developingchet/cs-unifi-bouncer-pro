package bouncer

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/developingchet/cs-unifi-bouncer-pro/internal/decision"
)

// decodeLimits bounds one decision response, so a broken or hostile LAPI
// cannot exhaust the memory of the bouncer.
type decodeLimits struct {
	// body is the most bytes read.
	body int64
	// decisions is the most decisions in one list. Each decoded decision
	// costs over 100 bytes however short its JSON is, so a list of near-empty
	// objects that fits under body could still decode to gigabytes. It sits
	// above what body holds of realistic decisions.
	decisions int
}

var (
	// resyncLimits: a decision as the LAPI encodes it is around 200 bytes, so
	// 64 MiB holds about 300k decisions, twice a ~150k-decision community
	// blocklist.
	resyncLimits = decodeLimits{body: 64 << 20, decisions: 500_000}
	// streamLimits are wider: without the first response the bouncer cannot
	// start, while a resync that is refused only waits for the next one.
	streamLimits = decodeLimits{body: 256 << 20, decisions: 2_000_000}
)

var errResponseTooLarge = errors.New("response too large")

// cappedReader fails once more than max bytes have been read, so an oversized
// body is an error rather than a silently truncated list.
type cappedReader struct {
	r    io.Reader
	left int64
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.left < 0 {
		return 0, errResponseTooLarge
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	if c.left < 0 {
		return n, errResponseTooLarge
	}
	return n, err
}

// decisionDecoder reads decisions one at a time, so the raw JSON is never held
// in memory next to the decoded decisions, and shares the few distinct types,
// scopes, origins and scenarios between them.
type decisionDecoder struct {
	json   *json.Decoder
	limits decodeLimits
	shared map[string]*string
}

func newDecisionDecoder(r io.Reader, limits decodeLimits) *decisionDecoder {
	return &decisionDecoder{
		json:   json.NewDecoder(&cappedReader{r: r, left: limits.body}),
		limits: limits,
		shared: make(map[string]*string),
	}
}

// decodeDecisions parses the LAPI's decision list. The LAPI answers "null"
// when there are no active decisions. A list over limits, or anything after
// it, is an error.
func decodeDecisions(r io.Reader, limits decodeLimits) ([]*decision.Decision, error) {
	d := newDecisionDecoder(r, limits)
	decisions, err := d.list()
	if err == nil {
		err = d.end()
	}
	if err != nil {
		return nil, d.wrap("decision list", err)
	}
	return decisions, nil
}

// decodeStream parses one response of the LAPI's decision stream. Members
// other than the two lists are ignored.
func decodeStream(r io.Reader, limits decodeLimits) (*decision.StreamResponse, error) {
	d := newDecisionDecoder(r, limits)
	response, err := d.stream()
	if err == nil {
		err = d.end()
	}
	if err != nil {
		return nil, d.wrap("decision stream", err)
	}
	return response, nil
}

func (d *decisionDecoder) wrap(what string, err error) error {
	if errors.Is(err, errResponseTooLarge) {
		return fmt.Errorf("%s exceeds %d MiB", what, d.limits.body>>20)
	}
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("decode %s: %w", what, err)
}

func (d *decisionDecoder) stream() (*decision.StreamResponse, error) {
	tok, err := d.json.Token()
	if err != nil {
		return nil, err
	}
	if tok != json.Delim('{') {
		return nil, fmt.Errorf("expected a JSON object, got %v", tok)
	}
	response := &decision.StreamResponse{}
	for d.json.More() {
		key, err := d.json.Token()
		if err != nil {
			return nil, err
		}
		switch key {
		case "new":
			response.New, err = d.list()
		case "deleted":
			response.Deleted, err = d.list()
		default:
			var ignored json.RawMessage
			err = d.json.Decode(&ignored)
		}
		if err != nil {
			return nil, err
		}
	}
	_, err = d.json.Token() // the closing brace
	return response, err
}

func (d *decisionDecoder) list() ([]*decision.Decision, error) {
	tok, err := d.json.Token()
	if err != nil || tok == nil {
		return nil, err
	}
	if tok != json.Delim('[') {
		return nil, fmt.Errorf("expected a JSON array, got %v", tok)
	}
	var decisions []*decision.Decision
	for d.json.More() {
		if len(decisions) == d.limits.decisions {
			return nil, fmt.Errorf("more than %d decisions", d.limits.decisions)
		}
		var item decision.Decision
		if err := d.json.Decode(&item); err != nil {
			return nil, err
		}
		item.Type, item.Scope = d.share(item.Type), d.share(item.Scope)
		item.Origin, item.Scenario = d.share(item.Origin), d.share(item.Scenario)
		decisions = append(decisions, &item)
	}
	_, err = d.json.Token() // the closing bracket
	return decisions, err
}

// maxShared bounds the strings kept for sharing.
const maxShared = 4096

// share returns the first string decoded with the value of s.
func (d *decisionDecoder) share(s *string) *string {
	if s == nil {
		return nil
	}
	if first, ok := d.shared[*s]; ok {
		return first
	}
	if len(d.shared) < maxShared {
		d.shared[*s] = s
	}
	return s
}

// end fails unless only whitespace follows the decoded value. A response with
// data after it is malformed and is not applied.
func (d *decisionDecoder) end() error {
	_, err := d.json.Token()
	switch {
	case err == io.EOF:
		return nil
	case err != nil:
		return err
	default:
		return errors.New("unexpected data after the response")
	}
}
