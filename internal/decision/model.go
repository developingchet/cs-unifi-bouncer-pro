package decision

// Decision is a CrowdSec decision as the LAPI encodes it. A pointer field is
// nil when the LAPI left it out. Equal values may share one string, so the
// fields must not be written through.
type Decision struct {
	ID       int64   `json:"id,omitempty"`
	UUID     string  `json:"uuid,omitempty"`
	Origin   *string `json:"origin"`
	Type     *string `json:"type"`
	Scope    *string `json:"scope"`
	Value    *string `json:"value"`
	Duration *string `json:"duration"`
	Scenario *string `json:"scenario"`
}

// StreamResponse is one response of the LAPI's decision stream.
type StreamResponse struct {
	New     []*Decision `json:"new"`
	Deleted []*Decision `json:"deleted"`
}
