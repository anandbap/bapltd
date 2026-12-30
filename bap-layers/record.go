package layers

// Record is a decision as an audit event carries it.
type Record struct {
	Level       string `json:"level"`
	Control     string `json:"control"`
	Source      string `json:"source"`
	Node        string `json:"node,omitempty"`
	Version     uint64 `json:"version,omitempty"`
	ExceptionID string `json:"exception_id,omitempty"`
	Next        string `json:"next,omitempty"`
}

// Record returns the decision in the form an audit event carries.
func (d Decision) Record() Record {
	return Record{Level: d.Level.String(), Control: d.Control, Source: string(d.Source), Node: d.Node,
		Version: d.Version, ExceptionID: d.ExceptionID, Next: d.Next()}
}
