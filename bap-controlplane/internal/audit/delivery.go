package audit

// Follows reports whether ev is the link after the one whose hash is previousHash, unchanged since it
// was chained. An empty previousHash means the start of the log.
func Follows(previousHash string, ev Event) bool {
	if previousHash == "" {
		previousHash = genesisHash
	}
	return ev.PreviousHash == previousHash && computeEventHash(ev) == ev.EventHash
}
