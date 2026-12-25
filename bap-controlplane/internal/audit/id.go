package audit

import (
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"time"
)

// UniqueSuffix ends an event ID. The time alone repeats within one clock tick and across machines,
// and a repeated ID is dropped as a duplicate.
func UniqueSuffix() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return strconv.FormatInt(time.Now().UnixNano(), 10) + "-" + hex.EncodeToString(b)
}
