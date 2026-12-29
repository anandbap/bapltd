package authz

import (
	"os"
	"strings"
)

func strictReadsForced() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("BAP_ZSP_STRICT_READS"))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}
