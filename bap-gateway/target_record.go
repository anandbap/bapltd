package main

import (
	"net/url"
	"strings"

	"bap-gateway/internal/egress"
)

// recordedTarget is how an egress target appears in the gateway's logs and audit events. An address
// can carry a secret in its user information, its query and, for a webhook, its path. So the path is
// recorded only where it names a repository, bucket or webhook whose secret is already removed.
// Everything else is recorded as scheme and host.
func recordedTarget(targetURL string, extraction egress.ExtractionResult) string {
	switch extraction.Service {
	case "github", "aws_s3", "slack":
		// An established tenant means the canonical resource was built from the parts above.
		if extraction.TenantID != "" {
			return extraction.CanonicalResource
		}
	}
	u, err := url.Parse(targetURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[target withheld]"
	}
	return u.Scheme + "://" + u.Host
}

// recordedReason keeps the kind of a grant refusal. The rest of the message can repeat the resource.
func recordedReason(reason string) string {
	kind, _, _ := strings.Cut(reason, ":")
	return kind
}
