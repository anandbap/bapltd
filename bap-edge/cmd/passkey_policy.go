package cmd

import (
	"context"
	"errors"
	"net/http"
	"sync"

	"bap-edge/internal/authz"
	"bap-edge/internal/passkey"
	"bap-edge/internal/policystore"
)

func init() {
	authz.ApprovalPolicy = func() (string, []passkey.Key) {
		return policystore.New("").ApprovalPolicy()
	}
	// Asked once per process. Any answer short of a transport error or a 5xx is "online".
	authz.Offline = sync.OnceValue(func() bool {
		var answer struct{}
		err := approvalCall(context.Background(), http.MethodGet, approvalServerURL()+passkeyRequestsPath+"/reachable", nil, &answer)
		return errors.Is(err, errControlPlaneDown)
	})
}
