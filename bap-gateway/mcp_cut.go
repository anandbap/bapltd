package main

// A tool call or event stream stays open for minutes, so it is checked again while it runs and cut
// when the token stops being good (backlog B23). With the control plane reachable a revocation stops
// the stream within mcpRecheckEvery plus one check; without it, within mcpOfflineLimit plus one.

import (
	"context"
	"log"
	"net/url"
	"time"
)

var (
	mcpRecheckEvery = 2 * time.Second
	mcpOfflineLimit = 20 * time.Second
)

// watchMCPCall cancels the request when the control plane no longer answers for its token. The
// returned function stops the watch.
func watchMCPCall(ctx context.Context, cfg GatewayConfig, token, resource string) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	every, offline := mcpRecheckEvery, mcpOfflineLimit
	go func() {
		tick := time.NewTicker(every)
		defer tick.Stop()
		confirmed := time.Now()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			who, err := askAboutMCPToken(cfg, token, "", url.Values{"bap_recheck": {"true"}})
			switch {
			case err == nil && who.Active && who.Aud == resource:
				confirmed = time.Now()
				continue
			case err != nil && time.Since(confirmed) < offline:
				continue
			}
			log.Printf("[bap-gateway] cutting an open MCP stream: the token can no longer be confirmed")
			cancel()
			return
		}
	}()
	return ctx, cancel
}
