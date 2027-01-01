package main

// The control plane cannot read this gateway's config files, so the gateway tells it what it protects
// and who holds each credential. Names only: no credential value is ever in a report.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"bap-gateway/internal/httptransport"
)

const reportEvery = time.Minute

func listedAPIs(configs []apiConfig) []map[string]any {
	listed := []map[string]any{}
	for _, a := range configs {
		header := a.TokenHeader
		if header == "" {
			header = "Authorization"
		}
		listed = append(listed, map[string]any{"name": a.Name, "origin": strings.TrimSuffix(a.URL, "/"),
			"credential_env": a.TokenEnv, "credential_header": header, "actions": a.Actions})
	}
	return listed
}

func resourceReport(audience string, apis *apiSet, aws *awsTable, github bool) map[string]any {
	listed := []map[string]any{}
	if apis != nil {
		listed = listedAPIs(apis.configs)
	}
	buckets := []awsBucket{}
	if aws != nil {
		for _, b := range aws.buckets {
			buckets = append(buckets, b)
		}
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i].Name < buckets[j].Name })
	return map[string]any{"gateway": audience, "apis": listed, "buckets": buckets, "github": github}
}

// reportResources sends the report now, then every period and whenever changed is signalled, until
// ctx ends. A failure is logged when it starts and does not affect what the gateway serves.
func reportResources(ctx context.Context, cfg GatewayConfig, body func() map[string]any, every time.Duration, changed <-chan struct{}) {
	if cfg.ControlPlane == "" || cfg.GatewayToken == "" {
		log.Print("[bap-gateway] Protected resources are not reported: a control plane and BAP_GATEWAY_TOKEN are needed")
		return
	}
	failing := false
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		data, err := json.Marshal(body())
		if err == nil {
			err = sendReport(ctx, cfg, data)
		}
		if err != nil && !failing {
			log.Printf("[bap-gateway] resource report not accepted: %v", err)
		}
		failing = err != nil
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-changed:
		}
	}
}

func sendReport(ctx context.Context, cfg GatewayConfig, data []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.ControlPlane+"/api/v1/gateway/resources", bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-BAP-Gateway-Token", cfg.GatewayToken)
	resp, err := httptransport.New(8 * time.Second).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("the control plane answered %d", resp.StatusCode)
	}
	return nil
}
