package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log"
	"strconv"
	"sync"
	"time"
)

// errTelemetryUnreachable marks a failure worth trying again.
var errTelemetryUnreachable = errors.New("control plane unreachable for telemetry")

type queuedAudit struct {
	controlPlane string
	data         []byte
}

var (
	auditQueue   = make(chan queuedAudit, 1000)
	auditWorkers sync.Once
)

// queueAudit sends an event to the control plane in the background. The queue is bounded: when it is
// full the event stays in the local audit file only, and the gateway says so.
func queueAudit(controlPlane string, data []byte) {
	auditWorkers.Do(func() {
		for range 4 {
			go func() {
				for event := range auditQueue {
					deliverAudit(event)
				}
			}()
		}
	})
	select {
	case auditQueue <- queuedAudit{controlPlane, data}:
	default:
		log.Print("[bapgateway] audit queue full: event kept in the local audit file only")
	}
}

// deliverAudit retries for about 15 seconds while the control plane cannot be reached.
func deliverAudit(event queuedAudit) {
	for wait := time.Second; ; wait *= 2 {
		err := sendPEPTelemetry(event.controlPlane, event.data)
		if !errors.Is(err, errTelemetryUnreachable) {
			return
		}
		if wait > 8*time.Second {
			log.Printf("[bapgateway] audit event not delivered, kept in the local audit file: %v", err)
			return
		}
		time.Sleep(wait)
	}
}

// uniqueSuffix ends an event ID: the time alone repeats within one clock tick and across gateways.
func uniqueSuffix() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return strconv.FormatInt(time.Now().UnixNano(), 10) + "-" + hex.EncodeToString(b)
}
