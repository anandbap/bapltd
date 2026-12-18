package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"

	"bap-edge/internal/httptransport"
)

type recoveryRecord struct {
	Epoch string     `json:"epoch"`
	Entry AuditEntry `json:"entry"`
}
type recoveryCursor struct {
	Epoch  string `json:"epoch"`
	Offset int64  `json:"offset"`
}

var archiveLocks sync.Map

func archivePath(server, log string) string {
	sum := sha256.Sum256([]byte(strings.TrimRight(server, "/")))
	return fmt.Sprintf("%s.recovery-%x.jsonl", log, sum[:8])
}

func archiveAcknowledged(server, log string, entries []AuditEntry, epoch string) error {
	path := archivePath(server, log)
	value, _ := archiveLocks.LoadOrStore(path, &sync.Mutex{})
	lock := value.(*sync.Mutex)
	lock.Lock()
	defer lock.Unlock()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, entry := range entries {
		body, err := json.Marshal(recoveryRecord{Epoch: epoch, Entry: entry})
		if err != nil {
			return err
		}
		body, err = httptransport.CaptureLocalJSON(body)
		if err != nil {
			return err
		}
		if _, err = f.Write(append(body, '\n')); err != nil {
			return err
		}
	}
	// Only remove the pending copy after its retained recovery copy is durable.
	return f.Sync()
}

var archiveReplayMu sync.Mutex

// maxRecoveryReplayBytes bounds how much of a large recovery archive is backfilled when the
// control plane restarts with a new epoch. Without a tail bound, a multi-month archive (tens of
// megabytes) floods a fresh control plane from byte 0 for hours before reaching recent sessions.
var maxRecoveryReplayBytes int64 = 4 << 20

// One bounded background batch per flush. Current-epoch records are skipped;
// only a changed control-plane instance triggers historical backfill.
func replayRecoveryArchive(server, log string) (int, error) {
	epoch := httptransport.ControlPlaneEpoch(server)
	if epoch == "" || !archiveReplayMu.TryLock() {
		return 0, nil
	}
	defer archiveReplayMu.Unlock()
	path := archivePath(server, log)
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	var cursor recoveryCursor
	if raw, err := os.ReadFile(path + ".cursor"); err == nil {
		var saved recoveryCursor
		if json.Unmarshal(raw, &saved) == nil {
			cursor = saved
		}
	}
	if cursor.Epoch != epoch {
		cursor = recoveryCursor{Epoch: epoch}
		if maxRecoveryReplayBytes > 0 && info.Size() > maxRecoveryReplayBytes {
			start := info.Size() - maxRecoveryReplayBytes
			if _, err = f.Seek(start, io.SeekStart); err != nil {
				return 0, err
			}
			// Align to the start of the next complete JSONL line.
			partial, rerr := bufio.NewReader(f).ReadBytes('\n')
			if rerr != nil && rerr != io.EOF {
				return 0, rerr
			}
			cursor.Offset = start + int64(len(partial))
		}
	}
	if cursor.Offset < 0 || cursor.Offset > info.Size() {
		cursor.Offset = 0
	}
	if _, err = f.Seek(cursor.Offset, io.SeekStart); err != nil {
		return 0, err
	}
	reader := bufio.NewReader(f)
	var entries []AuditEntry
	for scanned := 0; scanned < 5000 && len(entries) < 50; scanned++ {
		line, err := reader.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return 0, err
		}
		if len(line) == 0 {
			break
		}
		var record recoveryRecord
		if uerr := json.Unmarshal(line, &record); uerr != nil {
			return 0, fmt.Errorf("invalid retained recovery record: %w", uerr)
		}
		cursor.Offset += int64(len(line))
		if record.Epoch != epoch {
			entries = append(entries, record.Entry)
		}
		if err == io.EOF {
			break
		}
	}
	replayed := 0
	ingestURL := strings.TrimRight(server, "/") + "/api/v1/audit/ingest"
	for _, batch := range sessionUploadBatches(entries, 50) {
		payload := make([]map[string]any, 0, len(batch))
		for _, entry := range batch {
			if entry.EventID == "" {
				entry.EventID = GenerateEventID()
			}
			payload = append(payload, uploadRecord(entry))
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return replayed, err
		}
		req, err := http.NewRequest("POST", ingestURL, bytes.NewReader(body))
		if err != nil {
			return replayed, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := batchHTTPClient.Do(req)
		if err != nil {
			return replayed, err
		}
		if resp.StatusCode == http.StatusForbidden {
			_ = resp.Body.Close()
			// A session owned by an earlier enrollment cannot be reassigned; skip it
			// so it does not wedge the recovery cursor for all later sessions.
			continue
		}
		var ack HandshakeAck
		err = json.NewDecoder(resp.Body).Decode(&ack)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || !ack.ChainValid || (ack.Ingested == 0 && ack.Status != "acknowledged") {
			return replayed, fmt.Errorf("recovery backfill was not verified (HTTP %d)", resp.StatusCode)
		}
		if ack.ServerEpoch != "" && ack.ServerEpoch != epoch {
			return replayed, fmt.Errorf("control plane restarted during backfill")
		}
		replayed += len(batch)
	}
	data, err := json.Marshal(cursor)
	if err != nil {
		return replayed, err
	}
	// A torn/missing cursor causes duplicate replay, not loss; EventID dedup handles it.
	if err = os.WriteFile(path+".cursor", data, 0600); err != nil {
		return replayed, err
	}
	return replayed, nil
}

func RecoveryArchiveBytes(server, log string) int64 {
	if info, err := os.Stat(archivePath(server, log)); err == nil {
		return info.Size()
	}
	return 0
}
