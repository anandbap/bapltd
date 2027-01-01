package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bap-controlplane/internal/audit"
)

func TestAuditExportDownloadsWithoutPrompts(t *testing.T) {
	s, _ := promptFixture(t)
	w := withAdminToken(s, http.MethodGet, auditExportPath, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Disposition"), "bap-audit-1-") {
		t.Fatalf("%d %v %s", w.Code, w.Header(), w.Body)
	}
	if strings.Contains(w.Body.String(), "SECRET-MARKER") {
		t.Fatalf("prompt text in the export: %s", w.Body)
	}
	if m, err := audit.VerifyExport(strings.NewReader(w.Body.String()), ""); err != nil || m.Count == 0 {
		t.Fatalf("%+v %v", m, err)
	}
	events := s.auditStore.List(1)
	if events[0].Executable != "audit.export" || events[0].UserEmail != "admin token" {
		t.Fatalf("the export is not on the record: %+v", events[0])
	}
}

func TestAuditExportIsForAdministrators(t *testing.T) {
	s, cookie := promptFixture(t)
	for name, w := range map[string]*httptest.ResponseRecorder{
		"nobody":  serve(s, "GET", auditExportPath, nil, nil),
		"viewer":  serve(s, "GET", auditExportPath, nil, cookie("v@example.test", roleViewer)),
		"enclave": serve(s, "GET", auditExportPath, nil, cookie("e@example.test", roleEnclave)),
	} {
		if w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
}

func TestAuditExportNotRecordedSendsNothing(t *testing.T) {
	s := setupTestServer()
	s.auditStore = nil
	w := httptest.NewRecorder()
	s.handleExportAudit(w, httptest.NewRequest(http.MethodGet, auditExportPath, nil))
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Content-Disposition") != "" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestAuditExportRefusesBadInput(t *testing.T) {
	s, _ := promptFixture(t)
	for _, query := range []string{"?format=xml", "?after=-1", "?after=x"} {
		if w := withAdminToken(s, http.MethodGet, auditExportPath+query, ""); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", query, w.Code)
		}
	}
	if w := withAdminToken(s, http.MethodPost, auditExportPath, "{}"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
}
