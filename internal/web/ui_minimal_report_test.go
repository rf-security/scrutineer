package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"scrutineer/internal/db"
)

func TestUIFindingMinimalReport(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := uiActSeed(t, s)
	path := fmt.Sprintf("/api/v1/ui/findings/%d", f.ID)
	exported := func(detail map[string]any) bool {
		_, ok := detail["exports"].(map[string]any)["minimal_report_md"]
		return ok
	}
	if d := getUI(t, s, path); exported(d) || d["minimal_report_stale"] != false {
		t.Errorf("finding without a report: exports %v, stale %v", d["exports"], d["minimal_report_stale"])
	}

	storeTestMinimalReport(t, s, f.ID)
	d := getUI(t, s, path)
	if d["minimal_report"] != testMinimalReport || d["minimal_report_verification"] != db.MinimalReportVerified || !exported(d) {
		t.Errorf("detail = %v, %v, %v", d["minimal_report"], d["minimal_report_verification"], d["exports"])
	}
	requireSchemaCovers(t, loadSpecSchemas(t), "UIFindingDetail", d)

	w := patchFinding(t, s, f.ID, map[string]any{"fields": map[string]string{"minimal_report": "# Mine\r\ntext"}}, nil)
	fields := decodeUIJSON[map[string]any](t, w, http.StatusOK)["fields"].(map[string]any)
	if fields["minimal_report"] != "# Mine\ntext" || fields["minimal_report_verification"] != db.MinimalReportEdited {
		t.Errorf("patched fields = %v", fields)
	}
	patchFinding(t, s, f.ID, map[string]any{"fields": map[string]string{"affected": "< 2"}}, nil)
	if d := getUI(t, s, path); d["minimal_report_stale"] != true {
		t.Error("changing affected did not mark the report out of date")
	}
}

// Every way of triaging a finding goes through applyFindingStatus, so the v2
// status and batch endpoints queue the report as the classic form does, once.
func TestUITriageQueuesMinimalReport(t *testing.T) {
	for name, triage := range map[string]func(*testing.T, *Server, uint) *httptest.ResponseRecorder{
		"status": func(t *testing.T, s *Server, id uint) *httptest.ResponseRecorder {
			return serveUI(t, s, operatorReq(t, http.MethodPost, uiActPath(id, "status"), map[string]any{"status": "triaged"}))
		},
		"batch": func(t *testing.T, s *Server, id uint) *httptest.ResponseRecorder {
			return serveUI(t, s, operatorReq(t, http.MethodPost, "/api/v1/ui/findings/batch",
				map[string]any{"ids": []uint{id}, "set": map[string]string{"status": "triaged"}}))
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, done := newTestServer(t)
			defer done()
			f := uiActSeed(t, s)
			uiActSkill(t, s, minimalReportSkillName)
			s.MinimalReportAuto = true
			if w := triage(t, s, f.ID); w.Code != http.StatusOK {
				t.Fatalf("status %d: %s", w.Code, w.Body)
			}
			if n := len(uiActQueuedScans(t, s, f.ID, minimalReportSkillName)); n != 1 {
				t.Errorf("queued %d reports, want 1", n)
			}
			assertQueuedJobCount(t, s, 1)
		})
	}
}

func TestUIEventsMinimalReportRefreshesFinding(t *testing.T) {
	s, srv := newUIEventServer(t)
	repo := seedUIRepo(t, s.DB, "ev")
	src := seedUIScan(t, s.DB, repo, db.ScanDone, deepDiveSkillName)
	f := seedUIFinding(t, s.DB, src, "Overflow", db.FindingTriaged)
	scan := seedUIScan(t, s.DB, repo, db.ScanDone, minimalReportSkillName)
	if err := s.DB.Model(&scan).Update("finding_id", f.ID).Error; err != nil {
		t.Fatal(err)
	}
	events := openSSE(t, srv, "/api/v1/ui/events?events=scan,finding")
	s.publishScanRow(&scan)
	events.next(t)
	if got := events.next(t).json(t); got["id"] != float64(f.ID) || fmt.Sprint(got[uiEventFieldsKey]) != "[minimal_report]" {
		t.Errorf("finding event = %v", got)
	}
}
