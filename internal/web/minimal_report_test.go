package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"scrutineer/internal/db"
)

const testMinimalReport = "# Slice panic\n\nShort text.\n\n## PoC\n\n```sh\n./parse < tiny.bin\n```"

func postFindingForm(t *testing.T, s *Server, path string, form url.Values) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	asOperator(req)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("POST %s: status %d: %s", path, w.Code, w.Body)
	}
}

func storeTestMinimalReport(t *testing.T, s *Server, id uint) {
	t.Helper()
	if err := db.StoreMinimalReport(s.DB, id, testMinimalReport, "abc123", db.MinimalReportVerified, minimalReportSkillName); err != nil {
		t.Fatal(err)
	}
}

func TestFindingShow_minimalReportIsTheDefaultTab(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := seedFindingForForm(t, s)
	page := func() string {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, localReq(http.MethodGet, fmt.Sprintf("/findings/%d", f.ID)))
		if w.Code != http.StatusOK {
			t.Fatalf("status %d", w.Code)
		}
		return w.Body.String()
	}
	const analysisShown = `aria-labelledby="ft-analysis" class="pt-2">`
	if body := page(); !strings.Contains(body, analysisShown) || !strings.Contains(body, "Generate minimal report") {
		t.Error("finding without a report must open on Analysis and offer to generate one")
	}
	storeTestMinimalReport(t, s, f.ID)
	body := page()
	if strings.Contains(body, analysisShown) || !strings.Contains(body, `aria-labelledby="ft-report" class="pt-2">`) {
		t.Error("finding with a report must open on Report")
	}
	for _, want := range []string{"PoC and patch tested", "./parse &lt; tiny.bin", "Regenerate"} {
		if !strings.Contains(body, want) {
			t.Errorf("page missing %q", want)
		}
	}
	if strings.Contains(body, "Out of date") {
		t.Error("fresh report shown as out of date")
	}
	if err := db.WriteFindingField(s.DB, f.ID, "affected", "< 2.0", db.SourceAnalyst, ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(page(), "Out of date") {
		t.Error("changing affected did not mark the report out of date")
	}
	storeTestMinimalReport(t, s, f.ID)
	if strings.Contains(page(), "Out of date") {
		t.Error("a re-run confirming the same text left the report out of date")
	}
}

func TestFindingMinimalReport_editDropsVerification(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := seedFindingForForm(t, s)
	storeTestMinimalReport(t, s, f.ID)
	path := fmt.Sprintf("/findings/%d/minimal-report/edit", f.ID)

	postFindingForm(t, s, path, url.Values{"minimal_report": {testMinimalReport}})
	var got db.Finding
	s.DB.First(&got, f.ID)
	if got.MinimalReportVerification != db.MinimalReportVerified {
		t.Errorf("saving unchanged text changed verification to %q", got.MinimalReportVerification)
	}
	postFindingForm(t, s, path, url.Values{"minimal_report": {"# Mine\r\n\r\ntext"}})
	s.DB.First(&got, f.ID)
	if got.MinimalReport != "# Mine\n\ntext" || got.MinimalReportVerification != db.MinimalReportEdited {
		t.Errorf("report = %q, verification = %q", got.MinimalReport, got.MinimalReportVerification)
	}
	postFindingForm(t, s, path, url.Values{"minimal_report": {""}})
	got = db.Finding{}
	s.DB.First(&got, f.ID)
	if got.MinimalReport != "" || got.MinimalReportVerification != "" || got.MinimalReportCommit != "" || got.MinimalReportAt != nil {
		t.Errorf("clearing the report left %q %q %v", got.MinimalReportVerification, got.MinimalReportCommit, got.MinimalReportAt)
	}
}

func TestFindingMinimalReport_exports(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	f := setUpBundleFinding(t, s, true)
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, localReq(http.MethodGet, fmt.Sprintf("/findings/%d/%s", f.ID, path)))
		return w
	}
	if w := get(minimalReportFile); w.Code != http.StatusNotFound {
		t.Errorf("status without a report = %d", w.Code)
	}
	if _, ok := readArchive(t, get("bundle.tar.gz").Body.Bytes())[minimalReportFile]; ok {
		t.Error("bundle carries an empty minimal report")
	}
	storeTestMinimalReport(t, s, f.ID)
	if w := get(minimalReportFile); w.Body.String() != testMinimalReport+"\n" {
		t.Errorf("download = %q", w.Body)
	}
	if got := string(readArchive(t, get("bundle.tar.gz").Body.Bytes())[minimalReportFile]); got != testMinimalReport+"\n" {
		t.Errorf("bundle entry = %q", got)
	}
}

func TestMinimalReportRunsAutomatically(t *testing.T) {
	seed := func(t *testing.T) (*Server, uint, func(findingID uint) int64, func(string) *db.Finding, func()) {
		s, done, _, newFinding := chainTestSetup(t)
		s.MinimalReportAuto = true
		skill := db.Skill{Name: minimalReportSkillName, OutputFile: "report.json", OutputKind: "minimal_report", Version: 1, Active: true}
		s.DB.Create(&skill)
		count := func(id uint) (n int64) {
			s.DB.Model(&db.Scan{}).Where("finding_id = ? AND skill_id = ?", id, skill.ID).Count(&n)
			return n
		}
		return s, skill.ID, count, newFinding, done
	}
	t.Run("true positive", func(t *testing.T) {
		s, _, count, newFinding, done := seed(t)
		defer done()
		f := newFinding("Medium")
		s.autoChainVerifyAfterRevalidate(nil, f, "uncertain", "Medium")
		if n := count(f.ID); n != 0 {
			t.Fatalf("uncertain verdict queued %d reports", n)
		}
		for range 2 {
			s.autoChainVerifyAfterRevalidate(nil, f, "true_positive", "Medium")
		}
		if n := count(f.ID); n != 1 {
			t.Errorf("true positive queued %d reports, want 1", n)
		}
	})
	t.Run("off by default", func(t *testing.T) {
		s, _, count, newFinding, done := seed(t)
		defer done()
		s.MinimalReportAuto = false
		f := newFinding("High")
		s.autoChainVerifyAfterRevalidate(nil, f, "true_positive", "High")
		postFindingForm(t, s, fmt.Sprintf("/findings/%d/status", f.ID), url.Values{"status": {string(db.FindingTriaged)}})
		if n := count(f.ID); n != 0 {
			t.Errorf("queued %d reports, want 0", n)
		}
	})
	t.Run("skips stored reports and closed findings", func(t *testing.T) {
		s, _, count, newFinding, done := seed(t)
		defer done()
		stored, closed := newFinding("High"), newFinding("High")
		storeTestMinimalReport(t, s, stored.ID)
		s.DB.Model(closed).Update("status", db.FindingDuplicate)
		for _, f := range []*db.Finding{stored, closed} {
			s.autoChainVerifyAfterRevalidate(nil, f, "true_positive", "High")
			if n := count(f.ID); n != 0 {
				t.Errorf("finding %d queued %d reports, want 0", f.ID, n)
			}
		}
	})
	t.Run("triaged", func(t *testing.T) {
		s, _, count, newFinding, done := seed(t)
		defer done()
		f := newFinding("High")
		path := fmt.Sprintf("/findings/%d/status", f.ID)
		postFindingForm(t, s, path, url.Values{"status": {string(db.FindingEnriched)}})
		if n := count(f.ID); n != 0 {
			t.Fatalf("enriched queued %d reports", n)
		}
		postFindingForm(t, s, path, url.Values{"status": {string(db.FindingTriaged)}})
		if n := count(f.ID); n != 1 {
			t.Errorf("triaged queued %d reports, want 1", n)
		}
	})
}
