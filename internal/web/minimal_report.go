package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"scrutineer/internal/db"
)

const minimalReportFile = "minimal-report.md"

func (s *Server) findingMinimalReportRun(w http.ResponseWriter, r *http.Request) {
	s.runFindingSkill(w, r, minimalReportSkillName, true)
}

// findingMinimalReportSave persists an analyst's edit, which drops the
// report's verification (see db.WriteFindingField).
func (s *Server) findingMinimalReportSave(w http.ResponseWriter, r *http.Request) {
	f, ok := loadByID[db.Finding](s, w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	report := strings.TrimSpace(strings.ReplaceAll(r.FormValue("minimal_report"), "\r\n", "\n"))
	if err := db.WriteFindingField(s.DB.WithContext(r.Context()), f.ID, "minimal_report", report, db.SourceAnalyst, ""); err != nil {
		http.Error(w, err.Error(), findingWriteErrorStatus(err, http.StatusUnprocessableEntity))
		return
	}
	s.redirect(w, r, fmt.Sprintf("/findings/%d", f.ID))
}

func (s *Server) findingMinimalReportMarkdown(w http.ResponseWriter, r *http.Request) {
	f, ok := loadByID[db.Finding](s, w, r)
	if !ok {
		return
	}
	if f.MinimalReport == "" {
		http.Error(w, "no minimal report stored for this finding", http.StatusNotFound)
		return
	}
	var repo db.Repository
	s.DB.First(&repo, f.RepositoryID)
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+findingMinimalReportFilename(&repo, &f)+`"`)
	_, _ = w.Write([]byte(f.MinimalReport + "\n"))
}

func findingMinimalReportFilename(repo *db.Repository, f *db.Finding) string {
	return fmt.Sprintf("%s-finding-%d-minimal.md", sanitiseFilename(repo.Name), f.ID)
}

// enqueueMinimalReportForFinding queues a report for a finding that was
// confirmed or triaged, when MinimalReportAuto is on. A stored report is never
// replaced automatically: it may carry an analyst's edits, and regenerating is
// one click. Closed findings and a missing skill are skipped, and errors only
// logged, as for the other chains.
func (s *Server) enqueueMinimalReportForFinding(ctx context.Context, findingID uint, profile string) {
	if !s.MinimalReportAuto {
		return
	}
	var f db.Finding
	if err := s.DB.WithContext(ctx).Select("id", "repository_id", "status", "minimal_report").First(&f, findingID).Error; err != nil {
		s.Log.Warn("auto-chain minimal report: load finding", "finding", findingID, "err", err)
		return
	}
	if f.MinimalReport != "" {
		return
	}
	switch f.Status {
	case db.FindingNew, db.FindingEnriched, db.FindingTriaged, db.FindingReady, db.FindingReported, db.FindingAcknowledged:
	default:
		return
	}
	var skill db.Skill
	if err := s.DB.Where("name = ? AND active = ?", minimalReportSkillName, true).First(&skill).Error; err != nil {
		return
	}
	if err := s.enqueueFindingScopedSkillIfIdle(ctx, f.RepositoryID, f.ID, skill.ID, ScanOpts{Profile: profile}); err != nil {
		s.Log.Warn("auto-chain minimal report",
			"finding", f.ID, "repo", f.RepositoryID, "skill", minimalReportSkillName, "err", err)
	}
}

// minimalReportState is what the finding page's Report tab shows around the text.
type minimalReportState struct {
	InFlight     bool
	Stale        bool
	Verification string
}

func (s *Server) minimalReportState(f db.Finding) minimalReportState {
	_, inFlight := s.openFindingSkillScan(f.ID, minimalReportSkillName)
	stale, err := db.MinimalReportStale(s.DB, f)
	if err != nil {
		s.Log.Warn("check minimal report age", "finding", f.ID, "err", err)
	}
	return minimalReportState{InFlight: inFlight, Stale: stale, Verification: minimalReportVerificationLabel(f.MinimalReportVerification)}
}

func minimalReportVerificationLabel(verification string) string {
	switch verification {
	case db.MinimalReportVerified:
		return "PoC and patch tested"
	case db.MinimalReportPoCOnly:
		return "PoC tested"
	case db.MinimalReportEdited:
		return "Edited since tested"
	default:
		return "Not tested"
	}
}
