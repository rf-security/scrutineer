package db

import (
	"fmt"
	"time"

	"gorm.io/gorm"
)

const minimalReportField = "minimal_report"

// Values of Finding.MinimalReportVerification.
const (
	MinimalReportVerified = "verified"     // the PoC triggered and the patch stopped it
	MinimalReportPoCOnly  = "poc_verified" // the PoC triggered; no tested patch in the report
	MinimalReportUntested = "untested"     // nothing in the report was run
	MinimalReportEdited   = "edited"       // an analyst changed the text after the skill wrote it
)

// minimalReportInputs are the finding fields the report restates. A change to
// one of them after the report was written makes the report out of date.
var minimalReportInputs = []string{
	"location", "affected", "cve_id", "ghsa_id", "suggested_fix", "minimized_reproducer",
}

// syncMinimalReport stamps a changed report. An analyst's edit was never run,
// so it drops the skill's verification.
func syncMinimalReport(tx *gorm.DB, findingID uint, report string, source FindingSource) error {
	updates := map[string]any{"minimal_report_at": time.Now()}
	if source == SourceAnalyst {
		updates["minimal_report_verification"] = MinimalReportEdited
	}
	if report == "" {
		updates = map[string]any{
			"minimal_report_at": nil, "minimal_report_commit": "", "minimal_report_verification": "",
		}
	}
	if err := tx.Model(&Finding{}).Where("id = ?", findingID).Updates(updates).Error; err != nil {
		return fmt.Errorf("stamp minimal report: %w", err)
	}
	return nil
}

// StoreMinimalReport saves a generated report with its provenance. The stamps
// are written even when the text is unchanged, so a re-run that confirms the
// stored report also refreshes it.
func StoreMinimalReport(tx *gorm.DB, findingID uint, report, commit, verification, by string) error {
	if err := WriteFindingField(tx, findingID, minimalReportField, report, SourceModel, by); err != nil {
		return err
	}
	return tx.Model(&Finding{}).Where("id = ?", findingID).Updates(map[string]any{
		"minimal_report_commit":       commit,
		"minimal_report_verification": verification,
		"minimal_report_at":           time.Now(),
	}).Error
}

// MinimalReportStale reports whether a field the report restates changed after
// the report was written.
func MinimalReportStale(gdb *gorm.DB, f Finding) (bool, error) {
	if f.MinimalReport == "" || f.MinimalReportAt == nil {
		return false, nil
	}
	var n int64
	err := gdb.Model(&FindingHistory{}).
		Where("finding_id = ? AND field IN ? AND created_at > ?", f.ID, minimalReportInputs, *f.MinimalReportAt).
		Count(&n).Error
	return n > 0, err
}
