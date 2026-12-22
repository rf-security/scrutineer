package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"gorm.io/gorm"

	"scrutineer/internal/db"
)

const (
	minimalReportSkillName = "minimal-report"
	minimalReportKind      = "minimal_report"

	minimalReportComplete      = "complete"
	minimalReportNotReproduced = "not_reproduced"
	minimalReportNotAttempted  = "not_attempted"

	minimalReportMaxBytes = 64 << 10
	minFenceLength        = 3
)

type minimalReportPoC struct {
	Language string `json:"language"`
	Code     string `json:"code"`
	Setup    string `json:"setup"`
	Run      string `json:"run"`
	Result   string `json:"result"`
}

type minimalReportCorrection struct {
	Field     string `json:"field"`
	Current   string `json:"current"`
	Corrected string `json:"corrected"`
	Evidence  string `json:"evidence"`
}

type minimalReportOutput struct {
	Status    string `json:"status"`
	Preflight struct {
		Classification string `json:"classification"`
		Justification  string `json:"justification"`
	} `json:"preflight"`
	Title        string            `json:"title"`
	Package      string            `json:"package"`
	Affected     string            `json:"affected_versions"`
	Location     string            `json:"location"`
	PublicID     string            `json:"public_id"`
	Description  string            `json:"description"`
	PoC          *minimalReportPoC `json:"poc"`
	Patch        string            `json:"patch"`
	BaseCommit   string            `json:"base_commit"`
	Verification struct {
		PoC   string `json:"poc"`
		Patch string `json:"patch"`
	} `json:"verification"`
	Corrections []minimalReportCorrection `json:"corrections"`
	Notes       string                    `json:"notes"`
}

// parseMinimalReportOutput assembles the report from the skill's parts, so its
// shape never depends on the model, and stores it on the finding. A run that
// did not produce a report leaves any earlier one in place. Corrections to the
// finding go to a note: the analyst decides whether to apply them.
func (w *Worker) parseMinimalReportOutput(ctx context.Context, scan *db.Scan, report string, emit func(Event)) error {
	if scan.FindingID == nil {
		return fmt.Errorf("minimal-report scan has no finding_id")
	}
	var result minimalReportOutput
	if err := json.Unmarshal([]byte(report), &result); err != nil {
		return fmt.Errorf("parse minimal report: %w", err)
	}
	var body, verification, patchReason string
	switch result.Status {
	case minimalReportComplete:
		if err := checkMinimalReport(&result); err != nil {
			return err
		}
		var err error
		if patchReason, err = w.minimalReportPatchReason(ctx, scan, result); err != nil {
			return err
		}
		if patchReason != "" {
			result.Patch = ""
		}
		verification = minimalReportVerification(result)
		body = renderMinimalReport(result)
		if len(body) > minimalReportMaxBytes {
			return fmt.Errorf("minimal report is %d bytes, limit %d", len(body), minimalReportMaxBytes)
		}
	case minimalReportNotReproduced, minimalReportNotAttempted:
	default:
		return fmt.Errorf("minimal report has unknown status %q", result.Status)
	}
	err := db.FindingWriteTransaction(w.DB, *scan.FindingID, func(tx *gorm.DB) error {
		if body != "" {
			if err := db.StoreMinimalReport(tx, *scan.FindingID, body, scan.Commit, verification, minimalReportSkillName); err != nil {
				return fmt.Errorf("store minimal report: %w", err)
			}
		}
		if _, err := db.AddFindingNote(tx, *scan.FindingID, minimalReportNote(result, verification, patchReason), minimalReportSkillName); err != nil {
			return fmt.Errorf("add minimal-report note: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	emit(Event{Kind: KindText, Text: fmt.Sprintf("finding %d minimal-report: %s (stored=%v)", *scan.FindingID, result.Status, body != "")})
	return nil
}

// checkMinimalReport re-checks the schema's rules: a report that fails repair
// is still parsed.
func checkMinimalReport(r *minimalReportOutput) error {
	for _, f := range []struct{ name, value string }{
		{"title", r.Title}, {"package", r.Package}, {"location", r.Location}, {"description", r.Description},
	} {
		if strings.TrimSpace(f.value) == "" {
			return fmt.Errorf("minimal report is complete but has no %s", f.name)
		}
	}
	if r.PoC != nil && strings.TrimSpace(r.PoC.Code) == "" {
		r.PoC = nil
	}
	ran := r.Verification.PoC == "reproduced" || r.Verification.Patch == "fixed"
	if ran && r.Preflight.Classification != "local-safe" {
		return fmt.Errorf("minimal report claims a run with preflight %q", r.Preflight.Classification)
	}
	if r.Verification.PoC == "reproduced" && r.PoC == nil {
		return fmt.Errorf("minimal report claims a reproduced PoC but has none")
	}
	if r.Verification.Patch == "fixed" && r.Verification.PoC != "reproduced" {
		return fmt.Errorf("minimal report claims a tested patch without a reproduced PoC")
	}
	return nil
}

// minimalReportPatchReason returns why the patch must be left out, or "". The
// finding's location is not matched against the diff as the patch skill's gate
// does: this skill corrects locations, and its patch never becomes suggested_fix.
func (w *Worker) minimalReportPatchReason(ctx context.Context, scan *db.Scan, r minimalReportOutput) (string, error) {
	if strings.TrimSpace(r.Patch) == "" {
		return "", nil
	}
	commit := strings.TrimSpace(scan.Commit)
	if commit == "" || strings.TrimSpace(r.BaseCommit) != commit {
		return fmt.Sprintf("base_commit %q does not match scan commit %q", r.BaseCommit, commit), nil
	}
	repo := scan.Repository
	if repo.ID == 0 {
		if err := w.DB.First(&repo, scan.RepositoryID).Error; err != nil {
			return "", fmt.Errorf("load repository %d: %w", scan.RepositoryID, err)
		}
	}
	return w.gatePatch(ctx, repo, commit, "", r.Patch)
}

func minimalReportVerification(r minimalReportOutput) string {
	switch {
	case r.Verification.PoC != "reproduced":
		return db.MinimalReportUntested
	case r.Verification.Patch == "fixed" && strings.TrimSpace(r.Patch) != "":
		return db.MinimalReportVerified
	default:
		return db.MinimalReportPoCOnly
	}
}

func renderMinimalReport(r minimalReportOutput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", oneLine(r.Title))
	fmt.Fprintf(&b, "%s · %s", codeSpan(r.Package+" "+r.Affected), codeSpan(r.Location))
	if id := oneLine(r.PublicID); id != "" {
		b.WriteString(" · " + id)
	}
	fmt.Fprintf(&b, "\n\n%s\n", strings.TrimSpace(r.Description))
	if p := r.PoC; p != nil {
		b.WriteString("\n## PoC\n\n")
		writeFence(&b, p.Language, p.Code)
		var items []string
		if s := oneLine(p.Setup); s != "" {
			items = append(items, "- Setup: "+s)
		}
		if s := oneLine(p.Run); s != "" {
			items = append(items, "- Run: "+codeSpan(s))
		}
		if s := oneLine(p.Result); s != "" {
			items = append(items, "- Result: "+s)
		}
		if len(items) > 0 {
			b.WriteString("\n" + strings.Join(items, "\n") + "\n")
		}
	}
	if strings.TrimSpace(r.Patch) != "" {
		b.WriteString("\n## Patch\n\n")
		writeFence(&b, "diff", r.Patch)
	}
	return strings.TrimSpace(b.String())
}

func minimalReportNote(r minimalReportOutput, verification, patchReason string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s", minimalReportSkillName, r.Status)
	if verification != "" {
		fmt.Fprintf(&b, " (%s)", verification)
	}
	b.WriteString("\n")
	if patchReason != "" {
		fmt.Fprintf(&b, "\nThe patch was left out of the report: %s\n", patchReason)
	}
	if len(r.Corrections) > 0 {
		b.WriteString("\n**Suggested corrections to this finding (not applied):**\n\n")
		for _, c := range r.Corrections {
			fmt.Fprintf(&b, "- %s: %s → %s. %s\n", oneLine(c.Field), codeSpan(c.Current), codeSpan(c.Corrected), oneLine(c.Evidence))
		}
	}
	if notes := strings.TrimSpace(r.Notes); notes != "" {
		fmt.Fprintf(&b, "\n%s\n", notes)
	}
	return b.String()
}

// codeSpan wraps s in enough backticks that none inside it can close the span.
func codeSpan(s string) string {
	s = oneLine(s)
	if s == "" {
		return "(empty)"
	}
	longest := longestBacktickRun(s)
	if longest == 0 {
		return "`" + s + "`"
	}
	ticks := strings.Repeat("`", longest+1)
	return ticks + " " + s + " " + ticks
}

func writeFence(b *strings.Builder, language, body string) {
	fence := strings.Repeat("`", max(minFenceLength, longestBacktickRun(body)+1))
	// A backtick in the info string would stop the line opening a fence.
	info := strings.ReplaceAll(oneLine(language), "`", "")
	fmt.Fprintf(b, "%s%s\n%s\n%s\n", fence, info, strings.Trim(body, "\n"), fence)
}

func longestBacktickRun(s string) int {
	longest, run := 0, 0
	for _, c := range s {
		if c != '`' {
			run = 0
			continue
		}
		run++
		longest = max(longest, run)
	}
	return longest
}
