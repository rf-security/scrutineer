package worker

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"scrutineer/internal/db"
)

func minimalReportJSON(t *testing.T, edit func(map[string]any)) string {
	t.Helper()
	m := map[string]any{
		"status":            "complete",
		"preflight":         map[string]any{"classification": "local-safe", "justification": "reads poc.png only"},
		"title":             "Slice panic on short fdAT chunk",
		"package":           "acme-png",
		"affected_versions": ">= 9.1.4, <= 10.2.1",
		"location":          "pkg/foo.go:12",
		"description":       "`from_slice` never checks the chunk length.",
		"poc": map[string]any{"language": "sh", "code": "printf 'a  b' > poc.png\nacme poc.png",
			"setup": "`cargo install acme-png`", "run": "sh  poc.sh", "result": "panics at `mod.rs:100`"},
		"verification": map[string]any{"poc": "reproduced", "patch": "not_run"},
		"corrections": []any{map[string]any{"field": "affected", "current": "all", "corrected": ">= 9.1.4",
			"evidence": "9.1.3 rejects the file."}},
		"notes": "Checked two releases.",
	}
	if edit != nil {
		edit(m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestParseMinimalReport_storesReportAndLeavesFindingAlone(t *testing.T) {
	f, gdb := runSkillWithFindingEdit(t, minimalReportKind, minimalReportJSON(t, nil), db.FindingTriaged, func(f *db.Finding) {
		f.Affected, f.Validation = "all", "original steps"
	})
	want := "# Slice panic on short fdAT chunk\n\n" +
		"`acme-png >= 9.1.4, <= 10.2.1` · `pkg/foo.go:12`\n\n" +
		"`from_slice` never checks the chunk length.\n\n" +
		"## PoC\n\n```sh\nprintf 'a  b' > poc.png\nacme poc.png\n```\n\n" +
		"- Setup: `cargo install acme-png`\n- Run: `sh  poc.sh`\n- Result: panics at `mod.rs:100`"
	if f.MinimalReport != want {
		t.Errorf("MinimalReport =\n%s\nwant\n%s", f.MinimalReport, want)
	}
	if f.MinimalReportVerification != db.MinimalReportPoCOnly || f.MinimalReportCommit != "abc" || f.MinimalReportAt == nil {
		t.Errorf("provenance = %q %q %v", f.MinimalReportVerification, f.MinimalReportCommit, f.MinimalReportAt)
	}
	if f.Affected != "all" || f.Validation != "original steps" || f.SuggestedFix != "" {
		t.Errorf("finding changed: affected=%q validation=%q fix=%q", f.Affected, f.Validation, f.SuggestedFix)
	}
	notes := findingNotes(gdb, f.ID)
	if len(notes) != 1 || !strings.Contains(notes[0].Body, "affected: `all` → `>= 9.1.4`. 9.1.3 rejects the file.") {
		t.Errorf("notes = %+v, want the suggested correction", notes)
	}
}

func TestParseMinimalReport_otherStatusesKeepEarlierReport(t *testing.T) {
	for _, status := range []string{minimalReportNotReproduced, minimalReportNotAttempted} {
		report := minimalReportJSON(t, func(m map[string]any) { m["status"] = status })
		f, gdb := runSkillWithFindingEdit(t, minimalReportKind, report, db.FindingTriaged, func(f *db.Finding) {
			f.MinimalReport = "earlier"
		})
		if f.MinimalReport != "earlier" {
			t.Errorf("%s: MinimalReport = %q, want the earlier one", status, f.MinimalReport)
		}
		if notes := findingNotes(gdb, f.ID); len(notes) != 1 || !strings.HasPrefix(notes[0].Body, "minimal-report: "+status) {
			t.Errorf("%s: notes = %+v", status, notes)
		}
	}
}

func TestParseMinimalReport_rejectsUnbackedClaims(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"ran external PoC": func(m map[string]any) {
			m["preflight"] = map[string]any{"classification": "external-reach", "justification": "curl"}
		},
		"reproduced without PoC":   func(m map[string]any) { delete(m, "poc") },
		"patch fixed, PoC not run": func(m map[string]any) { m["verification"] = map[string]any{"poc": "not_run", "patch": "fixed"} },
		"no description":           func(m map[string]any) { m["description"] = " " },
		"unknown status":           func(m map[string]any) { m["status"] = "done" },
	} {
		if f, _ := runSkillWithFinding(t, minimalReportKind, minimalReportJSON(t, edit), db.FindingTriaged); f.MinimalReport != "" {
			t.Errorf("%s: stored %q", name, f.MinimalReport)
		}
	}
}

func TestParseMinimalReport_patchMustApply(t *testing.T) {
	for _, tc := range []struct {
		name         string
		patch        func(diff string) string
		base         func(head string) string
		verification string
		reason       string
	}{
		{"applies", func(d string) string { return d }, func(h string) string { return h }, db.MinimalReportVerified, ""},
		{"wrong base", func(d string) string { return d }, func(string) string { return "deadbeef" }, db.MinimalReportPoCOnly, "does not match scan commit"},
		{"does not parse", func(string) string { return "not a diff" }, func(h string) string { return h }, db.MinimalReportPoCOnly, "no file headers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, finding := newPatchOutputFixture(t)
			// A corrected location must not reject a patch that applies.
			w.DB.Model(&finding).Update("location", "other/file.go:3")
			repo := findingRepoForPatch(t, w, finding)
			diff, head := seedPatchCache(t, w, repo)
			scan := db.Scan{RepositoryID: repo.ID, Repository: repo, Kind: JobSkill, Status: db.ScanRunning, FindingID: &finding.ID, Commit: head}
			if err := w.DB.Create(&scan).Error; err != nil {
				t.Fatal(err)
			}
			report := minimalReportJSON(t, func(m map[string]any) {
				m["patch"], m["base_commit"] = tc.patch(diff), tc.base(head)
				m["verification"] = map[string]any{"poc": "reproduced", "patch": "fixed"}
			})
			if err := w.parseMinimalReportOutput(context.Background(), &scan, report, func(Event) {}); err != nil {
				t.Fatal(err)
			}
			var f db.Finding
			w.DB.First(&f, finding.ID)
			if f.MinimalReportVerification != tc.verification {
				t.Errorf("verification = %q, want %q", f.MinimalReportVerification, tc.verification)
			}
			if got, want := strings.Contains(f.MinimalReport, "## Patch\n\n```diff\n"), tc.reason == ""; got != want {
				t.Errorf("patch section present = %v, want %v", got, want)
			}
			if f.SuggestedFix != "" {
				t.Error("minimal report wrote suggested_fix")
			}
			if notes := findingNotes(w.DB, f.ID); len(notes) != 1 || !strings.Contains(notes[0].Body, tc.reason) {
				t.Errorf("notes = %+v, want reason %q", notes, tc.reason)
			}
		})
	}
}

func TestRenderMinimalReport_backticksCannotCloseFences(t *testing.T) {
	var r minimalReportOutput
	if err := json.Unmarshal([]byte(minimalReportJSON(t, nil)), &r); err != nil {
		t.Fatal(err)
	}
	r.PoC.Code, r.PoC.Run, r.PoC.Language = "a\n```\nb", "echo `id`", "sh```"
	got := renderMinimalReport(r)
	for _, want := range []string{"````sh\na\n```\nb\n````\n", "- Run: `` echo `id` ``"} {
		if !strings.Contains(got, want) {
			t.Errorf("report missing %q:\n%s", want, got)
		}
	}
}

func TestMinimalReportSchema(t *testing.T) {
	schema := loadBundledSchema(t, "../../skills/minimal-report/schema.json")
	sha := strings.Repeat("a", 40)
	check := func(name string, valid bool, edit func(map[string]any)) {
		t.Helper()
		if got := ValidateReportSchema(schema, minimalReportJSON(t, edit)); (got == "") != valid {
			t.Errorf("%s: valid = %v, want %v: %s", name, got == "", valid, got)
		}
	}
	check("complete", true, nil)
	check("with patch", true, func(m map[string]any) {
		m["patch"], m["base_commit"], m["verification"] = "diff", sha, map[string]any{"poc": "reproduced", "patch": "fixed"}
	})
	check("untested without PoC", true, func(m map[string]any) {
		delete(m, "poc")
		m["verification"] = map[string]any{"poc": "not_run", "patch": "not_run"}
	})
	check("not reproduced", true, func(m map[string]any) {
		for k := range m {
			if k != "status" && k != "preflight" && k != "notes" {
				delete(m, k)
			}
		}
		m["status"] = minimalReportNotReproduced
	})
	check("no title", false, func(m map[string]any) { delete(m, "title") })
	check("patch without base", false, func(m map[string]any) { m["patch"] = "diff" })
	check("reproduced without PoC", false, func(m map[string]any) { delete(m, "poc") })
	check("ran external PoC", false, func(m map[string]any) {
		m["preflight"] = map[string]any{"classification": "external-reach", "justification": "curl"}
	})
	check("patch fixed, PoC not run", false, func(m map[string]any) {
		m["verification"] = map[string]any{"poc": "not_run", "patch": "fixed"}
	})
	check("silent failure", false, func(m map[string]any) { m["status"], m["notes"] = minimalReportNotAttempted, "" })
	check("unknown field", false, func(m map[string]any) { m["severity"] = "High" })
}
