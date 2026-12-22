package skills

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestBundledMinimalReport checks the metadata the worker relies on and that
// the vendored method keeps its provenance and the sections the wrapper cites.
func TestBundledMinimalReport(t *testing.T) {
	dir := filepath.Join("..", "..", "skills", "minimal-report")
	skill, err := ParseFile(filepath.Join(dir, "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	if skill.OutputKind != "minimal_report" || !skill.FullHistory || skill.SchemaJSON == "" {
		t.Fatalf("invalid metadata: %+v", skill)
	}
	ref, err := os.ReadFile(filepath.Join(dir, "references", "minimize-vuln-report.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(ref), "<!--\nProvenance: copied from https://github.com/scovetta/minimize-vuln-report") {
		t.Error("vendored method lost its provenance header")
	}
	for _, heading := range []string{"\n## Gathering the three pieces\n", "\n## Minimizing\n", "\n## Check before you hand it over\n"} {
		if !strings.Contains(string(ref), heading) {
			t.Errorf("vendored method missing %q", heading)
		}
	}
}
