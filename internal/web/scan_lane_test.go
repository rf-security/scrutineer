package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"scrutineer/internal/db"
	"scrutineer/internal/queue"
)

// Lane selection for reserved_concurrency: UI v2 handlers that launch a scan
// by hand mark the reserved lane; bulk v2 actions, the legacy template UI and
// follow-up hooks stay general. newTestServer's queue is never started, so
// SetReservedConcurrency only records the size enqueues route by.

func requireLane(t *testing.T, sc db.Scan, want string) {
	t.Helper()
	if sc.Lane != want {
		t.Errorf("scan %d (%s) lane = %q, want %q", sc.ID, sc.SkillName, sc.Lane, want)
	}
}

func scanByID(t *testing.T, s *Server, id uint) db.Scan {
	t.Helper()
	var sc db.Scan
	if err := s.DB.Omit(uiScanOmit...).First(&sc, id).Error; err != nil {
		t.Fatal(err)
	}
	return sc
}

// goqiteLaneCounts counts waiting goqite messages per lane queue name.
func goqiteLaneCounts(t *testing.T, s *Server) (general, reserved int) {
	t.Helper()
	sqldb, err := s.DB.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqldb.QueryRow("SELECT COUNT(*) FROM goqite WHERE queue = 'scans'").Scan(&general); err != nil {
		t.Fatal(err)
	}
	if err := sqldb.QueryRow("SELECT COUNT(*) FROM goqite WHERE queue = 'scans_reserved'").Scan(&reserved); err != nil {
		t.Fatal(err)
	}
	return general, reserved
}

func TestScanLane_findingActionsAreReserved(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	s.Queue.SetReservedConcurrency(2)
	f := uiActSeed(t, s)
	uiActSkill(t, s, verifySkillName)

	got := decodeUIJSON[uiActEnqueued](t, serveUI(t, s, operatorReq(t, http.MethodPost, uiActPath(f.ID, "actions/verify"), nil)), http.StatusAccepted)
	requireLane(t, scanByID(t, s, got.ScanID), queue.LaneReservedName)
	if general, reserved := goqiteLaneCounts(t, s); general != 0 || reserved != 1 {
		t.Errorf("goqite general=%d reserved=%d, want 0/1", general, reserved)
	}
}

func TestScanLane_legacyFindingVerifyStaysGeneral(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	s.Queue.SetReservedConcurrency(2)
	f := uiActSeed(t, s)
	uiActSkill(t, s, verifySkillName)

	postForm(t, s, fmt.Sprintf("/findings/%d/verify", f.ID), url.Values{})
	scans := uiActQueuedScans(t, s, f.ID, verifySkillName)
	if len(scans) != 1 {
		t.Fatalf("legacy verify queued %d scans, want 1", len(scans))
	}
	requireLane(t, scans[0], queue.LaneGeneralName)
	if general, reserved := goqiteLaneCounts(t, s); general != 1 || reserved != 0 {
		t.Errorf("goqite general=%d reserved=%d, want 1/0", general, reserved)
	}
}

func TestScanLane_repoActions(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := seedUIRepo(t, s.DB, "lanes")
	seedUIRepoSkill(t, s, deepDiveSkillName)
	seedUIRepoSkill(t, s, reconSkillName)
	custom := seedUIRepoSkill(t, s, "custom-audit")
	seedUIRepoSkill(t, s, verifySkillName)
	dd := seedUIScan(t, s.DB, repo, db.ScanDone, deepDiveSkillName)
	seedUIFinding(t, s.DB, dd, "new one", db.FindingNew)
	s.DB.Create(&db.Subproject{RepositoryID: repo.ID, Path: "pkg/a", Name: "a"})

	full := postUI(t, s, repoPath(repo.ID, "/actions/scan"), map[string]any{}, http.StatusAccepted)
	requireLane(t, loadScan(t, s, full["scan_id"]), queue.LaneReservedName)

	diff := postUI(t, s, repoPath(repo.ID, "/actions/scan"), map[string]any{"rescan_mode": "diff"}, http.StatusAccepted)
	for _, id := range diff["scan_ids"].([]any) {
		requireLane(t, loadScan(t, s, id), queue.LaneReservedName)
	}

	run := postUI(t, s, repoPath(repo.ID, "/actions/run-skill"), map[string]any{"skill_id": custom.ID}, http.StatusAccepted)
	requireLane(t, loadScan(t, s, run["scan_id"]), queue.LaneReservedName)

	verifyAll := postUI(t, s, repoPath(repo.ID, "/actions/verify-all"), nil, http.StatusAccepted)
	for _, id := range verifyAll["scan_ids"].([]any) {
		requireLane(t, loadScan(t, s, id), queue.LaneReservedName)
	}

	// scan-all fans out one deep dive per subproject: bulk, general lane.
	all := postUI(t, s, repoPath(repo.ID, "/actions/scan-all"), nil, http.StatusAccepted)
	for _, id := range all["scan_ids"].([]any) {
		requireLane(t, loadScan(t, s, id), queue.LaneGeneralName)
	}
}

func TestScanLane_singleRetryReservedBatchRetryGeneral(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := seedUIRepo(t, s.DB, "retry-lane")
	skill := seedUIScanSkill(t, s)
	seedFailed := func() db.Scan {
		sc := seedUIScan(t, s.DB, repo, db.ScanFailed, skill.Name)
		s.DB.Model(&sc).Update("skill_id", skill.ID)
		return sc
	}

	single := decodeUIJSON[map[string]uint](t, serveUI(t, s, operatorReq(t, http.MethodPost, scanActionPath(seedFailed().ID, "retry"), nil)), http.StatusAccepted)
	requireLane(t, scanByID(t, s, single[uiEventScanIDKey]), queue.LaneReservedName)

	type batchResult struct {
		Results []struct {
			ScanID uint `json:"scan_id"`
		} `json:"results"`
	}
	res := decodeUIJSON[batchResult](t, serveUI(t, s, operatorReq(t, http.MethodPost, "/api/v1/ui/scans/batch",
		map[string]any{"ids": []uint{seedFailed().ID}, "action": "retry"})), http.StatusOK)
	if len(res.Results) != 1 || res.Results[0].ScanID == 0 {
		t.Fatalf("batch retry = %+v", res)
	}
	requireLane(t, scanByID(t, s, res.Results[0].ScanID), queue.LaneGeneralName)
}

func TestScanLane_resume(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	s.Queue.SetReservedConcurrency(2)
	repo := seedUIRepo(t, s.DB, "resume-lane")

	// A single UI v2 resume moves a general scan onto the reserved lane.
	paused := seedUIScan(t, s.DB, repo, db.ScanPaused, "x")
	decodeUIJSON[map[string]any](t, serveUI(t, s, operatorReq(t, http.MethodPost, scanActionPath(paused.ID, "resume"), nil)), http.StatusOK)
	requireLane(t, scanByID(t, s, paused.ID), queue.LaneReservedName)

	// A bulk resume keeps each scan's own lane.
	reservedPaused := seedUIScan(t, s.DB, repo, db.ScanPaused, "y")
	s.DB.Model(&reservedPaused).Update("lane", queue.LaneReservedName)
	generalPaused := seedUIScan(t, s.DB, repo, db.ScanPaused, "z")
	decodeUIJSON[map[string]any](t, serveUI(t, s, operatorReq(t, http.MethodPost, "/api/v1/ui/scans/actions/resume-paused", map[string]any{})), http.StatusOK)
	requireLane(t, scanByID(t, s, reservedPaused.ID), queue.LaneReservedName)
	requireLane(t, scanByID(t, s, generalPaused.ID), queue.LaneGeneralName)
	if general, reserved := goqiteLaneCounts(t, s); general != 1 || reserved != 2 {
		t.Errorf("goqite general=%d reserved=%d, want 1/2", general, reserved)
	}
}

// TestScanLane_unmarkedContextIsGeneral covers follow-up hooks and the skill
// API: they enqueue on a context no UI v2 handler marked.
func TestScanLane_unmarkedContextIsGeneral(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := seedUIRepo(t, s.DB, "hooks")
	skill := seedUIRepoSkill(t, s, "custom-audit")
	id, err := s.enqueueSkillWith(context.Background(), repo.ID, skill.ID, ScanOpts{})
	if err != nil {
		t.Fatal(err)
	}
	requireLane(t, scanByID(t, s, id), queue.LaneGeneralName)
}

func TestUIScanRowCarriesLane(t *testing.T) {
	s, done := newTestServer(t)
	defer done()
	repo := seedUIRepo(t, s.DB, "row-lane")
	sc := seedUIScan(t, s.DB, repo, db.ScanQueued, "x")
	s.DB.Model(&sc).Update("lane", queue.LaneReservedName)
	row, err := s.loadUIScanRow(sc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if row["lane"] != queue.LaneReservedName {
		t.Errorf("row lane = %v", row["lane"])
	}
}
