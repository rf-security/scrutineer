package worker

import (
	"context"
	"testing"
	"time"

	"scrutineer/internal/db"
	"scrutineer/internal/queue"
)

// laneQueueCounts counts goqite messages on each lane's queue.
func laneQueueCounts(t *testing.T, w *Worker) (general, reserved int) {
	t.Helper()
	sqldb, err := w.DB.DB()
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

// A reserved scan deferred by the prereq gate is re-published on the
// reserved lane, not the general one.
func TestPreflightSkill_requeueKeepsReservedLane(t *testing.T) {
	w := newPreflightWorker(t)
	w.Queue.SetReservedConcurrency(1)
	scan := seedPreflightFixtures(t, w, "semgrep")
	w.DB.Model(scan).Update("lane", queue.LaneReservedName)
	scan.Lane = queue.LaneReservedName
	semgrep := seedPrereqSkill(t, w, "semgrep", true)
	seedPrereqScan(t, w, semgrep, scan.RepositoryID, db.ScanQueued)

	deferred, err := w.preflightSkill(context.Background(), scan, 0)
	if err != nil || !deferred {
		t.Fatalf("preflight deferred=%v err=%v, want deferred", deferred, err)
	}
	if general, reserved := laneQueueCounts(t, w); general != 0 || reserved != 1 {
		t.Errorf("goqite general=%d reserved=%d, want 0/1", general, reserved)
	}
}

// Auto-resume of an account-paused reserved scan re-enqueues it on the
// reserved lane.
func TestWorker_resumeAccountPausedKeepsLane(t *testing.T) {
	w := newPreflightWorker(t)
	w.Queue.SetReservedConcurrency(1)
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	w.Now = func() time.Time { return now }
	past := now.Add(-time.Minute)
	repo := db.Repository{URL: "https://example.com/lane", Name: "lane"}
	w.DB.Create(&repo)
	for _, lane := range []string{queue.LaneReservedName, queue.LaneGeneralName} {
		sc := db.Scan{RepositoryID: repo.ID, Kind: JobSkill, Status: db.ScanPaused, Error: accountPauseReason(&past), PausedUntil: &past, Lane: lane}
		if err := w.DB.Create(&sc).Error; err != nil {
			t.Fatal(err)
		}
	}
	if resumed, err := w.resumeAccountPaused(context.Background()); err != nil || resumed != 2 {
		t.Fatalf("resumed=%d err=%v, want 2", resumed, err)
	}
	if general, reserved := laneQueueCounts(t, w); general != 1 || reserved != 1 {
		t.Errorf("goqite general=%d reserved=%d, want 1/1", general, reserved)
	}
}
