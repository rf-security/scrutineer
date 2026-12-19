package queue

import (
	"context"
	"encoding/json"
	"testing"
)

const laneJob = "job"

// blockingLaneHandler registers a handler that parks scan 1 until its
// context ends (signalling started/cancelled) and reports every other scan ID
// on processed.
func blockingLaneHandler(q *Queue) (started, cancelled chan struct{}, processed chan uint) {
	started, cancelled, processed = make(chan struct{}, 1), make(chan struct{}, 1), make(chan uint, 4)
	q.Register(laneJob, func(ctx context.Context, body []byte) error {
		var p Payload
		_ = json.Unmarshal(body, &p)
		if p.ScanID == 1 {
			started <- struct{}{}
			<-ctx.Done()
			cancelled <- struct{}{}
			return nil
		}
		processed <- p.ScanID
		return nil
	})
	return started, cancelled, processed
}

func waitScan(t *testing.T, processed <-chan uint, want uint, msg string) {
	t.Helper()
	done := make(chan struct{})
	var got uint
	go func() { got = <-processed; close(done) }()
	waitChan(t, done, msg)
	if got != want {
		t.Fatalf("processed scan %d, want %d", got, want)
	}
}

// TestQueue_ReservedLaneRunsWhileGeneralIsFull is the point of the lane: with
// the only general slot held by a long job, a reserved job still runs.
func TestQueue_ReservedLaneRunsWhileGeneralIsFull(t *testing.T) {
	q := newTestQueue(t, 1)
	q.SetReservedConcurrency(1)
	started, _, processed := blockingLaneHandler(q)
	ctx := t.Context()
	go q.Start(ctx)

	if err := q.Enqueue(ctx, laneJob, 1, 0); err != nil {
		t.Fatal(err)
	}
	waitChan(t, started, "general job never started")
	if err := q.EnqueueLane(ctx, LaneReserved, laneJob, 2, 0); err != nil {
		t.Fatal(err)
	}
	waitScan(t, processed, 2, "reserved job waited behind the full general lane")
}

// TestQueue_SetReservedConcurrencyLeavesGeneralRunning: resizing the reserved
// lane must not cancel general in-flight work.
func TestQueue_SetReservedConcurrencyLeavesGeneralRunning(t *testing.T) {
	q := newTestQueue(t, 1)
	q.SetReservedConcurrency(1)
	started, cancelled, processed := blockingLaneHandler(q)
	ctx := t.Context()
	go q.Start(ctx)

	if err := q.Enqueue(ctx, laneJob, 1, 0); err != nil {
		t.Fatal(err)
	}
	waitChan(t, started, "general job never started")
	q.SetReservedConcurrency(3)
	if err := q.EnqueueLane(ctx, LaneReserved, laneJob, 2, 0); err != nil {
		t.Fatal(err)
	}
	waitScan(t, processed, 2, "resized reserved lane did not run its job")
	select {
	case <-cancelled:
		t.Fatal("resizing the reserved lane cancelled a general job")
	default:
	}
	if q.ReservedConcurrency() != 3 {
		t.Errorf("ReservedConcurrency = %d, want 3", q.ReservedConcurrency())
	}
}

// TestQueue_MaxConcurrencyDisablesReservedLane: a serializing backend cap
// means one scan total, so the reserved lane is off and reserved enqueues
// share the single general slot.
func TestQueue_MaxConcurrencyDisablesReservedLane(t *testing.T) {
	q := newTestQueue(t, 4)
	q.SetReservedConcurrency(2)
	q.SetMaxConcurrency(1)
	if got := q.ReservedConcurrency(); got != 0 {
		t.Fatalf("ReservedConcurrency under cap = %d, want 0", got)
	}
	if got := q.ConfiguredReservedConcurrency(); got != 2 {
		t.Errorf("ConfiguredReservedConcurrency = %d, want 2", got)
	}
	if q.goqiteFor(LaneReserved) != q.q {
		t.Error("reserved enqueue under cap does not fall back to the general lane")
	}
}

// TestQueue_DisabledReservedLaneFoldsWaitingJobs: jobs left on the reserved
// lane by an earlier run are moved to the general lane when the lane starts
// disabled, so reserved_concurrency: 0 strands nothing.
func TestQueue_DisabledReservedLaneFoldsWaitingJobs(t *testing.T) {
	q := newTestQueue(t, 1)
	q.SetReservedConcurrency(1)
	_, _, processed := blockingLaneHandler(q)
	ctx := t.Context()
	if err := q.EnqueueLane(ctx, LaneReserved, laneJob, 2, 0); err != nil {
		t.Fatal(err)
	}
	q.SetReservedConcurrency(0)
	if q.goqiteFor(LaneReserved) != q.q {
		t.Fatal("disabled reserved lane still targets the reserved queue")
	}
	go q.Start(ctx)
	waitScan(t, processed, 2, "job waiting on the disabled reserved lane was stranded")
}

func TestParseLane(t *testing.T) {
	for in, want := range map[string]Lane{"": LaneGeneral, "general": LaneGeneral, "reserved": LaneReserved, "bogus": LaneGeneral} {
		if got := ParseLane(in); got != want {
			t.Errorf("ParseLane(%q) = %v, want %v", in, got, want)
		}
	}
	if LaneReserved.String() != LaneReservedName || LaneGeneral.String() != LaneGeneralName {
		t.Error("Lane.String does not round-trip the stored names")
	}
}
