package web

import (
	"context"

	"scrutineer/internal/queue"
)

// The reserved queue lane (reserved_concurrency) is for scans an operator
// launches by hand from UI v2. The UI v2 handlers that launch one mark their
// request context with withReservedLane before calling the shared enqueue
// cores (enqueueFindingSkillAction, enqueueValidateFix, retryScan, ...), and
// enqueueSkillWith / enqueueResumedScan read the mark. A context marker
// rather than a ScanOpts field keeps those cores' signatures unchanged, so the
// legacy template handlers, follow-up hooks (context.Background()) and the
// skill callback API stay on the general lane without any change.

type scanLaneKey struct{}

// withReservedLane marks ctx so scans enqueued under it use the reserved lane.
func withReservedLane(ctx context.Context) context.Context {
	return context.WithValue(ctx, scanLaneKey{}, queue.LaneReserved)
}

// scanLaneFromContext reports the lane ctx asks for; unmarked is general.
func scanLaneFromContext(ctx context.Context) (queue.Lane, bool) {
	lane, ok := ctx.Value(scanLaneKey{}).(queue.Lane)
	return lane, ok
}
