// Package queue wraps goqite so the rest of the app deals in Scan IDs
// rather than message bodies, and so the schema lives in one place.
package queue

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"maragu.dev/goqite"
	"maragu.dev/goqite/jobs"
)

//go:embed schema_sqlite.sql
var schemaSQLite string

//go:embed schema_postgres.sql
var schemaPostgres string

// Dialect selects which backend the queue table lives in. It mirrors the
// database dialect chosen for the main GORM handle so goqite emits SQL in
// the matching flavour (placeholders, upsert syntax) and we run the right
// schema.
type Dialect int

const (
	SQLite Dialect = iota
	Postgres
)

func (d Dialect) schema() string {
	if d == Postgres {
		return schemaPostgres
	}
	return schemaSQLite
}

func (d Dialect) goqiteFlavor() goqite.SQLFlavor {
	if d == Postgres {
		return goqite.SQLFlavorPostgreSQL
	}
	return goqite.SQLFlavorSQLite
}

// Payload is what travels on the queue. The job handler looks up the Scan
// row by ID; everything else (repo URL, kind) hangs off that record so the
// queue message stays small and the DB is the source of truth.
//
// Attempt counts re-enqueues from the prereq gate (worker.preflightSkill).
// It is zero on first dispatch and increments each time a skill's required
// upstream scans were not yet done. The worker caps the count so a missing
// prereq fails the scan instead of looping forever.
type Payload struct {
	ScanID  uint `json:"scan_id"`
	Attempt int  `json:"attempt,omitempty"`
}

type Queue struct {
	q   *goqite.Queue
	log *slog.Logger

	// concurrency is atomic so Concurrency() (read by the settings page) never
	// blocks on mu while Reconfigure holds it for the duration of a runner
	// swap (which includes the cancelled scan's teardown).
	concurrency atomic.Int64
	// maxConcurrency is zero when unbounded. A positive value is enforced by
	// every Reconfigure call, including settings-driven runner restarts.
	maxConcurrency atomic.Int64

	mu        sync.Mutex
	handlers  map[string]jobs.Func
	parentCtx context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup

	// The reserved lane is a second goqite queue with its own runner, so a
	// scan an operator launches from UI v2 never waits for a general slot.
	// Its limit is added to concurrency. Zero, or any maxConcurrency cap,
	// turns it off: reserved enqueues then go to the general lane, and
	// messages already waiting on the reserved lane are moved there.
	sqldb               *sql.DB
	dialect             Dialect
	reservedQ           *goqite.Queue
	reservedConcurrency atomic.Int64
	reservedCancel      context.CancelFunc
	reservedWG          sync.WaitGroup
}

const (
	visibilityTimeout        = 30 * time.Second
	DefaultWorkerConcurrency = 4
	// DefaultReservedConcurrency is the reserved-lane size used when the
	// config file does not set reserved_concurrency.
	DefaultReservedConcurrency = 2

	generalQueueName  = "scans"
	reservedQueueName = "scans_reserved"
)

// Lane picks which runner a job waits for. LaneGeneral is the shared pool
// sized by concurrency; LaneReserved is the manual-scan pool sized by
// reserved_concurrency.
type Lane int

const (
	LaneGeneral Lane = iota
	LaneReserved
)

// Lane names as stored in scans.lane.
const (
	LaneGeneralName  = "general"
	LaneReservedName = "reserved"
)

func (l Lane) String() string {
	if l == LaneReserved {
		return LaneReservedName
	}
	return LaneGeneralName
}

// ParseLane maps a stored scans.lane value back to a Lane. Anything other
// than "reserved", including the empty value of rows written before the
// column existed, is the general lane.
func ParseLane(s string) Lane {
	if s == LaneReservedName {
		return LaneReserved
	}
	return LaneGeneral
}

// New builds a queue wired to goqite on the given dialect. concurrency
// controls how many jobs the runner processes in parallel; pass 0 to use
// DefaultWorkerConcurrency. The runner itself is built lazily in Start (and
// rebuilt by Reconfigure). Both embedded schemas are idempotent, so running
// them on every startup is safe.
func New(sqldb *sql.DB, log *slog.Logger, concurrency int, dialect Dialect) (*Queue, error) {
	if err := installSchema(sqldb, dialect); err != nil {
		return nil, fmt.Errorf("goqite schema: %w", err)
	}
	return newQueue(sqldb, log, concurrency, dialect), nil
}

// NewNoSchema builds a queue against an already-provisioned goqite schema,
// skipping the DDL install that New runs. It exists for read-only consumers —
// the sharing portal (cmd/sharing) — that need a *Queue only to construct the
// web.Server and never enqueue: they may connect with a role that lacks
// DDL/write privileges, so running the (idempotent) schema install would fail
// even though the schema already exists.
func NewNoSchema(sqldb *sql.DB, log *slog.Logger, concurrency int, dialect Dialect) *Queue {
	return newQueue(sqldb, log, concurrency, dialect)
}

// newQueue wires the goqite queue without touching the schema; New and
// NewNoSchema share it so they build an identical *Queue.
func newQueue(sqldb *sql.DB, log *slog.Logger, concurrency int, dialect Dialect) *Queue {
	if concurrency <= 0 {
		concurrency = DefaultWorkerConcurrency
	}
	newGoqite := func(name string) *goqite.Queue {
		return goqite.New(goqite.NewOpts{
			DB:        sqldb,
			Name:      name,
			Timeout:   visibilityTimeout,
			SQLFlavor: dialect.goqiteFlavor(),
		})
	}
	queue := &Queue{
		q: newGoqite(generalQueueName), log: log, handlers: map[string]jobs.Func{},
		sqldb: sqldb, dialect: dialect, reservedQ: newGoqite(reservedQueueName),
	}
	queue.concurrency.Store(int64(concurrency))
	return queue
}

// goqiteSchemaLockKey is a fixed 64-bit key ("goqite" in ASCII hex) for the
// Postgres advisory lock that serialises first-run schema DDL.
const goqiteSchemaLockKey int64 = 0x676f71697465

// installSchema applies the dialect's idempotent schema. On Postgres it holds a
// transaction advisory lock across the DDL: `IF NOT EXISTS` and `OR REPLACE`
// still collide on catalog unique constraints when processes start
// concurrently against a fresh database. SQLite is single-writer, so it just
// runs the statements.
func installSchema(sqldb *sql.DB, dialect Dialect) error {
	if dialect != Postgres {
		_, err := sqldb.Exec(dialect.schema())
		return err
	}
	tx, err := sqldb.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec("SELECT pg_advisory_xact_lock($1)", goqiteSchemaLockKey); err != nil {
		return err
	}
	if _, err := tx.Exec(dialect.schema()); err != nil {
		return err
	}
	return tx.Commit()
}

// Concurrency reports the parallelism limit the runner is currently using.
func (q *Queue) Concurrency() int {
	return int(q.concurrency.Load())
}

// EffectiveConcurrency reports the runner limit that would be applied for a
// requested value after process-level caps. It does not rebuild the runner.
func (q *Queue) EffectiveConcurrency(requested int) int {
	if requested <= 0 {
		requested = DefaultWorkerConcurrency
	}
	if maximum := int(q.maxConcurrency.Load()); maximum > 0 {
		requested = min(requested, maximum)
	}
	return requested
}

// SetMaxConcurrency applies a process-lifetime admission cap. It is used when
// a shared backend credential requires serialization; keeping the cap in the
// queue means every live runner rebuild observes it.
func (q *Queue) SetMaxConcurrency(maximum int) {
	q.maxConcurrency.Store(int64(max(0, maximum)))
	q.Reconfigure(q.Concurrency())
	q.reconfigureReserved()
}

// ConfiguredReservedConcurrency reports the reserved-lane size as set,
// before the maxConcurrency cap.
func (q *Queue) ConfiguredReservedConcurrency() int {
	return int(q.reservedConcurrency.Load())
}

// ReservedConcurrency reports the reserved-lane limit in effect: zero when
// the lane is disabled or a maxConcurrency cap serializes every scan.
func (q *Queue) ReservedConcurrency() int {
	if q.maxConcurrency.Load() > 0 {
		return 0
	}
	return int(q.reservedConcurrency.Load())
}

// SetReservedConcurrency sizes the reserved lane. Before Start it only
// records the value; after Start it swaps the reserved runner, which aborts
// in-flight reserved jobs the same way Reconfigure does for the general one.
// The general runner is never touched.
func (q *Queue) SetReservedConcurrency(n int) {
	q.reservedConcurrency.Store(int64(max(0, n)))
	q.reconfigureReserved()
}

func (q *Queue) reconfigureReserved() {
	q.mu.Lock()
	defer q.mu.Unlock()
	// Same not-started / shutting-down guard as Reconfigure.
	if q.parentCtx == nil || q.parentCtx.Err() != nil {
		return
	}
	if q.reservedCancel != nil {
		q.reservedCancel()
		q.reservedCancel = nil
	}
	q.reservedWG.Wait()
	if q.parentCtx.Err() != nil {
		return
	}
	q.startReservedLocked()
}

func (q *Queue) Register(name string, fn jobs.Func) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.handlers[name] = fn
}

// Start runs the job runner until ctx is cancelled, then waits for in-flight
// jobs to drain. ctx is retained as the parent for every runner instance, so
// a runner spawned by Reconfigure also dies with the process.
func (q *Queue) Start(ctx context.Context) {
	q.mu.Lock()
	q.parentCtx = ctx
	q.startRunnerLocked()
	q.startReservedLocked()
	q.mu.Unlock()

	<-ctx.Done()
	// Reconfigure must finish adding its replacement before shutdown waits.
	q.mu.Lock()
	q.wg.Wait()
	q.reservedWG.Wait()
	q.mu.Unlock()
}

// startRunnerLocked builds a fresh goqite runner at the current concurrency,
// registers the known handlers, and starts it on a child of parentCtx. The
// caller must hold q.mu.
func (q *Queue) startRunnerLocked() {
	q.cancel = q.runLocked(q.q, int(q.concurrency.Load()), &q.wg)
}

// startReservedLocked starts the reserved runner, or, when the lane is
// disabled, moves anything still waiting on it to the general lane so a
// restart with reserved_concurrency: 0 strands nothing. The caller must hold
// q.mu.
func (q *Queue) startReservedLocked() {
	n := q.ReservedConcurrency()
	if n <= 0 {
		q.foldReservedLocked()
		return
	}
	q.reservedCancel = q.runLocked(q.reservedQ, n, &q.reservedWG)
}

// runLocked builds a goqite runner over gq, registers the known handlers and
// starts it on a child of parentCtx tracked by wg. The caller must hold q.mu.
func (q *Queue) runLocked(gq *goqite.Queue, limit int, wg *sync.WaitGroup) context.CancelFunc {
	r := jobs.NewRunner(jobs.NewRunnerOpts{
		Queue:        gq,
		Log:          slogAdapter{q.log},
		Limit:        limit,
		PollInterval: time.Second,
		Extend:       visibilityTimeout,
	})
	for name, fn := range q.handlers {
		r.Register(name, fn)
	}
	ctx, cancel := context.WithCancel(q.parentCtx)
	wg.Go(func() { r.Start(ctx) })
	return cancel
}

func (q *Queue) foldReservedLocked() {
	stmt := "UPDATE goqite SET queue = ? WHERE queue = ?"
	if q.dialect == Postgres {
		stmt = "UPDATE goqite SET queue = $1 WHERE queue = $2"
	}
	if _, err := q.sqldb.ExecContext(q.parentCtx, stmt, generalQueueName, reservedQueueName); err != nil {
		q.log.Warn("move reserved-lane jobs to general lane", "err", err)
	}
}

// Reconfigure swaps the runner for one with a new parallelism limit without
// restarting the process. goqite fixes the limit at construction, so the only
// way to change it live is to stand up a new runner: the current one is
// cancelled first, which aborts in-flight jobs (their context derives from the
// runner's). Queued jobs are untouched and the fresh runner picks them up.
// Calling before Start just records the value, applied when Start builds the
// first runner.
func (q *Queue) Reconfigure(concurrency int) {
	concurrency = q.EffectiveConcurrency(concurrency)
	q.concurrency.Store(int64(concurrency))
	q.mu.Lock()
	defer q.mu.Unlock()
	// Not started yet (value is recorded, applied when Start builds the first
	// runner), or shutting down: bail before touching the runner. During
	// shutdown Start is running its own q.wg.Wait(); spawning a runner here
	// would Add to the WaitGroup mid-Wait and panic, and a new runner would be
	// pointless anyway. The post-drain re-check catches a shutdown that begins
	// while we drain.
	if q.parentCtx == nil || q.parentCtx.Err() != nil {
		return
	}
	q.cancel()
	q.wg.Wait()
	if q.parentCtx.Err() != nil {
		return
	}
	q.startRunnerLocked()
}

// Enqueue puts a job on the general lane. Higher priority is received first;
// use 0 for long-running scans and >0 for quick housekeeping that should jump
// them.
func (q *Queue) Enqueue(ctx context.Context, jobName string, scanID uint, priority int) error {
	return q.EnqueueLane(ctx, LaneGeneral, jobName, scanID, priority)
}

// EnqueueLane is Enqueue on a chosen lane. LaneReserved falls back to the
// general lane while the reserved lane is disabled.
func (q *Queue) EnqueueLane(ctx context.Context, lane Lane, jobName string, scanID uint, priority int) error {
	body, err := json.Marshal(Payload{ScanID: scanID})
	if err != nil {
		return err
	}
	_, err = jobs.Create(ctx, q.goqiteFor(lane), jobName, goqite.Message{Body: body, Priority: priority})
	return err
}

func (q *Queue) goqiteFor(lane Lane) *goqite.Queue {
	if lane == LaneReserved && q.ReservedConcurrency() > 0 {
		return q.reservedQ
	}
	return q.q
}

// EnqueueRetry re-puts a job on the queue with an attempt count and a delay
// before it becomes visible. Used by the prereq gate to back off a scan
// whose upstream skills have not yet completed.
func (q *Queue) EnqueueRetry(ctx context.Context, jobName string, scanID uint, priority, attempt int, delay time.Duration) error {
	return q.EnqueueRetryLane(ctx, LaneGeneral, jobName, scanID, priority, attempt, delay)
}

// EnqueueRetryLane is EnqueueRetry on a chosen lane, so a backed-off scan
// keeps the lane it was launched on.
func (q *Queue) EnqueueRetryLane(ctx context.Context, lane Lane, jobName string, scanID uint, priority, attempt int, delay time.Duration) error {
	body, err := json.Marshal(Payload{ScanID: scanID, Attempt: attempt})
	if err != nil {
		return err
	}
	_, err = jobs.Create(ctx, q.goqiteFor(lane), jobName, goqite.Message{Body: body, Priority: priority, Delay: delay})
	return err
}

// slogAdapter satisfies goqite's logger interface using slog.
type slogAdapter struct{ l *slog.Logger }

func (s slogAdapter) Info(msg string, args ...any) { s.l.Info(msg, args...) }
