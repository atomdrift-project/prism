package main

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
)

// queryBudget is the most statements a page is meant to send to postgres when
// none of what it shows is cached; all of it is, after. It is a guideline:
// past it a page is still served, and the log names what it ran.
const queryBudget = 4

// queryLogMax bounds the statements one log remembers; the count is of all.
const queryLogMax = 12

// tracedQuery is one statement sent to postgres.
type tracedQuery struct {
	start time.Time
	head  string
	took  atomic.Int64 // nanoseconds until its rows were read; 0 while it runs
}

// queryLog is the postgres statements one read caused, kept in its context
// (withQueryLog) and filled by queryTracer. A cache loader that outlives its
// request keeps counting here; the request log reads what had run when the
// response was written.
type queryLog struct {
	parent  *queryLog // the read this one is part of, which counts them too
	queries []*tracedQuery
	n       int
	mu      sync.Mutex
}

type (
	queryLogKey    struct{}
	tracedQueryKey struct{}
)

// withQueryLog starts counting the statements sent under ctx. A read already
// being counted keeps its count: the new log is part of it.
func withQueryLog(ctx context.Context) (context.Context, *queryLog) {
	l := &queryLog{}
	if parent, ok := ctx.Value(queryLogKey{}).(*queryLog); ok {
		l.parent = parent
	}
	return context.WithValue(ctx, queryLogKey{}, l), l
}

// read returns how many statements ran, and the first few with their times.
func (l *queryLog) read() (n int, stmts []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, q := range l.queries {
		stmts = append(stmts, fmt.Sprintf("%.1fms %s", float64(q.took.Load())/1e6, q.head))
	}
	return l.n, stmts
}

// record counts a statement against every log ctx carries; nil when none does.
func record(ctx context.Context, sql string) *tracedQuery {
	l, ok := ctx.Value(queryLogKey{}).(*queryLog)
	if !ok {
		return nil
	}
	head := strings.Join(strings.Fields(sql), " ")
	q := &tracedQuery{start: time.Now(), head: head[:min(len(head), 96)]}
	for ; l != nil; l = l.parent {
		l.mu.Lock()
		l.n++
		if len(l.queries) < queryLogMax {
			l.queries = append(l.queries, q)
		}
		l.mu.Unlock()
	}
	return q
}

// queryTracer records every statement the pool sends, batched ones included,
// against the read that caused it. It implements pgx.QueryTracer and
// pgx.BatchTracer.
type queryTracer struct{}

func (queryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	q := record(ctx, data.SQL)
	if q == nil {
		return ctx
	}
	return context.WithValue(ctx, tracedQueryKey{}, q)
}

func (queryTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if q, ok := ctx.Value(tracedQueryKey{}).(*tracedQuery); ok {
		q.took.Store(int64(time.Since(q.start)))
	}
}

func (queryTracer) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	return ctx
}

// TraceBatchQuery records a batch's statement once its result is read, so its
// own time is not known.
func (queryTracer) TraceBatchQuery(ctx context.Context, _ *pgx.Conn, data pgx.TraceBatchQueryData) {
	record(ctx, data.SQL)
}

func (queryTracer) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData) {}
