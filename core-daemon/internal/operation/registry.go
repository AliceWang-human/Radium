// Package operation owns live write admission, bounded results and cancellation.
// A transport request ID is not an operation ID: a reply can be lost after commit.
package operation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"time"
)

const (
	maxRetained = 32
	maxSummary  = 256 << 10
	retention   = 10 * time.Minute
)

var (
	ErrBusy      = errors.New("operation_busy")
	ErrConflict  = errors.New("operation_id_conflict")
	ErrUnknown   = errors.New("operation_outcome_unknown")
	ErrCancelled = errors.New("operation_cancelled")
	ErrInvalid   = errors.New("operation_invalid")
)

type Status struct {
	ID       string          `json:"operationId"`
	Method   string          `json:"method"`
	Phase    string          `json:"phase"`
	Done     int             `json:"done"`
	Total    int             `json:"total"`
	Stopping bool            `json:"stopping,omitempty"`
	Finished bool            `json:"finished"`
	Result   json.RawMessage `json:"result,omitempty"`
	Code     string          `json:"code,omitempty"`
}

type job struct {
	Status
	input  [32]byte
	ended  time.Time
	cancel context.CancelFunc
	ack    bool
}

type Registry struct {
	mu              sync.Mutex
	items           map[string]*job
	active          int
	closed          bool
	barrier         any
	scheduled       context.Context
	cancelScheduled context.CancelFunc
}
type Ticket struct {
	r   *Registry
	j   *job
	ctx context.Context
}
type ticketKey struct{}

func ValidID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, e := hex.DecodeString(id)
	return e == nil
}

// Freeze and admission are mutually exclusive, including requests scheduled
// but not yet executing. Owner is the stream, not a client-supplied ID.
func (r *Registry) Freeze(owner any) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || owner == nil || r.active != 0 || r.barrier != nil && r.barrier != owner {
		return false
	}
	r.cancelScheduledLocked()
	r.barrier = owner
	return true
}
func (r *Registry) Release(owner any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.barrier == owner {
		r.barrier = nil
	}
}

// Scheduled reads are cancelled on shutdown or handoff. Only publishing
// their candidate is a write. It must still enter the normal barrier.
func (r *Registry) Scheduled() (context.Context, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.barrier != nil {
		return nil, false
	}
	if r.scheduled == nil {
		r.scheduled, r.cancelScheduled = context.WithCancel(context.Background())
	}
	return r.scheduled, true
}
func (r *Registry) CancelScheduled() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cancelScheduledLocked()
}
func (r *Registry) cancelScheduledLocked() {
	if r.cancelScheduled != nil {
		r.cancelScheduled()
		r.scheduled, r.cancelScheduled = nil, nil
	}
}

func (r *Registry) Enter() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.barrier != nil {
		return false
	}
	r.active++
	return true
}
func (r *Registry) Leave() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.active--
}
func (r *Registry) Busy() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.active != 0
}
func (r *Registry) prune(now time.Time, reserving bool) {
	var oldest *job
	for id, j := range r.items {
		if !j.Finished {
			continue
		}
		if now.Sub(j.ended) >= retention {
			delete(r.items, id)
			continue
		}
		if oldest == nil || (j.ack && !oldest.ack) || j.ack == oldest.ack && j.ended.Before(oldest.ended) {
			oldest = j
		}
	}
	if reserving && len(r.items) >= maxRetained && oldest != nil {
		delete(r.items, oldest.ID)
	}
}

// Begin registers before a worker is scheduled. A replay never re-executes a
// retained ID. Mutating an existing ID's payload is an explicit conflict.
func (r *Registry) Begin(method, id string, raw []byte, budget time.Duration) (*Ticket, error) {
	if !ValidID(id) {
		return nil, ErrInvalid
	}
	fingerprint := sha256.Sum256(raw)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prune(time.Now(), false)
	if j := r.items[id]; j != nil {
		if j.Method != method || j.input != fingerprint {
			return nil, ErrConflict
		}
		return nil, errors.New("operation_registered")
	}
	if r.closed || r.barrier != nil {
		return nil, ErrBusy
	}
	for _, v := range r.items {
		if v.Method == method && !v.Finished {
			return nil, ErrBusy
		}
	}
	if r.items == nil {
		r.items = make(map[string]*job)
	}
	r.prune(time.Now(), true)
	if len(r.items) >= maxRetained {
		return nil, ErrBusy
	}
	var ctx context.Context
	var cancel context.CancelFunc
	if budget > 0 {
		ctx, cancel = context.WithTimeout(context.Background(), budget)
	} else {
		ctx, cancel = context.WithCancel(context.Background())
	}
	j := &job{Status: Status{ID: id, Method: method, Phase: "queued"}, input: fingerprint, cancel: cancel}
	r.items[id] = j
	r.active++
	return &Ticket{r, j, ctx}, nil
}
func (t *Ticket) Context() context.Context { return context.WithValue(t.ctx, ticketKey{}, t) }
func From(ctx context.Context) *Ticket     { t, _ := ctx.Value(ticketKey{}).(*Ticket); return t }
func (t *Ticket) Preparing() error         { return t.setPhase("preparing") }

// At this boundary the client can no longer assume that cancellation undoes a write.
func (t *Ticket) Commit() error { return t.setPhase("committing") }

func (t *Ticket) setPhase(phase string) error {
	if t == nil {
		return nil
	}
	t.r.mu.Lock()
	defer t.r.mu.Unlock()
	if t.ctx.Err() == context.DeadlineExceeded {
		return context.DeadlineExceeded
	}
	if t.j.Finished || t.ctx.Err() != nil {
		return ErrCancelled
	}
	t.j.Phase = phase
	return nil
}
func (t *Ticket) Progress(done, total int) bool {
	if t == nil {
		return true
	}
	t.r.mu.Lock()
	defer t.r.mu.Unlock()
	t.j.Done, t.j.Total = done, total
	return !t.j.Stopping
}
func (t *Ticket) Finish(result json.RawMessage, code string) {
	t.r.mu.Lock()
	defer t.r.mu.Unlock()
	if t.j.Finished {
		return
	}
	if len(result) > maxSummary {
		result = nil
		code = ErrUnknown.Error()
	}
	t.j.Result, t.j.Code, t.j.Phase = result, code, "completed"
	if code != "" {
		t.j.Phase = "failed"
	}
	if code == "operation_cancelled" {
		t.j.Phase = "cancelled"
	}
	if code == "sync_remote_written_local_pending" || code == ErrUnknown.Error() {
		t.j.Phase = "reconcile"
	}
	t.j.Finished = true
	t.j.ended = time.Now()
	t.j.cancel()
	t.r.active--
}
func (r *Registry) Get(id string, stop, ack bool) (Status, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prune(time.Now(), false)
	j := r.items[id]
	if j == nil {
		return Status{}, ErrUnknown
	}
	if stop && !j.Finished && j.Phase != "committing" {
		j.Stopping = true
		if j.Method != "subscription/refreshAll" {
			j.cancel()
		}
	}
	if ack && j.Finished {
		j.ack = true
		reply := j.Status
		reply.Result = nil
		return reply, nil
	}
	return j.Status, nil
}
func (r *Registry) List() []Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prune(time.Now(), false)
	out := []Status{}
	for _, j := range r.items {
		if !j.ack {
			s := j.Status
			s.Result = nil
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Cancellation is cooperative. An acknowledged commit must be allowed to settle.
func (r *Registry) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	r.cancelScheduledLocked()
	for _, j := range r.items {
		if !j.Finished && j.Phase != "committing" {
			j.Stopping = true
			j.cancel()
		}
	}
}
