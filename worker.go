package mothtrap

import (
	"context"
	"slices"
	"sync"
	"time"
)

const (
	batchCount = 50
	batchBytes = 1 << 20
	batchTime  = 5 * time.Second
	// maxStopTime is how long Close waits for the end of the goroutine after it stopped the
	// request. Only a Transport of the app can need more time.
	maxStopTime = time.Second
)

// queued is an item that waits.
type queued struct {
	item   Item
	number uint64
	moment time.Time
}

// flush is a call that waits for the items to a number.
type flush struct {
	number uint64
	done   chan struct{}
}

// worker keeps the items in a queue with a limit, and sends them from one goroutine.
//
// It sends a batch at 50 items, at 1 MiB of JSON, 5 seconds after the first item, or at a flush
// (PROTOCOL.md, section 2, "Batching"). The limits of the queue include the batch that the
// goroutine sends now. When an outage pause starts, the worker drops the items that wait.
type worker struct {
	send func(ctx context.Context, items []Item) (taken int, err error)
	// target is the text " to <host>" for the log, or an empty text.
	target   string
	log      *sdkLog
	state    *sendState
	maxCount int
	maxBytes int

	stop context.CancelFunc
	ctx  context.Context //nolint:containedctx // It is the life of the goroutine.
	wake chan struct{}
	done chan struct{}

	mutex      sync.Mutex
	queue      []queued
	queueBytes int
	// count and bytes are the items that wait and the items of the current send.
	count, bytes int
	// last is the number of the newest item, and finished of the newest item that left the worker.
	// All the items to flushTo go out with no wait.
	last, finished, flushTo uint64
	flushes                 []flush
	isRunning               bool
	isClosed                bool
	// unsent is the number of the events since the last batch that the server took.
	unsent  int
	failure string
}

func newWorker(o *Options, log *sdkLog, state *sendState) *worker {
	ctx, stop := context.WithCancel(context.Background())
	return &worker{
		log: log, state: state, maxCount: o.MaxQueueSize, maxBytes: o.MaxQueueBytes,
		ctx: ctx, stop: stop, wake: make(chan struct{}, 1), done: make(chan struct{}),
	}
}

func (w *worker) isFull() bool {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	return w.count >= w.maxCount || w.bytes >= w.maxBytes
}

// countUnsent counts an event that the SDK dropped before the queue.
func (w *worker) countUnsent() {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	w.unsent++
}

func (w *worker) refuse() {
	w.countUnsent()
	w.log.debug("The queue of the SDK is full. The SDK dropped the event.")
}

// submit adds an item. It never waits for the network.
func (w *worker) submit(item Item) bool {
	size := len(item.Data)
	w.mutex.Lock()
	// An empty queue takes an item of each size.
	if w.isClosed || w.count >= w.maxCount || (w.count > 0 && w.bytes+size > w.maxBytes) {
		isClosed := w.isClosed
		w.mutex.Unlock()
		if isClosed {
			return false
		}
		w.refuse()
		return false
	}
	w.last++
	w.queue = append(w.queue, queued{item, w.last, time.Now()})
	w.queueBytes += size
	w.count++
	w.bytes += size
	w.unsent++
	if !w.isRunning {
		w.isRunning = true
		go w.run()
	}
	isFirst := len(w.queue) == 1
	isReady := len(w.queue) >= batchCount || w.queueBytes >= batchBytes
	w.mutex.Unlock()
	if isFirst || isReady {
		w.signal()
	}
	return true
}

func (w *worker) signal() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *worker) run() {
	defer close(w.done)
	for {
		w.dropPaused()
		items, wait, isEnd := w.next()
		if isEnd {
			return
		}
		if len(items) > 0 {
			w.deliver(items)
			continue
		}
		w.sleep(wait)
	}
}

func (w *worker) sleep(wait time.Duration) {
	var timeout <-chan time.Time
	if wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case <-w.wake:
	case <-timeout:
	case <-w.ctx.Done():
	}
}

// next takes the next batch from the queue. With no batch, it gives the time to wait, or 0 to wait
// for the next item. It ends when the worker is closed.
func (w *worker) next() (items []queued, wait time.Duration, isEnd bool) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	if w.ctx.Err() != nil {
		w.remove(len(w.queue))
		return nil, 0, true
	}
	if len(w.queue) == 0 {
		return nil, 0, false
	}
	first := w.queue[0]
	wait = batchTime - time.Since(first.moment)
	if len(w.queue) < batchCount && w.queueBytes < batchBytes && first.number > w.flushTo && wait > 0 {
		return nil, wait, false
	}
	size, count := 0, 0
	for _, waiting := range w.queue[:min(len(w.queue), batchCount)] {
		if count > 0 && size+len(waiting.item.Data) > batchBytes {
			break
		}
		size += len(waiting.item.Data)
		count++
	}
	items, w.queue = w.queue[:count:count], w.queue[count:]
	w.queueBytes -= size
	return items, 0, false
}

// remove drops the oldest items of the queue. The caller holds the lock.
func (w *worker) remove(count int) {
	items := w.queue[:count]
	w.queue = w.queue[count:]
	for _, waiting := range items {
		w.queueBytes -= len(waiting.item.Data)
	}
	w.finish(items)
}

// finish counts the items that left the worker, and ends the flushes that waited for them. The
// caller holds the lock.
func (w *worker) finish(items []queued) {
	if len(items) == 0 {
		return
	}
	w.count -= len(items)
	for _, waiting := range items {
		w.bytes -= len(waiting.item.Data)
	}
	w.finished = items[len(items)-1].number
	w.flushes = slices.DeleteFunc(w.flushes, func(waiting flush) bool {
		if waiting.number > w.finished {
			return false
		}
		close(waiting.done)
		return true
	})
}

// dropPaused drops the items that waited while a send failed, so that the SDK never sends old
// items after the pause.
func (w *worker) dropPaused() {
	if !w.state.isPaused() {
		return
	}
	w.mutex.Lock()
	count := len(w.queue)
	w.remove(count)
	w.mutex.Unlock()
	if count > 0 {
		w.log.lost("an outage pause", count)
	}
}

func (w *worker) deliver(waiting []queued) {
	items := make([]Item, len(waiting))
	for index := range waiting {
		items[index] = waiting[index].item
	}
	taken := 0
	failure := "an error of the transport"
	isDone := false
	defer func() {
		// A Transport of the app can panic.
		if !isDone {
			_ = recover()
			w.log.once("The transport had a panic. The SDK dropped the batch.")
		}
		w.release(waiting, taken, failure)
	}()
	var err error
	taken, err = w.send(w.ctx, items)
	isDone = true
	if err == nil {
		failure = ""
		return
	}
	taken = 0
	if w.ctx.Err() == nil {
		w.log.once("The transport failed: " + cut(err.Error(), 500))
	}
}

func (w *worker) release(items []queued, taken int, failure string) {
	w.mutex.Lock()
	defer w.mutex.Unlock()
	w.failure = failure
	if taken > 0 {
		// Mothtrap is back. The log already has a line for each older loss.
		w.unsent = w.count - taken
	}
	w.finish(items)
}

// flush sends the items now, and waits until they left the worker. It returns false when the time
// is over.
func (w *worker) flush(timeout time.Duration) bool {
	w.mutex.Lock()
	if w.count == 0 {
		w.mutex.Unlock()
		return true
	}
	w.flushTo = w.last
	waiting := flush{w.last, make(chan struct{})}
	w.flushes = append(w.flushes, waiting)
	w.mutex.Unlock()
	w.signal()
	if timeout <= 0 {
		return false
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-waiting.done:
		return true
	case <-timer.C:
		return false
	case <-w.done:
		return false
	}
}

// close sends the items that wait, then stops the goroutine. In an outage pause it does not wait,
// because the SDK sends nothing. The events that did not go out give one log line.
func (w *worker) close(timeout time.Duration) bool {
	w.state.close()
	if w.state.isPaused() {
		timeout = 0
	}
	isFlushed := w.flush(timeout)
	w.mutex.Lock()
	isRunning := w.isRunning
	w.isClosed = true
	w.mutex.Unlock()
	w.stop()
	if isRunning {
		timer := time.NewTimer(maxStopTime)
		defer timer.Stop()
		select {
		case <-w.done:
		case <-timer.C:
		}
	}
	w.report()
	return isFlushed
}

func (w *worker) report() {
	w.mutex.Lock()
	count, cause := w.unsent, w.failure
	w.unsent = 0
	w.mutex.Unlock()
	if count == 0 {
		return
	}
	cause = firstText(cause, w.state.getCause(), "that the send did not end in time")
	w.log.write("The SDK stopped before it sent " + countEvents(count) + w.target + ". The cause is " + cause +
		". The SDK does not send them later.")
}
