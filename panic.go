package mothtrap

import "context"

// CapturePanic sends the value of a panic that your code recovered, and returns the id of the
// event. Call it in the deferred function, so that the event has the stack of the panic:
//
//	defer func() {
//		if value := recover(); value != nil {
//			mothtrap.CapturePanic(ctx, value)
//		}
//	}()
//
// The level is "error", because the process continues.
func CapturePanic(ctx context.Context, value any) string {
	return capturePanic(ctx, value, LevelError)
}

func capturePanic(ctx context.Context, value any, level Level) (id string) {
	c := active()
	if c == nil || value == nil {
		return ""
	}
	defer c.guard("CapturePanic")
	calls := &appCalls{}
	if calls.nested() {
		return ""
	}
	d := &draft{level: level, how: mechanism{mechanismPanic, false}, panicValue: value, isPanic: true}
	if err, ok := value.(error); ok {
		d.links = errorTree(err, calls)
	}
	return c.capture(ctx, calls, d)
}

// Recover sends the panic that ends the program, waits for ShutdownTimeout at most, and starts the
// panic again with the same value. So the program still prints the panic and ends with the exit code 2.
//
// Defer it in main. It works only for the goroutine that defers it:
//
//	defer mothtrap.Recover()
func Recover() {
	if value := recover(); value != nil {
		capturePanic(context.Background(), value, LevelFatal)
		flushBeforeExit()
		panic(value)
	}
}

// Go starts a goroutine with a copy of the scope of the context. If the function has a panic, Go
// does the work of [Recover]: it sends the panic, and the panic ends the program.
//
// Go (the language) has no global hook for a panic. A panic in a goroutine that starts with a
// plain go statement ends the program with no event.
func Go(ctx context.Context, function func(ctx context.Context)) {
	ctx = NewScope(ctx)
	go func() {
		defer func() {
			if value := recover(); value != nil {
				capturePanic(ctx, value, LevelFatal)
				flushBeforeExit()
				panic(value)
			}
		}()
		function(ctx)
	}()
}

// flushBeforeExit sends the events of a program that ends. A deferred Close runs after it, and must
// not wait a second time.
func flushBeforeExit() {
	if c := active(); c != nil && !Flush(c.options.ShutdownTimeout) {
		c.isEnding.Store(true)
		c.worker.report()
	}
}
