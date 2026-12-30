package mothtrap

import (
	"reflect"
	"runtime"
	"time"
)

// maxAppTime is the time that all the calls to the methods of the app can use for one event,
// for example Error() and String(). The SDK cannot stop one slow call.
const maxAppTime = 100 * time.Millisecond

// appCalls runs code of the app inside the SDK: Error(), String(), the hooks and the logger.
//
// A panic of this code never reaches the app. This code can also call the SDK again. Without a
// check, a BeforeSend that captures an error starts itself again until the stack is full, and Go
// then ends the process. So the SDK marks the stack with runAppCode, and a call from inside such
// a frame does nothing.
type appCalls struct {
	spent     time.Duration
	isChecked bool
	isNested  bool
}

// nested reports if code of the app that the SDK runs called the SDK.
func (a *appCalls) nested() bool {
	if !a.isChecked {
		a.isChecked = true
		a.isNested = calledFromAppCode()
	}
	return a.isNested
}

// run calls the function in the time limit. It returns false when the function did not run or
// did not end, for example because of a panic.
func (a *appCalls) run(function func()) bool {
	if a.spent >= maxAppTime || a.nested() {
		return false
	}
	started := time.Now()
	ok := safely(function)
	a.spent += time.Since(started)
	return ok
}

// safely calls code of the app and catches its panic. The time limit does not apply.
func safely(function func()) (ok bool) {
	defer func() {
		if !ok {
			// A runtime.Goexit also comes here. It has no value, and the goroutine ends.
			_ = recover()
		}
	}()
	runAppCode(function)
	return true
}

// runAppCode is the mark on the stack. The compiler must not remove its frame.
//
//go:noinline
func runAppCode(function func()) {
	function()
}

var appCodeEntry = reflect.ValueOf(runAppCode).Pointer()

// calledFromAppCode looks for the frame of runAppCode in the newest part of the stack.
func calledFromAppCode() bool {
	var pcs [256]uintptr
	for _, pc := range pcs[:runtime.Callers(2, pcs[:])] {
		if function := runtime.FuncForPC(pc - 1); function != nil && function.Entry() == appCodeEntry {
			return true
		}
	}
	return false
}
