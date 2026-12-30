// Package mothtrap sends the errors, the panics and the log messages of a Go app to a
// Mothtrap server. Mothtrap is a self-hosted error tracker.
//
// Call [Init] one time at the start of main, and defer [Close] and [Recover]:
//
//	func main() {
//		if err := mothtrap.Init(mothtrap.Options{Environment: "production"}); err != nil {
//			log.Println(err)
//		}
//		defer mothtrap.Close()
//		defer mothtrap.Recover()
//		// ...
//	}
//
// The functions do nothing before [Init]. They never panic into the app, and they never wait
// for the network. One goroutine sends the events in the background.
//
// # Scopes
//
// The user, the tags and the breadcrumbs are in a scope, and the scope is in the
// [context.Context]. If a context has no scope, a function uses the global scope, and its data
// goes into the events of all the goroutines. [Handler] gives each request its own scope.
//
// # Panics
//
// Go has no global hook for a panic. A deferred [Recover] captures only the panic of its own
// goroutine. Start the other goroutines with [Go].
package mothtrap
