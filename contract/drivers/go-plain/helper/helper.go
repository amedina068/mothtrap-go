// Package helper is the code that the scenario in_app_rule excludes.
package helper

// Call calls f. Its frame is between the frames of the driver.
func Call(f func()) { f() }
