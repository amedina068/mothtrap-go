package mothtrap

import (
	"log/slog"
	"strings"
)

// Level is the severity of an event or of a breadcrumb.
type Level string

// The levels of the protocol, from the lowest to the highest.
const (
	LevelDebug    Level = "debug"
	LevelInfo     Level = "info"
	LevelWarning  Level = "warning"
	LevelError    Level = "error"
	LevelCritical Level = "critical"
	LevelFatal    Level = "fatal"
)

var levelRanks = map[Level]int{
	LevelDebug: 0, LevelInfo: 1, LevelWarning: 2, LevelError: 3, LevelCritical: 4, LevelFatal: 5,
}

var levelAliases = map[string]Level{
	"warn": LevelWarning, "err": LevelError, "crit": LevelCritical, "notice": LevelInfo,
	"alert": LevelCritical, "emergency": LevelFatal, "panic": LevelFatal,
}

// normalizeLevel gives a level of the protocol, or fallback for an unknown name.
func normalizeLevel(level Level, fallback Level) Level {
	if _, ok := levelRanks[level]; ok {
		return level
	}
	name := strings.ToLower(strings.TrimSpace(string(level)))
	if _, ok := levelRanks[Level(name)]; ok {
		return Level(name)
	}
	if found, ok := levelAliases[name]; ok {
		return found
	}
	return fallback
}

// levelFromSlog maps a level of slog with the severity numbers of OpenTelemetry
// (PROTOCOL.md, section 10). The number of slog plus 9 is the number of OpenTelemetry.
func levelFromSlog(level slog.Level) Level {
	switch {
	case level >= 14:
		return LevelFatal
	case level >= 12:
		return LevelCritical
	case level >= slog.LevelError:
		return LevelError
	case level >= slog.LevelWarn:
		return LevelWarning
	case level >= slog.LevelInfo:
		return LevelInfo
	default:
		return LevelDebug
	}
}
