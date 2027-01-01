package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/bonjoski/kit/logging"
)

type logFlags struct {
	format    string
	level     string
	formatSet bool
	levelSet  bool
}

func configureLogger(format, level string, w io.Writer) (*slog.Logger, error) {
	return configureLoggerFromFlags(logFlags{
		format:    format,
		level:     level,
		formatSet: format != "",
		levelSet:  level != "",
	}, w)
}

func configureLoggerFromFlags(lf logFlags, w io.Writer) (*slog.Logger, error) {
	if w == nil {
		w = os.Stderr
	}
	fmtNorm := strings.ToLower(strings.TrimSpace(lf.format))
	if !lf.formatSet {
		fmtNorm = "text"
	}
	switch fmtNorm {
	case "json", "text":
	default:
		return nil, fmt.Errorf("invalid --log-format %q (must be json or text)", lf.format)
	}

	lvlNorm := strings.ToLower(strings.TrimSpace(lf.level))
	if !lf.levelSet {
		lvlNorm = "info"
	}
	var lvl slog.Level
	switch lvlNorm {
	case "debug":
		lvl = slog.LevelDebug
	case "info":
		lvl = slog.LevelInfo
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return nil, fmt.Errorf("invalid --log-level %q (must be debug, info, warn, or error)", lf.level)
	}

	return logging.NewLogger(logging.Config{
		Format: fmtNorm,
		Level:  lvl,
		Writer: w,
	}), nil
}

func extractLogFlags(args []string) (lf logFlags, rest []string, err error) {
	rest = make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		switch {
		case a == "--log-format" || a == "-log-format":
			if i+1 >= len(args) {
				return lf, nil, fmt.Errorf("flag %s requires a value", a)
			}
			lf.format = args[i+1]
			lf.formatSet = true
			i++
		case strings.HasPrefix(a, "--log-format="):
			lf.format = strings.TrimPrefix(a, "--log-format=")
			lf.formatSet = true
		case strings.HasPrefix(a, "-log-format="):
			lf.format = strings.TrimPrefix(a, "-log-format=")
			lf.formatSet = true
		case a == "--log-level" || a == "-log-level":
			if i+1 >= len(args) {
				return lf, nil, fmt.Errorf("flag %s requires a value", a)
			}
			lf.level = args[i+1]
			lf.levelSet = true
			i++
		case strings.HasPrefix(a, "--log-level="):
			lf.level = strings.TrimPrefix(a, "--log-level=")
			lf.levelSet = true
		case strings.HasPrefix(a, "-log-level="):
			lf.level = strings.TrimPrefix(a, "-log-level=")
			lf.levelSet = true
		default:
			rest = append(rest, a)
		}
	}
	return lf, rest, nil
}
