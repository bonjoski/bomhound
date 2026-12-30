package bomhound

import (
	"fmt"
	"strings"

	kitbuildinfo "github.com/bonjoski/kit/buildinfo"
)

// Version is the single source of truth for bomhound's semantic release version.
var Version = "0.6.0"

// GitCommit and BuildDate can be optionally populated at build time via -ldflags.
var (
	GitCommit = "none"
	BuildDate = "unknown"
)

// FormattedVersion returns the version with 'v' prefix and optional build metadata
// resolved via github.com/bonjoski/kit/buildinfo.
func FormattedVersion() string {
	c := GitCommit
	if c == "unknown" || c == "none" {
		c = ""
	}
	d := BuildDate
	if d == "unknown" {
		d = ""
	}
	info := kitbuildinfo.Resolve("bomhound", Version, c, d)
	ver := info.Version
	if !strings.HasPrefix(ver, "v") {
		ver = "v" + ver
	}
	if info.Commit != "" && info.Commit != "none" {
		if info.Date != "" && info.Date != "unknown" {
			return fmt.Sprintf("%s (%s, %s)", ver, info.Commit, info.Date)
		}
		return fmt.Sprintf("%s (%s)", ver, info.Commit)
	}
	return ver
}
