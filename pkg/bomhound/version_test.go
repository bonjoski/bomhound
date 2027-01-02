package bomhound

import (
	"strings"
	"testing"
)

func TestVersion(t *testing.T) {
	if Version != "0.7.0" && Version != "v0.7.0" {
		t.Errorf("Unexpected Version: %s", Version)
	}

	formatted := FormattedVersion()
	if !strings.HasPrefix(formatted, "v0.7.0") {
		t.Errorf("Expected FormattedVersion to start with v0.7.0, got: %s", formatted)
	}

	// Test with metadata
	origCommit, origDate := GitCommit, BuildDate
	defer func() {
		GitCommit, BuildDate = origCommit, origDate
	}()

	GitCommit = "abc1234"
	BuildDate = "2026-10-28"
	withMeta := FormattedVersion()
	if withMeta != "v0.7.0 (abc1234, 2026-10-28)" {
		t.Errorf("Unexpected FormattedVersion with metadata: %s", withMeta)
	}

	BuildDate = "unknown"
	onlyCommit := FormattedVersion()
	if onlyCommit != "v0.7.0 (abc1234)" {
		t.Errorf("Unexpected FormattedVersion with commit only: %s", onlyCommit)
	}
}

func TestFormattedVersionBuildInfoFallback(t *testing.T) {
	origCommit, origDate := GitCommit, BuildDate
	defer func() {
		GitCommit, BuildDate = origCommit, origDate
	}()
	GitCommit = "none"
	BuildDate = "unknown"
	got := FormattedVersion()
	if !strings.HasPrefix(got, "v0.7.0") {
		t.Fatalf("expected FormattedVersion to start with v0.7.0, got %q", got)
	}
}
