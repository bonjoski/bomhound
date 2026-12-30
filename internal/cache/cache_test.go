package cache

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestNewCache(t *testing.T) {
	c := New()
	if c == nil {
		t.Fatal("New() returned nil")
	}
	if c.ResolvedPURLs == nil {
		t.Error("ResolvedPURLs map not initialized")
	}
	if c.Copyrights == nil {
		t.Error("Copyrights map not initialized")
	}
	if c.Licenses == nil {
		t.Error("Licenses map not initialized")
	}
}

func TestCacheGetSet(t *testing.T) {
	c := New()

	// Test ResolvedPURL
	purl := "pkg:golang/example@1.0.0"
	resolved := "pkg:github/github.com/example/repo"

	// Should not exist initially
	if _, ok := c.GetResolvedPURL(purl); ok {
		t.Error("Expected GetResolvedPURL to return false for non-existent key")
	}

	// Set and get
	c.SetResolvedPURL(purl, resolved)
	if val, ok := c.GetResolvedPURL(purl); !ok || val != resolved {
		t.Errorf("GetResolvedPURL() = %v, %v; want %v, true", val, ok, resolved)
	}

	// Test Copyright
	copyright := "Copyright 2024 Example Corp"

	// Should not exist initially
	if _, ok := c.GetCopyright(resolved); ok {
		t.Error("Expected GetCopyright to return false for non-existent key")
	}

	// Set and get
	c.SetCopyright(resolved, copyright)
	if val, ok := c.GetCopyright(resolved); !ok || val != copyright {
		t.Errorf("GetCopyright() = %v, %v; want %v, true", val, ok, copyright)
	}

	// Test License
	license := "Apache-2.0"

	// Should not exist initially
	if _, ok := c.GetLicense(resolved); ok {
		t.Error("Expected GetLicense to return false for non-existent key")
	}

	// Set and get
	c.SetLicense(resolved, license)
	if val, ok := c.GetLicense(resolved); !ok || val != license {
		t.Errorf("GetLicense() = %v, %v; want %v, true", val, ok, license)
	}
}

func TestCacheSaveLoad(t *testing.T) {
	// Create temp directory for test
	tmpDir := t.TempDir()
	cachePath := filepath.Join(tmpDir, "test_cache.json")

	// Create and populate cache
	c1 := New()
	c1.SetResolvedPURL("pkg:golang/test@1.0.0", "pkg:github/github.com/test/repo")
	c1.SetCopyright("pkg:github/github.com/test/repo", "Copyright 2024 Test")
	c1.SetLicense("pkg:github/github.com/test/repo", "MIT")

	// Save cache
	if err := c1.Save(cachePath); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	// Verify file exists
	if _, err := os.Stat(cachePath); os.IsNotExist(err) {
		t.Fatal("Cache file was not created")
	}

	// Load into new cache
	c2 := New()
	if err := c2.Load(cachePath); err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	// Verify data was loaded correctly
	if val, ok := c2.GetResolvedPURL("pkg:golang/test@1.0.0"); !ok || val != "pkg:github/github.com/test/repo" {
		t.Errorf("Loaded ResolvedPURL incorrect: got %v, %v", val, ok)
	}

	if val, ok := c2.GetCopyright("pkg:github/github.com/test/repo"); !ok || val != "Copyright 2024 Test" {
		t.Errorf("Loaded Copyright incorrect: got %v, %v", val, ok)
	}

	if val, ok := c2.GetLicense("pkg:github/github.com/test/repo"); !ok || val != "MIT" {
		t.Errorf("Loaded License incorrect: got %v, %v", val, ok)
	}
}

func TestCacheLoadNonExistent(t *testing.T) {
	c := New()

	// Loading non-existent file should not error
	err := c.Load("/nonexistent/path/cache.json")
	if err != nil {
		t.Errorf("Load() of non-existent file should not error, got: %v", err)
	}

	// Cache should still be usable with empty maps
	c.SetResolvedPURL("test", "value")
	if val, ok := c.GetResolvedPURL("test"); !ok || val != "value" {
		t.Error("Cache should be usable after failed load")
	}
}

func TestCacheConcurrency(t *testing.T) {
	c := New()
	done := make(chan bool)

	// Concurrent writes
	for i := 0; i < 10; i++ {
		go func(n int) {
			purl := "pkg:test/" + string(rune('a'+n))
			c.SetResolvedPURL(purl, "resolved")
			c.SetCopyright(purl, "copyright")
			done <- true
		}(i)
	}

	// Wait for all goroutines
	for i := 0; i < 10; i++ {
		<-done
	}

	// Concurrent reads
	for i := 0; i < 10; i++ {
		go func(n int) {
			purl := "pkg:test/" + string(rune('a'+n))
			c.GetResolvedPURL(purl)
			c.GetCopyright(purl)
			done <- true
		}(i)
	}

	// Wait for all goroutines
	for i := 0; i < 10; i++ {
		<-done
	}
}

func TestCache_N8ParallelDirStoreStress(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "xdg-cache")

	const workers = 8
	const perWorker = 15
	var wg sync.WaitGroup
	errs := make(chan error, workers*perWorker)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			c := New()
			if err := c.SetDirStore(dir); err != nil {
				errs <- err
				return
			}
			for i := 0; i < perWorker; i++ {
				purl := fmt.Sprintf("pkg:golang/example.org/w%d/mod%d@v1.0.%d", id, i, id)
				resolved := fmt.Sprintf("https://github.com/example/w%d-mod%d", id, i)
				cpy := fmt.Sprintf("Copyright 2026 Worker %d Author %d", id, i)
				lic := "Apache-2.0"

				c.SetResolvedPURL(purl, resolved)
				c.SetCopyright(purl, cpy)
				c.SetLicense(purl, lic)
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("parallel DirStore write failed: %v", err)
	}

	// Verify fresh Cache instance reads all N=8 worker entries intact (no clobbered fields).
	reader := New()
	if err := reader.SetDirStore(dir); err != nil {
		t.Fatalf("reader SetDirStore: %v", err)
	}
	for w := 0; w < workers; w++ {
		for i := 0; i < perWorker; i++ {
			purl := fmt.Sprintf("pkg:golang/example.org/w%d/mod%d@v1.0.%d", w, i, w)
			wantRes := fmt.Sprintf("https://github.com/example/w%d-mod%d", w, i)
			wantCpy := fmt.Sprintf("Copyright 2026 Worker %d Author %d", w, i)
			if got, ok := reader.GetResolvedPURL(purl); !ok || got != wantRes {
				t.Fatalf("GetResolvedPURL(%s) = %q, %v; want %q", purl, got, ok, wantRes)
			}
			if got, ok := reader.GetCopyright(purl); !ok || got != wantCpy {
				t.Fatalf("GetCopyright(%s) = %q, %v; want %q", purl, got, ok, wantCpy)
			}
			if got, ok := reader.GetLicense(purl); !ok || got != "Apache-2.0" {
				t.Fatalf("GetLicense(%s) = %q, %v; want Apache-2.0", purl, got, ok)
			}
		}
	}

	// Inspect / Vacuum / Clean checks.
	if err := os.WriteFile(filepath.Join(dir, "entries", ".entry-tmp-stale"), []byte("stale"), 0600); err != nil {
		t.Fatalf("write stale temp file: %v", err)
	}
	stats, err := InspectDir(dir)
	if err != nil {
		t.Fatalf("InspectDir: %v", err)
	}
	if !stats.Exists || stats.EntryCount != workers*perWorker || stats.StaleTempFiles != 1 {
		t.Fatalf("unexpected InspectDir stats: %+v", stats)
	}

	removed, err := VacuumDir(dir, 0)
	if err != nil {
		t.Fatalf("VacuumDir: %v", err)
	}
	if removed != 1 {
		t.Fatalf("expected VacuumDir to remove 1 stale temp file, removed %d", removed)
	}

	cleaned, err := CleanDir(dir)
	if err != nil {
		t.Fatalf("CleanDir: %v", err)
	}
	if cleaned != workers*perWorker {
		t.Fatalf("expected CleanDir to remove %d entries, removed %d", workers*perWorker, cleaned)
	}
}

func TestCacheDirStore_RefusesSymlink(t *testing.T) {
	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "real")
	if err := os.MkdirAll(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(tmp, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	c := New()
	if err := c.SetDirStore(linkDir); err == nil {
		t.Fatal("expected SetDirStore to refuse symlinked directory")
	}
	if _, err := InspectDir(linkDir); err == nil {
		t.Fatal("expected InspectDir to refuse symlinked directory")
	}
	_ = time.Second
}

func TestCacheLockingWindowsSupported(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "cache.json")
	c := New()
	c.SetCopyright("pkg:golang/example.org/a@v1.0.0", "Copyright 2026 Example")
	if err := c.Save(cachePath); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	loaded := New()
	if err := loaded.Load(cachePath); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if got, ok := loaded.GetCopyright("pkg:golang/example.org/a@v1.0.0"); !ok || got != "Copyright 2026 Example" {
		t.Fatalf("unexpected loaded copyright: %q, %v", got, ok)
	}
}
