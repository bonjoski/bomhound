package cache

import (
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// DefaultNegativeTTL is the duration for which negative (not-found) lookups are cached.
const DefaultNegativeTTL = 7 * 24 * time.Hour

const maxCacheFileBytes = 64 << 20 // 64 MiB max cache file read

// Cache stores resolved PURLs, copyright notices, license data, and negative lookup timestamps.
type Cache struct {
	ResolvedPURLs   map[string]string `json:"resolved_purls"`
	Copyrights      map[string]string `json:"copyrights"`
	Licenses        map[string]string `json:"licenses,omitempty"`
	NegativeLookups map[string]int64  `json:"negative_lookups,omitempty"` // purl -> unix timestamp
	dirStorePath    string
	mu              sync.RWMutex
	diskMu          sync.Mutex
}

// New creates a new in-memory Cache.
func New() *Cache {
	return &Cache{
		ResolvedPURLs:   make(map[string]string),
		Copyrights:      make(map[string]string),
		Licenses:        make(map[string]string),
		NegativeLookups: make(map[string]int64),
	}
}

// SetDirStore configures a directory for atomic content-addressed entry caching.
// Refuses empty paths or symlinked cache or entries directories.
func (c *Cache) SetDirStore(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("cache directory cannot be empty")
	}
	cleaned := filepath.Clean(dir)
	if lfi, err := os.Lstat(cleaned); err == nil {
		if lfi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlinked cache directory %s", cleaned)
		}
		if !lfi.IsDir() {
			return fmt.Errorf("cache path %s is not a directory", cleaned)
		}
	}
	if err := os.MkdirAll(cleaned, 0700); err != nil {
		return fmt.Errorf("creating cache directory: %w", err)
	}
	root, err := os.OpenRoot(cleaned)
	if err != nil {
		return fmt.Errorf("opening cache root: %w", err)
	}
	defer root.Close()
	if efi, err := root.Lstat("entries"); err == nil {
		if efi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlinked cache entries directory %s", filepath.Join(cleaned, "entries"))
		}
		if !efi.IsDir() {
			return fmt.Errorf("cache entries path %s is not a directory", filepath.Join(cleaned, "entries"))
		}
	} else if os.IsNotExist(err) {
		if mkErr := root.Mkdir("entries", 0700); mkErr != nil && !os.IsExist(mkErr) {
			return fmt.Errorf("creating cache entries directory: %w", mkErr)
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.dirStorePath = cleaned
	return nil
}

// Dir returns the configured content-addressed cache directory, if any.
func (c *Cache) Dir() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.dirStorePath
}

// Load reads the cache from a JSON file using bounded, symlink-guarded reads.
func (c *Cache) Load(path string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	data, err := readBoundedRegularFile(path, maxCacheFileBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("reading cache file: %w", err)
	}

	var diskCache Cache
	if err := json.Unmarshal(data, &diskCache); err != nil {
		return fmt.Errorf("unmarshaling cache: %w", err)
	}

	c.ensureMapsLocked()
	for k, v := range diskCache.ResolvedPURLs {
		c.ResolvedPURLs[k] = v
	}
	for k, v := range diskCache.Copyrights {
		c.Copyrights[k] = v
	}
	for k, v := range diskCache.Licenses {
		c.Licenses[k] = v
	}
	for k, v := range diskCache.NegativeLookups {
		c.NegativeLookups[k] = v
	}

	return nil
}

func (c *Cache) ensureMapsLocked() {
	if c.ResolvedPURLs == nil {
		c.ResolvedPURLs = make(map[string]string)
	}
	if c.Copyrights == nil {
		c.Copyrights = make(map[string]string)
	}
	if c.Licenses == nil {
		c.Licenses = make(map[string]string)
	}
	if c.NegativeLookups == nil {
		c.NegativeLookups = make(map[string]int64)
	}
}

// Save atomically writes the cache to a JSON file using an os.OpenRoot-confined
// cross-process advisory file lock and a read-merge-write strategy to prevent lost-update races.
func (c *Cache) Save(path string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.ensureMapsLocked()

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("creating cache directory: %w", err)
		}
	}

	if lfi, err := os.Lstat(path); err == nil && lfi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write cache through symlink: %s", path)
	}

	// Acquire cross-process advisory file lock inside os.OpenRoot without mutating existing parent directory modes.
	lockDir := dir
	if lockDir == "" {
		lockDir = "."
	}
	lockRoot, err := os.OpenRoot(lockDir)
	if err != nil {
		return fmt.Errorf("opening cache lock parent: %w", err)
	}
	defer func() { _ = lockRoot.Close() }()

	lockBase := filepath.Base(path) + ".lock"
	var lf *os.File
	// Retry transient ENOENT from concurrent Darwin APFS openat(O_CREAT|O_NOFOLLOW) races.
	for attempt := 0; attempt < 8; attempt++ {
		if lfi, lErr := lockRoot.Lstat(lockBase); lErr == nil && lfi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to open symlinked cache lock file: %s", path+".lock")
		}
		lf, err = lockRoot.OpenFile(lockBase, os.O_CREATE|os.O_RDWR, 0600)
		if err == nil || !errors.Is(err, os.ErrNotExist) {
			break
		}
		runtime.Gosched()
	}
	if err != nil {
		return fmt.Errorf("opening cache lock file: %w", err)
	}
	defer lf.Close()

	if err := lockFile(lf); err != nil {
		return fmt.Errorf("acquiring cache flock: %w", err)
	}
	defer func() {
		_ = unlockFile(lf)
	}()

	// 1. Read existing on-disk state under lock to merge external changes
	if data, err := readBoundedRegularFile(path, maxCacheFileBytes); err == nil && len(data) > 0 {
		var diskCache Cache
		if err := json.Unmarshal(data, &diskCache); err == nil {
			for k, v := range diskCache.ResolvedPURLs {
				if _, ok := c.ResolvedPURLs[k]; !ok {
					c.ResolvedPURLs[k] = v
				}
			}
			for k, v := range diskCache.Copyrights {
				if _, ok := c.Copyrights[k]; !ok {
					c.Copyrights[k] = v
				}
			}
			for k, v := range diskCache.Licenses {
				if _, ok := c.Licenses[k]; !ok {
					c.Licenses[k] = v
				}
			}
			for k, v := range diskCache.NegativeLookups {
				if _, ok := c.NegativeLookups[k]; !ok {
					c.NegativeLookups[k] = v
				}
			}
		}
	}

	// 2. Marshal merged cache
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling cache: %w", err)
	}

	// 3. Write to temporary file with strict 0600 permissions
	tmpFile, err := os.CreateTemp(dir, ".sbom-cache-tmp-*")
	if err != nil {
		return fmt.Errorf("creating temporary cache file: %w", err)
	}
	tmpName := tmpFile.Name()
	renamed := false
	defer func() {
		if !renamed {
			if rmErr := os.Remove(tmpName); rmErr != nil && !os.IsNotExist(rmErr) {
				return
			}
		}
	}()

	if err := tmpFile.Chmod(0600); err != nil {
		tmpFile.Close()
		return fmt.Errorf("setting 0600 mode on temporary cache: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		return fmt.Errorf("writing temporary cache: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		return fmt.Errorf("syncing temporary cache: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("closing temporary cache: %w", err)
	}

	// 4. Atomic commit via os.Rename
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("atomic cache rename: %w", err)
	}
	renamed = true
	return nil
}

// GetResolvedPURL retrieves a resolved PURL from memory or the content-addressed dir store.
func (c *Cache) GetResolvedPURL(purl string) (string, bool) {
	c.mu.RLock()
	val, ok := c.ResolvedPURLs[purl]
	dirStore := c.dirStorePath
	c.mu.RUnlock()

	if ok {
		return val, true
	}

	if dirStore != "" {
		if entry, err := c.readDirEntry(purl); err == nil && entry.ResolvedPURL != "" {
			c.SetResolvedPURL(purl, entry.ResolvedPURL)
			return entry.ResolvedPURL, true
		}
	}

	return "", false
}

// SetResolvedPURL stores a resolved PURL in the cache.
func (c *Cache) SetResolvedPURL(purl, resolved string) {
	c.mu.Lock()
	c.ResolvedPURLs[purl] = resolved
	dirStore := c.dirStorePath
	c.mu.Unlock()

	if dirStore != "" {
		if err := c.writeDirEntry(purl, dirEntry{PURL: purl, ResolvedPURL: resolved}); err != nil {
			return
		}
	}
}

// GetCopyright retrieves a copyright notice from the cache.
func (c *Cache) GetCopyright(purl string) (string, bool) {
	c.mu.RLock()
	val, ok := c.Copyrights[purl]
	dirStore := c.dirStorePath
	c.mu.RUnlock()

	if ok {
		return val, true
	}

	if dirStore != "" {
		if entry, err := c.readDirEntry(purl); err == nil && entry.Copyright != "" {
			c.SetCopyright(purl, entry.Copyright)
			return entry.Copyright, true
		}
	}

	return "", false
}

// SetCopyright stores a copyright in the cache.
func (c *Cache) SetCopyright(purl, copyright string) {
	c.mu.Lock()
	c.Copyrights[purl] = copyright
	dirStore := c.dirStorePath
	c.mu.Unlock()

	if dirStore != "" {
		if err := c.writeDirEntry(purl, dirEntry{PURL: purl, Copyright: copyright}); err != nil {
			return
		}
	}
}

// IsNegative checks if a PURL is currently cached as having no copyright within the given TTL.
func (c *Cache) IsNegative(purl string, ttl time.Duration) bool {
	if ttl == 0 {
		ttl = DefaultNegativeTTL
	}
	if ttl < 0 {
		return false
	}

	c.mu.RLock()
	ts, ok := c.NegativeLookups[purl]
	dirStore := c.dirStorePath
	c.mu.RUnlock()

	if ok {
		return time.Since(time.Unix(ts, 0)) < ttl
	}
	if dirStore != "" {
		if entry, err := c.readDirEntry(purl); err == nil && entry.NegativeTimestamp > 0 {
			c.mu.Lock()
			c.NegativeLookups[purl] = entry.NegativeTimestamp
			c.mu.Unlock()
			return time.Since(time.Unix(entry.NegativeTimestamp, 0)) < ttl
		}
	}
	return false
}

// SetNegative records a negative lookup (no copyright found) to prevent repeated API calls.
func (c *Cache) SetNegative(purl string) {
	now := time.Now().Unix()
	c.mu.Lock()
	c.NegativeLookups[purl] = now
	dirStore := c.dirStorePath
	c.mu.Unlock()

	if dirStore != "" {
		_ = c.writeDirEntry(purl, dirEntry{PURL: purl, NegativeTimestamp: now})
	}
}

// GetLicense retrieves a license from the cache.
func (c *Cache) GetLicense(purl string) (string, bool) {
	c.mu.RLock()
	val, ok := c.Licenses[purl]
	dirStore := c.dirStorePath
	c.mu.RUnlock()
	if ok {
		return val, true
	}
	if dirStore != "" {
		if entry, err := c.readDirEntry(purl); err == nil && entry.License != "" {
			c.mu.Lock()
			c.Licenses[purl] = entry.License
			c.mu.Unlock()
			return entry.License, true
		}
	}
	return "", false
}

// SetLicense stores a license in the cache.
func (c *Cache) SetLicense(purl, license string) {
	c.mu.Lock()
	c.Licenses[purl] = license
	dirStore := c.dirStorePath
	c.mu.Unlock()

	if dirStore != "" {
		_ = c.writeDirEntry(purl, dirEntry{PURL: purl, License: license})
	}
}

type dirEntry struct {
	PURL              string `json:"purl"`
	ResolvedPURL      string `json:"resolved_purl,omitempty"`
	Copyright         string `json:"copyright,omitempty"`
	License           string `json:"license,omitempty"`
	NegativeTimestamp int64  `json:"negative_timestamp,omitempty"`
	Timestamp         int64  `json:"timestamp"`
}

func (c *Cache) hashKey(key string) string {
	sum := sha512.Sum512([]byte(strings.TrimSpace(key)))
	return hex.EncodeToString(sum[:])
}

func openEntriesRoot(dirStore string) (*os.Root, *os.Root, error) {
	if strings.TrimSpace(dirStore) == "" {
		return nil, nil, fmt.Errorf("cache directory cannot be empty")
	}
	baseRoot, err := os.OpenRoot(filepath.Clean(dirStore))
	if err != nil {
		return nil, nil, err
	}
	efi, err := baseRoot.Lstat("entries")
	if err != nil {
		_ = baseRoot.Close()
		return nil, nil, err
	}
	if efi.Mode()&os.ModeSymlink != 0 || !efi.IsDir() {
		_ = baseRoot.Close()
		return nil, nil, fmt.Errorf("refusing symlinked or non-directory entries store in %s", dirStore)
	}
	eroot, err := baseRoot.OpenRoot("entries")
	if err != nil {
		_ = baseRoot.Close()
		return nil, nil, err
	}
	return baseRoot, eroot, nil
}

func (c *Cache) readDirEntry(purl string) (*dirEntry, error) {
	c.mu.RLock()
	dirStore := c.dirStorePath
	c.mu.RUnlock()
	if dirStore == "" {
		return nil, os.ErrNotExist
	}
	baseRoot, eroot, err := openEntriesRoot(dirStore)
	if err != nil {
		return nil, err
	}
	defer baseRoot.Close()
	defer eroot.Close()

	return readDirEntryFromRoot(eroot, c.hashKey(purl))
}

func readDirEntryFromRoot(eroot *os.Root, hash string) (*dirEntry, error) {
	name := hash + ".json"
	lfi, err := eroot.Lstat(name)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular or symlinked cache entry %s", name)
	}
	f, err := eroot.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 1<<20 {
		return nil, fmt.Errorf("cache entry %s exceeds 1 MiB limit", name)
	}
	var entry dirEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return nil, err
	}
	return &entry, nil
}

func (c *Cache) writeDirEntry(purl string, update dirEntry) error {
	c.diskMu.Lock()
	defer c.diskMu.Unlock()

	c.mu.RLock()
	dirStore := c.dirStorePath
	c.mu.RUnlock()
	if dirStore == "" {
		return nil
	}

	baseRoot, eroot, err := openEntriesRoot(dirStore)
	if err != nil {
		return err
	}
	defer baseRoot.Close()
	defer eroot.Close()

	hash := c.hashKey(purl)
	name := hash + ".json"

	// Acquire cross-process advisory lock on entries/.dir.lock inside os.OpenRoot (fail closed on error).
	var (
		lf   *os.File
		lerr error
	)
	// Retry transient ENOENT from concurrent Darwin APFS openat(O_CREAT|O_NOFOLLOW) races.
	for attempt := 0; attempt < 8; attempt++ {
		if lfi, sErr := eroot.Lstat(".dir.lock"); sErr == nil && lfi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlinked cache directory lock")
		}
		lf, lerr = eroot.OpenFile(".dir.lock", os.O_CREATE|os.O_RDWR, 0600)
		if lerr == nil || !errors.Is(lerr, os.ErrNotExist) {
			break
		}
		runtime.Gosched()
	}
	if lerr != nil {
		return fmt.Errorf("opening cache directory lock: %w", lerr)
	}
	if flErr := lockFile(lf); flErr != nil {
		_ = lf.Close()
		return fmt.Errorf("acquiring cache directory lock: %w", flErr)
	}
	defer func() {
		_ = unlockFile(lf)
		_ = lf.Close()
	}()

	// Merge any existing fields for this PURL so ResolvedPURL/Copyright/License/Negative
	// updates never overwrite sibling attributes stored under the same key hash.
	merged := update
	merged.PURL = purl
	if existing, err := readDirEntryFromRoot(eroot, hash); err == nil && existing != nil {
		if merged.ResolvedPURL == "" {
			merged.ResolvedPURL = existing.ResolvedPURL
		}
		if merged.Copyright == "" {
			merged.Copyright = existing.Copyright
		}
		if merged.License == "" {
			merged.License = existing.License
		}
		if merged.NegativeTimestamp == 0 {
			merged.NegativeTimestamp = existing.NegativeTimestamp
		}
	}
	merged.Timestamp = time.Now().Unix()

	data, err := json.Marshal(merged)
	if err != nil {
		return err
	}

	var rnd [8]byte
	if _, rerr := rand.Read(rnd[:]); rerr != nil {
		return rerr
	}
	tmpBase := ".entry-tmp-" + hex.EncodeToString(rnd[:])
	tmpFile, err := eroot.OpenFile(tmpBase, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = eroot.Remove(tmpBase)
		}
	}()

	if err := tmpFile.Chmod(0600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}

	if err := eroot.Rename(tmpBase, name); err != nil {
		return err
	}
	renamed = true
	return nil
}

func readRootDirNames(root *os.Root) ([]os.DirEntry, error) {
	df, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer df.Close()
	return df.ReadDir(-1)
}

// ChmodRoot0700 tightens an existing non-symlink directory and its entries subdir to 0700
// strictly via verified open handles inside os.OpenRoot (never following symlinks).
func ChmodRoot0700(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("cache directory cannot be empty")
	}
	cleaned := filepath.Clean(dir)
	lfi, err := os.Lstat(cleaned)
	if err != nil {
		return err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return fmt.Errorf("refusing non-directory or symlinked cache path %s", cleaned)
	}
	root, err := os.OpenRoot(cleaned)
	if err != nil {
		return err
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	if ffi, err := d.Stat(); err != nil || !os.SameFile(lfi, ffi) {
		return fmt.Errorf("cache directory changed during open: %s", cleaned)
	}
	if err := d.Chmod(0700); err != nil {
		return err
	}
	if efi, err := root.Lstat("entries"); err == nil && efi.Mode()&os.ModeSymlink == 0 && efi.IsDir() {
		if eroot, oerr := root.OpenRoot("entries"); oerr == nil {
			defer eroot.Close()
			if ed, eerr := eroot.Open("."); eerr == nil {
				defer ed.Close()
				if effi, serr := ed.Stat(); serr == nil && os.SameFile(efi, effi) {
					_ = ed.Chmod(0700)
				}
			}
		}
	}
	return nil
}

// DirStats summarizes the state of bomhound's XDG cache directory.
type DirStats struct {
	Dir              string `json:"dir"`
	Exists           bool   `json:"exists"`
	DirMode          string `json:"dir_mode,omitempty"`
	EntriesDirExists bool   `json:"entries_dir_exists"`
	EntriesDirMode   string `json:"entries_dir_mode,omitempty"`
	EntryCount       int    `json:"entry_count"`
	TotalBytes       int64  `json:"total_bytes"`
	StaleTempFiles   int    `json:"stale_temp_files"`
	LegacyCacheFile  bool   `json:"legacy_cache_file"`
	LegacyCacheBytes int64  `json:"legacy_cache_bytes,omitempty"`
	ExpiredNegative  int    `json:"expired_negative"`
}

// InspectDir inspects a bomhound cache directory safely without following symlinks.
func InspectDir(dir string) (*DirStats, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("cache directory cannot be empty")
	}
	cleaned := filepath.Clean(dir)
	stats := &DirStats{Dir: cleaned}
	lfi, err := os.Lstat(cleaned)
	if err != nil {
		if os.IsNotExist(err) {
			return stats, nil
		}
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return nil, fmt.Errorf("refusing non-directory or symlinked cache path %s", cleaned)
	}
	stats.Exists = true
	stats.DirMode = fmt.Sprintf("%04o", lfi.Mode().Perm())

	root, err := os.OpenRoot(cleaned)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	if legacyFI, err := root.Lstat("cache.json"); err == nil && legacyFI.Mode().IsRegular() {
		stats.LegacyCacheFile = true
		stats.LegacyCacheBytes = legacyFI.Size()
		stats.TotalBytes += legacyFI.Size()
	}

	rootItems, err := readRootDirNames(root)
	if err == nil {
		for _, item := range rootItems {
			n := item.Name()
			if strings.HasPrefix(n, ".sbom-cache-tmp-") || strings.HasSuffix(n, ".lock") {
				stats.StaleTempFiles++
			}
		}
	}

	efi, err := root.Lstat("entries")
	if err != nil {
		if os.IsNotExist(err) {
			return stats, nil
		}
		return nil, err
	}
	if efi.Mode()&os.ModeSymlink != 0 || !efi.IsDir() {
		return nil, fmt.Errorf("refusing non-directory or symlinked entries path in %s", cleaned)
	}
	stats.EntriesDirExists = true
	stats.EntriesDirMode = fmt.Sprintf("%04o", efi.Mode().Perm())

	eroot, err := root.OpenRoot("entries")
	if err != nil {
		return nil, err
	}
	defer eroot.Close()

	items, err := readRootDirNames(eroot)
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		name := item.Name()
		fi, serr := eroot.Lstat(name)
		if serr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			continue
		}
		if strings.HasPrefix(name, ".entry-tmp-") {
			stats.StaleTempFiles++
			stats.TotalBytes += fi.Size()
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		stats.EntryCount++
		stats.TotalBytes += fi.Size()
		if fi.Size() <= 1<<20 {
			if f, oerr := eroot.Open(name); oerr == nil {
				data, rerr := io.ReadAll(io.LimitReader(f, (1<<20)+1))
				_ = f.Close()
				if rerr == nil && len(data) <= 1<<20 {
					var de dirEntry
					if json.Unmarshal(data, &de) == nil && de.NegativeTimestamp > 0 {
						if time.Since(time.Unix(de.NegativeTimestamp, 0)) >= DefaultNegativeTTL {
							stats.ExpiredNegative++
						}
					}
				}
			}
		}
	}
	return stats, nil
}

// VacuumDir removes stale temp/lock files and expired entries (negative entries older than
// DefaultNegativeTTL, or entries older than maxAge if maxAge > 0).
func VacuumDir(dir string, maxAge time.Duration) (int, error) {
	if strings.TrimSpace(dir) == "" {
		return 0, fmt.Errorf("cache directory cannot be empty")
	}
	cleaned := filepath.Clean(dir)
	lfi, err := os.Lstat(cleaned)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return 0, fmt.Errorf("refusing non-directory or symlinked cache path %s", cleaned)
	}
	root, err := os.OpenRoot(cleaned)
	if err != nil {
		return 0, err
	}
	defer root.Close()

	removed := 0
	rootItems, err := readRootDirNames(root)
	if err == nil {
		for _, item := range rootItems {
			n := item.Name()
			if strings.HasPrefix(n, ".sbom-cache-tmp-") || strings.HasSuffix(n, ".lock") {
				if root.Remove(n) == nil {
					removed++
				}
			}
		}
	}

	efi, err := root.Lstat("entries")
	if err != nil {
		if os.IsNotExist(err) {
			return removed, nil
		}
		return removed, err
	}
	if efi.Mode()&os.ModeSymlink != 0 || !efi.IsDir() {
		return removed, fmt.Errorf("refusing non-directory or symlinked entries path in %s", cleaned)
	}
	eroot, err := root.OpenRoot("entries")
	if err != nil {
		return removed, err
	}
	defer eroot.Close()

	items, err := readRootDirNames(eroot)
	if err != nil {
		return removed, err
	}
	for _, item := range items {
		name := item.Name()
		fi, serr := eroot.Lstat(name)
		if serr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			continue
		}
		if strings.HasPrefix(name, ".entry-tmp-") {
			if eroot.Remove(name) == nil {
				removed++
			}
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		if fi.Size() > 1<<20 {
			continue
		}
		f, oerr := eroot.Open(name)
		if oerr != nil {
			continue
		}
		data, rerr := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		_ = f.Close()
		if rerr != nil || len(data) > 1<<20 {
			continue
		}
		var de dirEntry
		if json.Unmarshal(data, &de) != nil {
			continue
		}
		shouldRemove := false
		if de.NegativeTimestamp > 0 && de.Copyright == "" && de.ResolvedPURL == "" && de.License == "" && time.Since(time.Unix(de.NegativeTimestamp, 0)) >= DefaultNegativeTTL {
			shouldRemove = true
		}
		if maxAge > 0 && de.Timestamp > 0 && time.Since(time.Unix(de.Timestamp, 0)) >= maxAge {
			shouldRemove = true
		}
		if shouldRemove && eroot.Remove(name) == nil {
			removed++
		}
	}
	return removed, nil
}

// CleanDir removes cached entries, stale temp/lock files, and legacy cache.json inside dir.
func CleanDir(dir string) (int, error) {
	if strings.TrimSpace(dir) == "" {
		return 0, fmt.Errorf("cache directory cannot be empty")
	}
	cleaned := filepath.Clean(dir)
	lfi, err := os.Lstat(cleaned)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return 0, fmt.Errorf("refusing non-directory or symlinked cache path %s", cleaned)
	}
	root, err := os.OpenRoot(cleaned)
	if err != nil {
		return 0, err
	}
	defer root.Close()

	removed := 0
	for _, legacy := range []string{"cache.json", ".sbom-cache.json", "cache.json.lock"} {
		if fi, serr := root.Lstat(legacy); serr == nil && fi.Mode().IsRegular() {
			if root.Remove(legacy) == nil {
				removed++
			}
		}
	}
	if rootItems, err := readRootDirNames(root); err == nil {
		for _, item := range rootItems {
			n := item.Name()
			if strings.HasPrefix(n, ".sbom-cache-tmp-") || strings.HasSuffix(n, ".lock") {
				if root.Remove(n) == nil {
					removed++
				}
			}
		}
	}

	if efi, serr := root.Lstat("entries"); serr == nil && efi.Mode()&os.ModeSymlink == 0 && efi.IsDir() {
		eroot, oerr := root.OpenRoot("entries")
		if oerr == nil {
			defer eroot.Close()
			if items, rerr := readRootDirNames(eroot); rerr == nil {
				for _, item := range items {
					n := item.Name()
					if n == ".dir.lock" {
						continue
					}
					if fi, lerr := eroot.Lstat(n); lerr == nil && fi.Mode().IsRegular() {
						if eroot.Remove(n) == nil {
							removed++
						}
					}
				}
			}
		}
	}
	return removed, nil
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to read symlinked cache file %s", path)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("cache path %s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("cache file %s exceeds %d byte limit", path, maxBytes)
	}
	return data, nil
}
