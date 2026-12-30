package appscan

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func iconCachePath(iconDir, key string) string {
	h := sha1.Sum([]byte(strings.ToLower(strings.TrimSpace(key))))
	return filepath.Join(iconDir, hex.EncodeToString(h[:])+".png")
}

func isIconCacheStale(cacheFile, sourcePath string) bool {
	cacheStat, err := os.Lstat(cacheFile)
	if err != nil || !cacheStat.Mode().IsRegular() || cacheStat.Size() == 0 {
		return true
	}
	if strings.TrimSpace(sourcePath) == "" {
		return false
	}
	srcStat, err := os.Stat(sourcePath)
	if err != nil {
		return false
	}
	return srcStat.ModTime().After(cacheStat.ModTime())
}

func readCachedIconDataURI(path string) string {
	const maxIconSize = 128 << 10
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxIconSize {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !os.SameFile(info, st) {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxIconSize+1))
	if err != nil || len(raw) > maxIconSize || !bytes.HasPrefix(raw, []byte("\x89PNG\r\n\x1a\n")) {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(raw)
}
