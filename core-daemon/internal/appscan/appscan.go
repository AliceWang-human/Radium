package appscan

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

func iconCachePath(iconDir, key string) string {
	h := sha1.Sum([]byte(strings.ToLower(strings.TrimSpace(key))))
	return filepath.Join(iconDir, hex.EncodeToString(h[:])+".png")
}

func isIconCacheStale(cacheFile, sourcePath string) bool {
	cacheStat, err := os.Stat(cacheFile)
	if err != nil || cacheStat.Size() == 0 {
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
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(raw)
}
