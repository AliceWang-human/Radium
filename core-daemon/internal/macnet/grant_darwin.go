//go:build darwin && mac_release

package macnet

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	GrantPath = Tool + ".grant"
	AdminGID  = 80
)

// This root-owned record binds one account and one signed core to an exact
// helper build. It contains no application settings or node credentials.
type Grant struct {
	UID      uint32
	CoreHash string
	SHA256   string
}

func EncodeGrant(owner uint32, hash string, binary []byte) []byte {
	return []byte(fmt.Sprintf("%d %s %x\n", owner, hash, sha256.Sum256(binary)))
}

func ParseGrant(data []byte) (Grant, error) {
	if len(data) > 128 || len(data) == 0 || data[len(data)-1] != '\n' {
		return Grant{}, ErrUnavailable
	}
	p := strings.Split(string(data[:len(data)-1]), " ")
	if len(p) != 3 || len(p[1]) != 40 || len(p[2]) != 64 {
		return Grant{}, ErrUnavailable
	}
	n, err := strconv.ParseUint(p[0], 10, 31)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != p[0] {
		return Grant{}, ErrUnavailable
	}
	for _, v := range p[1:] {
		if _, err := hex.DecodeString(v); err != nil || v != strings.ToLower(v) {
			return Grant{}, ErrUnavailable
		}
	}
	return Grant{UID: uint32(n), CoreHash: p[1], SHA256: p[2]}, nil
}

func validFile(mode os.FileMode, uid, gid uint32, links uint16, helper bool) bool {
	if !mode.IsRegular() || uid != 0 || links != 1 {
		return false
	}
	if helper {
		return gid == AdminGID && mode == os.ModeSetuid|0750
	}
	return mode == 0644
}

func openVerified(path string, helper bool, limit int64) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	info, err := f.Stat()
	if err == nil && info.Size() > 0 && info.Size() <= limit {
		stat := info.Sys().(*syscall.Stat_t)
		if validFile(info.Mode(), stat.Uid, stat.Gid, stat.Nlink, helper) {
			return f, info, nil
		}
	}
	f.Close()
	return nil, nil, ErrUnavailable
}

// Avoid rehashing a multi-megabyte executable on every status snapshot.
// A replacement or permission change invalidates this cache.
var digestCache struct {
	sync.Mutex
	info os.FileInfo
	sum  string
}

func matchesHelper(f *os.File, info os.FileInfo, sum string) bool {
	digestCache.Lock()
	defer digestCache.Unlock()
	prev := digestCache.info
	if prev == nil || !os.SameFile(prev, info) || prev.Size() != info.Size() ||
		prev.Sys().(*syscall.Stat_t).Ctimespec != info.Sys().(*syscall.Stat_t).Ctimespec {
		h := sha256.New()
		if n, err := io.Copy(h, io.LimitReader(f, info.Size()+1)); err != nil || n != info.Size() {
			return false
		}
		digestCache.info, digestCache.sum = info, hex.EncodeToString(h.Sum(nil))
	}
	return digestCache.sum == sum
}

// ReadGrant is passive. In particular it never launches or contacts a helper.
func ReadGrant() (Grant, error) {
	dir, err := os.Lstat(filepath.Dir(Tool))
	if err != nil || !dir.IsDir() || dir.Sys().(*syscall.Stat_t).Uid != 0 || dir.Mode().Perm()&0022 != 0 {
		return Grant{}, ErrUnavailable
	}
	f, _, err := openVerified(GrantPath, false, 128)
	if err != nil {
		return Grant{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 129))
	if err != nil {
		return Grant{}, ErrUnavailable
	}
	g, err := ParseGrant(data)
	if err != nil || g.UID != uint32(os.Getuid()) || unix.Access(Tool, unix.X_OK|unix.R_OK) != nil {
		return Grant{}, ErrUnavailable
	}
	tool, info, err := openVerified(Tool, true, 64<<20)
	if err != nil {
		return Grant{}, err
	}
	defer tool.Close()
	if !matchesHelper(tool, info, g.SHA256) {
		return Grant{}, ErrUnavailable
	}
	return g, nil
}

var coreIdentity = sync.OnceValues(SelfHash)

func coreGrant() (Grant, error) {
	if !InstalledCore() {
		return Grant{}, ErrUnavailable
	}
	g, err := ReadGrant()
	if err != nil {
		return Grant{}, err
	}
	hash, err := coreIdentity()
	if err != nil || hash != g.CoreHash {
		return Grant{}, ErrUnavailable
	}
	return g, nil
}
