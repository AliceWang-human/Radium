package appbundle

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// Only an explicit click may create an entry. Never infer ownership from a
// loopback address, even when it is identical to the requested proxy.
var macTools = map[string]struct{ path, section string }{
	"git":       {".gitconfig", ""},
	"npm_pnpm":  {".npmrc", ""},
	"python_uv": {".config/pip/pip.conf", "global"},
	"cargo_go":  {".cargo/config.toml", "http"},
}

var toolSyncMu sync.Mutex

const maxToolConfigSize = 4 << 20

// Store no file contents or credentials. The digest also detects changes to
// surrounding sections, where removing an inserted header could re-scope keys.
type toolClaim struct {
	Port    int
	Marker  string
	Created bool
	Inline  bool
	Digest  [sha256.Size]byte
}

// Publish intent before replacing a config. On interruption only the claim
// matching the file on disk can authorize a later operation.
type toolRecord struct {
	Current *toolClaim
	Pending *toolClaim
}

type toolAction int

const (
	inspectTool toolAction = iota
	bindTool
	unbindTool
	refreshTool
	retryTool
	forgetTool
)

func InspectLocalToolSync(toolID, dataDir string) (bool, string) {
	target, err := syncMacTool(toolID, dataDir, inspectTool, 0)
	return err == nil && target != "", target
}

func ApplyLocalToolSync(toolID, dataDir string, enable bool, port int) error {
	action := unbindTool
	if enable {
		action = bindTool
	}
	_, err := syncMacTool(toolID, dataDir, action, port)
	return err
}

// Unlike automatic port refresh, an explicit retry must report a missing claim.
func RetryLocalTool(id, dataDir string, port int) error {
	_, err := syncMacTool(id, dataDir, retryTool, port)
	return err
}

// ForgetLocalTool is only for an explicitly confirmed request. Recheck the
// loss of ownership under the same locks as binding, without editing the file.
func ForgetLocalTool(id, dataDir string) error {
	_, err := syncMacTool(id, dataDir, forgetTool, 0)
	return err
}

// The RPC caller holds its runtime and settings locks for the whole batch.
// Probe at most once, only if an owned, out-of-date file needs a write.
func ResyncVerifiedLocalTools(dataDir string, newPort int, verify func() error) error {
	if verify == nil {
		return errors.New("missing local listener check")
	}
	ready := sync.OnceValue(verify)
	var errs []error
	for id := range macTools {
		if _, err := syncMacToolChecked(id, dataDir, refreshTool, newPort, ready); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

func (c *toolClaim) target() string {
	return fmt.Sprintf("http://127.0.0.1:%d", c.Port)
}

func (c *toolClaim) block(id string) []byte {
	url := c.target()
	text := "\n# " + model.MacDataName + " managed proxy " + c.Marker + "\n"
	switch id {
	case "git":
		text += "[http]\n\tproxy = " + url + "\n[https]\n\tproxy = " + url + "\n"
	case "npm_pnpm":
		text += "proxy=" + url + "\nhttps-proxy=" + url + "\n"
	default:
		if !c.Inline {
			text += "[" + macTools[id].section + "]\n"
		}
		if id == "cargo_go" {
			url = fmt.Sprintf("%q", url)
		}
		text += "proxy = " + url + "\n"
	}
	return []byte(text)
}

var proxyAssignment = regexp.MustCompile(`(?i)(^|[.{,[:space:]])["']?(proxy|https?[-_]proxy)["']?\s*(\[|[:=#;]|$)`)
var validToolMarker = regexp.MustCompile(`^[A-Z2-7]{26,128}$`)
var cargoHTTPTable = regexp.MustCompile(`^\[\s*(http|"http"|'http')\s*\]$`)
var cargoReservedKey = regexp.MustCompile(`(?i)^(http|"http"|'http'|proxy|"proxy"|'proxy')([\s.=\]]|$)`)

// Recognize only an unambiguous [http] table. Dotted keys can already define
// that table, and a line containing ["http"] can be a nested array element.
func cargoHTTPLine(line string, depth *int) (bool, error) {
	insideArray := *depth > 0
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			if quote == '"' && ch == '\\' {
				i++
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '#':
			line = strings.TrimSpace(line[:i])
		case '"', '\'':
			if i+2 < len(line) && line[i+1] == ch && line[i+2] == ch {
				return false, errors.New("cannot safely edit multiline Cargo settings")
			}
			quote = ch
		case '[':
			*depth++
		case ']':
			*depth--
			if *depth < 0 {
				return false, errors.New("unbalanced Cargo settings")
			}
		}
	}
	if quote != 0 {
		return false, errors.New("unterminated Cargo setting")
	}
	if insideArray {
		return false, nil
	}
	if cargoHTTPTable.MatchString(line) {
		return true, nil
	}
	key := strings.TrimLeft(line, "[ \t")
	if strings.HasPrefix(key, `"`) {
		first, _, _ := strings.Cut(key[1:], `"`)
		if strings.Contains(first, `\`) {
			return false, errors.New("cannot safely edit escaped Cargo keys")
		}
	}
	if cargoReservedKey.MatchString(key) {
		return false, errors.New("cannot safely extend inline or dotted Cargo HTTP settings")
	}
	return false, nil
}

// Fail closed on existing proxy keys (including empty, quoted and duplicate
// keys). Git allows repeated sections; pip and Cargo require a single header.
func insertionPoint(id string, raw []byte) (int, bool, error) {
	section := macTools[id].section
	offset := len(raw)
	inline := false
	if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		return 0, false, errors.New("unsupported tool configuration encoding")
	}
	pos, arrayDepth := 0, 0
	for line := range bytes.Lines(raw) {
		start := pos
		pos += len(line)
		s := strings.TrimSpace(strings.TrimPrefix(string(line), "\uFEFF"))
		if s == "" || strings.HasPrefix(s, ";") || strings.HasPrefix(s, "#") {
			continue
		}
		if proxyAssignment.MatchString(s) {
			return 0, false, errors.New("existing proxy settings found; leaving tool configuration unchanged")
		}
		if id == "npm_pnpm" && strings.HasPrefix(s, "[") {
			return 0, false, errors.New("cannot append global proxy settings after an npm section")
		}
		if section == "" {
			continue
		}
		if id == "cargo_go" {
			httpTable, err := cargoHTTPLine(s, &arrayDepth)
			if err != nil {
				return 0, false, err
			}
			if httpTable {
				if inline {
					return 0, false, errors.New("duplicate Cargo HTTP table")
				}
				offset, inline = pos, true
			}
			continue
		}
		if strings.HasPrefix(s, "[") {
			header, _, ok := strings.Cut(s[1:], "]")
			if !ok {
				return 0, false, errors.New("invalid tool configuration section")
			}
			// Insert at the end of pip's [global] section. An indented
			// existing option after a new key would become a continuation
			// of its value under Python's ConfigParser.
			if inline && offset == len(raw) {
				offset = start
			}
			if strings.EqualFold(strings.Trim(strings.TrimSpace(header), `"'`), section) {
				if inline || header != section {
					return 0, false, errors.New("ambiguous tool configuration section")
				}
				inline = true
			}
		}
	}
	if arrayDepth != 0 {
		return 0, false, errors.New("unbalanced Cargo settings")
	}
	return offset, inline, nil
}

// A whole-file digest is a fast path. Accept unrelated edits only when
// deleting the original block cannot re-scope another setting.
func (c *toolClaim) matchesBlock(id string, raw []byte) bool {
	block := c.block(id)
	prefix, suffix, ok := bytes.Cut(raw, block)
	if !ok || bytes.Count(raw, []byte(c.Marker)) != 1 {
		return false
	}
	if len(prefix) > 0 && len(suffix) > 0 && prefix[len(prefix)-1] != '\n' {
		return false
	}
	base := bytes.Replace(raw, block, nil, 1)
	offset, inline, err := insertionPoint(id, base)
	if err != nil || inline != c.Inline {
		return false
	}
	if inline {
		return offset == len(prefix)
	}
	if id == "npm_pnpm" {
		return true
	}
	// A block supplying its own section header cannot be removed when
	// a later key still belongs to it.
	for line := range bytes.Lines(suffix) {
		s := strings.TrimSpace(string(line))
		if s == "" || strings.HasPrefix(s, "#") || (id != "cargo_go" && strings.HasPrefix(s, ";")) {
			continue
		}
		return strings.HasPrefix(s, "[") && strings.Contains(s, "]")
	}
	return true
}

func syncMacTool(id, dataDir string, action toolAction, port int) (string, error) {
	return syncMacToolChecked(id, dataDir, action, port, nil)
}

func syncMacToolChecked(id, dataDir string, action toolAction, port int, verify func() error) (string, error) {
	tool, ok := macTools[id]
	if !ok {
		return "", fmt.Errorf("unsupported local tool: %s", id)
	}
	if (action == bindTool || action == refreshTool || action == retryTool) && (port < 1024 || port > 65535) {
		return "", errors.New("invalid mixed port")
	}
	if action == refreshTool && verify == nil {
		return "", errors.New("missing local listener check")
	}
	if !filepath.IsAbs(dataDir) {
		return "", errors.New("missing application data directory")
	}

	toolSyncMu.Lock()
	defer toolSyncMu.Unlock()

	stateDir, err := openToolRoot(dataDir)
	if err != nil {
		return "", err
	}
	defer stateDir.Close()
	stateName := "tool-sync-" + id + ".json"
	var record toolRecord
	data, snapshot, err := readToolConfig(stateDir, stateName)
	if err != nil {
		return "", err
	}
	if snapshot == nil {
		// No consent: never even open the tool config.
		if action == retryTool || action == forgetTool {
			return "", errors.New("tool is not linked to this profile")
		}
		if action != bindTool {
			return "", nil
		}
	} else {
		// JSON decoding alone tolerates duplicate keys and long or truncated
		// digest arrays. A damaged claim must never authorize any action.
		if json.Unmarshal(data, &record) != nil || (record.Current == nil && record.Pending == nil) {
			return "", errors.New("invalid tool ownership record")
		}
		canonical, err := json.Marshal(record)
		if err != nil || !bytes.Equal(bytes.TrimSpace(data), canonical) {
			return "", errors.New("invalid tool ownership record")
		}
		for _, c := range []*toolClaim{record.Pending, record.Current} {
			if c != nil && (c.Port <= 0 || c.Port > 65535 || !validToolMarker.MatchString(c.Marker) ||
				c.Digest == [sha256.Size]byte{} || (c.Inline && tool.section == "")) {
				return "", errors.New("invalid tool ownership record")
			}
		}
		if a, b := record.Current, record.Pending; a != nil && b != nil &&
			(a.Created != b.Created || a.Marker == b.Marker || a.Digest == b.Digest) {
			return "", errors.New("inconsistent tool ownership record")
		}
	}

	dir, err := toolDirectory(ResolveUserHome(dataDir), filepath.Dir(tool.path), action == bindTool && snapshot == nil)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	lock, err := dir.Open(".")
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return "", fmt.Errorf("tool configuration is busy: %w", err)
	}
	name := filepath.Base(tool.path)
	raw, info, err := readToolConfig(dir, name)
	if err != nil {
		return "", err
	}
	var owned *toolClaim
	digest := sha256.Sum256(raw)
	for _, c := range []*toolClaim{record.Pending, record.Current} {
		if c == nil {
			continue
		}
		if c.Digest == digest {
			if bytes.Count(raw, c.block(id)) != 1 {
				return "", errors.New("inconsistent tool ownership record")
			}
			owned = c
		}
	}
	if owned == nil && record.Pending == nil && record.Current != nil && record.Current.matchesBlock(id, raw) {
		owned = record.Current
		owned.Digest = digest
	}
	if owned == nil && snapshot != nil {
		if err = checkToolLock(dir, name); err != nil {
			return "", err
		}
		if action != forgetTool {
			return "", ErrToolChanged
		}
		// Neither a restored file nor a newer claim may be forgotten from a
		// stale confirmation. Do not create, rename, or remove any tool files.
		if err = verifyToolSnapshot(dir, name, raw, info); err != nil {
			return "", err
		}
		if err = verifyToolSnapshot(stateDir, stateName, data, snapshot); err != nil {
			return "", err
		}
		if err = checkToolLock(dir, name); err != nil {
			return "", err
		}
		return "", stateDir.Remove(stateName)
	}
	if action == forgetTool {
		return "", errors.New("tool is still managed; unlink it instead")
	}
	// Cargo gives the extensionless config precedence. Do not write a
	// shadowed file or report it as effective. A verified unlink is safe.
	if id == "cargo_go" && action != unbindTool {
		if _, err := dir.Lstat("config"); !errors.Is(err, os.ErrNotExist) {
			return "", errors.New("existing Cargo config may override config.toml")
		}
	}
	if owned != nil && (action == inspectTool || owned.Port == port && action != unbindTool) {
		return owned.target(), nil
	}
	if err = checkToolLock(dir, name); err != nil {
		return "", err
	}
	if action == refreshTool {
		if err = verify(); err != nil {
			return "", err
		}
		if err = checkToolLock(dir, name); err != nil {
			return "", err
		}
	}

	// Strip only a verifiably owned block. Third-party values are never
	// overwritten, so removing this block restores the original bytes.
	base := raw
	if owned != nil {
		base = bytes.Replace(raw, owned.block(id), nil, 1)
	}
	if action == unbindTool {
		if err = verifyToolSnapshot(stateDir, stateName, data, snapshot); err != nil {
			return "", err
		}
		if err = replaceToolConfig(dir, name, raw, info, base, owned.Created && len(base) == 0); err != nil {
			return "", err
		}
		if err = verifyToolSnapshot(stateDir, stateName, data, snapshot); err != nil {
			return "", err
		}
		return "", stateDir.Remove(stateName)
	}

	offset, inline, err := insertionPoint(id, base)
	if err != nil {
		return "", err
	}
	claim := &toolClaim{Port: port, Marker: rand.Text(), Created: info == nil || owned != nil && owned.Created, Inline: inline}
	next := bytes.Join([][]byte{base[:offset], claim.block(id), base[offset:]}, nil)
	if len(next) > maxToolConfigSize {
		return "", errors.New("tool configuration too large to sync safely")
	}
	claim.Digest = sha256.Sum256(next)
	// Keep metadata writes relative to the same, already-open directory as
	// the ownership check. A lost or replaced claim cancels the operation.
	pending, err := json.Marshal(toolRecord{Current: owned, Pending: claim})
	if err != nil {
		return "", err
	}
	if err = verifyToolSnapshot(dir, name, raw, info); err != nil {
		return "", err
	}
	if err = replaceToolConfig(stateDir, stateName, data, snapshot, pending, false); err != nil {
		return "", err
	}
	saved, savedInfo, err := readToolConfig(stateDir, stateName)
	if err != nil || !bytes.Equal(saved, pending) {
		return "", errors.New("tool ownership changed during sync")
	}
	if err = replaceToolConfig(dir, name, raw, info, next, false); err != nil {
		// A rejected first bind must not opt the user in for later port changes.
		// On a failed refresh the current claim is still valid for the old file.
		if snapshot == nil {
			if checkErr := verifyToolSnapshot(stateDir, stateName, pending, savedInfo); checkErr != nil {
				return "", errors.Join(err, checkErr)
			}
			return "", errors.Join(err, stateDir.Remove(stateName))
		}
		return "", err
	}
	final, err := json.Marshal(toolRecord{Current: claim})
	if err != nil {
		return "", err
	}
	return claim.target(), replaceToolConfig(stateDir, stateName, pending, savedInfo, final, false)
}

// OpenRoot follows a link at its starting path. Refuse redirected homes and
// profiles, except for macOS's standard /tmp and /var aliases.
func openToolRoot(path string) (*os.Root, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	path = filepath.Clean(path)
	if real != path && !(real == "/private"+path && (strings.HasPrefix(path, "/tmp/") || strings.HasPrefix(path, "/var/"))) {
		return nil, errors.New("refusing linked tool configuration directory")
	}
	dir, err := os.OpenRoot(real)
	if err != nil {
		return nil, err
	}
	if err := verifyToolDirectory(dir); err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

// An open directory remains usable after a move. Do not publish a claim or
// write a tool file into a detached directory after a concurrent replacement.
func verifyToolDirectory(dir *os.Root) error {
	path := dir.Name()
	real, err := filepath.EvalSymlinks(path)
	if err != nil || real != path {
		return errors.New("linked or unavailable tool configuration directory")
	}
	info, err := dir.Stat(".")
	if err != nil || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return errors.New("tool configuration directory is not user-owned")
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, current) {
		return errors.New("tool configuration directory changed")
	}
	return nil
}

// Stay inside the real user's home. Do not create root-owned configuration
// directories while the core is running with TUN privileges.
func toolDirectory(home, subdir string, create bool) (*os.Root, error) {
	if !filepath.IsAbs(home) {
		return nil, errors.New("missing user home")
	}
	dir, err := openToolRoot(home)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(subdir, "/") {
		if part == "." {
			continue
		}
		info, err := dir.Lstat(part)
		if errors.Is(err, os.ErrNotExist) && create {
			if os.Getuid() == os.Geteuid() {
				err = dir.Mkdir(part, 0700)
			} else {
				// Create only the fixed per-tool directory as the login user.
				cmd := exec.Command("/bin/mkdir", "-m", "700", part)
				cmd.Dir = dir.Name()
				cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{
					Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid()),
				}}
				err = cmd.Run()
			}
			if err == nil {
				info, err = dir.Lstat(part)
			}
		}
		if err != nil || !info.IsDir() {
			dir.Close()
			if err != nil {
				return nil, err
			}
			return nil, errors.New("tool configuration directory is not a regular directory")
		}
		child, err := dir.OpenRoot(part)
		dir.Close()
		if err != nil {
			return nil, err
		}
		actual, err := child.Stat(".")
		if err != nil || !os.SameFile(info, actual) || actual.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
			child.Close()
			return nil, errors.New("unsafe or changed tool configuration directory")
		}
		dir = child
	}
	return dir, nil
}

func readToolConfig(dir *os.Root, name string) ([]byte, os.FileInfo, error) {
	info, err := dir.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	st := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || st.Nlink != 1 || st.Uid != uint32(os.Getuid()) ||
		info.Mode().Perm()&0200 == 0 || info.Size() > maxToolConfigSize {
		return nil, nil, errors.New("unsafe or read-only tool configuration; refusing to replace")
	}
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, nil, errors.New("tool configuration changed before read")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxToolConfigSize+1))
	if err != nil || int64(len(b)) != info.Size() {
		return nil, nil, errors.New("tool configuration read failed or changed")
	}
	return b, info, nil
}

func checkToolLock(dir *os.Root, name string) error {
	if name == ".gitconfig" {
		if _, err := dir.Lstat(name + ".lock"); !errors.Is(err, os.ErrNotExist) {
			return errors.New("Git configuration is busy or its lock cannot be checked")
		}
	}
	return nil
}

func verifyToolSnapshot(dir *os.Root, name string, old []byte, info os.FileInfo) error {
	if err := verifyToolDirectory(dir); err != nil {
		return err
	}
	now, current, err := readToolConfig(dir, name)
	if err != nil {
		return err
	}
	if current == nil && info == nil {
		return nil
	}
	if current == nil || info == nil || !os.SameFile(info, current) || current.Mode() != info.Mode() || !bytes.Equal(old, now) {
		return errors.New("tool configuration changed during sync; not replacing")
	}
	return nil
}

func replaceToolConfig(dir *os.Root, name string, old []byte, info os.FileInfo, next []byte, remove bool) error {
	if err := verifyToolDirectory(dir); err != nil {
		return err
	}
	// Git also uses .gitconfig.lock for its own writes.
	tmp := "." + name + "-" + rand.Text()
	if name == ".gitconfig" {
		tmp = name + ".lock"
	}
	f, err := dir.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	created, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	defer func() {
		if tmp != "" {
			// Another Git writer may now own this lock name.
			if current, err := dir.Lstat(tmp); err == nil && os.SameFile(created, current) {
				_ = dir.Remove(tmp)
			}
		}
	}()
	if _, err = f.Write(next); err == nil && os.Geteuid() != os.Getuid() {
		err = f.Chown(os.Getuid(), os.Getgid())
	}
	if err == nil && info != nil && !strings.HasPrefix(name, "tool-sync-") {
		err = f.Chmod(info.Mode().Perm())
	}
	if err == nil {
		err = f.Sync()
	}
	var written os.FileInfo
	if err == nil {
		written, err = f.Stat()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	// Also detect outside changes made after the ownership check. A previously
	// absent file is published without replacement if another writer won.
	if err = verifyToolSnapshot(dir, tmp, next, written); err != nil {
		return err
	}
	if info == nil {
		return dir.Link(tmp, name)
	}
	if err = verifyToolSnapshot(dir, name, old, info); err != nil {
		return err
	}
	if remove {
		return dir.Remove(name)
	}
	if err = dir.Rename(tmp, name); err == nil {
		// Git may immediately create another lock at this path.
		tmp = ""
	}
	return err
}
