package cloudsync

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

const (
	SchemaVersion     = 1
	DefaultKDF        = "pbkdf2-sha256"
	DefaultIterations = 120000
	ProviderNone      = "NONE"
	ProviderWebDAV    = "WEBDAV"
)

var (
	DefaultFileName       = model.DefaultSyncFileName()
	ErrRemoteNotFound     = errors.New("cloud sync file not found")
	ErrEncryptionRequired = errors.New("sync_encryption_required")
	ErrPasswordNeeded     = errors.New("cloud backup is encrypted; enter your sync password to decrypt")
	ErrDecryptFailed      = errors.New("failed to decrypt cloud backup; check your sync password")
)

// Envelope is the outer wire document stored on WebDAV.
// Identical JSON schema on Go (Windows/macOS) and Kotlin (Android).
type Envelope struct {
	SchemaVersion int          `json:"schemaVersion"`
	Encrypted     bool         `json:"encrypted"`
	KDF           string       `json:"kdf,omitempty"`
	Iterations    int          `json:"iterations,omitempty"`
	Salt          string       `json:"salt,omitempty"`
	Nonce         string       `json:"nonce,omitempty"`
	Ciphertext    string       `json:"ciphertext,omitempty"`
	Payload       *SyncPayload `json:"payload,omitempty"`
	UpdatedAtMs   int64        `json:"updatedAtMs"`
	DeviceName    string       `json:"deviceName"`
	Platform      string       `json:"platform"` // android | windows | darwin | linux
	GroupCount    int          `json:"groupCount"`
	ProfileCount  int          `json:"profileCount"`
	RuleCount     int          `json:"ruleCount"`
}

// Portable caches are optional. Missing files are listed at preview time.
type RuleFile struct {
	Digest string `json:"sha256"`
	Data   []byte `json:"data,omitempty"`
}
type RuleDependency struct {
	Tag      string   `json:"tag"`
	Source   string   `json:"source"`
	Digest   string   `json:"digest"`
	Rules    []string `json:"rules"`
	Included bool     `json:"included"`
}

// RuleSetScopeReplace is emitted only by clients with a confirmation preview.
// An absent scope is always merge-only, including old snapshots with [].
const RuleSetScopeReplace = "custom-v1"

type RuleSetChanges struct {
	Added    []string `json:"added,omitempty"`
	Replaced []string `json:"replaced,omitempty"`
	Removed  []string `json:"removed,omitempty"`
	Retained []string `json:"retained,omitempty"`
}

// SyncPayload is the portable cross-platform configuration payload.
type SyncPayload struct {
	Content           Content                    `json:"content,omitempty"`
	CustomRuleSets    []model.RuleSetEntry       `json:"customRuleSets"`
	RuleSetScope      string                     `json:"ruleSetScope,omitempty"`
	RuleFiles         map[string]RuleFile        `json:"ruleFiles,omitempty"`
	SchemaVersion     int                        `json:"schemaVersion"`
	UpdatedAtMs       int64                      `json:"updatedAtMs"`
	DeviceName        string                     `json:"deviceName"`
	Platform          string                     `json:"platform"`
	Groups            []model.ProxyGroup         `json:"groups"`
	Profiles          []model.ProxyProfile       `json:"profiles"`
	Rules             []model.RoutingRule        `json:"rules"`
	RoutingProfiles   []model.RoutingProfile     `json:"routingProfiles,omitempty"`
	PolicyGroups      []model.PolicyGroup        `json:"policyGroups,omitempty"`
	SharedSettings    SharedSettings             `json:"sharedSettings"`
	PlatformSnapshots map[string]json.RawMessage `json:"platformSnapshots,omitempty"`
}

// SharedSettings carries settings safe to synchronize across Android, Windows, and macOS.
// Local transport/port/driver/sync-credential fields are intentionally excluded.
type SharedSettings struct {
	OutboundMode           string `json:"outboundMode"`
	AllowLan               bool   `json:"allowLan"`
	StrictRoute            bool   `json:"strictRoute"`
	Ipv6Mode               string `json:"ipv6Mode"`
	TunMtu                 int    `json:"tunMtu"`
	TunStack               string `json:"tunStack"`
	SniffEnabled           bool   `json:"sniffEnabled"`
	ResolveDestination     bool   `json:"resolveDestination"`
	BypassLan              bool   `json:"bypassLan"`
	BypassLanInCore        bool   `json:"bypassLanInCore"`
	RuleSetSource          string `json:"ruleSetSource"`
	RemoteDns              string `json:"remoteDns"`
	RemoteDnsStrategy      string `json:"remoteDnsStrategy"`
	DirectDns              string `json:"directDns"`
	DirectDnsStrategy      string `json:"directDnsStrategy"`
	ServerDomainStrategy   string `json:"serverDomainStrategy"`
	EnableDnsRouting       bool   `json:"enableDnsRouting"`
	SkipDirectDnsProbe     *bool  `json:"skipDirectDnsProbe,omitempty"`
	EnableFakeDns          bool   `json:"enableFakeDns"`
	UrlTestUrl             string `json:"urlTestUrl"`
	UrlTestConcurrency     int    `json:"urlTestConcurrency"`
	ThemeMode              string `json:"themeMode"`
	PureBlackDark          bool   `json:"pureBlackDark"`
	SeedColorIndex         int    `json:"seedColorIndex"`
	Language               string `json:"language"`
	ProxyViewMode          string `json:"proxyViewMode,omitempty"`
	ProxyViewModeChosen    bool   `json:"proxyViewModeChosen,omitempty"`
	ProxySortMode          string `json:"proxySortMode"`
	PolicyGroupsEnabled    bool   `json:"policyGroupsEnabled,omitempty"`
	StripGroupEmojis       *bool  `json:"stripGroupEmojis,omitempty"`
	OverrideJson           string `json:"overrideJson,omitempty"`
	ActiveRoutingProfileID string `json:"activeRoutingProfileId,omitempty"`
}

type DesktopPlatformSnapshot struct {
	PerAppEnabled       bool                 `json:"perAppEnabled"`
	PerAppBypassMode    bool                 `json:"perAppBypassMode"`
	PerAppEntries       []model.PerAppEntry  `json:"perAppEntries"`
	PerAppBypassEntries *[]model.PerAppEntry `json:"perAppBypassEntries,omitempty"`
	PerAppProxyEntries  *[]model.PerAppEntry `json:"perAppProxyEntries,omitempty"`
	TunAppBundles       []string             `json:"tunAppBundles"`
	TunBypassBundles    *[]string            `json:"tunBypassBundles,omitempty"`
	TunProxyBundles     *[]string            `json:"tunProxyBundles,omitempty"`
	WinBridgeBundles    *[]string            `json:"winBridgeBundles,omitempty"`
	WinBridgeEntries    *[]model.PerAppEntry `json:"winBridgeEntries,omitempty"`
}

type RemoteMeta struct {
	Prepared         bool             `json:"prepared,omitempty"`
	LocalRules       []string         `json:"localRules,omitempty"`
	LocalPolicies    []string         `json:"localPolicies,omitempty"`
	LocalRoutes      []string         `json:"localRoutes,omitempty"`
	Conflicts        []string         `json:"conflicts,omitempty"`
	RuleSetChanges   *RuleSetChanges  `json:"ruleSetChanges,omitempty"`
	RuleDependencies []RuleDependency `json:"ruleDependencies,omitempty"`
	Token            string           `json:"token,omitempty"`
	Exists           bool             `json:"exists"`
	Encrypted        bool             `json:"encrypted"`
	UpdatedAtMs      int64            `json:"updatedAtMs"`
	DeviceName       string           `json:"deviceName"`
	Platform         string           `json:"platform"`
	GroupCount       int              `json:"groupCount"`
	ProfileCount     int              `json:"profileCount"`
	RuleCount        int              `json:"ruleCount"`
	SizeBytes        int64            `json:"sizeBytes"`
}

func EncodeEnvelope(payload SyncPayload, passphrase string) ([]byte, error) {
	if payload.SchemaVersion <= 0 {
		payload.SchemaVersion = SchemaVersion
	}
	env := Envelope{
		SchemaVersion: SchemaVersion,
		UpdatedAtMs:   payload.UpdatedAtMs,
		DeviceName:    payload.DeviceName,
		Platform:      payload.Platform,
		GroupCount:    len(payload.Groups),
		ProfileCount:  len(payload.Profiles),
		RuleCount:     len(payload.Rules),
	}

	pass := strings.TrimSpace(passphrase)
	if pass == "" {
		env.Encrypted = false
		env.Payload = &payload
		return json.MarshalIndent(env, "", "  ")
	}

	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	key, err := pbkdf2.Key(sha256.New, pass, salt, DefaultIterations, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plain, nil)

	env.Encrypted = true
	env.KDF = DefaultKDF
	env.Iterations = DefaultIterations
	env.Salt = base64.StdEncoding.EncodeToString(salt)
	env.Nonce = base64.StdEncoding.EncodeToString(nonce)
	env.Ciphertext = base64.StdEncoding.EncodeToString(ciphertext)
	return json.MarshalIndent(env, "", "  ")
}

func ParseRemoteMeta(raw []byte) (*RemoteMeta, error) {
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("invalid cloud sync document: %w", err)
	}
	if env.SchemaVersion <= 0 {
		return nil, fmt.Errorf("unsupported cloud sync schema version: %d", env.SchemaVersion)
	}
	meta := &RemoteMeta{
		Exists:       true,
		Encrypted:    env.Encrypted,
		UpdatedAtMs:  env.UpdatedAtMs,
		DeviceName:   env.DeviceName,
		Platform:     env.Platform,
		GroupCount:   env.GroupCount,
		ProfileCount: env.ProfileCount,
		RuleCount:    env.RuleCount,
		SizeBytes:    int64(len(raw)),
	}
	if !env.Encrypted && env.Payload != nil {
		if meta.GroupCount == 0 {
			meta.GroupCount = len(env.Payload.Groups)
		}
		if meta.ProfileCount == 0 {
			meta.ProfileCount = len(env.Payload.Profiles)
		}
		if meta.RuleCount == 0 {
			meta.RuleCount = len(env.Payload.Rules)
		}
	}
	return meta, nil
}

// Older desktop snapshots can encode empty slices as null. Distinguish them
// from missing keys in partial uploads before replacing a local dataset.
func completeMacPayload(raw []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields["groups"] == nil || fields["profiles"] == nil || fields["rules"] == nil {
		return false
	}
	var settings map[string]json.RawMessage
	return json.Unmarshal(fields["sharedSettings"], &settings) == nil && len(settings) > 0
}

func DecodeEnvelope(raw []byte, passphrase string) (*SyncPayload, error) {
	return decodeEnvelope(raw, passphrase, false)
}

// DecodeRemote applies the configured format policy at the import boundary.
// Explicitly opening a local legacy export remains a separate operation.
func DecodeRemote(raw []byte, passphrase string) (*SyncPayload, error) {
	return decodeEnvelope(raw, passphrase, true)
}

func decodeEnvelope(raw []byte, passphrase string, remote bool) (*SyncPayload, error) {
	strict := remote || runtime.GOOS == "darwin"
	if strict && (len(raw) > 32<<20 || model.ValidateMacJSON(raw) != nil) {
		return nil, errors.New("invalid cloud document")
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("invalid cloud sync document: %w", err)
	}
	if env.SchemaVersion <= 0 {
		return nil, fmt.Errorf("unsupported cloud sync schema version: %d", env.SchemaVersion)
	}
	if strict && env.SchemaVersion != SchemaVersion {
		return nil, errors.New("unsupported cloud document")
	}
	if !env.Encrypted {
		if remote && strings.TrimSpace(passphrase) != "" {
			return nil, ErrEncryptionRequired
		}
		if strict && (env.Ciphertext != "" || env.Salt != "" || env.Nonce != "" || env.Payload == nil || env.Payload.SchemaVersion != SchemaVersion) {
			return nil, errors.New("invalid cloud payload")
		}
		if env.Payload == nil {
			return nil, errors.New("cloud sync document missing payload")
		}
		if strict {
			var outer struct {
				Payload json.RawMessage `json:"payload"`
			}
			if json.Unmarshal(raw, &outer) != nil || !completeMacPayload(outer.Payload) {
				return nil, errors.New("incomplete cloud payload")
			}
		}
		return env.Payload, nil
	}

	pass := strings.TrimSpace(passphrase)
	if pass == "" {
		return nil, ErrPasswordNeeded
	}
	if strict && (env.Payload != nil || env.KDF != DefaultKDF || env.Iterations != DefaultIterations) {
		return nil, ErrDecryptFailed
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	if strict && (len(salt) != 16 || len(nonce) != 12 || len(ciphertext) < 16) {
		return nil, ErrDecryptFailed
	}
	iters := env.Iterations
	if iters <= 0 {
		iters = DefaultIterations
	}
	key, err := pbkdf2.Key(sha256.New, pass, salt, iters, 32)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	defer clear(plain)
	if strict && (model.ValidateMacJSON(plain) != nil || !completeMacPayload(plain)) {
		return nil, ErrDecryptFailed
	}
	var payload SyncPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return nil, fmt.Errorf("decrypted payload invalid: %w", err)
	}
	if strict && payload.SchemaVersion != SchemaVersion {
		return nil, ErrDecryptFailed
	}
	return &payload, nil
}
