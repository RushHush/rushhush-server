package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/protocol"
)

const (
	ErrCodePluginRoomKindForbidden  = "PLUGIN_ROOM_KIND_FORBIDDEN"
	ErrCodePluginRoomPluginsInvalid = "PLUGIN_ROOM_PLUGINS_INVALID"

	maxRoomPluginsPerChannel = 8
	maxRoomPluginVersionLen  = 64
	maxRoomPluginURLLen      = 1024
	maxRoomPluginSizeBytes   = 134217728 // 128 MiB
	maxRoomPluginNoteRunes   = 200
)

var (
	roomPluginIDRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	roomPluginSemVerRe = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	roomPluginKeyIDRe  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	roomPluginSHA256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
	roomPluginIntRe    = regexp.MustCompile(`^[0-9]+$`)
)

// allowedRoomPluginPermissions is the exact 7-permission Bridge whitelist for
// kind=web-extension (specs/plugin-bridge-sdk.md §4.1 & §8.1). Sidecar-only
// permissions (ipc.control, net.local_loopback) are explicitly excluded.
var allowedRoomPluginPermissions = map[string]struct{}{
	"voice.state":  {},
	"channel.read": {},
	"message.read": {},
	"message.send": {},
	"storage.kv":   {},
	"ui.slots":     {},
	"net.http":     {},
}

var allowedRoomPluginFields = map[string]struct{}{
	"id":          {},
	"kind":        {},
	"version":     {},
	"permissions": {},
	"keyId":       {},
	"downloadUrl": {},
	"sha256":      {},
	"size":        {},
	"note":        {},
}

// forbiddenRoomPluginExecutableFields are executable / non-web-extension runtime
// declaration fields that MUST fail with PLUGIN_ROOM_KIND_FORBIDDEN ahead of
// general schema checks (specs/plugin-bridge-sdk.md §8.2 rule 1).
var forbiddenRoomPluginExecutableFields = map[string]struct{}{
	"entrypoint":  {},
	"entrypoints": {},
	"executable":  {},
	"executables": {},
	"binary":      {},
	"binaries":    {},
	"command":     {},
	"args":        {},
	"targets":     {},
	"wasm":        {},
	"sidecar":     {},
}

// RoomPluginsError describes a structured 400 validation error for channel
// roomPlugins declarations (PLUGIN_ROOM_KIND_FORBIDDEN or PLUGIN_ROOM_PLUGINS_INVALID).
type RoomPluginsError struct {
	Code    string
	Message string
	Details map[string]any
}

func (e *RoomPluginsError) Error() string {
	return e.Code + ": " + e.Message
}

// RoomPluginRegistryEntry is the minimal subset of a cached registry index.json
// plugins[] entry used to cross-check roomPlugins declarations (rules 5-7 of
// specs/plugin-bridge-sdk.md §8.2).
type RoomPluginRegistryEntry struct {
	ID          string   `json:"id"`
	Version     string   `json:"version"`
	Kind        string   `json:"kind"`
	Platforms   []string `json:"platforms"`
	Permissions []string `json:"permissions,omitempty"`
	KeyID       string   `json:"keyId"`
	Yanked      bool     `json:"yanked,omitempty"`
}

// RoomPluginRegistryIndex represents a validated cached plugin registry index.
type RoomPluginRegistryIndex struct {
	Plugins []RoomPluginRegistryEntry `json:"plugins"`
}

// SetPluginRegistryIndex attaches (or clears with nil) an optional validated
// plugin registry index cache used to enforce specs/plugin-bridge-sdk.md §8.2
// rules 5-7 for roomPlugins entries that omit downloadUrl.
func (s *Server) SetPluginRegistryIndex(idx *RoomPluginRegistryIndex) {
	s.pluginRegistryMu.Lock()
	defer s.pluginRegistryMu.Unlock()
	if idx == nil {
		s.pluginRegistryIndex = nil
		return
	}
	copied := &RoomPluginRegistryIndex{
		Plugins: make([]RoomPluginRegistryEntry, len(idx.Plugins)),
	}
	for i, p := range idx.Plugins {
		p.Platforms = append([]string(nil), p.Platforms...)
		if p.Permissions != nil {
			p.Permissions = append([]string(nil), p.Permissions...)
		}
		copied.Plugins[i] = p
	}
	s.pluginRegistryIndex = copied
}

func (s *Server) cachedPluginRegistryIndex() *RoomPluginRegistryIndex {
	s.pluginRegistryMu.RLock()
	defer s.pluginRegistryMu.RUnlock()
	return s.pluginRegistryIndex
}

type orderedJSONObject struct {
	keys    []string
	fields  map[string]json.RawMessage
	dupKeys []string
}

// parseStrictJSONObject decodes a JSON object while preserving key appearance
// order and recording any duplicate keys without stopping early (so rule 1
// still detects forbidden kinds or executable fields even when another key is
// duplicated earlier in the object).
func parseStrictJSONObject(raw json.RawMessage) (orderedJSONObject, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return orderedJSONObject{}, false
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return orderedJSONObject{}, false
	}
	obj := orderedJSONObject{
		fields: make(map[string]json.RawMessage),
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return orderedJSONObject{}, false
		}
		key, ok := keyTok.(string)
		if !ok {
			return orderedJSONObject{}, false
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return orderedJSONObject{}, false
		}
		if _, dup := obj.fields[key]; dup {
			obj.dupKeys = append(obj.dupKeys, key)
			continue
		}
		obj.keys = append(obj.keys, key)
		obj.fields[key] = bytes.TrimSpace(val)
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return orderedJSONObject{}, false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return orderedJSONObject{}, false
	}
	return obj, true
}

func (s *Server) validateRoomPlugins(raw json.RawMessage, channelKind string) ([]protocol.RoomPlugin, *RoomPluginsError) {
	entries, rpErr := ValidateRoomPluginsJSON(raw, channelKind)
	if rpErr != nil {
		return nil, rpErr
	}
	if len(entries) == 0 {
		return entries, nil
	}
	if idx := s.cachedPluginRegistryIndex(); idx != nil {
		if rpErr := ValidateRoomPluginsAgainstIndex(entries, idx); rpErr != nil {
			return nil, rpErr
		}
	}
	return entries, nil
}

// ValidateRoomPluginsJSON strictly validates a raw JSON roomPlugins array per
// specs/plugin-bridge-sdk.md §8.1–8.2 (rules 1–4) and
// specs/schemas/plugin-room-plugins.schema.json.
func ValidateRoomPluginsJSON(raw json.RawMessage, channelKind string) ([]protocol.RoomPlugin, *RoomPluginsError) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, &RoomPluginsError{
			Code:    ErrCodePluginRoomPluginsInvalid,
			Message: "roomPlugins must be an array",
			Details: map[string]any{"field": "roomPlugins"},
		}
	}
	var rawItems []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawItems); err != nil {
		return nil, &RoomPluginsError{
			Code:    ErrCodePluginRoomPluginsInvalid,
			Message: "roomPlugins must be an array",
			Details: map[string]any{"field": "roomPlugins"},
		}
	}
	if len(rawItems) == 0 {
		return []protocol.RoomPlugin{}, nil
	}

	type parsedItem struct {
		obj orderedJSONObject
		ok  bool
	}
	parsed := make([]parsedItem, len(rawItems))
	for i, item := range rawItems {
		obj, ok := parseStrictJSONObject(item)
		parsed[i] = parsedItem{obj: obj, ok: ok}
	}

	// Rule 1 (highest priority, ahead of rules 2-4): every entry MUST declare
	// kind == "web-extension" and MUST NOT include executable declaration fields
	// (entrypoint / entrypoints / etc.).
	for i, item := range parsed {
		if !item.ok {
			continue
		}
		if rpErr := checkRoomPluginKindAndExecutables(i, item.obj); rpErr != nil {
			return nil, rpErr
		}
	}

	// Rule 3 (max items) and Rule 4 (category channels cannot attach plugins).
	if len(rawItems) > maxRoomPluginsPerChannel {
		return nil, &RoomPluginsError{
			Code:    ErrCodePluginRoomPluginsInvalid,
			Message: fmt.Sprintf("roomPlugins cannot exceed %d entries per channel", maxRoomPluginsPerChannel),
			Details: map[string]any{"field": "roomPlugins"},
		}
	}
	if channelKind == "category" {
		return nil, &RoomPluginsError{
			Code:    ErrCodePluginRoomPluginsInvalid,
			Message: "category channels cannot declare roomPlugins",
			Details: map[string]any{"field": "roomPlugins"},
		}
	}

	// Rules 2 & 3 (schema validation + unique plugin id within channel).
	out := make([]protocol.RoomPlugin, 0, len(rawItems))
	seenIDs := make(map[string]struct{}, len(rawItems))
	for i, item := range parsed {
		if !item.ok {
			return nil, &RoomPluginsError{
				Code:    ErrCodePluginRoomPluginsInvalid,
				Message: "roomPlugins entry must be an object",
				Details: map[string]any{"index": i, "field": "roomPlugins"},
			}
		}
		if len(item.obj.dupKeys) > 0 {
			return nil, &RoomPluginsError{
				Code:    ErrCodePluginRoomPluginsInvalid,
				Message: fmt.Sprintf("duplicate field %q in roomPlugins entry", item.obj.dupKeys[0]),
				Details: map[string]any{"index": i, "field": item.obj.dupKeys[0]},
			}
		}

		// Reject unknown fields (additionalProperties: false) in deterministic order.
		for _, k := range item.obj.keys {
			if _, ok := allowedRoomPluginFields[k]; !ok {
				return nil, &RoomPluginsError{
					Code:    ErrCodePluginRoomPluginsInvalid,
					Message: fmt.Sprintf("unknown field %q in roomPlugins entry", k),
					Details: map[string]any{"index": i, "field": k},
				}
			}
		}

		rp, rpErr := validateRoomPluginEntry(i, item.obj.fields)
		if rpErr != nil {
			return nil, rpErr
		}
		if _, dup := seenIDs[rp.ID]; dup {
			return nil, &RoomPluginsError{
				Code:    ErrCodePluginRoomPluginsInvalid,
				Message: "duplicate plugin id in roomPlugins",
				Details: map[string]any{"index": i, "field": "id"},
			}
		}
		seenIDs[rp.ID] = struct{}{}
		out = append(out, rp)
	}
	return out, nil
}

func isForbiddenExecutableField(key string) bool {
	_, ok := forbiddenRoomPluginExecutableFields[key]
	return ok
}

func checkRoomPluginKindAndExecutables(index int, obj orderedJSONObject) *RoomPluginsError {
	rawKind, hasKind := obj.fields["kind"]
	if !hasKind {
		return &RoomPluginsError{
			Code:    ErrCodePluginRoomKindForbidden,
			Message: "roomPlugins only accepts kind web-extension",
			Details: map[string]any{"index": index, "field": "kind"},
		}
	}
	kindVal, ok := decodeStrictJSONString(rawKind)
	if !ok || kindVal == "" {
		return &RoomPluginsError{
			Code:    ErrCodePluginRoomKindForbidden,
			Message: "roomPlugins only accepts kind web-extension",
			Details: map[string]any{"index": index, "field": "kind"},
		}
	}
	if kindVal != protocol.RoomPluginKindWebExtension {
		return &RoomPluginsError{
			Code:    ErrCodePluginRoomKindForbidden,
			Message: "roomPlugins only accepts kind web-extension",
			Details: map[string]any{"index": index, "kind": kindVal},
		}
	}
	for _, k := range obj.keys {
		if isForbiddenExecutableField(k) {
			return &RoomPluginsError{
				Code:    ErrCodePluginRoomKindForbidden,
				Message: fmt.Sprintf("executable field %q is forbidden in roomPlugins", k),
				Details: map[string]any{"index": index, "field": k},
			}
		}
	}
	for _, dk := range obj.dupKeys {
		if dk == "kind" || isForbiddenExecutableField(dk) {
			return &RoomPluginsError{
				Code:    ErrCodePluginRoomKindForbidden,
				Message: "roomPlugins only accepts kind web-extension",
				Details: map[string]any{"index": index, "field": dk},
			}
		}
	}
	return nil
}

func validateRoomPluginEntry(index int, fields map[string]json.RawMessage) (protocol.RoomPlugin, *RoomPluginsError) {
	invalidField := func(field, msg string) (protocol.RoomPlugin, *RoomPluginsError) {
		return protocol.RoomPlugin{}, &RoomPluginsError{
			Code:    ErrCodePluginRoomPluginsInvalid,
			Message: msg,
			Details: map[string]any{"index": index, "field": field},
		}
	}

	// id (required)
	rawID, hasID := fields["id"]
	if !hasID {
		return invalidField("id", "missing required field id")
	}
	idVal, ok := decodeStrictJSONString(rawID)
	if !ok || strings.Contains(idVal, "..") || !roomPluginIDRe.MatchString(idVal) {
		return invalidField("id", "invalid plugin id")
	}

	// version (required)
	rawVer, hasVer := fields["version"]
	if !hasVer {
		return invalidField("version", "missing required field version")
	}
	verVal, ok := decodeStrictJSONString(rawVer)
	if !ok || len(verVal) > maxRoomPluginVersionLen || !roomPluginSemVerRe.MatchString(verVal) {
		return invalidField("version", "invalid exact semver version")
	}

	rp := protocol.RoomPlugin{
		ID:      idVal,
		Kind:    protocol.RoomPluginKindWebExtension,
		Version: verVal,
	}

	// permissions (optional)
	if rawPerms, hasPerms := fields["permissions"]; hasPerms {
		perms, ok := decodeRoomPluginPermissions(rawPerms)
		if !ok {
			return invalidField("permissions", "invalid permissions list for web-extension")
		}
		rp.Permissions = perms
	}

	// keyId (optional)
	if rawKeyID, hasKeyID := fields["keyId"]; hasKeyID {
		keyID, ok := decodeStrictJSONString(rawKeyID)
		if !ok || !roomPluginKeyIDRe.MatchString(keyID) {
			return invalidField("keyId", "invalid keyId (expected sha256:<64 lowercase hex>)")
		}
		rp.KeyID = keyID
	}

	// downloadUrl (optional; when present, sha256 and size are required)
	hasDownloadURL := false
	if rawURL, ok := fields["downloadUrl"]; ok {
		hasDownloadURL = true
		dlURL, validStr := decodeStrictJSONString(rawURL)
		if !validStr || !isValidRoomPluginDownloadURL(dlURL) {
			return invalidField("downloadUrl", "invalid downloadUrl (must be relative /path, https://, or localhost/LAN http:// without userinfo, fragment, backslash, or control characters)")
		}
		rp.DownloadURL = dlURL
	}

	// sha256 (optional unless downloadUrl is set)
	rawSHA, hasSHA := fields["sha256"]
	if hasSHA {
		shaVal, ok := decodeStrictJSONString(rawSHA)
		if !ok || !roomPluginSHA256Re.MatchString(shaVal) {
			return invalidField("sha256", "invalid sha256 (expected 64 lowercase hex characters)")
		}
		rp.SHA256 = shaVal
	} else if hasDownloadURL {
		return invalidField("sha256", "sha256 is required when downloadUrl is specified")
	}

	// size (optional unless downloadUrl is set)
	rawSize, hasSize := fields["size"]
	if hasSize {
		sz, ok := decodeRoomPluginSize(rawSize)
		if !ok {
			return invalidField("size", fmt.Sprintf("invalid size (expected integer in 1..%d)", maxRoomPluginSizeBytes))
		}
		rp.Size = sz
	} else if hasDownloadURL {
		return invalidField("size", "size is required when downloadUrl is specified")
	}

	// note (optional)
	if rawNote, hasNote := fields["note"]; hasNote {
		noteVal, ok := decodeStrictJSONString(rawNote)
		if !ok || utf8.RuneCountInString(noteVal) > maxRoomPluginNoteRunes {
			return invalidField("note", fmt.Sprintf("note must be a string of at most %d characters", maxRoomPluginNoteRunes))
		}
		rp.Note = noteVal
	}

	return rp, nil
}

func decodeStrictJSONString(raw json.RawMessage) (string, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) < 2 || b[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return "", false
	}
	return s, true
}

func decodeRoomPluginPermissions(raw json.RawMessage) ([]string, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) < 2 || b[0] != '[' {
		return nil, false
	}
	var rawItems []json.RawMessage
	if err := json.Unmarshal(b, &rawItems); err != nil {
		return nil, false
	}
	if len(rawItems) > len(allowedRoomPluginPermissions) {
		return nil, false
	}
	out := make([]string, 0, len(rawItems))
	seen := make(map[string]struct{}, len(rawItems))
	for _, item := range rawItems {
		perm, ok := decodeStrictJSONString(item)
		if !ok {
			return nil, false
		}
		if _, allowed := allowedRoomPluginPermissions[perm]; !allowed {
			return nil, false
		}
		if _, dup := seen[perm]; dup {
			return nil, false
		}
		seen[perm] = struct{}{}
		out = append(out, perm)
	}
	return out, true
}

func decodeRoomPluginSize(raw json.RawMessage) (int64, bool) {
	b := bytes.TrimSpace(raw)
	if !roomPluginIntRe.Match(b) {
		return 0, false
	}
	v, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil || v < 1 || v > maxRoomPluginSizeBytes {
		return 0, false
	}
	return v, true
}

// isValidRoomPluginDownloadURL validates RoomPlugin.downloadUrl against both
// specs/schemas/plugin-room-plugins.schema.json and the server URL policy in
// internal/config/plugins.go (https:// or localhost/loopback/private-LAN
// http://, or relative /path; no userinfo, fragment, backslash, whitespace,
// control characters, protocol-relative //, or link-local/unspecified/multicast IPs).
func isValidRoomPluginDownloadURL(raw string) bool {
	if raw == "" || utf8.RuneCountInString(raw) > maxRoomPluginURLLen {
		return false
	}
	for _, r := range raw {
		if r < 0x21 || r == 0x7f || r == '\\' || r == '#' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	// Relative path against server origin: starts with '/' but NOT '//'.
	if strings.HasPrefix(raw, "/") {
		return !strings.HasPrefix(raw, "//")
	}
	// Absolute URL: schema requires lowercase http:// or https://.
	if !strings.HasPrefix(raw, "https://") && !strings.HasPrefix(raw, "http://") {
		return false
	}
	if _, err := config.NormalizePluginRegistryURL(raw); err != nil {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if p := u.Port(); p != "" {
		port, pErr := strconv.Atoi(p)
		if pErr != nil || port < 1 || port > 65535 {
			return false
		}
	}
	return true
}

// ValidateRoomPluginsAgainstIndex enforces specs/plugin-bridge-sdk.md §8.2
// rules 5–7 when the server holds a valid cached plugin registry index.
// Entries that specify downloadUrl are self-hosted and skip registry lookup.
func ValidateRoomPluginsAgainstIndex(entries []protocol.RoomPlugin, idx *RoomPluginRegistryIndex) *RoomPluginsError {
	if idx == nil || len(entries) == 0 {
		return nil
	}
	byIDVer := make(map[string]RoomPluginRegistryEntry, len(idx.Plugins))
	hasID := make(map[string]bool, len(idx.Plugins))
	for _, p := range idx.Plugins {
		hasID[p.ID] = true
		byIDVer[p.ID+"\x00"+p.Version] = p
	}
	for i, e := range entries {
		if e.DownloadURL != "" {
			continue
		}
		regEntry, found := byIDVer[e.ID+"\x00"+e.Version]
		if !found {
			field := "id"
			if hasID[e.ID] {
				field = "version"
			}
			return &RoomPluginsError{
				Code:    ErrCodePluginRoomPluginsInvalid,
				Message: fmt.Sprintf("plugin %s@%s not found in plugin registry", e.ID, e.Version),
				Details: map[string]any{"index": i, "field": field},
			}
		}
		// Rule 6 (check ahead of yanked so forbidden kinds in the registry always
		// return PLUGIN_ROOM_KIND_FORBIDDEN): kind MUST be web-extension and
		// platforms MUST be ["desktop"].
		if regEntry.Kind != protocol.RoomPluginKindWebExtension {
			return &RoomPluginsError{
				Code:    ErrCodePluginRoomKindForbidden,
				Message: "registry plugin kind is not web-extension",
				Details: map[string]any{"index": i, "kind": regEntry.Kind},
			}
		}
		if len(regEntry.Platforms) != 1 || regEntry.Platforms[0] != "desktop" {
			return &RoomPluginsError{
				Code:    ErrCodePluginRoomKindForbidden,
				Message: "registry web-extension plugin must target desktop platform only",
				Details: map[string]any{"index": i, "field": "platforms"},
			}
		}
		if regEntry.Yanked {
			return &RoomPluginsError{
				Code:    ErrCodePluginRoomPluginsInvalid,
				Message: fmt.Sprintf("plugin %s@%s has been yanked in plugin registry", e.ID, e.Version),
				Details: map[string]any{"index": i, "field": "version"},
			}
		}
		// Rule 7: declared keyId / permissions MUST match the registry entry.
		if e.KeyID != "" && e.KeyID != regEntry.KeyID {
			return &RoomPluginsError{
				Code:    ErrCodePluginRoomPluginsInvalid,
				Message: "declared keyId does not match plugin registry entry",
				Details: map[string]any{"index": i, "field": "keyId"},
			}
		}
		if e.Permissions != nil && !stringSetsEqual(e.Permissions, regEntry.Permissions) {
			return &RoomPluginsError{
				Code:    ErrCodePluginRoomPluginsInvalid,
				Message: "declared permissions do not match plugin registry entry",
				Details: map[string]any{"index": i, "field": "permissions"},
			}
		}
	}
	return nil
}

func stringSetsEqual(a, b []string) bool {
	setA := make(map[string]struct{}, len(a))
	for _, s := range a {
		setA[s] = struct{}{}
	}
	setB := make(map[string]struct{}, len(b))
	for _, s := range b {
		setB[s] = struct{}{}
	}
	if len(setA) != len(setB) {
		return false
	}
	for k := range setA {
		if _, ok := setB[k]; !ok {
			return false
		}
	}
	return true
}

func roomPluginRefs(entries []protocol.RoomPlugin) []string {
	out := make([]string, 0, len(entries))
	for _, p := range entries {
		out = append(out, p.ID+"@"+p.Version)
	}
	return out
}
