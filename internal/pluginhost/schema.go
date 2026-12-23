package pluginhost

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Hand-written validators equivalent to rushhush-docs specs/schemas/*.schema.json
// (JSON Schema draft 2020-12). Go's RE2 has no look-ahead, so the path / id rules
// are implemented procedurally. Every function returns a list of human readable
// violations (empty == valid). Values come from parseStrictJSON.

var (
	semverRe     = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	pluginIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	v1IDRe       = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	targetKeyRe  = regexp.MustCompile(`^(windows|linux|macos)-(x86_64|aarch64)$`)
	capabilityRe = regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z0-9_]+)+$`)
	vendorKeyRe  = regexp.MustCompile(`^x-[a-z0-9-]+$`)
	sha256HexRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	anyHex64Re   = regexp.MustCompile(`^[0-9A-Fa-f]{64}$`)
	keyIDRe      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	publicKeyRe  = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
	signatureRe  = regexp.MustCompile(`^[A-Za-z0-9+/]{86}==$`)
	signedAtRe   = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
)

var (
	kindEnum       = []string{"wasm", "web-extension", "sidecar"}
	platformEnum   = []string{"server", "desktop", "web", "mobile"}
	uiModeEnum     = []string{"none", "declarative", "canvas", "webview"}
	slotEnum       = []string{"SettingsPluginPanel", "VoiceDockAction", "OverlayBadge", "WorkspaceCustomTab", "ChannelContextMenu", "MemberContextMenu", "OverlayRow", "StandaloneWindow"}
	permissionEnum = []string{"voice.state", "channel.read", "message.read", "message.send", "storage.kv", "ui.slots", "net.http", "ipc.control", "net.local_loopback"}
	fallbackEnum   = []string{"degrade", "disable", "block"}
)

var manifestV2Props = map[string]bool{
	"id": true, "name": true, "version": true, "apiVersion": true, "kind": true, "platforms": true,
	"description": true, "author": true, "license": true, "homepage": true,
	"minDesktopVersion": true, "minServerVersion": true, "entrypoint": true, "entrypoints": true,
	"ui": true, "permissions": true, "capabilities": true, "fallback": true, "limits": true, "autoStart": true,
}

// isSafePackagePath implements spec §2.2 / Schema $defs.packagePath for a file path
// (directory entries must have their trailing '/' stripped first).
func isSafePackagePath(p string) bool {
	if !utf8.ValidString(p) {
		return false
	}
	n := utf8.RuneCountInString(p)
	if n < 1 || n > 240 {
		return false
	}
	if len(p) >= 2 && p[1] == ':' && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) {
		return false
	}
	if strings.HasPrefix(p, "/") || strings.Contains(p, `\`) {
		return false
	}
	for _, r := range p {
		if r < 0x20 {
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func isPluginID(s string) bool {
	return pluginIDRe.MatchString(s) && !strings.Contains(s, "..")
}

func isSemver(s string) bool {
	return len(s) <= 64 && semverRe.MatchString(s)
}

func isHTTPSURL(s string) bool {
	if utf8.RuneCountInString(s) > 512 || !strings.HasPrefix(s, "https://") || len(s) == len("https://") {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func inEnum(s string, enum []string) bool {
	for _, e := range enum {
		if e == s {
			return true
		}
	}
	return false
}

type violations []string

func (v *violations) add(format string, args ...any) { *v = append(*v, fmt.Sprintf(format, args...)) }

func strLen(s string) int { return utf8.RuneCountInString(s) }

// checkString validates an optional string field with rune-length bounds.
func checkString(v *violations, obj map[string]any, key string, minLen, maxLen int) (string, bool) {
	raw, ok := obj[key]
	if !ok {
		return "", false
	}
	s, isStr := raw.(string)
	if !isStr {
		v.add("%s must be a string", key)
		return "", false
	}
	if n := strLen(s); n < minLen || (maxLen > 0 && n > maxLen) {
		v.add("%s length out of range", key)
		return s, false
	}
	return s, true
}

// checkEnumArray validates a unique array of enum strings.
func checkStringArray(v *violations, raw any, key string, minItems, maxItems int, item func(string) bool) []string {
	arr, ok := raw.([]any)
	if !ok {
		v.add("%s must be an array", key)
		return nil
	}
	if len(arr) < minItems || (maxItems > 0 && len(arr) > maxItems) {
		v.add("%s item count out of range", key)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		s, isStr := e.(string)
		if !isStr {
			v.add("%s items must be strings", key)
			continue
		}
		if item != nil && !item(s) {
			v.add("%s has invalid item %q", key, s)
		}
		if seen[s] {
			v.add("%s items must be unique (%q)", key, s)
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func checkInt(v *violations, raw any, key string, min, max int64) {
	n, ok := raw.(int64)
	if !ok {
		v.add("%s must be an integer", key)
		return
	}
	if n < min || n > max {
		v.add("%s out of range", key)
	}
}

// validateManifestV2 mirrors plugin-manifest-v2.schema.json.
func validateManifestV2(raw any) violations {
	var v violations
	obj, ok := raw.(map[string]any)
	if !ok {
		v.add("manifest must be an object")
		return v
	}
	for _, req := range []string{"id", "name", "version", "apiVersion", "kind", "platforms"} {
		if _, ok := obj[req]; !ok {
			v.add("missing required field %s", req)
		}
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !manifestV2Props[k] && !vendorKeyRe.MatchString(k) {
			v.add("unknown top-level field %q", k)
		}
	}
	if s, ok := obj["id"].(string); !ok || !isPluginID(s) {
		if _, present := obj["id"]; present {
			v.add("invalid id")
		}
	}
	checkString(&v, obj, "name", 1, 80)
	if raw, present := obj["version"]; present {
		if s, ok := raw.(string); !ok || !isSemver(s) {
			v.add("version must be SemVer 2.0")
		}
	}
	if raw, present := obj["apiVersion"]; present {
		if n, ok := raw.(int64); !ok || n != 2 {
			v.add("apiVersion must be 2")
		}
	}
	kind := ""
	if raw, present := obj["kind"]; present {
		s, ok := raw.(string)
		if !ok || !inEnum(s, kindEnum) {
			v.add("invalid kind")
		} else {
			kind = s
		}
	}
	var platforms []string
	if raw, present := obj["platforms"]; present {
		platforms = checkStringArray(&v, raw, "platforms", 1, 4, func(s string) bool { return inEnum(s, platformEnum) })
	}
	checkString(&v, obj, "description", 0, 1000)
	if raw, present := obj["author"]; present {
		a, ok := raw.(map[string]any)
		if !ok {
			v.add("author must be an object")
		} else {
			if _, ok := a["name"]; !ok {
				v.add("author.name is required")
			}
			checkString(&v, a, "name", 1, 80)
			if u, present := a["url"]; present {
				if s, ok := u.(string); !ok || !isHTTPSURL(s) {
					v.add("author.url must be an https:// URL")
				}
			}
			for k := range a {
				if k != "name" && k != "url" {
					v.add("author has unknown field %q", k)
				}
			}
		}
	}
	checkString(&v, obj, "license", 1, 128)
	if u, present := obj["homepage"]; present {
		if s, ok := u.(string); !ok || !isHTTPSURL(s) {
			v.add("homepage must be an https:// URL")
		}
	}
	for _, k := range []string{"minDesktopVersion", "minServerVersion"} {
		if raw, present := obj[k]; present {
			if s, ok := raw.(string); !ok || !isSemver(s) {
				v.add("%s must be SemVer 2.0", k)
			}
		}
	}
	if raw, present := obj["entrypoint"]; present {
		if s, ok := raw.(string); !ok || !isSafePackagePath(s) {
			v.add("entrypoint must be a safe package path")
		}
	}
	if raw, present := obj["entrypoints"]; present {
		ep, ok := raw.(map[string]any)
		if !ok || len(ep) < 1 {
			v.add("entrypoints must be a non-empty object")
		}
		for k, val := range ep {
			if !targetKeyRe.MatchString(k) {
				v.add("entrypoints key %q is not <os>-<arch>", k)
			}
			if s, ok := val.(string); !ok || !isSafePackagePath(s) {
				v.add("entrypoints[%s] must be a safe package path", k)
			}
		}
	}
	uiMode := ""
	if raw, present := obj["ui"]; present {
		ui, ok := raw.(map[string]any)
		if !ok {
			v.add("ui must be an object")
		} else {
			m, present := ui["mode"]
			if !present {
				v.add("ui.mode is required")
			} else if s, ok := m.(string); !ok || !inEnum(s, uiModeEnum) {
				v.add("invalid ui.mode")
			} else {
				uiMode = s
			}
			_, hasEntry := ui["entry"]
			if hasEntry {
				if s, ok := ui["entry"].(string); !ok || !isSafePackagePath(s) {
					v.add("ui.entry must be a safe package path")
				}
			}
			if uiMode == "webview" && !hasEntry {
				v.add("ui.mode=webview requires ui.entry")
			}
			if uiMode != "webview" && hasEntry {
				v.add("ui.entry is only allowed with ui.mode=webview")
			}
			if s, present := ui["slots"]; present {
				checkStringArray(&v, s, "ui.slots", 0, 16, func(s string) bool { return inEnum(s, slotEnum) })
			}
			for k := range ui {
				if k != "mode" && k != "entry" && k != "slots" {
					v.add("ui has unknown field %q", k)
				}
			}
		}
	}
	if raw, present := obj["permissions"]; present {
		checkStringArray(&v, raw, "permissions", 0, 32, func(s string) bool { return inEnum(s, permissionEnum) })
	}
	if raw, present := obj["capabilities"]; present {
		checkStringArray(&v, raw, "capabilities", 0, 32, func(s string) bool { return len(s) <= 64 && capabilityRe.MatchString(s) })
	}
	if raw, present := obj["fallback"]; present {
		fb, ok := raw.(map[string]any)
		if !ok {
			v.add("fallback must be an object")
		} else {
			mb, present := fb["missingBehavior"]
			behavior := ""
			if !present {
				v.add("fallback.missingBehavior is required")
			} else if s, ok := mb.(string); !ok || !inEnum(s, fallbackEnum) {
				v.add("invalid fallback.missingBehavior")
			} else {
				behavior = s
			}
			dt, hasDegrade := fb["degradeTo"]
			if hasDegrade {
				if s, ok := dt.(string); !ok || s != "sfu" {
					v.add("invalid fallback.degradeTo")
				}
			}
			if behavior == "degrade" && !hasDegrade {
				v.add("fallback degrade requires degradeTo")
			}
			if behavior != "degrade" && hasDegrade {
				v.add("fallback.degradeTo only allowed with degrade")
			}
			for k := range fb {
				if k != "missingBehavior" && k != "degradeTo" {
					v.add("fallback has unknown field %q", k)
				}
			}
		}
	}
	if raw, present := obj["limits"]; present {
		lim, ok := raw.(map[string]any)
		if !ok {
			v.add("limits must be an object")
		} else {
			for k, val := range lim {
				switch k {
				case "maxMemoryMiB":
					checkInt(&v, val, "limits.maxMemoryMiB", 1, 512)
				case "maxFuelPerCall":
					checkInt(&v, val, "limits.maxFuelPerCall", 1000, maxSafeInt)
				default:
					v.add("limits has unknown field %q", k)
				}
			}
		}
	}
	if raw, present := obj["autoStart"]; present {
		if _, ok := raw.(bool); !ok {
			v.add("autoStart must be a boolean")
		}
	}

	// kind conditional constraints (schema allOf / spec §3.2)
	_, hasEntrypoint := obj["entrypoint"]
	_, hasEntrypoints := obj["entrypoints"]
	_, hasLimits := obj["limits"]
	_, hasUI := obj["ui"]
	switch kind {
	case "wasm":
		if !hasEntrypoint {
			v.add("kind=wasm requires entrypoint")
		}
		if hasEntrypoints {
			v.add("kind=wasm forbids entrypoints")
		}
		if uiMode == "webview" {
			v.add("kind=wasm does not allow ui.mode=webview")
		}
	case "web-extension":
		if !hasUI {
			v.add("kind=web-extension requires ui")
		}
		if hasEntrypoint || hasEntrypoints || hasLimits {
			v.add("kind=web-extension forbids entrypoint/entrypoints/limits")
		}
		for _, p := range platforms {
			if p != "desktop" {
				v.add("kind=web-extension only supports platform desktop")
				break
			}
		}
		if uiMode != "" && uiMode != "webview" {
			v.add("kind=web-extension requires ui.mode=webview")
		}
	case "sidecar":
		if !hasEntrypoints {
			v.add("kind=sidecar requires entrypoints")
		}
		if hasEntrypoint || hasLimits {
			v.add("kind=sidecar forbids entrypoint/limits")
		}
		for _, p := range platforms {
			if p != "server" && p != "desktop" {
				v.add("kind=sidecar only supports server/desktop")
				break
			}
		}
		if uiMode == "webview" {
			v.add("kind=sidecar does not allow ui.mode=webview")
		}
	}
	return v
}

// validateManifestV1 mirrors plugin-manifest-v1.schema.json (permissive, unknown fields allowed).
func validateManifestV1(raw any) violations {
	var v violations
	obj, ok := raw.(map[string]any)
	if !ok {
		v.add("manifest must be an object")
		return v
	}
	for _, req := range []string{"id", "name", "version", "apiVersion", "entrypoints"} {
		if _, ok := obj[req]; !ok {
			v.add("missing required field %s", req)
		}
	}
	if raw, present := obj["id"]; present {
		if s, ok := raw.(string); !ok || !v1IDRe.MatchString(s) || strings.Contains(s, "..") {
			v.add("invalid id")
		}
	}
	checkString(&v, obj, "name", 1, 0)
	checkString(&v, obj, "version", 1, 64)
	if raw, present := obj["apiVersion"]; present {
		if n, ok := raw.(int64); !ok || n != 1 {
			v.add("apiVersion must be 1")
		}
	}
	if raw, present := obj["kind"]; present {
		if s, ok := raw.(string); !ok || s != "sidecar" {
			v.add("V1 kind must be sidecar")
		}
	}
	if raw, present := obj["entrypoints"]; present {
		ep, ok := raw.(map[string]any)
		if !ok || len(ep) < 1 {
			v.add("entrypoints must be a non-empty object")
		}
		for k, val := range ep {
			if s, ok := val.(string); !ok || s == "" {
				v.add("entrypoints[%s] must be a non-empty string", k)
			}
		}
	}
	if raw, present := obj["sha256"]; present {
		m, ok := raw.(map[string]any)
		if !ok {
			v.add("sha256 must be an object")
		}
		for k, val := range m {
			if s, ok := val.(string); !ok || !anyHex64Re.MatchString(s) {
				v.add("sha256[%s] must be 64 hex chars", k)
			}
		}
	}
	for _, k := range []string{"capabilities", "permissions", "uiSlots"} {
		if raw, present := obj[k]; present {
			arr, ok := raw.([]any)
			if !ok {
				v.add("%s must be an array", k)
				continue
			}
			for _, e := range arr {
				if _, ok := e.(string); !ok {
					v.add("%s items must be strings", k)
				}
			}
		}
	}
	if raw, present := obj["autoStart"]; present {
		if _, ok := raw.(bool); !ok {
			v.add("autoStart must be a boolean")
		}
	}
	return v
}

// validateHashes mirrors plugin-hashes.schema.json.
func validateHashes(raw any) violations {
	var v violations
	obj, ok := raw.(map[string]any)
	if !ok {
		v.add("hashes.json must be an object")
		return v
	}
	for _, req := range []string{"schemaVersion", "algorithm", "files"} {
		if _, ok := obj[req]; !ok {
			v.add("missing required field %s", req)
		}
	}
	for k := range obj {
		if k != "schemaVersion" && k != "algorithm" && k != "files" {
			v.add("unknown field %q", k)
		}
	}
	if raw, present := obj["schemaVersion"]; present {
		if n, ok := raw.(int64); !ok || n != 1 {
			v.add("schemaVersion must be 1")
		}
	}
	if raw, present := obj["algorithm"]; present {
		if s, ok := raw.(string); !ok || s != "sha256" {
			v.add("algorithm must be sha256")
		}
	}
	if raw, present := obj["files"]; present {
		files, ok := raw.(map[string]any)
		if !ok {
			v.add("files must be an object")
			return v
		}
		if len(files) < 1 || len(files) > maxEntries {
			v.add("files entry count out of range")
		}
		if _, ok := files["manifest.json"]; !ok {
			v.add("files must list manifest.json")
		}
		for name, val := range files {
			if !isSafePackagePath(name) || name == "hashes.json" || name == "signature.json" {
				v.add("invalid file key %q", name)
			}
			ent, ok := val.(map[string]any)
			if !ok {
				v.add("files[%q] must be an object", name)
				continue
			}
			if _, ok := ent["sha256"]; !ok {
				v.add("files[%q].sha256 is required", name)
			}
			if _, ok := ent["size"]; !ok {
				v.add("files[%q].size is required", name)
			}
			for k, fv := range ent {
				switch k {
				case "sha256":
					if s, ok := fv.(string); !ok || !sha256HexRe.MatchString(s) {
						v.add("files[%q].sha256 must be lowercase hex", name)
					}
				case "size":
					checkInt(&v, fv, "files["+name+"].size", 0, maxUncompressedBytes)
				default:
					v.add("files[%q] has unknown field %q", name, k)
				}
			}
		}
	}
	return v
}

// validateSignature mirrors plugin-signature.schema.json.
func validateSignature(raw any) violations {
	var v violations
	obj, ok := raw.(map[string]any)
	if !ok {
		v.add("signature.json must be an object")
		return v
	}
	req := []string{"schemaVersion", "algorithm", "keyId", "publicKey", "signedAt", "signature"}
	for _, k := range req {
		if _, ok := obj[k]; !ok {
			v.add("missing required field %s", k)
		}
	}
	for k := range obj {
		if !inEnum(k, req) {
			v.add("unknown field %q", k)
		}
	}
	if raw, present := obj["schemaVersion"]; present {
		if n, ok := raw.(int64); !ok || n != 1 {
			v.add("schemaVersion must be 1")
		}
	}
	str := func(key string, re *regexp.Regexp) {
		if raw, present := obj[key]; present {
			if s, ok := raw.(string); !ok || !re.MatchString(s) {
				v.add("invalid %s", key)
			}
		}
	}
	if raw, present := obj["algorithm"]; present {
		if s, ok := raw.(string); !ok || s != "ed25519" {
			v.add("algorithm must be ed25519")
		}
	}
	str("keyId", keyIDRe)
	str("publicKey", publicKeyRe)
	str("signature", signatureRe)
	if raw, present := obj["signedAt"]; present {
		s, ok := raw.(string)
		if !ok || !signedAtRe.MatchString(s) {
			v.add("invalid signedAt")
		} else if _, err := time.Parse("2006-01-02T15:04:05Z", s); err != nil {
			v.add("signedAt is not a valid date-time")
		}
	}
	return v
}

// semverKey compares SemVer 2.0 versions, ignoring build metadata.
func compareSemver(a, b string) (int, error) {
	pa, err := parseSemver(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseSemver(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 3; i++ {
		if pa.core[i] != pb.core[i] {
			if pa.core[i] < pb.core[i] {
				return -1, nil
			}
			return 1, nil
		}
	}
	// a version without pre-release has higher precedence
	switch {
	case len(pa.pre) == 0 && len(pb.pre) == 0:
		return 0, nil
	case len(pa.pre) == 0:
		return 1, nil
	case len(pb.pre) == 0:
		return -1, nil
	}
	for i := 0; i < len(pa.pre) && i < len(pb.pre); i++ {
		if c := comparePreIdent(pa.pre[i], pb.pre[i]); c != 0 {
			return c, nil
		}
	}
	switch {
	case len(pa.pre) < len(pb.pre):
		return -1, nil
	case len(pa.pre) > len(pb.pre):
		return 1, nil
	}
	return 0, nil
}

type semverParts struct {
	core [3]uint64
	pre  []string
}

var semverLooseRe = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)

func parseSemver(s string) (semverParts, error) {
	m := semverLooseRe.FindStringSubmatch(s)
	if m == nil {
		return semverParts{}, fmt.Errorf("invalid semver %q", s)
	}
	var p semverParts
	for i := 0; i < 3; i++ {
		var n uint64
		for _, c := range m[i+1] {
			n = n*10 + uint64(c-'0')
			if n > 1<<53 {
				return semverParts{}, fmt.Errorf("semver component too large in %q", s)
			}
		}
		p.core[i] = n
	}
	if m[4] != "" {
		p.pre = strings.Split(m[4], ".")
	}
	return p, nil
}

func comparePreIdent(a, b string) int {
	an, aNum := numericIdent(a)
	bn, bNum := numericIdent(b)
	switch {
	case aNum && bNum:
		switch {
		case an < bn:
			return -1
		case an > bn:
			return 1
		}
		return 0
	case aNum:
		return -1 // numeric identifiers have lower precedence
	case bNum:
		return 1
	}
	return strings.Compare(a, b)
}

func numericIdent(s string) (uint64, bool) {
	if s == "" || len(s) > 18 {
		return 0, false
	}
	var n uint64
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + uint64(c-'0')
	}
	return n, true
}
