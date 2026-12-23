package pluginhost

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"golang.org/x/text/cases"
)

// Package limits (spec §2.3).
const (
	maxPackageBytes      = 128 << 20
	maxUncompressedBytes = 256 << 20
	maxEntries           = 4096
	maxCentralRecords    = 2 * maxEntries // directories included; hard cap on central directory size
	maxJSONBytes         = 1 << 20
	maxRatio             = 100
	ratioFloor           = 1 << 20
)

// signingDomain is the signature domain separator (spec §4.4).
const signingDomain = "RushHush-Plugin-Signature-v1\n"

// Signature status values (spec §4.5).
const (
	SignatureVerified  = "verified"
	SignatureUntrusted = "untrusted"
	SignatureUnsigned  = "unsigned"
)

// Hosts (manifest `platforms` values implemented in Phase 2A).
const (
	HostServer  = "server"
	HostDesktop = "desktop"
)

// VerifyOptions configures the spec §4.5 verification flow.
type VerifyOptions struct {
	// Host is the platform the package is verified for (default "server").
	Host string
	// HostVersion is compared against minServerVersion / minDesktopVersion.
	HostVersion string
	// TrustedKeys maps keyId ("sha256:<hex>") to the trusted raw Ed25519 public key.
	TrustedKeys map[string]ed25519.PublicKey
	// RevokedKeys is the set of revoked keyIds; enforced even in DevMode.
	RevokedKeys map[string]bool
	// DevMode relaxes ONLY a missing signature (unsigned) and an untrusted-but-valid
	// key (untrusted). Invalid signatures, digest mismatches, revoked keys and unsafe
	// archives are still rejected.
	DevMode bool
	// Target is the "<os>-<arch>" sidecar target (only used for kind=sidecar).
	Target string
	// IndexEntry, when the package comes from a registry, enables steps #1 and #14.
	IndexEntry *IndexEntry
}

// IndexEntry is the subset of an index.json plugins[] entry cross-checked against a
// downloaded package (spec §4.5 #1 and #14).
type IndexEntry struct {
	ID          string
	Version     string
	APIVersion  int
	Kind        string
	Platforms   []string
	Permissions []string // nil when the entry does not list permissions
	KeyID       string
	SHA256      string
	Size        int64
}

// FileDigest is one hashes.json files[] entry.
type FileDigest struct {
	SHA256 string
	Size   int64
}

// Result describes a successfully verified package.
type Result struct {
	Manifest        Manifest
	SignatureStatus string
	KeyID           string // empty when unsigned
	Files           map[string]FileDigest
}

// KeyID returns "sha256:" + hex(SHA-256(pub)) (spec §4.1).
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// pkgEntry is one regular file in a package (archive or installed directory).
type pkgEntry struct {
	name string
	size int64
	open func() (io.ReadCloser, error)
}

type pkgSource struct {
	files map[string]*pkgEntry
}

func (s *pkgSource) sortedNames() []string {
	names := make([]string, 0, len(s.files))
	for n := range s.files {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// VerifyPackageBytes runs the full verification flow on an in-memory .rhplugin.
func VerifyPackageBytes(data []byte, opts VerifyOptions) (*Result, error) {
	res, _, err := verifyArchive(bytes.NewReader(data), int64(len(data)), opts)
	return res, err
}

// VerifyPackage runs the full verification flow on a .rhplugin read through r.
func VerifyPackage(r io.ReaderAt, size int64, opts VerifyOptions) (*Result, error) {
	res, _, err := verifyArchive(r, size, opts)
	return res, err
}

func verifyArchive(r io.ReaderAt, size int64, opts VerifyOptions) (*Result, *pkgSource, error) {
	// #1/#2: whole-file limits and registry digest, before any parsing.
	if size < 0 {
		return nil, nil, newErr(CodePackageInvalid, "negative package size %d", size)
	}
	if size > maxPackageBytes {
		return nil, nil, newErr(CodePackageTooLarge, "package is %d bytes (limit 128 MiB)", size)
	}
	if ie := opts.IndexEntry; ie != nil {
		h := sha256.New()
		if _, err := io.Copy(h, io.NewSectionReader(r, 0, size)); err != nil {
			return nil, nil, newErr(CodeHashMismatch, "read package: %v", err)
		}
		if hex.EncodeToString(h.Sum(nil)) != ie.SHA256 || size != ie.Size {
			return nil, nil, newErr(CodeHashMismatch, "downloaded file differs from index.json")
		}
	}
	src, err := openZipSource(r, size)
	if err != nil {
		return nil, nil, err
	}
	res, err := verifySource(src, opts)
	if err != nil {
		return nil, nil, err
	}
	return res, src, nil
}

var caseFolder = cases.Fold()

// openZipSource performs the central directory checks of spec §2.2 / §2.3 without
// reading any entry content.
func openZipSource(r io.ReaderAt, size int64) (*pkgSource, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) {
		return nil, newErr(CodePackageInvalid, "not a valid ZIP archive: %v", err)
	}
	if zr == nil {
		return nil, newErr(CodePackageInvalid, "not a valid ZIP archive")
	}
	if len(zr.File) > maxCentralRecords {
		return nil, newErr(CodePackageTooLarge, "too many archive entries")
	}
	src := &pkgSource{files: map[string]*pkgEntry{}}
	folded := map[string]bool{}
	var total uint64
	count := 0
	for _, f := range zr.File {
		name := f.Name
		isDir := strings.HasSuffix(name, "/")
		bare := strings.TrimSuffix(name, "/")
		if !isSafePackagePath(bare) {
			return nil, newErr(CodePackageUnsafePath, "unsafe entry name %q", name)
		}
		if (f.ExternalAttrs>>16)&0o170000 == 0o120000 || f.Mode()&fs.ModeSymlink != 0 {
			return nil, newErr(CodePackageUnsafePath, "symlink entry %q", name)
		}
		if f.Flags&0x1 != 0 {
			return nil, newErr(CodePackageInvalid, "encrypted entry %q", name)
		}
		if f.Method != zip.Store && f.Method != zip.Deflate {
			return nil, newErr(CodePackageInvalid, "unsupported compression method %d for %q", f.Method, name)
		}
		key := caseFolder.String(bare)
		if folded[key] {
			return nil, newErr(CodePackageUnsafePath, "duplicate or case-colliding entry %q", name)
		}
		folded[key] = true
		if isDir {
			continue
		}
		count++
		if count > maxEntries {
			return nil, newErr(CodePackageTooLarge, "more than %d file entries", maxEntries)
		}
		if f.UncompressedSize64 > maxUncompressedBytes {
			return nil, newErr(CodePackageTooLarge, "uncompressed size limit exceeded at %q", name)
		}
		total += f.UncompressedSize64
		if total > maxUncompressedBytes {
			return nil, newErr(CodePackageTooLarge, "uncompressed size limit exceeded at %q", name)
		}
		if f.UncompressedSize64 >= ratioFloor && (f.CompressedSize64 == 0 || f.UncompressedSize64/f.CompressedSize64 > maxRatio ||
			(f.UncompressedSize64/f.CompressedSize64 == maxRatio && f.UncompressedSize64%f.CompressedSize64 != 0)) {
			return nil, newErr(CodePackageTooLarge, "compression ratio of %q exceeds 100:1", name)
		}
		zf := f
		src.files[bare] = &pkgEntry{
			name: bare,
			size: int64(f.UncompressedSize64),
			open: func() (io.ReadCloser, error) { return zf.Open() },
		}
	}
	for _, req := range []string{"manifest.json", "hashes.json"} {
		if _, ok := src.files[req]; !ok {
			return nil, newErr(CodePackageInvalid, "missing %s", req)
		}
	}
	return src, nil
}

// openDirSource builds a source from an installed (extracted) plugin directory so it
// can be re-verified at load time (spec §4.5 "加载期复验"). Symlinks and special files
// are rejected.
func openDirSource(dir string) (*pkgSource, error) {
	src := &pkgSource{files: map[string]*pkgEntry{}}
	folded := map[string]bool{}
	var total int64
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if !isSafePackagePath(name) {
			return newErr(CodePackageUnsafePath, "unsafe installed path %q", name)
		}
		key := caseFolder.String(name)
		if folded[key] {
			return newErr(CodePackageUnsafePath, "case-colliding installed path %q", name)
		}
		folded[key] = true
		if d.Type()&fs.ModeSymlink != 0 {
			return newErr(CodePackageUnsafePath, "symlink %q in installed plugin", name)
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return newErr(CodePackageUnsafePath, "special file %q in installed plugin", name)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if len(src.files) >= maxEntries {
			return newErr(CodePackageTooLarge, "more than %d files", maxEntries)
		}
		total += info.Size()
		if info.Size() > maxUncompressedBytes || total > maxUncompressedBytes {
			return newErr(CodePackageTooLarge, "installed plugin exceeds size limit")
		}
		p := path
		src.files[name] = &pkgEntry{
			name: name,
			size: info.Size(),
			open: func() (io.ReadCloser, error) { return os.Open(p) },
		}
		return nil
	})
	if err != nil {
		var pe *Error
		if errors.As(err, &pe) {
			return nil, pe
		}
		return nil, newErr(CodePackageInvalid, "read installed plugin: %v", err)
	}
	for _, req := range []string{"manifest.json", "hashes.json"} {
		if _, ok := src.files[req]; !ok {
			return nil, newErr(CodePackageInvalid, "missing %s", req)
		}
	}
	return src, nil
}

func readSmallJSON(src *pkgSource, name, code string) (any, error) {
	e := src.files[name]
	if e.size < 0 || e.size > maxJSONBytes {
		return nil, newErr(code, "%s larger than 1 MiB", name)
	}
	rc, err := e.open()
	if err != nil {
		return nil, newErr(code, "open %s: %v", name, err)
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, e.size+1))
	if err != nil {
		return nil, newErr(code, "read %s: %v", name, err)
	}
	if int64(len(data)) != e.size || len(data) > maxJSONBytes {
		return nil, newErr(code, "%s size differs from archive header", name)
	}
	v, err := parseStrictJSON(data)
	if err != nil {
		return nil, newErr(code, "%s: %v", name, err)
	}
	return v, nil
}

func firstViolations(v violations) string {
	if len(v) > 3 {
		v = v[:3]
	}
	return strings.Join(v, "; ")
}

// verifySource runs spec §4.5 steps #3–#14 on a checked source.
func verifySource(src *pkgSource, opts VerifyOptions) (*Result, error) {
	host := opts.Host
	if host == "" {
		host = HostServer
	}

	// #3 manifest + apiVersion
	mraw, err := readSmallJSON(src, "manifest.json", CodeManifestInvalid)
	if err != nil {
		return nil, err
	}
	mobj, _ := mraw.(map[string]any)
	var api int64
	if mobj != nil {
		api, _ = mobj["apiVersion"].(int64)
	}
	if api != 1 && api != 2 {
		return nil, newErr(CodeAPIVersionUnsupported, "apiVersion=%v", mobj["apiVersion"])
	}
	// #4 schema by apiVersion
	var mv violations
	if api == 2 {
		mv = validateManifestV2(mobj)
	} else {
		mv = validateManifestV1(mobj)
	}
	if len(mv) > 0 {
		return nil, newErr(CodeManifestInvalid, "%s", firstViolations(mv))
	}
	manifest, err := normalizeManifest(mobj)
	if err != nil {
		return nil, newErr(CodeManifestInvalid, "normalize: %v", err)
	}
	if !inEnum(manifest.Kind, kindEnum) {
		return nil, newErr(CodeManifestInvalid, "unknown kind %q", manifest.Kind)
	}

	// #5 hashes.json
	hraw, err := readSmallJSON(src, "hashes.json", CodeHashesInvalid)
	if err != nil {
		return nil, err
	}
	if hv := validateHashes(hraw); len(hv) > 0 {
		return nil, newErr(CodeHashesInvalid, "%s", firstViolations(hv))
	}
	hfiles := hraw.(map[string]any)["files"].(map[string]any)
	digests := make(map[string]FileDigest, len(hfiles))
	for name, v := range hfiles {
		ent := v.(map[string]any)
		digests[name] = FileDigest{SHA256: ent["sha256"].(string), Size: ent["size"].(int64)}
	}

	// #6–#10 signature
	status := SignatureUnsigned
	signer := ""
	if _, ok := src.files["signature.json"]; !ok {
		if !opts.DevMode {
			return nil, newErr(CodeSignatureMissing, "signature.json is required outside developer mode")
		}
	} else {
		sraw, err := readSmallJSON(src, "signature.json", CodeSignatureInvalid)
		if err != nil {
			return nil, err
		}
		if sv := validateSignature(sraw); len(sv) > 0 {
			return nil, newErr(CodeSignatureInvalid, "%s", firstViolations(sv))
		}
		sig := sraw.(map[string]any)
		keyID := sig["keyId"].(string)
		pub, perr := base64.StdEncoding.DecodeString(sig["publicKey"].(string))
		rawSig, serr := base64.StdEncoding.DecodeString(sig["signature"].(string))
		if perr != nil || serr != nil || len(pub) != ed25519.PublicKeySize || len(rawSig) != ed25519.SignatureSize || KeyID(pub) != keyID {
			return nil, newErr(CodeSignatureInvalid, "keyId/publicKey mismatch or bad length")
		}
		// #8 revocation wins over everything, developer mode included
		if opts.RevokedKeys[keyID] {
			return nil, newErr(CodeSignatureKeyRevoked, "%s", keyID)
		}
		// #9 trust
		trustedKey, known := opts.TrustedKeys[keyID]
		trusted := known && bytes.Equal(trustedKey, pub)
		if !trusted && !opts.DevMode {
			return nil, newErr(CodeSignatureUntrusted, "%s", keyID)
		}
		// #10 strict Ed25519 (crypto/ed25519 rejects S >= L)
		doc := map[string]any{"hashes": hraw, "keyId": keyID, "manifest": mraw, "signedAt": sig["signedAt"]}
		canon, err := canonicalJSON(doc)
		if err != nil {
			return nil, newErr(CodeSignatureInvalid, "canonicalize: %v", err)
		}
		msg := append([]byte(signingDomain), canon...)
		if !ed25519.Verify(ed25519.PublicKey(pub), msg, rawSig) {
			return nil, newErr(CodeSignatureInvalid, "Ed25519 verification failed")
		}
		if trusted {
			status = SignatureVerified
		} else {
			status = SignatureUntrusted
		}
		signer = keyID
	}

	// #11 file set
	var extra, missing []string
	for _, name := range src.sortedNames() {
		if name == "hashes.json" || name == "signature.json" {
			continue
		}
		if _, ok := digests[name]; !ok {
			extra = append(extra, name)
		}
	}
	for name := range digests {
		if _, ok := src.files[name]; !ok {
			missing = append(missing, name)
		}
	}
	if len(extra) > 0 || len(missing) > 0 {
		sort.Strings(missing)
		return nil, newErr(CodeFileSetMismatch, "extra=%v missing=%v", extra, missing)
	}

	// #12 streaming digests
	names := make([]string, 0, len(digests))
	for n := range digests {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := checkDigest(src.files[name], digests[name]); err != nil {
			return nil, err
		}
	}

	// #13 semantic checks
	if host == "web" || host == "mobile" || !inEnum(host, manifest.Platforms) {
		return nil, newErr(CodePlatformUnsupported, "host %s not in %v", host, manifest.Platforms)
	}
	minVer := ""
	switch host {
	case HostServer:
		minVer = manifest.MinServerVersion
	case HostDesktop:
		minVer = manifest.MinDesktopVersion
	}
	if minVer != "" {
		c, err := compareSemver(opts.HostVersion, minVer)
		if err != nil || c < 0 {
			return nil, newErr(CodeVersionIncompatible, "requires host >= %s (have %q)", minVer, opts.HostVersion)
		}
	}
	var needed string
	switch manifest.Kind {
	case "wasm":
		needed = manifest.Entrypoint
	case "web-extension":
		if manifest.UI != nil {
			needed = manifest.UI.Entry
		}
	case "sidecar":
		p, ok := manifest.Entrypoints[opts.Target]
		if opts.Target == "" || !ok {
			return nil, newErr(CodePlatformUnsupported, "no sidecar entrypoint for %q", opts.Target)
		}
		needed = p
	}
	if _, ok := digests[needed]; !ok {
		return nil, newErr(CodeManifestInvalid, "entry %q is not a packaged file", needed)
	}

	// #14 registry index consistency
	if ie := opts.IndexEntry; ie != nil {
		var mism []string
		rawKind, _ := mobj["kind"].(string)
		if api == 1 && rawKind == "" {
			rawKind = "sidecar"
		}
		rawID, _ := mobj["id"].(string)
		rawVer, _ := mobj["version"].(string)
		if ie.ID != rawID {
			mism = append(mism, "id")
		}
		if ie.Version != rawVer {
			mism = append(mism, "version")
		}
		if int64(ie.APIVersion) != api {
			mism = append(mism, "apiVersion")
		}
		if ie.Kind != rawKind {
			mism = append(mism, "kind")
		}
		if !sameSet(ie.Platforms, manifest.Platforms) {
			mism = append(mism, "platforms")
		}
		if ie.Permissions != nil && !sameSet(ie.Permissions, manifest.Permissions) {
			mism = append(mism, "permissions")
		}
		if signer != "" && ie.KeyID != signer {
			mism = append(mism, "keyId")
		}
		if len(mism) > 0 {
			return nil, newErr(CodeIndexMismatch, "%s", strings.Join(mism, ","))
		}
	}
	return &Result{Manifest: manifest, SignatureStatus: status, KeyID: signer, Files: digests}, nil
}

func checkDigest(e *pkgEntry, want FileDigest) error {
	// Spec §2.3: abort streaming reads if actual bytes exceed either the central
	// directory size or hashes.json's declared size (prevents zip-bomb bypasses).
	limit := want.Size
	if e.size < limit {
		limit = e.size
	}
	if limit < 0 || e.size != want.Size {
		return newErr(CodeHashMismatch, "%s", e.name)
	}
	rc, err := e.open()
	if err != nil {
		return newErr(CodeHashMismatch, "open %s: %v", e.name, err)
	}
	defer rc.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(rc, limit+1))
	if err != nil {
		return newErr(CodeHashMismatch, "read %s: %v", e.name, err)
	}
	if n != want.Size || n != e.size || hex.EncodeToString(h.Sum(nil)) != want.SHA256 {
		return newErr(CodeHashMismatch, "%s", e.name)
	}
	return nil
}

func sameSet(a, b []string) bool {
	sa := map[string]bool{}
	for _, s := range a {
		sa[s] = true
	}
	sb := map[string]bool{}
	for _, s := range b {
		sb[s] = true
	}
	if len(sa) != len(sb) {
		return false
	}
	for s := range sa {
		if !sb[s] {
			return false
		}
	}
	return true
}

// extractSource writes every file of a verified source below dest (which must not
// exist yet), re-hashing payload files while copying so the bytes on disk are exactly
// the verified ones (spec §4.5 #15).
func extractSource(src *pkgSource, digests map[string]FileDigest, dest string) error {
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	absDest, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	for _, name := range src.sortedNames() {
		if !osSafeName(name) {
			return newErr(CodePackageUnsafePath, "entry %q cannot be represented safely on %s", name, runtime.GOOS)
		}
		target := filepath.Join(absDest, filepath.FromSlash(name))
		rel, err := filepath.Rel(absDest, target)
		if err != nil || rel == "." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == ".." || filepath.IsAbs(rel) {
			return newErr(CodePackageUnsafePath, "entry %q escapes the plugin directory", name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := extractOne(src.files[name], digests, target); err != nil {
			return err
		}
	}
	return nil
}

func extractOne(e *pkgEntry, digests map[string]FileDigest, target string) error {
	limit := e.size
	want, hashed := digests[e.name]
	if hashed {
		if want.Size < limit {
			limit = want.Size
		}
	} else if limit > maxJSONBytes {
		return newErr(CodePackageTooLarge, "%s exceeds metadata size limit", e.name)
	}
	if limit < 0 {
		return newErr(CodeHashMismatch, "%s has negative size", e.name)
	}
	rc, err := e.open()
	if err != nil {
		return err
	}
	defer rc.Close()
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(rc, limit+1))
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n != e.size || (hashed && (n != want.Size || hex.EncodeToString(h.Sum(nil)) != want.SHA256)) {
		return newErr(CodeHashMismatch, "%s changed during extraction", e.name)
	}
	return nil
}

// osSafeName rejects names the spec allows but that are dangerous on the current OS
// (NTFS alternate data streams, DOS device names, trailing dots/spaces on Windows).
func osSafeName(name string) bool {
	if runtime.GOOS != "windows" {
		return true
	}
	if strings.ContainsAny(name, `:*?"<>|`) {
		return false
	}
	for _, seg := range strings.Split(name, "/") {
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return false
		}
		base := strings.ToUpper(seg)
		if i := strings.IndexByte(base, '.'); i >= 0 {
			base = base[:i]
		}
		switch base {
		case "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
			"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
			return false
		}
	}
	return true
}

// keyFromString parses a trusted key in either bare standard-Base64 form or
// "sha256:<hex>=<base64>" (fingerprint checked) and returns (keyId, key).
func ParseTrustedKey(s string) (string, ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	wantID := ""
	if strings.HasPrefix(s, "sha256:") {
		i := strings.IndexByte(s, '=')
		if i < 0 {
			return "", nil, fmt.Errorf("trusted key %q: expected sha256:<hex>=<base64>", s)
		}
		wantID, s = s[:i], s[i+1:]
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return "", nil, fmt.Errorf("trusted key: not a base64 32-byte Ed25519 public key")
	}
	pub := ed25519.PublicKey(raw)
	id := KeyID(pub)
	if wantID != "" && wantID != id {
		return "", nil, fmt.Errorf("trusted key: fingerprint %s does not match public key (%s)", wantID, id)
	}
	return id, pub, nil
}
