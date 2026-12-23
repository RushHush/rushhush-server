package pluginhost

import (
	"errors"
	"fmt"
)

// Error codes defined by rushhush-docs specs/plugin-package-and-registry.md §8 and
// specs/error-codes.md ("插件包、签名与插件库错误"). Verification failures are always
// reported as *Error carrying exactly one of these codes.
const (
	CodePackageInvalid        = "PLUGIN_PACKAGE_INVALID"
	CodePackageUnsafePath     = "PLUGIN_PACKAGE_UNSAFE_PATH"
	CodePackageTooLarge       = "PLUGIN_PACKAGE_TOO_LARGE"
	CodeManifestInvalid       = "PLUGIN_MANIFEST_INVALID"
	CodeAPIVersionUnsupported = "PLUGIN_API_VERSION_UNSUPPORTED"
	CodeHashesInvalid         = "PLUGIN_HASHES_INVALID"
	CodeFileSetMismatch       = "PLUGIN_FILE_SET_MISMATCH"
	CodeHashMismatch          = "PLUGIN_HASH_MISMATCH"
	CodeSignatureMissing      = "PLUGIN_SIGNATURE_MISSING"
	CodeSignatureInvalid      = "PLUGIN_SIGNATURE_INVALID"
	CodeSignatureUntrusted    = "PLUGIN_SIGNATURE_UNTRUSTED_KEY"
	CodeSignatureKeyRevoked   = "PLUGIN_SIGNATURE_KEY_REVOKED"
	CodePlatformUnsupported   = "PLUGIN_PLATFORM_UNSUPPORTED"
	CodeVersionIncompatible   = "PLUGIN_VERSION_INCOMPATIBLE"
	CodeIndexMismatch         = "PLUGIN_INDEX_MISMATCH"
	CodeNotFound              = "PLUGIN_NOT_FOUND"
)

// Error is a package verification / lifecycle error with a stable spec error code.
type Error struct {
	Code   string
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return e.Code
	}
	return e.Code + ": " + e.Detail
}

func newErr(code, format string, args ...any) *Error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// CodeOf returns the spec error code carried by err, or "" if err is not an *Error.
func CodeOf(err error) string {
	var pe *Error
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

// Runtime (sandbox) errors. These are host-internal conditions that have no spec
// error code; they are returned wrapped with context.
var (
	// ErrImportDenied: the module imports a function that is unknown or not
	// granted by the manifest permissions (includes any WASI / FS / network import).
	ErrImportDenied = errors.New("pluginhost: wasm import denied")
	// ErrMemoryLimit: the module declares more linear memory than the host allows.
	ErrMemoryLimit = errors.New("pluginhost: wasm memory exceeds host limit")
	// ErrModuleInvalid: the entrypoint is not a loadable wasm module for this ABI.
	ErrModuleInvalid = errors.New("pluginhost: invalid wasm module")
	// ErrCrashed: the plugin trapped, panicked or exceeded its call deadline and was stopped.
	ErrCrashed = errors.New("pluginhost: plugin crashed")
	// ErrClosed: the host has been closed.
	ErrClosed = errors.New("pluginhost: host closed")
)
