package id

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"strings"
	"time"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// New returns a sortable, URL-safe prefixed ID such as "u_01J...".
func New(prefix string) string {
	var raw [16]byte
	ms := uint64(time.Now().UnixMilli())
	binary.BigEndian.PutUint64(raw[0:8], ms)
	_, _ = rand.Read(raw[8:16])
	return prefix + "_" + strings.ToLower(b32.EncodeToString(raw[2:16]))
}

// RandomHex returns n random bytes encoded as lowercase base32 (trimmed to length chars).
func RandomToken(length int) string {
	buf := make([]byte, length)
	_, _ = rand.Read(buf)
	out := strings.ToLower(b32.EncodeToString(buf))
	if len(out) > length {
		return out[:length]
	}
	return out
}

// ServerID returns a 12-char random server prefix for EasyTier room isolation.
func ServerID() string {
	return "s" + RandomToken(11)
}

// InviteCode returns a human-friendly invite code like "RH-8K2M-9P".
func InviteCode() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	var b [6]byte
	_, _ = rand.Read(b[:])
	chars := make([]byte, 6)
	for i := range b {
		chars[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return "RH-" + string(chars[0:4]) + "-" + string(chars[4:6])
}
