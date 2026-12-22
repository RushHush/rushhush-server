package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/rushhush/rushhush-server/internal/protocol"
	"golang.org/x/crypto/argon2"
)

const (
	argonTime    = 1
	argonMemory  = 64 * 1024
	argonThreads = 4
	argonKeyLen  = 32
	argonSaltLen = 16
)

var (
	ErrInvalidToken = errors.New("invalid token")
	ErrExpiredToken = errors.New("token expired")
)

type AccessClaims struct {
	UserID   string        `json:"uid"`
	Username string        `json:"usr"`
	Role     protocol.Role `json:"role"`
	IsGuest  bool          `json:"gst"`
	jwt.RegisteredClaims
}

// HashPassword hashes a plaintext password with Argon2id.
func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPassword compares a plaintext password with an encoded Argon2id hash.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var memory uint32
	var t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &t, &p); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, t, memory, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// NewRefreshToken returns a CSPRNG opaque refresh token and its SHA-256 hex digest.
func NewRefreshToken() (plain string, digest string, err error) {
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", "", err
	}
	plain = "rhr_" + base64.RawURLEncoding.EncodeToString(buf)
	return plain, HashRefreshToken(plain), nil
}

func HashRefreshToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type Manager struct {
	jwtSecret        []byte
	accessTTL        time.Duration
	livekitAPIKey    string
	livekitAPISecret []byte
}

func NewManager(jwtSecret string, accessTTL time.Duration, lkKey, lkSecret string) *Manager {
	return &Manager{
		jwtSecret:        []byte(jwtSecret),
		accessTTL:        accessTTL,
		livekitAPIKey:    lkKey,
		livekitAPISecret: []byte(lkSecret),
	}
}

func (m *Manager) AccessTTL() time.Duration {
	return m.accessTTL
}

// SignAccessToken creates a short-lived HS256 JWT access token.
func (m *Manager) SignAccessToken(u protocol.User) (string, error) {
	now := time.Now()
	claims := AccessClaims{
		UserID:   u.ID,
		Username: u.Username,
		Role:     u.Role,
		IsGuest:  u.IsGuest,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   u.ID,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(m.accessTTL)),
			Issuer:    "rushhush",
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(m.jwtSecret)
}

// ParseAccessToken verifies an HS256 access token.
func (m *Manager) ParseAccessToken(raw string) (*AccessClaims, error) {
	tok, err := jwt.ParseWithClaims(raw, &AccessClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, ErrInvalidToken
		}
		return m.jwtSecret, nil
	})
	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return nil, ErrExpiredToken
		}
		return nil, ErrInvalidToken
	}
	claims, ok := tok.Claims.(*AccessClaims)
	if !ok || !tok.Valid {
		return nil, ErrInvalidToken
	}
	return claims, nil
}

// SignLiveKitToken issues a LiveKit-compatible room join JWT using the instance API key/secret.
func (m *Manager) SignLiveKitToken(userID, displayName, roomName string, ttl time.Duration) (string, time.Time, error) {
	now := time.Now()
	exp := now.Add(ttl)
	canPublish := true
	canSubscribe := true
	claims := jwt.MapClaims{
		"iss":  m.livekitAPIKey,
		"sub":  userID,
		"name": displayName,
		"nbf":  now.Add(-10 * time.Second).Unix(),
		"exp":  exp.Unix(),
		"video": map[string]any{
			"roomJoin":     true,
			"room":         roomName,
			"canPublish":   canPublish,
			"canSubscribe": canSubscribe,
		},
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(m.livekitAPISecret)
	return signed, exp, err
}

func IsAdmin(role protocol.Role) bool {
	return role == protocol.RoleOwner || role == protocol.RoleAdmin
}

func IsModerator(role protocol.Role) bool {
	return role == protocol.RoleOwner || role == protocol.RoleAdmin || role == protocol.RoleModerator
}
