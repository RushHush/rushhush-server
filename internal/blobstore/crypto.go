package blobstore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const EncPrefix = "enc:v1:"

func DeriveKey(masterSecret string) []byte {
	sum := sha256.Sum256([]byte(masterSecret))
	return sum[:]
}

func IsEncrypted(value string) bool {
	return strings.HasPrefix(value, EncPrefix)
}

func EncryptSecret(plain, masterSecret string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if IsEncrypted(plain) {
		return plain, nil
	}
	if masterSecret == "" {
		return "", errors.New("master secret is required for encryption")
	}
	block, err := aes.NewCipher(DeriveKey(masterSecret))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return EncPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func DecryptSecret(stored, masterSecret string) (string, error) {
	if stored == "" {
		return "", nil
	}
	// Transparently support legacy plaintext values.
	if !IsEncrypted(stored) {
		return stored, nil
	}
	if masterSecret == "" {
		return "", errors.New("master secret is required for decryption")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, EncPrefix))
	if err != nil {
		return "", fmt.Errorf("decode encrypted secret: %w", err)
	}
	block, err := aes.NewCipher(DeriveKey(masterSecret))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize {
		return "", errors.New("encrypted secret payload too short")
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("decrypt secret: %w", err)
	}
	return string(plain), nil
}

func MaskSecret(plain string) string {
	if plain == "" {
		return ""
	}
	if len(plain) <= 4 {
		return "****"
	}
	return "****" + plain[len(plain)-4:]
}

func EncryptSettings(s StorageSettings, masterSecret string) (StorageSettings, error) {
	out := CloneSettings(s)
	var err error
	out.AliyunOSS.AccessKeySecret, err = EncryptSecret(out.AliyunOSS.AccessKeySecret, masterSecret)
	if err != nil {
		return out, fmt.Errorf("encrypt aliyun_oss secret: %w", err)
	}
	out.S3.SecretAccessKey, err = EncryptSecret(out.S3.SecretAccessKey, masterSecret)
	if err != nil {
		return out, fmt.Errorf("encrypt s3 secret: %w", err)
	}
	return out, nil
}

func DecryptSettings(s StorageSettings, masterSecret string) (StorageSettings, error) {
	out := CloneSettings(s)
	var err error
	out.AliyunOSS.AccessKeySecret, err = DecryptSecret(out.AliyunOSS.AccessKeySecret, masterSecret)
	if err != nil {
		return out, fmt.Errorf("decrypt aliyun_oss secret: %w", err)
	}
	out.S3.SecretAccessKey, err = DecryptSecret(out.S3.SecretAccessKey, masterSecret)
	if err != nil {
		return out, fmt.Errorf("decrypt s3 secret: %w", err)
	}
	return out, nil
}
