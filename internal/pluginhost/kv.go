package pluginhost

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// storage.kv quotas (per plugin).
const (
	kvMaxKeyBytes   = 256
	kvMaxValueBytes = 64 << 10
	kvMaxKeys       = 1024
	kvMaxTotalBytes = 1 << 20
)

var errKVQuota = errors.New("kv quota exceeded")

// kvStore is a small per-plugin persistent key/value store backing storage.kv.
type kvStore struct {
	mu    sync.Mutex
	path  string
	data  map[string][]byte
	total int
	dirty bool
}

func openKV(path string) (*kvStore, error) {
	kv := &kvStore{path: path, data: map[string][]byte{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return kv, nil
	}
	if err != nil {
		return nil, err
	}
	var m map[string][]byte
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	for k, v := range m {
		kv.data[k] = v
		kv.total += len(k) + len(v)
	}
	return kv, nil
}

func (kv *kvStore) get(k string) ([]byte, bool) {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	v, ok := kv.data[k]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), v...), true
}

func (kv *kvStore) set(k string, v []byte) error {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	if len(k) == 0 || len(k) > kvMaxKeyBytes || len(v) > kvMaxValueBytes {
		return errKVQuota
	}
	old, exists := kv.data[k]
	total := kv.total + len(k) + len(v)
	if exists {
		total -= len(k) + len(old)
	} else if len(kv.data) >= kvMaxKeys {
		return errKVQuota
	}
	if total > kvMaxTotalBytes {
		return errKVQuota
	}
	kv.data[k] = append([]byte(nil), v...)
	kv.total = total
	kv.dirty = true
	return nil
}

func (kv *kvStore) delete(k string) bool {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	old, ok := kv.data[k]
	if !ok {
		return false
	}
	delete(kv.data, k)
	kv.total -= len(k) + len(old)
	kv.dirty = true
	return true
}

func (kv *kvStore) keys() []string {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	out := make([]string, 0, len(kv.data))
	for k := range kv.data {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// flush atomically persists the store if it changed.
func (kv *kvStore) flush() error {
	kv.mu.Lock()
	defer kv.mu.Unlock()
	if !kv.dirty {
		return nil
	}
	raw, err := json.Marshal(kv.data)
	if err != nil {
		return err
	}
	tmp := kv.path + ".tmp"
	if err := os.MkdirAll(filepath.Dir(kv.path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, kv.path); err != nil {
		return err
	}
	kv.dirty = false
	return nil
}
