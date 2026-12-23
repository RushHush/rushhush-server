package pluginhost

import "encoding/json"

// Manifest is the typed, normalized (V2 view, spec §5) form of manifest.json.
type Manifest struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Version           string            `json:"version"`
	APIVersion        int               `json:"apiVersion"`
	Kind              string            `json:"kind"`
	Platforms         []string          `json:"platforms"`
	Description       string            `json:"description,omitempty"`
	License           string            `json:"license,omitempty"`
	Homepage          string            `json:"homepage,omitempty"`
	MinDesktopVersion string            `json:"minDesktopVersion,omitempty"`
	MinServerVersion  string            `json:"minServerVersion,omitempty"`
	Entrypoint        string            `json:"entrypoint,omitempty"`
	Entrypoints       map[string]string `json:"entrypoints,omitempty"`
	UI                *ManifestUI       `json:"ui,omitempty"`
	Permissions       []string          `json:"permissions,omitempty"`
	Capabilities      []string          `json:"capabilities,omitempty"`
	Limits            *ManifestLimits   `json:"limits,omitempty"`
	AutoStart         bool              `json:"autoStart,omitempty"`
}

// ManifestUI is the manifest `ui` object.
type ManifestUI struct {
	Mode  string   `json:"mode"`
	Entry string   `json:"entry,omitempty"`
	Slots []string `json:"slots,omitempty"`
}

// ManifestLimits is the kind=wasm sandbox limit request (clamped by the host).
type ManifestLimits struct {
	MaxMemoryMiB   int   `json:"maxMemoryMiB,omitempty"`
	MaxFuelPerCall int64 `json:"maxFuelPerCall,omitempty"`
}

// HasPermission reports whether the manifest requests perm.
func (m *Manifest) HasPermission(perm string) bool {
	for _, p := range m.Permissions {
		if p == perm {
			return true
		}
	}
	return false
}

// normalizeManifest converts a schema-valid raw manifest into the V2 view.
func normalizeManifest(raw map[string]any) (Manifest, error) {
	src := raw
	if api, _ := raw["apiVersion"].(int64); api == 1 {
		n := map[string]any{
			"id":          raw["id"],
			"name":        raw["name"],
			"version":     raw["version"],
			"apiVersion":  int64(2),
			"kind":        "sidecar",
			"platforms":   []any{"desktop"},
			"entrypoints": raw["entrypoints"],
		}
		for _, k := range []string{"capabilities", "permissions", "autoStart"} {
			if v, ok := raw[k]; ok {
				n[k] = v
			}
		}
		if slots, ok := raw["uiSlots"].([]any); ok && len(slots) > 0 {
			n["ui"] = map[string]any{"mode": "declarative", "slots": slots}
		} else {
			n["ui"] = map[string]any{"mode": "none"}
		}
		src = n
	}
	b, err := json.Marshal(src)
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}
