package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/rushhush/rushhush-server/internal/api"
	"github.com/rushhush/rushhush-server/internal/auth"
	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/mesh"
	"github.com/rushhush/rushhush-server/internal/protocol"
	"github.com/rushhush/rushhush-server/internal/store"
	"github.com/rushhush/rushhush-server/internal/ws"
)

const (
	rpTestKeyID  = "sha256:b8fb78af3ff9f41a5e9cf6c4ade3f2ea4bb5ec7e1d8df3cd59571c6781a13227"
	rpTestSHA256 = "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f"
)

func doRawJSON(t *testing.T, method, url, token, rawBody string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(rawBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	_, _ = out.ReadFrom(resp.Body)
	return resp, out.Bytes()
}

func assertAPIError(t *testing.T, resp *http.Response, raw []byte, wantStatus int, wantCode string, wantDetails map[string]any) {
	t.Helper()
	if resp.StatusCode != wantStatus {
		t.Fatalf("status = %d, want %d; body = %s", resp.StatusCode, wantStatus, raw)
	}
	var ae protocol.APIError
	if err := json.Unmarshal(raw, &ae); err != nil {
		t.Fatalf("unmarshal error body %s: %v", raw, err)
	}
	if ae.Code != wantCode {
		t.Fatalf("error code = %q, want %q; body = %s", ae.Code, wantCode, raw)
	}
	for k, want := range wantDetails {
		got, ok := ae.Details[k]
		if !ok {
			t.Fatalf("missing details[%q] in %s", k, raw)
		}
		// JSON numbers unmarshal into float64 in map[string]any.
		switch w := want.(type) {
		case int:
			if g, ok := got.(float64); !ok || int(g) != w {
				t.Fatalf("details[%q] = %#v, want %d; body = %s", k, got, w, raw)
			}
		default:
			if got != want {
				t.Fatalf("details[%q] = %#v, want %#v; body = %s", k, got, want, raw)
			}
		}
	}
}

func TestRoomPluginsCRUDAndSemantics(t *testing.T) {
	ts, st, _ := setupTestServer(t)
	admin := loginAs(t, ts.URL, st, "rp_admin", protocol.RoleAdmin)
	member := loginAs(t, ts.URL, st, "rp_member", protocol.RoleMember)

	// 1. Existing/default channels emit roomPlugins: [] (never null, never omitted).
	resp, raw := doJSON(t, "GET", ts.URL+"/api/v1/channels", member, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /channels: %d %s", resp.StatusCode, raw)
	}
	var listRaw struct {
		Channels []map[string]any `json:"channels"`
	}
	if err := json.Unmarshal(raw, &listRaw); err != nil {
		t.Fatal(err)
	}
	if len(listRaw.Channels) == 0 {
		t.Fatal("expected seeded channels")
	}
	for _, ch := range listRaw.Channels {
		rp, ok := ch["roomPlugins"].([]any)
		if !ok || len(rp) != 0 {
			t.Fatalf("channel %v: expected roomPlugins:[], got %#v", ch["id"], ch["roomPlugins"])
		}
	}

	// 2. Non-admin & unauthenticated requests are rejected with 403 / 401.
	validFull := `[
		{
			"id": "community.soundboard",
			"kind": "web-extension",
			"version": "0.1.0",
			"permissions": ["voice.state", "channel.read", "storage.kv", "ui.slots"],
			"keyId": "` + rpTestKeyID + `",
			"note": "Channel soundboard (approved by admins)"
		},
		{
			"id": "community.whiteboard",
			"kind": "web-extension",
			"version": "1.2.0-beta.1",
			"permissions": ["channel.read", "message.read", "message.send", "net.http"],
			"downloadUrl": "/plugins/community.whiteboard-1.2.0-beta.1.rhplugin",
			"sha256": "` + rpTestSHA256 + `",
			"size": 123456,
			"keyId": "` + rpTestKeyID + `"
		},
		{
			"id": "community.scoreboard",
			"kind": "web-extension",
			"version": "2.0.0",
			"downloadUrl": "https://plugins.example.com/community.scoreboard-2.0.0.rhplugin",
			"sha256": "` + rpTestSHA256 + `",
			"size": 2048
		},
		{
			"id": "community.lan-tool",
			"kind": "web-extension",
			"version": "1.0.0+build.5",
			"permissions": [],
			"downloadUrl": "http://192.168.1.20:8080/plugins/lan-tool.rhplugin",
			"sha256": "` + rpTestSHA256 + `",
			"size": 512,
			"note": "` + strings.Repeat("中", 200) + `"
		}
	]`
	resp, _ = doRawJSON(t, "POST", ts.URL+"/api/v1/channels", member, `{"name":"Denied","kind":"voice","roomPlugins":`+validFull+`}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member POST /channels: expected 403, got %d", resp.StatusCode)
	}
	resp, _ = doRawJSON(t, "POST", ts.URL+"/api/v1/channels", "", `{"name":"Anon","kind":"voice","roomPlugins":[]}`)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anon POST /channels: expected 401, got %d", resp.StatusCode)
	}

	// 3. POST /channels with valid full roomPlugins preserves order and fields (including empty permissions vs omitted).
	resp, raw = doRawJSON(t, "POST", ts.URL+"/api/v1/channels", admin, `{"name":"Plugin Room","kind":"voice","roomPlugins":`+validFull+`}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /channels valid full: %d %s", resp.StatusCode, raw)
	}
	var created protocol.Channel
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if len(created.RoomPlugins) != 4 {
		t.Fatalf("expected 4 roomPlugins, got %#v", created.RoomPlugins)
	}
	if created.RoomPlugins[0].ID != "community.soundboard" ||
		created.RoomPlugins[1].ID != "community.whiteboard" ||
		created.RoomPlugins[2].ID != "community.scoreboard" ||
		created.RoomPlugins[3].ID != "community.lan-tool" {
		t.Fatalf("order not preserved: %#v", created.RoomPlugins)
	}
	// Check raw JSON distinction: scoreboard omitted permissions, lan-tool explicitly declared [].
	var createdRaw map[string]any
	_ = json.Unmarshal(raw, &createdRaw)
	rawPlugins := createdRaw["roomPlugins"].([]any)
	scoreboardMap := rawPlugins[2].(map[string]any)
	if _, exists := scoreboardMap["permissions"]; exists {
		t.Fatalf("omitted permissions should not appear in JSON: %v", scoreboardMap)
	}
	lanToolMap := rawPlugins[3].(map[string]any)
	if perms, ok := lanToolMap["permissions"].([]any); !ok || len(perms) != 0 {
		t.Fatalf("explicit empty permissions should serialize as []: %v", lanToolMap)
	}

	// 4. PATCH omitting roomPlugins keeps existing plugins intact.
	resp, raw = doRawJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+created.ID, admin, `{"name":"Plugin Room Renamed"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH omit roomPlugins: %d %s", resp.StatusCode, raw)
	}
	var patched protocol.Channel
	_ = json.Unmarshal(raw, &patched)
	if patched.Name != "Plugin Room Renamed" || len(patched.RoomPlugins) != 4 {
		t.Fatalf("PATCH omitting roomPlugins altered list: %#v", patched)
	}

	// 5. Rejected PATCH leaves stored roomPlugins completely untouched.
	resp, raw = doRawJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+created.ID, admin,
		`{"name":"Should Not Persist","roomPlugins":[{"id":"evil.sidecar","kind":"sidecar","version":"0.1.0"}]}`)
	assertAPIError(t, resp, raw, http.StatusBadRequest, api.ErrCodePluginRoomKindForbidden, map[string]any{"index": 0, "kind": "sidecar"})
	chRec, err := st.GetChannel(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if chRec.Name != "Plugin Room Renamed" || len(chRec.RoomPlugins) != 4 {
		t.Fatalf("rejected PATCH mutated channel: %#v", chRec)
	}

	// 6. PATCH with new roomPlugins replaces the whole list in order.
	resp, raw = doRawJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+created.ID, admin,
		`{"roomPlugins":[{"id":"community.minimal","kind":"web-extension","version":"0.1.0"}]}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH replace roomPlugins: %d %s", resp.StatusCode, raw)
	}
	_ = json.Unmarshal(raw, &patched)
	if len(patched.RoomPlugins) != 1 || patched.RoomPlugins[0].ID != "community.minimal" {
		t.Fatalf("PATCH did not replace roomPlugins: %#v", patched.RoomPlugins)
	}

	// 7. PATCH with roomPlugins: [] clears the list.
	resp, raw = doRawJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+created.ID, admin, `{"roomPlugins":[]}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH clear roomPlugins: %d %s", resp.StatusCode, raw)
	}
	if !strings.Contains(string(raw), `"roomPlugins":[]`) {
		t.Fatalf("cleared channel should emit roomPlugins:[], got %s", raw)
	}

	// 8. Category channel: omitted or [] allowed, non-empty rejected.
	resp, raw = doRawJSON(t, "POST", ts.URL+"/api/v1/channels", admin, `{"name":"Cat Empty","kind":"category","roomPlugins":[]}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("category with [] failed: %d %s", resp.StatusCode, raw)
	}
	var catCh protocol.Channel
	_ = json.Unmarshal(raw, &catCh)

	resp, raw = doRawJSON(t, "POST", ts.URL+"/api/v1/channels", admin,
		`{"name":"Cat Bad","kind":"category","roomPlugins":[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0"}]}`)
	assertAPIError(t, resp, raw, http.StatusBadRequest, api.ErrCodePluginRoomPluginsInvalid, map[string]any{"field": "roomPlugins"})

	resp, raw = doRawJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+catCh.ID, admin,
		`{"roomPlugins":[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0"}]}`)
	assertAPIError(t, resp, raw, http.StatusBadRequest, api.ErrCodePluginRoomPluginsInvalid, map[string]any{"field": "roomPlugins"})

	// Category + sidecar still prioritizes PLUGIN_ROOM_KIND_FORBIDDEN (rule 1 > rule 4).
	resp, raw = doRawJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+catCh.ID, admin,
		`{"roomPlugins":[{"id":"evil","kind":"sidecar","version":"0.1.0"}]}`)
	assertAPIError(t, resp, raw, http.StatusBadRequest, api.ErrCodePluginRoomKindForbidden, map[string]any{"index": 0, "kind": "sidecar"})

	// 9. Audit logs record before/after id@version lists for channel.created and channel.updated.
	resp, raw = doJSON(t, "GET", ts.URL+"/api/v1/admin/audit-logs?limit=20", admin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET audit logs: %d %s", resp.StatusCode, raw)
	}
	var auditResp struct {
		Logs []protocol.AuditLog `json:"logs"`
	}
	if err := json.Unmarshal(raw, &auditResp); err != nil {
		t.Fatal(err)
	}
	sawCreatedPlugins := false
	sawUpdatedReplace := false
	sawUpdatedClear := false
	for _, l := range auditResp.Logs {
		if l.TargetID != created.ID {
			continue
		}
		rpMeta, ok := l.Meta["roomPlugins"].(map[string]any)
		if !ok {
			continue
		}
		rawMeta, _ := json.Marshal(rpMeta)
		s := string(rawMeta)
		if l.Action == "channel.created" && strings.Contains(s, "community.soundboard@0.1.0") {
			sawCreatedPlugins = true
		}
		if l.Action == "channel.updated" && strings.Contains(s, `"after":["community.minimal@0.1.0"]`) && strings.Contains(s, "community.soundboard@0.1.0") {
			sawUpdatedReplace = true
		}
		if l.Action == "channel.updated" && strings.Contains(s, `"before":["community.minimal@0.1.0"]`) && strings.Contains(s, `"after":[]`) {
			sawUpdatedClear = true
		}
	}
	if !sawCreatedPlugins || !sawUpdatedReplace || !sawUpdatedClear {
		t.Fatalf("missing expected roomPlugins audit log entries (created=%v replace=%v clear=%v): %s",
			sawCreatedPlugins, sawUpdatedReplace, sawUpdatedClear, raw)
	}
}

// TestRoomPluginsFixturesAndNegativeCases tests every single negative fixture
// from rushhush-docs/specs/fixtures/plugin-v2/room-plugins/ plus additional
// security edge cases (SSRF/link-local/public-HTTP URLs, duplicate JSON keys,
// non-integer sizes, null values, rule 1 precedence).
func TestRoomPluginsFixturesAndNegativeCases(t *testing.T) {
	ts, st, _ := setupTestServer(t)
	admin := loginAs(t, ts.URL, st, "rp_neg_admin", protocol.RoleAdmin)

	nineEntries := `[` + strings.Join([]string{
		`{"id":"community.p0","kind":"web-extension","version":"0.1.0"}`,
		`{"id":"community.p1","kind":"web-extension","version":"0.1.0"}`,
		`{"id":"community.p2","kind":"web-extension","version":"0.1.0"}`,
		`{"id":"community.p3","kind":"web-extension","version":"0.1.0"}`,
		`{"id":"community.p4","kind":"web-extension","version":"0.1.0"}`,
		`{"id":"community.p5","kind":"web-extension","version":"0.1.0"}`,
		`{"id":"community.p6","kind":"web-extension","version":"0.1.0"}`,
		`{"id":"community.p7","kind":"web-extension","version":"0.1.0"}`,
		`{"id":"community.p8","kind":"web-extension","version":"0.1.0"}`,
	}, ",") + `]`

	cases := []struct {
		name        string
		roomPlugins string
		wantCode    string
		wantDetails map[string]any
	}{
		// --- PLUGIN_ROOM_KIND_FORBIDDEN (Rule 1) ---
		{
			name:        "kind-sidecar",
			roomPlugins: `[{"id":"community.soundboard","kind":"sidecar","version":"0.1.0"}]`,
			wantCode:    api.ErrCodePluginRoomKindForbidden,
			wantDetails: map[string]any{"index": 0, "kind": "sidecar"},
		},
		{
			name:        "kind-wasm",
			roomPlugins: `[{"id":"community.soundboard","kind":"wasm","version":"0.1.0"}]`,
			wantCode:    api.ErrCodePluginRoomKindForbidden,
			wantDetails: map[string]any{"index": 0, "kind": "wasm"},
		},
		{
			name:        "kind-audio-dsp",
			roomPlugins: `[{"id":"community.soundboard","kind":"audio-dsp","version":"0.1.0"}]`,
			wantCode:    api.ErrCodePluginRoomKindForbidden,
			wantDetails: map[string]any{"index": 0, "kind": "audio-dsp"},
		},
		{
			name:        "missing-kind",
			roomPlugins: `[{"id":"community.soundboard","version":"0.1.0"}]`,
			wantCode:    api.ErrCodePluginRoomKindForbidden,
			wantDetails: map[string]any{"index": 0, "field": "kind"},
		},
		{
			name:        "empty-kind",
			roomPlugins: `[{"id":"community.soundboard","kind":"","version":"0.1.0"}]`,
			wantCode:    api.ErrCodePluginRoomKindForbidden,
			wantDetails: map[string]any{"index": 0, "field": "kind"},
		},
		{
			name:        "non-string-kind",
			roomPlugins: `[{"id":"community.soundboard","kind":123,"version":"0.1.0"}]`,
			wantCode:    api.ErrCodePluginRoomKindForbidden,
			wantDetails: map[string]any{"index": 0, "field": "kind"},
		},
		{
			name:        "executable-field-entrypoint",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","entrypoint":"plugin.wasm"}]`,
			wantCode:    api.ErrCodePluginRoomKindForbidden,
			wantDetails: map[string]any{"index": 0, "field": "entrypoint"},
		},
		{
			name:        "sidecar-entrypoints-field",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","entrypoints":{"windows-x86_64":"evil.exe"}}]`,
			wantCode:    api.ErrCodePluginRoomKindForbidden,
			wantDetails: map[string]any{"index": 0, "field": "entrypoints"},
		},
		{
			name:        "sidecar-targets-field",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","targets":["linux-x86_64"]}]`,
			wantCode:    api.ErrCodePluginRoomKindForbidden,
			wantDetails: map[string]any{"index": 0, "field": "targets"},
		},
		{
			name:        "duplicate-kind-json-key-smuggling-first-sidecar",
			roomPlugins: `[{"id":"community.soundboard","kind":"sidecar","kind":"web-extension","version":"0.1.0"}]`,
			wantCode:    api.ErrCodePluginRoomKindForbidden,
			wantDetails: map[string]any{"index": 0, "kind": "sidecar"},
		},
		{
			name:        "duplicate-kind-json-key-smuggling-second-sidecar",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","kind":"sidecar","version":"0.1.0"}]`,
			wantCode:    api.ErrCodePluginRoomKindForbidden,
			wantDetails: map[string]any{"index": 0, "field": "kind"},
		},
		{
			name:        "duplicate-id-before-forbidden-kind-still-hits-rule1",
			roomPlugins: `[{"id":"a","id":"b","kind":"sidecar","version":"0.1.0"}]`,
			wantCode:    api.ErrCodePluginRoomKindForbidden,
			wantDetails: map[string]any{"index": 0, "kind": "sidecar"},
		},
		{
			name:        "duplicate-id-json-key",
			roomPlugins: `[{"id":"a","id":"b","kind":"web-extension","version":"0.1.0"}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "id"},
		},
		{
			name:        "rule1-beats-rule2-on-later-entry",
			roomPlugins: `[{"id":"BAD_UPPER","kind":"web-extension","version":"^1.0"},{"id":"evil","kind":"wasm","version":"0.1.0"}]`,
			wantCode:    api.ErrCodePluginRoomKindForbidden,
			wantDetails: map[string]any{"index": 1, "kind": "wasm"},
		},

		// --- PLUGIN_ROOM_PLUGINS_INVALID (Rules 2-3 & URL hardening) ---
		{
			name:        "not-an-array",
			roomPlugins: `{"id":"community.soundboard","kind":"web-extension","version":"0.1.0"}`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"field": "roomPlugins"},
		},
		{
			name:        "null-room-plugins",
			roomPlugins: `null`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"field": "roomPlugins"},
		},
		{
			name:        "non-object-entry",
			roomPlugins: `["community.soundboard"]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "roomPlugins"},
		},
		{
			name:        "too-many-entries",
			roomPlugins: nineEntries,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"field": "roomPlugins"},
		},
		{
			name:        "sem-duplicate-id",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0"},{"id":"community.soundboard","kind":"web-extension","version":"0.2.0"}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 1, "field": "id"},
		},
		{
			name:        "missing-id",
			roomPlugins: `[{"kind":"web-extension","version":"0.1.0"}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "id"},
		},
		{
			name:        "double-dot-id",
			roomPlugins: `[{"id":"community..soundboard","kind":"web-extension","version":"0.1.0"}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "id"},
		},
		{
			name:        "uppercase-id",
			roomPlugins: `[{"id":"Community.Soundboard","kind":"web-extension","version":"0.1.0"}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "id"},
		},
		{
			name:        "missing-version",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension"}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "version"},
		},
		{
			name:        "version-range",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"^0.1.0"}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "version"},
		},
		{
			name:        "duplicate-permission",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","permissions":["net.http","net.http"]}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "permissions"},
		},
		{
			name:        "ipc-control-permission",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","permissions":["ipc.control"]}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "permissions"},
		},
		{
			name:        "net-local-loopback-permission",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","permissions":["net.local_loopback"]}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "permissions"},
		},
		{
			name:        "unknown-permission",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","permissions":["fs.write"]}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "permissions"},
		},
		{
			name:        "null-permissions",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","permissions":null}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "permissions"},
		},
		{
			name:        "bad-keyid",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","keyId":"ed25519:abc"}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "keyId"},
		},
		{
			name:        "download-without-sha256",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"https://plugins.example.com/a.rhplugin","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "sha256"},
		},
		{
			name:        "download-without-size",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"https://plugins.example.com/a.rhplugin","sha256":"` + rpTestSHA256 + `"}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "size"},
		},
		{
			name:        "uppercase-sha256",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"/a.rhplugin","sha256":"` + strings.ToUpper(rpTestSHA256) + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "sha256"},
		},
		{
			name:        "zero-size",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"/a.rhplugin","sha256":"` + rpTestSHA256 + `","size":0}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "size"},
		},
		{
			name:        "float-size",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"/a.rhplugin","sha256":"` + rpTestSHA256 + `","size":10.5}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "size"},
		},
		{
			name:        "oversized-package",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"/a.rhplugin","sha256":"` + rpTestSHA256 + `","size":134217729}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "size"},
		},
		{
			name:        "note-too-long",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","note":"` + strings.Repeat("x", 201) + `"}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "note"},
		},
		{
			name:        "backslash-download",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"/plugins\\a.rhplugin","sha256":"` + rpTestSHA256 + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "downloadUrl"},
		},
		{
			name:        "file-scheme-download",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"file:///tmp/a.rhplugin","sha256":"` + rpTestSHA256 + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "downloadUrl"},
		},
		{
			name:        "fragment-download",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"/plugins/a.rhplugin#frag","sha256":"` + rpTestSHA256 + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "downloadUrl"},
		},
		{
			name:        "javascript-download",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"javascript:alert(1)","sha256":"` + rpTestSHA256 + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "downloadUrl"},
		},
		{
			name:        "protocol-relative-download",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"//evil.example.com/a.rhplugin","sha256":"` + rpTestSHA256 + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "downloadUrl"},
		},
		{
			name:        "userinfo-download",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"https://user:pass@plugins.example.com/a.rhplugin","sha256":"` + rpTestSHA256 + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "downloadUrl"},
		},
		{
			name:        "public-http-download",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"http://plugins.example.com/a.rhplugin","sha256":"` + rpTestSHA256 + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "downloadUrl"},
		},
		{
			name:        "link-local-metadata-download",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"https://169.254.169.254/a.rhplugin","sha256":"` + rpTestSHA256 + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "downloadUrl"},
		},
		{
			name:        "ipv6-link-local-download",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"https://[fe80::1]/a.rhplugin","sha256":"` + rpTestSHA256 + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "downloadUrl"},
		},
		{
			name:        "ipv4-mapped-link-local-download",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"https://[::ffff:169.254.169.254]/a.rhplugin","sha256":"` + rpTestSHA256 + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "downloadUrl"},
		},
		{
			name:        "decimal-ip-download",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"https://2852039166/a.rhplugin","sha256":"` + rpTestSHA256 + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "downloadUrl"},
		},
		{
			name:        "port-out-of-range-download",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"https://plugins.example.com:65536/a.rhplugin","sha256":"` + rpTestSHA256 + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "downloadUrl"},
		},
		{
			name:        "port-zero-download",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"https://plugins.example.com:0/a.rhplugin","sha256":"` + rpTestSHA256 + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "downloadUrl"},
		},
		{
			name:        "c1-control-char-download",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"/plugins/a\u0090.rhplugin","sha256":"` + rpTestSHA256 + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "downloadUrl"},
		},
		{
			name:        "leading-space-download",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":" https://plugins.example.com/a.rhplugin","sha256":"` + rpTestSHA256 + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "downloadUrl"},
		},
		{
			name:        "control-char-download",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","downloadUrl":"/plugins/a\u0007.rhplugin","sha256":"` + rpTestSHA256 + `","size":10}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "downloadUrl"},
		},
		{
			name:        "unknown-additional-property",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","unknownField":"x"}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "unknownField"},
		},
		{
			name:        "null-optional-note",
			roomPlugins: `[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","note":null}]`,
			wantCode:    api.ErrCodePluginRoomPluginsInvalid,
			wantDetails: map[string]any{"index": 0, "field": "note"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"name":"Test ` + tc.name + `","kind":"voice","roomPlugins":` + tc.roomPlugins + `}`
			resp, raw := doRawJSON(t, "POST", ts.URL+"/api/v1/channels", admin, body)
			assertAPIError(t, resp, raw, http.StatusBadRequest, tc.wantCode, tc.wantDetails)
		})
	}
}

func TestRoomPluginsWebSocketBroadcasts(t *testing.T) {
	ts, st, _ := setupTestServer(t)
	admin := loginAs(t, ts.URL, st, "rp_ws_admin", protocol.RoleAdmin)
	member := loginAs(t, ts.URL, st, "rp_ws_member", protocol.RoleMember)

	// Pre-create a channel with a roomPlugin so we can verify session.snapshot includes it.
	resp, raw := doRawJSON(t, "POST", ts.URL+"/api/v1/channels", admin, `{
		"name": "Preexisting Plugin Room",
		"kind": "text",
		"roomPlugins": [
			{
				"id": "community.soundboard",
				"kind": "web-extension",
				"version": "0.1.0",
				"permissions": ["voice.state", "ui.slots"],
				"keyId": "`+rpTestKeyID+`",
				"note": "Initial plugin"
			}
		]
	}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create initial channel: %d %s", resp.StatusCode, raw)
	}
	var preCh protocol.Channel
	_ = json.Unmarshal(raw, &preCh)

	// Connect via WS and read session.snapshot manually to inspect channels[].roomPlugins.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "")

	hello, _ := json.Marshal(map[string]any{
		"id":   "h-rp",
		"type": "auth.hello",
		"payload": map[string]any{
			"accessToken":         member,
			"platform":            "desktop",
			"supportsEasyTierP2p": true,
		},
	})
	if err := conn.Write(ctx, websocket.MessageText, hello); err != nil {
		t.Fatal(err)
	}

	snapEnv := waitForWSEvent(t, conn, "session.snapshot")
	var snap struct {
		Channels []protocol.Channel `json:"channels"`
	}
	if err := json.Unmarshal(snapEnv.Payload, &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	foundPre := false
	for _, ch := range snap.Channels {
		if ch.ID == preCh.ID {
			foundPre = true
			if len(ch.RoomPlugins) != 1 || ch.RoomPlugins[0].ID != "community.soundboard" || ch.RoomPlugins[0].Version != "0.1.0" {
				t.Fatalf("session.snapshot missing roomPlugins: %#v", ch.RoomPlugins)
			}
		}
	}
	if !foundPre {
		t.Fatalf("session.snapshot missing preexisting channel %s", preCh.ID)
	}

	// 1. POST /channels broadcasts channel.created with full roomPlugins.
	resp, raw = doRawJSON(t, "POST", ts.URL+"/api/v1/channels", admin, `{
		"name": "Live Plugin Room",
		"kind": "voice",
		"roomPlugins": [
			{"id":"community.whiteboard","kind":"web-extension","version":"1.2.0-beta.1","downloadUrl":"/plugins/wb.rhplugin","sha256":"`+rpTestSHA256+`","size":4096}
		]
	}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST live channel: %d %s", resp.StatusCode, raw)
	}
	var liveCh protocol.Channel
	_ = json.Unmarshal(raw, &liveCh)

	createdEv := waitForWSEvent(t, conn, "channel.created")
	var createdPayload struct {
		Channel protocol.Channel `json:"channel"`
	}
	if err := json.Unmarshal(createdEv.Payload, &createdPayload); err != nil {
		t.Fatal(err)
	}
	if createdPayload.Channel.ID != liveCh.ID || len(createdPayload.Channel.RoomPlugins) != 1 || createdPayload.Channel.RoomPlugins[0].DownloadURL != "/plugins/wb.rhplugin" {
		t.Fatalf("channel.created payload missing roomPlugins: %s", createdEv.Payload)
	}

	// 2. PATCH /channels/{id} broadcasts channel.updated with replaced roomPlugins.
	resp, raw = doRawJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+liveCh.ID, admin, `{
		"roomPlugins": [
			{"id":"community.scoreboard","kind":"web-extension","version":"2.0.0"},
			{"id":"community.soundboard","kind":"web-extension","version":"0.1.0"}
		]
	}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH replace: %d %s", resp.StatusCode, raw)
	}
	updatedEv := waitForWSEvent(t, conn, "channel.updated")
	var updatedPayload struct {
		Channel protocol.Channel `json:"channel"`
	}
	if err := json.Unmarshal(updatedEv.Payload, &updatedPayload); err != nil {
		t.Fatal(err)
	}
	if len(updatedPayload.Channel.RoomPlugins) != 2 ||
		updatedPayload.Channel.RoomPlugins[0].ID != "community.scoreboard" ||
		updatedPayload.Channel.RoomPlugins[1].ID != "community.soundboard" {
		t.Fatalf("channel.updated payload mismatch: %s", updatedEv.Payload)
	}

	// 3. PATCH /channels/{id} clearing roomPlugins broadcasts channel.updated with roomPlugins: [].
	resp, raw = doRawJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+liveCh.ID, admin, `{"roomPlugins":[]}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH clear: %d %s", resp.StatusCode, raw)
	}
	clearedEv := waitForWSEvent(t, conn, "channel.updated")
	if !strings.Contains(string(clearedEv.Payload), `"roomPlugins":[]`) {
		t.Fatalf("expected channel.updated with roomPlugins:[], got %s", clearedEv.Payload)
	}
}

func TestRoomPluginsRegistryCacheRules5To7(t *testing.T) {
	cfg := config.Default()
	cfg.Server.DataDir = t.TempDir()
	cfg.Auth.JWTSecret = "test-jwt-secret-key-0123456789abcdef"
	cfg.EasyTier.ServerID = "stest1234567"

	st, err := store.Open(":memory:", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	am := auth.NewManager(cfg.Auth.JWTSecret, 15*time.Minute)
	mm := mesh.NewManager(cfg.EasyTier.ServerID, []string{"udp://127.0.0.1:11010"})
	var srv *api.Server
	hub := ws.NewHub(st, am, func() protocol.ServerInfo { return srv.ServerInfo() })
	srv = api.New(cfg, "test", st, am, mm, hub, nil, nil)
	srv.SetPluginRegistryIndex(&api.RoomPluginRegistryIndex{
		Plugins: []api.RoomPluginRegistryEntry{
			{
				ID:          "community.soundboard",
				Version:     "0.1.0",
				Kind:        "web-extension",
				Platforms:   []string{"desktop"},
				Permissions: []string{"voice.state", "ui.slots"},
				KeyID:       rpTestKeyID,
			},
			{
				ID:        "community.yanked",
				Version:   "0.1.0",
				Kind:      "web-extension",
				Platforms: []string{"desktop"},
				KeyID:     rpTestKeyID,
				Yanked:    true,
			},
			{
				ID:        "community.sidecar-in-index",
				Version:   "1.0.0",
				Kind:      "sidecar",
				Platforms: []string{"desktop"},
				KeyID:     rpTestKeyID,
				Yanked:    true,
			},
			{
				ID:        "community.multi-platform",
				Version:   "1.0.0",
				Kind:      "web-extension",
				Platforms: []string{"desktop", "server"},
				KeyID:     rpTestKeyID,
			},
		},
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	admin := loginAs(t, ts.URL, st, "rp_idx_admin", protocol.RoleAdmin)

	// Valid registry match (different permission order is fine, set equality holds) + self-hosted skips lookup.
	resp, raw := doRawJSON(t, "POST", ts.URL+"/api/v1/channels", admin, `{
		"name": "Registry Validated",
		"kind": "voice",
		"roomPlugins": [
			{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","permissions":["ui.slots","voice.state"],"keyId":"`+rpTestKeyID+`"},
			{"id":"community.selfhosted","kind":"web-extension","version":"9.9.9","downloadUrl":"/plugins/self.rhplugin","sha256":"`+rpTestSHA256+`","size":100}
		]
	}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for matching registry + self-hosted, got %d %s", resp.StatusCode, raw)
	}

	// Rule 5: missing id / missing version / yanked.
	resp, raw = doRawJSON(t, "POST", ts.URL+"/api/v1/channels", admin, `{"name":"R5a","kind":"voice","roomPlugins":[{"id":"community.unknown","kind":"web-extension","version":"0.1.0"}]}`)
	assertAPIError(t, resp, raw, http.StatusBadRequest, api.ErrCodePluginRoomPluginsInvalid, map[string]any{"index": 0, "field": "id"})

	resp, raw = doRawJSON(t, "POST", ts.URL+"/api/v1/channels", admin, `{"name":"R5b","kind":"voice","roomPlugins":[{"id":"community.soundboard","kind":"web-extension","version":"9.9.9"}]}`)
	assertAPIError(t, resp, raw, http.StatusBadRequest, api.ErrCodePluginRoomPluginsInvalid, map[string]any{"index": 0, "field": "version"})

	resp, raw = doRawJSON(t, "POST", ts.URL+"/api/v1/channels", admin, `{"name":"R5c","kind":"voice","roomPlugins":[{"id":"community.yanked","kind":"web-extension","version":"0.1.0"}]}`)
	assertAPIError(t, resp, raw, http.StatusBadRequest, api.ErrCodePluginRoomPluginsInvalid, map[string]any{"index": 0, "field": "version"})

	// Rule 6: index kind != web-extension or platforms != ["desktop"] -> PLUGIN_ROOM_KIND_FORBIDDEN.
	resp, raw = doRawJSON(t, "POST", ts.URL+"/api/v1/channels", admin, `{"name":"R6a","kind":"voice","roomPlugins":[{"id":"community.sidecar-in-index","kind":"web-extension","version":"1.0.0"}]}`)
	assertAPIError(t, resp, raw, http.StatusBadRequest, api.ErrCodePluginRoomKindForbidden, map[string]any{"index": 0, "kind": "sidecar"})

	resp, raw = doRawJSON(t, "POST", ts.URL+"/api/v1/channels", admin, `{"name":"R6b","kind":"voice","roomPlugins":[{"id":"community.multi-platform","kind":"web-extension","version":"1.0.0"}]}`)
	assertAPIError(t, resp, raw, http.StatusBadRequest, api.ErrCodePluginRoomKindForbidden, map[string]any{"index": 0, "field": "platforms"})

	// Rule 7: permissions mismatch (including explicit []) or keyId mismatch -> PLUGIN_ROOM_PLUGINS_INVALID.
	resp, raw = doRawJSON(t, "POST", ts.URL+"/api/v1/channels", admin, `{"name":"R7a","kind":"voice","roomPlugins":[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","permissions":[]}]}`)
	assertAPIError(t, resp, raw, http.StatusBadRequest, api.ErrCodePluginRoomPluginsInvalid, map[string]any{"index": 0, "field": "permissions"})

	resp, raw = doRawJSON(t, "POST", ts.URL+"/api/v1/channels", admin, `{"name":"R7b","kind":"voice","roomPlugins":[{"id":"community.soundboard","kind":"web-extension","version":"0.1.0","keyId":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}]}`)
	assertAPIError(t, resp, raw, http.StatusBadRequest, api.ErrCodePluginRoomPluginsInvalid, map[string]any{"index": 0, "field": "keyId"})
}
