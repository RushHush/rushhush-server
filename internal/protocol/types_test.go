package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestChannelRoomPluginsJSONMarshaling(t *testing.T) {
	// Zero-value Channel with nil RoomPlugins must still marshal as "roomPlugins":[], never null.
	raw, err := json.Marshal(Channel{ID: "ch_1", Name: "Lobby", Kind: "voice"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"roomPlugins":[]`) {
		t.Fatalf("expected roomPlugins:[], got %s", raw)
	}

	// RoomPlugin must distinguish omitted permissions (nil) from explicit empty permissions ([]).
	omitted, err := json.Marshal(RoomPlugin{ID: "a", Kind: RoomPluginKindWebExtension, Version: "0.1.0"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(omitted), `"permissions"`) {
		t.Fatalf("omitted permissions should not be present: %s", omitted)
	}

	explicitEmpty, err := json.Marshal(RoomPlugin{ID: "a", Kind: RoomPluginKindWebExtension, Version: "0.1.0", Permissions: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(explicitEmpty), `"permissions":[]`) {
		t.Fatalf("explicit empty permissions should marshal as []: %s", explicitEmpty)
	}
}
