package pluginhost

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCanonicalJSONVectors(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{`{"b":1,"a":[true,null,"x"]}`, `{"a":[true,null,"x"],"b":1}`},
		// UTF-16 code unit order: U+1F600 (D83D DE00) sorts before U+FB01.
		{`{"é":1,"z":2,"😀":3,"ﬁ":4}`, `{"z":2,"é":1,"😀":3,"ﬁ":4}`},
		{`{"s":"q\"\\/\n\u0001` + "\x7f" + `"}`, `{"s":"q\"\\/\n\u0001` + "\x7f" + `"}`},
		{`{"n":[0,-7,9007199254740991]}`, `{"n":[0,-7,9007199254740991]}`},
		{`{"e":"\u00e9\ud83d\ude00\t\b\f\r"}`, `{"e":"é😀\t\b\f\r"}`},
	}
	for _, c := range cases {
		v, err := parseStrictJSON([]byte(c.in))
		if err != nil {
			t.Fatalf("parse %s: %v", c.in, err)
		}
		got, err := canonicalJSON(v)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != c.want {
			t.Errorf("canonical(%s) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestStrictJSONRejects(t *testing.T) {
	bad := []string{
		`{"a":1,"a":2}`,
		"\ufeff{}",
		`{"x":NaN}`,
		`{"x":Infinity}`,
		`{"x":1.0}`,
		`{"x":1e2}`,
		`{"x":2.0}`,
		`{"x":9007199254740992}`,
		`{"x":-9007199254740992}`,
		`{"x":"\ud800"}`,
		`{"x":"\udc00"}`,
		`{"x":"\ud800\u0041"}`,
		"{\"x\":\"\xff\"}",
		`{"x":01}`,
		`{"x":1} extra`,
		"{\"x\":\"a\nb\"}",
		`{"x":[1,]}`,
		`{"x":tru}`,
	}
	for _, s := range bad {
		if _, err := parseStrictJSON([]byte(s)); err == nil {
			t.Errorf("parseStrictJSON(%q) accepted", s)
		}
	}
	if _, err := parseStrictJSON([]byte(`{"x":[-0,9007199254740991,"\ud83d\ude00"]}`)); err != nil {
		t.Errorf("valid JSON rejected: %v", err)
	}
	deep := strings.Repeat("[", maxJSONDepth+2) + strings.Repeat("]", maxJSONDepth+2)
	if _, err := parseStrictJSON([]byte(deep)); err == nil {
		t.Error("excessive nesting accepted")
	}
}

// TestSigningInputFixture reproduces signed-package/signing-input.json byte for byte.
func TestSigningInputFixture(t *testing.T) {
	mraw, err := parseStrictJSON(readFixture(t, "signed-package/manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	hraw, err := parseStrictJSON(readFixture(t, "signed-package/hashes.json"))
	if err != nil {
		t.Fatal(err)
	}
	sraw, err := parseStrictJSON(readFixture(t, "signed-package/signature.json"))
	if err != nil {
		t.Fatal(err)
	}
	sig := sraw.(map[string]any)
	got, err := canonicalJSON(map[string]any{"hashes": hraw, "keyId": sig["keyId"], "manifest": mraw, "signedAt": sig["signedAt"]})
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.TrimSuffix(readFixture(t, "signed-package/signing-input.json"), []byte("\n"))
	if !bytes.Equal(got, want) {
		t.Fatalf("canonical signing input mismatch:\n got %s\nwant %s", got, want)
	}
}

// TestSchemaFixtures runs every docs schema fixture through the Go validators.
func TestSchemaFixtures(t *testing.T) {
	validators := map[string]func(any) violations{
		"manifest-v2": validateManifestV2,
		"manifest-v1": validateManifestV1,
		"hashes":      validateHashes,
		"signature":   validateSignature,
	}
	total := 0
	for dir, validate := range validators {
		for _, kind := range []string{"valid", "invalid"} {
			paths, _ := filepath.Glob(filepath.Join(fixtureDir, dir, kind, "*.json"))
			if len(paths) == 0 {
				t.Fatalf("no fixtures in %s/%s", dir, kind)
			}
			for _, p := range paths {
				total++
				data, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				v, perr := parseStrictJSON(data)
				var errs violations
				if perr == nil {
					errs = validate(v)
				}
				rel := dir + "/" + kind + "/" + filepath.Base(p)
				switch {
				case kind == "valid" && perr != nil:
					t.Errorf("%s: parse error %v", rel, perr)
				case kind == "valid" && len(errs) > 0:
					t.Errorf("%s should be valid: %v", rel, errs)
				case kind == "invalid" && perr == nil && len(errs) == 0:
					t.Errorf("%s should be INVALID but validated", rel)
				}
			}
		}
	}
	t.Logf("%d schema fixtures checked", total)
}

func TestPackagePathRules(t *testing.T) {
	good := []string{"plugin.wasm", "ui/index.html", "a/b/c.txt", "ﬁle", "x..y", ".hidden"}
	bad := []string{"", "/etc/passwd", "../x", "a/../b", "./a", "a/./b", "a//b", `a\b`, "C:/x", "c:x", "a\x01b", "a/", strings.Repeat("a", 241)}
	for _, p := range good {
		if !isSafePackagePath(p) {
			t.Errorf("isSafePackagePath(%q) = false", p)
		}
	}
	for _, p := range bad {
		if isSafePackagePath(p) {
			t.Errorf("isSafePackagePath(%q) = true", p)
		}
	}
}

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.2.0", "0.2.0", 0},
		{"0.1.9", "0.2.0", -1},
		{"0.1.0-dev", "0.1.0", -1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha.beta", -1},
		{"1.0.0-beta.2", "1.0.0-beta.11", -1},
		{"1.0.0-rc.1", "1.0.0", -1},
		{"1.0.0+build.5", "1.0.0", 0},
		{"10.0.0", "9.9.9", 1},
	}
	for _, c := range cases {
		got, err := compareSemver(c.a, c.b)
		if err != nil || got != c.want {
			t.Errorf("compareSemver(%s, %s) = %d, %v; want %d", c.a, c.b, got, err, c.want)
		}
	}
}
