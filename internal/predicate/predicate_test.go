package predicate

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const (
	testTool = "example/list"
	testTime = "2026-01-03T00:00:00Z"
)

func roundTrip(t *testing.T, s *Statement, typ, hex string, fields map[string]any) *Statement {
	t.Helper()
	raw, err := s.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	// Check the wire names independently of the struct tags used by ParseStatement.
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"predicateType": typ,
		"predicate":     fields,
		"subject": []any{map[string]any{
			"name":   testTool,
			"digest": map[string]any{"sha256": hex},
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("statement = %#v, want %#v", got, want)
	}
	parsed, err := ParseStatement(raw)
	if err != nil {
		t.Fatal(err)
	}
	if digest, err := parsed.SubjectHash(); err != nil || digest != "sha256:"+hex {
		t.Fatalf("SubjectHash = %q, %v; want sha256:%s", digest, err, hex)
	}
	return parsed
}

func TestFirstSchemaManifest(t *testing.T) {
	hex := strings.Repeat("ab", 32)
	m := SchemaManifest{
		ToolID: testTool, PublisherIdentity: "publisher",
		SchemaVersion: "1.0", Timestamp: testTime,
	}
	s, err := BuildSchemaManifestStatement(testTool, "sha256:"+hex, m)
	if err != nil {
		t.Fatal(err)
	}
	parsed := roundTrip(t, s, "https://anchor.dev/schema-manifest/v1", hex, map[string]any{
		"toolId":             testTool,
		"publisherIdentity":  "publisher",
		"schemaVersion":      "1.0",
		"previousSchemaHash": nil,
		"timestamp":          testTime,
	})
	if got, err := parsed.SchemaManifest(); err != nil || got != m {
		t.Fatalf("SchemaManifest = %+v, %v; want %+v", got, err, m)
	}
}

func TestIdentityRotation(t *testing.T) {
	hex := strings.Repeat("cd", 32)
	r := IdentityRotation{
		ToolID: testTool, OldIdentity: "first", NewIdentity: "second",
		Timestamp: testTime, Reason: "handover",
	}
	s, err := BuildIdentityRotationStatement(testTool, r, "sha256:"+hex)
	if err != nil {
		t.Fatal(err)
	}
	parsed := roundTrip(t, s, "https://anchor.dev/identity-rotation/v1", hex, map[string]any{
		"toolId":      testTool,
		"oldIdentity": "first",
		"newIdentity": "second",
		"timestamp":   testTime,
		"reason":      "handover",
	})
	if got, err := parsed.IdentityRotation(); err != nil || got != r {
		t.Fatalf("IdentityRotation = %+v, %v; want %+v", got, err, r)
	}
}
