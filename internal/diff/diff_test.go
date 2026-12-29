package diff

import (
	"slices"
	"testing"
)

func TestComputeNestedChanges(t *testing.T) {
	before := []byte(`{"properties":{"size":{"type":"number"}},"required":["size"],"deprecated":true}`)
	after := []byte(`{"required":["size","unit"],"properties":{"size":{"type":"integer"}}}`)

	got, err := Compute(before, after)
	if err != nil {
		t.Fatal(err)
	}
	want := []Change{
		{Path: "deprecated", Kind: Removed, Old: "true"},
		{Path: "properties.size.type", Kind: Changed, Old: `"number"`, New: `"integer"`},
		{Path: "required[1]", Kind: Added, New: `"unit"`},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("Compute = %+v, want %+v", got, want)
	}
	const rendered = "  - deprecated: true\n  ~ properties.size.type: \"number\" -> \"integer\"\n  + required[1]: \"unit\"\n"
	if text := Render(got); text != rendered {
		t.Errorf("Render = %q, want %q", text, rendered)
	}
}

func TestComputeUnchanged(t *testing.T) {
	schema := `{"type":"object","properties":{}}`
	for _, other := range []string{schema, `{ "properties": {}, "type": "object" }`} {
		got, err := Compute([]byte(schema), []byte(other))
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Errorf("unexpected changes for %s: %+v", other, got)
		}
	}
}
