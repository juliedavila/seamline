package intent

import "testing"

func TestTheOwnerFieldIsReadAndItsLossIsWidening(t *testing.T) {
	with := func(v string) Document {
		d, err := Parse([]byte(`{"x-seamline-owner-field":` + v + `,"paths":{}}`))
		if err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		return d
	}
	none, err := Parse([]byte(`{"paths":{}}`))
	if err != nil || none.OwnerField != "" {
		t.Fatalf("no declaration: %v %q", err, none.OwnerField)
	}
	owner := with(`"owner"`)
	if owner.OwnerField != "owner" {
		t.Fatalf("got %q", owner.OwnerField)
	}
	for _, bad := range []string{`""`, `["owner"]`, `7`, `null`} {
		if _, err := Parse([]byte(`{"x-seamline-owner-field":` + bad + `,"paths":{}}`)); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
	kinds := func(d Diff) int {
		n := 0
		for _, c := range d.Widened {
			if c.Kind == OwnerFieldChanged {
				n++
			}
		}
		return n
	}
	// Removing or renaming it stops a check, so security reviews it.
	if kinds(Compare(owner, none)) != 1 || kinds(Compare(owner, with(`"createdBy"`))) != 1 {
		t.Error("removing or renaming the owner field should be flagged")
	}
	// Adding it, or keeping it, is not widening.
	if kinds(Compare(none, owner)) != 0 || kinds(Compare(owner, owner)) != 0 {
		t.Error("adding or keeping the owner field was flagged")
	}
}
