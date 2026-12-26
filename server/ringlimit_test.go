package main

import "testing"

// A call to a full group rings 15 others. That must work several times in a
// row, for one caller without touching anyone else, and still have an end.
func TestRingLimit(t *testing.T) {
	const group = 15
	for call := 1; call <= 4; call++ {
		for i := 0; i < group; i++ {
			if !limCallFrom.allow("ring-test-a") {
				t.Fatalf("call %d: phone %d did not ring", call, i+1)
			}
		}
	}
	rang := 0
	for i := 0; i < 1000; i++ {
		if limCallFrom.allow("ring-test-a") {
			rang++
		}
	}
	if rang > 2 {
		t.Fatalf("no end to it: %d more phones rang", rang)
	}
	if !limCallFrom.allow("ring-test-b") {
		t.Fatal("someone else could not call")
	}
}
