package main

import "testing"

func TestValidCallHint(t *testing.T) {
	ok := []string{"AAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBB==", "a+/=.b"}
	bad := []string{"", "has space.x", `quote".x`, "x\n.y", string(make([]byte, 65))}
	for _, h := range ok {
		if !validCallHint(h) {
			t.Errorf("should accept %q", h)
		}
	}
	for _, h := range bad {
		if validCallHint(h) {
			t.Errorf("should refuse %q", h)
		}
	}
}
