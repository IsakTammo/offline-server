package main

import "testing"

// What belongs to a call goes before everything else.
func TestUrgent(t *testing.T) {
	for m, want := range map[string]bool{
		`{"ciphertext":"SEALED2:x"}`:                       false,
		`{"ciphertext":"SEALED2:x","call_kind":"audio"}`:   true,
		`{"ciphertext":"SEALED2:x","call_signal":true}`:    true,
		`{"ciphertext":"SEALED2:x","call_terminal":true}`:  true,
		`{"ciphertext":"SEALED2:x","call_kind":"nothing"}`: false,
	} {
		if urgent([]byte(m)) != want {
			t.Error(m)
		}
	}
}
