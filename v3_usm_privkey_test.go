// Copyright 2025 The GoSNMP Authors. All rights reserved.  Use of this
// source code is governed by a BSD-style license that can be found in the
// LICENSE file.

package gosnmp

import (
	"bytes"
	"testing"
)

func TestGenlocalPrivKeyAES128MatchesReederTruncation(t *testing.T) {
	password := "privpass-aes128"
	engineID := "\x80\x00\x4f\xb8\x05" + "cloud.red\x01"

	got, err := genlocalPrivKey(AES, SHA, password, engineID)
	if err != nil {
		t.Fatalf("genlocalPrivKey: %v", err)
	}
	if len(got) != 16 {
		t.Fatalf("len=%d want 16", len(got))
	}

	reeder, err := extendKeyReeder(SHA, password, engineID)
	if err != nil {
		t.Fatalf("extendKeyReeder: %v", err)
	}
	want := reeder[:16]
	if !bytes.Equal(got, want) {
		t.Fatalf("AES-128 key changed vs Reeder truncation\ngot  %x\nwant %x", got, want)
	}

	// Distinct engine IDs must not grow passwordKeyHashCache via Reeder's
	// second hashPassword (keyed by the localized key).
	passwordKeyHashMutex.Lock()
	before := len(passwordKeyHashCache)
	passwordKeyHashMutex.Unlock()

	for i := 0; i < 8; i++ {
		eid := engineID + string(byte(i))
		if _, err := genlocalPrivKey(AES, SHA, password, eid); err != nil {
			t.Fatalf("genlocalPrivKey engine %d: %v", i, err)
		}
	}

	passwordKeyHashMutex.Lock()
	after := len(passwordKeyHashCache)
	passwordKeyHashMutex.Unlock()
	if after > before+1 {
		t.Fatalf("cache grew by %d entries across engine IDs (before=%d after=%d)", after-before, before, after)
	}
}

func TestGenlocalPrivKeyAES256CStillExtends(t *testing.T) {
	// SHA-1 localized key is 20 bytes; AES-256 needs 32 → still Reeder.
	password := "privpass-aes256"
	engineID := "\x80\x00\x4f\xb8\x05" + "cloud.red\x02"

	got, err := genlocalPrivKey(AES256C, SHA, password, engineID)
	if err != nil {
		t.Fatalf("genlocalPrivKey: %v", err)
	}
	if len(got) != 32 {
		t.Fatalf("len=%d want 32", len(got))
	}
	reeder, err := extendKeyReeder(SHA, password, engineID)
	if err != nil {
		t.Fatalf("extendKeyReeder: %v", err)
	}
	if !bytes.Equal(got, reeder[:32]) {
		t.Fatalf("AES-256C key mismatch vs Reeder")
	}
}
