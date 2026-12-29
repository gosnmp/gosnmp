// Copyright 2012 The GoSNMP Authors. All rights reserved.  Use of this
// source code is governed by a BSD-style license that can be found in the
// LICENSE file.

//go:build all || marshal

package gosnmp

import "testing"

// A field sent with the wrong BER tag used to decode to the zero value
// instead of an error, because the callers of parseRawField used a bare
// type assertion and ignored the mismatch. An OCTET STRING version became
// Version1, an INTEGER community became "", an OCTET STRING request-id
// became 0, and an out-of-range version integer was kept as-is.
func TestUnmarshalTrapRejectsWrongFieldTypes(t *testing.T) {
	tlv := func(tag byte, value []byte) []byte {
		return append([]byte{tag, byte(len(value))}, value...)
	}
	integer := func(v byte) []byte { return tlv(0x02, []byte{v}) }
	octet := func(s string) []byte { return tlv(0x04, []byte(s)) }

	packet := func(version, community, requestID, errorStatus []byte) []byte {
		varbind := tlv(0x30, append(tlv(0x06, []byte{0x2b, 0x06, 0x01}), integer(42)...))
		pduBody := append(append(append(requestID, errorStatus...), integer(0)...), tlv(0x30, varbind)...)
		body := append(append(version, community...), tlv(0xa7, pduBody)...)
		return tlv(0x30, body)
	}

	normal := packet(integer(1), octet("public"), integer(7), integer(0))
	x := &GoSNMP{Version: Version2c, Community: "public"}
	result, err := x.UnmarshalTrap(normal, false)
	if err != nil {
		t.Fatalf("normal packet rejected: %v", err)
	}
	if result.Version != Version2c || result.Community != "public" || result.RequestID != 7 {
		t.Fatalf("normal packet decoded as version %d community %q request-id %d",
			result.Version, result.Community, result.RequestID)
	}

	cases := map[string][]byte{
		"version as octet string":    packet(octet("x"), octet("public"), integer(7), integer(0)),
		"version 99":                 packet(integer(99), octet("public"), integer(7), integer(0)),
		"version -1":                 packet(tlv(0x02, []byte{0xff}), octet("public"), integer(7), integer(0)),
		"community as integer":       packet(integer(1), tlv(0x02, []byte{0x30, 0x39}), integer(7), integer(0)),
		"community as IP address":    packet(integer(1), tlv(0x40, []byte{127, 0, 0, 1}), integer(7), integer(0)),
		"request-id as octet string": packet(integer(1), octet("public"), octet("evil"), integer(0)),
		"error-status as octet":      packet(integer(1), octet("public"), integer(7), octet("evil")),
	}
	for name, p := range cases {
		if _, err := x.UnmarshalTrap(p, false); err == nil {
			t.Errorf("%s: packet accepted, expected an error", name)
		}
	}
}
