package server

import (
	"net"
	"strings"
	"testing"

	"go-responder/internal/core"
)

func TestBERRoundTrip(t *testing.T) {
	data := berTLV(0x04, []byte("hello"))
	tag, val, rest, ok := berReadTLV(data)
	if !ok || tag != 0x04 || string(val) != "hello" || len(rest) != 0 {
		t.Fatalf("berReadTLV round trip failed: tag=%x val=%q rest=%v ok=%v", tag, val, rest, ok)
	}
}

func TestBERLongLength(t *testing.T) {
	big := make([]byte, 300)
	data := berTLV(0x04, big)
	tag, val, rest, ok := berReadTLV(data)
	if !ok || tag != 0x04 || len(val) != 300 || len(rest) != 0 {
		t.Fatalf("long-form length failed: ok=%v len(val)=%d", ok, len(val))
	}
}

func TestBERInt(t *testing.T) {
	cases := []int64{0, 1, 127, 128, 255, 65536}
	for _, v := range cases {
		enc := berInt(v)
		tag, val, _, ok := berReadTLV(enc)
		if !ok || tag != 0x02 {
			t.Fatalf("berInt(%d) encode failed", v)
		}
		got := berToInt(val)
		if got != v {
			t.Errorf("berInt(%d) round-trip got %d", v, got)
		}
	}
}

func TestHandleSNMPv1CommunityString(t *testing.T) {
	core.HashDB = nil
	// SEQUENCE { INTEGER version=0, OCTET STRING "public", ... }
	pdu := berTLV(0xa0, berInt(1)) // trivial GetRequest-PDU placeholder
	msg := berSeq(berInt(0), berTLV(0x04, []byte("public")), pdu)
	src := &net.UDPAddr{IP: net.ParseIP("10.0.0.5"), Port: 1234}

	resp := HandleSNMPPacket(msg, src)
	if resp != nil {
		t.Errorf("expected no reply for v1/v2c, got %d bytes", len(resp))
	}
}

func TestHandleSNMPv3Discovery(t *testing.T) {
	// TSRequest-like: version=3, globalData SEQUENCE{msgID}, USM octet string
	// with empty engineID and empty username -> discovery handshake.
	globalData := berSeq(berInt(42))
	usm := berSeq(
		berOctet(nil), // engineID empty
		berInt(1),
		berInt(1),
		berOctet(nil), // username empty
		berOctet(make([]byte, 12)),
		berOctet(nil),
	)
	msg := berSeq(berInt(3), globalData, berOctet(usm))
	src := &net.UDPAddr{IP: net.ParseIP("10.0.0.6"), Port: 1234}

	resp := HandleSNMPPacket(msg, src)
	if resp == nil {
		t.Fatal("expected a discovery response, got nil")
	}
	// Response should itself be a valid outer SEQUENCE.
	tag, _, _, ok := berReadTLV(resp)
	if !ok || tag != 0x30 {
		t.Errorf("discovery response is not a valid SEQUENCE: tag=%x ok=%v", tag, ok)
	}
}

func TestHandleSNMPv3AuthCapture(t *testing.T) {
	core.HashDB = nil
	engineID := []byte{0x80, 0x00, 0x00, 0x00, 0x05, 1, 2, 3, 4}
	authParams := make([]byte, 12)
	for i := range authParams {
		authParams[i] = byte(i + 1)
	}
	usm := berSeq(
		berOctet(engineID),
		berInt(1),
		berInt(1),
		berOctet([]byte("svc_admin")),
		berOctet(authParams),
		berOctet(nil),
	)
	globalData := berSeq(berInt(7))
	msg := berSeq(berInt(3), globalData, berOctet(usm))
	src := &net.UDPAddr{IP: net.ParseIP("10.0.0.7"), Port: 1234}

	resp := HandleSNMPPacket(msg, src)
	if resp != nil {
		t.Errorf("expected no reply after auth capture, got %d bytes", len(resp))
	}
}

func TestSNMPAuthByLen(t *testing.T) {
	name, mode, _ := snmpAuthByLen(12)
	if mode != 25000 || !strings.Contains(name, "MD5") {
		t.Errorf("snmpAuthByLen(12) = %q, %d", name, mode)
	}
	if _, mode, _ := snmpAuthByLen(999); mode != 0 {
		t.Errorf("expected mode 0 for unknown length, got %d", mode)
	}
}

func TestIsPrintableASCII(t *testing.T) {
	if !isPrintableASCII("public") {
		t.Error("expected 'public' to be printable")
	}
	if isPrintableASCII("bad\x00byte") {
		t.Error("expected string with NUL to be rejected")
	}
}
