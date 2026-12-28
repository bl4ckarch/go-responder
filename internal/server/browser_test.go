package server

import (
	"net"
	"testing"

	"go-responder/internal/poisoner"
)

// nbtNameBytes half-byte-encodes a NetBIOS name (padded/truncated to 15
// chars) plus a 1-byte suffix, matching poisoner.EncodeNBTName's format.
func nbtNameBytes(name string, suffix byte) []byte {
	return poisoner.EncodeNBTName(name, suffix)
}

func TestHandleBrowserDatagram_DomainController(t *testing.T) {
	pkt := make([]byte, 82)
	pkt[0] = 0x11 // DIRECT_GROUP datagram
	src := nbtNameBytes("WORKSTATION1", 0x00)
	dst := nbtNameBytes("CORP", 0x1c) // Domain Controller suffix
	copy(pkt[15:47], src)
	copy(pkt[49:81], dst)

	addr := &net.UDPAddr{IP: net.ParseIP("10.0.0.9"), Port: 138}
	// Should not panic; role lookup should classify as Domain Controller.
	HandleBrowserDatagram(pkt, addr)

	if nbtSuffixRole(0x1c) != "Domain Controller" {
		t.Errorf("expected suffix 0x1c to map to Domain Controller, got %q", nbtSuffixRole(0x1c))
	}
}

func TestHandleBrowserDatagram_TooShort(t *testing.T) {
	addr := &net.UDPAddr{IP: net.ParseIP("10.0.0.9"), Port: 138}
	// Must not panic on a too-short packet.
	HandleBrowserDatagram([]byte{0x11, 0x00}, addr)
}

func TestDecodeNBTSuffix(t *testing.T) {
	encoded := nbtNameBytes("FILESERVER", 0x20)
	if got := decodeNBTSuffix(encoded); got != 0x20 {
		t.Errorf("decodeNBTSuffix: got %x, want 0x20", got)
	}
	if got := decodeNBTSuffix([]byte{0x00}); got != 0 {
		t.Errorf("decodeNBTSuffix on invalid input: got %x, want 0", got)
	}
}

func TestNBTSuffixRoleTable(t *testing.T) {
	cases := map[byte]string{
		0x00: "Workstation/Redirector",
		0x20: "File Server",
		0x1b: "Domain Master Browser",
		0x1c: "Domain Controller",
		0x1d: "Local Master Browser",
		0x1e: "Browser Election",
		0xff: "Unknown",
	}
	for suffix, want := range cases {
		if got := nbtSuffixRole(suffix); got != want {
			t.Errorf("nbtSuffixRole(%x) = %q, want %q", suffix, got, want)
		}
	}
}
