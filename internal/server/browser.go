package server

import (
	"fmt"
	"net"

	"go-responder/internal/core"
	"go-responder/internal/poisoner"
)

// ServeBrowser listens on UDP 138 (NBT Datagram Service) and passively
// fingerprints NetBIOS Browser protocol traffic (host/domain/master-browser
// announcements, browser elections), mirroring the recon side of
// Responder's Browser.py. It never sends anything - it is a sniffer, not a
// poisoner, matching upstream (which itself only speaks when AnalyzeMode is
// on). The SMB-mailslot "Become Backup Browser"/RAP NetServerEnum3 domain
// enumeration from the original module is not implemented; only the NBT
// Datagram Service header itself (source/dest NetBIOS name, role) is parsed.
func ServeBrowser(ifaceIP net.IP) {
	addr := fmt.Sprintf("%s:138", ifaceIP)
	conn, err := net.ListenPacket("udp4", addr)
	if err != nil {
		core.LogError("Browser listen %s - %v (need root?)", addr, err)
		return
	}
	core.LogInfo("Browser listening on %s:138 (NBT datagram fingerprinting)", ifaceIP)
	buf := make([]byte, 2048)
	for {
		n, src, err := conn.ReadFrom(buf)
		if err != nil {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		HandleBrowserDatagram(pkt, src)
	}
}

// nbtSuffixRole maps the well-known 16th-byte NetBIOS name suffix to a
// human-readable service role (see MS-BRWS / RFC 1002 Appendix B).
func nbtSuffixRole(b byte) string {
	switch b {
	case 0x00:
		return "Workstation/Redirector"
	case 0x03:
		return "Messenger service"
	case 0x20:
		return "File Server"
	case 0x1b:
		return "Domain Master Browser"
	case 0x1c:
		return "Domain Controller"
	case 0x1d:
		return "Local Master Browser"
	case 0x1e:
		return "Browser Election"
	default:
		return "Unknown"
	}
}

// HandleBrowserDatagram parses one NBT Datagram Service packet (RFC 1002
// §4.4.1): source NetBIOS name at offset 14 (1 length byte + 32 encoded +
// 1 terminator) followed immediately by the destination name at offset 48.
func HandleBrowserDatagram(pkt []byte, src net.Addr) {
	if len(pkt) < 82 {
		return
	}
	srcNameEnc := pkt[15:47]
	dstNameEnc := pkt[49:81]

	srcName := poisoner.DecodeNBTName(srcNameEnc)
	dstName := poisoner.DecodeNBTName(dstNameEnc)
	srcSuffix := decodeNBTSuffix(srcNameEnc)
	dstSuffix := decodeNBTSuffix(dstNameEnc)

	role := nbtSuffixRole(dstSuffix)
	if role == "Domain Controller" || role == "Browser Election" || role == "Local Master Browser" {
		core.LogVerbose("[Browser] datagram from %s: host=%q (%s) -> %q (%s)",
			src, srcName, nbtSuffixRole(srcSuffix), dstName, role)
		if core.AnalyzeMode {
			core.LogInfo("[Browser] [Analyze] %s announced as %s to domain/group %q", src, nbtSuffixRole(srcSuffix), dstName)
		}
	}
}

// decodeNBTSuffix extracts the raw 16th byte (service suffix) of a
// half-byte-encoded 32-byte NetBIOS name, without the printable-name
// decoding DecodeNBTName performs.
func decodeNBTSuffix(encoded []byte) byte {
	if len(encoded) != 32 {
		return 0
	}
	hi := encoded[30] - 'A'
	lo := encoded[31] - 'A'
	return (hi << 4) | (lo & 0x0f)
}
