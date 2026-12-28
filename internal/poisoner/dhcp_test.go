package poisoner

import (
	"net"
	"testing"
)

// buildDHCPPacket builds a minimal BOOTP/DHCP request with the given
// message type (option 53) and optional requested-IP (option 50).
func buildDHCPPacket(msgType byte, mac [6]byte, requestedIP net.IP) []byte {
	pkt := make([]byte, 240)
	pkt[0] = 1 // op = BOOTREQUEST
	pkt[1] = 1 // htype = Ethernet
	pkt[2] = 6 // hlen
	copy(pkt[4:8], []byte{0x11, 0x22, 0x33, 0x44})
	copy(pkt[28:34], mac[:])
	copy(pkt[236:240], []byte{0x63, 0x82, 0x53, 0x63}) // magic cookie

	var opts []byte
	opts = append(opts, 53, 1, msgType)
	if requestedIP != nil {
		opts = append(opts, 50, 4)
		opts = append(opts, requestedIP.To4()...)
	}
	opts = append(opts, 255)
	return append(pkt, opts...)
}

func TestHandleDHCPPacket_Discover(t *testing.T) {
	dhcpLeasesMu.Lock()
	dhcpLeases = map[string]net.IP{}
	dhcpNextHost = 100
	dhcpLeasesMu.Unlock()

	mac := [6]byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}
	pkt := buildDHCPPacket(dhcpDiscover, mac, nil)
	opts := DHCPOptions{ServerIP: net.IPv4(192, 168, 1, 1)}

	resp := HandleDHCPPacket(pkt, opts)
	if resp == nil {
		t.Fatal("expected an OFFER reply, got nil")
	}
	if resp[0] != 2 { // op = BOOTREPLY
		t.Errorf("expected BOOTREPLY op=2, got %d", resp[0])
	}
	msgType := findDHCPOption(resp[240:], 53)
	if len(msgType) != 1 || msgType[0] != dhcpOffer {
		t.Errorf("expected DHCPOFFER in reply options, got %v", msgType)
	}
	yiaddr := net.IP(resp[16:20])
	if !yiaddr.Equal(net.IPv4(192, 168, 1, 100)) {
		t.Errorf("expected offered IP 192.168.1.100, got %s", yiaddr)
	}
}

func TestHandleDHCPPacket_RequestWithExplicitIP(t *testing.T) {
	dhcpLeasesMu.Lock()
	dhcpLeases = map[string]net.IP{}
	dhcpLeasesMu.Unlock()

	mac := [6]byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x02}
	reqIP := net.IPv4(192, 168, 1, 150)
	pkt := buildDHCPPacket(dhcpRequest, mac, reqIP)
	opts := DHCPOptions{ServerIP: net.IPv4(192, 168, 1, 1)}

	resp := HandleDHCPPacket(pkt, opts)
	if resp == nil {
		t.Fatal("expected an ACK reply, got nil")
	}
	msgType := findDHCPOption(resp[240:], 53)
	if len(msgType) != 1 || msgType[0] != dhcpAck {
		t.Errorf("expected DHCPACK, got %v", msgType)
	}
	yiaddr := net.IP(resp[16:20])
	if !yiaddr.Equal(reqIP) {
		t.Errorf("expected ACKed IP %s, got %s", reqIP, yiaddr)
	}
}

func TestHandleDHCPPacket_Malformed(t *testing.T) {
	if resp := HandleDHCPPacket([]byte{0x01, 0x02}, DHCPOptions{ServerIP: net.IPv4(1, 1, 1, 1)}); resp != nil {
		t.Error("expected nil reply for too-short packet")
	}
	wrongOp := make([]byte, 240)
	wrongOp[0] = 2 // not BOOTREQUEST
	if resp := HandleDHCPPacket(wrongOp, DHCPOptions{ServerIP: net.IPv4(1, 1, 1, 1)}); resp != nil {
		t.Error("expected nil reply for non-BOOTREQUEST op")
	}
}

func TestBuildDHCPReply_Options(t *testing.T) {
	opts := DHCPOptions{
		ServerIP:     net.IPv4(10, 0, 0, 1),
		Router:       net.IPv4(10, 0, 0, 1),
		PrimaryDNS:   net.IPv4(10, 0, 0, 1),
		SecondaryDNS: net.IPv4(8, 8, 8, 8),
		Netmask:      net.IPv4(255, 255, 255, 0),
		LeaseSeconds: 300,
	}
	chaddr := []byte{1, 2, 3, 4, 5, 6}
	reply := buildDHCPReply(dhcpOffer, [4]byte{9, 9, 9, 9}, []byte{0, 0}, chaddr, net.IPv4(10, 0, 0, 50), opts)

	dns := findDHCPOption(reply[240:], 6)
	if len(dns) != 8 {
		t.Fatalf("expected 8 bytes of DNS servers (primary+secondary), got %d", len(dns))
	}
	router := findDHCPOption(reply[240:], 3)
	if net.IP(router).String() != "10.0.0.1" {
		t.Errorf("expected router 10.0.0.1, got %v", net.IP(router))
	}
	wpad := findDHCPOption(reply[240:], 252)
	if len(wpad) == 0 {
		t.Error("expected a WPAD option (252) to be present")
	}
}

func TestMacToStr(t *testing.T) {
	mac := []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}
	if got := macToStr(mac); got != "de:ad:be:ef:00:01" {
		t.Errorf("macToStr = %q", got)
	}
	if got := macToStr([]byte{1, 2}); got != "" {
		t.Errorf("macToStr on short input = %q, want empty", got)
	}
}
