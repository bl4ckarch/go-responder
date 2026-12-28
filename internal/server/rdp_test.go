package server

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"go-responder/internal/core"
)

func TestBuildRDPNegoAnswer(t *testing.T) {
	pkt := buildRDPNegoAnswer()
	if len(pkt) < 4 || pkt[0] != 0x03 || pkt[1] != 0x00 {
		t.Fatalf("expected TPKT header 03 00..., got % x", pkt[:4])
	}
	// TPKT length field should match the actual packet length.
	gotLen := int(pkt[2])<<8 | int(pkt[3])
	if gotLen != len(pkt) {
		t.Errorf("TPKT length field = %d, actual packet length = %d", gotLen, len(pkt))
	}
	// X.224 CC TPDU code.
	if pkt[5] != 0xd0 {
		t.Errorf("expected X.224 CC code 0xd0 at offset 5, got %x", pkt[5])
	}
	// RDP_NEG_RSP selecting CredSSP (protocol = 2).
	negoStart := 11
	if len(pkt) < negoStart+8 {
		t.Fatalf("packet too short for RDP_NEG_RSP: %d bytes", len(pkt))
	}
	if pkt[negoStart] != 0x02 {
		t.Errorf("expected RDP_NEG_RSP cmd 0x02, got %x", pkt[negoStart])
	}
	selectedProto := int(pkt[negoStart+4])
	if selectedProto != 2 {
		t.Errorf("expected selectedProtocol=2 (CredSSP), got %d", selectedProto)
	}
}

func TestBuildCredSSPNegoToken(t *testing.T) {
	ntlm := append([]byte("NTLMSSP\x00"), 0x01, 0x00, 0x00, 0x00)
	token := buildCredSSPNegoToken(ntlm)

	tag, body, _, ok := berReadTLV(token)
	if !ok || tag != 0x30 {
		t.Fatalf("expected outer SEQUENCE, got tag=%x ok=%v", tag, ok)
	}
	elems := berParseAll(body)
	if len(elems) < 2 {
		t.Fatalf("expected version + negoTokens fields, got %d elements", len(elems))
	}
	if elems[0].tag != 0xa0 {
		t.Errorf("expected version field tag 0xa0, got %x", elems[0].tag)
	}
	if elems[1].tag != 0xa1 {
		t.Errorf("expected negoTokens field tag 0xa1, got %x", elems[1].tag)
	}

	// The NTLM bytes should be recoverable by searching for the NTLMSSP
	// magic, exactly as core.FindNTLMSSP does on the receiving end.
	found := false
	for i := 0; i+7 <= len(token); i++ {
		if string(token[i:i+7]) == "NTLMSSP" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected NTLMSSP magic to be present (findable) in the wrapped token")
	}
}

func TestHandleRDP_FullHandshake(t *testing.T) {
	core.HashDB = nil
	core.InitSession("")

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		HandleRDP(c)
	}()

	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))

	// 1. Send a minimal X.224 Connection Request (TPKT-framed); content
	//    doesn't matter, HandleRDP just drains one read and answers nego.
	client.Write([]byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00})

	negoResp := make([]byte, 19)
	if _, err := readFullConn(client, negoResp); err != nil {
		t.Fatalf("reading nego response: %v", err)
	}
	if negoResp[0] != 0x03 {
		t.Fatalf("expected TPKT response, got % x", negoResp[:4])
	}

	// 2. Upgrade to TLS (client side), as a real RDP/CredSSP client would.
	tlsClient := tls.Client(client, &tls.Config{InsecureSkipVerify: true})
	if err := tlsClient.Handshake(); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}

	// 3. Send CredSSP TSRequest wrapping an NTLM Type1 (Negotiate).
	type1 := buildType1Blob()
	if _, err := tlsClient.Write(buildCredSSPNegoToken(type1)); err != nil {
		t.Fatalf("write type1: %v", err)
	}

	buf := make([]byte, 8192)
	n, err := tlsClient.Read(buf)
	if err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	challengeMsg := core.FindNTLMSSP(buf[:n])
	if len(challengeMsg) < 12 || core.NTLMMsgType(challengeMsg) != 2 {
		t.Fatalf("expected NTLM Type2 challenge from server, got %d bytes", len(challengeMsg))
	}

	// 4. Send CredSSP TSRequest wrapping an NTLM Type3 (Authenticate).
	type3 := buildType3Blob(core.GetChallenge())
	if _, err := tlsClient.Write(buildCredSSPNegoToken(type3)); err != nil {
		t.Fatalf("write type3: %v", err)
	}

	time.Sleep(100 * time.Millisecond) // let the server-side goroutine process + SaveCapture

	if !core.AlreadyCapturedFrom(client.LocalAddr().String()) {
		t.Error("expected RDP handshake to result in a captured credential")
	}
}
