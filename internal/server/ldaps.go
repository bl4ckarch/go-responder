package server

import (
	"crypto/tls"
	"fmt"
	"net"

	"go-responder/internal/core"
)

// ServeLDAPS listens on TCP 636 (LDAP-over-TLS) and feeds accepted
// connections into the same HandleLDAP bind logic as plaintext LDAP -
// HandleLDAP only needs a net.Conn, and *tls.Conn satisfies that, so there
// is no protocol-handling duplication between the two (lgandx/Responder#263).
func ServeLDAPS(ifaceIP net.IP) {
	cert, err := generateSelfSignedCert(ifaceIP.String())
	if err != nil {
		core.LogError("LDAPS cert generation failed: %v", err)
		return
	}

	addr := fmt.Sprintf("%s:636", ifaceIP)
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		core.LogError("LDAPS listen %s - %v (need root?)", addr, err)
		return
	}

	tlsLn := tls.NewListener(ln, tlsConfigWithKeyLog(&tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10,
	}))

	core.LogInfo("LDAPS listening on %s:636 (self-signed cert)", ifaceIP)
	for {
		c, err := tlsLn.Accept()
		if err != nil {
			continue
		}
		go HandleLDAP(c)
	}
}
