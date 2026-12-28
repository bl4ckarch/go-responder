package core

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"strings"
)

// Session state - set once at startup by main, read by all servers.
var (
	GlobalChallenge    [8]byte
	SessionMachineName string
	SessionDomain      string
	SessionDCERPCPort  int

	AnalyzeMode   bool
	LMMode        bool
	WPADEnabled   bool
	WPADProxyHost string
	Verbose       bool
	OutFile       string
	IfaceName     string

	// SelectiveMode: when true, poisoners skip hosts with SMB signing=required
	// (unless they are DCs), concentrating poisoning on high-value targets.
	SelectiveMode bool

	// KerberosForceNTLM: when true, the Kerberos server answers every
	// AS-REQ with KDC_ERR_ETYPE_NOSUPP instead of capturing the AS-REQ
	// pre-auth hash, forcing the client to fall back to NTLM (captured by
	// SMB/HTTP/etc). Mirrors Responder.conf's KerberosMode = FORCE_NTLM.
	KerberosForceNTLM bool

	// SMTP AUTH mechanisms to advertise in the EHLO response (Responder
	// issue lgandx/Responder#344: a client that can't do NTLM - the issue's
	// example was a network printer - gets no AUTH line it can use at all,
	// so nothing is captured from it. Advertising LOGIN/PLAIN too captures
	// cleartext credentials from such clients; set any of these false with
	// -smtp-auth to force a downgrade test (e.g. -smtp-auth login,plain
	// drops NTLM entirely, to see whether an NTLM-capable client can be
	// talked down to a weaker mechanism).
	SMTPAuthNTLM  = true
	SMTPAuthLogin = true
	SMTPAuthPlain = true

	// FixedChallenge is true when -c/Challenge was given an explicit hex
	// value. When false (the default, matching Responder.conf's
	// "Challenge = Random"), GetChallenge generates a brand new random
	// challenge on every call instead of reusing one value for the whole
	// run - every server handler calls it exactly once per connection and
	// threads that single value through, so each session still gets an
	// internally-consistent challenge/response pair, just a different one
	// per connection. This matches upstream Responder's per-session
	// RandomChallenge() and avoids every capture in a run sharing one
	// static challenge (which would make precomputation/correlation
	// across captures from the same engagement trivially easier).
	FixedChallenge bool
)

func InitSession(challengeHex string) {
	SessionMachineName = GenMachineName()
	SessionDomain = GenDomainName()
	SessionDCERPCPort = GenPort()

	if challengeHex != "" {
		clean := strings.ReplaceAll(challengeHex, " ", "")
		b, err := hex.DecodeString(clean)
		if err == nil && len(b) == 8 {
			copy(GlobalChallenge[:], b)
			FixedChallenge = true
			return
		}
	}
	FixedChallenge = false
	rand.Read(GlobalChallenge[:]) // used only for the startup banner display
}

// GetChallenge returns the NTLM challenge to use for one connection. With a
// fixed challenge (-c <hex>) it always returns that value. Otherwise it
// returns a fresh random value every call - callers must fetch it once per
// connection/session and reuse that single value for both the Type2
// challenge they send and the hash they later format from the Type3
// response, which is exactly how every server in internal/server already
// does it.
// ApplySMTPAuthList restricts the advertised SMTP AUTH mechanisms to exactly
// the ones named in s (comma-separated: "ntlm", "login", "plain" in any
// combination/order). An empty s leaves the defaults (all three) untouched.
func ApplySMTPAuthList(s string) {
	if strings.TrimSpace(s) == "" {
		return
	}
	SMTPAuthNTLM, SMTPAuthLogin, SMTPAuthPlain = false, false, false
	for _, m := range ParseNameList(s) {
		switch strings.ToLower(m) {
		case "ntlm":
			SMTPAuthNTLM = true
		case "login":
			SMTPAuthLogin = true
		case "plain":
			SMTPAuthPlain = true
		}
	}
}

func GetChallenge() [8]byte {
	if FixedChallenge {
		return GlobalChallenge
	}
	var c [8]byte
	rand.Read(c[:])
	return c
}

// NewChallenge is an alias for GetChallenge, kept for callers that prefer
// the more explicit name when deliberately requesting a fresh value.
func NewChallenge() [8]byte { return GetChallenge() }

// ChallengeHexStr reports the challenge for display at startup. It only
// reflects a real value when -c fixed one; in the default random-per-
// connection mode there is no single "the" challenge to show.
func ChallengeHexStr() string {
	if FixedChallenge {
		return strings.ToUpper(hex.EncodeToString(GlobalChallenge[:]))
	}
	return "Random (new per connection)"
}

func GenMachineName() string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, 9)
	for i := range b {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		b[i] = chars[n.Int64()]
	}
	return "WIN-" + string(b)
}

func GenDomainName() string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	b := make([]byte, 4)
	for i := range b {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		b[i] = chars[n.Int64()]
	}
	return string(b) + ".LOCAL"
}

func GenPort() int {
	n, _ := rand.Int(rand.Reader, big.NewInt(30000))
	return int(n.Int64()) + 20000
}

// PickFreePort returns preferred when it can be bound on ip, otherwise another
// random port that can be; last resort is an OS-assigned ephemeral port.
// GenPort alone can hand out a port that is already in use (the DCE-RPC server
// would then silently fail to start).
func PickFreePort(ip net.IP, preferred int) int {
	host := ip.String()
	for attempt := 0; attempt < 20; attempt++ {
		port := preferred
		if attempt > 0 {
			port = GenPort()
		}
		ln, err := net.Listen("tcp4", fmt.Sprintf("%s:%d", host, port))
		if err == nil {
			ln.Close()
			return port
		}
	}
	if ln, err := net.Listen("tcp4", fmt.Sprintf("%s:0", host)); err == nil {
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		return port
	}
	return preferred
}

// GetDefaultIface returns the name and IPv4 of the first non-loopback, up interface.
func GetDefaultIface() (string, net.IP, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", nil, err
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip4 := ip.To4(); ip4 != nil {
				return iface.Name, ip4, nil
			}
		}
	}
	return "", nil, fmt.Errorf("no suitable network interface found")
}

// GetIfaceLinkLocal returns the link-local IPv6 address of the named interface.
func GetIfaceLinkLocal(name string) (net.IP, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil && ip.To4() == nil && ip.IsLinkLocalUnicast() {
			return ip, nil
		}
	}
	return nil, fmt.Errorf("no link-local IPv6 on interface %s", name)
}

// GetIfaceIP returns the first IPv4 address of the named interface.
func GetIfaceIP(name string) (net.IP, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip4 := ip.To4(); ip4 != nil {
			return ip4, nil
		}
	}
	return nil, fmt.Errorf("no IPv4 address on interface %s", name)
}
