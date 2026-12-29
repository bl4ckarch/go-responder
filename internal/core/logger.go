package core

import (
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"go-responder/internal/db"
)

// ANSI colour codes.
const (
	CReset     = "\033[0m"
	CRed       = "\033[31m"
	CGreen     = "\033[32;1m"
	CYellow    = "\033[33m"
	CCyan      = "\033[36m"
	CBlue      = "\033[34m"
	CMagenta   = "\033[35m"
	CWhiteBold = "\033[1m"
	CDim       = "\033[2m"
)

// HashDB is the persistent credential store opened by main at startup.
// All SaveCapture / SaveCleartext calls write through it.
var HashDB *db.DB

// HashLog is kept for backward compatibility (in-session dedup).
var (
	HashLog []string
	hashMu  sync.Mutex
)

func ResetHashLog() {
	hashMu.Lock()
	HashLog = nil
	hashMu.Unlock()
}

// HashLogLen returns the number of in-session dedup keys.  Use it instead of
// reading HashLog directly, which is guarded by hashMu.
func HashLogLen() int {
	hashMu.Lock()
	defer hashMu.Unlock()
	return len(HashLog)
}

func ts() string { return time.Now().Format("15:04:05") }

// ── plain log helpers ─────────────────────────────────────────────────────────

func LogInfo(f string, a ...interface{}) {
	fmt.Printf("%s[*]%s %s %s\n", CCyan, CReset, ts(), fmt.Sprintf(f, a...))
}

func LogSuccess(f string, a ...interface{}) {
	fmt.Printf("%s[+]%s %s %s\n", CGreen, CReset, ts(), fmt.Sprintf(f, a...))
}

func LogError(f string, a ...interface{}) {
	fmt.Printf("%s[-]%s %s %s\n", CRed, CReset, ts(), fmt.Sprintf(f, a...))
}

func LogVerbose(f string, a ...interface{}) {
	if !Verbose {
		return
	}
	fmt.Printf("%s[~]%s %s %s\n", CYellow, CReset, ts(), fmt.Sprintf(f, a...))
}

// ── capture output ────────────────────────────────────────────────────────────

// protocolColor returns an ANSI colour for each protocol label.
func protocolColor(proto string) string {
	switch strings.ToUpper(proto) {
	case "SMB":
		return "\033[36;1m" // bold cyan
	case "HTTP", "HTTPS":
		return "\033[34;1m" // bold blue
	case "FTP":
		return "\033[33;1m" // bold yellow
	case "SMTP", "POP3", "IMAP":
		return "\033[35;1m" // bold magenta
	case "LDAP":
		return "\033[32;1m" // bold green
	case "MSSQL":
		return "\033[31;1m" // bold red
	case "DCE-RPC", "DCERPC":
		return "\033[36m" // cyan
	case "KERBEROS":
		return "\033[33m" // yellow
	case "PROXY", "WINRM":
		return "\033[34m" // blue
	default:
		return CWhiteBold
	}
}

// hashcatMode returns the relevant hashcat -m flag for a version string.
func hashcatMode(version string) string {
	switch version {
	case "NTLMv2":
		return "-m 5600"
	case "NTLMv1":
		return "-m 5500"
	case "KRB5PA":
		// We emit "$krb5pa$23$..." (RC4-HMAC, etype 23) which is mode 7500.
		// Mode 19900 expects the AES etype 17 format "$krb5pa$17$...".
		return "-m 7500"
	default:
		return ""
	}
}

// printCapture renders one credential capture event to stdout.
// printMu keeps multi-line cards from interleaving when several servers
// capture at the same time.
var printMu sync.Mutex

func printCapture(protocol, source, username, domain, workstation, version, detail string, isNew bool) {
	printMu.Lock()
	defer printMu.Unlock()

	tag := CGreen + "★ NEW  " + CReset
	if !isNew {
		tag = CYellow + "✓ KNOWN" + CReset
	}

	pc := protocolColor(protocol)
	sep := strings.Repeat("─", 64)

	// Header line
	fmt.Printf("\n%s────%s  %s[%s]%s  %s  %s%s%s  %s\n",
		CDim, CReset,
		pc, protocol, CReset,
		tag,
		CDim, version, CReset,
		source)

	// Account
	if domain != "" {
		fmt.Printf("   %sAccount%s  %s%s\\%s%s\n",
			CDim, CReset, CWhiteBold, domain, username, CReset)
	} else {
		fmt.Printf("   %sAccount%s  %s%s%s\n",
			CDim, CReset, CWhiteBold, username, CReset)
	}

	// Workstation: the hostname of the device under test, from the NTLM
	// Type3 message's Workstation field (visible in a packet capture, but
	// otherwise easy to miss - lgandx/Responder#296).
	if workstation != "" {
		fmt.Printf("   %sHost%s     %s%s%s\n", CDim, CReset, CWhiteBold, workstation, CReset)
	}

	// Hash / password
	mode := hashcatMode(version)
	if version == "CLEARTEXT" || version == "AS-REQ" || version == "TGS-REQ" {
		label := "Password"
		if version == "AS-REQ" || version == "TGS-REQ" {
			label = "Principal"
		}
		fmt.Printf("   %s%-8s%s  %s%s%s\n",
			CDim, label, CReset, CYellow, detail, CReset)
	} else {
		if mode != "" {
			fmt.Printf("   %sHashcat%s  %s %s%s\n", CDim, CReset, mode, OutFile, CReset)
		}
		fmt.Printf("   %sHash%s     %s%s%s\n", CDim, CReset, CYellow, detail, CReset)
	}

	fmt.Printf("%s%s%s\n", CDim, sep, CReset)
}

// capturedHosts tracks which source hosts (IP, without port) have yielded at
// least one capture, for AutoIgnoreAfterSuccess / CaptureMultipleHashFromSameHost.
var (
	capturedHosts   = map[string]bool{}
	capturedHostsMu sync.Mutex
)

// hostOf strips the port from a "host:port" source string, if present.
func hostOf(source string) string {
	if h, _, err := net.SplitHostPort(source); err == nil {
		return h
	}
	return source
}

// AlreadyCapturedFrom reports whether we've already captured at least one
// credential from this source host. Used by AutoIgnoreAfterSuccess.
func AlreadyCapturedFrom(source string) bool {
	capturedHostsMu.Lock()
	defer capturedHostsMu.Unlock()
	return capturedHosts[hostOf(source)]
}

func markCapturedFrom(source string) {
	capturedHostsMu.Lock()
	capturedHosts[hostOf(source)] = true
	capturedHostsMu.Unlock()
}

// SaveCapture is the primary entry point for all hash/credential captures.
// It deduplicates against the persistent DB, renders a capture card, writes
// to the hashcat-compatible text file (new hashes only), and updates the DB.
// Protocols that don't carry a workstation/hostname field (SNMP, Kerberos)
// call this directly; everything that parses an NTLM Type3 message has one
// available and should call SaveCaptureWithHost instead.
func SaveCapture(protocol, source, username, domain, version, hash string) {
	saveCapture(protocol, source, username, domain, "", version, hash)
}

// SaveCaptureWithHost is SaveCapture plus the client's NTLM Workstation name
// (MS-NLMP WorkstationFields - lgandx/Responder#296), shown alongside the
// account in the capture card and stored in the DB.
func SaveCaptureWithHost(protocol, source, username, domain, workstation, version, hash string) {
	saveCapture(protocol, source, username, domain, workstation, version, hash)
}

func saveCapture(protocol, source, username, domain, workstation, version, hash string) {
	if !CaptureMultipleHashFromSameHost && AlreadyCapturedFrom(source) {
		LogVerbose("Skipping capture from %s (CaptureMultipleHashFromSameHost=Off, already captured)", source)
		return
	}

	isNew := true
	if HashDB != nil {
		// Dedup on the exact capture (account + hash): an identical hash
		// re-captured is skipped, a different hash for the same account kept.
		isNew = !HashDB.HasCapture(username, domain, hash)
	} else {
		// fall back to in-memory dedup when no DB is open (same key: account+hash)
		hashMu.Lock()
		key := strings.ToLower(username+"\x00"+domain) + "\x00" + hash
		for _, h := range HashLog {
			if h == key {
				isNew = false
				break
			}
		}
		if isNew {
			HashLog = append(HashLog, key)
		}
		hashMu.Unlock()
	}

	printCapture(protocol, source, username, domain, workstation, version, hash, isNew)
	markCapturedFrom(source)

	if !isNew {
		return
	}

	// Persist to DB.
	if HashDB != nil {
		if err := HashDB.Add(db.Entry{
			Protocol:    protocol,
			Source:      source,
			Username:    username,
			Domain:      domain,
			Workstation: workstation,
			Version:     version,
			Hash:        hash,
		}); err != nil {
			LogError("credential DB write failed: %v", err)
		}
	}

	// Write hashcat-compatible text file.
	if version != "CLEARTEXT" && version != "AS-REQ" && version != "TGS-REQ" {
		hashMu.Lock()
		f, err := os.OpenFile(OutFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err == nil {
			fmt.Fprintln(f, hash)
			f.Close()
		} else {
			LogError("write hash file: %v", err)
		}
		hashMu.Unlock()
	}
}

// SaveCleartext logs a cleartext credential capture (no hashcat line written).
func SaveCleartext(protocol, source, username, domain, password string) {
	if !CaptureMultipleHashFromSameHost && AlreadyCapturedFrom(source) {
		LogVerbose("Skipping capture from %s (CaptureMultipleHashFromSameHost=Off, already captured)", source)
		return
	}

	isNew := true
	if HashDB != nil {
		// Dedup on account + password: the same cleartext credential
		// re-captured is skipped, a different password is kept.
		isNew = !HashDB.HasCapture(username, domain, password)
	} else {
		// same in-memory fallback used by SaveCapture (account + password)
		hashMu.Lock()
		key := strings.ToLower(username+"\x00"+domain) + "\x00" + password
		for _, h := range HashLog {
			if h == key {
				isNew = false
				break
			}
		}
		if isNew {
			HashLog = append(HashLog, key)
		}
		hashMu.Unlock()
	}

	printCapture(protocol, source, username, domain, "", "CLEARTEXT", password, isNew)
	markCapturedFrom(source)

	if isNew && HashDB != nil {
		if err := HashDB.Add(db.Entry{
			Protocol: protocol,
			Source:   source,
			Username: username,
			Domain:   domain,
			Version:  "CLEARTEXT",
			Hash:     password,
		}); err != nil {
			LogError("credential DB write failed: %v", err)
		}
	}
}

// SaveHash is kept for internal use only — prefer SaveCapture in new code.
func SaveHash(hash string) {
	hashMu.Lock()
	defer hashMu.Unlock()
	for _, h := range HashLog {
		if h == hash {
			return
		}
	}
	HashLog = append(HashLog, hash)
	f, err := os.OpenFile(OutFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		LogError("write hash file: %v", err)
		return
	}
	defer f.Close()
	fmt.Fprintln(f, hash)
}
