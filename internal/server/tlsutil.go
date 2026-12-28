package server

import (
	"crypto/tls"
	"os"
	"sync"

	"go-responder/internal/core"
)

// sslKeyLogFile mirrors the de facto standard SSLKEYLOGFILE environment
// variable (supported by curl, browsers, and Wireshark's "(Pre)-Master-Secret
// log filename" setting) so captured TLS sessions - HTTPS, LDAPS, RDP's
// CredSSP tunnel - can be decrypted and inspected for debugging, matching
// upstream Responder's SSLKEYLOGFILE support (lgandx/Responder#157).
var (
	sslKeyLogOnce sync.Once
	sslKeyLogFile *os.File
)

// tlsConfigWithKeyLog sets KeyLogWriter on cfg when SSLKEYLOGFILE is set in
// the environment, and returns cfg unchanged otherwise. The log file is
// opened at most once per process and shared across all TLS listeners
// (HTTPS/LDAPS/RDP), appending so multiple runs don't clobber each other.
func tlsConfigWithKeyLog(cfg *tls.Config) *tls.Config {
	path := os.Getenv("SSLKEYLOGFILE")
	if path == "" {
		return cfg
	}
	sslKeyLogOnce.Do(func() {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			core.LogError("SSLKEYLOGFILE: cannot open %s: %v", path, err)
			return
		}
		sslKeyLogFile = f
		core.LogInfo("SSLKEYLOGFILE: logging TLS secrets to %s", path)
	})
	if sslKeyLogFile != nil {
		cfg.KeyLogWriter = sslKeyLogFile
	}
	return cfg
}
