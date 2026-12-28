# Upstream issue triage (lgandx/Responder)

A review of all 213 issues (18 open, 195 closed as of 2026-12-28) filed against
the original Python [Responder](https://github.com/lgandx/Responder), to see
which apply to this Go rewrite. Re-run this triage periodically as upstream
gets new issues.

## Already fixed by the Go rewrite (structural - nothing to do)

- **Unicode/encoding bugs** (#29, #65, #77, #146): string index errors, hashes
  lost on usernames with spaces/non-English characters. `core/ntlm.go`'s
  `DecodeUTF16LE` uses Go's native `unicode/utf16`, not Python2/3 byte-string
  slicing.
- **`:` in a captured password breaking the output line** (#255): go-responder
  hex-encodes every hash component before formatting `user::domain:...`, so
  embedded `:`/binary data can't corrupt the line.
- **Python2→3 porting debt** (#137, #172, #179, #197, #223, #241 - UserDict,
  MutableMapping, byte-vs-str comparisons, `os.geteuid` attribute errors): N/A,
  no Python runtime.
- **sqlite3 "database is locked" / can't open** (#129, #173, #234, #293, #337):
  go-responder's credential DB is an in-process JSON file (`core/logger.go`
  `SaveCapture` + `internal/db`), not sqlite3 - no multi-process file-lock
  contention.
- **mDNS thread exhaustion under load** (#348 - `RuntimeError: can't start new
  thread`): `poisoner/mdns.go` processes packets via goroutines, which don't
  exhaust OS threads the way Python's thread-per-packet model did.
- **Packaging/dependency issues** (#196, #214, #227, #242, #248 - netifaces/
  sqlite3; #104, #120, #124, #165, #175, #192, #228, #330 - Python3 migration/
  pyproject; #237 - pipx): N/A, single static Go binary, zero dependencies.
- **OS/environment quirks** (~30 issues: WSL, AlmaLinux, macOS, resolvectl,
  netifaces failures, permission errors under specific distros): not
  applicable to a statically-linked Go binary.

## Applicable bugs - worth auditing in go-responder

- **#195 (open)** "parses broken/uncrackable NTLMv2 hashes" - audit
  `core/ntlm.go:ParseNTLMAuthenticate`'s field-offset bounds checks against
  the specific malformed Type3 messages reported upstream; not yet fuzzed.
- **#323 (open)** A `WWW-Authenticate: Negotiate` header (instead of `NTLM`)
  can cause clients to skip authentication, silently losing the hash - check
  `server/http.go`/`https.go` always offer plain NTLM.
- **#161 (open)** DCE-RPC doesn't handle `wmic`/Impacket `rpcmap` traffic -
  `server/dcerpc.go` only handles a single BIND/AUTH3 context, no
  alter-context/multiple-bind support; likely still reproducible.
- **#252 (open)** HTTP_Proxy throws an exception on timeout instead of a
  clean client error - check `server/proxy.go`'s timeout handling.
- **#314/#208/#187/#259** `DontRespondTo`/`DontRespondToName` failing for
  IPv4/IPv6/hostnames - `core/filter.go` looks correct on inspection but
  hasn't been specifically tested against IPv6 source addresses.
- **#322 (open)** quiet mode doesn't silence "skipped" log lines - go-responder
  has no `-Q`/quiet flag at all yet; if added, make sure skip/dedup messages
  respect it.

## Feature requests - portable, not yet in go-responder

- **#344 (open)** SMTP AUTH method downgrade (force LOGIN/PLAIN instead of
  NTLM) - `server/smtp.go` currently only offers `AUTH NTLM`.
- **#263** LDAPS / LDAP-over-TLS - `server/ldap.go` is plaintext/SASL only.
- **#157** `SSLKEYLOGFILE` support for debugging HTTPS/LDAPS capture -
  straightforward with Go's `crypto/tls` (`Config.KeyLogWriter`).
- **#296 (open)** display the hostname of the device under test alongside
  captures.
- **#299 (open)** MySQL handshake capture - see README's feature-parity table;
  upstream itself never implemented this, so there's no reference to port
  from, but it would be a new (not ported) feature if wanted.

## Feature requests already implemented in go-responder

- **#79/#142** IP/CIDR target filtering - done (`RespondTo`/`DontRespondTo`
  with CIDR + ranges, see `core/filter.go`).
- **#53** run without any poisoner - `-no-*` flags per poisoner/server.
- **#149** NTLMv1 downgrade tied only to SMB1 - go-responder's `-lm` applies
  uniformly to all protocols via `BuildNTLMChallenge`, not SMB1-gated.

## Not applicable / not worth porting

- All **MultiRelay** issues (#1, 16, 19, 22, 24, 37-40, 50, 54, 56, 73, 76, 78,
  81, 119, 141, 147, 151, 162, 168, 170, 178, 200, 292) - relay is deliberately
  delegated to impacket's `ntlmrelayx.py` (see README, "Pairing with
  ntlmrelayx").
- **RunFinger**/**Icmp-Redirect** issues (#44, 60, 84, 126, 271, 103, 183) -
  standalone recon tools, not ported (see README feature-parity table).
- **QUIC/SMB-over-QUIC** (#309, 313, 316) and **Serve-Exe/Serve-Html/custom
  WPAD script** (#41, 93, 277) - explicitly out of scope.
- A handful of noise issues (jokes, donation requests, trolling) - skipped.
- Remaining closed issues not listed above are usage questions, duplicates,
  or environment-specific reports with no code implication.
