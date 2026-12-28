# Upstream issue triage (lgandx/Responder)

A review of all 213 issues (18 open, 195 closed as of 2026-12-28) filed against
the original Python [Responder](https://github.com/lgandx/Responder), to see
which apply to this Go rewrite. Re-run this triage periodically as upstream
gets new issues.

## Resolved in go-responder

- **#344** SMTP AUTH method downgrade - `server/smtp.go` now advertises and
  handles `AUTH LOGIN`/`AUTH PLAIN` in addition to NTLM (all three on by
  default, since this captures credentials from clients that can't do NTLM
  at all - the issue's own example was a network printer - instead of just
  weakening security). `-smtp-auth <list>` restricts which mechanisms are
  advertised, for deliberate downgrade testing.
- **#263** LDAPS / LDAP-over-TLS - `server/ldaps.go` listens on 636 and
  feeds the existing `HandleLDAP` bind logic (no duplicated protocol code).
  `-no-ldaps` to disable.
- **#157** `SSLKEYLOGFILE` support - `server/tlsutil.go`'s
  `tlsConfigWithKeyLog` wires `tls.Config.KeyLogWriter` to the env var,
  applied to HTTPS, LDAPS and RDP's CredSSP TLS tunnel.
- **#296** Display hostname of the device under test - `ParseNTLMAuthenticate`
  now extracts the NTLM Type3 message's Workstation field; shown as a new
  "Host" line in the capture card via `SaveCaptureWithHost`. Implemented in
  the shared NTLM parser rather than SMB-only (as the upstream patch
  proposed), so every protocol that authenticates via NTLM benefits, not
  just SMB.
- **#161** DCE-RPC not handling wmic/Impacket rpcmap - `server/dcerpc.go` had
  no case for `ALTER_CONTEXT` (ptype 0x0e), which both tools send for
  additional interfaces on an existing connection instead of a second BIND;
  the PDU was silently dropped. Added `ALTER_CONTEXT`/`alter_context_resp`
  handling, including issuing an NTLM challenge there if the client defers
  auth to it.
- A related, previously-undiagnosed bug found while auditing **#195**
  ("parses broken/uncrackable NTLMv2 hashes"): go-responder reused one
  fixed NTLM challenge for the entire process lifetime in random mode,
  unlike upstream's per-connection `RandomChallenge()`. `GetChallenge()`
  now returns a fresh random value per call unless `-c` gave a fixed one.
  This isn't necessarily upstream's exact historical bug (that issue has no
  attached pcap and stalled), but it's a real gap closed, and a step toward
  not making the same mistake class upstream may have hit.

## Audited - confirmed not applicable, with regression tests added

- **#195** NTLMv2 parse robustness - `ParseNTLMAuthenticate`'s bounds checks
  were audited directly and hardened with adversarial-offset and 200-case
  fuzz tests; no panics or data corruption found. The original report's
  exact root cause can't be reproduced without its pcap (never provided
  upstream, issue stalled).
- **#323** `WWW-Authenticate: Negotiate` causing missed hashes - confirmed
  go-responder's HTTP/HTTPS/WinRM/Proxy servers only ever advertise plain
  `NTLM`, never `Negotiate`, on every code path. Regression test added.
- **#252** HTTP proxy timeout throwing an exception - not applicable
  structurally: every read error in `HandleProxy` (timeout, EOF, or
  otherwise) is handled identically via a plain `return`, never a panic.
  Go's error-return idiom doesn't have Python's unhandled-exception-on-
  timeout failure mode.
- **#314/#208/#187/#259** `DontRespondTo`/`DontRespondToName` failing for
  IPv4/IPv6/hostnames - audited and confirmed correct for all three, with
  5 new tests including the literal IPv6 range example from Responder.conf's
  own comment.
- **#322** quiet mode not silencing "skipped" messages - go-responder has no
  `-Q`/quiet flag at all; the closest equivalent (filter/dedup skip
  messages) already only print under `-v`, so there's no noise to silence
  by default.

## Feature requests - portable, not yet in go-responder

- **#296's MySQL mention / #299** MySQL handshake capture - see README's
  feature-parity table: upstream itself never implemented this (only a
  config toggle and a DNS SRV record), so there's no reference to port from.
  Would be a new feature, not a port, if wanted.

## Feature requests already implemented in go-responder

- **#79/#142** IP/CIDR target filtering - done (`RespondTo`/`DontRespondTo`
  with CIDR + ranges, see `core/filter.go`).
- **#53** run without any poisoner - `-no-*` flags per poisoner/server.
- **#149** NTLMv1 downgrade tied only to SMB1 - go-responder's `-lm` applies
  uniformly to all protocols via `BuildNTLMChallenge`, not SMB1-gated.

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
