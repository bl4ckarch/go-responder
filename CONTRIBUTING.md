# Contributing to go-responder

This project captures/relays credentials on networks you are authorized to
test. Contributions are welcome, but every PR goes through the checklist
below before merge - this keeps a credential-capture tool from quietly
gaining a backdoor, a flaky protocol fix, or an untested footgun.

## Before you open a PR

1. **Build and test both targets.** This project ships a Linux and a Windows
   binary (see `Makefile`), and the two have tripped each other up before
   (raw `syscall` types differ between `int` on Unix and `syscall.Handle` on
   Windows - see `internal/poisoner/rawsock_unix.go` / `rawsock_windows.go`
   for the pattern to follow if you touch raw sockets).

   ```
   go build ./...
   GOOS=windows CGO_ENABLED=0 go build ./...
   go vet ./...
   go test ./...
   ```

   All four must be clean. A PR that only builds on the author's OS is not
   mergeable as-is.

2. **Add tests that exercise the actual bug/feature**, not just a build
   check. Every `serve*`/`poison*` network listener in this codebase has a
   matching `Handle*`/`Parse*`/`Build*` function that takes raw bytes in and
   returns a result, specifically so the protocol logic is unit-testable
   without root or a live interface - follow that pattern (see any existing
   `*_test.go` for the shape). If you're fixing a parser bug, your test
   should fail on the old code and pass on the new one; paste that before/
   after in the PR description if it's not obvious.

3. **Cite the spec.** For protocol-correctness fixes (RFC-mandated flags,
   byte offsets, packet framing), link the RFC/MS-* doc section and quote the
   relevant sentence. "I tested it against Windows and it worked" is good
   evidence but isn't by itself a reason a fix is *correct* - a reviewer
   needs to be able to check the claim against the spec, not just rerun your
   test.

4. **Never commit binaries.** `release/*` is a build output, not something a
   PR should modify. A PR that adds or changes files under `release/` should
   be rejected or have that change stripped before merge - nobody can
   meaningfully code-review a binary diff, and this is the single biggest
   supply-chain risk for a tool like this (anyone running it has root-level
   network access). If a maintainer wants updated release binaries, they get
   rebuilt from source after merge, not shipped inside the PR.

## Reviewer checklist

Work through this in order; stop and request changes as soon as one item
fails.

- [ ] `go build ./...` and `GOOS=windows CGO_ENABLED=0 go build ./...` both
      succeed.
- [ ] `go vet ./...` is clean.
- [ ] `go test ./...` passes, and the diff doesn't delete/weaken an existing
      test to make it pass.
- [ ] **No binary files added or modified** (`git diff --stat` should show
      no changes under `release/` or any other `.exe`/no-extension binary
      blob). If there are any, that's an automatic request-for-changes.
- [ ] **No raw syscalls without a build-tag split**, unless the platform is
      already scoped by the file (`_linux.go`/`_windows.go`/`//go:build`).
      `int(fd)` vs `syscall.Handle(fd)` is the classic way this silently
      breaks the Windows build - see `internal/poisoner/rawsock_*.go`.
- [ ] **No new outbound network calls** to anything other than the address
      the server/poisoner is actively handling (no telemetry, no "phone
      home", no fetching remote code). Grep the diff for `http.Get`,
      `http.Post`, `net.Dial` to a literal non-loopback/non-RFC1918 host, and
      question any hit.
- [ ] **No `os/exec`** unless the PR is specifically about adding a feature
      that needs to shell out (there currently is none - this is a static
      Go binary on purpose).
- [ ] For a claimed protocol bug fix: the PR description names the RFC/spec
      section, and the diff's before/after matches what that section says.
      If you can't verify this yourself, say so explicitly when approving -
      "looks plausible, didn't verify against spec" is an honest review,
      silence implying you checked is not.
- [ ] For a new capture server/poisoner: it follows the existing pattern
      (a `Serve*(ifaceIP net.IP)` goroutine entrypoint + a separate,
      directly-testable `Handle*`/`Parse*` function; capture via
      `core.SaveCapture`/`core.SaveCleartext`, never writing credentials
      anywhere else).
- [ ] Coverage didn't regress: run `go test ./... -cover` before and after
      and compare per-package percentages.
- [ ] No `Co-Authored-By` or other attribution lines naming an AI assistant
      were added to commits (project convention - keep commit authorship to
      actual humans).

## Scope notes

Some things are **deliberately** not implemented - see the feature-parity
table in [README.md](README.md#feature-parity-with-upstream-responder) and
[docs/UPSTREAM-ISSUES.md](docs/UPSTREAM-ISSUES.md) before proposing to add
them back:

- Built-in NTLM relay (`MultiRelay.py` equivalent) - pair with impacket's
  `ntlmrelayx.py` instead.
- QUIC/HTTP3, standalone recon tools (RunFinger/Icmp-Redirect/DNSUpdate/
  FindSQLSrv), HTTP server payload-serving options (`Serve-Exe`/
  `Serve-Html`/custom WPAD script/`HTMLToInject`).

If you think one of these should be reconsidered, open an issue to discuss
the design first - these were skipped for stated reasons (scope, portability,
or "upstream itself doesn't actually implement this"), not by oversight.
