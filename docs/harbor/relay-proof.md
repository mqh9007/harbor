# UDP relay transport checks

These checks exercise OpenPak's OPR1 socket proof. Retail games use Pia,
which does not implement OPR1. Ordinary emulator sessions are unchanged.
No grant is loaded unless the BSD self-check is explicitly enabled.

Build the standalone POSIX client with C++20 and OpenSSL. Run from Harbor
with TMPDIR set to a local scratch directory.

```sh
c++ -std=c++20 -Isrc tools/relay-selfcheck.cpp -lcrypto -o "$TMPDIR/relay-selfcheck"
export HARBOR_RELAY_TEST_CLIENT="$TMPDIR/relay-selfcheck"
```

From the connectivity checkout, run `go test -count=1 -run TestHarborTransport .`.
The harness starts two clients. Each receives only its own grant on stdin
and connects to loopback. The same binary also works with Switch NEX's
`tools/test-pair-relay.sh` for matchmaking admission and teardown tests.

To include the guest BSD layer, build the desktop CMake target
`harbor_relay_selftest`. The driver calls
`Service::Sockets::BSD_USA::RunSelfCheck()` and exits with zero on success.
Set HARBOR_BSD_TEST_CLIENT to that driver for the connectivity TestHarborBSD
case. The test creates a private short-lived file for two synthetic players
and sets HARBOR_RELAY_CHECK_FILE. Its three whitespace-separated fields are
the loopback relay port followed by two distinct 32-byte keys in hex.
The two guest descriptors each complete their own proof before exchanging
payloads in both directions. The normal desktop self-check entry point is
HARBOR_BSD_SELFCHECK=1. Never supply real player credentials in the file.

The remaining gameplay integration needs authenticated per-player grant
delivery, socket selection and a game test on separate networks. Do not
distribute backend credentials to an emulator.
