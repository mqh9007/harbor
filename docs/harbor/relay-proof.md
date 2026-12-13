# UDP relay transport checks

These checks exercise OpenPak's OPR1 socket proof. Retail games use Pia,
which does not implement OPR1. Ordinary emulator sessions are unchanged.
File-based grants are read only by the explicit BSD self-check.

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

## Automatic lab routing

Configure a desktop test build with `-DHARBOR_RELAY_LAB=ON`. The default
build excludes the worker. Build target `harbor_relay_route_check` for the
standalone test. Set HARBOR_ROUTE_CLIENT to its absolute path for the
Switch NEX two-client test. The test supplies synthetic logins and all
three runtime settings. No game, firmware or account is required.

For a controlled emulator run, set HARBOR_RELAY_LAB_TITLE to the server's
exact title slug, HARBOR_RELAY_LAB_IP to its single advertised UDP relay
IPv4 address and HARBOR_RELAY_LAB_PORT to the loopback broker port. For a
remote server, forward the broker port to localhost over a private tunnel.
Use an isolated machine or network namespace. The broker trusts the local
environment. Never put real credentials in the test driver or a log.

The active user's login token derives a title-specific credential. The
worker sends only the derived credential to loopback, polls for its own
grants, retries socket proofs, and keeps each verified UDP socket open.
The guest's existing IP redirect hook maps the exact bound relay station
to a dedicated loopback port and restores its source address on recvfrom.
The first local sender is pinned for the lifetime of that route. Direct
stations are untouched. Poll failure expires local routes after two seconds.
Sign-out stops the workers. Unset the settings and restart to disable.

The test driver emulates addressed UDP traffic. Retail validation still
needs the game to select the advertised station. Connected UDP, changing
the player or guest source socket mid-match, and a live Windows build
remain outside this test. Never distribute backend tokens to Harbor.
