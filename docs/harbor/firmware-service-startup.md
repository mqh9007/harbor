<!-- SPDX-FileCopyrightText: 2026 tobagin -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# Firmware service startup investigation

The S25 FE RC3 High-accuracy log contains 532 warning/error occurrences with 151
unique messages, including parameter variations. These are observations, not 151
independently diagnosed bugs.

## Services reported as not registered

| Services | Guest firmware owner | Observation |
| --- | --- | --- |
| friend:u, friend:v, friend:m, friend:s | friends, 010000000000000E | Probed during boot; HLE intentionally yields these names to installed firmware. |
| bcat:u, bcat:s | bcat, 010000000000000C | Boot deferrals; later BCAT network activity is present. |
| prepo:u, prepo:s | bcat, 010000000000000C | Boot deferrals; later prepo settings and task activity are present. |
| olsc:s | olsc, 010000000000003E | Boot deferrals; registration timing needs explicit logging. |
| npns:s | npns, 010000000000002F | Boot deferrals, followed by a separate fatal at about 25 seconds. |

All not-registered warnings in this capture occur before 7.1 seconds. This alone
does not prove every provider later registered successfully. The follow-up logs
guest service registrations with owner program IDs, elapsed time from the first
pending lookup, and retry counts. Lookups that keep retrying still warn every 30 seconds; session shutdown also
reports unresolved names even if no further retry occurred.
Access checks now precede port lookup: firmware clients probe lower-privilege
names deliberately, and access-denied probes must not be counted as missing
providers. NPDM diagnostics distinguish expected firmware-owned names from names
with no configured provider. No substitute service is registered over guest
firmware as part of this change.

## Confirmed contract mismatches

- ARP reader commands 1, 2 and 3 changed in HOS 10. Harbor's old table interpreted
  modern command 3 process IDs as title IDs for a control-property lookup. The new
  table follows the installed firmware version and implements instance lookup and
  command 6 (GetMicroApplicationInstanceId). Harbor uses process IDs for its
  application instance IDs, resolving metadata through each live process's program
  ID. Process properties carry ProgramIndex and follow the HOS 17 size change.
  The legacy reader table remains available for older firmware. Modern ARP writer
  registration/update interfaces are outside this correction and remain incomplete.
- BGTC task command 200 is EnableStayHalfAwake. The npns client wrapper at
  NSO offset 0x4DF70 invokes vtable slot 0x98 with no input payload and aborts on
  failure; the captured fatal immediately follows Harbor's unimplemented response.
  The follow-up accepts the enable request on the task object and exposes its
  state to command 103. Harbor still reports full-awake operation; this does not
  implement console hardware sleep or wake-on-WLAN.

Contracts: [Glue services](https://switchbrew.org/wiki/Glue_services).
Firmware binary excerpts remain in local investigation scratch, not in this repo.

## Remaining observations

- The OpenPak duplicate-device-identity rejection clears later in the capture;
  it does not establish a persistent identity failure.
- SSL command 36 is GetSessionTicket (HOS 20+), per
  [SSL services](https://switchbrew.org/wiki/SSL_services). Its response format
  and backend session-ticket handling still need investigation. NIFM commands
  43/57 also remain unimplemented. The installed npns client wrappers at NSO
  offsets 0x8F1C0 and 0x8F2E0 both marshal one 32-bit input through the same IPC
  helper; timeout validation and wake behavior need further tracing. NIFM 43 is
  documented as SetWowlDelayedWakeTime and 57 as SetWowlTcpKeepAliveTimeout:
  [Network Interface services](https://switchbrew.org/wiki/Network_Interface_services).
- Account resource-cache refresh command 132 remains unimplemented; it needs a
  real asynchronous refresh with account availability/error propagation.
- Missing NACP/control data and base RomFS on system programs are not evidence
  that Splatoon 3 content is damaged. Their loader paths need classification by
  program type before changing severity or inventing metadata.
- The absent optional TAS directory, audio underruns, power-state acknowledgment
  timeouts, stubbed kernel info and the remaining hardware-facing service calls
  have not been corrected by this patch.
- The shader fallback and the root cause of the retained NCE cache protection
  remain under investigation. Neither is proven to cause the rendering artifacts.

All changed Android translation units compile. Device acceptance remains pending.

## RC4 device result and follow-up

RC4 confirms registration of every previously listed missing service, including
friends, BCAT, prepo, OLSC and NPNS. ARP control-property lookup errors no longer
appear in the captured startup. BGTC 200 succeeds, after which npns reaches
command 102 and fatals on its unimplemented response. The installed firmware
wrapper at NSO offset 0x4DED0 returns a boolean and aborts on error. The follow-up
answers false: Harbor retains its host network and does not emulate radio sleep.

Splatoon 3 artifacts remain in the captured RC4 run (Low accuracy). The earlier
black screen captures did not establish a deadlock: later GPU diagnostics show
ongoing draws and dispatches. High-accuracy game acceptance remains outstanding.

## RC5 follow-up

The later RC5 capture reaches BGTC EnableStayHalfAwake at 605 seconds, passes
command 102, then fatals on missing command 101 (GetOperationMode). An earlier
73-second capture did not exercise this path and was insufficient acceptance.
Operation-mode values remain under investigation in the installed glue module.

NIFM wake setters 43 and 57 have candidate handlers. Both marshal one 32-bit
value in the installed npns client. Their values are retained as guest network
configuration, with no host radio-wake or TCP socket changes. Only system/admin
NIFM sessions register these handlers. This emulates configuration acceptance;
hardware wake behavior and undocumented validation limits remain unsupported.
The changed NIFM Android translation unit compiles successfully.

The installed glue implementation resolves GetOperationMode via functions
0x13AF50 -> 0x13DDE0 and returns 3 when enable_halfawake is false. The candidate
reports that disabled mode because Harbor has no hardware half-awake support;
WillStayHalfAwakeInsteadSleep consequently answers false even after task enable.
The enable request is retained but does not override global availability.

The configured TAS directory is created when absent before path validation.
Existing non-directory or inaccessible targets still report failure. This removes
the first-run missing-directory error without changing other configured paths.

## Account resource refresh candidate

Manager commands 131/132 now return a real OpenPakAsyncContext on the shared
worker. Command 132's seconds threshold uses a successful per-user monotonic
refresh timestamp; zero forces a request. The job checks cancellation before
and after the network operation, confirms the linked account ID, parses users/me,
requires a usable birthday, and updates the names and profile fields consumed by
136. It does not overwrite cache contents on malformed or failed responses.

## Real-firmware friends presence and Penne account linking

Real firmware `friends` (`010000000000000E`) tracks the running application by
waiting on `acc:e:u1` command 101 (`GetUserStateChangeNotifier`), listing open
users, and enumerating live application instance IDs via `arp:r` command 5
(`ListApplicationInstanceId`) before querying launch/control properties.
Without `arp:r` command 5 and a live user-state-change notifier, `friends` kept
its internal running flag cleared and downgraded `UpdateUserPresence` declarations
(such as Splatoon 2 Private Battle `appField` announcements) from `PLAYING` to
`INACTIVE`. Harbor now implements `arp:r` command 5, signals the `acc:e:u1` /
`acc:e:u2` user-state-change notifier on open-user changes (and immediately when
an active profile is already open in direct-boot sessions), returns the OpenPak
device account ID from `AaGetDeviceAccountId`, and yields host-side REST presence
updates while real firmware `friends` is running.

Because Harbor serves `acc` in HLE rather than running firmware `account`, real
firmware `npns` (`010000000000002F`) never received `npns:s` command 35
(`LinkNsaId`) / command 37 (`RelinkNsaId`), leaving `nx-penne` without a
console-account Uid mapping for push notifications. `GuestClient::LinkPenneAccounts`
now binds each signed-in profile's 16-byte Uid and BAAS `id_token` on `npns:s`
after `PublishDigitalTwin`.

OAuth credentials from successful future linkage/setup flows are retained only
in the existing secret store, scoped by firmware user. No credential or users/me
response is logged. An older link without a retained credential, an expired
credential, or a mismatched resource returns the existing resource-cache-missing
result through the async object. Token renewal/relinking remains necessary for
such users; no credential is synthesized from a BAAS token. This candidate has
compiled on Android but successful network refresh and guest cancellation still
need runtime acceptance with an eligible linked user.
