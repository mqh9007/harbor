# Changelog — Harbor (OpenPak Switch emulator, based on Eden)

Only OpenPak's changes are listed; everything else is upstream Eden. `git log` stays the
source of truth. Tags are `vX.Y.Z`; rc tags never build.

## v0.4.2 — 2026-12-21

- Fix Android ARM64 NCE boot hang affecting Splatoon 2, Splatoon 3, and other 64-bit NVN titles introduced in `v0.4.1` (`openpak/prds#699`):
  - In `KProcess::LoadModule` (`src/core/hle/kernel/k_process.cpp`), keep `nvn_hle_code_segment` guest `KPageTable` permission `None` before applying host `Read|Execute` under NCE (and decouple it from `patch.size != 0`), preventing `SetProcessMemoryPermission` from revoking `PROT_READ | PROT_EXEC` back to `PROT_NONE` and trapping games in an infinite `SIGSEGV` loop on `nvnBootstrapLoader`.
  - Gate per-frame diagnostic NVN hooks (`nvnTextureInitialize`, `nvnBufferInitialize`, `nvnQueueSubmitCommands`, `nvnCommandBufferBeginRecording`) behind `HARBOR_NVN_HLE_LOG=1`, keep trampoline host offsets 8-byte aligned inside `codeset.memory`, and guard `RegisterGpuOnlyRange` against non-page-aligned pool bounds (`src/core/nvn_hle.cpp`, `src/core/memory.cpp`, `docs/harbor/nvn-hle-perf.md`).
- Add 720p30 OPST v1 LAN live streaming to the OpenPak Community App (`src/core/stream/`, `openpak/prds#686`).
- Add Diablo II: Resurrected v1.0.35.0 built-in game server trust patch and normalize v1.0.34 build ID (`src/core/file_sys/openpak_builtin_patches.cpp`, `openpak/prds#678`).

## v0.4.1 — 2026-12-20

- Remove unused `default_motion_panning_sensitivity` constant in `src/input_common/drivers/mouse.cpp` to fix Android NDK Clang `-Werror,-Wunused-const-variable`, shipping the complete 7-platform release (Linux x86_64/aarch64, Windows x86_64/arm64, macOS arm64, Android legacy/mainline) with all `v0.4.0` NVN HLE, load-time, HOME menu, and desktop mouse-to-stick/gyro changes (`openpak/prds#649`).

## v0.4.0 — 2026-12-20

- Add cross-platform per-process NVN HLE interception (`src/core/nvn_hle.{h,cpp}`, `src/core/loader/nso.cpp`, `src/core/memory.{h,cpp}`, `src/core/arm/nce/patcher.{h,cpp}`) to track `CPU_NO_ACCESS` GPU-only memory pools and skip redundant host `mprotect` write-tracking page faults and CPU readback checks (enabled by default; disable with `HARBOR_NVN_HLE=0`, verbose logs with `HARBOR_NVN_HLE_LOG=1`; `openpak/prds#649`).
- Improve load times and runtime throughput across platforms:
  - Reuse `thread_local ShaderPools` in Vulkan pipeline cache builds, avoid blocking startup on `SerializeVulkanPipelineCache`, and throttle UI progress callbacks outside the cache lock (`src/video_core/renderer_vulkan/vk_pipeline_cache.cpp`).
  - Use a 512 KiB buffered stream and pre-reserved hash maps for shader environment deserialization (`src/video_core/shader_environment.cpp`).
  - Use lock-free POSIX `pread()` (`IOFile::ReadAt`) for concurrent read-only VFS reads on Linux/macOS/Android and a per-file `io_mutex` on Windows (`src/common/fs/file.{h,cpp}`, `src/core/file_sys/vfs/vfs_real.{h,cpp}`).
  - Defer OpenSSL IV setup per direction in `AESCipher` (`src/core/crypto/aes_util.cpp`), combine `UpdatePagesCachedCountNoLock` updates into a single atomic `fetch_add` (`src/core/device_memory_manager.inc`), cache NSP/XCI desktop list metadata and skip desktop list population on direct `-g` launches (`src/qt_common/game_list/worker.cpp`, `src/yuzu/main_window.cpp`), and fix SDL3 `SDL_AppInit`/`SDL_AppEvent` lifecycle in `yuzu_cmd` (`src/yuzu_cmd/yuzu.cpp`).
- Fix HOME menu (`qlaunch`) stutter and per-title overrides:
  - Cache NACP, language entries, raw icons, and sanitized 174x174 JPEG icons in `IReadOnlyApplicationControlDataInterface` so opening and scrolling **All Software** avoids repeated `PatchRomFS` + JPEG decode/resize/re-encode passes.
  - Re-apply `Settings::UpdateRescalingInfo(program_id)` and `GameSettings::LoadOverrides(program_id, ...)` in `Core::System::NotifyApplicationChanged` when launching titles from HOME so Splatoon 2/3's 1x native resolution lock and per-title GPU overrides take effect.
- Add desktop Mouse → Right Stick & SixAxis Gyro camera panning (`Ctrl+F9` to engage while playing, `Esc` / `Ctrl+F9` / focus loss to release; native Wayland `zwp_pointer_constraints_v1` `ONESHOT` + `zwp_relative_pointer_manager_v1` via `src/yuzu/wayland_pointer_lock.{h,cpp}`, X11/Windows cursor centering, and automatic Player 1 / Handheld stick + physically consistent pitch/yaw/gravity gyro bridges in `EmulatedController` and `Mouse`).
- Add `InitialDataMac` master-key generation fallback (`1..20`) and mismatch diagnostics (`title_id`, `stream_key_gen`, `aad_zero`) in `TransferManager::OpenImporter` (`src/core/hle/service/filesystem/fsp/save_transfer/transfer_service.cpp`).

## v0.3.29 — 2026-12-20

- Add built-in `S3PrivateXpIps` ExeFS patch (`src/core/file_sys/openpak_builtin_patches.cpp`, `openpak_builtin_patches_s3_pbxp.inc`) for Splatoon 3 (`0100C2500FC20000`, `v12.0.1`, build `90550D9101B015325E1A1C2D4195ADB462422D52`) matching `openpak/switch-patcher`'s `openpak_s3_private_xp` so 2–8 player Private Battles award normal XP, Cash, Weapon Licenses, Gear EXP, Catalog, and Weapon Freshness when OpenPak is enabled (`openpak/prds#624`).
- Implement `ISslConnection::Poll` (`ssl` cmd 14) in `src/core/hle/service/ssl/ssl.cpp` using `SSLConnectionBackend::Pending()` and `Network::Poll()` with bounded wait so libHttpClient WebSocket clients (e.g., Minecraft Legends NetherNet signaling) observe TLS read/write readiness instead of spinning on a stubbed zero-event response (`openpak/prds#648`).

## v0.3.28 — 2026-12-20

- Fix macOS ARM64 build against newer Vulkan headers where `VkMetalSurfaceCreateInfoEXT::pLayer` is non-const `CAMetalLayer*` (`src/video_core/vulkan_common/vulkan_surface.cpp`), shipping the full multi-platform release (Linux x86_64/aarch64, Windows x86_64/arm64, macOS arm64, Android legacy/mainline) including the `v0.3.27` Splatoon 2/3 graphical fixes.

## v0.3.27 — 2026-12-20

- Fix Splatoon 2 and Splatoon 3 graphical corruption and backport post-2026-10-24 upstream Eden and downstream Switch emulator graphics/sync fixes (`openpak/prds#644`):
  - Realign non-4-byte-multiple vertex buffer strides via a bounded compute pass (`vulkan_change_buffer_stride.comp`) and align vertex strides in fixed pipeline state, dynamic vertex input, and vertex buffer bindings on AMD and Samsung Xclipse GPUs (fixes stretched 3D geometry and horizontal corruption in Splatoon 3 on desktop RADV and Android Xclipse RADV).
  - Re-record `vkCmdSetVertexInputEXT` whenever any active vertex stream's stride changes even after `BindGraphicsVertexBuffers` clears `Dirty::VertexBuffers`, preventing stale strides on dynamic vertex input pipelines.
  - Derive `layer_stride` for layered color/depth render targets with `array_pitch == 0` and multi-layer joined images to prevent zero-size swizzle crashes in Splatoon 2 (`texture_cache_stride_selftest`).
  - Enforce native 1x internal resolution for Splatoon 2 (US/EU/JP) and Splatoon 3 without modifying the user's saved global resolution setting so ink coverage, turf points, and special gauge remain accurate.
  - Keep occlusion query samples across command-buffer submits at High GPU accuracy (`CounterClose` instead of `CounterReset`).
  - Backport 23 upstream Eden `video_core` / `shader_recompiler` fixes since 2026-10-24 (`#4512`, `#4528`, `#4546`, `#4551`, `#4558`, `#4565`, `#4591`, `#4635`, `#4639`, `#4654`, `#4701`, `#4736`, `#4759`, `#4807`, `#4820`, `#4839`, `#4843`, `#4858`, `#4859`, `#4861`, `#4862`, `#4893`, `#4904`) including `VK_EXT_depth_clip_enable`, async shader side-effect preservation (Vulkan shader cache v19), `WAIT_FOR_IDLE` memory barrier, `TextureCache::QueuePreemptiveDownload` / `ReinterpretImage` fixes, storage buffer base tracking stopping at `U1` truth values, occlusion query publication ordering, and `SynchronizeBuffer` GPU-modified range underflow protection.

## v0.3.26 — 2026-12-20

- Fix real-firmware friend presence and Penne push delivery for Private Battles and joinable sessions (`openpak/prds#641`):
  - Implement `arp:r` cmd 5 (`ListApplicationInstanceId`) in `src/core/hle/service/glue/arp.{h,cpp}` returning live registered application process IDs so real firmware `friends` (`010000000000000E`) detects the running game and publishes `PLAYING` (state 2) with its full `appField` instead of `INACTIVE`.
  - Wire `acc:e:u1` / `acc:e:u2` cmd 101 (`GetUserStateChangeNotifier`) in `src/core/hle/service/acc/{acc,profile_manager}.{h,cpp}` to a live callback-backed `INotifier` that signals on open-user changes (and immediately when a profile is already open in direct-boot sessions).
  - Return the OpenPak device account ID from `acc` `AaGetDeviceAccountId` and yield host-side `OpenPak::Session` REST presence PATCHes while real firmware `friends` owns presence (`src/core/openpak/session.{h,cpp}`, `src/core/hle/service/am/applet_manager.cpp`).
  - Link signed-in profiles with real firmware `npns` (`npns:s` cmd 35 `LinkNsaId` / cmd 37 `RelinkNsaId`) in `OpenPak::GuestClient::LinkPenneAccounts` so `nx-penne` maps the console account Uid and delivers addressed `presence_updated` and friend notifications to Harbor.
- Implement `sfdnsres` `GetNameInfoRequest` (cmd 7) and `GetNameInfoRequestWithOptions` (cmd 13) in `src/core/hle/service/sockets/sfdnsres.{h,cpp}` matching the Switch SDK IPC layouts, preventing PlayFab Party / Unreal Engine `getnameinfo()` calls from failing with an unimplemented service command error when joining online sessions (e.g., Grounded).

## v0.3.25 — 2026-12-18

- Fixed Harbor Linux portable builds (`linux-x86_64.tar.zst` / `linux-aarch64.tar.zst`) failing to initialize Vulkan (`An error occurred initializing the video core.`) on Steam Deck (SteamOS 3.9.5) and other modern Mesa Linux hosts:
  - Excluded Mesa/DRI-shared XCB/X11 and driver-shared runtime libraries (`libxcb-dri2`, `libxcb-dri3`, `libxcb-glx`, `libxcb-present`, `libxcb-randr`, `libxcb-shm`, `libxcb-sync`, `libxcb-xfixes`, `libxshmfence`, `libXau`, `libXdmcp`, `libelf`, `libzstd`) from `scripts/harbor/bundle-linux.sh` so Ubuntu 24.04's older `libxcb-dri3.so.0` no longer shadows the host library and breaks `libvulkan_radeon.so` (`xcb_dri3_import_syncobj_checked`).
  - Switched the Linux CI portability smoke test in `.github/workflows/harbor-build.yml` to `public.ecr.aws/ubuntu/ubuntu:24.04` (preventing Docker Hub challenge failures that dropped `linux-x86_64.tar.zst` from `v0.3.24`) and added assertions verifying `libxcb-dri3.so*` is not bundled and `libqxcb.so` resolves cleanly.
  - Updated the `ErrorVideoCore` dialog's log-access link in `src/yuzu/main_window.cpp` to point to OpenPak's diagnostics documentation.

## v0.3.24 — 2026-12-15

- Fixed a Windows crash when switching controller input to Keyboard in the Harbor menu:
  - Marshaled Harbor menu controller edits (`UseDevice`, `RestoreDefaults`, button/stick/power bindings, connection toggles, and configuration-mode switches) onto the Qt GUI thread with shutdown-safe synchronization so controller reloads and `qt-config.ini` saves never race with `UpdateEngine::PumpEvents()`, `SDLDriver::PumpEvents()`, or keyboard events.
  - Made `HarborMenu::KeyName()` and `HarborMenu::PlatformDarkTheme()` thread-safe without calling `QKeySequence::NativeText` or `QGuiApplication::styleHints()` off the GUI thread.
  - Synchronized `Common::Input::InputDevice` callback assignment/dispatch, `EmulatedController` motion/output device reloads, and `SDLDriver::GetInputDevices()`, and added a multi-threaded regression check to `harbor_setup_selftest`.

## v0.3.22 — 2026-12-15

- Fixed a desktop shutdown deadlock when an applet unregisters while the emulator is waiting for it to exit. Direct game tests also stop the OpenPak heartbeat before account data is released.

## v0.3.21 — 2026-12-14

- Fixed a false “Not Found” when retrying a PICO PARK private lobby search after leaving the previous error on screen. Harbor resets the timer on recognized game builds so you can retry from the online menu.

## v0.3.20 — 2026-12-13

- Added developer checks for authenticated multiplayer relay paths and an optional lab build for testing with OpenPak. Standard builds keep the experimental broker disabled. This release does not enable NAT F gameplay.

## v0.3.19 — 2026-12-13

- Runtime controller selection & Windows config save fix (`openpak/prds#214`):
  - Fixed a Windows crash (`std::filesystem::filesystem_error`) in `ISystemSettingsServer::StoreSettingsFile` caused by an unguarded `std::filesystem::rename` during back-to-back NAND settings saves triggered by `RefreshTime()`; `StoreSettingsFile` now uses `std::error_code` with transient retry on sharing locks.
  - Stopped `HarborMenu`'s `save_config` hook from running `ApplySettings()` / `RefreshTime()` when saving controller/display/audio edits (preventing Harbor from crashing before `qt-config.ini` was written while `harbor-input.json` already saved), and made `MainWindow::OnSaveConfig()` persist `qt-config.ini` before calling `ApplySettings()`.
  - Fixed a GUI/menu thread race in `CheckControllers()` while the Harbor Menu is open, batched `InputMapping::Apply()` into a single `ReloadInput()` per controller instead of 52, and populated default motion mappings when selecting a controller.

## v0.3.17 — 2026-12-13

- Windows boot/onboarding OOM crash fix (`openpak/prds#213`):
  - Fixed Dynarmic x86_64 eagerly committing the entire JIT code cache (`512 MiB` × 4 cores × 10+ concurrent firmware sysmodules ≈ 22–28 GiB Windows commit charge) on startup, which caused silent crashes (`0xe06d7363` / `Xbyak::Error "can't alloc"`) on boot or when opening applets during Switch initial setup. `BlockOfCode` now reserves address space lazily on Windows (`MEM_RESERVE`) and commits 64 KiB chunks on demand via `EnsureMemoryCommitted`, fixing the `committed_size` member initialization order before `ConstantPool`.
  - Right-sized Dynarmic JIT code caches by process type (`16 MiB` for firmware sysmodules, `64 MiB` for system/library applets, full `512 MiB`/`128 MiB` for games) across both A64 and A32 backends, cutting Windows HOME boot commit charge from ~26+ GiB to ~300 MiB and reducing Windows ARM64/macOS/Linux virtual memory pressure.

## v0.3.16 — 2026-12-13

- Desktop onboarding & controls guidance (`openpak/prds#208`):
  - Added a floating controls popover rendered directly over the console screen (bottom-right) listing Harbor's hotkeys with live Dock (`F6`) and Joy-Con (`F7`) status. Auto-shows during Switch initial setup (`starter`) with a setup tip (`F7` to detach Joy-Con, `F6` to dock/undock) and briefly on first HOME boot; toggleable anytime via `F3` or the Harbor Menu (`F1`).
  - Added immediate on-screen toast confirmations when toggling Docked/Handheld (`F6`) or Joy-Con attach/detach (`F7`).
  - Added a desktop shortcuts summary row on the Harbor setup wizard's Ready screen.

## v0.3.15 — 2026-12-12

- Windows onboarding F10 freeze (`openpak/prds#205`):
  - Suppressed Win32 `WM_SYSKEYDOWN`/`WM_SYSKEYUP` (`VK_F10`) → `WM_SYSCOMMAND(SC_KEYMENU)` modal menu freezes in both the Harbor setup wizard (`SDL_SetWindowsMessageHook`) and the Qt6 console window (`QAbstractNativeEventFilter`), and kept the disabled 0-height `QMenuBar` hidden after leaving fullscreen.
  - Prevented `F10` (`ForceTerminateApplication`) from killing Switch initial setup (`AppletId::Starter`, `0100000000001012`) mid-onboarding.
  - Explicitly start desktop consoles in handheld mode (with handheld controller attached) before Switch initial setup completes, overriding Eden's desktop `Docked` default so onboarding doesn't stall on "remove the console from the dock".

## v0.3.14 — 2026-12-12

- Setup wizard: accept firmware `22.5.0`, `23.0.0`, `23.0.1`, `23.5.0`, and `23.6.0` cleanly without a version warning (other versions remain installable with a warning) (`openpak/prds#204`)

## v0.3.13 — 2026-12-12

- CI/packaging: completed and verified portable desktop release builds across all platforms — Linux `x86_64` & `aarch64` (`.tar.zst`), Windows `x86_64` & `arm64` (`.zip`), macOS `arm64` (`.dmg`), and Android (`legacy` & `mainline` APKs) — with Harbor icons/branding, dependency audits, SHA-256 checksums, build manifests, and native smoke tests (`openpak/prds#199`)
- Portability fixes: macOS Clang/LP64/Darwin socket & CoreGraphics link fixes, MSVC x64/ARM64 macro/intrinsics/runtime (`/MD`) and dynarmic ARM64 fixes

## v0.3.12 — 2026-12-12

- CI/packaging: initial portable Linux aarch64, Windows x86_64 & arm64, and macOS arm64 release workflow scaffolding (`openpak/prds#199`)

## v0.3.8 — 2026-11-29

- fsp save transfer: `ArchiveWriter::SetAad` now invalidates any cached meta chunk ciphertext so real firmware `olsc` (which reads chunk 0 during its progress-size pass before calling `SetExportInitialDataAad`) uploads meta bytes whose CMAC matches `GetInitialDataMac` (`openpak/prds#178`); added regression check and `GetDatagramStats` stub in `harbor-openpak-check`

## v0.3.7 — 2026-11-05

- Test harness: `OPENPAK_DUMP_STRINGS` (with `threads`) scans a guest program's memory for text, UTF-16 or ASCII, to read
  exception messages and stack traces a Unity title never logs; `run-desktop.sh` passes it and `OPENPAK_DUMP_SCAN` on

## v0.3.6 — 2026-11-05

- fsp: ISaveDataDivisionExporter::SuspendExport and ISaveDataTransferManagerVersion2 CancelSuspendingImport answer success (olsc no longer raises 2511-8191 over HOME)

## v0.3.5 — 2026-11-04

- Account: authorization request shared with the title, Nintendo Account fingerprint, open
  context returns the application manager
- nsd/set: NAS service settings answered empty and logged; nim told to skip application
  authentication on shop access
- OpenPak connect retried on a fresh socket, also for timeouts; brightness persists

## v0.3.4 — 2026-11-03

- Account id_token and LoadOpenContext fixes

## v0.3.3 — 2026-11-02

- HOME-menu emulator on real firmware modules; OpenPak network profile and sign-in
