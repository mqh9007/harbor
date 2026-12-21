# Performance, NVN HLE, and Desktop Mouse Camera

Summary of the runtime performance optimizations, HOME menu fixes, and desktop mouse-camera support merged in Harbor `v0.4.0` (`openpak/prds#649`).

## NVN HLE Memory Pool Interception

- **Files:** `src/core/nvn_hle.{h,cpp}`, `src/core/loader/nso.cpp`, `src/core/hle/kernel/{code_set.h,k_process.cpp,svc.cpp}`, `src/core/memory.{h,cpp}`, `src/core/arm/nce/patcher.{h,cpp}`.
- Hooks exported 64-bit `nvnBootstrapLoader` symbols via an appended trampoline + target-table page pair per `Kernel::KProcess*` (isolated across `qlaunch` and launched games).
- Intercepts `nvnMemoryPoolBuilderSet*`, `nvnMemoryPoolInitialize`, and `nvnMemoryPoolFinalize` to track `NVN_MEMORY_POOL_FLAGS_CPU_NO_ACCESS` pools (`gpu_only`) and skip redundant host `mprotect` write-tracking page faults and CPU readback checks on GPU-only pools in `Core::Memory::Memory`.
- Enabled by default; set `HARBOR_NVN_HLE=0` (or `false` / `off`) to disable, and `HARBOR_NVN_HLE_LOG=1` for verbose hook logging and per-frame telemetry hooks (`nvnTextureInitialize`, `nvnBufferInitialize`, `nvnQueueSubmitCommands`, `nvnCommandBufferBeginRecording`).
- Under Dynarmic, the trampoline page keeps guest permission `Read` so Nintendo's `rtld` `CodeStatic` RX module scanner does not treat it as a separate NSO. Under ARM64 NCE (`HAS_NCE`), `Patcher` patches its hypercall SVCs in `PostData` mode (modules > 127 MiB are skipped), and `KProcess::LoadModule` keeps guest `KPageTable` permission `None` before applying host `Read|Execute` (independent of `patch.size`) so `SetProcessMemoryPermission` never revokes `PROT_EXEC` to `PROT_NONE`.

## Load-Time, Shader Cache, VFS, and Crypto Optimizations

- **Vulkan pipeline cache (`src/video_core/renderer_vulkan/vk_pipeline_cache.cpp`):** Reuses `thread_local ShaderPools` across worker builds, runs `SerializeVulkanPipelineCache` without blocking game startup, throttles UI progress callbacks outside the cache mutex, and logs total load time.
- **Shader deserialization (`src/video_core/shader_environment.cpp`):** Uses a 512 KiB buffered `std::ifstream`, `peek() != EOF`, and pre-reserved hash maps.
- **Lock-free VFS reads (`src/common/fs/file.{h,cpp}`, `src/core/file_sys/vfs/vfs_real.{h,cpp}`):** Uses POSIX `pread()` via `IOFile::ReadAt` for concurrent read-only VFS reads on Linux/macOS/Android, with a per-file `io_mutex` on Windows.
- **Crypto (`src/core/crypto/aes_util.cpp`):** Defers OpenSSL IV setup per direction and caches cipher block size.
- **Device memory (`src/core/device_memory_manager.inc`):** Combines `UpdatePagesCachedCountNoLock` updates into a single atomic `fetch_add`.
- **Desktop startup (`src/qt_common/game_list/worker.cpp`, `src/yuzu/main_window.cpp`):** Caches NSP/XCI title/icon metadata via `GetGameListCachedObject` and skips desktop list population on direct `-g` launches.
- **CLI runner (`src/yuzu_cmd/yuzu.cpp`):** Fixes SDL3 `SDL_AppInit` / `SDL_AppEvent` return values (`SDL_APP_CONTINUE`) and moves `InputSubsystem` lifetime into `SdlState`.

## HOME Menu Fixes

- **All Software icon/title cache (`src/core/hle/service/ns/read_only_application_control_data_interface.cpp`):** Caches NACP, language entry, raw icon, and sanitized 174x174 JPEG per `application_id` so opening or scrolling HOME's **All Software** view avoids repeated `PatchRomFS` + `stb_image` decode/resize/re-encode passes.
- **Per-title overrides from HOME (`src/core/core.cpp`):** `Core::System::NotifyApplicationChanged` now re-applies `Settings::UpdateRescalingInfo(program_id)` and `GameSettings::LoadOverrides(program_id, ...)` when launching a title from `qlaunch`, ensuring per-title GPU overrides and Splatoon 2/3 1x native resolution lock apply on HOME launches as well as direct launches.

## Desktop Mouse → Right Stick & SixAxis Gyro

- **Files:** `src/yuzu/wayland_pointer_lock.{h,cpp}`, `src/yuzu/CMakeLists.txt`, `src/yuzu/bootmanager.{h,cpp}`, `src/yuzu/main_window.cpp`, `src/input_common/drivers/mouse.{h,cpp}`, `src/hid_core/frontend/emulated_controller.{h,cpp}`.
- Pressing `Ctrl+F9` while a game is running engages mouse camera control (native Wayland `zwp_pointer_constraints_v1` `LIFETIME_ONESHOT` + `zwp_relative_pointer_manager_v1` on Linux Wayland; cursor centering on X11/Windows). Never auto-locks on focus enter or click; pressing `Esc`, pressing `Ctrl+F9` again, losing focus, or closing the game immediately unlocks and resets panning.
- Automatically bridges relative mouse movement on Player 1 / Handheld to both Right Stick (`mouse_rstick_device`) and physically consistent SixAxis pitch/yaw gyro + tilted gravity vector (`mouse_motion_device`), preserving keyboard and physical gamepad bindings.

## Cloud Save Transfer

- **`src/core/hle/service/filesystem/fsp/save_transfer/transfer_service.cpp`:** `TransferManager::OpenImporter` now checks `InitialDataMac` across master-key generations `1..20` if `StreamKeyGeneration` (5) mismatches, and logs `title_id`, `stream_key_gen`, and `aad_zero` on failure.
