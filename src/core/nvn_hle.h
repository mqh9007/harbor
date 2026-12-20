// SPDX-FileCopyrightText: Copyright 2026 OpenPak Harbor
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "common/common_types.h"

namespace Kernel {
struct CodeSet;
class KProcess;
class KThread;
} // namespace Kernel

namespace Core {

class System;

class NvnHle final {
public:
    static constexpr u32 SvcPreBase = 0x100;
    static constexpr u32 SvcPostBase = 0x200;
    static constexpr u32 MaxHookSlots = 64;
    static constexpr u32 StubSize = 32;
    static constexpr u32 CodePageSize = 0x1000;
    static constexpr u32 DataPageSize = 0x1000;
    static constexpr u32 TotalExtraBytes = CodePageSize + DataPageSize;

    // NVN memory pool flag bits (from NVN ABI).
    static constexpr u32 NvnMemoryPoolCpuNoAccess = 0x00000001u;
    static constexpr u32 NvnMemoryPoolCpuUncached = 0x00000002u;
    static constexpr u32 NvnMemoryPoolCpuCached = 0x00000004u;
    static constexpr u32 NvnMemoryPoolCpuAccessMask =
        NvnMemoryPoolCpuNoAccess | NvnMemoryPoolCpuUncached | NvnMemoryPoolCpuCached;
    static constexpr u32 NvnMemoryPoolVirtual = 0x00000200u;

    enum class HookSlot : u32 {
        BootstrapLoader = 0,
        DeviceGetProcAddress = 1,
        MemoryPoolBuilderSetDefaults = 2,
        MemoryPoolBuilderSetStorage = 3,
        MemoryPoolBuilderSetFlags = 4,
        MemoryPoolInitialize = 5,
        MemoryPoolFinalize = 6,
        TextureInitialize = 7,
        BufferInitialize = 8,
        QueueSubmitCommands = 9,
        CommandBufferBeginRecording = 10,
        Count,
    };

    explicit NvnHle(System& system_);
    ~NvnHle();

    NvnHle(const NvnHle&) = delete;
    NvnHle& operator=(const NvnHle&) = delete;

    /// Returns true if experimental NVN HLE interception is enabled.
    static bool IsEnabled();

    /// Returns true if verbose per-lookup NVN HLE logging is enabled.
    static bool IsVerboseLogging();

    /// Returns true if `imm` belongs to the NVN HLE hypercall SVC range.
    static constexpr bool IsHypercall(u32 imm) noexcept {
        return (imm >= SvcPreBase && imm < SvcPreBase + MaxHookSlots) ||
               (imm >= SvcPostBase && imm < SvcPostBase + MaxHookSlots);
    }

    /// Reset all tracked NVN state and emit a telemetry summary if active.
    void Reset();

    /// Scans a 64-bit NSO image for an exported `nvnBootstrapLoader` symbol.
    /// If found, reserves 2 extra pages at the end of `codeset` (1 RX trampoline page,
    /// 1 RW target pointer page) and updates `image_size`. On the load pass
    /// (`load_into_process == true`), populates the stubs, rewrites `.dynsym` st_value,
    /// and binds this NvnHle instance to the trampoline region.
    bool TryPatchNso(Kernel::KProcess* process, Kernel::CodeSet& codeset, u32& image_size,
                     u32 module_start, VAddr load_base, bool load_into_process,
                     std::string_view module_name);

    /// Dispatches a hypercall SVC from `Kernel::Svc::Call64`.
    void HandleHypercall(Kernel::KThread* thread, u32 imm, std::span<u64, 8> args);

private:
    struct BuilderState {
        VAddr memory = 0;
        u64 size = 0;
        u32 flags = 0;
    };

    struct PoolState {
        VAddr memory = 0;
        u64 size = 0;
        u32 flags = 0;
        bool registered_gpu_only = false;
    };

    struct PendingCall {
        HookSlot slot{};
        VAddr arg0 = 0;
        VAddr arg1 = 0;
        std::string lookup_name;
    };

    struct ProcessState {
        VAddr code_va = 0;
        VAddr data_va = 0;
        std::array<VAddr, MaxHookSlots> installed_targets{};
        std::unordered_map<VAddr, BuilderState> builders;
        std::unordered_map<VAddr, PoolState> pools;
    };

    static bool IsPrePostSlot(HookSlot slot) noexcept;
    static std::optional<HookSlot> MatchProcName(std::string_view name) noexcept;
    static void EmitTrampolinePage(std::span<u8> code_page);

    std::string ReadGuestCString(Kernel::KProcess* process, VAddr addr, size_t max_len = 128) const;
    VAddr InstallHookTarget(Kernel::KProcess* process, HookSlot slot, VAddr real_target);
    void HandlePre(Kernel::KThread* thread, HookSlot slot, std::span<u64, 8> args);
    void HandlePost(Kernel::KThread* thread, HookSlot slot, std::span<u64, 8> args);

    System& system;

    mutable std::mutex mutex;
    bool active = false;
    std::unordered_map<Kernel::KProcess*, ProcessState> process_states;
    std::unordered_map<Kernel::KThread*, std::vector<PendingCall>> pending_calls;

    std::atomic<u64> proc_lookups{0};
    std::atomic<u64> hooked_procs{0};
    std::atomic<u64> pool_init_total{0};
    std::atomic<u64> pool_init_gpu_only{0};
    std::atomic<u64> pool_gpu_only_bytes{0};
    std::atomic<u64> pool_finalize_total{0};
    std::atomic<u64> texture_init_total{0};
    std::atomic<u64> buffer_init_total{0};
    std::atomic<u64> queue_submit_total{0};
    std::atomic<u64> cmdbuf_begin_total{0};
};

} // namespace Core
