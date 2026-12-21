// SPDX-FileCopyrightText: Copyright 2026 OpenPak Harbor
// SPDX-License-Identifier: GPL-3.0-or-later

#include <cstdlib>
#include <cstring>
#include <optional>
#include <string_view>

#include "common/common_funcs.h"
#include "common/elf.h"
#include "common/logging.h"
#include "common/settings.h"
#include "core/core.h"
#include "core/hle/kernel/code_set.h"
#include "core/hle/kernel/k_process.h"
#include "core/hle/kernel/k_thread.h"
#include "core/hle/kernel/kernel.h"
#include "core/memory.h"
#include "core/nvn_hle.h"

namespace Core {

namespace {

using namespace Common::ELF;

struct ModuleHeaderLocation {
    u32 version;
    u32 header_offset;
    u32 version_offset;
};
static_assert(sizeof(ModuleHeaderLocation) == 0x0C);

struct ModuleHeader {
    u32 signature;
    u32 dynamic_offset;
    u32 bss_start_offset;
    u32 bss_end_offset;
    u32 exception_info_start_offset;
    u32 exception_info_end_offset;
    u32 module_offset;
    u32 relro_start_offset;
    u32 full_relro_end_offset;
    u32 nx_debug_link_start_offset;
    u32 nx_debug_link_end_offset;
    u32 note_gnu_build_id_start_offset;
    u32 note_gnu_build_id_end_offset;
};
static_assert(sizeof(ModuleHeader) == 0x34);

struct FoundSymbol {
    size_t sym_offset_in_image = 0;
    u64 st_value = 0;
};

/// Finds an exported 64-bit dynamic symbol inside an NSO module image (starting at module_start).
std::optional<FoundSymbol> FindExportedDynamicSymbol64(std::span<const u8> image,
                                                       std::string_view target_name) {
    if (image.size() < sizeof(ModuleHeaderLocation)) {
        return std::nullopt;
    }

    ModuleHeaderLocation loc{};
    std::memcpy(&loc, image.data(), sizeof(loc));
    if (loc.header_offset + sizeof(ModuleHeader) > image.size()) {
        return std::nullopt;
    }

    ModuleHeader hdr{};
    std::memcpy(&hdr, image.data() + loc.header_offset, sizeof(hdr));
    if (hdr.signature != Common::MakeMagic('M', 'O', 'D', '0')) {
        return std::nullopt;
    }

    u64 strtab_offs = 0;
    u64 symtab_offs = 0;
    u64 syment_size = 0;
    u64 dyn_offs = static_cast<u64>(loc.header_offset) + hdr.dynamic_offset;

    while (dyn_offs + sizeof(Elf64_Dyn) <= image.size()) {
        Elf64_Dyn dyn{};
        std::memcpy(&dyn, image.data() + dyn_offs, sizeof(dyn));
        dyn_offs += sizeof(Elf64_Dyn);
        if (dyn.d_tag == ElfDtNull) {
            break;
        }
        if (dyn.d_tag == ElfDtStrtab) {
            strtab_offs = dyn.d_un.d_ptr;
        } else if (dyn.d_tag == ElfDtSymtab) {
            symtab_offs = dyn.d_un.d_ptr;
        } else if (dyn.d_tag == ElfDtSyment) {
            syment_size = dyn.d_un.d_val;
        }
    }

    // Require explicit 64-bit Elf64_Sym entry size (24 bytes) so 32-bit NSOs are ignored
    // identically across both layout pass and load pass.
    if (strtab_offs == 0 || symtab_offs == 0 || syment_size != sizeof(Elf64_Sym) ||
        symtab_offs >= strtab_offs || strtab_offs >= image.size()) {
        return std::nullopt;
    }

    for (u64 sym_offs = symtab_offs; sym_offs + sizeof(Elf64_Sym) <= strtab_offs;
         sym_offs += syment_size) {
        Elf64_Sym sym{};
        std::memcpy(&sym, image.data() + sym_offs, sizeof(sym));
        if (sym.st_shndx == 0 || sym.st_value == 0) {
            continue;
        }
        const u64 name_offs = strtab_offs + sym.st_name;
        if (name_offs >= image.size()) {
            continue;
        }
        const char* name_ptr = reinterpret_cast<const char*>(image.data() + name_offs);
        const size_t max_len = image.size() - static_cast<size_t>(name_offs);
        const size_t name_len = strnlen(name_ptr, max_len);
        if (std::string_view{name_ptr, name_len} == target_name) {
            return FoundSymbol{
                .sym_offset_in_image = static_cast<size_t>(sym_offs),
                .st_value = sym.st_value,
            };
        }
    }
    return std::nullopt;
}

constexpr u32 EncodeSvc(u32 imm16) noexcept {
    return 0xD4000001u | ((imm16 & 0xFFFFu) << 5);
}

constexpr u32 EncodeLdrX16Literal(s32 byte_delta) noexcept {
    const u32 imm19 = static_cast<u32>(byte_delta >> 2) & 0x7FFFFu;
    return 0x58000010u | (imm19 << 5);
}

constexpr u32 InstStpFpLrPre = 0xA9BF7BFDu;   // STP X29, X30, [SP, #-16]!
constexpr u32 InstLdpFpLrPost = 0xA8C17BFDu;  // LDP X29, X30, [SP], #16
constexpr u32 InstBlrX16 = 0xD63F0200u;       // BLR X16
constexpr u32 InstBrX16 = 0xD61F0200u;        // BR X16
constexpr u32 InstRet = 0xD65F03C0u;          // RET
constexpr u32 InstNop = 0xD503201Fu;          // NOP

} // namespace

NvnHle::NvnHle(System& system_) : system{system_} {}

NvnHle::~NvnHle() {
    Reset();
}

bool NvnHle::IsEnabled() {
    static const bool enabled = [] {
        const char* env = std::getenv("HARBOR_NVN_HLE");
        if (!env || env[0] == '\0') {
            return true;
        }
        return std::strcmp(env, "0") != 0 && std::strcmp(env, "false") != 0 &&
               std::strcmp(env, "off") != 0;
    }();
    return enabled;
}

bool NvnHle::IsVerboseLogging() {
    static const bool verbose = [] {
        const char* env = std::getenv("HARBOR_NVN_HLE_LOG");
        return env != nullptr && std::strcmp(env, "1") == 0;
    }();
    return verbose;
}

bool NvnHle::IsPrePostSlot(HookSlot slot) noexcept {
    switch (slot) {
    case HookSlot::BootstrapLoader:
    case HookSlot::DeviceGetProcAddress:
    case HookSlot::MemoryPoolInitialize:
        return true;
    default:
        return false;
    }
}

std::optional<NvnHle::HookSlot> NvnHle::MatchProcName(std::string_view name) noexcept {
    if (name == "nvnDeviceGetProcAddress") {
        return HookSlot::DeviceGetProcAddress;
    }
    if (name == "nvnMemoryPoolBuilderSetDefaults") {
        return HookSlot::MemoryPoolBuilderSetDefaults;
    }
    if (name == "nvnMemoryPoolBuilderSetStorage") {
        return HookSlot::MemoryPoolBuilderSetStorage;
    }
    if (name == "nvnMemoryPoolBuilderSetFlags") {
        return HookSlot::MemoryPoolBuilderSetFlags;
    }
    if (name == "nvnMemoryPoolInitialize") {
        return HookSlot::MemoryPoolInitialize;
    }
    if (name == "nvnMemoryPoolFinalize") {
        return HookSlot::MemoryPoolFinalize;
    }
    if (IsVerboseLogging()) {
        if (name == "nvnTextureInitialize") {
            return HookSlot::TextureInitialize;
        }
        if (name == "nvnBufferInitialize") {
            return HookSlot::BufferInitialize;
        }
        if (name == "nvnQueueSubmitCommands") {
            return HookSlot::QueueSubmitCommands;
        }
        if (name == "nvnCommandBufferBeginRecording") {
            return HookSlot::CommandBufferBeginRecording;
        }
    }
    return std::nullopt;
}

void NvnHle::EmitTrampolinePage(std::span<u8> code_page) {
    std::memset(code_page.data(), 0, code_page.size());
    auto* words = reinterpret_cast<u32*>(code_page.data());

    for (u32 slot = 0; slot < static_cast<u32>(HookSlot::Count); ++slot) {
        const auto hook_slot = static_cast<HookSlot>(slot);
        const u32 stub_byte_off = slot * StubSize;
        const u32 target_byte_off = CodePageSize + slot * static_cast<u32>(sizeof(u64));
        u32* s = words + (stub_byte_off / sizeof(u32));

        if (IsPrePostSlot(hook_slot)) {
            const s32 ldr_delta = static_cast<s32>(target_byte_off - (stub_byte_off + 8));
            s[0] = InstStpFpLrPre;
            s[1] = EncodeSvc(SvcPreBase + slot);
            s[2] = EncodeLdrX16Literal(ldr_delta);
            s[3] = InstBlrX16;
            s[4] = EncodeSvc(SvcPostBase + slot);
            s[5] = InstLdpFpLrPost;
            s[6] = InstRet;
            s[7] = InstNop;
        } else {
            const s32 ldr_delta = static_cast<s32>(target_byte_off - (stub_byte_off + 4));
            s[0] = EncodeSvc(SvcPreBase + slot);
            s[1] = EncodeLdrX16Literal(ldr_delta);
            s[2] = InstBrX16;
            s[3] = InstNop;
            s[4] = InstNop;
            s[5] = InstNop;
            s[6] = InstNop;
            s[7] = InstNop;
        }
    }
}

void NvnHle::Reset() {
    bool was_active = false;
    {
        std::scoped_lock lk{mutex};
        was_active = active;
        active = false;
        process_states.clear();
        pending_calls.clear();
    }

    if (was_active) {
        u64 skipped = 0;
        if (auto* app_proc = system.Kernel().ApplicationProcess()) {
            auto& mem = app_proc->GetMemory();
            skipped = mem.GetGpuOnlyMprotectSkipped();
            mem.ClearGpuOnlyRanges();
        }
        LOG_INFO(Core,
                 "[NVN_HLE] Summary: lookups={}, hooked={}, pools={} (gpu_only={}, {:.1f} MiB, "
                 "finalized={}), tex_init={}, buf_init={}, queue_submits={}, cmdbuf_begins={}, "
                 "mprotect_skipped={}",
                 proc_lookups.load(), hooked_procs.load(), pool_init_total.load(),
                 pool_init_gpu_only.load(),
                 static_cast<double>(pool_gpu_only_bytes.load()) / (1024.0 * 1024.0),
                 pool_finalize_total.load(), texture_init_total.load(), buffer_init_total.load(),
                 queue_submit_total.load(), cmdbuf_begin_total.load(), skipped);
    }

    proc_lookups.store(0);
    hooked_procs.store(0);
    pool_init_total.store(0);
    pool_init_gpu_only.store(0);
    pool_gpu_only_bytes.store(0);
    pool_finalize_total.store(0);
    texture_init_total.store(0);
    buffer_init_total.store(0);
    queue_submit_total.store(0);
    cmdbuf_begin_total.store(0);
}

bool NvnHle::TryPatchNso(Kernel::KProcess* process, Kernel::CodeSet& codeset, u32& image_size,
                         u32 module_start, VAddr load_base, bool load_into_process,
                         std::string_view module_name) {
    if (!IsEnabled()) {
        return false;
    }

#ifdef HAS_NCE
    // Under ARM64 NCE, only attach NVN trampolines when the module stays within the
    // 128 MiB relative-branch range (PostData mode) so Split/PreText layouts are unaffected.
    if (Settings::IsNceEnabled() && image_size + TotalExtraBytes > 0x07F00000U) {
        return false;
    }
#endif

    if (module_start >= codeset.memory.size()) {
        return false;
    }

    const size_t head_len =
        codeset.zero_size != 0 ? codeset.zero_offset : codeset.memory.size();
    if (module_start >= head_len) {
        return false;
    }

    auto image = std::span<u8>{codeset.memory.data() + module_start, head_len - module_start};
    const auto found = FindExportedDynamicSymbol64(image, "nvnBootstrapLoader");
    if (!found) {
        return false;
    }

    // Keep trampoline and target-table host offsets 8-byte aligned inside codeset.memory
    // (preserving head + zero_size == code_addr) so u32* instruction patching never hits
    // unaligned accesses when an NSO's .data size is not a multiple of 8 bytes.
    const size_t align_pad = (8 - (codeset.memory.size() & 7)) & 7;
    if (align_pad != 0 && codeset.zero_size >= align_pad) {
        codeset.memory.resize(codeset.memory.size() + align_pad, 0);
        codeset.zero_offset += align_pad;
        codeset.zero_size -= align_pad;
    }

    const u32 code_addr = image_size;
    const u32 data_addr = image_size + CodePageSize;
    const size_t code_offset = codeset.memory.size();
    const size_t data_offset = code_offset + CodePageSize;

    codeset.nvn_hle_code_segment.offset = code_offset;
    codeset.nvn_hle_code_segment.addr = code_addr;
    codeset.nvn_hle_code_segment.size = CodePageSize;

    codeset.nvn_hle_data_segment.offset = data_offset;
    codeset.nvn_hle_data_segment.addr = data_addr;
    codeset.nvn_hle_data_segment.size = DataPageSize;

    codeset.memory.resize(codeset.memory.size() + TotalExtraBytes, 0);
    image_size += TotalExtraBytes;

    // Emit the trampoline stubs on BOTH layout pass (!load_into_process) and load pass so
    // ARM64 NCE's PatchText() sees every hypercall SVC during the layout pass too.
    EmitTrampolinePage(std::span<u8>{codeset.memory.data() + code_offset, CodePageSize});

    if (!load_into_process) {
        return true;
    }

    const VAddr real_bootstrap_va = load_base + module_start + found->st_value;
    std::memcpy(codeset.memory.data() + data_offset, &real_bootstrap_va, sizeof(real_bootstrap_va));

    // Rewrite nvnBootstrapLoader's .dynsym st_value so rtld/nn::ro resolves to slot 0 stub.
    const size_t sym_pos = module_start + found->sym_offset_in_image;
    Elf64_Sym patched_sym{};
    std::memcpy(&patched_sym, codeset.memory.data() + sym_pos, sizeof(patched_sym));
    patched_sym.st_value = static_cast<u64>(code_addr - module_start);
    std::memcpy(codeset.memory.data() + sym_pos, &patched_sym, sizeof(patched_sym));

    {
        std::scoped_lock lk{mutex};
        active = true;
        auto& st = process_states[process];
        st.code_va = load_base + code_addr;
        st.data_va = load_base + data_addr;
        st.installed_targets.fill(0);
        st.installed_targets[static_cast<u32>(HookSlot::BootstrapLoader)] = real_bootstrap_va;
        st.builders.clear();
        st.pools.clear();
    }

    LOG_INFO(Core,
             "[NVN_HLE] Hooked nvnBootstrapLoader in module '{}' (orig={:#x}, stub={:#x}, "
             "table={:#x})",
             module_name, real_bootstrap_va, load_base + code_addr, load_base + data_addr);
    return true;
}

std::string NvnHle::ReadGuestCString(Kernel::KProcess* process, VAddr addr, size_t max_len) const {
    if (!process || addr == 0) {
        return {};
    }
    auto& mem = process->GetMemory();
    std::string out;
    out.reserve(48);
    for (size_t i = 0; i < max_len; ++i) {
        const u8 ch = mem.Read8(addr + i);
        if (ch == 0) {
            break;
        }
        out.push_back(static_cast<char>(ch));
    }
    return out;
}

VAddr NvnHle::InstallHookTarget(Kernel::KProcess* process, HookSlot slot, VAddr real_target) {
    if (!process) {
        return real_target;
    }
    const u32 idx = static_cast<u32>(slot);
    VAddr stub_va = 0;
    VAddr write_addr = 0;
    bool need_write = false;
    {
        std::scoped_lock lk{mutex};
        auto it = process_states.find(process);
        if (it == process_states.end()) {
            return real_target;
        }
        auto& st = it->second;
        stub_va = st.code_va + static_cast<u64>(idx) * StubSize;
        if (real_target == 0 || real_target == stub_va) {
            return stub_va;
        }
        if (st.installed_targets[idx] != real_target) {
            st.installed_targets[idx] = real_target;
            write_addr = st.data_va + static_cast<u64>(idx) * sizeof(u64);
            need_write = true;
            hooked_procs.fetch_add(1, std::memory_order_relaxed);
        }
    }
    if (need_write) {
        process->GetMemory().Write64(write_addr, real_target);
    }
    return stub_va;
}

void NvnHle::HandleHypercall(Kernel::KThread* thread, u32 imm, std::span<u64, 8> args) {
    if (imm >= SvcPreBase && imm < SvcPreBase + MaxHookSlots) {
        HandlePre(thread, static_cast<HookSlot>(imm - SvcPreBase), args);
    } else if (imm >= SvcPostBase && imm < SvcPostBase + MaxHookSlots) {
        HandlePost(thread, static_cast<HookSlot>(imm - SvcPostBase), args);
    }
}

void NvnHle::HandlePre(Kernel::KThread* thread, HookSlot slot, std::span<u64, 8> args) {
    Kernel::KProcess* process = thread ? thread->GetOwnerProcess() : nullptr;
    switch (slot) {
    case HookSlot::BootstrapLoader: {
        std::string name = ReadGuestCString(process, args[0]);
        proc_lookups.fetch_add(1, std::memory_order_relaxed);
        std::scoped_lock lk{mutex};
        pending_calls[thread].push_back(PendingCall{
            .slot = slot,
            .arg0 = args[0],
            .arg1 = 0,
            .lookup_name = std::move(name),
        });
        break;
    }
    case HookSlot::DeviceGetProcAddress: {
        std::string name = ReadGuestCString(process, args[1]);
        proc_lookups.fetch_add(1, std::memory_order_relaxed);
        std::scoped_lock lk{mutex};
        pending_calls[thread].push_back(PendingCall{
            .slot = slot,
            .arg0 = args[0],
            .arg1 = args[1],
            .lookup_name = std::move(name),
        });
        break;
    }
    case HookSlot::MemoryPoolBuilderSetDefaults: {
        if (!process) {
            return;
        }
        const VAddr builder = args[0];
        std::scoped_lock lk{mutex};
        process_states[process].builders[builder] = BuilderState{};
        break;
    }
    case HookSlot::MemoryPoolBuilderSetStorage: {
        if (!process) {
            return;
        }
        const VAddr builder = args[0];
        const VAddr memory = args[1];
        const u64 size = args[2];
        std::scoped_lock lk{mutex};
        auto& b = process_states[process].builders[builder];
        b.memory = memory;
        b.size = size;
        break;
    }
    case HookSlot::MemoryPoolBuilderSetFlags: {
        if (!process) {
            return;
        }
        const VAddr builder = args[0];
        const u32 flags = static_cast<u32>(args[1]);
        std::scoped_lock lk{mutex};
        process_states[process].builders[builder].flags = flags;
        break;
    }
    case HookSlot::MemoryPoolInitialize: {
        std::scoped_lock lk{mutex};
        pending_calls[thread].push_back(PendingCall{
            .slot = slot,
            .arg0 = args[0],
            .arg1 = args[1],
            .lookup_name = {},
        });
        break;
    }
    case HookSlot::MemoryPoolFinalize: {
        if (!process) {
            return;
        }
        const VAddr pool_addr = args[0];
        pool_finalize_total.fetch_add(1, std::memory_order_relaxed);
        PoolState state{};
        bool found = false;
        {
            std::scoped_lock lk{mutex};
            auto& pools = process_states[process].pools;
            if (auto it = pools.find(pool_addr); it != pools.end()) {
                state = it->second;
                pools.erase(it);
                found = true;
            }
        }
        if (found && state.registered_gpu_only) {
            process->GetMemory().UnregisterGpuOnlyRange(state.memory, state.size);
        }
        break;
    }
    case HookSlot::TextureInitialize:
        texture_init_total.fetch_add(1, std::memory_order_relaxed);
        break;
    case HookSlot::BufferInitialize:
        buffer_init_total.fetch_add(1, std::memory_order_relaxed);
        break;
    case HookSlot::QueueSubmitCommands: {
        const u64 submits = queue_submit_total.fetch_add(1, std::memory_order_relaxed) + 1;
        if (submits == 120 || submits == 600 || (submits % 1200) == 0) {
            const u64 skipped = process ? process->GetMemory().GetGpuOnlyMprotectSkipped() : 0;
            LOG_INFO(Core,
                     "[NVN_HLE] Live (submits={}): pools={} (gpu_only={}, {:.1f} MiB), "
                     "tex_init={}, buf_init={}, cmdbuf_begins={}, mprotect_skipped={}",
                     submits, pool_init_total.load(), pool_init_gpu_only.load(),
                     static_cast<double>(pool_gpu_only_bytes.load()) / (1024.0 * 1024.0),
                     texture_init_total.load(), buffer_init_total.load(),
                     cmdbuf_begin_total.load(), skipped);
        }
        break;
    }
    case HookSlot::CommandBufferBeginRecording:
        cmdbuf_begin_total.fetch_add(1, std::memory_order_relaxed);
        break;
    default:
        break;
    }
}

void NvnHle::HandlePost(Kernel::KThread* thread, HookSlot slot, std::span<u64, 8> args) {
    Kernel::KProcess* process = thread ? thread->GetOwnerProcess() : nullptr;
    PendingCall call{};
    {
        std::scoped_lock lk{mutex};
        auto it = pending_calls.find(thread);
        if (it == pending_calls.end() || it->second.empty()) {
            return;
        }
        call = std::move(it->second.back());
        it->second.pop_back();
    }

    switch (slot) {
    case HookSlot::BootstrapLoader:
    case HookSlot::DeviceGetProcAddress: {
        const VAddr real_fn = args[0];
        if (real_fn == 0) {
            return;
        }
        if (const auto target_slot = MatchProcName(call.lookup_name)) {
            const VAddr stub_va = InstallHookTarget(process, *target_slot, real_fn);
            args[0] = stub_va;
            if (IsVerboseLogging()) {
                LOG_INFO(Core, "[NVN_HLE] Intercepted {} -> real={:#x}, stub={:#x}",
                         call.lookup_name, real_fn, stub_va);
            }
        }
        break;
    }
    case HookSlot::MemoryPoolInitialize: {
        if (!process) {
            return;
        }
        const bool ok = (args[0] & 0xFFu) != 0;
        if (!ok) {
            return;
        }
        const VAddr pool_addr = call.arg0;
        const VAddr builder_addr = call.arg1;
        BuilderState b{};
        bool have_builder = false;
        {
            std::scoped_lock lk{mutex};
            const auto& builders = process_states[process].builders;
            if (auto it = builders.find(builder_addr); it != builders.end()) {
                b = it->second;
                have_builder = true;
            }
        }
        if (!have_builder) {
            return;
        }

        pool_init_total.fetch_add(1, std::memory_order_relaxed);
        const bool is_virtual = (b.flags & NvnMemoryPoolVirtual) != 0;
        const bool is_page_aligned =
            (b.memory & Core::Memory::YUZU_PAGEMASK) == 0 &&
            (b.size & Core::Memory::YUZU_PAGEMASK) == 0;
        const bool is_cpu_no_access =
            !is_virtual && is_page_aligned && b.memory != 0 && b.size != 0 &&
            ((b.flags & NvnMemoryPoolCpuAccessMask) == NvnMemoryPoolCpuNoAccess);

        PoolState prev_state{};
        bool had_prev = false;
        {
            std::scoped_lock lk{mutex};
            auto& pools = process_states[process].pools;
            if (auto it = pools.find(pool_addr); it != pools.end()) {
                prev_state = it->second;
                had_prev = true;
            }
            pools[pool_addr] = PoolState{
                .memory = b.memory,
                .size = b.size,
                .flags = b.flags,
                .registered_gpu_only = is_cpu_no_access,
            };
        }
        if (had_prev && prev_state.registered_gpu_only) {
            process->GetMemory().UnregisterGpuOnlyRange(prev_state.memory, prev_state.size);
        }
        if (is_cpu_no_access) {
            process->GetMemory().RegisterGpuOnlyRange(b.memory, b.size);
            pool_init_gpu_only.fetch_add(1, std::memory_order_relaxed);
            pool_gpu_only_bytes.fetch_add(b.size, std::memory_order_relaxed);
            if (IsVerboseLogging()) {
                LOG_INFO(Core, "[NVN_HLE] Registered CPU_NO_ACCESS pool: addr={:#x}, size={:#x}, flags={:#x}",
                         b.memory, b.size, b.flags);
            }
        }
        break;
    }
    default:
        break;
    }
}

} // namespace Core
