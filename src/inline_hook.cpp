#include <algorithm>
#include <cassert>
#include <iterator>
#include <map>
#include <mutex>
#include <optional>
#include <utility>
#include <vector>

#if __has_include("Zydis/Zydis.h")
#include "Zydis/Zydis.h"
#elif __has_include("Zydis.h")
#include "Zydis.h"
#else
#error "Zydis not found"
#endif

#include "safetyhook/allocator.hpp"
#include "safetyhook/common.hpp"
#include "safetyhook/os.hpp"
#include "safetyhook/utility.hpp"

#include "safetyhook/inline_hook.hpp"

namespace safetyhook {

#pragma pack(push, 1)
struct JmpE9 {
    uint8_t opcode{0xE9};
    uint32_t offset{0};
};

struct JmpEB {
    uint8_t opcode{0xEB};
    int8_t offset{0};
};

struct Jcc0F8x {
    uint8_t opcode0{0x0F};
    uint8_t opcode1{0x80};
    uint32_t offset{0};
};

#if SAFETYHOOK_ARCH_X86_64
struct JmpFF {
    uint8_t opcode0{0xFF};
    uint8_t opcode1{0x25};
    uint32_t offset{0};
};

struct TrampolineEpilogueE9 {
    JmpE9 jmp_to_original{};
    JmpFF jmp_to_destination{};
    uint64_t destination_address{};
};

struct TrampolineEpilogueFF {
    JmpFF jmp_to_original{};
    uint64_t original_address{};
};
#elif SAFETYHOOK_ARCH_X86_32
struct TrampolineEpilogueE9 {
    JmpE9 jmp_to_original{};
    JmpE9 jmp_to_destination{};
};

struct PushImm32 {
    uint8_t opcode{0x68};
    uint32_t value{0};
};
#endif
#pragma pack(pop)

#if SAFETYHOOK_ARCH_X86_64
static auto make_jmp_ff(uint8_t* src, uint8_t* dst, uint8_t* data) {
    JmpFF jmp{};

    jmp.offset = static_cast<uint32_t>(data - src - sizeof(jmp));
    store(data, dst);

    return jmp;
}

[[nodiscard]] static std::expected<void, InlineHook::Error> emit_jmp_ff(
    uint8_t* src, uint8_t* dst, uint8_t* data, size_t size = sizeof(JmpFF)) {
    if (size < sizeof(JmpFF)) {
        return std::unexpected{InlineHook::Error::not_enough_space(dst)};
    }

    if (size > sizeof(JmpFF)) {
        std::fill_n(src, size, static_cast<uint8_t>(0x90));
    }

    store(src, make_jmp_ff(src, dst, data));

    return {};
}
#endif

constexpr auto make_jmp_e9(uint8_t* src, uint8_t* dst) {
    JmpE9 jmp{};

    jmp.offset = static_cast<uint32_t>(dst - src - sizeof(jmp));

    return jmp;
}

[[nodiscard]] static std::expected<void, InlineHook::Error> emit_jmp_e9(
    uint8_t* src, uint8_t* dst, size_t size = sizeof(JmpE9)) {
    if (size < sizeof(JmpE9)) {
        return std::unexpected{InlineHook::Error::not_enough_space(dst)};
    }

    if (size > sizeof(JmpE9)) {
        std::fill_n(src, size, static_cast<uint8_t>(0x90));
    }

    store(src, make_jmp_e9(src, dst));

    return {};
}

// A jump whose destination can be changed in place.
#if SAFETYHOOK_ARCH_X86_64
constexpr size_t redirect_size = sizeof(JmpFF) + sizeof(uint64_t);

static void write_redirect(uint8_t* src, uint8_t* dst) {
    store(src, make_jmp_ff(src, dst, src + sizeof(JmpFF)));
}
#elif SAFETYHOOK_ARCH_X86_32
constexpr size_t redirect_size = sizeof(JmpE9);

static void write_redirect(uint8_t* src, uint8_t* dst) {
    store(src, make_jmp_e9(src, dst));
}
#endif

// E9 trampolines end with one: the patch jumps to it, and it jumps to the destination.
static_assert(sizeof(TrampolineEpilogueE9) == sizeof(JmpE9) + redirect_size);

// A thread about to run the jump waits, then runs the new one.
static std::expected<void, OsError> redirect(uint8_t* src, uint8_t* dst) {
    return trap_threads(src, redirect_size, src, redirect_size, {}, [src, dst] { write_redirect(src, dst); });
}

// All hooks on a target share one patch and one relocation of the code it displaced. The patch leads to the topmost
// enabled hook, and each hook stacked on top of the first gets a trampoline that is just a redirect to the next enabled
// hook below it (or the relocated code). Enabling, disabling or removing a hook re-points redirects, patching the
// target when its first hook is enabled and restoring it when its last one is disabled.
namespace {
struct StackedHook {
    uint8_t* trampoline{}; // What the hook's original() calls.
    uint8_t* destination{};
    uint8_t* next{}; // Where the trampoline leads, if it's a redirect.
    bool enabled{};
};

// Instructions, and where `trap_threads` moves a thread that is at one.
using IpMap = std::vector<std::pair<uint8_t*, uint8_t*>>;

// The instructions a patch at a target displaces, copied into a trampoline that runs them and jumps back.
struct Relocation {
    Allocation trampoline{};
    uint8_t* entry{}; // The redirect the patch goes through: the end of the trampoline for E9, the patch itself for FF.
    std::vector<uint8_t> original_bytes{};
    // Each copied instruction (except the first, where the patch starts) to its copy, for when the target is patched,
    // and back, for when the trampoline is freed. The way back also covers the jumps `relocate_e9` adds.
    IpMap ips_to_trampoline{};
    IpMap ips_to_original{};
};

struct Site {
    std::shared_ptr<Allocator> allocator{};
    uint8_t* trampoline{}; // The relocated code, at the bottom of every chain.
    size_t trampoline_size{};
    uint8_t* entry{};
    uint8_t* entry_destination{}; // Where an E9 entry leads. Null until it's written.
    std::vector<uint8_t> original_bytes{};
    IpMap ips_to_trampoline{};
    IpMap ips_to_original{};
    Allocation owned_trampoline{};    // Holds the relocated code once no hook's trampoline is it.
    uint8_t* patched_to{};            // Null while the target is unpatched.
    std::vector<StackedHook> hooks{}; // Bottom to top.
    // Relocations that were replaced. A call that went through a hook's trampoline may still be running one (or about
    // to return into it), so they're kept for as long as the target has hooks.
    std::vector<Allocation> retired_trampolines{};
};

// Leaked intentionally so they outlive the destructors of any static/global hooks (avoids teardown-order UB).
std::mutex& site_mutex() {
    static auto* mutex = new std::mutex{};
    return *mutex;
}

std::map<uint8_t*, Site>& sites() {
    static auto* registry = new std::map<uint8_t*, Site>{};
    return *registry;
}
} // namespace

static std::expected<Relocation, InlineHook::Error> relocate(
    const std::shared_ptr<Allocator>& allocator, uint8_t* target);

// Makes `relocation` the code at the bottom of the site's chains. Its memory stays with the caller.
static void use_relocation(Site& site, Relocation& relocation) {
    site.trampoline = relocation.trampoline.data();
    site.trampoline_size = relocation.trampoline.size();
    site.entry = relocation.entry;
    site.entry_destination = nullptr;
    site.original_bytes = std::move(relocation.original_bytes);
    site.ips_to_trampoline = std::move(relocation.ips_to_trampoline);
    site.ips_to_original = std::move(relocation.ips_to_original);
}

// Points the patch at `destination`, applying it if needed, or restores the original bytes if `destination` is null.
// Fails, leaving the target as it was, if it can't be written (e.g. it was freed).
static std::expected<void, OsError> aim_patch(uint8_t* target, Site& site, uint8_t* destination) {
    if (destination == site.patched_to) {
        return {};
    }

    const auto size = site.original_bytes.size();
    std::expected<void, OsError> result{};

    if (destination == nullptr) {
        // Threads in the relocated code finish there. A trap sending them back to the target would outlast this and
        // fire whenever the trampoline's page is trapped again, running the hooks a second time once they're enabled.
        result = trap_threads(target, size, target, size, {},
            [&site, target] { std::copy(site.original_bytes.begin(), site.original_bytes.end(), target); });

        // That leaves a trap for the target that moves nothing. `trap_threads` takes one on `VirtualProtect` to mean
        // it's still hooked, so it's dropped.
        if (result) {
            forget_traps(target, size);
        }
    } else if (site.patched_to != nullptr) {
        result = redirect(site.entry, destination);

        if (result && site.entry != target) {
            site.entry_destination = destination;
        }
    } else if (site.entry != target) {
        // E9: the patch jumps to the redirect at the end of the trampoline, which a thread that took the previous patch
        // may still be about to run.
        result = redirect(site.entry, destination);

        if (result) {
            site.entry_destination = destination;
            result = trap_threads(
                target, size, site.trampoline, site.trampoline_size, site.ips_to_trampoline, [&site, target, size] {
                    std::fill_n(target, size, static_cast<uint8_t>(0x90));
                    store(target, make_jmp_e9(target, site.entry));
                });
        }
    } else {
        // FF: the patch is the redirect.
        result = trap_threads(
            target, size, site.trampoline, site.trampoline_size, site.ips_to_trampoline, [target, size, destination] {
                std::fill_n(target, size, static_cast<uint8_t>(0x90));
                write_redirect(target, destination);
            });
    }

    if (result) {
        site.patched_to = destination;
    }

    return result;
}

// Moves threads out of the site's relocated code, which is about to be freed, to where they'd be in the target.
static void evacuate(uint8_t* target, const Site& site) {
    auto ip_map = site.ips_to_original;

    // A thread on an E9 entry has entered a hook, so it keeps going there.
    if (site.entry_destination != nullptr) {
        ip_map.emplace_back(site.entry, site.entry_destination);
    }

    [[maybe_unused]] auto result =
        trap_threads(site.trampoline, site.trampoline_size, target, site.original_bytes.size(), ip_map, {});
}

// Points each stacked trampoline at the next enabled hook below it and the patch at the topmost one. Fails, changing
// nothing, if the target's code has to be relocated again and can't be. It can also fail partway if a trampoline or
// the target can't be written (e.g. the target was freed). Each redirect that was written is kept track of, so calling
// this again with the hooks as they were puts them back.
static std::expected<void, InlineHook::Error> relink(uint8_t* target, Site& site) {
    if (site.patched_to == nullptr) {
        // The target can be gone by now (e.g. its module was unloaded), and then there's nothing to compare or patch.
        if (!vm_is_readable(target, site.original_bytes.size())) {
            return std::unexpected{InlineHook::Error::failed_to_unprotect(target)};
        }

        // While no hook is enabled the target holds its own code, which may have changed since it was relocated. If the
        // first hook's trampoline held the old relocation, it becomes a redirect like the others.
        if (!std::equal(site.original_bytes.begin(), site.original_bytes.end(), target)) {
            auto relocation = relocate(site.allocator, target);

            if (!relocation) {
                return std::unexpected{relocation.error()};
            }

            use_relocation(site, *relocation);

            if (auto replaced = std::exchange(site.owned_trampoline, std::move(relocation->trampoline))) {
                site.retired_trampolines.emplace_back(std::move(replaced));
            }
        }
    }

    auto* next = site.trampoline;

    for (auto& hook : site.hooks) {
        if (hook.trampoline != site.trampoline && hook.next != next) {
            if (auto result = redirect(hook.trampoline, next); !result) {
                return std::unexpected{InlineHook::Error::failed_to_unprotect(hook.trampoline)};
            }

            hook.next = next;
        }

        if (hook.enabled) {
            next = hook.destination;
        }
    }

    if (auto result = aim_patch(target, site, next != site.trampoline ? next : nullptr); !result) {
        return std::unexpected{InlineHook::Error::failed_to_unprotect(target)};
    }

    return {};
}

static std::expected<void, InlineHook::Error> set_enabled(uint8_t* target, uint8_t* trampoline, bool enabled) {
    std::scoped_lock lock{site_mutex()};

    const auto site = sites().find(target);

    if (site == sites().end()) {
        return {};
    }

    auto& hooks = site->second.hooks;
    const auto stacked = std::find_if(
        hooks.begin(), hooks.end(), [trampoline](const auto& hook) { return hook.trampoline == trampoline; });

    stacked->enabled = enabled;

    auto result = relink(target, site->second);

    if (!result) {
        stacked->enabled = !enabled;
        [[maybe_unused]] auto restored = relink(target, site->second);
    }

    return result;
}

static bool decode(ZydisDecodedInstruction* ix, uint8_t* ip) {
    ZydisDecoder decoder{};
    ZyanStatus status;

#if SAFETYHOOK_ARCH_X86_64
    status = ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
#elif SAFETYHOOK_ARCH_X86_32
    status = ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
#endif

    if (!ZYAN_SUCCESS(status)) {
        return false;
    }

    return ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&decoder, nullptr, ip, 15, ix));
}

// The size of an instruction once it's copied into the trampoline, where short branches and x86 calls get longer.
static size_t relocated_length(const ZydisDecodedInstruction& ix) {
#if SAFETYHOOK_ARCH_X86_32
    // `push imm32; jmp rel32`. See `relocate_e9`.
    if (ix.meta.category == ZYDIS_CATEGORY_CALL && (ix.attributes & ZYDIS_ATTRIB_IS_RELATIVE) != 0) {
        return sizeof(PushImm32) + sizeof(JmpE9);
    }
#endif

    if (ix.meta.branch_type != ZYDIS_BRANCH_TYPE_SHORT) {
        return ix.length;
    }

    // `jmp rel32`
    if (ix.meta.category == ZYDIS_CATEGORY_UNCOND_BR) {
        return sizeof(JmpE9);
    }

    // `jcc rel32`
    if ((ix.opcode & 0xF0) == 0x70) {
        return sizeof(Jcc0F8x);
    }

    // `LOOP`/`LOOPE`/`LOOPNE`/`JCXZ`/`JECXZ`/`JRCXZ` keep their rel8 and go through a `jmp rel32`. See `relocate_e9`.
    return ix.length + sizeof(JmpEB) + sizeof(JmpE9);
}

std::expected<InlineHook, InlineHook::Error> InlineHook::create(void* target, void* destination, Flags flags) {
    return create(Allocator::global(), target, destination, flags);
}

std::expected<InlineHook, InlineHook::Error> InlineHook::create(
    const std::shared_ptr<Allocator>& allocator, void* target, void* destination, Flags flags) {
    InlineHook hook{};

    if (const auto setup_result =
            hook.setup(allocator, reinterpret_cast<uint8_t*>(target), reinterpret_cast<uint8_t*>(destination));
        !setup_result) {
        return std::unexpected{setup_result.error()};
    }

    if (!(flags & StartDisabled)) {
        if (auto enable_result = hook.enable(); !enable_result) {
            return std::unexpected{enable_result.error()};
        }
    }

    return hook;
}

InlineHook::InlineHook(InlineHook&& other) noexcept {
    *this = std::move(other);
}

InlineHook& InlineHook::operator=(InlineHook&& other) noexcept {
    if (this != &other) {
        destroy();

        std::scoped_lock lock{m_mutex, other.m_mutex};

        m_target = other.m_target;
        m_destination = other.m_destination;
        m_trampoline = std::move(other.m_trampoline);
        m_original_bytes = std::move(other.m_original_bytes);
        m_enabled = other.m_enabled;

        other.m_target = nullptr;
        other.m_destination = nullptr;
        other.m_enabled = false;
    }

    return *this;
}

InlineHook::~InlineHook() {
    destroy();
}

void InlineHook::reset() {
    *this = {};
}

std::expected<void, InlineHook::Error> InlineHook::setup(
    const std::shared_ptr<Allocator>& allocator, uint8_t* target, uint8_t* destination) {
    m_target = target;
    m_destination = destination;

    std::scoped_lock lock{site_mutex()};
    auto [it, created] = sites().try_emplace(m_target);
    auto& site = it->second;

    if (created) {
        // The first hook on a target relocates the code its patch displaces and uses that as its trampoline.
        auto relocation = relocate(allocator, m_target);

        if (!relocation) {
            sites().erase(it);
            return std::unexpected{relocation.error()};
        }

        use_relocation(site, *relocation);
        m_trampoline = std::move(relocation->trampoline);
        site.allocator = allocator;
    } else {
        // Hooks stacked on top get a trampoline that redirects to whatever is enabled below them.
        auto trampoline_allocation = allocator->allocate(redirect_size);

        if (!trampoline_allocation) {
            return std::unexpected{Error::bad_allocation(trampoline_allocation.error())};
        }

        m_trampoline = std::move(*trampoline_allocation);
    }

    site.hooks.push_back({m_trampoline.data(), m_destination, nullptr, false});

    if (auto result = relink(m_target, site); !result) {
        return result;
    }

    m_original_bytes = site.original_bytes;

    return {};
}

static std::expected<Relocation, InlineHook::Error> relocate_e9(
    const std::shared_ptr<Allocator>& allocator, uint8_t* target) {
    Relocation relocation{};
    auto& original_bytes = relocation.original_bytes;
    size_t trampoline_size = 0;

    std::vector<uint8_t*> desired_addresses{target};
    std::vector<std::pair<uint8_t*, size_t>> relocated_offsets{}; // Original instruction -> offset in the trampoline.
    ZydisDecodedInstruction ix{};

    for (auto ip = target; ip < target + sizeof(JmpE9); ip += ix.length) {
        if (!decode(&ix, ip)) {
            return std::unexpected{InlineHook::Error::failed_to_decode_instruction(ip)};
        }

        relocated_offsets.emplace_back(ip, trampoline_size);
        trampoline_size += relocated_length(ix);
        original_bytes.insert(original_bytes.end(), ip, ip + ix.length);

        const auto is_relative = (ix.attributes & ZYDIS_ATTRIB_IS_RELATIVE) != 0;

        // `66` truncates a short branch's target to 16 bits (in 32-bit mode, and on AMD in 64-bit mode). Widening or
        // moving the branch would lose that.
        if (ix.meta.branch_type == ZYDIS_BRANCH_TYPE_SHORT && (ix.attributes & ZYDIS_ATTRIB_HAS_OPERANDSIZE) != 0) {
            return std::unexpected{InlineHook::Error::unsupported_instruction_in_trampoline(ip)};
        }

#if SAFETYHOOK_ARCH_X86_64
        // x64 copies calls as calls: `push imm32` can't hold a 64-bit return address, and a `ret` without its `call`
        // breaks shadow stacks (see the x86 case below). A copied `call $+5` would then push a trampoline address for
        // the code after it to read, so refuse it. `call [rip + x]` has no immediate and is fine.
        if (ix.mnemonic == ZYDIS_MNEMONIC_CALL && (ix.attributes & ZYDIS_ATTRIB_IS_RELATIVE) != 0 &&
            ix.raw.imm[0].size == 32 && ix.raw.imm[0].value.s == 0) {
            return std::unexpected{InlineHook::Error::unsupported_instruction_in_trampoline(ip)};
        }
#endif

        if (is_relative) {
            if (ix.raw.disp.size == 32) {
                const auto target_address = ip + ix.length + static_cast<int32_t>(ix.raw.disp.value);
                desired_addresses.emplace_back(target_address);
            } else if (ix.raw.imm[0].size == 32 ||
                       ((ix.meta.category == ZYDIS_CATEGORY_COND_BR || ix.meta.category == ZYDIS_CATEGORY_UNCOND_BR) &&
                           ix.meta.branch_type == ZYDIS_BRANCH_TYPE_SHORT)) {
                const auto target_address = ip + ix.length + static_cast<int32_t>(ix.raw.imm[0].value.s);
                desired_addresses.emplace_back(target_address);
            } else {
                return std::unexpected{InlineHook::Error::unsupported_instruction_in_trampoline(ip)};
            }
        }
    }

    trampoline_size += sizeof(TrampolineEpilogueE9);

    auto trampoline_allocation = allocator->allocate_near(desired_addresses, trampoline_size);

    if (!trampoline_allocation) {
        return std::unexpected{InlineHook::Error::bad_allocation(trampoline_allocation.error())};
    }

    relocation.trampoline = std::move(*trampoline_allocation);
    auto* trampoline = relocation.trampoline.data();

    auto* tramp_ip = trampoline;

    for (auto ip = target; ip < target + original_bytes.size(); ip += ix.length) {
        if (!decode(&ix, ip)) {
            return std::unexpected{InlineHook::Error::failed_to_decode_instruction(ip)};
        }

        // A thread at the start isn't moved: it waits, then runs the patch into the hooks. Sending it to the trampoline
        // would skip them whenever the page is patched while a hook is enabled.
        if (ip != target) {
            relocation.ips_to_trampoline.emplace_back(ip, tramp_ip);
        }

        relocation.ips_to_original.emplace_back(tramp_ip, ip);

        const auto is_relative = (ix.attributes & ZYDIS_ATTRIB_IS_RELATIVE) != 0;

        if (is_relative && ix.raw.disp.size == 32) {
            std::copy_n(ip, ix.length, tramp_ip);
            const auto target_address = ip + ix.length + ix.raw.disp.value;
            const auto new_disp = target_address - (tramp_ip + ix.length);
            store(tramp_ip + ix.raw.disp.offset, static_cast<int32_t>(new_disp));
            tramp_ip += ix.length;
        } else if (is_relative) {
            auto original_target = ip + ix.length + ix.raw.imm[0].value.s;
            auto target_address = original_target;

            // A branch to an instruction we copied has to go to the copy.
            if (target_address >= target && target_address < target + original_bytes.size()) {
                auto relocated = std::find_if(relocated_offsets.begin(), relocated_offsets.end(),
                    [target_address](const auto& offset) { return offset.first == target_address; });

                // The target is in the middle of an instruction.
                if (relocated == relocated_offsets.end()) {
                    return std::unexpected{InlineHook::Error::unsupported_instruction_in_trampoline(ip)};
                }

                target_address = trampoline + relocated->second;
            }

#if SAFETYHOOK_ARCH_X86_32
            // A copied call would return into the trampoline, and code reading its return address (like GCC's PC thunks
            // or clang's `call $+5; pop eax`) would get a trampoline address. A call is at least 5 bytes, so it's
            // always the last instruction copied: push the original return address and jump, so the callee returns
            // straight to the original function. 32-bit code has no shadow stack for the `ret` to upset.
            if (ix.meta.category == ZYDIS_CATEGORY_CALL) {
                PushImm32 push{};
                push.value = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(ip + ix.length));
                store(tramp_ip, push);
                store(tramp_ip + sizeof(push), make_jmp_e9(tramp_ip + sizeof(push), target_address));

                // Past the push, a thread is where the call would have taken it.
                relocation.ips_to_original.emplace_back(tramp_ip + sizeof(push), original_target);
                tramp_ip += sizeof(push) + sizeof(JmpE9);
                continue;
            }
#endif

            if (ix.raw.imm[0].size == 32) {
                std::copy_n(ip, ix.length, tramp_ip);
                const auto new_disp = target_address - (tramp_ip + ix.length);
                store(tramp_ip + ix.raw.imm[0].offset, static_cast<int32_t>(new_disp));
                tramp_ip += ix.length;
            } else if (ix.meta.category == ZYDIS_CATEGORY_UNCOND_BR) {
                store(tramp_ip, make_jmp_e9(tramp_ip, target_address));
                tramp_ip += sizeof(JmpE9);
            } else if ((ix.opcode & 0xF0) == 0x70) {
                // `jcc rel8` (70..7F) -> `jcc rel32` (0F 80..8F). The prefixes that can be left (branch hints, `BND`,
                // `REX`, `67`) are dropped. None of them changes the target: only the operand size truncates it (`66`
                // is refused above), and `67` only picks the count register of `LOOP`/`JCXZ`.
                Jcc0F8x jcc{};
                jcc.opcode1 |= ix.opcode & 0x0F;
                jcc.offset = static_cast<uint32_t>(target_address - (tramp_ip + sizeof(jcc)));
                store(tramp_ip, jcc);
                tramp_ip += sizeof(jcc);
            } else {
                // `LOOP`/`LOOPE`/`LOOPNE`/`JCXZ`/`JECXZ`/`JRCXZ` have no rel32 form. Copy the instruction as is (its
                // `67` prefix picks the count register) and aim it at a `jmp rel32`:
                //
                //     loop taken
                //     jmp short not_taken
                // taken:
                //     jmp target
                // not_taken:
                JmpEB jmp_to_not_taken{};
                jmp_to_not_taken.offset = sizeof(JmpE9);
                auto jmp_to_target = tramp_ip + ix.length + sizeof(jmp_to_not_taken);
                std::copy_n(ip, ix.length, tramp_ip);
                store(tramp_ip + ix.raw.imm[0].offset, static_cast<int8_t>(sizeof(jmp_to_not_taken)));
                store(tramp_ip + ix.length, jmp_to_not_taken);
                store(jmp_to_target, make_jmp_e9(jmp_to_target, target_address));

                // A thread on either jump has already run the instruction, so it continues where that sent it.
                relocation.ips_to_original.emplace_back(tramp_ip + ix.length, ip + ix.length);
                relocation.ips_to_original.emplace_back(jmp_to_target, original_target);
                tramp_ip = jmp_to_target + sizeof(JmpE9);
            }
        } else {
            std::copy_n(ip, ix.length, tramp_ip);
            tramp_ip += ix.length;
        }
    }

    // The first pass sized the trampoline with `relocated_length`, so the code written here has to end exactly where
    // the epilogue starts.
    assert(tramp_ip == trampoline + trampoline_size - sizeof(TrampolineEpilogueE9));

    auto trampoline_epilogue =
        reinterpret_cast<TrampolineEpilogueE9*>(trampoline + trampoline_size - sizeof(TrampolineEpilogueE9));

    // jmp from trampoline to original.
    auto src = reinterpret_cast<uint8_t*>(&trampoline_epilogue->jmp_to_original);
    auto dst = target + original_bytes.size();
    relocation.ips_to_original.emplace_back(src, dst);

    if (auto result = emit_jmp_e9(src, dst); !result) {
        return std::unexpected{result.error()};
    }

    // The patch leads through the redirect at the end of the trampoline to the destination.
    relocation.entry = reinterpret_cast<uint8_t*>(&trampoline_epilogue->jmp_to_destination);

    return relocation;
}

#if SAFETYHOOK_ARCH_X86_64
static std::expected<Relocation, InlineHook::Error> relocate_ff(
    const std::shared_ptr<Allocator>& allocator, uint8_t* target) {
    Relocation relocation{};
    auto& original_bytes = relocation.original_bytes;
    auto trampoline_size = sizeof(TrampolineEpilogueFF);
    std::vector<size_t> instruction_offsets{};
    ZydisDecodedInstruction ix{};

    for (auto ip = target; ip < target + sizeof(JmpFF) + sizeof(uintptr_t); ip += ix.length) {
        if (!decode(&ix, ip)) {
            return std::unexpected{InlineHook::Error::failed_to_decode_instruction(ip)};
        }

        // We can't support any instruction that is IP relative here because
        // relocate_ff should only be called if relocate_e9 failed indicating that
        // we're likely outside the +- 2GB range.
        if (ix.attributes & ZYDIS_ATTRIB_IS_RELATIVE) {
            return std::unexpected{InlineHook::Error::ip_relative_instruction_out_of_range(ip)};
        }

        instruction_offsets.emplace_back(original_bytes.size());
        original_bytes.insert(original_bytes.end(), ip, ip + ix.length);
        trampoline_size += ix.length;
    }

    auto trampoline_allocation = allocator->allocate(trampoline_size);

    if (!trampoline_allocation) {
        return std::unexpected{InlineHook::Error::bad_allocation(trampoline_allocation.error())};
    }

    relocation.trampoline = std::move(*trampoline_allocation);
    auto* trampoline = relocation.trampoline.data();

    std::copy(original_bytes.begin(), original_bytes.end(), trampoline);

    // The instructions are copied as is, so they keep their offsets. Like in `relocate_e9`, a thread at the start isn't
    // moved.
    for (auto offset : instruction_offsets) {
        if (offset != 0) {
            relocation.ips_to_trampoline.emplace_back(target + offset, trampoline + offset);
        }

        relocation.ips_to_original.emplace_back(trampoline + offset, target + offset);
    }

    const auto trampoline_epilogue =
        reinterpret_cast<TrampolineEpilogueFF*>(trampoline + trampoline_size - sizeof(TrampolineEpilogueFF));

    // jmp from trampoline to original.
    auto src = reinterpret_cast<uint8_t*>(&trampoline_epilogue->jmp_to_original);
    auto dst = target + original_bytes.size();
    auto data = reinterpret_cast<uint8_t*>(&trampoline_epilogue->original_address);
    relocation.ips_to_original.emplace_back(src, dst);

    if (auto result = emit_jmp_ff(src, dst, data); !result) {
        return std::unexpected{result.error()};
    }

    // The patch holds the jump to the destination itself.
    relocation.entry = target;

    return relocation;
}
#endif

// Relocates the instructions a patch at `target` displaces into a trampoline that runs them and jumps back.
static std::expected<Relocation, InlineHook::Error> relocate(
    const std::shared_ptr<Allocator>& allocator, uint8_t* target) {
#if SAFETYHOOK_ARCH_X86_64
    if (auto relocation = relocate_e9(allocator, target)) {
        return relocation;
    }

    return relocate_ff(allocator, target);
#elif SAFETYHOOK_ARCH_X86_32
    return relocate_e9(allocator, target);
#endif
}

std::expected<void, InlineHook::Error> InlineHook::enable() {
    std::scoped_lock lock{m_mutex};

    if (m_enabled) {
        return {};
    }

    if (auto result = set_enabled(m_target, m_trampoline.data(), true); !result) {
        return result;
    }

    m_enabled = true;

    return {};
}

std::expected<void, InlineHook::Error> InlineHook::disable() {
    std::scoped_lock lock{m_mutex};

    if (!m_enabled) {
        return {};
    }

    if (auto result = set_enabled(m_target, m_trampoline.data(), false); !result) {
        return result;
    }

    m_enabled = false;

    return {};
}

void InlineHook::destroy() {
    [[maybe_unused]] auto disable_result = disable();

    std::scoped_lock lock{m_mutex};

    if (!m_trampoline) {
        return;
    }

    std::scoped_lock sites_lock{site_mutex()};

    if (auto site = sites().find(m_target); site != sites().end()) {
        auto& hooks = site->second.hooks;

        std::erase_if(hooks, [this](const auto& hook) { return hook.trampoline == m_trampoline.data(); });

        if (hooks.empty()) {
            // The relocated code is about to be freed, so threads in it are moved to the target, even if the target was
            // restored earlier.
            evacuate(m_target, site->second);
            sites().erase(site);
        } else {
            if (m_trampoline.data() == site->second.trampoline) {
                // The hooks stacked above still run the original code through it.
                site->second.owned_trampoline = std::move(m_trampoline);
            }

            if (m_enabled) {
                // The hook couldn't be disabled (e.g. the target was freed). The others stop leading to it at least.
                [[maybe_unused]] auto relinked = relink(m_target, site->second);
            }
        }
    }

    m_trampoline.free();
}
} // namespace safetyhook
