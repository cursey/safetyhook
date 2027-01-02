#include <algorithm>
#include <cassert>
#include <iterator>
#include <map>
#include <mutex>
#include <optional>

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

// A hook that's stacked on another one has a copy of its patch, so its trampoline jumps to the entry of the hook below:
// the jump to the destination at the end of that hook's trampoline. To take the hook below out, its entry is pointed at
// its own copy of the original code, and its trampoline is kept until no hook is stacked on it.
namespace {
struct Stack {
    size_t hooks{};       // How many hooks are stacked on the entry.
    InlineHook removed{}; // The hook the entry belongs to, once it's removed.
};

// Nothing is allocated or freed while the mutex is held: the allocator can be hooked too, and disabling that hook waits
// for the mutex.
struct Stacks {
    std::mutex mutex{};
    std::map<uint8_t*, Stack> by_entry{};
};

// Leaked, since hooks can be destroyed after static variables are.
Stacks& stacks() {
    static auto* stacks = new Stacks{};
    return *stacks;
}
} // namespace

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
    // `push imm32; jmp rel32`. See `e9_hook`.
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

    // `LOOP`/`LOOPE`/`LOOPNE`/`JCXZ`/`JECXZ`/`JRCXZ` keep their rel8 and go through a `jmp rel32`. See `e9_hook`.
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
        !setup_result.has_value()) {
        return std::unexpected{setup_result.error()};
    }

    if (!(flags & StartDisabled)) {
        if (auto enable_result = hook.enable(); !enable_result.has_value()) {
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
        m_trampoline_size = other.m_trampoline_size;
        m_ips_to_trampoline = std::move(other.m_ips_to_trampoline);
        m_ips_to_original = std::move(other.m_ips_to_original);
        m_original_bytes = std::move(other.m_original_bytes);
        m_enabled = other.m_enabled;
        m_bypassed = other.m_bypassed;
        m_below = other.m_below;
        m_type = other.m_type;

        other.m_target = nullptr;
        other.m_destination = nullptr;
        other.m_trampoline_size = 0;
        other.m_enabled = false;
        other.m_bypassed = false;
        other.m_below = nullptr;
        other.m_type = Type::Unset;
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

    if (auto e9_result = e9_hook(allocator); !e9_result.has_value()) {
#if SAFETYHOOK_ARCH_X86_64
        if (auto ff_result = ff_hook(allocator); !ff_result.has_value()) {
            return ff_result;
        }
#elif SAFETYHOOK_ARCH_X86_32
        return e9_result;
#endif
    }

    auto& [mutex, by_entry] = stacks(); // Always, so it's allocated before there's a hook.

    if (JmpE9 jmp{}; m_original_bytes[0] == jmp.opcode) {
        std::copy_n(m_original_bytes.data(), sizeof(jmp), reinterpret_cast<uint8_t*>(&jmp));
        m_below = m_target + sizeof(jmp) + static_cast<int32_t>(jmp.offset);

        std::map<uint8_t*, Stack> stack{};
        stack.try_emplace(m_below);

        std::scoped_lock lock{mutex};
        by_entry.merge(stack);
        ++by_entry.find(m_below)->second.hooks;
    }

    return {};
}

std::expected<void, InlineHook::Error> InlineHook::e9_hook(const std::shared_ptr<Allocator>& allocator) {
    m_original_bytes.clear();
    m_trampoline_size = 0;
    m_ips_to_trampoline.clear();
    m_ips_to_original.clear();

#if SAFETYHOOK_ARCH_X86_64
    std::vector<uint8_t*> desired_addresses{m_target};
#endif
    std::vector<std::pair<uint8_t*, size_t>> relocated_offsets{}; // Original instruction -> offset in the trampoline.
    ZydisDecodedInstruction ix{};

    for (auto ip = m_target; ip < m_target + sizeof(JmpE9); ip += ix.length) {
        if (!decode(&ix, ip)) {
            return std::unexpected{Error::failed_to_decode_instruction(ip)};
        }

        relocated_offsets.emplace_back(ip, m_trampoline_size);
        m_trampoline_size += relocated_length(ix);
        m_original_bytes.insert(m_original_bytes.end(), ip, ip + ix.length);

        const auto is_relative = (ix.attributes & ZYDIS_ATTRIB_IS_RELATIVE) != 0;

        // `66` truncates a short branch's target to 16 bits (in 32-bit mode, and on AMD in 64-bit mode). Widening or
        // moving the branch would lose that.
        if (ix.meta.branch_type == ZYDIS_BRANCH_TYPE_SHORT && (ix.attributes & ZYDIS_ATTRIB_HAS_OPERANDSIZE) != 0) {
            return std::unexpected{Error::unsupported_instruction_in_trampoline(ip)};
        }

#if SAFETYHOOK_ARCH_X86_64
        // x64 copies calls as calls: `push imm32` can't hold a 64-bit return address, and a `ret` without its `call`
        // breaks shadow stacks (see the x86 case below). A copied `call $+5` would then push a trampoline address for
        // the code after it to read, so refuse it. `call [rip + x]` has no immediate and is fine.
        if (ix.mnemonic == ZYDIS_MNEMONIC_CALL && (ix.attributes & ZYDIS_ATTRIB_IS_RELATIVE) != 0 &&
            ix.raw.imm[0].size == 32 && ix.raw.imm[0].value.s == 0) {
            return std::unexpected{Error::unsupported_instruction_in_trampoline(ip)};
        }
#endif

        if (is_relative) {
            const auto has_disp32 = ix.raw.disp.size == 32;
            const auto is_short_branch =
                (ix.meta.category == ZYDIS_CATEGORY_COND_BR || ix.meta.category == ZYDIS_CATEGORY_UNCOND_BR) &&
                ix.meta.branch_type == ZYDIS_BRANCH_TYPE_SHORT;

            if (!has_disp32 && ix.raw.imm[0].size != 32 && !is_short_branch) {
                return std::unexpected{Error::unsupported_instruction_in_trampoline(ip)};
            }

#if SAFETYHOOK_ARCH_X86_64
            const auto offset = has_disp32 ? ix.raw.disp.value : ix.raw.imm[0].value.s;
            desired_addresses.emplace_back(ip + ix.length + static_cast<int32_t>(offset));
#endif
        }
    }

    m_trampoline_size += sizeof(TrampolineEpilogueE9);

#if SAFETYHOOK_ARCH_X86_64
    auto trampoline_allocation = allocator->allocate_near(desired_addresses, m_trampoline_size);
#elif SAFETYHOOK_ARCH_X86_32
    // A rel32 wraps around at 4 GB, so it reaches every address and the trampoline can be anywhere.
    auto trampoline_allocation = allocator->allocate(m_trampoline_size);
#endif

    if (!trampoline_allocation.has_value()) {
        return std::unexpected{Error::bad_allocation(trampoline_allocation.error())};
    }

    m_trampoline = std::move(trampoline_allocation.value());

    auto* tramp_ip = m_trampoline.data();

    for (auto ip = m_target; ip < m_target + m_original_bytes.size(); ip += ix.length) {
        if (!decode(&ix, ip)) {
            m_trampoline.free();
            return std::unexpected{Error::failed_to_decode_instruction(ip)};
        }

        // A thread at the start isn't moved: it waits, then runs the new jmp into the hook. Sending it to the
        // trampoline would skip the hook whenever the page is patched while the hook is enabled.
        if (ip != m_target) {
            m_ips_to_trampoline.emplace_back(ip, tramp_ip);
        }

        m_ips_to_original.emplace_back(tramp_ip, ip);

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
            if (target_address >= m_target && target_address < m_target + m_original_bytes.size()) {
                auto relocated = std::find_if(relocated_offsets.begin(), relocated_offsets.end(),
                    [target_address](const auto& offset) { return offset.first == target_address; });

                // The target is in the middle of an instruction.
                if (relocated == relocated_offsets.end()) {
                    m_trampoline.free();
                    return std::unexpected{Error::unsupported_instruction_in_trampoline(ip)};
                }

                target_address = m_trampoline.data() + relocated->second;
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
                m_ips_to_original.emplace_back(tramp_ip + sizeof(push), original_target);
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
                m_ips_to_original.emplace_back(tramp_ip + ix.length, ip + ix.length);
                m_ips_to_original.emplace_back(jmp_to_target, original_target);
                tramp_ip = jmp_to_target + sizeof(JmpE9);
            }
        } else {
            std::copy_n(ip, ix.length, tramp_ip);
            tramp_ip += ix.length;
        }
    }

    // The first pass sized the trampoline with `relocated_length`, so the code written here has to end exactly where
    // the epilogue starts.
    assert(tramp_ip == m_trampoline.data() + m_trampoline_size - sizeof(TrampolineEpilogueE9));

    auto trampoline_epilogue = reinterpret_cast<TrampolineEpilogueE9*>(
        m_trampoline.address() + m_trampoline_size - sizeof(TrampolineEpilogueE9));

    // jmp from trampoline to original.
    auto src = reinterpret_cast<uint8_t*>(&trampoline_epilogue->jmp_to_original);
    auto dst = m_target + m_original_bytes.size();
    m_ips_to_original.emplace_back(src, dst);

    if (auto result = emit_jmp_e9(src, dst); !result.has_value()) {
        return std::unexpected{result.error()};
    }

    // jmp from trampoline to destination. A thread on it has entered the hook, so it keeps going to the destination
    // when the hook is disabled, even if the trampoline is released before its fault is handled.
    src = reinterpret_cast<uint8_t*>(&trampoline_epilogue->jmp_to_destination);
    dst = m_destination;
    m_ips_to_original.emplace_back(src, dst);

#if SAFETYHOOK_ARCH_X86_64
    auto data = reinterpret_cast<uint8_t*>(&trampoline_epilogue->destination_address);

    if (auto result = emit_jmp_ff(src, dst, data); !result.has_value()) {
        return std::unexpected{result.error()};
    }
#elif SAFETYHOOK_ARCH_X86_32
    if (auto result = emit_jmp_e9(src, dst); !result.has_value()) {
        return std::unexpected{result.error()};
    }
#endif

    m_type = Type::E9;

    return {};
}

#if SAFETYHOOK_ARCH_X86_64
std::expected<void, InlineHook::Error> InlineHook::ff_hook(const std::shared_ptr<Allocator>& allocator) {
    m_original_bytes.clear();
    m_trampoline_size = sizeof(TrampolineEpilogueFF);
    m_ips_to_trampoline.clear();
    m_ips_to_original.clear();
    std::vector<size_t> instruction_offsets{};
    ZydisDecodedInstruction ix{};

    for (auto ip = m_target; ip < m_target + sizeof(JmpFF) + sizeof(uintptr_t); ip += ix.length) {
        if (!decode(&ix, ip)) {
            return std::unexpected{Error::failed_to_decode_instruction(ip)};
        }

        // We can't support any instruction that is IP relative here because
        // ff_hook should only be called if e9_hook failed indicating that
        // we're likely outside the +- 2GB range.
        if (ix.attributes & ZYDIS_ATTRIB_IS_RELATIVE) {
            return std::unexpected{Error::ip_relative_instruction_out_of_range(ip)};
        }

        instruction_offsets.emplace_back(m_original_bytes.size());
        m_original_bytes.insert(m_original_bytes.end(), ip, ip + ix.length);
        m_trampoline_size += ix.length;
    }

    auto trampoline_allocation = allocator->allocate(m_trampoline_size);

    if (!trampoline_allocation.has_value()) {
        return std::unexpected{Error::bad_allocation(trampoline_allocation.error())};
    }

    m_trampoline = std::move(trampoline_allocation.value());

    std::copy(m_original_bytes.begin(), m_original_bytes.end(), m_trampoline.data());

    // The instructions are copied as is, so they keep their offsets. Like in `e9_hook`, a thread at the start isn't
    // moved.
    for (auto offset : instruction_offsets) {
        if (offset != 0) {
            m_ips_to_trampoline.emplace_back(m_target + offset, m_trampoline.data() + offset);
        }

        m_ips_to_original.emplace_back(m_trampoline.data() + offset, m_target + offset);
    }

    const auto trampoline_epilogue =
        reinterpret_cast<TrampolineEpilogueFF*>(m_trampoline.data() + m_trampoline_size - sizeof(TrampolineEpilogueFF));

    // jmp from trampoline to original.
    auto src = reinterpret_cast<uint8_t*>(&trampoline_epilogue->jmp_to_original);
    auto dst = m_target + m_original_bytes.size();
    auto data = reinterpret_cast<uint8_t*>(&trampoline_epilogue->original_address);
    m_ips_to_original.emplace_back(src, dst);

    if (auto result = emit_jmp_ff(src, dst, data); !result.has_value()) {
        return std::unexpected{result.error()};
    }

    m_type = Type::FF;

    return {};
}
#endif

std::expected<void, InlineHook::Error> InlineHook::enable() {
    std::scoped_lock lock{m_mutex};

    if (m_enabled) {
        return {};
    }

    if (m_bypassed) {
        if (auto result = redirect_entry(m_destination); !result.has_value()) {
            return result;
        }

        if (has_hooks_above() || is_patched_over()) {
            m_bypassed = false;
            m_enabled = true;
            return {};
        }
    }

    std::optional<Error> error;

    // jmp from original to trampoline.
    auto emit_jmp = [this, &error] {
        if (m_type == Type::E9) {
            auto trampoline_epilogue = reinterpret_cast<TrampolineEpilogueE9*>(
                m_trampoline.address() + m_trampoline_size - sizeof(TrampolineEpilogueE9));

            if (auto result = emit_jmp_e9(m_target,
                    reinterpret_cast<uint8_t*>(&trampoline_epilogue->jmp_to_destination), m_original_bytes.size());
                !result.has_value()) {
                error = result.error();
            }
        }

#if SAFETYHOOK_ARCH_X86_64
        if (m_type == Type::FF) {
            if (auto result = emit_jmp_ff(m_target, m_destination, m_target + sizeof(JmpFF), m_original_bytes.size());
                !result.has_value()) {
                error = result.error();
            }
        }
#endif
    };

    if (auto result = trap_threads(
            m_target, m_original_bytes.size(), m_trampoline.data(), m_trampoline_size, m_ips_to_trampoline, emit_jmp);
        !result.has_value()) {
        return std::unexpected{Error::failed_to_unprotect(m_target)};
    }

    if (error.has_value()) {
        return std::unexpected{*error};
    }

    m_bypassed = false;
    m_enabled = true;

    return {};
}

std::expected<void, InlineHook::Error> InlineHook::disable() {
    std::scoped_lock lock{m_mutex};

    if (!m_enabled) {
        return {};
    }

    // If the trampoline was freed by other code, the target is restored at least.
    if ((has_hooks_above() || is_patched_over()) && redirect_entry(m_trampoline.data()).has_value()) {
        m_enabled = false;
        m_bypassed = true;

        return {};
    }

    // The trampoline is still valid, so a thread in it can stay there. One at its start would run the hook again if it
    // was moved to the target and the hook was enabled before it continued.
    return unhook({});
}

std::expected<void, InlineHook::Error> InlineHook::unhook(const std::vector<std::pair<uint8_t*, uint8_t*>>& ip_map) {
    std::function<void()> restore{};

    if (m_enabled || m_bypassed) {
        restore = [this] { std::copy(m_original_bytes.begin(), m_original_bytes.end(), m_target); };
    }

    auto result =
        trap_threads(m_trampoline.data(), m_trampoline_size, m_target, m_original_bytes.size(), ip_map, restore);

    // Other code can free the trampoline while the target is still there. No thread can run in it then, so only the
    // target is patched. A failed `trap_threads` hasn't changed anything, so it can be called again.
    if (!result.has_value() && restore) {
        result = trap_threads(m_target, m_original_bytes.size(), m_target, m_original_bytes.size(), {}, restore);
    }

    if (!result.has_value()) {
        return std::unexpected{Error::failed_to_unprotect(m_target)};
    }

    m_enabled = false;
    m_bypassed = false;

    return {};
}

// The jump to the destination at the end of an E9 trampoline, which the patch leads to.
uint8_t* InlineHook::entry() const {
    if (m_type != Type::E9) {
        return nullptr;
    }

    return m_trampoline.data() + m_trampoline_size - sizeof(TrampolineEpilogueE9) + sizeof(JmpE9);
}

bool InlineHook::has_hooks_above() const {
    auto& [mutex, by_entry] = stacks();
    std::scoped_lock lock{mutex};
    return by_entry.count(entry()) != 0;
}

// Whether the target starts with neither this hook's jmp nor the original code. Then something that isn't stacked on
// this hook patched it later: another hooking library, a copy of safetyhook in another module, or a hook that was
// created before this one was enabled. Its trampoline can lead to this hook's entry, and restoring the target would
// drop its patch. Only the bytes under the jmp are compared, since other code may not put back more than that.
bool InlineHook::is_patched_over() const {
    if ((!m_enabled && !m_bypassed) || m_type != Type::E9 || !vm_is_readable(m_target, sizeof(JmpE9))) {
        return false;
    }

    const auto jmp = make_jmp_e9(m_target, entry());
    const auto* jmp_bytes = reinterpret_cast<const uint8_t*>(&jmp);

    return !std::equal(jmp_bytes, jmp_bytes + sizeof(jmp), m_target) &&
           !std::equal(m_original_bytes.begin(), m_original_bytes.begin() + sizeof(jmp), m_target);
}

std::expected<void, InlineHook::Error> InlineHook::redirect_entry(uint8_t* destination) {
    auto write = [src = entry(), destination] {
#if SAFETYHOOK_ARCH_X86_64
        store(src + sizeof(JmpFF), destination);
#elif SAFETYHOOK_ARCH_X86_32
        store(src, make_jmp_e9(src, destination));
#endif
    };

    if (auto result = trap_threads(
            m_target, m_original_bytes.size(), m_trampoline.data(), m_trampoline_size, m_ips_to_trampoline, write);
        !result.has_value()) {
        return std::unexpected{Error::failed_to_unprotect(m_target)};
    }

    // The entry was added last. A thread on it doesn't enter the hook anymore once it's bypassed.
    m_ips_to_original.back().second = destination == m_destination ? m_destination : m_target;

    return {};
}

void InlineHook::destroy() {
    std::scoped_lock lock{m_mutex};

    if (!m_trampoline) {
        return;
    }

    auto& [mutex, by_entry] = stacks();

    if (has_hooks_above()) {
        [[maybe_unused]] auto disable_result = disable();
        std::scoped_lock stacks_lock{mutex};

        if (auto stack = by_entry.find(entry()); stack != by_entry.end()) {
            stack->second.removed = std::move(*this);
            return;
        }
    }

    // If the trampoline was freed by other code, or its entry can't be redirected, there's nothing to keep, and the
    // target is restored at least.
    if (is_patched_over() && vm_is_readable(m_trampoline.data(), m_trampoline_size)) {
        [[maybe_unused]] auto disable_result = disable();

        // Nothing tells when the patch on top is gone, so it counts as a hook that's never removed, which keeps the
        // trampoline.
        if (m_bypassed) {
            auto* kept_entry = entry();
            std::map<uint8_t*, Stack> stack{};
            stack.try_emplace(kept_entry);

            std::scoped_lock stacks_lock{mutex};
            by_entry.merge(stack);
            auto& kept = by_entry.find(kept_entry)->second;
            ++kept.hooks;
            kept.removed = std::move(*this);
            return;
        }
    }

    // The trampoline is about to be freed, so threads in it are moved to the target, even if the hook was disabled
    // earlier.
    [[maybe_unused]] auto unhook_result = unhook(m_ips_to_original);
    m_trampoline.free();

    // The hook below may have been removed earlier. If this was the last hook on it, it's destroyed now.
    std::map<uint8_t*, Stack>::node_type below{};
    std::scoped_lock stacks_lock{mutex};

    if (auto stack = by_entry.find(m_below); stack != by_entry.end() && --stack->second.hooks == 0) {
        below = by_entry.extract(stack);
    }
}
} // namespace safetyhook
