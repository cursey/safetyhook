#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>

#include <safetyhook.hpp>
#include <xbyak/xbyak.h>

// Patches a hooked function like code outside of this copy of safetyhook does (another hooking library, or a copy of
// safetyhook in another module). The patch calls what the hook's `jmp` leads to, and adds 1000 to the result. The
// function takes no arguments, returns an int, and has to be writable.
class OtherPatch {
public:
    explicit OtherPatch(uint8_t* target) : m_target{target} {
        using namespace Xbyak::util;

        std::copy_n(m_target, m_original_bytes.size(), m_original_bytes.begin());

        int32_t offset{};
        std::memcpy(&offset, m_target + 1, sizeof(offset));
        const auto below = reinterpret_cast<uintptr_t>(m_target) + m_original_bytes.size() + offset;

        Xbyak::CodeGenerator cg{};
#if SAFETYHOOK_ARCH_X86_64
        cg.sub(rsp, 40);
        cg.mov(rax, below);
        cg.call(rax);
        cg.add(rsp, 40);
#elif SAFETYHOOK_ARCH_X86_32
        cg.sub(esp, 12);
        cg.mov(eax, below);
        cg.call(eax);
        cg.add(esp, 12);
#endif
        cg.add(eax, 1000);
        cg.ret();

        m_code = safetyhook::Allocator::global()->allocate_near({m_target}, cg.getSize()).value();
        std::copy_n(cg.getCode(), cg.getSize(), m_code.data());

        offset = static_cast<int32_t>(m_code.data() - m_target - m_original_bytes.size());
        m_target[0] = 0xE9;
        std::memcpy(m_target + 1, &offset, sizeof(offset));
    }

    void remove() { std::copy(m_original_bytes.begin(), m_original_bytes.end(), m_target); }

private:
    uint8_t* m_target;
    std::array<uint8_t, 5> m_original_bytes{};
    safetyhook::Allocation m_code{};
};
