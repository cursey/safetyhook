#include <cstdint>
#include <string_view>

#include <gtest/gtest.h>
#include <safetyhook.hpp>
#include <xbyak/xbyak.h>

#if SAFETYHOOK_OS_WINDOWS
#include <windows.h>
#endif

#if SAFETYHOOK_ARCH_X86_64

using namespace std::literals;
using namespace Xbyak::util;

void asciiz(Xbyak::CodeGenerator& cg, const char* str) {
    while (*str) {
        cg.db(*str++);
    }

    cg.db(0);
}

TEST(InlineHookX64, FunctionWithRIPRelativeOperandIsHooked) {
    Xbyak::CodeGenerator cg{};
    Xbyak::Label str_label{};

    cg.lea(rax, ptr[rip + str_label]);
    cg.ret();

    for (auto i = 0; i < 10; ++i) {
        cg.nop(10, false);
    }

    cg.L(str_label);
    asciiz(cg, "Hello");

    const auto fn = cg.getCode<const char* (*)()>();

    EXPECT_EQ(fn(), "Hello"sv);

    SafetyHookInline hook;

    struct Hook {
        static const char* fn() { return "Hello, world!"; }
    };

    auto hook_result = SafetyHookInline::create(fn, Hook::fn);

    ASSERT_TRUE(hook_result.has_value());

    hook = std::move(hook_result.value());

    EXPECT_EQ(fn(), "Hello, world!"sv);

    hook.reset();

    EXPECT_EQ(fn(), "Hello"sv);
}

#if SAFETYHOOK_OS_WINDOWS
TEST(InlineHookX64, RefusedMemoryIsReported) {
    static SafetyHookInline* hook_ptr{};
    static thread_local bool refuse{};
    SafetyHookInline hook;
    hook_ptr = &hook;
    refuse = false;

    struct Hook {
        static LPVOID WINAPI alloc(LPVOID address, SIZE_T size, DWORD type, DWORD protect) {
            if (refuse) {
                SetLastError(ERROR_ACCESS_DENIED);
                return nullptr;
            }

            return hook_ptr->stdcall<LPVOID>(address, size, type, protect);
        }

        static void fn() {}
    };

    auto hook_result =
        SafetyHookInline::create(reinterpret_cast<void*>(&VirtualAlloc), Hook::alloc, SafetyHookInline::StartDisabled);
    ASSERT_TRUE(hook_result.has_value());
    hook = std::move(hook_result.value());
    ASSERT_TRUE(hook.enable().has_value());

    // The `lea` can't be copied far away, but the hook fails because no memory can be allocated at all.
    Xbyak::CodeGenerator cg{};
    Xbyak::Label label{};
    cg.lea(rax, ptr[rip + label]);
    cg.ret();
    cg.nop(10, false);
    cg.L(label);

    auto allocator = safetyhook::Allocator::create();
    refuse = true;
    auto refused = SafetyHookInline::create(allocator, cg.getCode<void (*)()>(), Hook::fn);
    refuse = false;

    ASSERT_FALSE(refused.has_value());
    ASSERT_EQ(refused.error().type, SafetyHookInline::Error::BAD_ALLOCATION);
    EXPECT_EQ(refused.error().allocator_error, safetyhook::Allocator::Error::BAD_VIRTUAL_ALLOC);
}
#endif

TEST(InlineHookX64, FunctionWithNoNearbyMemoryIsHooked) {
    Xbyak::CodeGenerator cg{5'000'000'000}; // 5 GB
    Xbyak::Label start{};

    cg.nop(2'500'000'000, false); // 2.5 GB
    cg.L(start);

#if SAFETYHOOK_OS_WINDOWS
    cg.mov(dword[rsp + 8], ecx);
    cg.mov(eax, dword[rsp + 8]);
    cg.imul(eax, dword[rsp + 8]);
#elif SAFETYHOOK_OS_LINUX
    cg.mov(eax, edi);
    cg.imul(eax, edi);
#endif

    cg.ret();

    auto fn = reinterpret_cast<int (*)(int)>(const_cast<uint8_t*>(start.getAddress()));

    EXPECT_EQ(fn(2), 4);
    EXPECT_EQ(fn(3), 9);
    EXPECT_EQ(fn(4), 16);

    static SafetyHookInline* hook_ptr{};
    SafetyHookInline hook;
    hook_ptr = &hook;

    struct Hook {
        static int fn(int a) { return hook_ptr->call<int>(a) * a; }
    };

    auto hook_result = SafetyHookInline::create(fn, Hook::fn);

    ASSERT_TRUE(hook_result.has_value());

    hook = std::move(hook_result.value());

    EXPECT_EQ(fn(2), 8);
    EXPECT_EQ(fn(3), 27);
    EXPECT_EQ(fn(4), 64);

    hook.reset();

    EXPECT_EQ(fn(2), 4);
    EXPECT_EQ(fn(3), 9);
    EXPECT_EQ(fn(4), 16);
}

TEST(InlineHookX64, FunctionCallingNextInstructionIsNotHooked) {
    struct Hook {
        static void fn() {}
    };

    // From the trampoline, the call would push a trampoline address. x86 pushes the original one with `push imm32`
    // instead, which can't hold a 64-bit address, so here the hook fails.
    Xbyak::CodeGenerator cg{};
    Xbyak::Label next{};
    cg.call(next);
    cg.L(next);
    cg.pop(rax);
    cg.ret();
    cg.nop(10, false);

    auto hook_result = SafetyHookInline::create(cg.getCode<void (*)()>(), Hook::fn);
    ASSERT_FALSE(hook_result.has_value());
    EXPECT_EQ(hook_result.error().type, SafetyHookInline::Error::UNSUPPORTED_INSTRUCTION_IN_TRAMPOLINE);
}

TEST(InlineHookX64, FunctionWithRipRelativeCallIsHooked) {
    static SafetyHookInline* hook_ptr{};
    SafetyHookInline hook;
    hook_ptr = &hook;

    struct Target {
        static int fn() { return 42; }
    };

    struct Hook {
        static int fn() { return hook_ptr->call<int>() + 1; }
    };

    // `call [rip + slot]` is how calls through the import table look. It has no immediate, unlike `call $+5`.
    Xbyak::CodeGenerator cg{};
    Xbyak::Label slot{};
    cg.sub(rsp, 0x28);
    cg.call(ptr[rip + slot]);
    cg.add(rsp, 0x28);
    cg.ret();
    cg.L(slot);
    cg.dq(reinterpret_cast<uint64_t>(&Target::fn));

    const auto fn = cg.getCode<int (*)()>();

    EXPECT_EQ(fn(), 42);

    hook = safetyhook::create_inline(fn, Hook::fn);

    EXPECT_EQ(fn(), 43);

    hook.reset();

    EXPECT_EQ(fn(), 42);
}

#endif
