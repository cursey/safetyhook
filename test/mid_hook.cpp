#include <algorithm>
#include <chrono>
#include <iterator>
#include <optional>
#include <thread>

#include <gtest/gtest.h>
#include <safetyhook.hpp>
#include <xbyak/xbyak.h>

#include "other_patch.hpp"

TEST(MidHook, MidHookToChangeARegister) {
    struct Target {
        SAFETYHOOK_NOINLINE static int SAFETYHOOK_FASTCALL add_42(int a) { return a + 42; }
    };

    using Add42Fn = int(SAFETYHOOK_FASTCALL*)(int);
    // Force a real indirect call so MinGW Release cannot optimize around runtime patching.
    Add42Fn volatile add_42 = Target::add_42;

    EXPECT_EQ(add_42(0), 42);

    SafetyHookMid hook;

    struct Hook {
        static void add_42(SafetyHookContext& ctx) {
#if SAFETYHOOK_OS_WINDOWS
#if SAFETYHOOK_ARCH_X86_64
            ctx.rcx = 1337 - 42;
#elif SAFETYHOOK_ARCH_X86_32
            ctx.ecx = 1337 - 42;
#endif
#elif SAFETYHOOK_OS_LINUX
#if SAFETYHOOK_ARCH_X86_64
            ctx.rdi = 1337 - 42;
#elif SAFETYHOOK_ARCH_X86_32
            *reinterpret_cast<int*>(ctx.esp + 4) = 1337 - 42;
#endif
#endif
        }
    };

    auto hook_result = SafetyHookMid::create(Target::add_42, Hook::add_42);

    ASSERT_TRUE(hook_result.has_value());

    hook = std::move(hook_result.value());

    EXPECT_EQ(add_42(1), 1337);

    hook.reset();

    EXPECT_EQ(add_42(2), 44);
}

#if SAFETYHOOK_ARCH_X86_64
TEST(MidHook, MidHookToChangeAnXMMRegister) {
    struct Target {
        SAFETYHOOK_NOINLINE static float SAFETYHOOK_FASTCALL add_42(float a) { return a + 0.42f; }
    };

    using Add42Fn = float(SAFETYHOOK_FASTCALL*)(float);
    // Force a real indirect call so MinGW Release cannot optimize around runtime patching.
    Add42Fn volatile add_42 = Target::add_42;

    EXPECT_FLOAT_EQ(add_42(0.0f), 0.42f);

    SafetyHookMid hook;

    struct Hook {
        static void add_42(SafetyHookContext& ctx) { ctx.xmm0.f32[0] = 1337.0f - 0.42f; }
    };

    auto hook_result = SafetyHookMid::create(Target::add_42, Hook::add_42);

    ASSERT_TRUE(hook_result.has_value());

    hook = std::move(hook_result.value());

    EXPECT_FLOAT_EQ(add_42(1.0f), 1337.0f);

    hook.reset();

    EXPECT_FLOAT_EQ(add_42(2.0f), 2.42f);
}
#endif

TEST(MidHook, MidHookEnableAndDisable) {
    struct Target {
        SAFETYHOOK_NOINLINE static int SAFETYHOOK_FASTCALL add_42(int a) {
            volatile int b = a;
            return b + 42;
        }
    };

    using Add42Fn = int(SAFETYHOOK_FASTCALL*)(int);
    // Force a real indirect call so MinGW Release cannot optimize around runtime patching.
    Add42Fn volatile add_42 = Target::add_42;

    EXPECT_EQ(add_42(0), 42);
    EXPECT_EQ(add_42(1), 43);
    EXPECT_EQ(add_42(2), 44);

    SafetyHookMid hook;

    struct Hook {
        static void add_42(SafetyHookContext& ctx) {
#if SAFETYHOOK_OS_WINDOWS
#if SAFETYHOOK_ARCH_X86_64
            ctx.rcx = 1337 - 42;
#elif SAFETYHOOK_ARCH_X86_32
            ctx.ecx = 1337 - 42;
#endif
#elif SAFETYHOOK_OS_LINUX
#if SAFETYHOOK_ARCH_X86_64
            ctx.rdi = 1337 - 42;
#elif SAFETYHOOK_ARCH_X86_32
            *reinterpret_cast<int*>(ctx.esp + 4) = 1337 - 42;
#endif
#endif
        }
    };

    auto hook_result = SafetyHookMid::create(Target::add_42, Hook::add_42, SafetyHookMid::StartDisabled);

    ASSERT_TRUE(hook_result.has_value());

    hook = std::move(hook_result.value());

    EXPECT_EQ(add_42(0), 42);
    EXPECT_EQ(add_42(1), 43);
    EXPECT_EQ(add_42(2), 44);

    ASSERT_TRUE(hook.enable().has_value());

    EXPECT_EQ(add_42(1), 1337);
    EXPECT_EQ(add_42(2), 1337);
    EXPECT_EQ(add_42(3), 1337);

    ASSERT_TRUE(hook.disable().has_value());

    EXPECT_EQ(add_42(0), 42);
    EXPECT_EQ(add_42(1), 43);
    EXPECT_EQ(add_42(2), 44);

    hook.reset();

    EXPECT_EQ(add_42(0), 42);
    EXPECT_EQ(add_42(1), 43);
    EXPECT_EQ(add_42(2), 44);
}

namespace {
void set_first_int_arg(SafetyHookContext& ctx, int value) {
#if SAFETYHOOK_OS_WINDOWS
#if SAFETYHOOK_ARCH_X86_64
    ctx.rcx = static_cast<uintptr_t>(value);
#elif SAFETYHOOK_ARCH_X86_32
    ctx.ecx = static_cast<uintptr_t>(value);
#endif
#elif SAFETYHOOK_OS_LINUX
#if SAFETYHOOK_ARCH_X86_64
    ctx.rdi = static_cast<uintptr_t>(value);
#elif SAFETYHOOK_ARCH_X86_32
    *reinterpret_cast<int*>(ctx.esp + 4) = value;
#endif
#endif
}
} // namespace

TEST(MidHook, MidHookAboveInlineHookOnSameTargetSurvivesLowerRemoval) {
    struct Target {
        SAFETYHOOK_NOINLINE static int SAFETYHOOK_FASTCALL get(int a) {
            volatile int b = a;
            return b;
        }
    };

    using GetFn = int(SAFETYHOOK_FASTCALL*)(int);
    GetFn volatile get = Target::get;

    EXPECT_EQ(get(5), 5);

    // Bottom: passthrough inline hook.
    static SafetyHookInline* inline_ptr{};
    SafetyHookInline inline_hook;
    inline_ptr = &inline_hook;

    struct Passthrough {
        static int SAFETYHOOK_FASTCALL get(int a) { return inline_ptr->fastcall<int>(a); }
    };

    inline_hook = safetyhook::create_inline(Target::get, Passthrough::get);

    EXPECT_EQ(get(5), 5);

    // Top: mid hook on the same target, forcing the arg to 1337.
    SafetyHookMid mid_hook;

    struct Mid {
        static void get(SafetyHookContext& ctx) { set_first_int_arg(ctx, 1337); }
    };

    mid_hook = safetyhook::create_mid(Target::get, Mid::get);

    EXPECT_EQ(get(5), 1337);

    // Remove the lower hook; the mid hook must keep working.
    inline_hook.reset();

    for (int i = 0; i < 16; ++i) {
        EXPECT_EQ(get(5), 1337);
    }

    mid_hook.reset();
    EXPECT_EQ(get(5), 5);
}

TEST(MidHook, MidHookIsRemovedUnderAnotherPatch) {
    static int calls{};
    calls = 0;

    struct Hook {
        static void fn(SafetyHookContext&) { ++calls; }
    };

    Xbyak::CodeGenerator cg{};
    cg.mov(Xbyak::util::eax, 1);
    cg.ret();
    cg.nop(10, false);

    auto fn = cg.getCode<int (*)()>();
    auto hook = safetyhook::create_mid(fn, Hook::fn);
    ASSERT_EQ(*cg.getCode(), 0xE9);
    OtherPatch patch{const_cast<uint8_t*>(cg.getCode())};
    EXPECT_EQ(fn(), 1001);
    EXPECT_EQ(calls, 1);

    // The other patch stays and doesn't lead to the freed stub.
    hook.reset();
    EXPECT_EQ(fn(), 1001);
    EXPECT_EQ(calls, 1);

    patch.remove();
    EXPECT_EQ(fn(), 1);
    EXPECT_EQ(calls, 1);
}

TEST(MidHook, MidHookReenabledAfterInlineHookBelowRemoved) {
    struct Target {
        SAFETYHOOK_NOINLINE static int SAFETYHOOK_FASTCALL get(int a) {
            volatile int b = a;
            return b;
        }
    };

    using GetFn = int(SAFETYHOOK_FASTCALL*)(int);
    GetFn volatile get = Target::get;

    static SafetyHookInline* inline_ptr{};
    SafetyHookInline inline_hook;
    inline_ptr = &inline_hook;

    struct Plus100 {
        static int SAFETYHOOK_FASTCALL get(int a) { return inline_ptr->fastcall<int>(a) + 100; }
    };

    struct Mid {
        static void get(SafetyHookContext& ctx) { set_first_int_arg(ctx, 1337); }
    };

    inline_hook = safetyhook::create_inline(Target::get, Plus100::get);
    auto mid_hook = safetyhook::create_mid(Target::get, Mid::get);

    EXPECT_EQ(get(5), 1437);

    // The mid hook's trampoline leads through the inline hook's. Remove the inline hook while the mid hook is off.
    ASSERT_TRUE(mid_hook.disable().has_value());
    inline_hook.reset();
    ASSERT_TRUE(mid_hook.enable().has_value());

    EXPECT_EQ(get(5), 1337);

    mid_hook.reset();
    EXPECT_EQ(get(5), 5);
}

#if SAFETYHOOK_OS_WINDOWS
TEST(MidHook, StubIsFreedAfterTheHookIsRemoved) {
    struct Hook {
        static void fn(SafetyHookContext&) {}
    };

    const auto page_size = safetyhook::system_info().page_size;
    auto page = safetyhook::vm_allocate(nullptr, page_size, safetyhook::VM_ACCESS_RWX);
    auto unrelated = safetyhook::vm_allocate(nullptr, page_size, safetyhook::VM_ACCESS_RWX);
    ASSERT_TRUE(page.has_value());
    ASSERT_TRUE(unrelated.has_value());
    constexpr uint8_t code[]{0xB8, 42, 0, 0, 0, 0xC3}; // mov eax, 42; ret
    std::copy(std::begin(code), std::end(code), page.value());
    auto fn = reinterpret_cast<int (*)()>(page.value());
    auto allocator = safetyhook::Allocator::create();
    auto hook_result = SafetyHookMid::create(allocator, fn, Hook::fn);
    ASSERT_TRUE(hook_result.has_value());
    std::optional<SafetyHookMid> hook{std::move(hook_result.value())};
    std::thread destroying{};
    std::optional<safetyhook::Allocation> other{};

    // The hook can't be removed while something else is being patched, so its destructor waits. The target still jumps
    // to the stub then, and memory that's allocated meanwhile can't be the stub's.
    auto patched = safetyhook::trap_threads(unrelated.value(), 1, unrelated.value() + 0x800, 1, {}, [&] {
        destroying = std::thread{[&] { hook.reset(); }};
        std::this_thread::sleep_for(std::chrono::milliseconds{200});
        other = allocator->allocate(128).value();
        constexpr uint8_t other_code[]{0xB8, 1, 0, 0, 0, 0xC3}; // mov eax, 1; ret
        std::copy(std::begin(other_code), std::end(other_code), other->data());
        EXPECT_EQ(fn(), 42);
    });
    destroying.join();

    EXPECT_TRUE(patched.has_value());
    EXPECT_EQ(fn(), 42);
    safetyhook::vm_free(page.value(), page_size);
    safetyhook::vm_free(unrelated.value(), page_size);
}
#endif
