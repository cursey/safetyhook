#include <array>
#include <atomic>
#include <chrono>
#include <string>
#include <string_view>
#include <thread>

#include <gtest/gtest.h>
#include <safetyhook.hpp>
#include <xbyak/xbyak.h>

// `SAFETYHOOK_FASTCALL`, except on Linux x86, where that's empty. Passing the first argument in `ECX` there too keeps
// the instructions that read it short, so the instruction after them gets relocated as well.
#if SAFETYHOOK_OS_LINUX && SAFETYHOOK_ARCH_X86_32
#define TEST_FASTCALL __attribute__((fastcall))
#else
#define TEST_FASTCALL SAFETYHOOK_FASTCALL
#endif

using namespace std::literals;
using namespace Xbyak::util;

TEST(InlineHook, FunctionHookedMultipleTimes) {
    struct Target {
        SAFETYHOOK_NOINLINE static std::string fn(std::string name) { return "hello " + name; }
    };

    EXPECT_EQ(Target::fn("world"), "hello world"sv);

    // First hook.
    static SafetyHookInline* hook0_ptr{};
    SafetyHookInline hook0;
    hook0_ptr = &hook0;

    struct Hook0 {
        static std::string fn(std::string name) { return hook0_ptr->call<std::string>(name + " and bob"); }
    };

    auto hook0_result = SafetyHookInline::create(Target::fn, Hook0::fn);

    ASSERT_TRUE(hook0_result.has_value());

    hook0 = std::move(*hook0_result);

    EXPECT_EQ(Target::fn("world"), "hello world and bob"sv);

    // Second hook.
    static SafetyHookInline* hook1_ptr{};
    SafetyHookInline hook1;
    hook1_ptr = &hook1;

    struct Hook1 {
        static std::string fn(std::string name) { return hook1_ptr->call<std::string>(name + " and alice"); }
    };

    auto hook1_result = SafetyHookInline::create(Target::fn, Hook1::fn);

    ASSERT_TRUE(hook1_result.has_value());

    hook1 = std::move(*hook1_result);

    EXPECT_EQ(Target::fn("world"), "hello world and alice and bob"sv);

    // Third hook.
    static SafetyHookInline* hook2_ptr{};
    SafetyHookInline hook2;
    hook2_ptr = &hook2;

    struct Hook2 {
        static std::string fn(std::string name) { return hook2_ptr->call<std::string>(name + " and eve"); }
    };

    auto hook2_result = SafetyHookInline::create(Target::fn, Hook2::fn);

    ASSERT_TRUE(hook2_result.has_value());

    hook2 = std::move(*hook2_result);

    EXPECT_EQ(Target::fn("world"), "hello world and eve and alice and bob"sv);

    // Fourth hook.
    static SafetyHookInline* hook3_ptr{};
    SafetyHookInline hook3;
    hook3_ptr = &hook3;

    struct Hook3 {
        static std::string fn(std::string name) { return hook3_ptr->call<std::string>(name + " and carol"); }
    };

    auto hook3_result = SafetyHookInline::create(Target::fn, Hook3::fn);

    ASSERT_TRUE(hook3_result.has_value());

    hook3 = std::move(*hook3_result);

    EXPECT_EQ(Target::fn("world"), "hello world and carol and eve and alice and bob"sv);

    // Unhook.
    hook3.reset();
    hook2.reset();
    hook1.reset();
    hook0.reset();
}

namespace {
SafetyHookInline *bob_slot, *alice_slot, *eve_slot, *carol_slot;
std::string bob(std::string n) {
    return bob_slot->call<std::string>(n + " and bob");
}
std::string alice(std::string n) {
    return alice_slot->call<std::string>(n + " and alice");
}
std::string eve(std::string n) {
    return eve_slot->call<std::string>(n + " and eve");
}
std::string carol(std::string n) {
    return carol_slot->call<std::string>(n + " and carol");
}
} // namespace

TEST(InlineHook, MiddleHookRemovedFromChain) {
    struct Target {
        SAFETYHOOK_NOINLINE static std::string fn(std::string name) { return "hello " + name; }
    };

    SafetyHookInline a, b, c;
    bob_slot = &a;
    alice_slot = &b;
    eve_slot = &c;
    a = safetyhook::create_inline(Target::fn, bob);   // bottom
    b = safetyhook::create_inline(Target::fn, alice); // middle
    c = safetyhook::create_inline(Target::fn, eve);   // top

    EXPECT_EQ(Target::fn("world"), "hello world and eve and alice and bob"sv);

    // Remove the middle hook; the others must remain.
    b.reset();
    for (int i = 0; i < 16; ++i) {
        EXPECT_EQ(Target::fn("world"), "hello world and eve and bob"sv);
    }

    c.reset();
    EXPECT_EQ(Target::fn("world"), "hello world and bob"sv);

    a.reset();
    EXPECT_EQ(Target::fn("world"), "hello world"sv);
}

TEST(InlineHook, HooksRemovedInArbitraryOrder) {
    struct Target {
        SAFETYHOOK_NOINLINE static std::string fn(std::string name) { return "hello " + name; }
    };

    SafetyHookInline a, b, c, d;
    bob_slot = &a;
    alice_slot = &b;
    eve_slot = &c;
    carol_slot = &d;
    a = safetyhook::create_inline(Target::fn, bob);
    b = safetyhook::create_inline(Target::fn, alice);
    c = safetyhook::create_inline(Target::fn, eve);
    d = safetyhook::create_inline(Target::fn, carol);

    EXPECT_EQ(Target::fn("world"), "hello world and carol and eve and alice and bob"sv);

    b.reset(); // middle (alice)
    EXPECT_EQ(Target::fn("world"), "hello world and carol and eve and bob"sv);

    a.reset(); // bottom (bob)
    EXPECT_EQ(Target::fn("world"), "hello world and carol and eve"sv);

    d.reset(); // top (carol)
    EXPECT_EQ(Target::fn("world"), "hello world and eve"sv);

    c.reset(); // last (eve)
    EXPECT_EQ(Target::fn("world"), "hello world"sv);
}

TEST(InlineHook, MiddleHookReenabledKeepsItsPlace) {
    struct Target {
        SAFETYHOOK_NOINLINE static std::string fn(std::string name) { return "hello " + name; }
    };

    SafetyHookInline a, b, c;
    bob_slot = &a;
    alice_slot = &b;
    eve_slot = &c;
    a = safetyhook::create_inline(Target::fn, bob);
    b = safetyhook::create_inline(Target::fn, alice);
    c = safetyhook::create_inline(Target::fn, eve);

    ASSERT_TRUE(b.disable().has_value());
    EXPECT_FALSE(b.enabled());
    EXPECT_EQ(Target::fn("world"), "hello world and eve and bob"sv);
    EXPECT_EQ(b.call<std::string>("world"s), "hello world and bob"sv);

    ASSERT_TRUE(b.enable().has_value());
    EXPECT_EQ(Target::fn("world"), "hello world and eve and alice and bob"sv);

    c.reset();
    EXPECT_EQ(Target::fn("world"), "hello world and alice and bob"sv);

    a.reset();
    b.reset();
    EXPECT_EQ(Target::fn("world"), "hello world"sv);
}

TEST(InlineHook, HookReenabledAfterHookBelowRemoved) {
    struct Target {
        SAFETYHOOK_NOINLINE static std::string fn(std::string name) { return "hello " + name; }
    };

    SafetyHookInline a, b;
    bob_slot = &a;
    alice_slot = &b;
    a = safetyhook::create_inline(Target::fn, bob);
    b = safetyhook::create_inline(Target::fn, alice);

    // a built the relocated code b's trampoline leads to; remove it while b is disabled.
    ASSERT_TRUE(b.disable().has_value());
    a.reset();
    ASSERT_TRUE(b.enable().has_value());

    EXPECT_EQ(Target::fn("world"), "hello world and alice"sv);

    b.reset();
    EXPECT_EQ(Target::fn("world"), "hello world"sv);
}

TEST(InlineHook, HooksFollowTargetCodeChangedWhileDisabled) {
    Xbyak::CodeGenerator cg{};
    cg.mov(eax, 1);
    cg.ret();

    const auto fn = cg.getCode<int (*)()>();
    auto* immediate = const_cast<uint8_t*>(cg.getCode()) + 1; // mov eax, imm32

    static SafetyHookInline* old_hook_ptr{};
    static SafetyHookInline* new_hook_ptr{};

    struct Hooks {
        static int old_fn() { return old_hook_ptr->call<int>() + 10; }
        static int new_fn() { return new_hook_ptr->call<int>() + 100; }
    };

    SafetyHookInline old_hook;
    SafetyHookInline new_hook;
    old_hook_ptr = &old_hook;
    new_hook_ptr = &new_hook;

    old_hook = safetyhook::create_inline(fn, Hooks::old_fn);
    EXPECT_EQ(fn(), 11);

    // The target's code changes while no hook on it is enabled, then the hook is enabled again.
    ASSERT_TRUE(old_hook.disable().has_value());
    *immediate = 2;
    ASSERT_TRUE(old_hook.enable().has_value());
    EXPECT_EQ(fn(), 12);

    // It changes again, then a new hook is stacked on.
    ASSERT_TRUE(old_hook.disable().has_value());
    EXPECT_EQ(fn(), 2);
    *immediate = 3;
    new_hook = safetyhook::create_inline(fn, Hooks::new_fn);
    EXPECT_EQ(fn(), 103);

    ASSERT_TRUE(old_hook.enable().has_value());
    EXPECT_EQ(fn(), 113);

    new_hook.reset();
    old_hook.reset();
    EXPECT_EQ(fn(), 3);
}

TEST(InlineHook, ReplacedRelocationIsKeptForCallsStillRunningIt) {
    struct Hook {
        static int fn() { return 0; }
    };

    Xbyak::CodeGenerator cg{};
    cg.mov(eax, 1);
    cg.ret();
    cg.nop(10, false);
    const auto other_offset = cg.getSize();
    cg.mov(eax, 7);
    cg.ret();

    auto* fn = const_cast<uint8_t*>(cg.getCode());
    auto* other = fn + other_offset;
    auto* immediate = fn + 1; // mov eax, imm32
    auto allocator = safetyhook::Allocator::create();

    auto a = SafetyHookInline::create(allocator, fn, Hook::fn, SafetyHookInline::StartDisabled);
    auto b = SafetyHookInline::create(allocator, fn, Hook::fn, SafetyHookInline::StartDisabled);
    ASSERT_TRUE(a.has_value());
    ASSERT_TRUE(b.has_value());

    // a's trampoline is the relocated code. It stays behind for b when a is removed.
    const auto old_relocation = reinterpret_cast<int (*)()>(a->trampoline().data());
    a->reset();
    EXPECT_EQ(old_relocation(), 1);

    // The target's code changes while no hook is enabled, so enabling b relocates it again.
    *immediate = 2;
    ASSERT_TRUE(b->enable().has_value());
    EXPECT_EQ(b->call<int>(), 2);

    // A call that entered the old relocation before that may still be running it, so its memory can't go to the next
    // trampoline the allocator hands out.
    auto c = SafetyHookInline::create(allocator, other, Hook::fn);
    ASSERT_TRUE(c.has_value());
    EXPECT_EQ(old_relocation(), 1);
}

#if SAFETYHOOK_OS_WINDOWS
// Only Windows traps threads while patching; elsewhere patching code another thread is running is a race.
TEST(InlineHook, StackedHooksToggledWhileTargetIsRunning) {
    Xbyak::CodeGenerator cg{};
    cg.mov(eax, 1);
    cg.ret();

    const auto fn = cg.getCode<int (*)()>();

    static std::array<SafetyHookInline, 3> hooks{};

    struct Hooks {
        static int a() { return hooks[0].unsafe_call<int>() + 10; }
        static int b() { return hooks[1].unsafe_call<int>() + 100; }
        static int c() { return hooks[2].unsafe_call<int>() + 1000; }
    };

    hooks[0] = safetyhook::create_inline(fn, Hooks::a);
    hooks[1] = safetyhook::create_inline(fn, Hooks::b);
    hooks[2] = safetyhook::create_inline(fn, Hooks::c);

    std::atomic<bool> is_running{true};
    std::atomic<size_t> calls{};
    std::atomic<size_t> bad_calls{};
    std::atomic<int> bad_result{};

    std::thread worker{[&] {
        while (is_running.load(std::memory_order_relaxed)) {
            // Whatever is enabled at the time, a call runs the original code and each hook at most once. The check is
            // unsigned so that no negative result passes it.
            const auto result = fn();
            const auto hooked = static_cast<unsigned>(result) - 1;

            if (hooked % 10 != 0 || hooked / 10 % 10 > 1 || hooked / 100 % 10 > 1 || hooked / 1000 > 1) {
                bad_result.store(result, std::memory_order_relaxed);
                bad_calls.fetch_add(1, std::memory_order_relaxed);
            }

            calls.fetch_add(1, std::memory_order_relaxed);
        }
    }};

    // Toggling one hook at a time in this order goes through every combination of enabled hooks, none included.
    constexpr std::array<size_t, 8> order{0, 1, 0, 2, 0, 1, 0, 2};
    auto toggled = true;

    for (auto round = 0; round < 500; ++round) {
        for (const auto i : order) {
            auto& hook = hooks[i];
            toggled = toggled && (hook.enabled() ? hook.disable() : hook.enable()).has_value();
        }
    }

    is_running.store(false, std::memory_order_relaxed);
    worker.join();

    for (auto& hook : hooks) {
        hook.reset();
    }

    EXPECT_TRUE(toggled);
    EXPECT_GT(calls.load(), 0u);
    EXPECT_EQ(bad_calls.load(), 0u) << "last bad result: " << bad_result.load();
    EXPECT_EQ(fn(), 1);
}
#endif

TEST(InlineHook, FunctionWithMultipleArgsHooked) {
    struct Target {
        SAFETYHOOK_NOINLINE static int add(int x, int y) { return x + y; }
    };

    using AddFn = int (*)(int, int);
    // Force a real indirect call so MinGW Release cannot optimize around runtime patching.
    AddFn volatile add = Target::add;

    EXPECT_EQ(add(2, 3), 5);

    static SafetyHookInline* add_hook_ptr{};
    SafetyHookInline add_hook;
    add_hook_ptr = &add_hook;

    struct AddHook {
        static int add(int x, int y) { return add_hook_ptr->call<int>(x * 2, y * 2); }
    };

    auto add_hook_result = SafetyHookInline::create(Target::add, AddHook::add);

    ASSERT_TRUE(add_hook_result.has_value());

    add_hook = std::move(*add_hook_result);

    EXPECT_EQ(add(3, 4), 14);

    add_hook.reset();

    EXPECT_EQ(add(5, 6), 11);
}

#if SAFETYHOOK_OS_WINDOWS
TEST(InlineHook, ActiveFunctionIsHookedAndUnhooked) {
    static std::atomic<int> count = 0;
    static std::atomic<bool> is_running = true;
    static std::atomic<bool> pause_worker = false;
    static std::atomic<bool> worker_paused = false;

    count.store(0, std::memory_order_relaxed);
    is_running.store(true, std::memory_order_relaxed);
    pause_worker.store(false, std::memory_order_relaxed);
    worker_paused.store(false, std::memory_order_relaxed);

    struct Target {
        SAFETYHOOK_NOINLINE static std::string say_hello(int times) { return "Hello #" + std::to_string(times); }

        static void say_hello_infinitely() {
            while (is_running.load(std::memory_order_relaxed)) {
                if (pause_worker.load(std::memory_order_acquire)) {
                    worker_paused.store(true, std::memory_order_release);
                    while (pause_worker.load(std::memory_order_acquire) && is_running.load(std::memory_order_relaxed)) {
                        std::this_thread::yield();
                    }
                    worker_paused.store(false, std::memory_order_release);
                    continue;
                }

                say_hello(count.fetch_add(1, std::memory_order_relaxed));
            }
        }
    };

    std::thread t{Target::say_hello_infinitely};

    std::this_thread::sleep_for(1s);

    // This test hooks code in the same image as safetyhook, which makes trap_threads keep the page executable.
    // Pause the worker while patching so the test does not race instruction writes. Hooking other images does not
    // need this manual synchronization because thread trapping redirects execution during the patch window.
    pause_worker.store(true, std::memory_order_release);

    while (!worker_paused.load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }

    static SafetyHookInline* hook_ptr{};
    SafetyHookInline hook;
    hook_ptr = &hook;

    struct Hook {
        static std::string say_hello(int times [[maybe_unused]]) { return hook_ptr->call<std::string>(1337); }
    };

    const auto stop_worker = [&] {
        is_running.store(false, std::memory_order_relaxed);
        pause_worker.store(false, std::memory_order_release);
        if (t.joinable()) {
            t.join();
        }
    };

    auto hook_result = SafetyHookInline::create(Target::say_hello, Hook::say_hello, SafetyHookInline::StartDisabled);

    if (!hook_result.has_value()) {
        stop_worker();
        FAIL() << "Failed to create inline hook.";
    }

    hook = std::move(*hook_result);

    if (!hook.enable().has_value()) {
        stop_worker();
        FAIL() << "Failed to enable inline hook.";
    }
    pause_worker.store(false, std::memory_order_release);

    EXPECT_EQ(Target::say_hello(0), "Hello #1337"sv);

    std::this_thread::sleep_for(1s);

    pause_worker.store(true, std::memory_order_release);

    while (!worker_paused.load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }

    hook.reset();

    stop_worker();

    EXPECT_EQ(Target::say_hello(0), "Hello #0"sv);
    EXPECT_GT(count.load(std::memory_order_relaxed), 0);
}
#endif

TEST(InlineHook, FunctionWithShortUnconditionalBranchIsHooked) {
    static SafetyHookInline* hook_ptr{};
    SafetyHookInline hook;
    hook_ptr = &hook;

    struct Hook {
        static int SAFETYHOOK_FASTCALL fn() { return hook_ptr->fastcall<int>() + 42; };
    };

    Xbyak::CodeGenerator cg{};

    cg.jmp("@f");
    cg.mov(eax, 0);
    cg.ret();
    cg.nop(10, false);
    cg.L("@@");
    cg.mov(eax, 1);
    cg.ret();
    cg.nop(10, false);

    const auto fn = cg.getCode<int(SAFETYHOOK_FASTCALL*)()>();

    EXPECT_EQ(fn(), 1);

    hook = safetyhook::create_inline(fn, Hook::fn);

    EXPECT_EQ(fn(), 43);

    hook.reset();

    EXPECT_EQ(fn(), 1);
}

TEST(InlineHook, FunctionWithShortConditionalBranchIsHooked) {
    static SafetyHookInline* hook_ptr{};
    SafetyHookInline hook;
    hook_ptr = &hook;

    struct Hook {
        static int TEST_FASTCALL fn(int x) { return hook_ptr->original<int(TEST_FASTCALL*)(int)>()(x) + 42; };
    };

    Xbyak::CodeGenerator cg{};
    Xbyak::Label label{};
    const auto finalize = [&cg, &label] {
        cg.mov(eax, 0);
        cg.ret();
        cg.nop(10, false);
        cg.L(label);
        cg.mov(eax, 1);
        cg.ret();
        cg.nop(10, false);
        return cg.getCode<int(TEST_FASTCALL*)(int)>();
    };

    // With the argument in a register, `cmp param, 8` is 3 bytes, so the jcc after it is relocated too.
#if SAFETYHOOK_OS_LINUX && SAFETYHOOK_ARCH_X86_64
    constexpr auto param = edi;
#else
    constexpr auto param = ecx;
#endif

    SCOPED_TRACE("JB");
    {
        cg.cmp(param, 8);
        cg.jb(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 1);
        EXPECT_EQ(fn(8), 0);
        EXPECT_EQ(fn(9), 0);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 43);
        EXPECT_EQ(fn(8), 42);
        EXPECT_EQ(fn(9), 42);

        hook.reset();

        EXPECT_EQ(fn(7), 1);
        EXPECT_EQ(fn(8), 0);
        EXPECT_EQ(fn(9), 0);

        cg.reset();
    }

    SCOPED_TRACE("JBE");
    {
        cg.cmp(param, 8);
        cg.jbe(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 1);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 0);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 43);
        EXPECT_EQ(fn(8), 43);
        EXPECT_EQ(fn(9), 42);

        hook.reset();

        EXPECT_EQ(fn(7), 1);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 0);

        cg.reset();
    }

    SCOPED_TRACE("JL");
    {
        cg.cmp(param, 8);
        cg.jl(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 1);
        EXPECT_EQ(fn(8), 0);
        EXPECT_EQ(fn(9), 0);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 43);
        EXPECT_EQ(fn(8), 42);
        EXPECT_EQ(fn(9), 42);

        hook.reset();

        EXPECT_EQ(fn(7), 1);
        EXPECT_EQ(fn(8), 0);
        EXPECT_EQ(fn(9), 0);

        cg.reset();
    }

    SCOPED_TRACE("JLE");
    {
        cg.cmp(param, 8);
        cg.jle(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 1);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 0);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 43);
        EXPECT_EQ(fn(8), 43);
        EXPECT_EQ(fn(9), 42);

        hook.reset();

        EXPECT_EQ(fn(7), 1);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 0);

        cg.reset();
    }

    SCOPED_TRACE("JNB");
    {
        cg.cmp(param, 8);
        cg.jnb(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 1);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 42);
        EXPECT_EQ(fn(8), 43);
        EXPECT_EQ(fn(9), 43);

        hook.reset();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 1);

        cg.reset();
    }

    SCOPED_TRACE("JNBE");
    {
        cg.cmp(param, 8);
        cg.jnbe(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 0);
        EXPECT_EQ(fn(9), 1);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 42);
        EXPECT_EQ(fn(8), 42);
        EXPECT_EQ(fn(9), 43);

        hook.reset();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 0);
        EXPECT_EQ(fn(9), 1);

        cg.reset();
    }

    SCOPED_TRACE("JNL");
    {
        cg.cmp(param, 8);
        cg.jnl(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 1);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 42);
        EXPECT_EQ(fn(8), 43);
        EXPECT_EQ(fn(9), 43);

        hook.reset();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 1);

        cg.reset();
    }

    SCOPED_TRACE("JNLE");
    {
        cg.cmp(param, 8);
        cg.jnle(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 0);
        EXPECT_EQ(fn(9), 1);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 42);
        EXPECT_EQ(fn(8), 42);
        EXPECT_EQ(fn(9), 43);

        hook.reset();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 0);
        EXPECT_EQ(fn(9), 1);

        cg.reset();
    }

    SCOPED_TRACE("JNO");
    {
        cg.cmp(param, 8);
        cg.jno(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 1);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 1);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 43);
        EXPECT_EQ(fn(8), 43);
        EXPECT_EQ(fn(9), 43);

        hook.reset();

        EXPECT_EQ(fn(7), 1);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 1);

        cg.reset();
    }

    SCOPED_TRACE("JNP");
    {
        cg.cmp(param, 8);
        cg.jnp(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 0);
        EXPECT_EQ(fn(9), 1);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 42);
        EXPECT_EQ(fn(8), 42);
        EXPECT_EQ(fn(9), 43);

        hook.reset();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 0);
        EXPECT_EQ(fn(9), 1);

        cg.reset();
    }

    SCOPED_TRACE("JNS");
    {
        cg.cmp(param, 8);
        cg.jns(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 1);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 42);
        EXPECT_EQ(fn(8), 43);
        EXPECT_EQ(fn(9), 43);

        hook.reset();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 1);

        cg.reset();
    }

    SCOPED_TRACE("JNZ");
    {
        cg.cmp(param, 8);
        cg.jnz(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 1);
        EXPECT_EQ(fn(8), 0);
        EXPECT_EQ(fn(9), 1);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 43);
        EXPECT_EQ(fn(8), 42);
        EXPECT_EQ(fn(9), 43);

        hook.reset();

        EXPECT_EQ(fn(7), 1);
        EXPECT_EQ(fn(8), 0);
        EXPECT_EQ(fn(9), 1);

        cg.reset();
    }

    SCOPED_TRACE("JO");
    {
        cg.cmp(param, 8);
        cg.jo(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 0);
        EXPECT_EQ(fn(9), 0);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 42);
        EXPECT_EQ(fn(8), 42);
        EXPECT_EQ(fn(9), 42);

        hook.reset();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 0);
        EXPECT_EQ(fn(9), 0);

        cg.reset();
    }

    SCOPED_TRACE("JP");
    {
        cg.cmp(param, 8);
        cg.jp(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 1);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 0);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 43);
        EXPECT_EQ(fn(8), 43);
        EXPECT_EQ(fn(9), 42);

        hook.reset();

        EXPECT_EQ(fn(7), 1);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 0);

        cg.reset();
    }

    SCOPED_TRACE("JS");
    {
        cg.cmp(param, 8);
        cg.js(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 1);
        EXPECT_EQ(fn(8), 0);
        EXPECT_EQ(fn(9), 0);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 43);
        EXPECT_EQ(fn(8), 42);
        EXPECT_EQ(fn(9), 42);

        hook.reset();

        EXPECT_EQ(fn(7), 1);
        EXPECT_EQ(fn(8), 0);
        EXPECT_EQ(fn(9), 0);

        cg.reset();
    }

    SCOPED_TRACE("JZ");
    {
        cg.cmp(param, 8);
        cg.jz(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 0);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 42);
        EXPECT_EQ(fn(8), 43);
        EXPECT_EQ(fn(9), 42);

        hook.reset();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 0);

        cg.reset();
    }

    SCOPED_TRACE("JZ with branch hint prefix");
    {
        cg.cmp(param, 8);
        cg.db(0x3E);
        cg.jz(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 0);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 42);
        EXPECT_EQ(fn(8), 43);
        EXPECT_EQ(fn(9), 42);

        hook.reset();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 0);

        cg.reset();
    }

    SCOPED_TRACE("JZ with address-size prefix");
    {
        // `67` doesn't change a `jz`'s target, so the trampoline drops it.
        cg.cmp(param, 8);
        cg.db(0x67);
        cg.jz(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 0);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(7), 42);
        EXPECT_EQ(fn(8), 43);
        EXPECT_EQ(fn(9), 42);

        hook.reset();

        EXPECT_EQ(fn(7), 0);
        EXPECT_EQ(fn(8), 1);
        EXPECT_EQ(fn(9), 0);

        cg.reset();
    }

    SCOPED_TRACE("LOOP");
    {
        cg.mov(ecx, param);
        cg.loop(label);
        const auto fn = finalize();

        EXPECT_EQ(fn(1), 0);
        EXPECT_EQ(fn(2), 1);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(1), 42);
        EXPECT_EQ(fn(2), 43);

        hook.reset();

        EXPECT_EQ(fn(1), 0);
        EXPECT_EQ(fn(2), 1);

        cg.reset();
    }
}

TEST(InlineHook, FunctionWithAddressSizePrefixedJcxzIsHooked) {
    static SafetyHookInline* hook_ptr{};
    SafetyHookInline hook;
    hook_ptr = &hook;

    struct Hook {
        static int SAFETYHOOK_FASTCALL fn(uintptr_t x) { return hook_ptr->fastcall<int>(x) + 42; };
    };

    Xbyak::CodeGenerator cg{};
    Xbyak::Label label{};

    // `67 E3` only tests the lower half of the count register. A count with just upper bits set is zero for it but not
    // for `E3`, so this fails if the prefix gets lost.
#if SAFETYHOOK_ARCH_X86_64
#if SAFETYHOOK_OS_WINDOWS
    cg.mov(rcx, rcx);
#elif SAFETYHOOK_OS_LINUX
    cg.mov(rcx, rdi);
#endif
    cg.jecxz(label);
    constexpr uintptr_t upper_bits_only = 1ull << 32;
#elif SAFETYHOOK_ARCH_X86_32
#if SAFETYHOOK_OS_WINDOWS
    cg.mov(ecx, ecx);
#elif SAFETYHOOK_OS_LINUX
    cg.mov(ecx, dword[esp + 4]);
#endif
    cg.jcxz(label);
    constexpr uintptr_t upper_bits_only = 1u << 16;
#endif
    cg.mov(eax, 0);
    cg.ret();
    cg.nop(10, false);
    cg.L(label);
    cg.mov(eax, 1);
    cg.ret();
    cg.nop(10, false);

    const auto fn = cg.getCode<int(SAFETYHOOK_FASTCALL*)(uintptr_t)>();

    EXPECT_EQ(fn(0), 1);
    EXPECT_EQ(fn(upper_bits_only), 1);
    EXPECT_EQ(fn(1), 0);

    hook = safetyhook::create_inline(fn, Hook::fn);

    EXPECT_EQ(fn(0), 43);
    EXPECT_EQ(fn(upper_bits_only), 43);
    EXPECT_EQ(fn(1), 42);

    hook.reset();

    EXPECT_EQ(fn(0), 1);
    EXPECT_EQ(fn(upper_bits_only), 1);
    EXPECT_EQ(fn(1), 0);
}

TEST(InlineHook, FunctionWithUnrelocatableShortBranchIsNotHooked) {
    struct Hook {
        static void fn() {}
    };

    Xbyak::CodeGenerator cg{};

    SCOPED_TRACE("Operand size prefix");
    {
        // `66` truncates the target to 16 bits (in 32-bit mode, and on AMD in 64-bit mode).
        Xbyak::Label label{};
        cg.db(0x66);
        cg.jz(label);
        cg.nop(10, false);
        cg.L(label);
        cg.ret();

        EXPECT_FALSE(SafetyHookInline::create(cg.getCode<void (*)()>(), Hook::fn).has_value());

        cg.reset();
    }

    SCOPED_TRACE("Target in the middle of a relocated instruction");
    {
        cg.db(0xEB); // `jmp short +1`, into the imm32 of the mov below.
        cg.db(0x01);
        cg.mov(eax, 0);
        cg.ret();

        EXPECT_FALSE(SafetyHookInline::create(cg.getCode<void (*)()>(), Hook::fn).has_value());

        cg.reset();
    }
}

#if SAFETYHOOK_ARCH_X86_32
TEST(InlineHook, FunctionWithPcThunkCallIsHooked) {
    static SafetyHookInline* hook_ptr{};

    struct Hook {
        static uintptr_t fn() { return hook_ptr->call<uintptr_t>() + 1; }
    };

    for (auto prefixed : {false, true}) {
        for (auto reg : {eax, ecx}) {
            SCOPED_TRACE(std::string{prefixed ? "3E CALL, " : "CALL, "} + reg.toString());

            SafetyHookInline hook;
            hook_ptr = &hook;
            Xbyak::CodeGenerator cg{};
            Xbyak::Label thunk{};

            if (prefixed) {
                cg.db(0x3E); // `DS` segment prefix, which `call` ignores.
            }

            cg.call(thunk);
            auto pc_offset = cg.getSize();
            cg.mov(eax, reg);
            cg.ret();
            cg.nop(10, false);
            cg.L(thunk);
            cg.mov(reg, ptr[esp]);
            cg.ret();

            const auto fn = cg.getCode<uintptr_t (*)()>();
            auto pc = reinterpret_cast<uintptr_t>(fn) + pc_offset;

            EXPECT_EQ(fn(), pc);

            hook = safetyhook::create_inline(fn, Hook::fn);

            EXPECT_EQ(fn(), pc + 1);

            hook.reset();

            EXPECT_EQ(fn(), pc);
        }
    }
}

TEST(InlineHook, FunctionCallingNextInstructionIsHooked) {
    static SafetyHookInline* hook_ptr{};

    struct Hook {
        static uintptr_t fn() { return hook_ptr->call<uintptr_t>() + 1; }
    };

    // `call $+5; pop eax` is how clang gets EIP in 32-bit PIC code, at the start of the function or after setting up a
    // frame. The value popped has to be the original address, not one in the trampoline.
    for (auto frame : {false, true}) {
        for (auto prefixed : {false, true}) {
            SCOPED_TRACE(std::string{frame ? "Frame, " : "No frame, "} + (prefixed ? "3E CALL" : "CALL"));

            SafetyHookInline hook;
            hook_ptr = &hook;
            Xbyak::CodeGenerator cg{};
            Xbyak::Label next{};

            if (frame) {
                cg.push(ebp);
                cg.mov(ebp, esp);
            }

            if (prefixed) {
                cg.db(0x3E); // `DS` segment prefix, which `call` ignores.
            }

            cg.call(next);
            cg.L(next);
            auto pc_offset = cg.getSize();
            cg.pop(eax);

            if (frame) {
                cg.pop(ebp);
            }

            cg.ret();
            cg.nop(10, false);

            const auto fn = cg.getCode<uintptr_t (*)()>();
            auto pc = reinterpret_cast<uintptr_t>(fn) + pc_offset;

            EXPECT_EQ(fn(), pc);

            hook = safetyhook::create_inline(fn, Hook::fn);

            EXPECT_EQ(fn(), pc + 1);

            hook.reset();

            EXPECT_EQ(fn(), pc);
        }
    }
}

TEST(InlineHook, FunctionWithCallReadingReturnAddressIsHooked) {
    static SafetyHookInline* hook_ptr{};
    SafetyHookInline hook;
    hook_ptr = &hook;

    struct Hook {
        static uintptr_t fn() { return hook_ptr->call<uintptr_t>() + 1; }
    };

    // Any callee can read its return address, not just a GCC PC thunk (`mov eax, [esp]; ret`).
    Xbyak::CodeGenerator cg{};
    Xbyak::Label callee{};

    cg.call(callee);
    auto pc_offset = cg.getSize();
    cg.ret();
    cg.nop(10, false);
    cg.L(callee);
    cg.mov(eax, ptr[esp]);
    cg.nop();
    cg.ret();

    const auto fn = cg.getCode<uintptr_t (*)()>();
    auto pc = reinterpret_cast<uintptr_t>(fn) + pc_offset;

    EXPECT_EQ(fn(), pc);

    hook = safetyhook::create_inline(fn, Hook::fn);

    EXPECT_EQ(fn(), pc + 1);

    hook.reset();

    EXPECT_EQ(fn(), pc);
}

TEST(InlineHook, CallFromTrampolineSurvivesUnhook) {
    static SafetyHookInline* hook_ptr{};
    std::atomic<int> entered{};
    std::atomic<int> release{};

    struct Hook {
        // `unsafe_call` doesn't hold the hook's mutex, which `reset` needs while this call is still running.
        static int fn() { return hook_ptr->unsafe_call<int>() + 1; }
        static void other() {}
    };

    Xbyak::CodeGenerator cg{};
    Xbyak::Label callee{};
    Xbyak::Label spin{};

    // fn: call callee; ret
    cg.call(callee);
    cg.ret();
    cg.nop(10, false);

    // callee: entered = 1; wait for release; return 42
    cg.L(callee);
    cg.mov(dword[&entered], 1);
    cg.L(spin);
    cg.pause();
    cg.cmp(dword[&release], 0);
    cg.je(spin);
    cg.mov(eax, 42);
    cg.ret();
    cg.nop(10, false);

    // other: its trampoline jumps back to `mov eax, 1234; ret`.
    auto other = const_cast<uint8_t*>(cg.getCurr());
    cg.nop(5, false);
    cg.mov(eax, 1234);
    cg.ret();

    const auto fn = cg.getCode<int (*)()>();
    auto allocator = safetyhook::Allocator::create();
    auto hook = SafetyHookInline::create(allocator, fn, Hook::fn);
    ASSERT_TRUE(hook.has_value());
    hook_ptr = &*hook;
    auto trampoline = hook->trampoline().address();

    // Remove the hook while the callee runs, and hook `other` so its trampoline reuses the freed memory. The callee has
    // to return to the original function, not to where its trampoline used to be.
    int result{};
    std::thread thread{[&result, fn] { result = fn(); }};

    while (entered == 0) {
        std::this_thread::yield();
    }

    hook->reset();
    auto other_hook = SafetyHookInline::create(allocator, other, Hook::other);
    release = 1;
    thread.join();

    ASSERT_TRUE(other_hook.has_value());
    EXPECT_EQ(other_hook->trampoline().address(), trampoline);
    EXPECT_EQ(result, 43);
}
#endif

TEST(InlineHook, FunctionWithShortJumpInsideTrampoline) {
    Xbyak::CodeGenerator cg{};

    cg.jmp("@f");
    cg.ret();
    cg.L("@@");
    cg.mov(eax, 42);
    cg.ret();
    cg.nop(10, false);

    const auto fn = cg.getCode<int (*)()>();

    EXPECT_EQ(fn(), 42);

    static SafetyHookInline* hook_ptr{};
    SafetyHookInline hook;
    hook_ptr = &hook;

    struct Hook {
        static int fn() { return hook_ptr->call<int>() + 1; }
    };

    hook = safetyhook::create_inline(fn, Hook::fn);

    EXPECT_EQ(fn(), 43);

    hook.reset();

    EXPECT_EQ(fn(), 42);
}

TEST(InlineHook, FunctionWithBackwardJumpInsideTrampoline) {
    static SafetyHookInline* hook_ptr{};

    struct Hook {
        static int TEST_FASTCALL fn(int x) { return hook_ptr->original<int(TEST_FASTCALL*)(int)>()(x) + 1; }
    };

#if SAFETYHOOK_OS_LINUX && SAFETYHOOK_ARCH_X86_64
    constexpr auto param = edi;
#else
    constexpr auto param = ecx;
#endif

    for (auto type : {Xbyak::CodeGenerator::T_SHORT, Xbyak::CodeGenerator::T_NEAR}) {
        SCOPED_TRACE(type == Xbyak::CodeGenerator::T_SHORT ? "Short" : "Near");

        SafetyHookInline hook;
        hook_ptr = &hook;
        Xbyak::CodeGenerator cg{};
        Xbyak::Label top{};

        // Count param down to 0, looping back to the first instruction.
        cg.L(top);
        cg.dec(param);
        cg.jnz(top, type);
        cg.mov(eax, 42);
        cg.ret();
        cg.nop(10, false);

        const auto fn = cg.getCode<int(TEST_FASTCALL*)(int)>();

        EXPECT_EQ(fn(3), 42);

        hook = safetyhook::create_inline(fn, Hook::fn);

        EXPECT_EQ(fn(3), 43);

        hook.reset();

        EXPECT_EQ(fn(3), 42);
    }
}

TEST(InlineHook, FunctionHookCanBeEnableAndDisabled) {
    struct Target {
        SAFETYHOOK_NOINLINE static int fn(int a) {
            volatile int b = a;
            return b * 2;
        }
    };

    using Fn = int (*)(int);
    // Force a real indirect call so MinGW Release cannot optimize around runtime patching.
    Fn volatile fn = Target::fn;

    EXPECT_EQ(fn(1), 2);
    EXPECT_EQ(fn(2), 4);
    EXPECT_EQ(fn(3), 6);

    static SafetyHookInline* hook_ptr{};
    SafetyHookInline hook;
    hook_ptr = &hook;

    struct Hook {
        static int fn(int a) { return hook_ptr->call<int>(a + 1); }
    };

    auto hook0_result = SafetyHookInline::create(Target::fn, Hook::fn, SafetyHookInline::StartDisabled);

    ASSERT_TRUE(hook0_result.has_value());

    hook = std::move(*hook0_result);

    EXPECT_EQ(fn(1), 2);
    EXPECT_EQ(fn(2), 4);
    EXPECT_EQ(fn(3), 6);

    ASSERT_TRUE(hook.enable().has_value());

    EXPECT_EQ(fn(1), 4);
    EXPECT_EQ(fn(2), 6);
    EXPECT_EQ(fn(3), 8);

    ASSERT_TRUE(hook.disable().has_value());

    EXPECT_EQ(fn(1), 2);
    EXPECT_EQ(fn(2), 4);
    EXPECT_EQ(fn(3), 6);

    hook.reset();

    EXPECT_EQ(fn(1), 2);
    EXPECT_EQ(fn(2), 4);
    EXPECT_EQ(fn(3), 6);
}
