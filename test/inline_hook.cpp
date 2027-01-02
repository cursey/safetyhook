#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <gtest/gtest.h>
#include <safetyhook.hpp>
#include <xbyak/xbyak.h>

#include "other_patch.hpp"

#if SAFETYHOOK_OS_WINDOWS
#include <windows.h>
#elif SAFETYHOOK_OS_LINUX
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#endif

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

    hook0 = std::move(hook0_result.value());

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

    hook1 = std::move(hook1_result.value());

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

    hook2 = std::move(hook2_result.value());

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

    hook3 = std::move(hook3_result.value());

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

    // b's trampoline leads through a's. Remove a while b is disabled.
    ASSERT_TRUE(b.disable().has_value());
    a.reset();
    ASSERT_TRUE(b.enable().has_value());

    EXPECT_EQ(Target::fn("world"), "hello world and alice"sv);

    b.reset();
    EXPECT_EQ(Target::fn("world"), "hello world"sv);
}

TEST(InlineHook, StackedHooksWithFreedTrampolinesAreDisabled) {
    struct Hook {
        static int fn() { return 2; }
        static int stacked() { return 3; }
    };

    Xbyak::CodeGenerator cg{};
    cg.mov(eax, 1);
    cg.ret();
    cg.nop(10, false);

    auto fn = cg.getCode<int (*)()>();
    auto allocator = safetyhook::Allocator::create();
    auto hook = SafetyHookInline::create(allocator, fn, Hook::fn);
    ASSERT_TRUE(hook.has_value());
    auto stacked = SafetyHookInline::create(allocator, fn, Hook::stacked);
    ASSERT_TRUE(stacked.has_value());
    EXPECT_EQ(fn(), 3);

    auto page_size = safetyhook::system_info().page_size;
    auto* page = safetyhook::align_down(hook->trampoline().data(), page_size);
#if SAFETYHOOK_OS_WINDOWS
    ASSERT_NE(VirtualFree(page, page_size, MEM_DECOMMIT), FALSE);
#elif SAFETYHOOK_OS_LINUX
    ASSERT_EQ(munmap(page, page_size), 0);
#endif

    // The trampolines can't be written anymore, but the target can.
    EXPECT_TRUE(stacked->disable().has_value());
    EXPECT_TRUE(hook->disable().has_value());
    EXPECT_FALSE(hook->enabled());
    EXPECT_EQ(fn(), 1);
}

TEST(InlineHook, HookIsRemovedUnderAnotherPatch) {
    static SafetyHookInline* hook_ptr{};

    struct Hook {
        static int fn() { return hook_ptr->call<int>() + 10; }
    };

    Xbyak::CodeGenerator cg{};
    cg.mov(eax, 1);
    cg.ret();
    cg.nop(10, false);

    auto fn = cg.getCode<int (*)()>();
    auto hook = safetyhook::create_inline(fn, Hook::fn);
    hook_ptr = &hook;
    EXPECT_EQ(fn(), 11);

    ASSERT_EQ(*cg.getCode(), 0xE9);
    OtherPatch patch{const_cast<uint8_t*>(cg.getCode())};
    EXPECT_EQ(fn(), 1011);

    // The other patch stays and leads past the hook to the original.
    hook.reset();
    EXPECT_EQ(fn(), 1001);

    // It puts the removed hook's jmp back, which still leads to the original.
    patch.remove();
    EXPECT_EQ(fn(), 1);

    hook = safetyhook::create_inline(fn, Hook::fn);
    EXPECT_EQ(fn(), 11);

    hook.reset();
    EXPECT_EQ(fn(), 1);
}

TEST(InlineHook, StackedHooksAreRemovedUnderAnotherPatch) {
    static SafetyHookInline* hook_ptr{};
    static SafetyHookInline* stacked_ptr{};

    struct Hook {
        static int fn() { return hook_ptr->call<int>() + 10; }
        static int stacked() { return stacked_ptr->call<int>() + 100; }
    };

    for (const auto lower_first : {true, false}) {
        SCOPED_TRACE(lower_first ? "Lower hook first" : "Upper hook first");

        Xbyak::CodeGenerator cg{};
        cg.mov(eax, 1);
        cg.ret();
        cg.nop(10, false);

        auto fn = cg.getCode<int (*)()>();
        auto hook = safetyhook::create_inline(fn, Hook::fn);
        hook_ptr = &hook;
        auto stacked = safetyhook::create_inline(fn, Hook::stacked);
        stacked_ptr = &stacked;
        ASSERT_EQ(*cg.getCode(), 0xE9);
        OtherPatch patch{const_cast<uint8_t*>(cg.getCode())};
        EXPECT_EQ(fn(), 1111);

        (lower_first ? hook : stacked).reset();
        EXPECT_EQ(fn(), lower_first ? 1101 : 1011);

        (lower_first ? stacked : hook).reset();
        EXPECT_EQ(fn(), 1001);

        patch.remove();
        EXPECT_EQ(fn(), 1);
    }
}

TEST(InlineHook, HookIsDisabledAndEnabledUnderAnotherPatch) {
    static SafetyHookInline* hook_ptr{};

    struct Hook {
        static int fn() { return hook_ptr->call<int>() + 10; }
    };

    Xbyak::CodeGenerator cg{};
    cg.mov(eax, 1);
    cg.ret();
    cg.nop(10, false);

    auto fn = cg.getCode<int (*)()>();
    const std::vector<uint8_t> original_bytes(cg.getCode(), cg.getCode() + cg.getSize());
    auto hook = safetyhook::create_inline(fn, Hook::fn);
    hook_ptr = &hook;
    ASSERT_EQ(*cg.getCode(), 0xE9);
    OtherPatch patch{const_cast<uint8_t*>(cg.getCode())};
    EXPECT_EQ(fn(), 1011);

    ASSERT_TRUE(hook.disable().has_value());
    EXPECT_FALSE(hook.enabled());
    EXPECT_EQ(fn(), 1001);

    ASSERT_TRUE(hook.enable().has_value());
    EXPECT_TRUE(hook.enabled());
    EXPECT_EQ(fn(), 1011);

    // Once the other patch is gone, the hook is on top again, so removing it restores the target.
    ASSERT_TRUE(hook.disable().has_value());
    patch.remove();
    EXPECT_EQ(fn(), 1);

    ASSERT_TRUE(hook.enable().has_value());
    EXPECT_EQ(fn(), 11);

    hook.reset();
    EXPECT_EQ(fn(), 1);
    EXPECT_TRUE(std::equal(original_bytes.begin(), original_bytes.end(), cg.getCode()));
}

TEST(InlineHook, HooksWithFreedTrampolinesAreRemovedUnderAnotherPatch) {
    struct Hook {
        static int fn() { return 2; }
        static int stacked() { return 3; }
    };

    for (const auto enabled : {true, false}) {
        SCOPED_TRACE(enabled ? "Enabled" : "Disabled");

        Xbyak::CodeGenerator cg{};
        cg.mov(eax, 1);
        cg.ret();
        cg.nop(10, false);

        auto fn = cg.getCode<int (*)()>();
        auto allocator = safetyhook::Allocator::create();
        auto hook = SafetyHookInline::create(allocator, fn, Hook::fn);
        ASSERT_TRUE(hook.has_value());
        auto stacked = SafetyHookInline::create(allocator, fn, Hook::stacked);
        ASSERT_TRUE(stacked.has_value());
        ASSERT_EQ(*cg.getCode(), 0xE9);
        OtherPatch patch{const_cast<uint8_t*>(cg.getCode())};
        EXPECT_EQ(fn(), 1003);

        if (!enabled) {
            ASSERT_TRUE(stacked->disable().has_value());
            EXPECT_EQ(fn(), 1002);
        }

        auto page_size = safetyhook::system_info().page_size;
        auto* page = safetyhook::align_down(hook->trampoline().data(), page_size);
#if SAFETYHOOK_OS_WINDOWS
        ASSERT_NE(VirtualFree(page, page_size, MEM_DECOMMIT), FALSE);
#elif SAFETYHOOK_OS_LINUX
        ASSERT_EQ(munmap(page, page_size), 0);
#endif

        // The other patch leads to freed memory, so the target is restored, and nothing is kept.
        std::weak_ptr<safetyhook::Allocator> kept{allocator};
        allocator.reset();
        stacked->reset();
        hook->reset();
        EXPECT_EQ(fn(), 1);
        EXPECT_TRUE(kept.expired());
    }
}

TEST(InlineHook, PartlyRestoredTargetIsRestored) {
    struct Hook {
        static int fn() { return 2; }
    };

    for (const auto remove : {true, false}) {
        SCOPED_TRACE(remove ? "Removed" : "Disabled");

        Xbyak::CodeGenerator cg{};
        cg.nop(4);
        cg.mov(eax, 1);
        cg.ret();
        cg.nop(10, false);

        auto fn = cg.getCode<int (*)()>();
        auto* target = const_cast<uint8_t*>(cg.getCode());
        const std::vector<uint8_t> original_bytes(target, target + cg.getSize());
        auto hook = safetyhook::create_inline(fn, Hook::fn);
        ASSERT_EQ(fn(), 2);

        // Another library that had patched the target before this hook was enabled only puts back the 5 bytes under its
        // jmp. The hook copied 9 bytes, and filled the rest with NOPs.
        std::copy_n(original_bytes.begin(), 5, target);

        if (remove) {
            hook.reset();
        } else {
            ASSERT_TRUE(hook.disable().has_value());
        }

        EXPECT_TRUE(std::equal(original_bytes.begin(), original_bytes.end(), target));
        EXPECT_EQ(fn(), 1);
    }
}

#if SAFETYHOOK_OS_WINDOWS
TEST(InlineHook, GuardPageIsKeptWhenHookIsDisabled) {
    struct Hook {
        static int fn() { return 2; }
    };

    const auto page_size = safetyhook::system_info().page_size;
    auto page = safetyhook::vm_allocate(nullptr, page_size, safetyhook::VM_ACCESS_RWX);
    ASSERT_TRUE(page.has_value());
    constexpr uint8_t code[]{0xB8, 1, 0, 0, 0, 0xC3}; // mov eax, 1; ret
    std::copy(std::begin(code), std::end(code), page.value());
    auto hook = safetyhook::create_inline(page.value(), Hook::fn);
    ASSERT_TRUE(hook.enabled());

    // Another tool guards the page to see the next access to it. Disabling the hook isn't one.
    DWORD protect{};
    ASSERT_NE(VirtualProtect(page.value(), 1, PAGE_EXECUTE_READ | PAGE_GUARD, &protect), FALSE);
    EXPECT_TRUE(hook.disable().has_value());

    MEMORY_BASIC_INFORMATION mbi{};
    ASSERT_NE(VirtualQuery(page.value(), &mbi, sizeof(mbi)), 0u);
    EXPECT_EQ(mbi.Protect, static_cast<DWORD>(PAGE_EXECUTE_READ | PAGE_GUARD));

    hook.reset();
    safetyhook::vm_free(page.value(), page_size);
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

    add_hook = std::move(add_hook_result.value());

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

    hook = std::move(hook_result.value());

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

static uint8_t* where_trap_moves_while_patching(uint8_t* from, uint8_t* to, uint8_t* entry, uintptr_t arg) {
    static uintptr_t from_page{};
    static std::atomic<uint8_t*> moved_to{};
    from_page = reinterpret_cast<uintptr_t>(from) & ~uintptr_t{0xFFF};
    moved_to = nullptr;

    // Added after safetyhook's handler, but first in line, so it sees each fault before the trap handles it.
    struct Handler {
        static LONG CALLBACK fn(PEXCEPTION_POINTERS exp) {
            auto* record = exp->ExceptionRecord;
            auto address = record->ExceptionInformation[1];

            if (record->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
                record->ExceptionInformation[0] == EXCEPTION_EXECUTE_FAULT &&
                (address & ~uintptr_t{0xFFF}) != from_page) {
                uint8_t* none{};
                moved_to.compare_exchange_strong(none, reinterpret_cast<uint8_t*>(address));
            }

            return EXCEPTION_CONTINUE_SEARCH;
        }
    };

    auto handler = AddVectoredExceptionHandler(1, Handler::fn);
    DWORD from_protect{};
    DWORD to_protect{};
    VirtualProtect(to, 1, PAGE_READWRITE, &to_protect);
    VirtualProtect(from, 1, PAGE_READWRITE, &from_protect);

    std::thread thread{[entry, arg] { reinterpret_cast<void(SAFETYHOOK_FASTCALL*)(uintptr_t)>(entry)(arg); }};

    for (auto i = 0; i < 50 && moved_to == nullptr; ++i) {
        std::this_thread::sleep_for(10ms);
    }

    auto result = moved_to.load();
    VirtualProtect(from, 1, from_protect, &from_protect);
    VirtualProtect(to, 1, to_protect, &to_protect);
    thread.join();
    RemoveVectoredExceptionHandler(handler);

    return result;
}

// Calls `entry(arg)` on another thread while the pages of `from` and `to` can't be executed, so the call faults like a
// thread that is in the patched bytes while a hook is enabled or disabled. Returns where it faults next outside
// `from`'s page, which is where a trap moved it, or null if it's still there after half a second.
static uint8_t* where_trap_moves(uint8_t* from, uint8_t* to, uint8_t* entry, uintptr_t arg) {
    // While nothing is being patched, the trap handler passes on faults on pages that can't run. So this runs inside a
    // `trap_threads` call on an unrelated page.
    static auto* unrelated = safetyhook::vm_allocate(nullptr, 0x1000, safetyhook::VM_ACCESS_RWX).value();
    uint8_t* result{};
    auto patched = safetyhook::trap_threads(unrelated, 1, unrelated + 0x800, 1, {},
        [&] { result = where_trap_moves_while_patching(from, to, entry, arg); });
    EXPECT_TRUE(patched.has_value());

    return result;
}

TEST(InlineHook, ThreadInRelocatedCodeIsMovedOnHookAndUnhook) {
    struct Hook {
        static void SAFETYHOOK_FASTCALL fn(uintptr_t) {}
    };

    // In the trampoline `jz` grows to 6 bytes, and `loope` gets a `jmp short` (at 8) and a `jmp` to `next` (at 10)
    // after it, so `ret` is at 15. The count in `ECX` is 1, so `loope` doesn't loop.
    Xbyak::CodeGenerator cg{};
    Xbyak::Label next{};
    cg.jz(next, Xbyak::CodeGenerator::T_SHORT);
    cg.L(next);
    cg.loope(next);
    cg.ret();

    auto* fn = const_cast<uint8_t*>(cg.getCode());
    // Keeps the trampoline's memory after the hook is destroyed, so it can still be called.
    auto allocator = safetyhook::Allocator::create();
    auto hook = SafetyHookInline::create(allocator, fn, Hook::fn);
    ASSERT_TRUE(hook.has_value());
    auto* tramp = hook->trampoline().data();

    // The traps from hooking and unhooking are kept, so a call into a page that can't be executed faults like a thread
    // caught while the hook was written, and has to go to the same instruction on the other side. A thread at the
    // start isn't moved, so it runs the hook once it can.
    EXPECT_EQ(where_trap_moves(fn, tramp, fn, 1), nullptr);
    EXPECT_EQ(where_trap_moves(fn, tramp, fn + 2, 1), tramp + 6);
    EXPECT_EQ(where_trap_moves(fn, tramp, fn + 4, 1), tramp + 15);

    // A disabled hook's trampoline is still valid, so a thread in it stays there. Destroying the hook frees it, so then
    // every instruction is moved back.
    ASSERT_TRUE(hook->disable().has_value());
    EXPECT_EQ(where_trap_moves(tramp, fn, tramp, 1), nullptr);

    hook->reset();

    EXPECT_EQ(where_trap_moves(tramp, fn, tramp, 1), fn);
    EXPECT_EQ(where_trap_moves(tramp, fn, tramp + 6, 1), fn + 2);
    EXPECT_EQ(where_trap_moves(tramp, fn, tramp + 8, 1), fn + 4);
    EXPECT_EQ(where_trap_moves(tramp, fn, tramp + 10, 1), fn + 2);
    EXPECT_EQ(where_trap_moves(tramp, fn, tramp + 15, 1), fn + 4);
}

#if SAFETYHOOK_ARCH_X86_64
TEST(InlineHook, ThreadInRelocatedCodeOfFarHookIsMoved) {
    struct Hook {
        static void SAFETYHOOK_FASTCALL fn(uintptr_t) {}
    };

    // The function is in the middle of 5 GB of reserved memory, so there's no free memory within 2 GB of it and the
    // hook uses `ff_hook`. It copies the three `mov eax, imm32`s (at 0, 5 and 10) to fit its 14-byte jmp, and `ret` is
    // at 15.
    auto* reserved = static_cast<uint8_t*>(VirtualAlloc(nullptr, 5'000'000'000, MEM_RESERVE, PAGE_NOACCESS));
    ASSERT_NE(reserved, nullptr);
    auto* fn =
        static_cast<uint8_t*>(VirtualAlloc(reserved + 2'500'000'000, 0x1000, MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    ASSERT_NE(fn, nullptr);
    constexpr uint8_t code[]{0xB8, 1, 0, 0, 0, 0xB8, 2, 0, 0, 0, 0xB8, 3, 0, 0, 0, 0xC3};
    std::copy(std::begin(code), std::end(code), fn);

    // Keeps the trampoline's memory after the hook is destroyed, so it can still be called.
    auto allocator = safetyhook::Allocator::create();
    auto hook = SafetyHookInline::create(allocator, fn, Hook::fn);
    ASSERT_TRUE(hook.has_value());
    auto* tramp = hook->trampoline().data();
    ASSERT_GT(tramp > fn ? tramp - fn : fn - tramp, 0x7FFF'FFFF);

    EXPECT_EQ(where_trap_moves(fn, tramp, fn, 0), nullptr);
    EXPECT_EQ(where_trap_moves(fn, tramp, fn + 5, 0), tramp + 5);
    EXPECT_EQ(where_trap_moves(fn, tramp, fn + 10, 0), tramp + 10);

    hook->reset();

    // The jmp back to the target (at 15) is moved too.
    EXPECT_EQ(where_trap_moves(tramp, fn, tramp, 0), fn);
    EXPECT_EQ(where_trap_moves(tramp, fn, tramp + 5, 0), fn + 5);
    EXPECT_EQ(where_trap_moves(tramp, fn, tramp + 10, 0), fn + 10);
    EXPECT_EQ(where_trap_moves(tramp, fn, tramp + 15, 0), fn + 15);

    VirtualFree(reserved, 0, MEM_RELEASE);
}
#endif

TEST(InlineHook, ThreadEnteringRemovedHookIsMovedToTheTarget) {
    struct Hook {
        static int fn() { return 2; }
    };

    Xbyak::CodeGenerator cg{};
    cg.mov(eax, 1);
    cg.ret();
    cg.nop(10, false);

    auto* fn = const_cast<uint8_t*>(cg.getCode());
    auto allocator = safetyhook::Allocator::create();
    auto hook = SafetyHookInline::create(allocator, fn, Hook::fn);
    ASSERT_TRUE(hook.has_value());
    auto stacked = SafetyHookInline::create(allocator, fn, Hook::fn);
    ASSERT_TRUE(stacked.has_value());

    // The jump to the destination is at the end of the trampoline: a `jmp [address]` and the address, or a `jmp rel32`.
    auto* tramp = hook->trampoline().data();
    auto* entry = tramp + hook->trampoline().size() - (SAFETYHOOK_ARCH_X86_64 ? 14 : 5);

    hook->reset();
    stacked->reset();
    EXPECT_EQ(where_trap_moves(tramp, fn, entry, 0), fn);
}

TEST(InlineHook, DestroyingDisabledHookKeepsAnotherHooksTraps) {
    struct Hook {
        static void SAFETYHOOK_FASTCALL fn(uintptr_t) {}
    };

    // `xor eax, eax` is 2 bytes, so `mov eax, 42` is copied too and starts inside the jmp. `a` is disabled before `b`
    // hooks the same target, so destroying `a` doesn't change the target and has to leave `b`'s trap alone.
    auto* fn = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    ASSERT_NE(fn, nullptr);
    constexpr uint8_t code[]{0x31, 0xC0, 0xB8, 42, 0, 0, 0, 0xC3};
    std::copy(std::begin(code), std::end(code), fn);

    // `a` has its own allocator, so its trampoline is on another page and stays there after it's destroyed.
    auto allocator = safetyhook::Allocator::create();
    auto a = SafetyHookInline::create(allocator, fn, Hook::fn);
    ASSERT_TRUE(a.has_value());
    auto* a_tramp = a->trampoline().data();
    ASSERT_TRUE(a->disable().has_value());
    auto b = SafetyHookInline::create(fn, Hook::fn);
    ASSERT_TRUE(b.has_value());
    auto* tramp = b->trampoline().data();
    a->reset();

    EXPECT_EQ(where_trap_moves(fn, tramp, fn + 2, 0), tramp + 2);

    // A thread in `a`'s trampoline goes to the target, where `b`'s jmp covers `mov eax, 42`, so it continues in `b`'s
    // copy of it, which jumps back to `ret` (at 7).
    EXPECT_EQ(where_trap_moves(a_tramp, fn, a_tramp + 2, 0), fn + 7);

    b->reset();
    VirtualFree(fn, 0, MEM_RELEASE);
}

TEST(InlineHook, ThreadIsNotMovedByTrapOfFreedTrampoline) {
    struct Hook {
        static void SAFETYHOOK_FASTCALL fn(uintptr_t) {}
    };

    // `other` is hooked and unhooked first, so its trampoline is freed and `fn`'s trampoline reuses the memory. A
    // thread that faults at its start (like one moved there while `fn` is hooked) has to wait to run `fn`'s trampoline,
    // rather than be sent to `other` by the trap left over from unhooking it.
    Xbyak::CodeGenerator cg{};
    cg.mov(eax, 42);
    cg.ret();
    cg.nop(10, false);
    auto other_offset = cg.getSize();
    cg.mov(eax, 1);
    cg.ret();

    auto* fn = const_cast<uint8_t*>(cg.getCode());
    auto* other = fn + other_offset;
    auto allocator = safetyhook::Allocator::create();

    auto other_hook = SafetyHookInline::create(allocator, other, Hook::fn);
    ASSERT_TRUE(other_hook.has_value());
    auto* tramp = other_hook->trampoline().data();
    other_hook->reset();

    auto hook = SafetyHookInline::create(allocator, fn, Hook::fn);
    ASSERT_TRUE(hook.has_value());
    ASSERT_EQ(hook->trampoline().data(), tramp);

    EXPECT_EQ(where_trap_moves(tramp, other, tramp, 0), nullptr);
}

TEST(InlineHook, ThreadInHookOnTrampolineIsMovedAfterEnable) {
    struct Hook {
        static void SAFETYHOOK_FASTCALL fn(uintptr_t) {}
    };

    // `b` hooks `a`'s trampoline, then `a` is enabled. A thread that faulted at the trampoline's second instruction
    // while `b` was enabled, and is handled now, has to be moved to `b`'s copy of it: enabling `a` doesn't change that
    // code. Separate allocators keep the two trampolines on different pages.
    Xbyak::CodeGenerator cg{};
    cg.xor_(eax, eax);
    cg.mov(eax, 42);
    cg.ret();
    cg.nop(10, false);

    auto* fn = const_cast<uint8_t*>(cg.getCode());
    auto a = SafetyHookInline::create(safetyhook::Allocator::create(), fn, Hook::fn, SafetyHookInline::StartDisabled);
    ASSERT_TRUE(a.has_value());
    auto* tramp_a = a->trampoline().data();

    auto b = SafetyHookInline::create(safetyhook::Allocator::create(), tramp_a, Hook::fn);
    ASSERT_TRUE(b.has_value());
    auto* tramp_b = b->trampoline().data();
    ASSERT_TRUE(a->enable().has_value());

    EXPECT_EQ(where_trap_moves(tramp_a, tramp_b, tramp_a + 2, 0), tramp_b + 2);
}

TEST(InlineHook, ThreadInReleasedTrampolineIsMoved) {
    struct Hook {
        static int fn() { return 0; }
    };

    Xbyak::CodeGenerator cg{};
    cg.mov(eax, 42);
    cg.ret();
    cg.nop(10, false);

    auto fn = cg.getCode<int (*)()>();
    uint8_t* tramp{};

    // Unhooking leaves a trap for the trampoline, and then its allocator releases the memory.
    {
        auto allocator = safetyhook::Allocator::create();
        auto hook = SafetyHookInline::create(allocator, fn, Hook::fn);
        ASSERT_TRUE(hook.has_value());
        tramp = hook->trampoline().data();
    }

    // Like a thread that was in the trampoline when it was unhooked, whose fault is only handled now. It still goes
    // where the trampoline would have sent it, even though the trampoline's page can't run anymore. After `mov eax, 42`
    // and the jmp back to the target, the trampoline's jmp to the destination is at 10.
    EXPECT_EQ(reinterpret_cast<int (*)()>(tramp)(), 42);
    EXPECT_EQ(reinterpret_cast<int (*)()>(tramp + 10)(), 0);
}

// Raises the access violation the CPU would for `access` at `address` (an execute fault by default), without having to
// recover from a real one. Returns whether the trap handler passed it on to a handler added after it.
static bool is_passed_on(uint8_t* address, ULONG_PTR access = EXCEPTION_EXECUTE_FAULT) {
    static uint8_t* fault_address{};
    static auto passed_on = false;
    fault_address = address;
    passed_on = false;

    struct Handler {
        static LONG CALLBACK fn(PEXCEPTION_POINTERS exp) {
            auto* record = exp->ExceptionRecord;

            if (record->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
                record->ExceptionInformation[1] != reinterpret_cast<ULONG_PTR>(fault_address)) {
                return EXCEPTION_CONTINUE_SEARCH;
            }

            passed_on = true;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    };

    auto handler = AddVectoredExceptionHandler(0, Handler::fn);
    ULONG_PTR info[]{access, reinterpret_cast<ULONG_PTR>(address)};
    RaiseException(EXCEPTION_ACCESS_VIOLATION, 0, 2, info);
    RemoveVectoredExceptionHandler(handler);

    return passed_on;
}

TEST(InlineHook, WriteFaultOnHookedCodeIsPassedOn) {
    struct Target {
        SAFETYHOOK_NOINLINE static int fn() {
            volatile int x = 42;
            return x;
        }
    };

    struct Hook {
        static int fn() { return 0; }
    };

    auto hook = SafetyHookInline::create(Target::fn, Hook::fn);
    ASSERT_TRUE(hook.has_value());

    // A write to hooked code is a real fault that later handlers have to see.
    EXPECT_TRUE(is_passed_on(reinterpret_cast<uint8_t*>(Target::fn), EXCEPTION_WRITE_FAULT));
}

TEST(InlineHook, ExecuteFaultOnOldTrapPageIsPassedOnIfThePageCantRun) {
    struct Hook {
        static int fn() { return 2; }
    };

    auto* page = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    ASSERT_NE(page, nullptr);
    constexpr uint8_t mov_eax_1_ret[]{0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
    std::copy(std::begin(mov_eax_1_ret), std::end(mov_eax_1_ret), page);

    // Hooking and unhooking leaves traps on the page.
    {
        auto hook = SafetyHookInline::create(page, Hook::fn);
        ASSERT_TRUE(hook.has_value());
    }

    // The page is reused as data, and a stray call jumps into it. Resuming would fault forever, so it's passed on.
    DWORD protect{};
    VirtualProtect(page, 0x1000, PAGE_READWRITE, &protect);
    EXPECT_TRUE(is_passed_on(page + 0x100));

    // A fault that's handled late, once the page can run again, is still resumed.
    VirtualProtect(page, 0x1000, PAGE_EXECUTE_READWRITE, &protect);
    EXPECT_FALSE(is_passed_on(page + 0x100));

    VirtualFree(page, 0, MEM_RELEASE);
}

TEST(InlineHook, LateFaultIsResumedAfterItsTrapIsReplaced) {
    auto page_size = safetyhook::system_info().page_size;
    auto from = safetyhook::vm_allocate(nullptr, page_size, safetyhook::VM_ACCESS_RWX);
    auto to = safetyhook::vm_allocate(nullptr, page_size, safetyhook::VM_ACCESS_RWX);
    auto other = safetyhook::vm_allocate(nullptr, page_size, safetyhook::VM_ACCESS_RWX);
    ASSERT_TRUE(from.has_value() && to.has_value() && other.has_value());

    // Like unhooking and then hooking something whose trampoline reuses the old one's memory: the second trap's `to`
    // overlaps the first trap's `from`, so it replaces that trap.
    ASSERT_TRUE(safetyhook::trap_threads(from.value(), 1, to.value(), 1, {}, [] {}).has_value());
    ASSERT_TRUE(safetyhook::trap_threads(other.value(), 1, from.value(), 1, {}, [] {}).has_value());

    // A fault from the first patch on its `to` page that's only handled now still has to be resumed.
    EXPECT_FALSE(is_passed_on(to.value()));

    for (auto* page : {from.value(), to.value(), other.value()}) {
        safetyhook::forget_traps(page, page_size);
        safetyhook::vm_free(page, page_size);
    }
}

TEST(InlineHook, VirtualProtectIsHookedAndUnhooked) {
    static SafetyHookInline* hook_ptr{};
    static auto calls = 0;
    SafetyHookInline hook;
    hook_ptr = &hook;
    calls = 0;

    struct Hook {
        static BOOL WINAPI fn(LPVOID address, SIZE_T size, DWORD protect, PDWORD old_protect) {
            ++calls;
            return hook_ptr->stdcall<BOOL>(address, size, protect, old_protect);
        }
    };

    auto protect_of = [](void* address) {
        MEMORY_BASIC_INFORMATION mbi{};
        VirtualQuery(address, &mbi, sizeof(mbi));
        return mbi.Protect;
    };

    // safetyhook calls `VirtualProtect` itself while it patches, so its page has to stay executable both when hooking
    // and when unhooking, and get its protection back after. The hook is assigned before it's enabled, so the calls
    // made right after the jmp is written go through it.
    auto* target = reinterpret_cast<void*>(&VirtualProtect);
    auto original_protect = protect_of(target);
    auto hook_result = SafetyHookInline::create(target, Hook::fn, SafetyHookInline::StartDisabled);
    ASSERT_TRUE(hook_result.has_value());
    hook = std::move(hook_result.value());
    ASSERT_TRUE(hook.enable().has_value());

    EXPECT_EQ(protect_of(target), original_protect);

    DWORD protect{};
    EXPECT_NE(VirtualProtect(&protect, sizeof(protect), PAGE_READWRITE, &protect), FALSE);
    EXPECT_GT(calls, 0);

    hook.reset();
    calls = 0;

    EXPECT_EQ(protect_of(target), original_protect);
    EXPECT_NE(VirtualProtect(&protect, sizeof(protect), PAGE_READWRITE, &protect), FALSE);
    EXPECT_EQ(calls, 0);
}

TEST(InlineHook, DisabledHookIsDestroyedWhileVirtualProtectIsHooked) {
    static SafetyHookInline* vp_ptr{};

    struct Hook {
        static BOOL WINAPI vp(LPVOID address, SIZE_T size, DWORD protect, PDWORD old_protect) {
            return vp_ptr->unsafe_stdcall<BOOL>(address, size, protect, old_protect);
        }
        static ULONGLONG WINAPI tick() { return 0; }
        static void mid(SafetyHookContext&) {}
    };

    // `VirtualProtect` runs the `VirtualProtect` hook's trampoline (and a `MidHook`'s stub). Both hooks use one
    // allocator, so the disabled hook's trampoline is on the same page, and destroying it must not protect that page.
    for (auto mid : {false, true}) {
        SCOPED_TRACE(mid ? "MidHook" : "InlineHook");
        auto allocator = safetyhook::Allocator::create();
        auto* vp = reinterpret_cast<void*>(&VirtualProtect);
        auto hook = SafetyHookInline::create(
            allocator, reinterpret_cast<void*>(&GetTickCount64), Hook::tick, SafetyHookInline::StartDisabled);
        ASSERT_TRUE(hook.has_value());
        SafetyHookInline vp_inline;
        SafetyHookMid vp_mid;

        if (mid) {
            auto hook_result = SafetyHookMid::create(allocator, vp, Hook::mid);
            ASSERT_TRUE(hook_result.has_value());
            vp_mid = std::move(hook_result.value());
        } else {
            // Assigned before it's enabled, since safetyhook calls `VirtualProtect` right after it writes the jmp.
            auto hook_result = SafetyHookInline::create(allocator, vp, Hook::vp, SafetyHookInline::StartDisabled);
            ASSERT_TRUE(hook_result.has_value());
            vp_inline = std::move(hook_result.value());
            vp_ptr = &vp_inline;
            ASSERT_TRUE(vp_inline.enable().has_value());
            EXPECT_EQ(safetyhook::align_down(vp_inline.trampoline().data(), 0x1000),
                safetyhook::align_down(hook->trampoline().data(), 0x1000));
        }

        std::atomic<bool> destroyed{};
        std::thread destroying{[&] {
            hook->reset();
            destroyed = true;
        }};

        for (auto i = 0; i < 500 && !destroyed; ++i) {
            std::this_thread::sleep_for(10ms);
        }

        if (!destroyed) {
            // The destroying thread holds locks that every later test needs, so stop here.
            ADD_FAILURE() << "Destroying the disabled hook hung";
            std::_Exit(1);
        }

        destroying.join();
    }
}

TEST(InlineHook, FunctionOnTheLockPageIsHookedAndUnhooked) {
    static std::atomic<int> calls{};
    calls = 0;

    struct Hook {
        static void fn(SafetyHookContext&) { ++calls; }
    };

    // With the DLL CRT, safetyhook's `std::mutex` locks through msvcp140's `_Mtx_lock`. Hooking it makes its page
    // non-executable while the jmp is written, so nothing can lock while the pages are protected.
#ifdef _DEBUG
    auto* msvcp = GetModuleHandleW(L"msvcp140d.dll");
#else
    auto* msvcp = GetModuleHandleW(L"msvcp140.dll");
#endif

    if (msvcp == nullptr) {
        GTEST_SKIP() << "Not using the DLL CRT.";
    }

    auto* target = reinterpret_cast<void*>(GetProcAddress(msvcp, "_Mtx_lock"));
    ASSERT_NE(target, nullptr);

    auto hook = SafetyHookMid::create(target, Hook::fn);
    ASSERT_TRUE(hook.has_value());

    std::mutex mutex;
    mutex.lock();
    mutex.unlock();
    EXPECT_GT(calls, 0);

    hook->reset();
    calls = 0;
    mutex.lock();
    mutex.unlock();
    EXPECT_EQ(calls, 0);
}

TEST(InlineHook, HookedVirtualQueryDoesNotDeadlockTheTrapHandler) {
    static SafetyHookInline* hook_ptr{};
    static thread_local bool faulting{};
    static std::thread disabling{};
    static std::atomic<int> done{};
    static int data{};
    SafetyHookInline hook;
    hook_ptr = &hook;
    done = 0;

    // An execute fault on data makes the trap handler call `VirtualQuery`. While it's in there, the hook is disabled on
    // another thread, which holds the hook's mutex while it waits for the trap mutex. So the handler can't hold the
    // trap mutex while it queries.
    struct Hook {
        static SIZE_T WINAPI fn(LPCVOID address, PMEMORY_BASIC_INFORMATION mbi, SIZE_T size) {
            if (faulting) {
                faulting = false;
                disabling = std::thread{[] {
                    EXPECT_TRUE(hook_ptr->disable().has_value());
                    ++done;
                }};
                std::this_thread::sleep_for(200ms);
            }

            return hook_ptr->stdcall<SIZE_T>(address, mbi, size);
        }
    };

    auto hook_result =
        SafetyHookInline::create(reinterpret_cast<void*>(&VirtualQuery), Hook::fn, SafetyHookInline::StartDisabled);
    ASSERT_TRUE(hook_result.has_value());
    hook = std::move(hook_result.value());
    ASSERT_TRUE(hook.enable().has_value());

    std::thread faulting_thread{[] {
        faulting = true;
        EXPECT_TRUE(is_passed_on(reinterpret_cast<uint8_t*>(&data)));
        ++done;
    }};

    for (auto i = 0; i < 500 && done < 2; ++i) {
        std::this_thread::sleep_for(10ms);
    }

    if (done < 2) {
        // Both threads hold locks that every later test needs, so stop here.
        ADD_FAILURE() << "Deadlocked";
        std::_Exit(1);
    }

    faulting_thread.join();
    disabling.join();
}

TEST(InlineHook, FailedPatchKeepsTheTraps) {
    struct Hook {
        static void SAFETYHOOK_FASTCALL fn(uintptr_t) {}
    };

    // `xor eax, eax` is 2 bytes, so `mov eax, 42` is copied too and has a place in the trap's map.
    Xbyak::CodeGenerator cg{};
    cg.xor_(eax, eax);
    cg.mov(eax, 42);
    cg.ret();
    cg.nop(10, false);

    auto* fn = const_cast<uint8_t*>(cg.getCode());
    auto hook = SafetyHookInline::create(fn, Hook::fn);
    ASSERT_TRUE(hook.has_value());
    auto* tramp = hook->trampoline().data();

    EXPECT_EQ(where_trap_moves(fn, tramp, fn + 2, 1), tramp + 2);

    // A view of a read-only section can't be made writable, so patching it fails after the trap is added. Like in a
    // failed disable, `to` is the target, so the trap from hooking it gets replaced first.
    auto section = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READONLY, 0, 0x1000, nullptr);
    ASSERT_NE(section, nullptr);
    auto* view = static_cast<uint8_t*>(MapViewOfFile(section, FILE_MAP_READ, 0, 0, 0x1000));
    ASSERT_NE(view, nullptr);

    EXPECT_FALSE(safetyhook::trap_threads(view, 1, fn, 1, {{view, fn}}, [] {}).has_value());

    // The code didn't change, so a thread in the target still has to go to the trampoline.
    EXPECT_EQ(where_trap_moves(fn, tramp, fn + 2, 1), tramp + 2);

    UnmapViewOfFile(view);
    CloseHandle(section);
}

TEST(InlineHook, NewTrapReplacesOlderTrapsOverlappingItsSource) {
    auto page_size = safetyhook::system_info().page_size;
    auto from = safetyhook::vm_allocate(nullptr, page_size, safetyhook::VM_ACCESS_RWX);
    auto old_to = safetyhook::vm_allocate(nullptr, page_size, safetyhook::VM_ACCESS_RWX);
    auto new_to = safetyhook::vm_allocate(nullptr, page_size, safetyhook::VM_ACCESS_RWX);
    ASSERT_TRUE(from.has_value() && old_to.has_value() && new_to.has_value());

    // Forget what earlier tests left on these pages (e.g. a freed trampoline's trap), like the allocator does with
    // memory it hands out. Traps on `new_to` that send threads somewhere other than `ip` are kept, so a leftover one
    // could decide where the thread goes.
    for (auto* page : {from.value(), old_to.value(), new_to.value()}) {
        safetyhook::forget_traps(page, page_size);
        std::fill_n(page, page_size, static_cast<uint8_t>(0xC3));
    }

    // The older trap covers 16 bytes from `from`, and the code at `from + 5` is patched again. That trap describes code
    // that's being replaced, so it must not decide where a thread at `from + 5` goes.
    auto* ip = from.value() + 5;
    ASSERT_TRUE(
        safetyhook::trap_threads(from.value(), 16, old_to.value(), 16, {{ip, old_to.value()}}, [] {}).has_value());
    ASSERT_TRUE(safetyhook::trap_threads(ip, 5, new_to.value(), 16, {{ip, new_to.value()}}, [] {}).has_value());

    EXPECT_EQ(where_trap_moves(ip, new_to.value(), ip, 1), new_to.value());

    for (auto* page : {from.value(), old_to.value(), new_to.value()}) {
        safetyhook::forget_traps(page, page_size);
        safetyhook::vm_free(page, page_size);
    }
}

TEST(InlineHook, DisabledHookIsNotMovedByTrapOfFreedTrampoline) {
    struct Hook {
        static void SAFETYHOOK_FASTCALL fn(uintptr_t) {}
    };

    // Separate pages, so `b` can still run while `a`'s page can't.
    Xbyak::CodeGenerator a_cg{};
    a_cg.mov(eax, 1);
    a_cg.ret();
    a_cg.nop(10, false);
    Xbyak::CodeGenerator b_cg{};
    b_cg.mov(eax, 2);
    b_cg.ret();
    b_cg.nop(10, false);

    auto* a = const_cast<uint8_t*>(a_cg.getCode());
    auto* b = const_cast<uint8_t*>(b_cg.getCode());
    auto allocator = safetyhook::Allocator::create();

    // `a`'s trampoline is freed with a trap left for it, and `b` is created disabled, so its trampoline reuses that
    // memory without `trap_threads` ever seeing it.
    auto a_hook = SafetyHookInline::create(allocator, a, Hook::fn);
    ASSERT_TRUE(a_hook.has_value());
    auto* freed = a_hook->trampoline().data();
    a_hook->reset();

    auto b_hook = SafetyHookInline::create(allocator, b, Hook::fn, SafetyHookInline::StartDisabled);
    ASSERT_TRUE(b_hook.has_value());
    ASSERT_EQ(b_hook->trampoline().data(), freed);

    // Like another hook's trampoline written on the same page, which leaves a trap for that page.
    auto page_size = safetyhook::system_info().page_size;
    auto scratch = safetyhook::vm_allocate(nullptr, page_size, safetyhook::VM_ACCESS_RWX);
    ASSERT_TRUE(scratch.has_value());
    ASSERT_TRUE(safetyhook::trap_threads(scratch.value(), 1, freed + 0x200, 1, {}, [] {}).has_value());

    // A thread calling `b`'s trampoline while the page is patched again has to wait there, not be sent to `a`.
    EXPECT_EQ(where_trap_moves(freed, a, freed, 1), nullptr);

    safetyhook::vm_free(scratch.value(), page_size);
}
#endif

TEST(InlineHook, FunctionSharingAPageWithItsTrampolineStaysExecutable) {
    static SafetyHookInline* hook_ptr{};
    SafetyHookInline hook;
    hook_ptr = &hook;

    struct Hook {
        static int fn() { return hook_ptr->call<int>() + 1; }
    };

    // Code allocated from the same `Allocator` as the trampoline can share a page with it. The block starts with a free
    // gap for the trampoline, followed by the code.
    auto page_size = safetyhook::system_info().page_size;
    auto allocator = safetyhook::Allocator::create();
    auto block = allocator->allocate(page_size * 3);
    ASSERT_TRUE(block.has_value());
    auto* start = block->data();
    block->free();

    auto gap = allocator->allocate(64);
    auto code = allocator->allocate(page_size * 2);
    ASSERT_TRUE(gap.has_value() && code.has_value());
    ASSERT_EQ(gap->data(), start);
    ASSERT_EQ(code->data(), start + 64);
    std::fill_n(code->data(), code->size(), static_cast<uint8_t>(0x90));
    gap->free();

    // One function on the trampoline's page, and one whose first instruction crosses into the next page.
    for (auto* target : {start + 64, start + page_size - 4}) {
        SCOPED_TRACE(target == start + 64 ? "Same page" : "Crossing into the next page");

        constexpr uint8_t mov_eax_42_ret[]{0xB8, 42, 0x00, 0x00, 0x00, 0xC3};
        std::copy(std::begin(mov_eax_42_ret), std::end(mov_eax_42_ret), target);

        auto fn = reinterpret_cast<int (*)()>(target);
        auto hook_result = SafetyHookInline::create(allocator, fn, Hook::fn);
        ASSERT_TRUE(hook_result.has_value());
        hook = std::move(hook_result.value());
        ASSERT_EQ(hook.trampoline().data(), start);

        ASSERT_TRUE(safetyhook::vm_is_executable(target));
        ASSERT_TRUE(safetyhook::vm_is_executable(target + 4));
        EXPECT_EQ(fn(), 43);

        hook.reset();

        ASSERT_TRUE(safetyhook::vm_is_executable(target));
        ASSERT_TRUE(safetyhook::vm_is_executable(target + 4));
        EXPECT_EQ(fn(), 42);
    }
}

TEST(InlineHook, HookOnFreedMemoryFailsToEnableAndDisable) {
    struct Hook {
        static int fn() { return 2; }
    };

    // The target is freed after the hook is created, like a module that was unloaded. Enabling or disabling the hook
    // can't write to it, so it has to fail instead of crashing.
    auto page_size = safetyhook::system_info().page_size;

    for (auto enabled : {false, true}) {
        SCOPED_TRACE(enabled ? "Disable" : "Enable");

        auto page = safetyhook::vm_allocate(nullptr, page_size, safetyhook::VM_ACCESS_RWX);
        ASSERT_TRUE(page.has_value());

        constexpr uint8_t mov_eax_1_ret[]{0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
        std::copy(std::begin(mov_eax_1_ret), std::end(mov_eax_1_ret), page.value());

        auto flags = enabled ? SafetyHookInline::Default : SafetyHookInline::StartDisabled;
        auto hook = SafetyHookInline::create(page.value(), Hook::fn, flags);
        ASSERT_TRUE(hook.has_value());

        safetyhook::vm_free(page.value(), page_size);

        auto result = enabled ? hook->disable() : hook->enable();

        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error().type, SafetyHookInline::Error::FAILED_TO_UNPROTECT);
        EXPECT_EQ(hook->enabled(), enabled);
    }
}

TEST(InlineHook, HookWithFreedTrampolineIsDisabled) {
    struct Hook {
        static int fn() { return 2; }
    };

    // Other code frees the hook's trampoline. No thread can run in it then, so disabling still restores the target.
    Xbyak::CodeGenerator cg{};
    cg.mov(eax, 1);
    cg.ret();
    cg.nop(10, false);

    auto fn = cg.getCode<int (*)()>();
    auto allocator = safetyhook::Allocator::create();
    auto hook = SafetyHookInline::create(allocator, fn, Hook::fn);
    ASSERT_TRUE(hook.has_value());
    EXPECT_EQ(fn(), 2);

    auto page_size = safetyhook::system_info().page_size;
    auto* page = safetyhook::align_down(hook->trampoline().data(), page_size);
#if SAFETYHOOK_OS_WINDOWS
    ASSERT_NE(VirtualFree(page, page_size, MEM_DECOMMIT), FALSE);
#elif SAFETYHOOK_OS_LINUX
    ASSERT_EQ(munmap(page, page_size), 0);
#endif

    EXPECT_TRUE(hook->disable().has_value());
    EXPECT_FALSE(hook->enabled());
    EXPECT_EQ(fn(), 1);
}

TEST(TrapThreads, EachPageGetsItsOwnProtectionBack) {
    // `to` crosses from an RWX page into an RX page of the same allocation, like a trampoline next to its target.
    // `from` is either on that RX page (hooking) or somewhere else (unhooking a target that crosses those pages). Each
    // page has to get its own protection back, not the protection of the first page of a range.
    auto page_size = safetyhook::system_info().page_size;
    auto elsewhere = safetyhook::vm_allocate(nullptr, page_size, safetyhook::VM_ACCESS_RWX);
    ASSERT_TRUE(elsewhere.has_value());

    for (auto from_on_second_page : {true, false}) {
        SCOPED_TRACE(from_on_second_page ? "from on the second page" : "from elsewhere");
        auto pages = safetyhook::vm_allocate(nullptr, page_size * 2, safetyhook::VM_ACCESS_RWX);
        ASSERT_TRUE(pages.has_value());
        ASSERT_TRUE(safetyhook::vm_protect(pages.value() + page_size, page_size, safetyhook::VM_ACCESS_RX).has_value());

        auto* to = pages.value() + page_size - 4;
        auto* from = from_on_second_page ? pages.value() + page_size + 4 : elsewhere.value();
        ASSERT_TRUE(safetyhook::trap_threads(from, 4, to, 8, {}, [] {}).has_value());

        auto first = safetyhook::vm_query(pages.value());
        auto second = safetyhook::vm_query(pages.value() + page_size);
        ASSERT_TRUE(first.has_value());
        ASSERT_TRUE(second.has_value());
        EXPECT_TRUE(first->access.write && first->access.execute);
        EXPECT_TRUE(!second->access.write && second->access.execute);
        safetyhook::vm_free(pages.value(), page_size * 2);
    }

    safetyhook::vm_free(elsewhere.value(), page_size);
}

#if SAFETYHOOK_OS_LINUX
TEST(InlineHook, HookOnPartlyFreedMemoryStaysUnwritable) {
    struct Hook {
        static int fn() { return 2; }
    };

    // The target starts 3 bytes before the end of a page, and the next page is freed after the hook is created.
    // `mprotect` makes the first page writable before it fails on the second one, so enabling has to undo that.
    auto page_size = safetyhook::system_info().page_size;
    auto pages = safetyhook::vm_allocate(nullptr, page_size * 2, safetyhook::VM_ACCESS_RWX);
    ASSERT_TRUE(pages.has_value());

    auto* target = pages.value() + page_size - 3;
    constexpr uint8_t mov_eax_1_ret[]{0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
    std::copy(std::begin(mov_eax_1_ret), std::end(mov_eax_1_ret), target);
    ASSERT_TRUE(safetyhook::vm_protect(pages.value(), page_size * 2, safetyhook::VM_ACCESS_RX).has_value());

    auto hook = SafetyHookInline::create(target, Hook::fn, SafetyHookInline::StartDisabled);
    ASSERT_TRUE(hook.has_value());
    safetyhook::vm_free(pages.value() + page_size, page_size);

    EXPECT_FALSE(hook->enable().has_value());
    EXPECT_FALSE(safetyhook::vm_is_writable(pages.value(), 1));
    safetyhook::vm_free(pages.value(), page_size);
}

TEST(VmProtect, PartlyFreedRangeChangesNothing) {
    // `mprotect` changes every mapping before the one it fails on, here an `r-x` page and an `r--` page before a freed
    // one. Both have to keep their protection.
    auto page_size = safetyhook::system_info().page_size;
    auto pages = safetyhook::vm_allocate(nullptr, page_size * 3, safetyhook::VM_ACCESS_RWX);
    ASSERT_TRUE(pages.has_value());
    ASSERT_TRUE(safetyhook::vm_protect(pages.value(), page_size, safetyhook::VM_ACCESS_RX).has_value());
    ASSERT_TRUE(safetyhook::vm_protect(pages.value() + page_size, page_size, safetyhook::VM_ACCESS_R).has_value());
    safetyhook::vm_free(pages.value() + page_size * 2, page_size);

    EXPECT_FALSE(safetyhook::vm_protect(pages.value(), page_size * 3, safetyhook::VM_ACCESS_RWX).has_value());
    EXPECT_FALSE(safetyhook::vm_is_writable(pages.value(), 1));
    EXPECT_TRUE(safetyhook::vm_is_executable(pages.value()));
    EXPECT_FALSE(safetyhook::vm_is_writable(pages.value() + page_size, 1));
    EXPECT_FALSE(safetyhook::vm_is_executable(pages.value() + page_size));
    safetyhook::vm_free(pages.value(), page_size * 2);
}

TEST(VmProtect, FailedProtectPutsEachMappingBack) {
    // `mprotect` can also fail partway through mapped memory, since a read-only shared file mapping can't be made
    // writable. Here it changes an `r-x` page and an `r--` page first, and both have to get their protection back.
    auto page_size = safetyhook::system_info().page_size;
    auto pages = safetyhook::vm_allocate(nullptr, page_size * 3, safetyhook::VM_ACCESS_RWX);
    ASSERT_TRUE(pages.has_value());
    ASSERT_TRUE(safetyhook::vm_protect(pages.value(), page_size, safetyhook::VM_ACCESS_RX).has_value());
    ASSERT_TRUE(safetyhook::vm_protect(pages.value() + page_size, page_size, safetyhook::VM_ACCESS_R).has_value());

    auto fd = open("/proc/self/exe", O_RDONLY);
    ASSERT_NE(fd, -1);
    auto* file = mmap(pages.value() + page_size * 2, page_size, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0);
    close(fd);
    ASSERT_NE(file, MAP_FAILED);

    EXPECT_FALSE(safetyhook::vm_protect(pages.value(), page_size * 3, safetyhook::VM_ACCESS_RWX).has_value());
    EXPECT_FALSE(safetyhook::vm_is_writable(pages.value(), 1));
    EXPECT_TRUE(safetyhook::vm_is_executable(pages.value()));
    EXPECT_FALSE(safetyhook::vm_is_writable(pages.value() + page_size, 1));
    EXPECT_FALSE(safetyhook::vm_is_executable(pages.value() + page_size));
    safetyhook::vm_free(pages.value(), page_size * 3);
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
    hook_ptr = &hook.value();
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

    hook = std::move(hook0_result.value());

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
