#include <algorithm>
#include <cstdint>
#include <iterator>
#include <utility>

#include <gtest/gtest.h>
#include <safetyhook.hpp>

#if SAFETYHOOK_ARCH_X86_32

TEST(InlineHook, FunctionWithFarTrampolineIsHooked) {
    static SafetyHookInline* hook_ptr{};
    SafetyHookInline hook;
    hook_ptr = &hook;

    struct Hook {
        static int fn() { return hook_ptr->call<int>() + 1; }
    };

    // The function is more than 2 GB away from the allocator's block, which has room left for the trampoline.
    constexpr uintptr_t distance = 0x9000'0000;
    auto allocator = safetyhook::Allocator::create();
    auto allocation = allocator->allocate(16);
    ASSERT_TRUE(allocation.has_value());

    const auto block = allocation->address();
    auto* target = reinterpret_cast<uint8_t*>(block < distance ? block + distance : block - distance);
    auto page_size = safetyhook::system_info().page_size;

    if (!safetyhook::vm_allocate(target, page_size, safetyhook::VM_ACCESS_RWX).has_value()) {
        GTEST_SKIP() << "address range not available";
    }

    constexpr uint8_t mov_eax_42_ret[]{0xB8, 42, 0x00, 0x00, 0x00, 0xC3};
    std::copy(std::begin(mov_eax_42_ret), std::end(mov_eax_42_ret), target);

    auto fn = reinterpret_cast<int (*)()>(target);
    auto hook_result = SafetyHookInline::create(allocator, fn, Hook::fn);
    ASSERT_TRUE(hook_result.has_value());
    hook = std::move(hook_result.value());

    EXPECT_EQ(hook.trampoline().address(), block + 16);
    EXPECT_EQ(fn(), 43);

    hook.reset();

    EXPECT_EQ(fn(), 42);

    safetyhook::vm_free(target, page_size);
}

#endif
