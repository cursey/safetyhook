#include <gtest/gtest.h>
#include <safetyhook.hpp>

#if SAFETYHOOK_OS_WINDOWS
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#else
#include <sys/mman.h>
#endif

namespace {
#if SAFETYHOOK_OS_WINDOWS
constexpr uint32_t NO_ACCESS = PAGE_NOACCESS;
#else
constexpr uint32_t NO_ACCESS = PROT_NONE;
#endif

// Two read/write pages, so the second can be given a different protection.
uint8_t* map_two_pages(size_t page_size) {
#if SAFETYHOOK_OS_WINDOWS
    return static_cast<uint8_t*>(VirtualAlloc(nullptr, 2 * page_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
#else
    auto* mapped = mmap(nullptr, 2 * page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return mapped == MAP_FAILED ? nullptr : static_cast<uint8_t*>(mapped);
#endif
}

void unmap_two_pages(uint8_t* first_page, [[maybe_unused]] size_t page_size) {
#if SAFETYHOOK_OS_WINDOWS
    VirtualFree(first_page, 0, MEM_RELEASE);
#else
    munmap(first_page, 2 * page_size);
#endif
}
} // namespace

// The access checks must look at every page the range touches, not just the first.
TEST(Os, AccessChecksCoverTheWholeRange) {
    const auto page_size = safetyhook::system_info().page_size;
    auto* first_page = map_two_pages(page_size);
    ASSERT_NE(first_page, nullptr);
    auto* second_page = first_page + page_size;

    ASSERT_TRUE(safetyhook::vm_protect(second_page, page_size, safetyhook::VM_ACCESS_R).has_value());
    EXPECT_TRUE(safetyhook::vm_is_writable(second_page - 8, 8));
    EXPECT_FALSE(safetyhook::vm_is_writable(second_page - 8, 16));
    EXPECT_TRUE(safetyhook::vm_is_readable(second_page - 8, 16));

    ASSERT_TRUE(safetyhook::vm_protect(second_page, page_size, NO_ACCESS).has_value());
    EXPECT_TRUE(safetyhook::vm_is_readable(second_page - 8, 8));
    EXPECT_FALSE(safetyhook::vm_is_readable(second_page - 8, 16));
    EXPECT_TRUE(safetyhook::vm_is_readable(first_page, page_size));
    EXPECT_TRUE(safetyhook::vm_is_readable(first_page, 0));
    EXPECT_FALSE(safetyhook::vm_is_readable(first_page, SIZE_MAX)); // Wraps around the end of the address space.

    unmap_two_pages(first_page, page_size);
}
