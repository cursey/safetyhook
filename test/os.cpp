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

// `allocate_near` only tries another address after this error, so a taken address must not look like a refused
// allocation.
TEST(Os, AllocatingAtATakenAddressHasItsOwnError) {
    const auto page_size = safetyhook::system_info().page_size;
    auto* first_page = map_two_pages(page_size);
    ASSERT_NE(first_page, nullptr);

    const auto allocation = safetyhook::vm_allocate(first_page, page_size, safetyhook::VM_ACCESS_RW);
    ASSERT_FALSE(allocation.has_value());
    EXPECT_EQ(allocation.error(), safetyhook::OsError::ADDRESS_NOT_AVAILABLE);

    unmap_two_pages(first_page, page_size);
}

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

// Each page gets its own protection back, not the first page's.
TEST(Os, ProtectionIsKeptForEachPage) {
    const auto page_size = safetyhook::system_info().page_size;
    auto* first_page = map_two_pages(page_size);
    ASSERT_NE(first_page, nullptr);
    auto* second_page = first_page + page_size;
    ASSERT_TRUE(safetyhook::vm_protect(second_page, page_size, safetyhook::VM_ACCESS_R).has_value());

    const auto old_protections = safetyhook::vm_protect(first_page + 8, page_size, safetyhook::VM_ACCESS_RWX);
    ASSERT_TRUE(old_protections.has_value());
    ASSERT_EQ(old_protections->size(), 2u);
    EXPECT_EQ(old_protections.value()[0].address, first_page);
    EXPECT_EQ(old_protections.value()[1].address, second_page);
    EXPECT_TRUE(safetyhook::vm_is_writable(first_page, 2 * page_size));

    for (const auto& old_protection : old_protections.value()) {
        ASSERT_TRUE(
            safetyhook::vm_protect(old_protection.address, old_protection.size, old_protection.protect).has_value());
    }

    EXPECT_TRUE(safetyhook::vm_is_writable(first_page, page_size));
    EXPECT_FALSE(safetyhook::vm_is_writable(second_page, 1));

    {
        const auto unprotected = safetyhook::unprotect(first_page, 2 * page_size);
        ASSERT_TRUE(unprotected.has_value());
        EXPECT_TRUE(safetyhook::vm_is_writable(first_page, 2 * page_size));
    }

    EXPECT_TRUE(safetyhook::vm_is_writable(first_page, page_size));
    EXPECT_FALSE(safetyhook::vm_is_writable(second_page, 1));
    EXPECT_TRUE(safetyhook::vm_is_readable(second_page, 1));

    unmap_two_pages(first_page, page_size);
}

// A range that's empty, runs past the end of the address space, or isn't mapped, fails and leaves the pages as they
// were.
TEST(Os, ProtectingAnInvalidRangeFails) {
    const auto page_size = safetyhook::system_info().page_size;
    auto* first_page = map_two_pages(page_size);
    ASSERT_NE(first_page, nullptr);
    const auto max_address = reinterpret_cast<uintptr_t>(safetyhook::system_info().max_address);
    const auto to_max_address = max_address - reinterpret_cast<uintptr_t>(first_page);

    EXPECT_FALSE(safetyhook::vm_protect(first_page, SIZE_MAX, safetyhook::VM_ACCESS_RWX).has_value());
    EXPECT_FALSE(safetyhook::vm_protect(first_page, to_max_address, safetyhook::VM_ACCESS_RWX).has_value());
    EXPECT_FALSE(safetyhook::trap_threads(first_page, SIZE_MAX, first_page, 1, {}, [] {}).has_value());
    EXPECT_FALSE(safetyhook::trap_threads(first_page, 1, first_page, SIZE_MAX, {}, [] {}).has_value());
    EXPECT_FALSE(safetyhook::trap_threads(first_page, to_max_address, first_page, 1, {}, [] {}).has_value());
    EXPECT_FALSE(safetyhook::trap_threads(first_page, 1, first_page, to_max_address, {}, [] {}).has_value());
    EXPECT_FALSE(safetyhook::vm_protect(first_page, 0, safetyhook::VM_ACCESS_R).has_value());
    EXPECT_FALSE(safetyhook::vm_protect(first_page + 8, 0, safetyhook::VM_ACCESS_R).has_value());
    EXPECT_FALSE(safetyhook::trap_threads(first_page + 8, 0, first_page, 1, {}, [] {}).has_value());
    EXPECT_FALSE(safetyhook::trap_threads(first_page, 1, first_page + 8, 0, {}, [] {}).has_value());
    EXPECT_TRUE(safetyhook::vm_is_writable(first_page, 2 * page_size));
    EXPECT_FALSE(safetyhook::vm_is_executable(first_page));
    EXPECT_FALSE(safetyhook::vm_is_executable(first_page + page_size));

    unmap_two_pages(first_page, page_size);
}
