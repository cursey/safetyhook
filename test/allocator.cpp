#include <gtest/gtest.h>
#include <safetyhook.hpp>

TEST(Allocator, AllocatorReusesFreedMemory) {
    const auto allocator = safetyhook::Allocator::create();
    auto first_allocation = allocator->allocate(128);

    ASSERT_TRUE(first_allocation.has_value());

    const auto first_allocation_address = first_allocation->address();
    const auto second_allocation = allocator->allocate(256);

    ASSERT_TRUE(second_allocation.has_value());
    EXPECT_NE(second_allocation->address(), first_allocation_address);

    first_allocation->free();

    const auto third_allocation = allocator->allocate(64);

    ASSERT_TRUE(third_allocation.has_value());
    EXPECT_EQ(third_allocation->address(), first_allocation_address);

    const auto fourth_allocation = allocator->allocate(64);

    ASSERT_TRUE(fourth_allocation.has_value());
    EXPECT_EQ(fourth_allocation->address(), third_allocation->address() + 64);
}

TEST(Allocator, FreeListIsKeptAfterItsFirstNodeIsUsedUp) {
    const auto allocator = safetyhook::Allocator::create();
    auto first_allocation = allocator->allocate(24);
    auto second_allocation = allocator->allocate(24);
    ASSERT_TRUE(first_allocation.has_value() && second_allocation.has_value());
    const auto second_allocation_address = second_allocation->address();

    // Allocating what was just freed uses up the first free node, so it stays in the list with no room left.
    first_allocation->free();
    first_allocation = allocator->allocate(24);
    ASSERT_TRUE(first_allocation.has_value());

    // Freeing `second_allocation` must keep the free space after it, instead of dropping it and taking a new block.
    second_allocation->free();
    const auto third_allocation = allocator->allocate(24);
    ASSERT_TRUE(third_allocation.has_value());
    EXPECT_EQ(third_allocation->address(), second_allocation_address);
}

// The end of an allocation has to be in range too, or the rel32s in a trampoline there wouldn't reach.
TEST(Allocator, AllocateNearChecksTheEndOfTheAllocation) {
    const auto allocator = safetyhook::Allocator::create();
    const auto first_allocation = allocator->allocate(64);
    ASSERT_TRUE(first_allocation.has_value());

    // The free space after `first_allocation` starts 64 bytes away, but ends 128 bytes away.
    EXPECT_FALSE(allocator->allocate_near({first_allocation->data()}, 64, 80).has_value());

    // Same for a new block: free memory starts 16 bytes after the desired address, and ends past 32.
    const auto granularity = safetyhook::system_info().allocation_granularity;
    const auto free_block = safetyhook::vm_allocate(nullptr, granularity, safetyhook::VM_ACCESS_RW);
    ASSERT_TRUE(free_block.has_value());
    safetyhook::vm_free(free_block.value(), granularity);
    EXPECT_FALSE(allocator->allocate_near({free_block.value() - 16}, 64, 32).has_value());
}

// A block that only fits at the lowest address in range is still found, both straight away and after the search skips
// a free region that's too small.
TEST(Allocator, AllocateNearFindsABlockAtTheEdgeOfTheRange) {
    const auto granularity = safetyhook::system_info().allocation_granularity;
    const auto hole = safetyhook::vm_allocate(nullptr, 4 * granularity, safetyhook::VM_ACCESS_RW);
    ASSERT_TRUE(hole.has_value());
    safetyhook::vm_free(hole.value(), 4 * granularity);
    auto* desired_address = hole.value() + 2 * granularity;

    // Within `granularity` of `desired_address`, the only start where `2 * granularity` bytes fit is
    // `desired_address - granularity`. The allocator is destroyed afterwards, so its block is free again.
    {
        const auto allocator = safetyhook::Allocator::create();
        const auto first_allocation = allocator->allocate_near({desired_address}, 2 * granularity, granularity);
        ASSERT_TRUE(first_allocation.has_value());
        EXPECT_EQ(first_allocation->data(), desired_address - granularity);
    }

    // With memory mapped from `desired_address` on, the free region below it is too small at first, and the block only
    // fits exactly at `desired_address - 2 * granularity`.
    const auto allocator = safetyhook::Allocator::create();
    const auto mapped = safetyhook::vm_allocate(desired_address, 2 * granularity, safetyhook::VM_ACCESS_RW);
    ASSERT_TRUE(mapped.has_value());
    const auto second_allocation = allocator->allocate_near({desired_address}, 2 * granularity, 2 * granularity);
    safetyhook::vm_free(mapped.value(), 2 * granularity);
    ASSERT_TRUE(second_allocation.has_value());
    EXPECT_EQ(second_allocation->data(), desired_address - 2 * granularity);
}

TEST(Allocator, DestroyingAllocatorReleasesMemory) {
    uint8_t* address = nullptr;

    {
        const auto allocator = safetyhook::Allocator::create();
        auto allocation = allocator->allocate(128);

        ASSERT_TRUE(allocation.has_value());

        address = allocation->data();
    }

    // The block was unmapped: the query either reports a free region or no mapping at all.
    const auto info = safetyhook::vm_query(address);

    EXPECT_TRUE(!info.has_value() || info->is_free);
}

#if SAFETYHOOK_OS_WINDOWS
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

// A free region rarely starts on the allocation granularity (64 KB), but it can still hold an aligned block.
TEST(Allocator, AllocateNearUsesAlignedBlockInsideUnalignedFreeRegion) {
    constexpr size_t KB = 1024;

    // Find 2 MB of free address space.
    auto* base = static_cast<uint8_t*>(VirtualAlloc(nullptr, 2048 * KB, MEM_RESERVE, PAGE_NOACCESS));
    ASSERT_NE(base, nullptr);
    VirtualFree(base, 0, MEM_RELEASE);

    // [base, base+1028K) reserved, [base+1028K, base+1152K) free, [base+1152K, base+2048K) reserved:
    // the free region starts 4 KB past a 64 KB boundary and holds the aligned block [base+1088K, base+1152K).
    auto* low = VirtualAlloc(base, 1028 * KB, MEM_RESERVE, PAGE_NOACCESS);
    auto* high = VirtualAlloc(base + 1152 * KB, 896 * KB, MEM_RESERVE, PAGE_NOACCESS);
    ASSERT_EQ(low, base);
    ASSERT_EQ(high, base + 1152 * KB);

    {
        const auto allocator = safetyhook::Allocator::create();
        const auto allocation = allocator->allocate_near({base + 1024 * KB}, 16, 256 * KB);

        ASSERT_TRUE(allocation.has_value());
        EXPECT_EQ(allocation->data(), base + 1088 * KB);
    }

    VirtualFree(low, 0, MEM_RELEASE);
    VirtualFree(high, 0, MEM_RELEASE);
}
#endif

#if SAFETYHOOK_OS_LINUX
#include <fstream>

#include <sys/mman.h>
#include <sys/resource.h>

// glibc before 2.28 has no `MAP_FIXED_NOREPLACE`. Kernels before 4.17 ignore the flag, so the tests below skip there.
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace {
// Maps `PROT_NONE` pages at a fixed low address and unmaps a hole in them. The address is far from where the kernel
// puts a mapping when it ignores an `mmap` hint, so a block placed outside the hole is easy to spot.
class PagesWithHole {
public:
    PagesWithHole(size_t pages, size_t hole_at, size_t hole_pages) {
        constexpr uintptr_t address = 0x20000000;
        const auto page_size = safetyhook::system_info().page_size;
        m_size = pages * page_size;
        auto* mapped = mmap(reinterpret_cast<void*>(address), m_size, PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);

        if (mapped == MAP_FAILED) {
            return;
        }

        if (mapped != reinterpret_cast<void*>(address)) { // Kernels before 4.17 ignore `MAP_FIXED_NOREPLACE`.
            munmap(mapped, m_size);
            return;
        }

        m_base = static_cast<uint8_t*>(mapped);
        hole = m_base + hole_at * page_size;
        munmap(hole, hole_pages * page_size);
    }

    ~PagesWithHole() {
        if (m_base != nullptr) {
            munmap(m_base, m_size);
        }
    }

    PagesWithHole(const PagesWithHole&) = delete;
    PagesWithHole& operator=(const PagesWithHole&) = delete;

    uint8_t* hole{}; // Null if the address range wasn't available.

private:
    uint8_t* m_base{};
    size_t m_size{};
};

// Limits the address space to what's mapped now plus `room` bytes, so `mmap` refuses anything bigger at every address.
class AddressSpaceLimit {
public:
    explicit AddressSpaceLimit(size_t room) {
        size_t mapped_pages = 0;
        std::ifstream{"/proc/self/statm"} >> mapped_pages;

        if (mapped_pages == 0 || getrlimit(RLIMIT_AS, &m_old_limit) != 0) {
            return;
        }

        auto limit = m_old_limit;
        limit.rlim_cur = mapped_pages * safetyhook::system_info().page_size + room;
        active = setrlimit(RLIMIT_AS, &limit) == 0;
    }

    ~AddressSpaceLimit() {
        if (active) {
            setrlimit(RLIMIT_AS, &m_old_limit);
        }
    }

    AddressSpaceLimit(const AddressSpaceLimit&) = delete;
    AddressSpaceLimit& operator=(const AddressSpaceLimit&) = delete;

    bool active{};

private:
    rlimit m_old_limit{};
};
} // namespace

// The block fits in the free region, but not at the queried address, so it has to start lower in the region.
TEST(Allocator, AllocateNearPlacesMultiPageBlockInsideFreeRegion) {
    const auto page_size = safetyhook::system_info().page_size;
    PagesWithHole pages{10, 2, 4}; // 2 mapped pages, a 4-page hole, 4 mapped pages.

    if (pages.hole == nullptr) {
        GTEST_SKIP() << "address range not available";
    }

    const auto allocator = safetyhook::Allocator::create();
    const auto allocation = allocator->allocate_near({pages.hole + 2 * page_size}, 3 * page_size, 1024 * 1024);

    ASSERT_TRUE(allocation.has_value());
    EXPECT_GE(allocation->data(), pages.hole);
    EXPECT_LE(allocation->data(), pages.hole + page_size);
}

// Searching forwards from inside a mapping must not step past the free region right after it.
TEST(Allocator, AllocateNearFindsFreeRegionAfterMapping) {
    const auto page_size = safetyhook::system_info().page_size;
    PagesWithHole pages{92, 40, 2}; // 40 mapped pages, a 2-page hole, 50 mapped pages.

    if (pages.hole == nullptr) {
        GTEST_SKIP() << "address range not available";
    }

    const auto allocator = safetyhook::Allocator::create();
    const auto allocation = allocator->allocate_near({pages.hole - 2 * page_size}, 16, 16 * page_size);

    ASSERT_TRUE(allocation.has_value());
    EXPECT_EQ(allocation->data(), pages.hole);
}

// When `mmap` refuses the memory itself, the search stops at the first attempt. Trying every page in range took
// seconds, and ended with `NO_MEMORY_IN_RANGE` instead.
TEST(Allocator, AllocateNearStopsWhenMemoryIsRefused) {
    const auto page_size = safetyhook::system_info().page_size;
    const size_t block_size = 8 * 1024 * 1024;
    const auto block_pages = block_size / page_size;
    PagesWithHole pages{6 * block_pages, 3 * block_pages, 2 * block_pages}; // 3 blocks mapped, 2 free, 1 mapped.

    if (pages.hole == nullptr) {
        GTEST_SKIP() << "address range not available";
    }

    // The first address has less than a block free after it, so only the backward search tries to allocate. The second
    // is in the mapping before the hole, so only the forward search does.
    const std::pair<uint8_t*, uint8_t*> cases[]{
        {pages.hole + block_size + page_size, pages.hole + block_size},
        {pages.hole - page_size, pages.hole},
    };

    for (const auto& [desired_address, expected_address] : cases) {
        const auto allocator = safetyhook::Allocator::create();

        {
            const AddressSpaceLimit limit{block_size / 2};
            ASSERT_TRUE(limit.active);

            const auto allocation = allocator->allocate_near({desired_address}, block_size, 2 * block_size);
            ASSERT_FALSE(allocation.has_value());
            EXPECT_EQ(allocation.error(), safetyhook::Allocator::Error::BAD_VIRTUAL_ALLOC);
        }

        // The hole itself is fine: the same allocation works without the limit.
        const auto allocation = allocator->allocate_near({desired_address}, block_size, 2 * block_size);
        ASSERT_TRUE(allocation.has_value());
        EXPECT_EQ(allocation->data(), expected_address);
    }
}

// Memory freed at the start of a block must go back to that block, even when another block ends right there.
TEST(Allocator, FreeReturnsMemoryToAdjacentBlock) {
    const auto page_size = safetyhook::system_info().page_size;
    PagesWithHole pages{10, 2, 2}; // 2 mapped pages, a 2-page hole, 6 mapped pages.

    if (pages.hole == nullptr) {
        GTEST_SKIP() << "address range not available";
    }

    const auto allocator = safetyhook::Allocator::create();
    const std::vector<uint8_t*> desired_addresses{pages.hole};
    const auto max_distance = 2 * page_size;

    // Fills the first page of the hole, so the next allocation maps a second block right after it.
    const auto first_allocation = allocator->allocate_near(desired_addresses, page_size, max_distance);
    ASSERT_TRUE(first_allocation.has_value());
    ASSERT_EQ(first_allocation->data(), pages.hole);

    auto* second_block = pages.hole + page_size;
    auto second_allocation = allocator->allocate_near(desired_addresses, 64, max_distance);
    auto third_allocation = allocator->allocate_near(desired_addresses, 64, max_distance);
    ASSERT_TRUE(second_allocation.has_value() && third_allocation.has_value());
    ASSERT_EQ(second_allocation->data(), second_block);
    ASSERT_EQ(third_allocation->data(), second_block + 64);

    second_allocation->free();
    third_allocation->free();

    // The second block is whole again, and there is no room left to map another one.
    const auto fourth_allocation = allocator->allocate_near(desired_addresses, page_size, max_distance);
    ASSERT_TRUE(fourth_allocation.has_value());
    EXPECT_EQ(fourth_allocation->data(), second_block);
}
#endif
