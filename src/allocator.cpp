#include <algorithm>
#include <functional>
#include <limits>

#include "safetyhook/os.hpp"
#include "safetyhook/utility.hpp"

#include "safetyhook/utility.hpp"

#include "safetyhook/allocator.hpp"

namespace safetyhook {
Allocation::Allocation(Allocation&& other) noexcept {
    *this = std::move(other);
}

Allocation& Allocation::operator=(Allocation&& other) noexcept {
    if (this != &other) {
        free();

        m_allocator = std::move(other.m_allocator);
        m_address = other.m_address;
        m_size = other.m_size;

        other.m_address = nullptr;
        other.m_size = 0;
    }

    return *this;
}

Allocation::~Allocation() {
    free();
}

void Allocation::free() {
    if (m_allocator && m_address != nullptr && m_size != 0) {
        m_allocator->free(m_address, m_size);
        m_address = nullptr;
        m_size = 0;
        m_allocator.reset();
    }
}

Allocation::Allocation(std::shared_ptr<Allocator> allocator, uint8_t* address, size_t size) noexcept
    : m_allocator{std::move(allocator)}, m_address{address}, m_size{size} {
}

std::shared_ptr<Allocator> Allocator::global() {
    static std::weak_ptr<Allocator> global_allocator{};
    static std::mutex global_allocator_mutex{};

    std::scoped_lock lock{global_allocator_mutex};

    if (auto allocator = global_allocator.lock()) {
        return allocator;
    }

    auto allocator = Allocator::create();

    global_allocator = allocator;

    return allocator;
}

std::shared_ptr<Allocator> Allocator::create() {
    return std::shared_ptr<Allocator>{new Allocator{}};
}

std::expected<Allocation, Allocator::Error> Allocator::allocate(size_t size) {
    return allocate_near({}, size, std::numeric_limits<size_t>::max());
}

std::expected<Allocation, Allocator::Error> Allocator::allocate_near(
    const std::vector<uint8_t*>& desired_addresses, size_t size, size_t max_distance) {
    std::scoped_lock lock{m_mutex};
    return internal_allocate_near(desired_addresses, size, max_distance);
}

void Allocator::free(uint8_t* address, size_t size) {
    std::scoped_lock lock{m_mutex};
    return internal_free(address, size);
}

std::expected<Allocation, Allocator::Error> Allocator::internal_allocate_near(
    const std::vector<uint8_t*>& desired_addresses, size_t size, size_t max_distance) {
    // Align to 2 bytes to pass MFP virtual method check
    // See https://itanium-cxx-abi.github.io/cxx-abi/abi.html#member-function-pointers
    size_t aligned_size = align_up(size, 2);

    // First search through our list of allocations for a free block that is large
    // enough.
    for (const auto& allocation : m_memory) {
        if (allocation->size < aligned_size) {
            continue;
        }

        for (auto node = allocation->freelist.get(); node != nullptr; node = node->next.get()) {
            // Enough room?
            if (static_cast<size_t>(node->end - node->start) < aligned_size) {
                continue;
            }

            const auto address = node->start;

            // Close enough? Both ends are checked, since the trampoline's code at either end can use a rel32 to reach
            // the desired addresses.
            if (!in_range(address, desired_addresses, max_distance) ||
                !in_range(address + aligned_size, desired_addresses, max_distance)) {
                continue;
            }

            node->start += aligned_size;

            // A trap left for older code here (e.g. a freed trampoline) would move threads running the new code.
            forget_traps(address, aligned_size);

            return Allocation{shared_from_this(), address, size};
        }
    }

    // If we didn't find a free block, we need to allocate a new one.
    auto allocation_size = align_up(aligned_size, system_info().allocation_granularity);
    auto allocation_address = allocate_nearby_memory(desired_addresses, allocation_size, aligned_size, max_distance);

    if (!allocation_address.has_value()) {
        return std::unexpected{allocation_address.error()};
    }

    auto& allocation = m_memory.emplace_back(new Memory);

    allocation->address = allocation_address.value();
    allocation->size = allocation_size;
    allocation->freelist = std::make_unique<FreeNode>();
    allocation->freelist->start = allocation_address.value() + aligned_size;
    allocation->freelist->end = allocation_address.value() + allocation_size;

    // Same here: the memory can be at an address that held other code before.
    forget_traps(allocation_address.value(), aligned_size);

    return Allocation{shared_from_this(), allocation_address.value(), size};
}

void Allocator::internal_free(uint8_t* address, size_t size) {
    // See internal_allocate_near
    size = align_up(size, 2);

    for (const auto& allocation : m_memory) {
        if (address < allocation->address || address >= allocation->address + allocation->size) {
            continue;
        }

        // Find the right place for our new freenode.
        FreeNode* prev{};

        for (auto node = allocation->freelist.get(); node != nullptr; prev = node, node = node->next.get()) {
            if (node->start > address) {
                break;
            }
        }

        // Add new freenode.
        auto free_node = std::make_unique<FreeNode>();

        free_node->start = address;
        free_node->end = address + size;

        if (prev == nullptr) {
            free_node->next.swap(allocation->freelist);
            allocation->freelist.swap(free_node);
        } else {
            free_node->next.swap(prev->next);
            prev->next.swap(free_node);
        }

        combine_adjacent_freenodes(*allocation);
        break;
    }
}

void Allocator::combine_adjacent_freenodes(Memory& memory) {
    for (auto prev = memory.freelist.get(), node = prev; node != nullptr; node = node->next.get()) {
        // `prev` starts out as `node`, and an empty node's end is its own start, so it would be merged with itself.
        if (prev != node && prev->end == node->start) {
            prev->end = node->end;
            prev->next.swap(node->next);
            node->next.reset();
            node = prev;
        } else {
            prev = node;
        }
    }
}

std::expected<uint8_t*, Allocator::Error> Allocator::allocate_nearby_memory(
    const std::vector<uint8_t*>& desired_addresses, size_t size, size_t used_size, size_t max_distance) {
    if (desired_addresses.empty()) {
        if (auto result = vm_allocate(nullptr, size, VM_ACCESS_RWX); result.has_value()) {
            return result.value();
        }

        return std::unexpected{Error::BAD_VIRTUAL_ALLOC};
    }

    auto attempt_allocation = [&](uint8_t* p) -> std::expected<uint8_t*, OsError> {
        if (!in_range(p, desired_addresses, max_distance) ||
            !in_range(p + used_size, desired_addresses, max_distance)) {
            return std::unexpected{OsError::ADDRESS_NOT_AVAILABLE};
        }

        return vm_allocate(p, size, VM_ACCESS_RWX);
    };

    auto si = system_info();
    auto desired_address = desired_addresses[0];
    auto search_start = si.min_address;
    auto search_end = si.max_address;

    if (static_cast<size_t>(desired_address - search_start) > max_distance) {
        search_start = desired_address - max_distance;
    }

    if (static_cast<size_t>(search_end - desired_address) > max_distance) {
        search_end = desired_address + max_distance;
    }

    search_start = std::max(search_start, si.min_address);
    search_end = std::min(search_end, si.max_address);
    desired_address = align_up(desired_address, si.allocation_granularity);

    // The highest start whose first `used_size` bytes end in range of every desired address. Nothing above it can be
    // used, so neither search looks there.
    auto highest_end = std::numeric_limits<uintptr_t>::max();

    for (auto* address : desired_addresses) {
        const auto value = reinterpret_cast<uintptr_t>(address);
        highest_end = std::min(highest_end, max_distance > std::numeric_limits<uintptr_t>::max() - value
                                                ? std::numeric_limits<uintptr_t>::max()
                                                : value + max_distance);
    }

    if (highest_end < used_size) {
        return std::unexpected{Error::NO_MEMORY_IN_RANGE};
    }

    auto* highest_start = align_down(reinterpret_cast<uint8_t*>(highest_end - used_size), si.allocation_granularity);
    VmBasicInfo mbi{};

    // Search backwards from the desired_address. `search_start` itself can be the only start that fits.
    for (auto p = std::min(desired_address, highest_start);
        p >= search_start && in_range(p, desired_addresses, max_distance);) {
        auto result = vm_query(p);

        if (!result.has_value()) {
            break;
        }

        mbi = result.value();

        if (mbi.is_free) {
            if (mbi.size < size) {
                // `mbi.size` runs from `p` to the end of the free region. Try the highest start whose block ends there
                // next. If that's below the region, the query there lands on what comes before it.
                auto* region_end = p + mbi.size;

                if (static_cast<size_t>(region_end - search_start) < size) {
                    break;
                }

                p = align_down(region_end - size, si.allocation_granularity);
                continue;
            }

            const auto allocation_address = attempt_allocation(p);

            if (allocation_address.has_value()) {
                return allocation_address.value();
            }

            // The OS refused the memory itself (e.g. SELinux blocks RWX), so no other address would work either.
            if (allocation_address.error() != OsError::ADDRESS_NOT_AVAILABLE) {
                return std::unexpected{Error::BAD_VIRTUAL_ALLOC};
            }
        }

        p = align_down(mbi.address - 1, si.allocation_granularity);
    }

    // Search forwards from the desired_address.
    for (auto p = desired_address; p < search_end && p <= highest_start && in_range(p, desired_addresses, max_distance);
        p += align_up(mbi.size, si.allocation_granularity)) {
        auto result = vm_query(p);

        if (!result.has_value()) {
            break;
        }

        mbi = result.value();

        if (!mbi.is_free || mbi.size < size) {
            continue;
        }

        // A free region can start anywhere on a page boundary, but allocations start on the allocation
        // granularity: try the first such address inside the region.
        auto candidate = align_up(p, si.allocation_granularity);

        if (candidate < p || static_cast<size_t>(candidate - p) >= mbi.size ||
            static_cast<size_t>(p + mbi.size - candidate) < size) {
            continue;
        }

        const auto allocation_address = attempt_allocation(candidate);

        if (allocation_address.has_value()) {
            return allocation_address.value();
        }

        if (allocation_address.error() != OsError::ADDRESS_NOT_AVAILABLE) {
            return std::unexpected{Error::BAD_VIRTUAL_ALLOC};
        }
    }

    return std::unexpected{Error::NO_MEMORY_IN_RANGE};
}

bool Allocator::in_range(uint8_t* address, const std::vector<uint8_t*>& desired_addresses, size_t max_distance) {
    return std::all_of(desired_addresses.begin(), desired_addresses.end(), [&](const auto& desired_address) {
        const size_t delta = (address > desired_address) ? address - desired_address : desired_address - address;
        return delta <= max_distance;
    });
}

Allocator::Memory::~Memory() {
    vm_free(address, size);
}
} // namespace safetyhook