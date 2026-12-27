#include "safetyhook/common.hpp"

#if SAFETYHOOK_OS_LINUX

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <limits>
#include <optional>

#include <sys/mman.h>
#include <unistd.h>

#include "safetyhook/utility.hpp"

#include "safetyhook/os.hpp"

namespace safetyhook {
std::expected<uint8_t*, OsError> vm_allocate(uint8_t* address, size_t size, VmAccess access) {
    int prot = 0;
    int flags = MAP_PRIVATE | MAP_ANONYMOUS;

    if (access == VM_ACCESS_R) {
        prot = PROT_READ;
    } else if (access == VM_ACCESS_RW) {
        prot = PROT_READ | PROT_WRITE;
    } else if (access == VM_ACCESS_RX) {
        prot = PROT_READ | PROT_EXEC;
    } else if (access == VM_ACCESS_RWX) {
        prot = PROT_READ | PROT_WRITE | PROT_EXEC;
    } else {
        return std::unexpected{OsError::FAILED_TO_ALLOCATE};
    }

    auto* result = mmap(address, size, prot, flags, -1, 0);

    if (result == MAP_FAILED) {
        return std::unexpected{OsError::FAILED_TO_ALLOCATE};
    }

    // Without `MAP_FIXED`, `mmap` treats `address` as a hint and maps somewhere else if that range is taken.
    if (address != nullptr && result != address) {
        munmap(result, size);
        return std::unexpected{OsError::ADDRESS_NOT_AVAILABLE};
    }

    return static_cast<uint8_t*>(result);
}

void vm_free(uint8_t* address, size_t size) {
    munmap(address, size);
}

std::expected<std::vector<VmProtection>, OsError> vm_protect(uint8_t* address, size_t size, VmAccess access) {
    int prot = 0;

    if (access == VM_ACCESS_R) {
        prot = PROT_READ;
    } else if (access == VM_ACCESS_RW) {
        prot = PROT_READ | PROT_WRITE;
    } else if (access == VM_ACCESS_RX) {
        prot = PROT_READ | PROT_EXEC;
    } else if (access == VM_ACCESS_RWX) {
        prot = PROT_READ | PROT_WRITE | PROT_EXEC;
    } else {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    return vm_protect(address, size, prot);
}

// Fails for an empty range or one that runs past the end of the address space, like on Windows.
static bool is_valid_range(uint8_t* address, size_t size) {
    return size != 0 && size <= std::numeric_limits<uintptr_t>::max() - reinterpret_cast<uintptr_t>(address);
}

std::expected<std::vector<VmProtection>, OsError> vm_protect(uint8_t* address, size_t size, uint32_t protect) {
    if (!is_valid_range(address, size)) {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    const auto page_size = system_info().page_size;
    auto* start = align_down(address, page_size);
    auto* end = align_up(address + size, page_size);

    // Rounding up to the page wrapped around the end of the address space.
    if (end < address + size) {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    std::vector<VmProtection> old_protections{};
    auto* next = start;

    // `mprotect` changes every mapping before the one it fails on. So a range that isn't fully mapped fails here,
    // before anything changes, and each mapping's protection is kept to put it back if `mprotect` fails anyway.
    while (next < end) {
        const auto mbi = vm_query(next);

        if (!mbi.has_value() || mbi->is_free) {
            return std::unexpected{OsError::FAILED_TO_PROTECT};
        }

        uint32_t old_protect = 0;

        if (mbi->access.read) {
            old_protect |= PROT_READ;
        }

        if (mbi->access.write) {
            old_protect |= PROT_WRITE;
        }

        if (mbi->access.execute) {
            old_protect |= PROT_EXEC;
        }

        // `size` runs from the queried page (`next`) to the end of the mapping.
        auto* mapping_end = std::min(end, next + mbi->size);
        old_protections.push_back({next, static_cast<size_t>(mapping_end - next), old_protect});
        next = mapping_end;
    }

    if (mprotect(start, static_cast<size_t>(end - start), static_cast<int>(protect)) == -1) {
        for (const auto& old_protection : old_protections) {
            mprotect(old_protection.address, old_protection.size, static_cast<int>(old_protection.protect));
        }

        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    return old_protections;
}

std::expected<VmBasicInfo, OsError> vm_query(uint8_t* address) {
    auto* maps = fopen("/proc/self/maps", "r");

    if (maps == nullptr) {
        return std::unexpected{OsError::FAILED_TO_QUERY};
    }

    // Match `VirtualQuery` on Windows: `address` is the start of a mapping, or the queried page for free memory, and
    // `size` runs from the queried page to the end of the region.
    const auto si = system_info();
    const auto queried_address = reinterpret_cast<unsigned long>(address);
    const auto queried_page = align_down(queried_address, si.page_size);
    auto last_end = reinterpret_cast<unsigned long>(si.min_address); // End of the previous mapping.
    std::optional<VmBasicInfo> info{};
    char line[512];
    bool at_line_start = true;

    while (fgets(line, sizeof(line), maps) != nullptr) {
        // `fgets` splits a line longer than `line` (a long path) into pieces. Only the first has the address range.
        const bool is_line_start = at_line_start;
        at_line_start = std::strchr(line, '\n') != nullptr;

        unsigned long start{};
        unsigned long end{};
        char perms[5]{};

        if (!is_line_start || sscanf(line, "%lx-%lx %4s", &start, &end, perms) != 3) {
            continue;
        }

        if (queried_address < start) {
            if (queried_address >= last_end) {
                info = VmBasicInfo{reinterpret_cast<uint8_t*>(queried_page), start - queried_page, VmAccess{}, true};
            }

            break;
        }

        last_end = end;

        if (queried_address < end) {
            VmAccess access{};
            access.read = perms[0] == 'r';
            access.write = perms[1] == 'w';
            access.execute = perms[2] == 'x';
            info = VmBasicInfo{reinterpret_cast<uint8_t*>(start), end - queried_page, access, false};
            break;
        }
    }

    fclose(maps);

    // Memory above the last mapping is free.
    const auto max_address = reinterpret_cast<unsigned long>(si.max_address);

    if (!info.has_value() && queried_address >= last_end && queried_address < max_address) {
        info = VmBasicInfo{reinterpret_cast<uint8_t*>(queried_page), max_address - queried_page, VmAccess{}, true};
    }

    if (!info.has_value()) {
        return std::unexpected{OsError::FAILED_TO_QUERY};
    }

    return info.value();
}

// Checks every region in `[address, address + size)`, like `IsBadReadPtr` on Windows. A `size` of 0 checks the page
// `address` is on.
template <typename HasAccess> static bool vm_range_has_access(uint8_t* address, size_t size, HasAccess has_access) {
    const auto start = reinterpret_cast<uintptr_t>(address);
    const auto last_byte = start + (size == 0 ? 0 : size - 1);

    // The range wraps around the end of the address space.
    if (last_byte < start) {
        return false;
    }

    const auto page_size = system_info().page_size;
    auto next = start;

    while (next <= last_byte) {
        const auto info = vm_query(reinterpret_cast<uint8_t*>(next));

        if (!info.has_value() || !has_access(info->access)) {
            return false;
        }

        // `size` runs from the queried page to the end of the region, so this is the start of the next region.
        next = align_down(next, page_size) + info->size;
    }

    return true;
}

bool vm_is_readable(uint8_t* address, size_t size) {
    return vm_range_has_access(address, size, [](const VmAccess& access) { return access.read; });
}

bool vm_is_writable(uint8_t* address, size_t size) {
    return vm_range_has_access(address, size, [](const VmAccess& access) { return access.write; });
}

bool vm_is_executable(uint8_t* address) {
    return vm_query(address).value_or(VmBasicInfo{}).access.execute;
}

SystemInfo system_info() {
    auto page_size = static_cast<uint32_t>(sysconf(_SC_PAGESIZE));

    SystemInfo info{};
    info.page_size = page_size;
    info.allocation_granularity = page_size;
    info.min_address = reinterpret_cast<uint8_t*>(0x10000);
#if SAFETYHOOK_ARCH_X86_64
    info.max_address = reinterpret_cast<uint8_t*>(uintptr_t{1} << 47);
#elif SAFETYHOOK_ARCH_X86_32
    info.max_address = reinterpret_cast<uint8_t*>(std::numeric_limits<uintptr_t>::max());
#endif

    return info;
}

// Puts back what `vm_protect` returned.
static void restore_protections(const std::vector<VmProtection>& old_protections) {
    for (const auto& old_protection : old_protections) {
        [[maybe_unused]] auto restored =
            vm_protect(old_protection.address, old_protection.size, old_protection.protect);
    }
}

std::expected<void, OsError> trap_threads(uint8_t* from, size_t from_size, uint8_t* to, size_t to_size,
    [[maybe_unused]] const std::vector<std::pair<uint8_t*, uint8_t*>>& ip_map, const std::function<void()>& run_fn) {
    if (!is_valid_range(from, from_size) || !is_valid_range(to, to_size)) {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    // Threads aren't moved on Linux, so without `run_fn` there's nothing to do (e.g. destroying a hook that isn't
    // enabled). Changing the protections anyway could race with another thread patching the same page.
    if (!run_fn) {
        return {};
    }

    // `to` is put back first, so a page in both ranges ends up with its protection from before either.
    constexpr uint32_t rwx = PROT_READ | PROT_WRITE | PROT_EXEC;
    const auto from_protections = vm_protect(from, from_size, rwx);

    if (!from_protections.has_value()) {
        return std::unexpected{from_protections.error()};
    }

    const auto to_protections = vm_protect(to, to_size, rwx);

    if (!to_protections.has_value()) {
        restore_protections(from_protections.value());
        return std::unexpected{to_protections.error()};
    }

    run_fn();

    restore_protections(to_protections.value());
    restore_protections(from_protections.value());

    return {};
}

void forget_traps([[maybe_unused]] uint8_t* address, [[maybe_unused]] size_t size) {
}

void fix_ip([[maybe_unused]] ThreadContext ctx, [[maybe_unused]] uint8_t* old_ip, [[maybe_unused]] uint8_t* new_ip) {
}

} // namespace safetyhook

#endif
