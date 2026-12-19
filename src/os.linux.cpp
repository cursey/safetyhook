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
        return std::unexpected{OsError::FAILED_TO_ALLOCATE};
    }

    return static_cast<uint8_t*>(result);
}

void vm_free(uint8_t* address, size_t size) {
    munmap(address, size);
}

std::expected<uint32_t, OsError> vm_protect(uint8_t* address, size_t size, VmAccess access) {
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

std::expected<uint32_t, OsError> vm_protect(uint8_t* address, size_t size, uint32_t protect) {
    struct Mapping {
        uint8_t* start;
        uint8_t* end;
        uint32_t protect;
    };

    auto* addr = align_down(address, static_cast<size_t>(sysconf(_SC_PAGESIZE)));
    auto* end = address + size;
    std::vector<Mapping> mappings{};
    auto* next = addr;

    // `mprotect` changes every mapping before the one it fails on. So a range that isn't fully mapped fails here,
    // before anything changes, and each mapping's protection is kept to put it back if `mprotect` fails anyway.
    do {
        auto mbi = vm_query(next);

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
        auto* mapping_end = next + mbi->size;

        mappings.push_back({next, std::min(end, mapping_end), old_protect});
        next = mapping_end;
    } while (next < end);

    if (mprotect(addr, static_cast<size_t>(end - addr), static_cast<int>(protect)) == -1) {
        for (const auto& mapping : mappings) {
            mprotect(
                mapping.start, static_cast<size_t>(mapping.end - mapping.start), static_cast<int>(mapping.protect));
        }

        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    // Like `VirtualProtect`, this is the old protection of the range's first page.
    return mappings.front().protect;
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

    if (last_byte < start) { // The range wraps around the end of the address space.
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

// Pages and their protections from before they were changed.
using PageProtects = std::vector<std::pair<uint8_t*, uint32_t>>;

// Adds the pages of [address, address + size) that aren't in `skip`.
static void add_page_protects(
    uint8_t* address, size_t size, size_t page_size, const PageProtects& skip, PageProtects& pages) {
    for (auto* page = align_down(address, page_size); page < address + size; page += page_size) {
        if (std::none_of(skip.begin(), skip.end(), [page](const auto& pair) { return pair.first == page; })) {
            pages.emplace_back(page, 0);
        }
    }
}

// Puts back the first `count` pages.
static void restore_pages(const PageProtects& pages, size_t page_size, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        [[maybe_unused]] auto restored = vm_protect(pages[i].first, page_size, pages[i].second);
    }
}

// Changes each page on its own, so each one keeps its own old protection (`vm_protect` only returns the first page's
// for a range). If a page fails, the ones before it are put back.
static std::expected<void, OsError> protect_pages(PageProtects& pages, size_t page_size, uint32_t protect) {
    for (size_t i = 0; i < pages.size(); ++i) {
        auto old_protect = vm_protect(pages[i].first, page_size, protect);

        if (!old_protect) {
            restore_pages(pages, page_size, i);
            return std::unexpected{old_protect.error()};
        }

        pages[i].second = *old_protect;
    }

    return {};
}

std::expected<void, OsError> trap_threads(uint8_t* from, size_t from_size, uint8_t* to, size_t to_size,
    [[maybe_unused]] const std::vector<std::pair<uint8_t*, uint8_t*>>& ip_map, const std::function<void()>& run_fn) {
    // Threads aren't moved on Linux, so without `run_fn` there's nothing to do (e.g. destroying a hook that isn't
    // enabled). Changing the protections anyway could race with another thread patching the same page.
    if (!run_fn) {
        return {};
    }

    // A page in both ranges is only changed once, with `from`, so it gets its protection from before either range.
    auto page_size = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    constexpr uint32_t rwx = PROT_READ | PROT_WRITE | PROT_EXEC;
    PageProtects from_pages{};
    PageProtects to_pages{};
    add_page_protects(from, from_size, page_size, {}, from_pages);
    add_page_protects(to, to_size, page_size, from_pages, to_pages);

    if (auto protected_from = protect_pages(from_pages, page_size, rwx); !protected_from) {
        return std::unexpected{protected_from.error()};
    }

    if (auto protected_to = protect_pages(to_pages, page_size, rwx); !protected_to) {
        restore_pages(from_pages, page_size, from_pages.size());
        return std::unexpected{protected_to.error()};
    }

    run_fn();

    restore_pages(to_pages, page_size, to_pages.size());
    restore_pages(from_pages, page_size, from_pages.size());

    return {};
}

void forget_traps([[maybe_unused]] uint8_t* address, [[maybe_unused]] size_t size) {
}

void fix_ip([[maybe_unused]] ThreadContext ctx, [[maybe_unused]] uint8_t* old_ip, [[maybe_unused]] uint8_t* new_ip) {
}

} // namespace safetyhook

#endif
