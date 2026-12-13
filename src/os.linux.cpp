#include "safetyhook/common.hpp"

#if SAFETYHOOK_OS_LINUX

#include <algorithm>
#include <cstdio>
#include <limits>
#include <mutex>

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

        auto* mapping_end = mbi->address + mbi->size;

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

    char line[512];
    unsigned long start;
    unsigned long end;
    char perms[5];
    unsigned long offset;
    unsigned int dev_major;
    unsigned int dev_minor;
    unsigned long inode;
    char path[256];
    unsigned long last_end =
        reinterpret_cast<unsigned long>(system_info().min_address); // Track the end address of the last mapping.
    auto addr = reinterpret_cast<unsigned long>(address);
    std::optional<VmBasicInfo> info = std::nullopt;

    while (fgets(line, sizeof(line), maps) != nullptr) {
        path[0] = '\0';

        if (sscanf(line, "%lx-%lx %4s %lx %x:%x %lu %255[^\n]", &start, &end, perms, &offset, &dev_major, &dev_minor,
                &inode, path) < 7) {
            continue;
        }

        if (last_end < start && addr >= last_end && addr < start) {
            info = std::make_optional<VmBasicInfo>(
                {reinterpret_cast<uint8_t*>(last_end), start - last_end, VmAccess{}, true});

            break;
        }

        last_end = end;

        if (addr >= start && addr < end) {
            info = std::make_optional<VmBasicInfo>({reinterpret_cast<uint8_t*>(start), end - start, VmAccess{}, false});

            if (perms[0] == 'r') {
                info->access.read = true;
            }

            if (perms[1] == 'w') {
                info->access.write = true;
            }

            if (perms[2] == 'x') {
                info->access.execute = true;
            }

            break;
        }
    }

    fclose(maps);

    if (!info.has_value()) {
        return std::unexpected{OsError::FAILED_TO_QUERY};
    }

    return info.value();
}

bool vm_is_readable(uint8_t* address, [[maybe_unused]] size_t size) {
    return vm_query(address).value_or(VmBasicInfo{}).access.read;
}

bool vm_is_writable(uint8_t* address, [[maybe_unused]] size_t size) {
    return vm_query(address).value_or(VmBasicInfo{}).access.write;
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

static std::mutex protect_mutex;

std::expected<void, OsError> trap_threads(uint8_t* from, size_t from_size, uint8_t* to, size_t to_size,
    [[maybe_unused]] const std::vector<std::pair<uint8_t*, uint8_t*>>& ip_map, const std::function<void()>& run_fn) {
    // Threads aren't moved on Linux, so without `run_fn` there's nothing to do (e.g. destroying a hook that isn't
    // enabled).
    if (!run_fn) {
        return {};
    }

    // Calls can't overlap, since two on the same page would read each other's temporary protection as the old one, or
    // restore it while the other is still writing.
    std::scoped_lock lock{protect_mutex};

    auto from_protect = vm_protect(from, from_size, VM_ACCESS_RWX);

    if (!from_protect) {
        return std::unexpected{from_protect.error()};
    }

    auto to_protect = vm_protect(to, to_size, VM_ACCESS_RWX);

    if (!to_protect) {
        [[maybe_unused]] auto restored_from = vm_protect(from, from_size, *from_protect);
        return std::unexpected{to_protect.error()};
    }

    run_fn();

    [[maybe_unused]] auto restored_to = vm_protect(to, to_size, *to_protect);
    [[maybe_unused]] auto restored_from = vm_protect(from, from_size, *from_protect);

    return {};
}

void forget_traps([[maybe_unused]] uint8_t* address, [[maybe_unused]] size_t size) {
}

void fix_ip([[maybe_unused]] ThreadContext ctx, [[maybe_unused]] uint8_t* old_ip, [[maybe_unused]] uint8_t* new_ip) {
}

} // namespace safetyhook

#endif
