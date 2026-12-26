// This is the OS abstraction layer.
#pragma once

#ifndef SAFETYHOOK_USE_CXXMODULES
#include <cstdint>
#include <expected>
#include <functional>
#include <utility>
#include <vector>
#else
import std.compat;
#endif

#include "safetyhook/common.hpp"

namespace safetyhook {

enum class OsError {
    FAILED_TO_ALLOCATE,
    ADDRESS_NOT_AVAILABLE,
    FAILED_TO_PROTECT,
    FAILED_TO_QUERY,
    FAILED_TO_GET_NEXT_THREAD,
    FAILED_TO_GET_THREAD_CONTEXT,
    FAILED_TO_SET_THREAD_CONTEXT,
    FAILED_TO_FREEZE_THREAD,
    FAILED_TO_UNFREEZE_THREAD,
    FAILED_TO_GET_THREAD_ID,
};

struct VmAccess {
    bool read : 1;
    bool write : 1;
    bool execute : 1;

    constexpr bool operator==(const VmAccess& other) const {
        return read == other.read && write == other.write && execute == other.execute;
    }
};

inline constexpr VmAccess VM_ACCESS_R{true, false, false};
inline constexpr VmAccess VM_ACCESS_RW{true, true, false};
inline constexpr VmAccess VM_ACCESS_RX{true, false, true};
inline constexpr VmAccess VM_ACCESS_RWX{true, true, true};

struct VmBasicInfo {
    uint8_t* address;
    size_t size;
    VmAccess access;
    bool is_free;
};

/// @brief A run of pages and their protection from before `vm_protect` changed it, in the OS's own format (`PAGE_*` or
/// `PROT_*`).
struct VmProtection {
    uint8_t* address;
    size_t size;
    uint32_t protect;
};

/// @brief Allocates memory at `address`, or anywhere if it's null.
/// @return The allocated memory. `ADDRESS_NOT_AVAILABLE` means the memory can't be placed at `address`, but another
/// address may work. Any other error means the OS refused the allocation itself.
std::expected<uint8_t*, OsError> SAFETYHOOK_API vm_allocate(uint8_t* address, size_t size, VmAccess access);
void SAFETYHOOK_API vm_free(uint8_t* address, size_t size);

/// @brief Changes the protection of every page in [address, address + size).
/// @return The old protection of every page, as a list of page runs that each had one protection (on Windows, one entry
/// per page). Each run can be put back with `vm_protect(old.address, old.size, old.protect)`. If a page can't be
/// changed, nothing is left changed and an error is returned. An empty range, or one that runs past the end of the
/// address space, is an error too.
std::expected<std::vector<VmProtection>, OsError> SAFETYHOOK_API vm_protect(
    uint8_t* address, size_t size, VmAccess access);
std::expected<std::vector<VmProtection>, OsError> SAFETYHOOK_API vm_protect(
    uint8_t* address, size_t size, uint32_t access);
std::expected<VmBasicInfo, OsError> SAFETYHOOK_API vm_query(uint8_t* address);
bool SAFETYHOOK_API vm_is_readable(uint8_t* address, size_t size);
bool SAFETYHOOK_API vm_is_writable(uint8_t* address, size_t size);
bool SAFETYHOOK_API vm_is_executable(uint8_t* address);

struct SystemInfo {
    uint32_t page_size;
    uint32_t allocation_granularity;
    uint8_t* min_address;
    uint8_t* max_address;
};

SystemInfo SAFETYHOOK_API system_info();

using ThreadContext = void*;

/// @brief Runs `run_fn` while holding threads that execute in [from, from + from_size) or [to, to + to_size). A held
/// thread in `from` is moved to the address `ip_map` gives for its IP.
/// @note Only threads that execute in the range while `run_fn` runs are held and moved. A thread that is already in
/// `from` but doesn't run in that window (e.g. it's descheduled) isn't moved, and runs the new bytes when it continues.
/// On Linux, threads aren't moved at all. Without `run_fn`, nothing is written: only threads in `from` are moved, and
/// `to` isn't changed.
/// @note `run_fn` should only write the new bytes. On Windows, both ranges usually aren't executable while it runs, so
/// it must not run code in either range or call anything that does (e.g. a lock or the heap, if their code is there):
/// this thread would fault and wait for its own patch forever. It also must not throw or call `trap_threads`. The trap
/// for `from` stays after this returns, so a fault there that's handled late is still moved. Call `forget_traps` once
/// that memory holds something else.
/// @return An error, without running `run_fn`, if either range can't be made writable (e.g. it was freed). An empty
/// range, or one that runs past the end of the address space, is an error even without `run_fn`.
std::expected<void, OsError> SAFETYHOOK_API trap_threads(uint8_t* from, size_t from_size, uint8_t* to, size_t to_size,
    const std::vector<std::pair<uint8_t*, uint8_t*>>& ip_map, const std::function<void()>& run_fn);

/// @brief Forgets the traps for code in [address, address + size), because that memory now holds something else. Their
/// pages stay trapped, so a fault there that's handled late is still resumed.
void SAFETYHOOK_API forget_traps(uint8_t* address, size_t size);

/// @brief Will modify the context of a thread's IP to point to a new address if its IP is at the old address.
/// @param ctx The thread context to modify.
/// @param old_ip The old IP address.
/// @param new_ip The new IP address.
void SAFETYHOOK_API fix_ip(ThreadContext ctx, uint8_t* old_ip, uint8_t* new_ip);

} // namespace safetyhook
