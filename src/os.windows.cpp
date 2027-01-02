#include <algorithm>
#include <atomic>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <set>

#include "safetyhook/common.hpp"
#include "safetyhook/utility.hpp"

#if SAFETYHOOK_OS_WINDOWS

#ifndef NOMINMAX
#define NOMINMAX
#endif

#if __has_include(<Windows.h>)
#include <Windows.h>
#elif __has_include(<windows.h>)
#include <windows.h>
#else
#error "Windows.h not found"
#endif

#include "safetyhook/os.hpp"

namespace safetyhook {
std::expected<uint8_t*, OsError> vm_allocate(uint8_t* address, size_t size, VmAccess access) {
    DWORD protect = 0;

    if (access == VM_ACCESS_R) {
        protect = PAGE_READONLY;
    } else if (access == VM_ACCESS_RW) {
        protect = PAGE_READWRITE;
    } else if (access == VM_ACCESS_RX) {
        protect = PAGE_EXECUTE_READ;
    } else if (access == VM_ACCESS_RWX) {
        protect = PAGE_EXECUTE_READWRITE;
    } else {
        return std::unexpected{OsError::FAILED_TO_ALLOCATE};
    }

    auto* result = VirtualAlloc(address, size, MEM_COMMIT | MEM_RESERVE, protect);

    if (result == nullptr) {
        // `VirtualAlloc` sets this error when part of the range is already reserved.
        return std::unexpected{
            GetLastError() == ERROR_INVALID_ADDRESS ? OsError::ADDRESS_NOT_AVAILABLE : OsError::FAILED_TO_ALLOCATE};
    }

    return static_cast<uint8_t*>(result);
}

void vm_free(uint8_t* address, [[maybe_unused]] size_t size) {
    // MEM_RELEASE frees the whole reservation and requires a size of 0.
    VirtualFree(address, 0, MEM_RELEASE);
}

std::expected<std::vector<VmProtection>, OsError> vm_protect(uint8_t* address, size_t size, VmAccess access) {
    DWORD protect = 0;

    if (access == VM_ACCESS_R) {
        protect = PAGE_READONLY;
    } else if (access == VM_ACCESS_RW) {
        protect = PAGE_READWRITE;
    } else if (access == VM_ACCESS_RX) {
        protect = PAGE_EXECUTE_READ;
    } else if (access == VM_ACCESS_RWX) {
        protect = PAGE_EXECUTE_READWRITE;
    } else {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    return vm_protect(address, size, protect);
}

// Fails for an empty range or one that runs past the end of the address space, like `VirtualProtect` does for an empty
// one.
static bool is_valid_range(uint8_t* address, size_t size) {
    return size != 0 && size <= std::numeric_limits<uintptr_t>::max() - reinterpret_cast<uintptr_t>(address);
}

// `VirtualProtect` only returns the old protection of a range's first page, so each page is changed on its own. The
// pages are listed before any of them is protected, since nothing can allocate while they are (the heap's code can be
// on one of them). Each region is checked before its pages are listed, so a range that isn't mapped fails at its first
// bad region instead of after listing all of it.
static std::expected<std::vector<VmProtection>, OsError> pages_of(uint8_t* address, size_t size, size_t page_size) {
    std::vector<VmProtection> pages{};
    auto* page = align_down(address, page_size);
    auto* end = address + size;

    while (page < end) {
        MEMORY_BASIC_INFORMATION mbi{};

        if (VirtualQuery(page, &mbi, sizeof(mbi)) == 0 || mbi.State != MEM_COMMIT) {
            return std::unexpected{OsError::FAILED_TO_PROTECT};
        }

        auto* region_end = static_cast<uint8_t*>(mbi.BaseAddress) + mbi.RegionSize;

        for (; page < end && page < region_end; page += page_size) {
            pages.push_back({page, page_size, 0});
        }
    }

    return pages;
}

// Puts back the first `count` pages.
static void restore_pages(const std::vector<VmProtection>& pages, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        DWORD old_protect = 0;
        VirtualProtect(pages[i].address, pages[i].size, pages[i].protect, &old_protect);
    }
}

// Gives each page `protect` and keeps its old protection. If a page fails, the ones before it are put back.
static std::expected<void, OsError> protect_pages(std::vector<VmProtection>& pages, uint32_t protect) {
    for (size_t i = 0; i < pages.size(); ++i) {
        DWORD old_protect = 0;

        if (VirtualProtect(pages[i].address, pages[i].size, protect, &old_protect) == FALSE) {
            restore_pages(pages, i);
            return std::unexpected{OsError::FAILED_TO_PROTECT};
        }

        pages[i].protect = old_protect;
    }

    return {};
}

std::expected<std::vector<VmProtection>, OsError> vm_protect(uint8_t* address, size_t size, uint32_t protect) {
    if (!is_valid_range(address, size)) {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    auto pages = pages_of(address, size, system_info().page_size);

    if (!pages.has_value()) {
        return std::unexpected{pages.error()};
    }

    if (auto protected_pages = protect_pages(pages.value(), protect); !protected_pages.has_value()) {
        return std::unexpected{protected_pages.error()};
    }

    return pages;
}

std::expected<VmBasicInfo, OsError> vm_query(uint8_t* address) {
    MEMORY_BASIC_INFORMATION mbi{};
    auto result = VirtualQuery(address, &mbi, sizeof(mbi));

    if (result == 0) {
        return std::unexpected{OsError::FAILED_TO_QUERY};
    }

    VmAccess access{};
    access.read = (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)) != 0;
    access.write = (mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)) != 0;
    access.execute = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)) != 0;

    VmBasicInfo info{};
    // Free memory has no allocation base; report the queried page instead.
    info.address = static_cast<uint8_t*>(mbi.State == MEM_FREE ? mbi.BaseAddress : mbi.AllocationBase);
    info.size = mbi.RegionSize;
    info.access = access;
    info.is_free = mbi.State == MEM_FREE;

    return info;
}

// `IsBadReadPtr` reads the memory, which would use up another tool's `PAGE_GUARD`, so the pages are only queried. A
// guard page doesn't count as readable.
bool vm_is_readable(uint8_t* address, size_t size) {
    if (size == 0) {
        return true;
    }

    if (!is_valid_range(address, size)) {
        return false;
    }

    constexpr DWORD readable = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
                               PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    const auto* end = address + size;

    while (address < end) {
        MEMORY_BASIC_INFORMATION mbi{};

        if (VirtualQuery(address, &mbi, sizeof(mbi)) == 0 || mbi.State != MEM_COMMIT || (mbi.Protect & readable) == 0 ||
            (mbi.Protect & PAGE_GUARD) != 0) {
            return false;
        }

        address = static_cast<uint8_t*>(mbi.BaseAddress) + mbi.RegionSize;
    }

    return true;
}

bool vm_is_writable(uint8_t* address, size_t size) {
    return IsBadWritePtr(address, size) == FALSE;
}

bool vm_is_executable(uint8_t* address) {
    // Check if the address is in a valid module allowing us to potentially skip a heavier memory query.
    HMODULE image{};
    if (!GetModuleHandleEx(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPTSTR>(address), &image) ||
        image == nullptr) {
        return vm_query(address).value_or(VmBasicInfo{}).access.execute;
    }

    // Just check if the section is executable.
    const auto* image_base = reinterpret_cast<uint8_t*>(image);
    const auto* dos_hdr = reinterpret_cast<const IMAGE_DOS_HEADER*>(image_base);

    if (dos_hdr->e_magic != IMAGE_DOS_SIGNATURE) {
        return vm_query(address).value_or(VmBasicInfo{}).access.execute;
    }

    const auto* nt_hdr = reinterpret_cast<const IMAGE_NT_HEADERS*>(image_base + dos_hdr->e_lfanew);

    if (nt_hdr->Signature != IMAGE_NT_SIGNATURE) {
        return vm_query(address).value_or(VmBasicInfo{}).access.execute;
    }

    const auto* section = IMAGE_FIRST_SECTION(nt_hdr);

    for (auto i = 0; i < nt_hdr->FileHeader.NumberOfSections; ++i, ++section) {
        if (address >= image_base + section->VirtualAddress &&
            address < image_base + section->VirtualAddress + section->Misc.VirtualSize) {
            return (section->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        }
    }

    return vm_query(address).value_or(VmBasicInfo{}).access.execute;
}

SystemInfo system_info() {
    SystemInfo info{};

    SYSTEM_INFO si{};
    GetSystemInfo(&si);

    info.page_size = si.dwPageSize;
    info.allocation_granularity = si.dwAllocationGranularity;
    info.min_address = static_cast<uint8_t*>(si.lpMinimumApplicationAddress);
    info.max_address = static_cast<uint8_t*>(si.lpMaximumApplicationAddress);

    return info;
}

struct TrapInfo {
    uint8_t* from;
    size_t from_size;
    std::vector<std::pair<uint8_t*, uint8_t*>> ip_map;
};

class TrapManager final {
public:
    using Traps = std::map<uint8_t*, TrapInfo>;
    using Pages = std::set<uint8_t*>;

    static std::mutex mutex;
    static std::unique_ptr<TrapManager> instance;
    static bool is_destructed;
    // Set once `instance` is created, so `forget_traps` doesn't lock `mutex` before then (e.g. from a static destructor
    // after `mutex` is destroyed, when no hook was ever enabled).
    static std::atomic<bool> is_created;
    // How many `trap_threads` calls have pages protected right now, and how many have finished. A call that finishes
    // increments `patched` before it decrements `patching`.
    static std::atomic<int32_t> patching;
    static std::atomic<uint32_t> patched;

    // The ranges of the `trap_threads` call that's patching. It's set under `mutex` before any page is protected, and a
    // thread that faults in them waits until that call has restored the protections and replaced the traps, or failed.
    struct Held {
        uint8_t* from;
        size_t from_size;
        uint8_t* to;
        size_t to_size;
    };

    static std::atomic<const Held*> held;

    TrapManager() { m_trap_veh = AddVectoredExceptionHandler(1, trap_handler); }
    ~TrapManager() {
        if (m_trap_veh != nullptr) {
            RemoveVectoredExceptionHandler(m_trap_veh);
        }
        is_destructed = true;
    }

    TrapInfo* find_trap(uint8_t* address) {
        auto search = std::find_if(m_traps.begin(), m_traps.end(), [address](auto& trap) {
            return address >= trap.second.from && address < trap.second.from + trap.second.from_size;
        });

        if (search == m_traps.end()) {
            return nullptr;
        }

        return &search->second;
    }

    // Where the trap at `address` sends a thread whose IP is `ip`, or null if `ip` isn't in that trap's map.
    uint8_t* map_ip(uint8_t* address, uint8_t* ip) {
        auto* trap = find_trap(address);

        if (trap == nullptr) {
            return nullptr;
        }

        auto pair =
            std::find_if(trap->ip_map.begin(), trap->ip_map.end(), [ip](const auto& pair) { return pair.first == ip; });

        return pair != trap->ip_map.end() ? pair->second : nullptr;
    }

    bool is_trapped_page(uint8_t* address) const { return m_pages.count(align_down(address, m_page_size)) != 0; }

    // A page stays trapped even after its trap is replaced, so a fault there that's handled late is still resumed.
    void trap_pages(Pages& pages) { m_pages.merge(pages); }

    // The caller builds `trap` (one trap for `from`) before taking the mutex. The traps this replaces are moved to
    // `replaced`, so the caller frees them. Only map nodes are moved here, so nothing is allocated or freed under the
    // mutex.
    void add_trap(Traps& trap, uint8_t* to, size_t to_size, Traps& replaced) {
        auto& info = trap.begin()->second;

        // An older trap for the same `from` is replaced even if the overlap checks below miss it (e.g. when `from_size`
        // is 0), so the new trap can always be added.
        replaced.insert(m_traps.extract(info.from));

        // Traps are kept, so a fault that's handled after `trap_threads` returns is still moved. An older trap whose
        // `from` overlaps this trap's `from` describes code that used to be there (this hook before it was disabled),
        // so it would send threads to the wrong place. An older trap on `to` is only replaced if it moves nothing or
        // sends threads into `from` (this hook going the other way, which would bounce them back and forth). Any other
        // trap there belongs to another hook on `to` (e.g. one on this hook's trampoline), and its code is still there.
        // `forget_traps` drops a freed trampoline's traps when its memory is handed out again.
        extract_traps(info.from, info.from_size, replaced);
        extract_traps(to, to_size, replaced, info.from, info.from_size);
        m_traps.merge(trap);
    }

    // Moves the traps whose `from` overlaps [address, address + size) to `out`. With `into`, only the ones that move
    // nothing or send a thread somewhere in [into, into + into_size).
    void extract_traps(uint8_t* address, size_t size, Traps& out, uint8_t* into = nullptr, size_t into_size = 0) {
        auto sends_into = [into, into_size](const TrapInfo& trap) {
            return into == nullptr || trap.ip_map.empty() ||
                   std::any_of(trap.ip_map.begin(), trap.ip_map.end(),
                       [&](const auto& pair) { return pair.second >= into && pair.second < into + into_size; });
        };

        for (auto it = m_traps.begin(); it != m_traps.end();) {
            if (overlaps(it->second, address, size) && sends_into(it->second)) {
                out.insert(m_traps.extract(it++));
            } else {
                ++it;
            }
        }
    }

    static bool is_held(uint8_t* address) {
        auto* ranges = held.load();

        return ranges != nullptr && ((address >= ranges->from && address < ranges->from + ranges->from_size) ||
                                        (address >= ranges->to && address < ranges->to + ranges->to_size));
    }

private:
    Traps m_traps;
    Pages m_pages;
    // Read once here, so the trap handler doesn't call `GetSystemInfo`.
    uint32_t m_page_size{system_info().page_size};
    PVOID m_trap_veh{};

    static bool overlaps(const TrapInfo& trap, uint8_t* address, size_t size) {
        return trap.from < address + size && address < trap.from + trap.from_size;
    }

    static LONG CALLBACK trap_handler(PEXCEPTION_POINTERS exp) {
        auto exception_code = exp->ExceptionRecord->ExceptionCode;

        // Trapped pages only lose execute access, so any other fault is a real one, and resuming it would just fault
        // again forever.
        if (exception_code != EXCEPTION_ACCESS_VIOLATION ||
            exp->ExceptionRecord->ExceptionInformation[0] != EXCEPTION_EXECUTE_FAULT) {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        auto* faulting_address = reinterpret_cast<uint8_t*>(exp->ExceptionRecord->ExceptionInformation[1]);
        auto resumable = can_resume(faulting_address);
        auto* ctx = exp->ContextRecord;

#if SAFETYHOOK_ARCH_X86_64
        auto* ip = reinterpret_cast<uint8_t*>(ctx->Rip);
#elif SAFETYHOOK_ARCH_X86_32
        auto* ip = reinterpret_cast<uint8_t*>(ctx->Eip);
#endif

        std::unique_lock lock{mutex};
        auto* destination = instance->map_ip(faulting_address, ip);

        // While a `trap_threads` call has its ranges protected, it isn't known yet if the traps will be replaced. That
        // goes for where the thread is and for where a trap would send it (e.g. another hook on the same target is
        // being enabled or destroyed). Moving it by the older traps could be wrong, and resuming it in place could let
        // it run there after the patch is done without being moved. So it waits without the mutex and looks again. It
        // doesn't call anything to wait (like `SwitchToThread`), since that could be the function being patched, and
        // the call would fault and end up here again.
        while (is_held(faulting_address) || (destination != nullptr && is_held(destination))) {
            // The call that set `held` needs the mutex to finish, so taking it back after every pause could keep that
            // call waiting for hundreds of milliseconds. `held` is cleared in the same locked block that increments
            // `patched`, so wait for `patched` to change first.
            auto patched_before = patched.load();
            lock.unlock();

            while (patched.load() == patched_before) {
                YieldProcessor();
            }

            lock.lock();
            destination = instance->map_ip(faulting_address, ip);
        }

        // A thread at an instruction in a trap's map goes where the map says, even if the page can't run anymore (e.g.
        // a trampoline whose memory was released right after it was unhooked).
        if (destination != nullptr) {
            // The destination can be hooked by another hook by now (e.g. a destroyed hook's target has another hook's
            // jmp), and it doesn't fault there if that page isn't being patched. So it goes on to where that hook's
            // trap sends it, which is the same instruction in that hook's trampoline.
            if (auto* next = instance->map_ip(destination, destination); next != nullptr) {
                destination = next;
            }

            fix_ip(ctx, ip, destination);
            return EXCEPTION_CONTINUE_EXECUTION;
        }

        // Any other IP on a trapped page (e.g. the middle of an instruction) stays where it is: the thread faults again
        // until the protections are restored, then runs whatever is there.
        return resumable && instance->is_trapped_page(faulting_address) ? EXCEPTION_CONTINUE_EXECUTION
                                                                        : EXCEPTION_CONTINUE_SEARCH;
    }

    // A fault on a trapped page is expected while it's being patched, or when it's handled late and the page can run
    // again. Otherwise, the page lost execute access for a real reason (e.g. it was freed and reused), and resuming
    // would fault forever. This runs without the trap mutex, because `VirtualQuery` can be hooked, and disabling that
    // hook holds the hook's mutex while it waits for the trap mutex.
    static bool can_resume(uint8_t* address) {
        while (true) {
            auto patched_before = patched.load();

            if (patching.load() != 0 || can_execute(address)) {
                return true;
            }

            // A patch that protected the page before the query either still counts in `patching`, or has finished and
            // changed `patched`. If neither happened, the page really can't run. Otherwise, it's checked again.
            if (patching.load() == 0 && patched.load() == patched_before) {
                return false;
            }
        }
    }

    static bool can_execute(uint8_t* address) {
        MEMORY_BASIC_INFORMATION mbi{};

        if (VirtualQuery(address, &mbi, sizeof(mbi)) == 0 || mbi.State != MEM_COMMIT) {
            return false;
        }

        return (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) !=
               0;
    }
};

std::mutex TrapManager::mutex;
std::unique_ptr<TrapManager> TrapManager::instance;
bool TrapManager::is_destructed = false;
std::atomic<bool> TrapManager::is_created = false;
std::atomic<int32_t> TrapManager::patching = 0;
std::atomic<uint32_t> TrapManager::patched = 0;
std::atomic<const TrapManager::Held*> TrapManager::held = nullptr;

void find_me() {
}

static std::mutex virtual_protect_mutex;

std::expected<void, OsError> trap_threads(uint8_t* from, size_t from_size, uint8_t* to, size_t to_size,
    const std::vector<std::pair<uint8_t*, uint8_t*>>& ip_map, const std::function<void()>& run_fn) {
    if (!is_valid_range(from, from_size) || !is_valid_range(to, to_size)) {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    MEMORY_BASIC_INFORMATION find_me_mbi{};
    MEMORY_BASIC_INFORMATION from_mbi{};
    MEMORY_BASIC_INFORMATION to_mbi{};

    VirtualQuery(reinterpret_cast<void*>(find_me), &find_me_mbi, sizeof(find_me_mbi));

    // Either range can be freed (e.g. a module that was unloaded), and then `run_fn` can't write to it. It's checked
    // before the trap is added, so nothing changes if it fails.
    if (VirtualQuery(from, &from_mbi, sizeof(from_mbi)) == 0 || VirtualQuery(to, &to_mbi, sizeof(to_mbi)) == 0 ||
        from_mbi.State != MEM_COMMIT || to_mbi.State != MEM_COMMIT) {
        return std::unexpected{OsError::FAILED_TO_QUERY};
    }

    auto new_protect = PAGE_READWRITE;

    if (from_mbi.AllocationBase == find_me_mbi.AllocationBase || to_mbi.AllocationBase == find_me_mbi.AllocationBase) {
        new_protect = PAGE_EXECUTE_READWRITE;
    }

    // `VirtualProtect` is called while the pages are protected, so the pages it's on have to stay executable. When it's
    // the hooked function, it's in `from` while hooking and in `to` while unhooking.
    auto si = system_info();
    auto* vp_start = reinterpret_cast<uint8_t*>(&VirtualProtect);
    auto* vp_end = vp_start + 0x20;
    auto overlaps_vp = [&](uint8_t* address, size_t size) {
        return align_down(address, si.page_size) < vp_end && vp_start < align_up(address + size, si.page_size);
    };

    if (overlaps_vp(from, from_size) || overlaps_vp(to, to_size)) {
        new_protect = PAGE_EXECUTE_READWRITE;
    }

    // Without `run_fn`, nothing is written: threads are only moved out of `from` (e.g. destroying a hook that's already
    // disabled). The code in `to` doesn't change then, so it isn't protected, threads in it aren't held, and the traps
    // for it are kept.
    auto writes = static_cast<bool>(run_fn);

    // The pages are put back in reverse order, so a page in both ranges ends up with its protection from before either.
    std::vector<VmProtection> to_pages{};

    if (writes) {
        auto listed = pages_of(to, to_size, si.page_size);

        if (!listed.has_value()) {
            return std::unexpected{listed.error()};
        }

        to_pages = std::move(listed.value());
    }

    auto listed_from = pages_of(from, from_size, si.page_size);

    if (!listed_from.has_value()) {
        return std::unexpected{listed_from.error()};
    }

    auto from_pages = std::move(listed_from.value());

    // The trap and its pages are built before the locks, and the traps it replaces are freed after them, so keeping
    // track of traps doesn't allocate or free while they're held (only creating `TrapManager` the first time does).
    TrapManager::Traps trap{};
    trap.emplace(from, TrapInfo{from, from_size, ip_map});
    TrapManager::Pages pages{};

    for (const auto& page : from_pages) {
        pages.insert(page.address);
    }

    for (const auto& page : to_pages) {
        pages.insert(page.address);
    }

    TrapManager::Traps replaced{};
    TrapManager::Held held{from, from_size, to, writes ? to_size : 0};

    // Make sure we aren't working on a different address in the same memory page on a different thread. It's held from
    // adding the trap until the patch is done or undone, so another call can't replace this call's trap in between.
    std::scoped_lock vp_lock{virtual_protect_mutex};
    auto trapping = !TrapManager::is_destructed;

    if (!trapping) {
        // The trap handler is gone (e.g. a module is unloading and its hooks are destroyed after safetyhook's statics),
        // so a thread that faults here would crash. Keep the pages executable instead, like on Linux.
        new_protect = PAGE_EXECUTE_READWRITE;
    } else {
        std::scoped_lock lock{TrapManager::mutex};

        if (TrapManager::instance == nullptr) {
            TrapManager::instance = std::make_unique<TrapManager>();
            TrapManager::is_created = true;
        }

        // Temporary, until nothing called while pages are protected can be hooked. While safetyhook has
        // `VirtualProtect` hooked, `VirtualProtect` runs that hook's trampoline (and a `MidHook`'s stub), which can
        // share a page with `from`, and protecting it would make the next call fault on this thread forever. Nothing is
        // written without `run_fn`, so it's skipped then, like before threads were moved out of a destroyed hook's
        // trampoline.
        if (!writes && TrapManager::instance->find_trap(vp_start) != nullptr) {
            return {};
        }

        TrapManager::instance->trap_pages(pages);
        ++TrapManager::patching;

        // From here until `stop_patching`, threads that fault in either range wait in the trap handler. It's set before
        // any page is protected, since a page in both ranges is protected with `to`, and a thread that faults in `from`
        // there would be resumed in place. It's set under the mutex, so a handler that's already deciding where a
        // thread goes finishes before anything is patched.
        TrapManager::held = &held;
    }

    // Call this once the protections are restored. Nothing can be locked while pages are protected, since the lock's
    // code can be on one of them (e.g. `_Mtx_lock` in msvcp140.dll), and this thread would fault on it forever. The
    // older traps still describe the code until the patch is done, and a thread the new trap moved couldn't be moved
    // back if the patch fails, so the new trap only replaces them here, once the patch has succeeded.
    auto stop_patching = [&](bool succeeded) {
        if (trapping) {
            std::scoped_lock lock{TrapManager::mutex};

            if (succeeded) {
                TrapManager::instance->add_trap(trap, writes ? to : nullptr, writes ? to_size : 0, replaced);
            }

            TrapManager::held = nullptr;
            ++TrapManager::patched;
            --TrapManager::patching;
        }
    };

    // Protect `to` first (if it's written): a thread trapped in `from` is moved there, and has to wait until `run_fn`
    // is done with it.
    if (auto protected_to = protect_pages(to_pages, new_protect); !protected_to.has_value()) {
        stop_patching(false);
        return std::unexpected{protected_to.error()};
    }

    if (auto protected_from = protect_pages(from_pages, new_protect); !protected_from.has_value()) {
        restore_pages(to_pages, to_pages.size());
        stop_patching(false);
        return std::unexpected{protected_from.error()};
    }

    if (writes) {
        run_fn();
    }

    restore_pages(from_pages, from_pages.size());
    restore_pages(to_pages, to_pages.size());
    stop_patching(true);

    return {};
}

void forget_traps(uint8_t* address, size_t size) {
    // Without a `TrapManager` there are no traps. Once it's destroyed, its mutex can be destroyed too.
    if (!TrapManager::is_created || TrapManager::is_destructed) {
        return;
    }

    // Declared before the lock, so the traps it takes are freed after it's released.
    TrapManager::Traps forgotten{};
    std::scoped_lock lock{TrapManager::mutex};

    if (TrapManager::instance != nullptr) {
        TrapManager::instance->extract_traps(address, size, forgotten);
    }
}

void fix_ip(ThreadContext thread_ctx, uint8_t* old_ip, uint8_t* new_ip) {
    auto* ctx = reinterpret_cast<CONTEXT*>(thread_ctx);

#if SAFETYHOOK_ARCH_X86_64
    auto ip = ctx->Rip;
#elif SAFETYHOOK_ARCH_X86_32
    auto ip = ctx->Eip;
#endif

    if (ip == reinterpret_cast<uintptr_t>(old_ip)) {
        ip = reinterpret_cast<uintptr_t>(new_ip);
    }

#if SAFETYHOOK_ARCH_X86_64
    ctx->Rip = ip;
#elif SAFETYHOOK_ARCH_X86_32
    ctx->Eip = ip;
#endif
}

} // namespace safetyhook

#endif
