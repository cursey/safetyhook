#include <map>
#include <memory>
#include <mutex>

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
        return std::unexpected{OsError::FAILED_TO_ALLOCATE};
    }

    return static_cast<uint8_t*>(result);
}

void vm_free(uint8_t* address, [[maybe_unused]] size_t size) {
    // MEM_RELEASE frees the whole reservation and requires a size of 0.
    VirtualFree(address, 0, MEM_RELEASE);
}

std::expected<uint32_t, OsError> vm_protect(uint8_t* address, size_t size, VmAccess access) {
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

std::expected<uint32_t, OsError> vm_protect(uint8_t* address, size_t size, uint32_t protect) {
    DWORD old_protect = 0;

    if (VirtualProtect(address, size, protect, &old_protect) == FALSE) {
        return std::unexpected{OsError::FAILED_TO_PROTECT};
    }

    return old_protect;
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

bool vm_is_readable(uint8_t* address, size_t size) {
    return IsBadReadPtr(address, size) == FALSE;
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
    uint8_t* from_page_start;
    uint8_t* from_page_end;
    uint8_t* from;
    size_t from_size;
    uint8_t* to_page_start;
    uint8_t* to_page_end;
    std::vector<std::pair<uint8_t*, uint8_t*>> ip_map;
};

class TrapManager final {
public:
    static std::mutex mutex;
    static std::unique_ptr<TrapManager> instance;
    static bool is_destructed;
    // How many `trap_threads` calls have pages protected right now.
    static int patching;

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

    TrapInfo* find_trap_page(uint8_t* address) {
        auto search = std::find_if(m_traps.begin(), m_traps.end(), [address](auto& trap) {
            return address >= trap.second.from_page_start && address < trap.second.from_page_end;
        });

        if (search != m_traps.end()) {
            return &search->second;
        }

        search = std::find_if(m_traps.begin(), m_traps.end(), [address](auto& trap) {
            return address >= trap.second.to_page_start && address < trap.second.to_page_end;
        });

        if (search != m_traps.end()) {
            return &search->second;
        }

        return nullptr;
    }

    void add_trap(uint8_t* from, size_t from_size, uint8_t* to, size_t to_size,
        const std::vector<std::pair<uint8_t*, uint8_t*>>& ip_map) {
        TrapInfo info{};
        info.from_page_start = align_down(from, 0x1000);
        info.from_page_end = align_up(from + from_size, 0x1000);
        info.from = from;
        info.from_size = from_size;
        info.to_page_start = align_down(to, 0x1000);
        info.to_page_end = align_up(to + to_size, 0x1000);
        info.ip_map = ip_map;

        // Traps are kept, so a fault that's still being handled after `trap_threads` returns is still caught. An older
        // trap whose `from` overlaps this trap's `to` describes code that used to be there (this hook before it was
        // disabled, or a freed trampoline whose memory was reused). It would send the threads this trap moves into `to`
        // to the wrong place, so it's dropped.
        for (auto it = m_traps.begin(); it != m_traps.end();) {
            if (it->second.from < to + to_size && to < it->second.from + it->second.from_size) {
                it = m_traps.erase(it);
            } else {
                ++it;
            }
        }

        m_traps.insert_or_assign(from, std::move(info));
    }

private:
    std::map<uint8_t*, TrapInfo> m_traps;
    PVOID m_trap_veh{};

    static LONG CALLBACK trap_handler(PEXCEPTION_POINTERS exp) {
        auto exception_code = exp->ExceptionRecord->ExceptionCode;

        // Trapped pages only lose execute access, so any other fault is a real one, and resuming it would just fault
        // again forever.
        if (exception_code != EXCEPTION_ACCESS_VIOLATION ||
            exp->ExceptionRecord->ExceptionInformation[0] != EXCEPTION_EXECUTE_FAULT) {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        std::scoped_lock lock{mutex};
        auto* faulting_address = reinterpret_cast<uint8_t*>(exp->ExceptionRecord->ExceptionInformation[1]);

        // A fault on a trapped page is expected while it's being patched, or when it's handled late and the page can
        // run again. Otherwise, the page lost execute access for a real reason (e.g. it was freed and reused), and
        // resuming would fault forever, so the fault is passed on.
        if (patching == 0 && !can_execute(faulting_address)) {
            return EXCEPTION_CONTINUE_SEARCH;
        }

        auto* trap = instance->find_trap(faulting_address);

        if (trap == nullptr) {
            if (instance->find_trap_page(faulting_address) != nullptr) {
                return EXCEPTION_CONTINUE_EXECUTION;
            } else {
                return EXCEPTION_CONTINUE_SEARCH;
            }
        }

        auto* ctx = exp->ContextRecord;

#if SAFETYHOOK_ARCH_X86_64
        auto* ip = reinterpret_cast<uint8_t*>(ctx->Rip);
#elif SAFETYHOOK_ARCH_X86_32
        auto* ip = reinterpret_cast<uint8_t*>(ctx->Eip);
#endif

        // An IP that isn't in the map (the middle of an instruction, or the trampoline's jmp to the destination) stays
        // where it is: the thread faults again until the protections are restored, then runs whatever is there.
        auto new_ip =
            std::find_if(trap->ip_map.begin(), trap->ip_map.end(), [ip](const auto& pair) { return pair.first == ip; });

        if (new_ip != trap->ip_map.end()) {
            fix_ip(ctx, new_ip->first, new_ip->second);
        }

        return EXCEPTION_CONTINUE_EXECUTION;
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
int TrapManager::patching = 0;

void find_me() {
}

static std::mutex virtual_protect_mutex;

std::expected<void, OsError> trap_threads(uint8_t* from, size_t from_size, uint8_t* to, size_t to_size,
    const std::vector<std::pair<uint8_t*, uint8_t*>>& ip_map, const std::function<void()>& run_fn) {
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

    auto trapping = !TrapManager::is_destructed;

    if (!trapping) {
        // The trap handler is gone (e.g. a module is unloading and its hooks are destroyed after safetyhook's statics),
        // so a thread that faults here would crash. Keep the pages executable instead, like on Linux.
        new_protect = PAGE_EXECUTE_READWRITE;
    } else {
        std::scoped_lock lock{TrapManager::mutex};

        if (TrapManager::instance == nullptr) {
            TrapManager::instance = std::make_unique<TrapManager>();
        }

        TrapManager::instance->add_trap(from, from_size, to, to_size, ip_map);
        ++TrapManager::patching;
    }

    // Call this once the protections are restored.
    auto stop_patching = [trapping] {
        if (trapping) {
            std::scoped_lock lock{TrapManager::mutex};
            --TrapManager::patching;
        }
    };

    // Make sure we aren't working on a different address in the same memory page on a different thread.
    std::scoped_lock vp_lock{virtual_protect_mutex};

    // Protect `to` first: a thread trapped in `from` is moved there, and has to wait until `run_fn` is done with it.
    auto to_protect = vm_protect(to, to_size, new_protect);

    if (!to_protect) {
        stop_patching();
        return std::unexpected{to_protect.error()};
    }

    auto from_protect = vm_protect(from, from_size, new_protect);

    if (!from_protect) {
        [[maybe_unused]] auto restored_to = vm_protect(to, to_size, *to_protect);
        stop_patching();
        return std::unexpected{from_protect.error()};
    }

    if (run_fn) {
        run_fn();
    }

    [[maybe_unused]] auto restored_to = vm_protect(to, to_size, *to_protect);
    [[maybe_unused]] auto restored_from = vm_protect(from, from_size, *from_protect);
    stop_patching();

    return {};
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
