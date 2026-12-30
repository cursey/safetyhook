#include "safetyhook/os.hpp"

#include "safetyhook/utility.hpp"

namespace safetyhook {
bool is_executable(uint8_t* address) {
    return vm_is_executable(address);
}

UnprotectMemory::~UnprotectMemory() {
    for (const auto& page : m_original_protections) {
        [[maybe_unused]] auto restored = vm_protect(page.address, page.size, page.protect);
    }
}

UnprotectMemory::UnprotectMemory(UnprotectMemory&& other) noexcept {
    *this = std::move(other);
}

UnprotectMemory& UnprotectMemory::operator=(UnprotectMemory&& other) noexcept {
    if (this != &other) {
        m_original_protections = std::move(other.m_original_protections);
        other.m_original_protections.clear();
    }

    return *this;
}

std::optional<UnprotectMemory> unprotect(uint8_t* address, size_t size) {
    auto old_protections = vm_protect(address, size, VM_ACCESS_RWX);

    if (!old_protections.has_value()) {
        return std::nullopt;
    }

    return UnprotectMemory{std::move(old_protections.value())};
}

} // namespace safetyhook