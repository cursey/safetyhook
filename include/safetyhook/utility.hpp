#pragma once

#ifndef SAFETYHOOK_USE_CXXMODULES
#include <algorithm>
#include <cstdint>
#include <optional>
#include <type_traits>
#include <vector>
#else
import std.compat;
#endif

#include "safetyhook/common.hpp"
#include "safetyhook/os.hpp"

namespace safetyhook {
template <typename T> constexpr void store(uint8_t* address, const T& value) {
    std::copy_n(reinterpret_cast<const uint8_t*>(&value), sizeof(T), address);
}

template <typename T, typename U> constexpr T address_cast(U address) {
    if constexpr (std::is_integral_v<T> && std::is_integral_v<U>) {
        return static_cast<T>(address);
    } else {
        return reinterpret_cast<T>(address);
    }
}

bool SAFETYHOOK_API is_executable(uint8_t* address);

class SAFETYHOOK_API UnprotectMemory {
public:
    UnprotectMemory() = delete;
    ~UnprotectMemory();
    UnprotectMemory(const UnprotectMemory&) = delete;
    UnprotectMemory(UnprotectMemory&& other) noexcept;
    UnprotectMemory& operator=(const UnprotectMemory&) = delete;
    UnprotectMemory& operator=(UnprotectMemory&& other) noexcept;

private:
    friend std::optional<UnprotectMemory> SAFETYHOOK_API unprotect(uint8_t*, size_t);

    explicit UnprotectMemory(std::vector<VmProtection> original_protections)
        : m_original_protections{std::move(original_protections)} {}

    std::vector<VmProtection> m_original_protections{};
};

[[nodiscard]] std::optional<UnprotectMemory> SAFETYHOOK_API unprotect(uint8_t* address, size_t size);

template <typename T> constexpr T align_up(T address, size_t align) {
    const auto unaligned_address = address_cast<uintptr_t>(address);
    const auto aligned_address = (unaligned_address + align - 1) & ~(align - 1);
    return address_cast<T>(aligned_address);
}

template <typename T> constexpr T align_down(T address, size_t align) {
    const auto unaligned_address = address_cast<uintptr_t>(address);
    const auto aligned_address = unaligned_address & ~(align - 1);
    return address_cast<T>(aligned_address);
}
} // namespace safetyhook
