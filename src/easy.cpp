#include "safetyhook/easy.hpp"

namespace safetyhook {
InlineHook create_inline(void* target, void* destination, InlineHook::Flags flags) {
    if (auto hook = InlineHook::create(target, destination, flags); hook.has_value()) {
        return std::move(hook.value());
    } else {
        return {};
    }
}

MidHook create_mid(void* target, MidHookFn destination, MidHook::Flags flags) {
    if (auto hook = MidHook::create(target, destination, flags); hook.has_value()) {
        return std::move(hook.value());
    } else {
        return {};
    }
}

VmtHook create_vmt(void* object) {
    if (auto hook = VmtHook::create(object); hook.has_value()) {
        return std::move(hook.value());
    } else {
        return {};
    }
}
} // namespace safetyhook