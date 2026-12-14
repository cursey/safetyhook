#include <safetyhook.hpp>

// Links safetyhook (and the Zydis it uses) into a shared library, which only works if they're position independent.
extern "C" bool safetyhook_test_shared_lib_hook(void* target, void* destination) {
    return safetyhook::create_inline(target, destination).enabled();
}
