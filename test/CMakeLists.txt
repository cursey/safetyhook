set(SAFETYHOOK_TEST_SOURCES
    allocator.cpp
    inline_hook.cpp
    inline_hook.x86_32.cpp
    inline_hook.x86_64.cpp
    main.cpp
    mid_hook.cpp
    os.cpp
    vmt_hook.cpp
    vmt_targets.cpp
)

add_executable(safetyhook-test ${SAFETYHOOK_TEST_SOURCES})
target_compile_features(safetyhook-test PRIVATE cxx_std_23)
target_link_libraries(safetyhook-test PRIVATE GTest::gtest safetyhook::safetyhook xbyak::xbyak)
safetyhook_enable_strict_warnings(safetyhook-test PRIVATE)
add_test(NAME safetyhook COMMAND $<TARGET_FILE:safetyhook-test>)

# Windows only gives a 32-bit process memory above 2 GB if it's large address aware. The other tests run without it.
if(MSVC AND CMAKE_SIZEOF_VOID_P EQUAL 4)
    add_executable(safetyhook-test-laa inline_hook.x86_32.cpp main.cpp)
    target_compile_features(safetyhook-test-laa PRIVATE cxx_std_23)
    target_link_libraries(safetyhook-test-laa PRIVATE GTest::gtest safetyhook::safetyhook)
    target_link_options(safetyhook-test-laa PRIVATE /LARGEADDRESSAWARE)
    safetyhook_enable_strict_warnings(safetyhook-test-laa PRIVATE)
    add_test(NAME safetyhook-laa COMMAND $<TARGET_FILE:safetyhook-test-laa>)
endif()

# This only has to link. It fails if safetyhook or Zydis isn't position independent code (#116), and `-z text` makes x86
# fail too, where the linker would otherwise add text relocations. It's skipped if PIC was turned off on purpose.
if(LINUX AND NOT BUILD_SHARED_LIBS AND (CMAKE_POSITION_INDEPENDENT_CODE OR NOT DEFINED CMAKE_POSITION_INDEPENDENT_CODE))
    add_library(safetyhook-test-shared SHARED shared_lib.cpp)
    target_link_libraries(safetyhook-test-shared PRIVATE safetyhook::safetyhook)
    target_link_options(safetyhook-test-shared PRIVATE -Wl,-z,text)
    safetyhook_enable_strict_warnings(safetyhook-test-shared PRIVATE)
endif()

if(SAFETYHOOK_AMALGAMATE)
    add_executable(safetyhook-test-amalgamated
        ${SAFETYHOOK_TEST_SOURCES}
        "${SAFETYHOOK_AMALGAMATED_DIR}/safetyhook.cpp"
    )
    target_compile_features(safetyhook-test-amalgamated PRIVATE cxx_std_23)
    target_include_directories(safetyhook-test-amalgamated PRIVATE "${SAFETYHOOK_AMALGAMATED_DIR}")
    target_link_libraries(safetyhook-test-amalgamated PRIVATE Zydis GTest::gtest xbyak::xbyak)
    if(WIN32)
        target_compile_definitions(safetyhook-test-amalgamated PRIVATE NOMINMAX=1)
    endif()
    safetyhook_enable_strict_warnings(safetyhook-test-amalgamated PRIVATE)
    add_dependencies(safetyhook-test-amalgamated safetyhook-amalgamate)
    add_test(NAME safetyhook-amalgamated COMMAND $<TARGET_FILE:safetyhook-test-amalgamated>)
endif()
