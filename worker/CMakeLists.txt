cmake_minimum_required(VERSION 3.20)
project(callscope-decomp LANGUAGES C CXX)

set(GHIDRA_COMMIT "8ca9077040cc43cd790babcfccf19475622a3e9a")
set(GHIDRA_TAG "Ghidra_12.2_build")

set(CALLSCOPE_GHIDRA_SRC "" CACHE PATH "Optional path to pre-fetched Ghidra ${GHIDRA_TAG} source tree")

if(CALLSCOPE_GHIDRA_SRC STREQUAL "")
    set(GHIDRA_SRC_DIR "${CMAKE_BINARY_DIR}/_ghidra_src")
    if(NOT EXISTS "${GHIDRA_SRC_DIR}/Ghidra/Features/Decompiler/src/decompile/cpp/architecture.cc"
       OR NOT EXISTS "${GHIDRA_SRC_DIR}/.git/HEAD")
        message(STATUS "Fetching pinned Ghidra ${GHIDRA_TAG} (${GHIDRA_COMMIT}) sparse subset...")
        file(REMOVE_RECURSE "${GHIDRA_SRC_DIR}")
        file(MAKE_DIRECTORY "${GHIDRA_SRC_DIR}")
        execute_process(COMMAND git init -q WORKING_DIRECTORY "${GHIDRA_SRC_DIR}" RESULT_VARIABLE _rc)
        if(NOT _rc EQUAL 0)
            message(FATAL_ERROR "git init failed in ${GHIDRA_SRC_DIR}")
        endif()
        execute_process(
            COMMAND git remote add origin https://github.com/NationalSecurityAgency/ghidra.git
            WORKING_DIRECTORY "${GHIDRA_SRC_DIR}"
            RESULT_VARIABLE _rc
        )
        if(NOT _rc EQUAL 0)
            message(FATAL_ERROR "git remote add failed in ${GHIDRA_SRC_DIR}")
        endif()
        execute_process(
            COMMAND git sparse-checkout set --no-cone
                /Ghidra/Features/Decompiler/src/decompile/cpp
                /Ghidra/Features/Decompiler/src/decompile/zlib
                /Ghidra/Processors/x86/data/languages
                /LICENSE
                /NOTICE
            WORKING_DIRECTORY "${GHIDRA_SRC_DIR}"
            RESULT_VARIABLE _rc
        )
        if(NOT _rc EQUAL 0)
            message(FATAL_ERROR "git sparse-checkout failed in ${GHIDRA_SRC_DIR}")
        endif()
        execute_process(
            COMMAND git fetch --depth 1 --filter=blob:none origin "${GHIDRA_COMMIT}"
            WORKING_DIRECTORY "${GHIDRA_SRC_DIR}"
            RESULT_VARIABLE _rc
        )
        if(NOT _rc EQUAL 0)
            message(FATAL_ERROR "git fetch failed for Ghidra commit ${GHIDRA_COMMIT}")
        endif()
        execute_process(
            COMMAND git checkout -q FETCH_HEAD
            WORKING_DIRECTORY "${GHIDRA_SRC_DIR}"
            RESULT_VARIABLE _rc
        )
        if(NOT _rc EQUAL 0)
            message(FATAL_ERROR "git checkout FETCH_HEAD failed in ${GHIDRA_SRC_DIR}")
        endif()
    endif()
else()
    set(GHIDRA_SRC_DIR "${CALLSCOPE_GHIDRA_SRC}")
endif()

# Verify exact pinned Ghidra commit when a git checkout is present.
if(EXISTS "${GHIDRA_SRC_DIR}/.git/HEAD")
    execute_process(
        COMMAND git rev-parse HEAD
        WORKING_DIRECTORY "${GHIDRA_SRC_DIR}"
        OUTPUT_VARIABLE _ghidra_head
        OUTPUT_STRIP_TRAILING_WHITESPACE
        RESULT_VARIABLE _rc
    )
    if(NOT _rc EQUAL 0 OR NOT _ghidra_head STREQUAL "${GHIDRA_COMMIT}")
        message(FATAL_ERROR "Ghidra source commit mismatch: expected ${GHIDRA_COMMIT}, got '${_ghidra_head}'")
    endif()
endif()

set(GHIDRA_CPP_DIR "${GHIDRA_SRC_DIR}/Ghidra/Features/Decompiler/src/decompile/cpp")
set(GHIDRA_ZLIB_DIR "${GHIDRA_SRC_DIR}/Ghidra/Features/Decompiler/src/decompile/zlib")
set(GHIDRA_X86_DIR "${GHIDRA_SRC_DIR}/Ghidra/Processors/x86/data/languages")

if(NOT EXISTS "${GHIDRA_CPP_DIR}/architecture.cc")
    message(FATAL_ERROR "Missing Ghidra decompiler sources at ${GHIDRA_CPP_DIR}")
endif()

# Bundled zlib (zlib license, zero external dependency).
file(GLOB GHIDRA_ZLIB_SOURCES "${GHIDRA_ZLIB_DIR}/*.c")
add_library(ghidra_zlib STATIC ${GHIDRA_ZLIB_SOURCES})
target_include_directories(ghidra_zlib PUBLIC "${GHIDRA_ZLIB_DIR}")
target_compile_definitions(ghidra_zlib PRIVATE NO_GZIP)
if(MSVC)
    set_property(TARGET ghidra_zlib PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")
    target_compile_options(ghidra_zlib PRIVATE /O2 /W3)
    target_compile_definitions(ghidra_zlib PRIVATE _CRT_SECURE_NO_DEPRECATE _CRT_NONSTDC_NO_DEPRECATE)
else()
    target_compile_options(ghidra_zlib PRIVATE -O2)
endif()

# Strict Apache-2.0 + zlib source list.
# Explicitly EXCLUDES GPLv3/BFD/unused files:
#   loadimage_bfd.cc, bfd_arch.cc, codedata.cc, *_ghidra.cc, consolemain.cc,
#   sleighexample.cc, test.cc, testfunction.cc, ifaceterm.cc, interface.cc,
#   ifacedecomp.cc, raw_arch.cc, xml_arch.cc, rulecompile.cc, unify.cc
set(GHIDRA_CORE_NAMES
    xml marshal space float address pcoderaw translate opcodes globalcontext
)
set(GHIDRA_DECCORE_NAMES
    capability architecture options graph cover block cast typeop database cpool
    comment stringmanage modelrules fspec action loadimage grammar varnode op type
    variable varmap jumptable emulate emulateutil flow userop expression multiprecision
    funcdata funcdata_block funcdata_op funcdata_varnode unionresolve pcodeinject
    heritage prefersplit rangeutil ruleaction subflow blockaction merge double
    transform constseq bitfield coreaction condexe override dynamic crc32 prettyprint
    printlanguage printc printjava memstate opbehavior paramid signature
)
set(GHIDRA_SLEIGH_NAMES
    sleigh pcodeparse pcodecompile sleighbase slghsymbol
    slghpatexpress slghpattern semantics context slaformat compression filemanage
)
set(GHIDRA_EXTRA_NAMES
    sleigh_arch inject_sleigh
)

set(GHIDRA_CORE_SRCS "")
foreach(_name IN LISTS GHIDRA_CORE_NAMES)
    list(APPEND GHIDRA_CORE_SRCS "${GHIDRA_CPP_DIR}/${_name}.cc")
endforeach()

set(GHIDRA_SLEIGH_SRCS "")
foreach(_name IN LISTS GHIDRA_SLEIGH_NAMES)
    list(APPEND GHIDRA_SLEIGH_SRCS "${GHIDRA_CPP_DIR}/${_name}.cc")
endforeach()

set(GHIDRA_DECOMP_SRCS ${GHIDRA_CORE_SRCS} ${GHIDRA_SLEIGH_SRCS})
foreach(_name IN LISTS GHIDRA_DECCORE_NAMES GHIDRA_EXTRA_NAMES)
    list(APPEND GHIDRA_DECOMP_SRCS "${GHIDRA_CPP_DIR}/${_name}.cc")
endforeach()

add_library(ghidra_decomp_core STATIC ${GHIDRA_DECOMP_SRCS})
target_include_directories(ghidra_decomp_core PUBLIC "${GHIDRA_CPP_DIR}")
target_link_libraries(ghidra_decomp_core PUBLIC ghidra_zlib)
target_compile_definitions(ghidra_decomp_core PUBLIC LOCAL_ZLIB)
if(MSVC)
    set_property(TARGET ghidra_decomp_core PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")
    target_compile_options(ghidra_decomp_core PRIVATE /EHsc /O2 /Oy /W3)
    target_compile_definitions(ghidra_decomp_core PUBLIC
        _SECURE_SCL=0 _HAS_ITERATOR_DEBUGGING=0
        WINDOWS _WINDOWS WIN32 _WIN32 WIN64 _WIN64 NOMINMAX
    )
else()
    set_target_properties(ghidra_decomp_core PROPERTIES CXX_STANDARD 11 CXX_STANDARD_REQUIRED ON)
    target_compile_options(ghidra_decomp_core PRIVATE -O2 -Wno-sign-compare)
    if(UNIX AND NOT APPLE)
        target_compile_definitions(ghidra_decomp_core PUBLIC LINUX _LINUX)
    endif()
endif()

# Upstream Ghidra 12.2 slghscan.cc uses std::stoul() for 64-bit SLEIGH integer literals,
# which overflows 32-bit `unsigned long` on Windows LLP64 (MSVC). Patch a build-tree copy
# to std::stoull() without mutating the pinned _ghidra_src checkout.
set(SLGHSCAN_PATCHED "${CMAKE_BINARY_DIR}/slghscan_patched.cc")
file(READ "${GHIDRA_CPP_DIR}/slghscan.cc" _slghscan_src)
string(FIND "${_slghscan_src}" "std::stoul(numtext" _stoul_pos)
if(_stoul_pos EQUAL -1)
    message(FATAL_ERROR "Expected std::stoul(numtext in ${GHIDRA_CPP_DIR}/slghscan.cc")
endif()
string(REPLACE "std::stoul(numtext" "std::stoull(numtext" _slghscan_out "${_slghscan_src}")
file(WRITE "${SLGHSCAN_PATCHED}.tmp" "${_slghscan_out}")
execute_process(
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${SLGHSCAN_PATCHED}.tmp" "${SLGHSCAN_PATCHED}"
    RESULT_VARIABLE _rc
)
if(NOT _rc EQUAL 0)
    message(FATAL_ERROR "Failed to stage ${SLGHSCAN_PATCHED}")
endif()
file(REMOVE "${SLGHSCAN_PATCHED}.tmp")

# Host SLEIGH compiler for producing x86-64.sla from pinned x86-64.slaspec (no Java needed).
set(SLACOMP_SRCS ${GHIDRA_CORE_SRCS} ${GHIDRA_SLEIGH_SRCS}
    "${GHIDRA_CPP_DIR}/slgh_compile.cc"
    "${GHIDRA_CPP_DIR}/slghparse.cc"
    "${SLGHSCAN_PATCHED}"
)
add_executable(sleigh_compiler ${SLACOMP_SRCS})
target_include_directories(sleigh_compiler PRIVATE "${GHIDRA_CPP_DIR}")
target_link_libraries(sleigh_compiler PRIVATE ghidra_zlib)
target_compile_definitions(sleigh_compiler PRIVATE LOCAL_ZLIB)
if(MSVC)
    set_property(TARGET sleigh_compiler PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")
    target_compile_options(sleigh_compiler PRIVATE /EHsc /O2 /Oy /W3)
    target_compile_definitions(sleigh_compiler PRIVATE
        _SECURE_SCL=0 _HAS_ITERATOR_DEBUGGING=0
        WINDOWS _WINDOWS WIN32 _WIN32 WIN64 _WIN64 NOMINMAX
    )
else()
    set_target_properties(sleigh_compiler PROPERTIES CXX_STANDARD 11 CXX_STANDARD_REQUIRED ON)
    target_compile_options(sleigh_compiler PRIVATE -O2 -Wno-sign-compare)
    if(UNIX AND NOT APPLE)
        target_compile_definitions(sleigh_compiler PRIVATE LINUX _LINUX)
    endif()
endif()

set(SLEIGH_OUT_DIR "${CMAKE_BINARY_DIR}/sleigh")
file(MAKE_DIRECTORY "${SLEIGH_OUT_DIR}")

file(WRITE "${SLEIGH_OUT_DIR}/x86.ldefs" "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<language_definitions>
  <language processor=\"x86\"
            endian=\"little\"
            size=\"64\"
            variant=\"default\"
            version=\"4.9\"
            slafile=\"x86-64.sla\"
            processorspec=\"x86-64.pspec\"
            id=\"x86:LE:64:default\">
    <description>Intel/AMD 64-bit x86 (Win64)</description>
    <compiler name=\"Visual Studio\" spec=\"x86-64-win.cspec\" id=\"windows\"/>
    <compiler name=\"clang\" spec=\"x86-64-win.cspec\" id=\"clangwindows\"/>
  </language>
</language_definitions>
")

add_custom_command(
    OUTPUT
        "${SLEIGH_OUT_DIR}/x86-64.sla"
        "${SLEIGH_OUT_DIR}/x86-64.pspec"
        "${SLEIGH_OUT_DIR}/x86-64-win.cspec"
        "${SLEIGH_OUT_DIR}/THIRD_PARTY_GHIDRA_LICENSE.txt"
        "${SLEIGH_OUT_DIR}/THIRD_PARTY_GHIDRA_NOTICE.txt"
    COMMAND $<TARGET_FILE:sleigh_compiler> "${GHIDRA_X86_DIR}/x86-64.slaspec" "${SLEIGH_OUT_DIR}/x86-64.sla"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "${GHIDRA_X86_DIR}/x86-64.pspec" "${SLEIGH_OUT_DIR}/x86-64.pspec"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "${GHIDRA_X86_DIR}/x86-64-win.cspec" "${SLEIGH_OUT_DIR}/x86-64-win.cspec"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "${GHIDRA_SRC_DIR}/LICENSE" "${SLEIGH_OUT_DIR}/THIRD_PARTY_GHIDRA_LICENSE.txt"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "${GHIDRA_SRC_DIR}/NOTICE" "${SLEIGH_OUT_DIR}/THIRD_PARTY_GHIDRA_NOTICE.txt"
    DEPENDS sleigh_compiler "${GHIDRA_X86_DIR}/x86-64.slaspec" "${GHIDRA_X86_DIR}/x86-64.pspec" "${GHIDRA_X86_DIR}/x86-64-win.cspec"
    COMMENT "Compiling x86-64.sla and staging Win64 SLEIGH specs + Ghidra notices"
)
add_custom_target(callscope_sleigh_specs ALL DEPENDS
    "${SLEIGH_OUT_DIR}/x86-64.sla"
    "${SLEIGH_OUT_DIR}/x86-64.pspec"
    "${SLEIGH_OUT_DIR}/x86-64-win.cspec"
    "${SLEIGH_OUT_DIR}/THIRD_PARTY_GHIDRA_LICENSE.txt"
    "${SLEIGH_OUT_DIR}/THIRD_PARTY_GHIDRA_NOTICE.txt"
)

add_executable(callscope-decomp
    "${CMAKE_CURRENT_SOURCE_DIR}/src/pe_loadimage.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/arch.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/main.cpp"
)
add_dependencies(callscope-decomp callscope_sleigh_specs)
set_target_properties(callscope-decomp PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)
target_include_directories(callscope-decomp PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(callscope-decomp PRIVATE ghidra_decomp_core ghidra_zlib)
if(MSVC)
    set_property(TARGET callscope-decomp PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")
    target_compile_options(callscope-decomp PRIVATE /EHsc /O2 /W3)
    target_compile_definitions(callscope-decomp PRIVATE NOMINMAX)
    # MSVC can satisfy the PrintC dynamic_cast with RTTI alone, dropping
    # printc.obj and its static language registration from the archive.
    target_link_options(callscope-decomp PRIVATE "/WHOLEARCHIVE:$<TARGET_FILE:ghidra_decomp_core>")
    target_link_libraries(callscope-decomp PRIVATE psapi)
else()
    target_compile_options(callscope-decomp PRIVATE -O2 -Wall -Wextra -Wno-sign-compare)
endif()
