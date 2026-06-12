cmake_minimum_required(VERSION 3.20)
project(aracari LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

option(ARACARI_BUILD_GUI "Build the Dear ImGui GUI frontend (needs GLFW/X11 dev headers)" ON)
option(ARACARI_BUILD_EMU "Build Unicorn-based CPU emulation mode" ON)

include(FetchContent)

# ---------------------------------------------------------------------------
# Zydis (disassembler) - vendored, builds cleanly on Linux.
# ---------------------------------------------------------------------------
set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
FetchContent_Declare(
    zydis
    GIT_REPOSITORY https://github.com/zyantific/zydis.git
    GIT_TAG v4.1.0
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(zydis)

# ---------------------------------------------------------------------------
# {fmt} - modern type-safe formatting, used across core and GUI.
# ---------------------------------------------------------------------------
FetchContent_Declare(
    fmt
    GIT_REPOSITORY https://github.com/fmtlib/fmt.git
    GIT_TAG 11.0.2
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(fmt)

# ---------------------------------------------------------------------------
# Lua 5.4 - embedded scripting for breakpoint hooks and the script console.
# Vanilla lua/lua ships no CMake build, so we compile its sources ourselves
# (excluding the standalone interpreter/compiler/amalgamation entry points).
# ---------------------------------------------------------------------------
FetchContent_Declare(
    lua
    GIT_REPOSITORY https://github.com/lua/lua.git
    GIT_TAG v5.4.7
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(lua)
file(GLOB LUA_SOURCES ${lua_SOURCE_DIR}/*.c)
list(FILTER LUA_SOURCES EXCLUDE REGEX "/(lua|luac|onelua)\\.c$")
add_library(lua_static STATIC ${LUA_SOURCES})
target_include_directories(lua_static PUBLIC ${lua_SOURCE_DIR})
target_compile_definitions(lua_static PRIVATE LUA_USE_LINUX)
target_link_libraries(lua_static PUBLIC ${CMAKE_DL_LIBS})

# ---------------------------------------------------------------------------
# nlohmann/json - header-only JSON library (used by the MCP server).
# ---------------------------------------------------------------------------
FetchContent_Declare(
    json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG v3.11.3
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(json)

# ---------------------------------------------------------------------------
# Unicorn Engine (CPU emulator for emulation mode, optional).
# ---------------------------------------------------------------------------
if(ARACARI_BUILD_EMU)
    FetchContent_Declare(
        unicorn
        GIT_REPOSITORY https://github.com/unicorn-engine/unicorn.git
        GIT_TAG 2.1.1
        GIT_SHALLOW TRUE
    )
    set(UNICORN_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(UNICORN_INSTALL OFF CACHE BOOL "" FORCE)
    set(UNICORN_ARCH "x86" CACHE STRING "" FORCE)
    FetchContent_MakeAvailable(unicorn)
endif()

# ---------------------------------------------------------------------------
# Core debug engine library (no GUI dependency, unit-testable).
# ---------------------------------------------------------------------------
set(CORE_SOURCES
    src/core/process.cpp
    src/core/memory.cpp
    src/core/breakpoint.cpp
    src/core/debug_engine.cpp
    src/core/symbols.cpp
    src/core/function_analyzer.cpp
    src/core/gadget_scanner.cpp
    src/core/memory_map.cpp
    src/script/lua_engine.cpp
    src/disasm/disassembler.cpp
)
if(ARACARI_BUILD_EMU)
    list(APPEND CORE_SOURCES src/core/emulator.cpp)
endif()

add_library(x64dbgr_core STATIC ${CORE_SOURCES})
target_include_directories(x64dbgr_core PUBLIC src)
target_link_libraries(x64dbgr_core PUBLIC Zydis fmt::fmt lua_static)
if(ARACARI_BUILD_EMU)
    target_link_libraries(x64dbgr_core PUBLIC unicorn)
    target_compile_definitions(x64dbgr_core PUBLIC X64DBGR_HAS_EMULATOR=1)
endif()
target_compile_options(x64dbgr_core PRIVATE -Wall -Wextra)

# ---------------------------------------------------------------------------
# GUI frontend (optional).
# ---------------------------------------------------------------------------
if(ARACARI_BUILD_GUI)
    set(GLFW_BUILD_DOCS OFF CACHE BOOL "" FORCE)
    set(GLFW_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(GLFW_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    # Wayland requires wayland-scanner which is often absent; default to X11.
    # Override with -DGLFW_BUILD_WAYLAND=ON if you have the Wayland toolchain.
    option(GLFW_BUILD_WAYLAND "Build GLFW with Wayland support" OFF)
    option(GLFW_BUILD_X11 "Build GLFW with X11 support" ON)
    FetchContent_Declare(
        glfw
        GIT_REPOSITORY https://github.com/glfw/glfw.git
        GIT_TAG 3.4
        GIT_SHALLOW TRUE
    )
    FetchContent_MakeAvailable(glfw)

    FetchContent_Declare(
        imgui
        GIT_REPOSITORY https://github.com/ocornut/imgui.git
        GIT_TAG docking
        GIT_SHALLOW TRUE
    )
    FetchContent_MakeAvailable(imgui)

    # Dear ImGui ships no CMake target; declare one ourselves.
    add_library(imgui STATIC
        ${imgui_SOURCE_DIR}/imgui.cpp
        ${imgui_SOURCE_DIR}/imgui_draw.cpp
        ${imgui_SOURCE_DIR}/imgui_tables.cpp
        ${imgui_SOURCE_DIR}/imgui_widgets.cpp
        ${imgui_SOURCE_DIR}/backends/imgui_impl_glfw.cpp
        ${imgui_SOURCE_DIR}/backends/imgui_impl_opengl3.cpp
    )
    target_include_directories(imgui PUBLIC
        ${imgui_SOURCE_DIR}
        ${imgui_SOURCE_DIR}/backends
    )
    target_link_libraries(imgui PUBLIC glfw)
    find_package(OpenGL REQUIRED)
    target_link_libraries(imgui PUBLIC OpenGL::GL)

    add_executable(aracari
        src/main.cpp
        src/gui/app.cpp
        src/gui/disassembly_view.cpp
        src/gui/registers_view.cpp
        src/gui/stack_view.cpp
        src/gui/dump_view.cpp
        src/gui/call_stack_view.cpp
        src/gui/command_bar.cpp
        src/gui/functions_view.cpp
        src/gui/func_disasm_view.cpp
        src/gui/breakpoints_view.cpp
        src/gui/memory_map_view.cpp
        src/gui/threads_view.cpp
        src/gui/gadgets_view.cpp
        src/gui/emulator_view.cpp
        src/gui/launch_dialog.cpp
        src/gui/script_console_view.cpp
        src/gui/toolbar.cpp
    )
    target_link_libraries(aracari PRIVATE x64dbgr_core imgui)
    target_compile_options(aracari PRIVATE -Wall -Wextra)
endif()

# ---------------------------------------------------------------------------
# MCP server (Model Context Protocol — lets AI tools control the debugger).
# ---------------------------------------------------------------------------
if(ARACARI_BUILD_EMU)
    add_executable(aracari-mcp src/mcp/main.cpp)
    target_link_libraries(aracari-mcp PRIVATE x64dbgr_core nlohmann_json::nlohmann_json)
    target_compile_options(aracari-mcp PRIVATE -Wall -Wextra)
endif()
