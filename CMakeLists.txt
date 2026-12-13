cmake_minimum_required(VERSION 3.20)
project(tripwire LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR
    "Tripwire traces processes with ptrace, which is Linux-only. "
    "On macOS use the dev container: ./scripts/dev.sh")
endif()

option(TRIPWIRE_SANITIZE "Build with AddressSanitizer and UBSan" OFF)

# Warnings apply to everything, fixtures included.
add_compile_options(-Wall -Wextra -Werror)

# Sanitizers apply only to Tripwire's own code, carried by this interface
# target. The test fixtures must stay uninstrumented: they are the programs
# Tripwire traces, and LeakSanitizer cannot run inside a traced process at all
# (it uses ptrace itself to stop threads at exit), so instrumenting them would
# make the tracer look broken when it is not.
add_library(tripwire_sanitize INTERFACE)
if(TRIPWIRE_SANITIZE)
  target_compile_options(tripwire_sanitize INTERFACE
    -fsanitize=address,undefined -fno-omit-frame-pointer -g)
  target_link_options(tripwire_sanitize INTERFACE
    -fsanitize=address,undefined)
endif()

include(FetchContent)
set(FETCHCONTENT_QUIET OFF)

FetchContent_Declare(nlohmann_json
  GIT_REPOSITORY https://github.com/nlohmann/json.git
  GIT_TAG v3.11.3
  GIT_SHALLOW TRUE)
set(JSON_BuildTests OFF CACHE INTERNAL "")
FetchContent_MakeAvailable(nlohmann_json)

# The library holds everything; main.cpp is only the CLI, so tests link the
# same objects the binary does.
add_library(tripwire_core STATIC
  src/arch.cpp
  src/syscalls.cpp
  src/memory.cpp
  src/policy.cpp
  src/event_log.cpp
  src/tracer.cpp)
target_include_directories(tripwire_core PUBLIC src)
target_link_libraries(tripwire_core PUBLIC
  nlohmann_json::nlohmann_json
  tripwire_sanitize)

add_executable(tripwire src/main.cpp)
target_link_libraries(tripwire PRIVATE tripwire_core)

# --- the GPU half --------------------------------------------------------
# tripwire-gpu reads an Nsight Systems SQLite export rather than a live
# process, so it needs no GPU to build or to test -- only SQLite, which is the
# one system dependency in the project. Everything else is fetched.
option(TRIPWIRE_GPU "Build tripwire-gpu, the Nsight Systems trace analyser" ON)

if(TRIPWIRE_GPU)
  find_package(SQLite3)
  if(NOT SQLite3_FOUND)
    message(FATAL_ERROR
      "tripwire-gpu needs the SQLite3 headers:\n"
      "  Debian/Ubuntu  apt-get install libsqlite3-dev\n"
      "  RHEL/Rocky     dnf install sqlite-devel\n"
      "  conda          conda install -c conda-forge sqlite\n"
      "Configure with -DTRIPWIRE_GPU=OFF to build only the CPU tracer.")
  endif()

  add_library(tripwire_gpu_core STATIC
    src/gpu/trace.cpp
    src/gpu/window.cpp
    src/gpu/gpu_policy.cpp
    src/gpu/analysis.cpp
    src/gpu/gpu_report.cpp)
  target_include_directories(tripwire_gpu_core PUBLIC src)
  target_link_libraries(tripwire_gpu_core PUBLIC
    nlohmann_json::nlohmann_json
    SQLite::SQLite3
    tripwire_sanitize)

  add_executable(tripwire-gpu src/gpu_main.cpp)
  target_link_libraries(tripwire-gpu PRIVATE tripwire_gpu_core)
endif()

include(CTest)
if(BUILD_TESTING)
  add_subdirectory(tests)
endif()
