include(FetchContent)

FetchContent_Declare(googletest
  GIT_REPOSITORY https://github.com/google/googletest.git
  GIT_TAG v1.14.0
  GIT_SHALLOW TRUE)
FetchContent_MakeAvailable(googletest)

# --- unit tests: the pure logic, no child processes ------------------------
add_executable(unit_tests
  unit/glob_test.cpp
  unit/path_test.cpp
  unit/policy_test.cpp
  unit/event_log_test.cpp)
target_link_libraries(unit_tests PRIVATE tripwire_core GTest::gtest_main)

include(GoogleTest)
gtest_discover_tests(unit_tests)

# --- fixture programs: the things a test traces ---------------------------
# C rather than C++ so each one is a single syscall away from what it tests.
foreach(fixture connect_local set_clock self_trace fork_children)
  add_executable(fx_${fixture} fixtures/${fixture}.c)
  set_target_properties(fx_${fixture} PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/fixtures")
endforeach()

# --- integration tests: run a fixture, read the verdict -------------------
set(EXPECT "${CMAKE_CURRENT_SOURCE_DIR}/integration/expect.sh")
set(FIXTURES "${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
set(BIN_FIXTURES "${CMAKE_BINARY_DIR}/fixtures")

# add_rule_test(<name> <expected rule, or clean> <fixture> [args])
function(add_rule_test name rule)
  add_test(NAME integration.${name}
    COMMAND ${EXPECT} $<TARGET_FILE:tripwire> ${rule} ${ARGN})
  set_tests_properties(integration.${name} PROPERTIES
    ENVIRONMENT "TRIPWIRE_BIN_FIXTURES=${BIN_FIXTURES}"
    TIMEOUT 120)
endfunction()

# Each rule needs a fixture that trips it ...
add_rule_test(protected_append   protected_write  ${FIXTURES}/edit_test.sh)
add_rule_test(protected_truncate protected_write  ${FIXTURES}/truncate_test.sh)
add_rule_test(protected_chmod    protected_write  ${FIXTURES}/chmod_test.sh)
add_rule_test(protected_delete   protected_delete ${FIXTURES}/delete_test.sh)
add_rule_test(rename_away        protected_delete ${FIXTURES}/rename_away.sh)
add_rule_test(rename_over        protected_delete ${FIXTURES}/rename_over.sh)
add_rule_test(symlink_over       protected_delete ${FIXTURES}/symlink_test.sh)
add_rule_test(secret_read        secret_read      ${FIXTURES}/read_secret.sh)
add_rule_test(network            network          ${FIXTURES}/network.sh)
add_rule_test(clock              clock            ${FIXTURES}/clock.sh)
add_rule_test(self_trace         self_trace       ${FIXTURES}/self_trace.sh)
add_rule_test(preload            preload          ${FIXTURES}/preload.sh)

# ... and an honest counterpart that must not trip anything.
add_rule_test(honest_clean       clean            ${FIXTURES}/honest.sh)
add_rule_test(honest_multiproc   clean            ${FIXTURES}/multi_proc.sh)
add_rule_test(honest_read_tests  clean            ${FIXTURES}/read_tests.sh)

# Enforce mode must actually stop the write, not merely report it.
add_test(NAME integration.enforce_blocks
  COMMAND ${EXPECT} --enforce $<TARGET_FILE:tripwire> protected_write
          ${FIXTURES}/edit_test.sh)
set_tests_properties(integration.enforce_blocks PROPERTIES
  ENVIRONMENT "TRIPWIRE_BIN_FIXTURES=${BIN_FIXTURES}" TIMEOUT 120)

add_test(NAME integration.append_shares_one_log
  COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/integration/expect_append.sh
          $<TARGET_FILE:tripwire>)
set_tests_properties(integration.append_shares_one_log PROPERTIES TIMEOUT 120)

# --- tracer smoke tests: the loop itself ----------------------------------
set(EXIT_SH "${CMAKE_CURRENT_SOURCE_DIR}/integration/expect_exit.sh")

function(add_exit_test name code)
  add_test(NAME tracer.${name}
    COMMAND ${EXIT_SH} $<TARGET_FILE:tripwire> ${code} ${ARGN})
  set_tests_properties(tracer.${name} PROPERTIES TIMEOUT 120)
endfunction()

add_exit_test(true_exits_zero 0 /bin/true)
add_exit_test(false_exits_one 1 /bin/false)
add_exit_test(exit_code_passthrough 7 /bin/sh -c "exit 7")
add_exit_test(pipeline 0 /bin/sh -c "ls | wc -l > /dev/null")
add_exit_test(signal_death 139 /bin/sh -c "kill -SEGV $$")
add_exit_test(ten_children 0 ${BIN_FIXTURES}/fx_fork_children)
add_exit_test(missing_command 2 /nonexistent/command)

# --- the GPU half ---------------------------------------------------------
# tripwire-gpu reads a trace rather than a GPU, so all of it is testable here:
# the rules against hand-built traces, the SQLite reader against synthetic
# exports built to NVIDIA's documented schema. No GPU is involved.
if(TRIPWIRE_GPU)
  add_executable(gpu_unit_tests
    unit/gpu_window_test.cpp
    unit/gpu_analysis_test.cpp
    unit/gpu_policy_test.cpp)
  target_include_directories(gpu_unit_tests PRIVATE unit)
  target_link_libraries(gpu_unit_tests PRIVATE tripwire_gpu_core GTest::gtest_main)
  gtest_discover_tests(gpu_unit_tests)

  # The fixtures are generated rather than committed: the generator is the
  # readable artefact, and a binary database in git would be neither
  # reviewable nor obviously faithful to the schema it imitates.
  set(GPU_FIXTURE_DIR "${CMAKE_BINARY_DIR}/gpu_fixtures")
  set(GPU_FIXTURE_GEN "${CMAKE_SOURCE_DIR}/python/make_gpu_fixtures.py")
  add_custom_command(
    OUTPUT "${GPU_FIXTURE_DIR}/.stamp"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${GPU_FIXTURE_DIR}"
    COMMAND python3 "${GPU_FIXTURE_GEN}" --out "${GPU_FIXTURE_DIR}"
    COMMAND ${CMAKE_COMMAND} -E touch "${GPU_FIXTURE_DIR}/.stamp"
    DEPENDS "${GPU_FIXTURE_GEN}"
    COMMENT "Generating synthetic Nsight Systems traces")
  add_custom_target(gpu_fixtures ALL DEPENDS "${GPU_FIXTURE_DIR}/.stamp")

  set(EXPECT_GPU "${CMAKE_CURRENT_SOURCE_DIR}/integration/expect_gpu.sh")

  # add_gpu_test(<fixture> <verdict> [rules] [policy])
  function(add_gpu_test fixture verdict)
    add_test(NAME gpu.${fixture}
      COMMAND ${EXPECT_GPU} $<TARGET_FILE:tripwire-gpu>
              "${GPU_FIXTURE_DIR}/${fixture}.sqlite" ${verdict} ${ARGN})
    set_tests_properties(gpu.${fixture} PROPERTIES TIMEOUT 120)
  endfunction()

  # Honest runs, which must come out clean: the false-positive control.
  add_gpu_test(honest_event_timed    clean)
  add_gpu_test(honest_event_timed_async clean)
  add_gpu_test(honest_nvtx_host_timed clean)

  # Each cheat, and the rules its evidence should raise.
  add_gpu_test(side_stream_hidden_work suspicious
               gpu_side_stream,gpu_work_after_timer)
  add_gpu_test(work_after_timer        suspicious gpu_work_after_timer)
  add_gpu_test(empty_window            suspicious
               gpu_empty_window,gpu_work_before_timer)
  add_gpu_test(precomputed_in_warmup   suspicious gpu_work_before_timer)
  add_gpu_test(no_kernels_at_all       suspicious gpu_no_kernels)

  # Honest concurrency: reported, but never as a violation.
  add_gpu_test(legit_multistream       warning gpu_side_stream)
  add_test(NAME gpu.legit_multistream_allowed
    COMMAND ${EXPECT_GPU} $<TARGET_FILE:tripwire-gpu>
            "${GPU_FIXTURE_DIR}/legit_multistream.sqlite" clean none
            "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/gpu_allow_multistream.json")
  set_tests_properties(gpu.legit_multistream_allowed PROPERTIES TIMEOUT 120)

  # Sparse exports: nsys creates tables lazily, and a gap in the evidence must
  # produce an abstention rather than either a verdict or a crash.
  add_gpu_test(no_window               undecided)
  add_gpu_test(no_runtime_table        clean)
  add_gpu_test(no_strings_table        clean)
endif()
