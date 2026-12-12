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
