#
# Copyright(c) 2026 ZettaScale Technology and others
#
# This program and the accompanying materials are made available under the
# terms of the Eclipse Public License v. 2.0 which is available at
# http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
# v. 1.0 which is available at
# http://www.eclipse.org/org/documents/edl-v10.php.
#
# SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause
#

# An optional second argument is added to the configuration. A test with
# a configuration of its own sets CYCLONEDDS_URI, which replaces any value
# in the environment of ctest, also without the fake UDP transport.
function(xmltype_test_properties test)
  set_tests_properties(${test} PROPERTIES
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    LABELS xtypes
    TIMEOUT 20)
  set(config "")
  if(ARGC GREATER 1)
    set(config "${ARGV1}")
  endif()
  if(ENABLE_FAKEUDP)
    set(config "<General><Transport>fakeudp</Transport></General>${config}")
  endif()
  if(config)
    set_property(TEST ${test} APPEND PROPERTY ENVIRONMENT "CYCLONEDDS_URI=${config}")
  endif()
endfunction()

# STRICT selects the strict interpretation of strong assignability,
# DERIVED_KEYS allows topics of types with key members in derived structs,
# XTYPES_1_4_BETA1 selects the assignability rules of XTypes 1.4 Beta 1
# where they differ from those of 1.3, the default.
function(xmltype_case name)
  cmake_parse_arguments(CASE "STRICT;DERIVED_KEYS;XTYPES_1_4_BETA1" "TCE;XCDR" "" ${ARGN})
  set(compat "")
  if(CASE_STRICT)
    string(APPEND compat "<StrictAssignability>true</StrictAssignability>")
  endif()
  if(CASE_DERIVED_KEYS)
    string(APPEND compat "<AllowDerivedKeys>true</AllowDerivedKeys>")
  endif()
  if(CASE_XTYPES_1_4_BETA1)
    string(APPEND compat "<AssignabilityRules>xtypes-1.4-beta1</AssignabilityRules>")
  endif()
  set(config "")
  if(compat)
    set(config "<Compatibility>${compat}</Compatibility>")
  endif()
  if(NOT DEFINED CASE_TCE)
    set(CASE_TCE 11001)
  endif()
  if(NOT DEFINED CASE_XCDR)
    set(CASE_XCDR 1 2)
  endif()
  foreach(x IN LISTS CASE_XCDR)
    set(test "xmltype_${name}_xcdr${x}")
    add_test(NAME ${test} COMMAND xmltype -r ${x} -c ${CASE_TCE} ${CASE_UNPARSED_ARGUMENTS})
    xmltype_test_properties(${test} "${config}")
  endforeach()
endfunction()

set(xmltype_failure_script "${CMAKE_CURRENT_SOURCE_DIR}/expect_failure.cmake")

# Check that a wrong expectation fails for the intended reason. These cases
# exercise the command's diagnostics, so one representation suffices.
function(xmltype_expect_failure name diagnostic)
  set(test "xmltype_check_${name}")
  set(command ${CMAKE_CROSSCOMPILING_EMULATOR} "$<TARGET_FILE:xmltype>" -r 2 -c 11001 ${ARGN})
  add_test(NAME ${test} COMMAND "${CMAKE_COMMAND}"
    "-Dcommand=${command}" "-Ddiagnostic=${diagnostic}" -P "${xmltype_failure_script}")
  xmltype_test_properties(${test})
endfunction()

# Check that invalid usage fails with exit status 2 and the diagnostic.
function(xmltype_expect_usage_error name diagnostic)
  set(test "xmltype_usage_${name}")
  set(command ${CMAKE_CROSSCOMPILING_EMULATOR} "$<TARGET_FILE:xmltype>" -r 2 -c 11001 ${ARGN})
  add_test(NAME ${test} COMMAND "${CMAKE_COMMAND}"
    "-Dcommand=${command}" "-Ddiagnostic=${diagnostic}" -Dstatus=2 -P "${xmltype_failure_script}")
  xmltype_test_properties(${test})
endfunction()

set(xmltype_output_script "${CMAKE_CURRENT_SOURCE_DIR}/expect_output.cmake")

# Check that the command succeeds and prints a line containing the expected
# text, for example in the type descriptions that it prints without -e.
function(xmltype_expect_output name expected)
  set(test "xmltype_output_${name}")
  set(command ${CMAKE_CROSSCOMPILING_EMULATOR} "$<TARGET_FILE:xmltype>" -r 2 -c 11001 ${ARGN})
  add_test(NAME ${test} COMMAND "${CMAKE_COMMAND}"
    "-Dcommand=${command}" "-Dexpected=${expected}" -P "${xmltype_output_script}")
  xmltype_test_properties(${test})
endfunction()

set(xmltype_unavailable_script "${CMAKE_CURRENT_SOURCE_DIR}/expect_unavailable.cmake")

# Check that checking mode reports a representation that the type cannot
# use with exit status 77, which ctest otherwise treats as a skipped test.
function(xmltype_expect_unavailable name xcdrv)
  set(test "xmltype_unavailable_${name}_xcdr${xcdrv}")
  set(command ${CMAKE_CROSSCOMPILING_EMULATOR} "$<TARGET_FILE:xmltype>" -r ${xcdrv} -c 11001 ${ARGN})
  add_test(NAME ${test} COMMAND "${CMAKE_COMMAND}"
    "-Dcommand=${command}" "-Ddiagnostic=XCDR${xcdrv} unavailable for" -P "${xmltype_unavailable_script}")
  xmltype_test_properties(${test})
endfunction()

add_subdirectory(nested_key)
add_subdirectory(unions)
add_subdirectory(variables)
add_subdirectory(collections)
add_subdirectory(omissions)
add_subdirectory(union_evolution)
add_subdirectory(union_extensibility)
add_subdirectory(key_mapping)
add_subdirectory(inheritance)
add_subdirectory(instance_identity)
add_subdirectory(recursive)
add_subdirectory(enum_bitmask)
add_subdirectory(try_construct)
add_subdirectory(widening)
add_subdirectory(must_understand)
add_subdirectory(union_labels)
add_subdirectory(member_names)
add_subdirectory(minimal_equivalence)
add_subdirectory(typedef_arrays)
add_subdirectory(default_extensibility)
add_subdirectory(data_representation)
