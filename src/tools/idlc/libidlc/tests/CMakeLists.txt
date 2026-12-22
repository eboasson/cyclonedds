#
# Copyright(c) 2006 to 2021 ZettaScale Technology and others
#
# This program and the accompanying materials are made available under the
# terms of the Eclipse Public License v. 2.0 which is available at
# http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
# v. 1.0 which is available at
# http://www.eclipse.org/org/documents/edl-v10.php.
#
# SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause
#
include(CUnit)

set(sources
  test_common.c
  constants.c
  descriptor.c)

if(ENABLE_TYPELIB)
  list(APPEND sources
    type_meta.c)
endif()

# Topic descriptors that idlc generates for IDL files of the ddsc tests,
# compiled into the test, so that it can check that what idlc concludes from
# the instructions it generates holds for the compiled descriptors. The files
# must not need the preprocessor, as the test parses them as strings.
if(NOT DEFINED CycloneDDS_IDLC_GENERATE_CMAKE)
  set(CycloneDDS_IDLC_GENERATE_CMAKE
      "${CMAKE_CURRENT_SOURCE_DIR}/../../cmake/Generate.cmake")
endif()
include("${CycloneDDS_IDLC_GENERATE_CMAKE}")
set(ddsc_tests_dir "${CMAKE_CURRENT_SOURCE_DIR}/../../../../core/ddsc/tests")
set(compiled_idls
  ${ddsc_tests_dir}/data_representation_cases.idl
  ${ddsc_tests_dir}/DataRepresentationTypes.idl
  ${ddsc_tests_dir}/CdrStreamTryconstruct.idl
  ${ddsc_tests_dir}/CdrStreamOptimize.idl
  ${ddsc_tests_dir}/CdrStreamSerDes.idl
  ${ddsc_tests_dir}/CdrStreamParamHeader.idl
  ${ddsc_tests_dir}/CdrStreamUnionCase.idl
  ${ddsc_tests_dir}/CdrStreamXcdr1Opt.idl
  ${ddsc_tests_dir}/MinXcdrVersion.idl)
if(ENABLE_TYPELIB)
  list(APPEND compiled_idls
    ${ddsc_tests_dir}/XSpace.idl
    ${ddsc_tests_dir}/XSpaceEnumUnion.idl
    ${ddsc_tests_dir}/TypeBuilderTypes.idl)
endif()
set(compiled_dir "${CMAKE_CURRENT_BINARY_DIR}/compiled")
idlc_generate(TARGET cunit_idlc_compiled FILES ${compiled_idls} OUTPUT_DIR "${compiled_dir}"
  FEATURES derived-keys
  WARNINGS no-implicit-extensibility no-inherit-appendable no-union-label-order no-enum-consecutive
    no-trim-typedef-array no-nested-data-representation no-unsupported-data-representation)
add_custom_command(
  OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/compiled_descriptors.c"
  COMMAND "${CMAKE_COMMAND}" "-Didls=${compiled_idls}" "-Ddir=${compiled_dir}"
    "-Doutput=${CMAKE_CURRENT_BINARY_DIR}/compiled_descriptors.c"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/compiled_descriptors.cmake"
  DEPENDS ${compiled_idls} cunit_idlc_compiled_generate "${CMAKE_CURRENT_SOURCE_DIR}/compiled_descriptors.cmake"
  VERBATIM)

# Constants that the C back end must escape, compiled into the test, which
# checks their values
idlc_generate(TARGET cunit_idlc_constants FILES "${CMAKE_CURRENT_SOURCE_DIR}/constants.idl"
  OUTPUT_DIR "${CMAKE_CURRENT_BINARY_DIR}/constants")

add_cunit_executable(cunit_idlc ${sources})
target_sources(cunit_idlc PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/compiled_descriptors.c")

target_include_directories(
  cunit_idlc PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../include>"
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../src>"
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../idlc/include>"
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../../core/ddsi/include>"
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../../core/cdr/include>"
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../../core/ddsc/tests>"
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>")

# The data representation cases that idlc and the serializer must agree on,
# shared with the ddsc tests
target_compile_definitions(
  cunit_idlc PRIVATE
    DATA_REPRESENTATION_CASES_IDL="${CMAKE_CURRENT_SOURCE_DIR}/../../../../core/ddsc/tests/data_representation_cases.idl")

if(MSVC)
  # ignore warnings C6255 and 6263 about _alloca
  target_compile_options(cunit_idlc PRIVATE /wd6255 /wd6263)
endif()

target_link_libraries(cunit_idlc PRIVATE idl libidlc ddsc cunit_idlc_compiled cunit_idlc_constants ${CMAKE_DL_LIBS})
