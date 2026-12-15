#
# Copyright(c) 2018 to 2022 ZettaScale Technology and others
#
# This program and the accompanying materials are made available under the
# terms of the Eclipse Public License v. 2.0 which is available at
# http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
# v. 1.0 which is available at
# http://www.eclipse.org/org/documents/edl-v10.php.
#
# SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause
#

configure_file(src/config.h.in config.h)

set(headers
  include/idlc/generator.h
  include/idlc/options.h
  ${CMAKE_CURRENT_BINARY_DIR}/config.h)

set(sources
  src/idlc.c
  src/generator.c
  src/options.c)

add_executable(idlc ${sources} ${headers})

if(MSVC)
  # ignore warnings C6255 and 6263 about _alloca
  # and 5286 and 5287 about enum type conversion
  target_compile_options(idlc PRIVATE /wd6255 /wd6263 /wd5286 /wd5287)
endif()

target_link_libraries(idlc PRIVATE compat idl idlpp ddsc ${CMAKE_DL_LIBS})

target_include_directories(
  idlc PRIVATE
    include/idlc
    ${CMAKE_CURRENT_BINARY_DIR}
    $<BUILD_INTERFACE:$<TARGET_PROPERTY:ddsc,INTERFACE_INCLUDE_DIRECTORIES>>
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../core/ddsi/include>"
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../core/cdr/include>")

add_executable(${PROJECT_NAME}::idlc ALIAS idlc)

if(INSTALL_IDLC)
  install(
    DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/include/idlc"
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
    COMPONENT dev
    FILES_MATCHING PATTERN "*.h")

  install(
    TARGETS idlc
    EXPORT "${PROJECT_NAME}"
    DESTINATION "${CMAKE_INSTALL_BINDIR}"
    COMPONENT dev)

  if (INSTALL_PDB)
    install(FILES $<TARGET_PDB_FILE:idlc>
      DESTINATION "${CMAKE_INSTALL_BINDIR}"
      COMPONENT dev
      OPTIONAL
    )
  endif()
endif()

if(BUILD_TESTING)
  # The warning for union case labels declared out of order, and the options
  # that leave it out
  set(_idl "${CMAKE_CURRENT_SOURCE_DIR}/tests/union_label_order.idl")
  set(_tests warning no_warning legacy)
  set(_args_warning "")
  set(_args_no_warning -Wno-union-label-order)
  set(_args_legacy -f legacy-union-label-order)
  if(ENABLE_TYPELIB)
    list(APPEND _tests no_type_info)
    set(_args_no_type_info -t)
  endif()
  foreach(_test ${_tests})
    set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/${_test}")
    file(MAKE_DIRECTORY "${_out}")
    add_test(
      NAME idlc_union_label_order_${_test}
      COMMAND idlc -Werror ${_args_${_test}} -o "${_out}" "${_idl}")
  endforeach()
  set_tests_properties(idlc_union_label_order_warning PROPERTIES WILL_FAIL TRUE)
  # without -Werror, to check that it is this warning
  set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/warning_text")
  file(MAKE_DIRECTORY "${_out}")
  add_test(
    NAME idlc_union_label_order_warning_text
    COMMAND idlc -o "${_out}" "${_idl}")
  set_tests_properties(idlc_union_label_order_warning_text PROPERTIES
    PASS_REGULAR_EXPRESSION "case labels of 'a' in union 'U'.*-f legacy-union-label-order")
endif()

if(BUILD_TESTING)
  # The warning for @hashid(""), and the option that leaves it out
  set(_idl "${CMAKE_CURRENT_SOURCE_DIR}/tests/hashid_empty.idl")
  foreach(_test warning no_warning)
    set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/hashid_empty_${_test}")
    file(MAKE_DIRECTORY "${_out}")
    set(_args -Werror)
    if(_test STREQUAL "no_warning")
      list(APPEND _args -Wno-hashid-empty)
    endif()
    add_test(
      NAME idlc_hashid_empty_${_test}
      COMMAND idlc ${_args} -o "${_out}" "${_idl}")
  endforeach()
  set_tests_properties(idlc_hashid_empty_warning PROPERTIES WILL_FAIL TRUE)
  set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/hashid_empty_text")
  file(MAKE_DIRECTORY "${_out}")
  add_test(
    NAME idlc_hashid_empty_warning_text
    COMMAND idlc -o "${_out}" "${_idl}")
  set_tests_properties(idlc_hashid_empty_warning_text PROPERTIES
    PASS_REGULAR_EXPRESSION "member id of 'color' is the hash of its name")
endif()

if(BUILD_TESTING)
  # The warning for TRIM on a typedef'd array, and the options that leave it
  # out
  set(_idl "${CMAKE_CURRENT_SOURCE_DIR}/tests/trim_typedef_array.idl")
  set(_tests warning no_warning)
  set(_args_warning "")
  set(_args_no_warning -Wno-trim-typedef-array)
  if(ENABLE_TYPELIB)
    list(APPEND _tests no_type_info)
    set(_args_no_type_info -t)
  endif()
  foreach(_test ${_tests})
    set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/trim_typedef_array_${_test}")
    file(MAKE_DIRECTORY "${_out}")
    add_test(
      NAME idlc_trim_typedef_array_${_test}
      COMMAND idlc -Werror ${_args_${_test}} -o "${_out}" "${_idl}")
  endforeach()
  set_tests_properties(idlc_trim_typedef_array_warning PROPERTIES WILL_FAIL TRUE)
  set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/trim_typedef_array_text")
  file(MAKE_DIRECTORY "${_out}")
  add_test(
    NAME idlc_trim_typedef_array_warning_text
    COMMAND idlc -o "${_out}" "${_idl}")
  set_tests_properties(idlc_trim_typedef_array_warning_text PROPERTIES
    PASS_REGULAR_EXPRESSION "17:3: .*typedef'd array 'SA'.*typedef of 'SA' to set it")
  set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/trim_typedef_array_redundant")
  file(MAKE_DIRECTORY "${_out}")
  add_test(
    NAME idlc_trim_typedef_array_warning_redundant
    COMMAND idlc -o "${_out}" "${_idl}")
  set_tests_properties(idlc_trim_typedef_array_warning_redundant PROPERTIES
    PASS_REGULAR_EXPRESSION "22:3: .*typedef'd array 'SAT'.*already sets it")
endif()
