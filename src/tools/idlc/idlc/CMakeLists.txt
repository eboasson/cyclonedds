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

if(BUILD_TESTING)
  # The warning for a topic type that a type it contains restricts to fewer
  # data representations than it allows itself, and the option that leaves
  # it out
  set(_idl "${CMAKE_CURRENT_SOURCE_DIR}/tests/nested_data_representation.idl")
  foreach(_test warning no_warning)
    set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/nested_data_representation_${_test}")
    file(MAKE_DIRECTORY "${_out}")
    set(_args -Werror)
    if(_test STREQUAL "no_warning")
      list(APPEND _args -Wno-nested-data-representation)
    endif()
    add_test(
      NAME idlc_nested_data_representation_${_test}
      COMMAND idlc ${_args} -o "${_out}" "${_idl}")
  endforeach()
  set_tests_properties(idlc_nested_data_representation_warning PROPERTIES WILL_FAIL TRUE)
  set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/nested_data_representation_text")
  file(MAKE_DIRECTORY "${_out}")
  add_test(
    NAME idlc_nested_data_representation_warning_text
    COMMAND idlc -o "${_out}" "${_idl}")
  set_tests_properties(idlc_nested_data_representation_warning_text PROPERTIES
    PASS_REGULAR_EXPRESSION "data representations of 'Out' narrowed to XCDR2 by 'In'")

  # The texts of the diagnostics about data representations, which name the
  # types involved, and the types and files the warning is given for. FAIL
  # means idlc must fail, EXPECT and REJECT are regular expressions that its
  # output must and must not match.
  set(_check "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_output.cmake")
  set(_idl "${CMAKE_CURRENT_SOURCE_DIR}/tests/data_representation_messages.idl")
  function(idlc_data_representation_message name)
    cmake_parse_arguments(CHECK "FAIL" "" "ARGS;EXPECT;REJECT" ${ARGN})
    set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/data_representation_${name}")
    file(MAKE_DIRECTORY "${_out}")
    add_test(
      NAME idlc_data_representation_${name}
      COMMAND "${CMAKE_COMMAND}" "-Didlc=$<TARGET_FILE:idlc>"
        "-Dargs=-o;${_out};${CHECK_ARGS};${_idl}" "-Dfail=${CHECK_FAIL}"
        "-Dexpect=${CHECK_EXPECT}" "-Dreject=${CHECK_REJECT}" -P "${_check}")
  endfunction()
  idlc_data_representation_message(narrowed_by ARGS -DNARROWED
    EXPECT "data representations of 'PQ' narrowed to XCDR2 by 'Q'"
    REJECT "by 'P'" "'OnlyP'" "'OnlyQ'")
  idlc_data_representation_message(emptied_by_member FAIL ARGS -DMEMBER
    EXPECT "no data representation can encode 'Out': it allows XCDR1 and 'In' allows XCDR2")
  idlc_data_representation_message(emptied_by_members FAIL ARGS -DMEMBERS
    EXPECT "no data representation can encode 'C': it allows XCDR1[|]XML, the types it contains leave XCDR1 and 'B' allows XML[|]XCDR2")
  idlc_data_representation_message(no_known FAIL ARGS -DUNKNOWN
    EXPECT "no data representation can encode 'S': it allows none of XCDR1, XML and XCDR2")
  idlc_data_representation_message(keylist ARGS -DKEYLIST -f keylist
    EXPECT "data representations of 'Topic' narrowed to XCDR2 by 'In'"
    REJECT "'NotTopic'")
  idlc_data_representation_message(include ARGS -DINCLUDE
    EXPECT "data representations of 'Main' narrowed to XCDR2 by 'In'"
    REJECT "'Out'")
endif()

if(BUILD_TESTING)
  # Key members declared in a derived struct, through @key or #pragma keylist,
  # are refused once per declarator unless -f derived-keys is given, which
  # accepts them without a diagnostic. The error names the option and not
  # the run-time setting.
  set(_check "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_output.cmake")
  set(_idl "${CMAKE_CURRENT_SOURCE_DIR}/tests/derived_keys.idl")
  function(idlc_derived_keys name)
    cmake_parse_arguments(CHECK "FAIL" "" "ARGS;EXPECT;REJECT" ${ARGN})
    set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/derived_keys_${name}")
    file(MAKE_DIRECTORY "${_out}")
    add_test(
      NAME idlc_derived_keys_${name}
      COMMAND "${CMAKE_COMMAND}" "-Didlc=$<TARGET_FILE:idlc>"
        "-Dargs=-o;${_out};-Wno-implicit-extensibility;${CHECK_ARGS};${_idl}" "-Dfail=${CHECK_FAIL}"
        "-Dexpect=${CHECK_EXPECT}" "-Dreject=${CHECK_REJECT}" -P "${_check}")
  endfunction()
  idlc_derived_keys(key_refused FAIL ARGS -DKEY
    EXPECT "16:[0-9]+: Key member 'x' of derived struct 'D' requires -f derived-keys"
      "16:[0-9]+: Key member 'y' of derived struct 'D' requires -f derived-keys"
      "17:[0-9]+: Key member 'w' of derived struct 'E' requires -f derived-keys"
    REJECT "'x' of derived struct.*'x' of derived struct" "'z'" "Compatibility" "AllowDerivedKeys")
  idlc_derived_keys(key_accepted ARGS -DKEY -f derived-keys REJECT ".")
  idlc_derived_keys(pragma_refused FAIL ARGS -DPRAGMA
    EXPECT "22:[0-9]+: Key member 'b' of derived struct 'D' requires -f derived-keys"
    REJECT "'b' of derived struct.*'b' of derived struct" "'a'" "'c'" "Compatibility" "AllowDerivedKeys")
  idlc_derived_keys(pragma_accepted ARGS -DPRAGMA -f derived-keys REJECT ".")
  idlc_derived_keys(base_key ARGS -DBASE REJECT ".")
endif()

if(BUILD_TESTING)
  # An optional or external array of the struct or union that contains it
  # needs a complete element type in C, which it is not yet, and is refused
  set(_check "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_output.cmake")
  set(_idl "${CMAKE_CURRENT_SOURCE_DIR}/tests/self_array.idl")
  function(idlc_self_array name)
    cmake_parse_arguments(CHECK "FAIL" "" "ARGS;EXPECT;REJECT" ${ARGN})
    set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/self_array_${name}")
    file(MAKE_DIRECTORY "${_out}")
    add_test(
      NAME idlc_self_array_${name}
      COMMAND "${CMAKE_COMMAND}" "-Didlc=$<TARGET_FILE:idlc>"
        "-Dargs=-o;${_out};${CHECK_ARGS};${_idl}" "-Dfail=${CHECK_FAIL}"
        "-Dexpect=${CHECK_EXPECT}" "-Dreject=${CHECK_REJECT}" -P "${_check}")
  endfunction()
  idlc_self_array(external FAIL ARGS -DEXTERNAL
    EXPECT "14:[0-9]+: Array 'next' has incomplete element type 'S'")
  idlc_self_array(optional FAIL ARGS -DOPTIONAL
    EXPECT "17:[0-9]+: Array 'next' has incomplete element type 'S'")
  idlc_self_array(optional_external FAIL ARGS -DOPTIONAL_EXTERNAL
    EXPECT "20:[0-9]+: Array 'next' has incomplete element type 'S'")
  idlc_self_array(alias FAIL ARGS -DALIAS
    EXPECT "25:[0-9]+: Array 'next' has incomplete element type 'S'")
  idlc_self_array(union FAIL ARGS -DUNION
    EXPECT "28:[0-9]+: Array 'next' has incomplete element type 'U'")
  idlc_self_array(accepted ARGS -DACCEPTED REJECT "incomplete")
endif()

if(BUILD_TESTING)
  # A struct or union that contains itself by value, also through a typedef,
  # an array or another struct, has an incomplete type and is refused
  set(_check "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_output.cmake")
  set(_idl "${CMAKE_CURRENT_SOURCE_DIR}/tests/contains_itself.idl")
  function(idlc_contains_itself name)
    cmake_parse_arguments(CHECK "FAIL" "" "ARGS;EXPECT;REJECT" ${ARGN})
    set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/contains_itself_${name}")
    file(MAKE_DIRECTORY "${_out}")
    add_test(
      NAME idlc_contains_itself_${name}
      COMMAND "${CMAKE_COMMAND}" "-Didlc=$<TARGET_FILE:idlc>"
        "-Dargs=-o;${_out};${CHECK_ARGS};${_idl}" "-Dfail=${CHECK_FAIL}"
        "-Dexpect=${CHECK_EXPECT}" "-Dreject=${CHECK_REJECT}" -P "${_check}")
  endfunction()
  idlc_contains_itself(struct FAIL ARGS -DSTRUCT
    EXPECT "14:[0-9]+: Member 'next' has incomplete type 'S': struct 'S' cannot contain itself, only an @external or @optional member or a sequence can refer to it"
    REJECT "finite")
  idlc_contains_itself(alias FAIL ARGS -DALIAS
    EXPECT "17:[0-9]+: Member 'next' has incomplete type 'T': struct 'S' cannot contain itself")
  idlc_contains_itself(mutual FAIL ARGS -DMUTUAL
    EXPECT "20:[0-9]+: Member 'a' has incomplete type 'A'")
  idlc_contains_itself(union FAIL ARGS -DUNION
    EXPECT "23:[0-9]+: Member 'val' has incomplete type 'U': union 'U' cannot contain itself, only an @external case or a sequence can refer to it")
  idlc_contains_itself(union_other_case FAIL ARGS -DUNION_OTHER_CASE
    EXPECT "26:[0-9]+: Member 'val' has incomplete type 'U': union 'U' cannot contain itself")
  idlc_contains_itself(accepted ARGS -DACCEPTED REJECT "incomplete")
endif()

if(BUILD_TESTING)
  # The warning for a topic type that the C binding cannot encode in any of
  # the data representations it allows, and the option that leaves it out
  set(_idl "${CMAKE_CURRENT_SOURCE_DIR}/tests/unsupported_data_representation.idl")
  foreach(_test warning no_warning)
    set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/unsupported_data_representation_${_test}")
    file(MAKE_DIRECTORY "${_out}")
    set(_args -Werror)
    if(_test STREQUAL "no_warning")
      list(APPEND _args -Wno-unsupported-data-representation)
    endif()
    add_test(
      NAME idlc_unsupported_data_representation_${_test}
      COMMAND idlc ${_args} -o "${_out}" "${_idl}")
  endforeach()
  set_tests_properties(idlc_unsupported_data_representation_warning PROPERTIES WILL_FAIL TRUE)
  set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/unsupported_data_representation_text")
  file(MAKE_DIRECTORY "${_out}")
  add_test(
    NAME idlc_unsupported_data_representation_warning_text
    COMMAND idlc -o "${_out}" "${_idl}")
  set_tests_properties(idlc_unsupported_data_representation_warning_text PROPERTIES
    PASS_REGULAR_EXPRESSION "16:[0-9]+: .*the C binding cannot encode 'XmlOnly' in any allowed data representation \\(XML\\)")
endif()

if(BUILD_TESTING)
  # -f legacy-flat-typedef-arrays flattens arrays of typedef'd arrays in the
  # serializer instructions, and changes nothing else in the generated code,
  # in particular not the type information
  set(_check "${CMAKE_CURRENT_SOURCE_DIR}/tests/legacy_flat_typedef_arrays.cmake")
  set(_ddsc_tests "${CMAKE_CURRENT_SOURCE_DIR}/../../../core/ddsc/tests")
  set(_idl_idlc "${CMAKE_CURRENT_SOURCE_DIR}/tests/legacy_flat_typedef_arrays.idl")
  set(_args_idlc -Wno-trim-typedef-array)
  set(_idl_typebuilder "${_ddsc_tests}/TypeBuilderTypes.idl")
  set(_args_typebuilder -f derived-keys -Wno-implicit-extensibility -Wno-inherit-appendable -Wno-union-label-order -Wno-trim-typedef-array)
  set(_idl_typebuilder_legacy "${_ddsc_tests}/TypeBuilderLegacyArrays.idl")
  set(_args_typebuilder_legacy -Wno-trim-typedef-array)
  foreach(_test idlc typebuilder typebuilder_legacy)
    add_test(
      NAME idlc_legacy_flat_typedef_arrays_${_test}
      COMMAND "${CMAKE_COMMAND}" "-Didlc=$<TARGET_FILE:idlc>" "-Didl=${_idl_${_test}}"
        "-Dargs=${_args_${_test}}" "-Dout=${CMAKE_CURRENT_BINARY_DIR}/tests/legacy_flat_typedef_arrays_${_test}"
        -P "${_check}")
  endforeach()
  # the help text describes the option without referring to the run-time
  # configuration
  set(_check "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_output.cmake")
  add_test(
    NAME idlc_legacy_flat_typedef_arrays_help
    COMMAND "${CMAKE_COMMAND}" "-Didlc=$<TARGET_FILE:idlc>" "-Dargs=-h"
      "-Dexpect=-f legacy-flat-typedef-arrays[ \n]+Flatten arrays whose elements are typedef'd arrays"
      "-Dreject=Compatibility;[Cc]onfiguration" -P "${_check}")
endif()

if(BUILD_TESTING)
  # Errors in unions with a bitmask discriminator are reported, and idlc
  # then exits with status 1
  set(_check "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_output.cmake")
  set(_idl "${CMAKE_CURRENT_SOURCE_DIR}/tests/bitmask_switch.idl")
  function(idlc_bitmask_switch name)
    cmake_parse_arguments(CHECK "FAIL" "" "ARGS;EXPECT;REJECT" ${ARGN})
    set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/bitmask_switch_${name}")
    file(MAKE_DIRECTORY "${_out}")
    add_test(
      NAME idlc_bitmask_switch_${name}
      COMMAND "${CMAKE_COMMAND}" "-Didlc=$<TARGET_FILE:idlc>"
        "-Dargs=-o;${_out};${CHECK_ARGS};${_idl}" "-Dfail=${CHECK_FAIL}"
        "-Dexpect=${CHECK_EXPECT}" "-Dreject=${CHECK_REJECT}" -P "${_check}")
  endfunction()
  idlc_bitmask_switch(case_annotation FAIL ARGS -DCASE_ANNOTATION
    EXPECT "15:[0-9]+: @optional")
  idlc_bitmask_switch(bit_position FAIL ARGS -DBIT_POSITION
    EXPECT "18:[0-9]+: Bit position outside the discriminator's bit bound")
  idlc_bitmask_switch(accepted ARGS -DACCEPTED REJECT ".")
endif()

if(BUILD_TESTING)
  # Annotations in places where they are not allowed are errors, which say
  # where they are allowed
  set(_check "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_output.cmake")
  set(_idl "${CMAKE_CURRENT_SOURCE_DIR}/tests/annotation_errors.idl")
  function(idlc_annotation_error name)
    cmake_parse_arguments(CHECK "FAIL" "" "ARGS;EXPECT;REJECT" ${ARGN})
    set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/annotation_error_${name}")
    file(MAKE_DIRECTORY "${_out}")
    add_test(
      NAME idlc_annotation_error_${name}
      COMMAND "${CMAKE_COMMAND}" "-Didlc=$<TARGET_FILE:idlc>"
        "-Dargs=-o;${_out};${CHECK_ARGS};${_idl}" "-Dfail=${CHECK_FAIL}"
        "-Dexpect=${CHECK_EXPECT}" "-Dreject=${CHECK_REJECT}" -P "${_check}")
  endfunction()
  idlc_annotation_error(optional_case FAIL ARGS -DOPTIONAL_CASE
    EXPECT "14:[0-9]+: @optional can only be applied to struct members")
  idlc_annotation_error(must_understand_case FAIL ARGS -DMUST_UNDERSTAND_CASE
    EXPECT "17:[0-9]+: @must_understand can only be applied to struct members")
  idlc_annotation_error(key_case FAIL ARGS -DKEY_CASE
    EXPECT "20:[0-9]+: @key cannot be applied to a union case, only the discriminator of a union can be a key")
  idlc_annotation_error(external_element FAIL ARGS -DEXTERNAL_ELEMENT
    EXPECT "24:[0-9]+: @external can only be applied to struct members and union cases")
endif()

if(BUILD_TESTING)
  # Errors in string literals say what is wrong
  set(_check "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_output.cmake")
  set(_idl "${CMAKE_CURRENT_SOURCE_DIR}/tests/string_literals.idl")
  function(idlc_string_literal name)
    cmake_parse_arguments(CHECK "FAIL" "" "ARGS;EXPECT;REJECT" ${ARGN})
    set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/string_literal_${name}")
    file(MAKE_DIRECTORY "${_out}")
    add_test(
      NAME idlc_string_literal_${name}
      COMMAND "${CMAKE_COMMAND}" "-Didlc=$<TARGET_FILE:idlc>"
        "-Dargs=-o;${_out};${CHECK_ARGS};${_idl}" "-Dfail=${CHECK_FAIL}"
        "-Dexpect=${CHECK_EXPECT}" "-Dreject=${CHECK_REJECT}" -P "${_check}")
  endfunction()
  idlc_string_literal(wide_narrow FAIL ARGS -DWIDE_NARROW
    EXPECT "14:24: cannot concatenate a wide string literal and a string literal"
    REJECT "syntax error")
  idlc_string_literal(narrow_wide FAIL ARGS -DNARROW_WIDE
    EXPECT "17:22: cannot concatenate a wide string literal and a string literal"
    REJECT "syntax error")
  idlc_string_literal(annotation_wide_narrow FAIL ARGS -DANNOTATION_WIDE_NARROW
    EXPECT "20:26: cannot concatenate a wide string literal and a string literal"
    REJECT "syntax error")
  idlc_string_literal(null_string FAIL ARGS -DNULL_STRING
    EXPECT "23:18: string literal contains a null character")
  idlc_string_literal(null_default FAIL ARGS -DNULL_DEFAULT
    EXPECT "26:21: string literal contains a null character")
endif()

if(BUILD_TESTING)
  # Warnings for types without a finite value, which cannot be used, and for
  # types of which the default value is infinite, and the options that leave
  # them out
  set(_check "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_output.cmake")
  set(_idl "${CMAKE_CURRENT_SOURCE_DIR}/tests/infinite_types.idl")
  function(idlc_infinite_types name)
    cmake_parse_arguments(CHECK "FAIL" "" "ARGS;EXPECT;REJECT" ${ARGN})
    set(_out "${CMAKE_CURRENT_BINARY_DIR}/tests/infinite_types_${name}")
    file(MAKE_DIRECTORY "${_out}")
    add_test(
      NAME idlc_infinite_types_${name}
      COMMAND "${CMAKE_COMMAND}" "-Didlc=$<TARGET_FILE:idlc>"
        "-Dargs=-o;${_out};${CHECK_ARGS};${_idl}" "-Dfail=${CHECK_FAIL}"
        "-Dexpect=${CHECK_EXPECT}" "-Dreject=${CHECK_REJECT}" -P "${_check}")
  endfunction()
  idlc_infinite_types(no_finite_struct ARGS -DNO_FINITE_STRUCT
    EXPECT "15:[0-9]+: 'S' has no finite value and cannot be used: member 'next' needs a value of 'S', which has none; an @optional member or a sequence ends the recursion"
           "16:[0-9]+: 'T' has no finite value and cannot be used: member 's' needs a value of 'S', which has none"
    REJECT "default value")
  idlc_infinite_types(no_finite_union ARGS -DNO_FINITE_UNION
    EXPECT "19:[0-9]+: 'U' has no finite value and cannot be used: every discriminator value selects a case"
    REJECT "default value")
  idlc_infinite_types(infinite_default_union ARGS -DINFINITE_DEFAULT_UNION
    EXPECT "22:[0-9]+: the default value of 'U4' is infinite, as the default discriminator value selects case 'v', which needs the default value of 'U4', so samples that need it are dropped"
           "23:[0-9]+: the default value of 'T' is infinite, as member 'u' needs the default value of 'U4'"
           "24:[0-9]+: the default value of 'D' is infinite, as that of its base type 'T' is"
    REJECT "no finite value")
  idlc_infinite_types(infinite_default_enum ARGS -DINFINITE_DEFAULT_ENUM
    EXPECT "28:[0-9]+: the default value of 'U5' is infinite, as the default discriminator value selects case 'v'")
  idlc_infinite_types(infinite_default_default_case ARGS -DINFINITE_DEFAULT_DEFAULT_CASE
    EXPECT "31:[0-9]+: the default value of 'U7' is infinite, as the default discriminator value selects case 'v'")
  idlc_infinite_types(finite ARGS -DFINITE
    REJECT "finite value" "default value of '(U2|S2|U3|S3|T)'")
  idlc_infinite_types(no_warning_type ARGS -DNO_FINITE_STRUCT -Werror -Wno-infinite-type
    REJECT "finite")
  idlc_infinite_types(no_warning_default ARGS -DINFINITE_DEFAULT_UNION -Werror -Wno-infinite-default
    REJECT "infinite")
  idlc_infinite_types(werror FAIL ARGS -DINFINITE_DEFAULT_UNION -Werror
    EXPECT "the default value of 'U4' is infinite")
endif()
