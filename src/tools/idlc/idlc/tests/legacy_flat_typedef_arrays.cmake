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

# Runs idlc with the arguments in args on idl, without and with
# -f legacy-flat-typedef-arrays, in out/default and out/legacy.
# The option changes only the serializer instructions: the headers must be
# the same, and so must the sources once the instructions and the
# instruction offsets of the keys are left out, which includes the type
# information and the type map, the key names and their order. The
# instructions must differ for at least one type, so that the test cannot
# pass because the option does nothing.
foreach(mode default legacy)
  set(_out "${out}/${mode}")
  file(REMOVE_RECURSE "${_out}")
  file(MAKE_DIRECTORY "${_out}")
  set(_args ${args})
  if(mode STREQUAL "legacy")
    list(APPEND _args -f legacy-flat-typedef-arrays)
  endif()
  execute_process(COMMAND ${idlc} ${_args} "${idl}" WORKING_DIRECTORY "${_out}"
    RESULT_VARIABLE rc OUTPUT_VARIABLE output ERROR_VARIABLE output)
  if(NOT rc STREQUAL "0")
    message(FATAL_ERROR "idlc ${_args} failed (${rc}):\n${output}")
  endif()
endforeach()

get_filename_component(name "${idl}" NAME_WLE)
file(READ "${out}/default/${name}.h" h_default)
file(READ "${out}/legacy/${name}.h" h_legacy)
if(NOT h_default STREQUAL h_legacy)
  message(FATAL_ERROR "headers differ")
endif()

set(ops_re "static const uint32_t [A-Za-z0-9_]+_ops \\[\\] =\n{\n[^}]*};")
set(key_re "{ (\"[^\"]*\"), [0-9]+, ([0-9]+) }")
foreach(mode default legacy)
  file(READ "${out}/${mode}/${name}.c" c)
  string(REGEX MATCHALL "${ops_re}" ops_${mode} "${c}")
  string(REGEX REPLACE "${ops_re}" "" c "${c}")
  string(REGEX REPLACE "${key_re}" "{ \\1, -, \\2 }" c_${mode} "${c}")
endforeach()
if(NOT c_default STREQUAL c_legacy)
  file(WRITE "${out}/default/stripped.c" "${c_default}")
  file(WRITE "${out}/legacy/stripped.c" "${c_legacy}")
  message(FATAL_ERROR "sources differ in more than the instructions, compare ${out}/default/stripped.c and ${out}/legacy/stripped.c")
endif()
if(ops_default STREQUAL ops_legacy)
  message(FATAL_ERROR "the option does not change the instructions")
endif()
