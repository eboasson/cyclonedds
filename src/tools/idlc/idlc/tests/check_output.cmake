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

# Runs idlc with the arguments in args and checks that it fails if fail is
# true and succeeds otherwise, and that what it prints matches every regular
# expression in expect and none in reject. Failing means reporting the error
# and exiting with status 1, not aborting.
execute_process(COMMAND ${idlc} ${args} RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
set(out "${out}${err}")
set(problems "")
if(fail AND NOT rc STREQUAL "1")
  string(APPEND problems "expected idlc to fail with exit status 1, got ${rc}\n")
elseif(NOT fail AND NOT rc STREQUAL "0")
  string(APPEND problems "expected idlc to succeed, got exit ${rc}\n")
endif()
foreach(re IN LISTS expect)
  if(NOT out MATCHES "${re}")
    string(APPEND problems "missing: ${re}\n")
  endif()
endforeach()
foreach(re IN LISTS reject)
  if(out MATCHES "${re}")
    string(APPEND problems "unexpected: ${re}\n")
  endif()
endforeach()
if(problems)
  message(FATAL_ERROR "${problems}output:\n${out}")
endif()
