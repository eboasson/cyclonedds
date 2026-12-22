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

# The expected exit status is 1, or status if set (2 for invalid usage).
if(NOT DEFINED status)
  set(status 1)
endif()
execute_process(COMMAND ${command} RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
string(FIND "${err}" "${diagnostic}" pos)
if(NOT rc STREQUAL "${status}" OR pos EQUAL -1 OR err MATCHES "ERROR: (Address|Leak)Sanitizer|runtime error:")
  message(FATAL_ERROR "Expected exit ${status} and '${diagnostic}', got exit ${rc}\n${out}\n${err}")
endif()
