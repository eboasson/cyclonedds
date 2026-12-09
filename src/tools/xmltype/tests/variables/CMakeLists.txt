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

# Command-line values override inherited variables. The partition argument
# and the type library after -- contain literal equals signs.
xmltype_case(command_line_variables XCDR 2 -E XMLTYPE_FIRST=first
  -P partition=local "XMLTYPE_FIRST=last = value" XMLTYPE_EMPTY=
  -e expected.xml -- model=v2.xml Text input.xml)
set_property(TEST xmltype_command_line_variables_xcdr2 APPEND PROPERTY ENVIRONMENT
  XMLTYPE_FIRST=environment XMLTYPE_EMPTY=environment "XMLTYPE_INHERITED=from environment")
