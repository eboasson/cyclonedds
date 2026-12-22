#
# Copyright(c) 2026 ZettaScale Technology and others
#
# This program and the accompanying materials are made available under the
# terms of the Eclipse Public License v. 2.0 which is available at
# http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
# v. 1.0 which is available at http://www.eclipse.org/org/documents/edl-v10.php.
#
# SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause
#

# The types in S allow XCDR1 and XCDR2 unless a variable restricts one of
# them, and then a topic of S allows only the other. S itself has the
# setting of its module (MOD_REPR), the others have their own.
set(args -e sample.xml types.xml DataRepr::S sample.xml)
xmltype_case(data_representation_both -E E_REPR=xcdr|xcdr2 ${args})
foreach(case E_REPR=xcdr:1 B_REPR=xcdr2:2 U_REPR=xcdr:1 INNER_REPR=xcdr2|xml:2 MOD_REPR=xcdr2:2)
  string(REGEX REPLACE "^([A-Z]+)_REPR=.*:([12])$" "\\1;\\2" parts "${case}")
  list(GET parts 0 type)
  list(GET parts 1 xcdrv)
  string(REGEX REPLACE ":[12]$" "" var "${case}")
  string(TOLOWER "${type}" name)
  if(xcdrv EQUAL 1)
    set(other 2)
  else()
    set(other 1)
  endif()
  xmltype_case(data_representation_${name}_restricts XCDR ${xcdrv} -E ${var} ${args})
  xmltype_expect_unavailable(data_representation_${name}_restricts ${other} -E ${var} ${args})
endforeach()

# No representation that all types allow, and invalid values
xmltype_expect_failure(data_representation_none "dds_create_topic_descriptor_with_flags: Bad Parameter"
  -E INNER_REPR=xcdr -E E_REPR=xcdr2 ${args})
xmltype_expect_failure(data_representation_none_known "dds_create_topic_descriptor_with_flags: Bad Parameter"
  -E U_REPR=xml ${args})
foreach(value xcdr3 XCDR xcdr||xml |xcdr xcdr,xcdr2)
  string(MAKE_C_IDENTIFIER "${value}" name)
  xmltype_expect_failure(data_representation_invalid_${name} "invalid data_representation ${value}: expected xcdr, xcdr2 or xml"
    -E E_REPR=${value} ${args})
endforeach()
xmltype_expect_failure(data_representation_two_attributes "both data_representation and allowed_data_representation"
  -E UNUSED=1 both.xml Both)
