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

# Arrays of typedef'd arrays. With -L, xmltype builds its topic descriptors
# with DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS, which flattens them
# into one array as Cyclone DDS 11.1 and earlier do: in XCDR2, the array of
# ints has no DHEADER and the array of strings one for all six strings.
# XCDR1 is the same with and without it.
foreach(t aoa_i aoa_s)
  xmltype_case(typedef_arrays_legacy_${t} -L -e ${t}.xml types.xml TypedefArrays::${t} ${t}.xml)
endforeach()
xmltype_expect_output(typedef_arrays_legacy_aoa_i
  "0000  01 00 00 00 02 00 00 00  03 00 00 00 04 00 00 00"
  -L -C types.xml TypedefArrays::aoa_i aoa_i.xml)
xmltype_expect_output(typedef_arrays_legacy_aoa_s
  "0000  32 00 00 00 02 00 00 00  61 00 00 00 03 00 00 00"
  -L -C types.xml TypedefArrays::aoa_s aoa_s.xml)
