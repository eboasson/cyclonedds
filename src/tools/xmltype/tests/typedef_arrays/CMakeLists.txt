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

# Arrays of typedef'd arrays are arrays of arrays, not multi-dimensional
# arrays. In XCDR2 an array has a DHEADER unless its elements are
# primitive (DDS-XTypes 1.3, 7.4.3.5), so the outer array has one, and so
# does every inner array of strings. XCDR1 has no DHEADERs. The dumps
# omit the encapsulation header. Each check looks for one line of a dump.
function(typedef_arrays_dump name x type sample line)
  xmltype_expect_output(typedef_arrays_${name}_xcdr${x} "${line}"
    -r ${x} -C types.xml TypedefArrays::${type} ${sample})
endfunction()

# Values written and read back
foreach(t aoa_i aoa_s aoaa_i md_i md_s seq_s uni_t key_s)
  xmltype_case(typedef_arrays_${t} -e ${t}.xml types.xml TypedefArrays::${t} ${t}.xml)
endforeach()

# Outer DHEADER of 24 bytes, no inner ones
typedef_arrays_dump(aoa_i 2 aoa_i aoa_i.xml "0000  18 00 00 00 01 00 00 00  02 00 00 00 03 00 00 00")
typedef_arrays_dump(aoa_i 1 aoa_i aoa_i.xml "0000  01 00 00 00 02 00 00 00  03 00 00 00 04 00 00 00")
# Outer DHEADER of 62 bytes, inner ones of 15, 17 and 14 bytes
typedef_arrays_dump(aoa_s_0 2 aoa_s aoa_s.xml "0000  3e 00 00 00 0f 00 00 00  02 00 00 00 61 00 00 00")
typedef_arrays_dump(aoa_s_1 2 aoa_s aoa_s.xml "0010  03 00 00 00 62 62 00 00  11 00 00 00 04 00 00 00")
typedef_arrays_dump(aoa_s_3 2 aoa_s aoa_s.xml "0030  0e 00 00 00 02 00 00 00  65 00 00 00 02 00 00 00")
typedef_arrays_dump(aoa_s 1 aoa_s aoa_s.xml "0000  02 00 00 00 61 00 00 00  03 00 00 00 62 62 00 00")
# A typedef of a typedef'd array is the same
typedef_arrays_dump(aoaa_i 2 aoaa_i aoaa_i.xml "0000  18 00 00 00 01 00 00 00  02 00 00 00 03 00 00 00")
typedef_arrays_dump(aoaa_i 1 aoaa_i aoaa_i.xml "0000  01 00 00 00 02 00 00 00  03 00 00 00 04 00 00 00")
# Controls: a multi-dimensional array is one array, with no DHEADER for
# ints and one of 50 bytes for strings
typedef_arrays_dump(md_i 2 md_i md_i.xml "0000  01 00 00 00 02 00 00 00  03 00 00 00 04 00 00 00")
typedef_arrays_dump(md_s 2 md_s md_s.xml "0000  32 00 00 00 02 00 00 00  61 00 00 00 03 00 00 00")
typedef_arrays_dump(md_s 1 md_s md_s.xml "0000  02 00 00 00 61 00 00 00  03 00 00 00 62 62 00 00")
# Control: a sequence of typedef'd arrays has always had a DHEADER for the
# sequence (66 bytes) and one for each array of strings (15 bytes, ...)
typedef_arrays_dump(seq_s 2 seq_s seq_s.xml "0000  42 00 00 00 03 00 00 00  0f 00 00 00 02 00 00 00")
typedef_arrays_dump(seq_s 1 seq_s seq_s.xml "0000  03 00 00 00 02 00 00 00  61 00 00 00 03 00 00 00")
# A union case: discriminator 2, then the array as a member
typedef_arrays_dump(uni_t 2 uni_t uni_t.xml "0000  02 00 00 00 3e 00 00 00  0f 00 00 00 02 00 00 00")
typedef_arrays_dump(uni_t 1 uni_t uni_t.xml "0000  02 00 00 00 02 00 00 00  61 00 00 00 03 00 00 00")
# A key: the serialized key is the array, with the same DHEADERs, and
# ends after the array, where the sample continues with v
typedef_arrays_dump(key_s 2 key_s key_s.xml "0040  66 00 00 00                                       |f...|")
typedef_arrays_dump(key_s_data 2 key_s key_s.xml "0040  66 00 00 00 07 00 00 00")
typedef_arrays_dump(key_s 1 key_s key_s.xml "0030  66 00 00 00                                       |f...|")

# Data written by RTI Connext DDS 7.7.0 for the same types, encapsulation
# header included, decodes to the values written. The same values in the
# encoding of Cyclone DDS 11.1 and earlier, without the DHEADER, is
# refused.
xmltype_expect_output(typedef_arrays_connext_aoa_i "{\"x1\":[[1,2],[3,4],[5,6]]}"
  types.xml TypedefArrays::aoa_i connext_aoa_i.bin)
xmltype_expect_output(typedef_arrays_connext_aoa_s "{\"x1\":[[\"a\",\"bb\"],[\"ccc\",\"dddd\"],[\"e\",\"f\"]]}"
  types.xml TypedefArrays::aoa_s connext_aoa_s.bin)
xmltype_expect_failure(typedef_arrays_flat_aoa_i "failed to convert CDR to serdata"
  types.xml TypedefArrays::aoa_i flat_aoa_i.bin)

# With -L, xmltype builds its topic descriptors with
# DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS, which flattens these
# arrays into one array as Cyclone DDS 11.1 and earlier do: in XCDR2, the
# array of ints has no DHEADER and the array of strings one for all six
# strings. XCDR1 is the same with and without it.
foreach(t aoa_i aoa_s)
  xmltype_case(typedef_arrays_legacy_${t} -L -e ${t}.xml types.xml TypedefArrays::${t} ${t}.xml)
endforeach()
xmltype_expect_output(typedef_arrays_legacy_aoa_i
  "0000  01 00 00 00 02 00 00 00  03 00 00 00 04 00 00 00"
  -L -C types.xml TypedefArrays::aoa_i aoa_i.xml)
xmltype_expect_output(typedef_arrays_legacy_aoa_s
  "0000  32 00 00 00 02 00 00 00  61 00 00 00 03 00 00 00"
  -L -C types.xml TypedefArrays::aoa_s aoa_s.xml)

# With -L it is the other way round: the data of Cyclone DDS 11.1 decodes
# to the values written, that of Connext with strings is refused, and that
# of Connext with ints is not refused, but gives the DHEADER as the first
# value, which shows why the encodings do not interoperate
xmltype_expect_output(typedef_arrays_legacy_flat_aoa_i "{\"x1\":[[1,2],[3,4],[5,6]]}"
  -L types.xml TypedefArrays::aoa_i flat_aoa_i.bin)
xmltype_expect_failure(typedef_arrays_legacy_connext_aoa_s "failed to convert CDR to serdata"
  -L types.xml TypedefArrays::aoa_s connext_aoa_s.bin)
xmltype_expect_output(typedef_arrays_legacy_connext_aoa_i "{\"x1\":[[24,1],[2,3],[4,5]]}"
  -L types.xml TypedefArrays::aoa_i connext_aoa_i.bin)
