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

# The XML mapping allows a bitmask without flags. Zero is its only valid value.
xmltype_case(bitmask_empty -e empty-sample.xml empty.xml EnumBitmask::Empty empty-sample.xml)

# A reader keeps the bits of a bitmask that both types name, and drops the
# others, whatever its try-construct setting (XTypes 1.3 Table 18). A bitmask
# writer with a flag that the reader lacks and a uint8 writer give the same.
foreach(tc discard use_default)
  xmltype_case(bitmask_unknown_bit_${tc}
    -E TC=${tc} -e f1g7.xml bitmask.xml EnumBitmask::BmW/EnumBitmask::BmR bm5.xml)
  xmltype_case(bitmask_unknown_bit_uint_${tc}
    -E TC=${tc} -e f1g7.xml bitmask.xml EnumBitmask::BmU/EnumBitmask::BmR bm5.xml)
endforeach()

# In a key, dropping bits could merge instances, so type matching refuses the
# pair instead.
xmltype_case(bitmask_key_extra_flag
  -E TC=discard -q type-consistency bitmask.xml EnumBitmask::BmKW/EnumBitmask::BmKR)
