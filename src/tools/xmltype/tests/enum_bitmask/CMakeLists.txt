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

# A bitmask can also be written as "bitset", an RTI extension in Connext's
# XML type schema with the same flag children; the XTypes XML representation
# has no bitset element. It gives the same type, so the two match and the
# value arrives unchanged. A bitset with bitfields, an IDL bitset, is refused.
xmltype_case(bitset_alias_set_mask
  -e bitset-sample.xml bitset.xml EnumBitmaskSet::S/EnumBitmaskMask::S bitset-sample.xml)
xmltype_case(bitset_alias_mask_set
  -e bitset-sample.xml bitset.xml EnumBitmaskMask::S/EnumBitmaskSet::S bitset-sample.xml)
xmltype_expect_failure(bitset_bitfields "bitsets are not supported"
  bitfield.xml EnumBitmaskBitfield::S)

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

# Enumerators are listed by value in the type, whatever their order in XML
# (XTypes 1.3 7.3.4.5). Final enums with the same literals in another order
# therefore match, and appendable enums with another name for value 0 do not.
foreach(pair SRev/EnumBitmask::SFwd SFwd/EnumBitmask::SRev)
  string(REPLACE "/EnumBitmask::" "_" name ${pair})
  foreach(lit a b)
    xmltype_case(enum_order_${name}_${lit}
      -e order-${lit}.xml order.xml EnumBitmask::${pair} order-${lit}.xml)
  endforeach()
endforeach()
xmltype_case(enum_order_appendable_reader
  -q type-consistency order.xml EnumBitmask::SRevApp/EnumBitmask::SFwdApp)
xmltype_case(enum_order_appendable_writer
  -q type-consistency order.xml EnumBitmask::SFwdApp/EnumBitmask::SRevApp)

# Literals with the same name have the same value, also in appendable enums
# (XTypes 1.3 Table 18). Changing the value of B prevents matching in both
# directions; adding C does not.
xmltype_case(enum_value_changed_reader
  -q type-consistency value.xml EnumBitmask::SValAB2/EnumBitmask::SValAB)
xmltype_case(enum_value_changed_writer
  -q type-consistency value.xml EnumBitmask::SValAB/EnumBitmask::SValAB2)
xmltype_case(enum_value_added
  -e order-b.xml value.xml EnumBitmask::SValAB/EnumBitmask::SValABC order-b.xml)
