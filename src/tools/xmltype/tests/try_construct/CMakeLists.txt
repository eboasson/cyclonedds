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

# Every setting in types.xml is a variable, so that each test can set one of
# them to TRIM. xmltype only expands variables when given -E, hence the
# defaults. Appendable unions need XCDR2.
set(defaults -E DISC_TC=discard)

# A discriminator can be DISCARD or USE_DEFAULT, but it has no length that
# TRIM could cut.
foreach(tc discard use_default)
  xmltype_case(try_construct_discriminator_${tc} XCDR 2
    -E DISC_TC=${tc} -e choice.xml types.xml TryConstruct::Holder choice.xml)
endforeach()
xmltype_expect_failure(try_construct_discriminator_trim
  "failed to set try_construct attribute for union discriminator: Bad Parameter"
  -E DISC_TC=trim -e choice.xml types.xml TryConstruct::Holder choice.xml)

# Nor do integers, enums and bitmasks, as members, union cases or sequence
# elements. A reader keeps the known bits of a bitmask anyway.
foreach(var INT_TC ENUM_TC BITMASK_TC CASE_TC)
  string(TOLOWER "${var}" name)
  xmltype_expect_failure(try_construct_${name}_trim
    "set_try_construct failed: Bad Parameter"
    ${defaults} -E ${var}=trim -e choice.xml types.xml TryConstruct::Holder choice.xml)
endforeach()
xmltype_expect_failure(try_construct_element_tc_trim
  "set_try_construct failed for sequence element: Bad Parameter"
  ${defaults} -E ELEMENT_TC=trim -e choice.xml types.xml TryConstruct::Holder choice.xml)

# TRIM on an array of bounded strings trims each element.
xmltype_case(try_construct_string_array_trim
  ${defaults} -e trimmed.xml types.xml TryConstruct::Wide/TryConstruct::Narrow long.xml)

# An unknown setting fails to load as well.
xmltype_expect_failure(try_construct_element_tc_unknown
  "unknown try_construct bogus"
  unknown.xml TryConstruct::Unknown)

# The try-construct setting of an array member applies to the array as a
# whole, arrayElementTryConstruct to each element. TRIM on the elements trims
# them, like TRIM on the member.
set(arrays arrays.xml ArrayTryConstruct::Wide/ArrayTryConstruct::Narrow long.xml)
xmltype_case(try_construct_array_member_use_default
  -E MEMBER_TC=use_default -e array_default.xml ${arrays})
xmltype_case(try_construct_array_element_use_default
  -E ELEMENT_TC=use_default -e element_default.xml ${arrays})
xmltype_case(try_construct_array_element_trim
  -E ELEMENT_TC=trim -e trimmed.xml ${arrays})
xmltype_case(try_construct_array_member_trim
  -E MEMBER_TC=trim -e trimmed.xml ${arrays})
xmltype_case(try_construct_array_both_use_default
  -E MEMBER_TC=use_default -E ELEMENT_TC=use_default -e element_default.xml ${arrays})
xmltype_case(try_construct_array_member_use_default_element_trim
  -E MEMBER_TC=use_default -E ELEMENT_TC=trim -e trimmed.xml ${arrays})

# The element setting is in the type information
xmltype_expect_output(try_construct_array_element_flags
  "elementflags={USE_DEFAULT}"
  -E ELEMENT_TC=use_default arrays.xml ArrayTryConstruct::Narrow trimmed.xml)

# TRIM on an array of integers fails to load, as it does for a sequence.
xmltype_expect_failure(try_construct_array_element_tc_trim
  "set_try_construct failed for array element: Bad Parameter"
  -E INT_ELEMENT_TC=trim arrays.xml ArrayTryConstruct::Ints)

# A type that the C binding cannot encode in any data representation makes
# checking mode report the representation as unavailable.
foreach(x 1 2)
  xmltype_expect_unavailable(try_construct_unencodable ${x}
    -e unencodable_sample.xml unencodable.xml Unencodable::Holder unencodable_sample.xml)
endforeach()
