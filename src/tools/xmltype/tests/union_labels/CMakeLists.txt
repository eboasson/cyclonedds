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

# Final unions match if they map the same values to members: the explicit
# labels of the non-default members and whether there is a default member
# must agree. Other unions need a label that selects a non-default member
# in both. An explicit label of a default member counts for neither, as the
# value selects the same member without it. The unions are members of a
# mutable struct, where ordinary assignability applies; nested in a final
# struct, they would need equal type identifiers.
#
# Run them with ctest --test-dir build -R '^xmltype_union_(labels|rules)_'.
set(final -E DEFAULT_ONLY_EXT=final)

# Splitting a case changes the member that label 2 selects, which only
# ignore_member_names allows.
xmltype_case(union_labels_split_final TCE 11101 ${final}
  -e split-a.xml labels.xml UnionLabels::SplitWS/UnionLabels::SplitRS split-b.xml)
xmltype_case(union_labels_split_final_reverse TCE 11101 ${final}
  -e split-b.xml labels.xml UnionLabels::SplitRS/UnionLabels::SplitWS split-a.xml)

foreach(dir RedundantWS/UnionLabels::RedundantRS RedundantRS/UnionLabels::RedundantWS)
  string(REGEX REPLACE "/.*" "" name "${dir}")
  string(TOLOWER "${name}" name)
  xmltype_case(union_labels_default_redundant_final_${name}_1 ${final}
    -e redundant-1.xml labels.xml UnionLabels::${dir} redundant-1.xml)
  xmltype_case(union_labels_default_redundant_final_${name}_2 ${final}
    -e redundant-2.xml labels.xml UnionLabels::${dir} redundant-2.xml)
endforeach()

# A final union with only a default member has no labels at all. The
# helper ignores string bounds.
xmltype_case(union_labels_default_only_final ${final}
  -e default-only.xml labels.xml UnionLabels::DefaultOnlyWS/UnionLabels::DefaultOnlyRS default-only.xml)
foreach(ext appendable mutable)
  xmltype_case(union_labels_default_only_${ext} -E DEFAULT_ONLY_EXT=${ext}
    -q type-consistency labels.xml UnionLabels::DefaultOnlyWS/UnionLabels::DefaultOnlyRS)
endforeach()

# Label 7 is shared, but on the default member of both unions or of one.
xmltype_case(union_labels_default_only_overlap ${final}
  -q type-consistency labels.xml UnionLabels::BothDefaultWS/UnionLabels::BothDefaultRS)
xmltype_case(union_labels_default_one_sided_overlap ${final}
  -q type-consistency labels.xml UnionLabels::OneSidedWS/UnionLabels::OneSidedRS)
xmltype_case(union_labels_default_one_sided_overlap_reverse ${final}
  -q type-consistency labels.xml UnionLabels::OneSidedRS/UnionLabels::OneSidedWS)
# With label 8, the unions have a label in common.
xmltype_case(union_labels_default_one_sided_shared ${final}
  -e one-sided-8.xml labels.xml UnionLabels::OneSidedW8S/UnionLabels::OneSidedRS one-sided-8.xml)
# The same split without ignore_member_names: label 2 selects a and b,
# which the XTypes 1.4 Beta 1 rules refuse. The 1.3 rules only compare the
# names and ids of the members, which agree.
xmltype_case(union_labels_split_final_names_1_4 XTYPES_1_4_BETA1 ${final}
  -q type-consistency labels.xml UnionLabels::SplitWS/UnionLabels::SplitRS)
xmltype_case(union_labels_split_final_names ${final}
  -e split-a.xml labels.xml UnionLabels::SplitWS/UnionLabels::SplitRS split-b.xml)

# The XTypes 1.4 Beta 1 rules for the members of unions, selected with
# XTYPES_1_4_BETA1. In final and appendable unions, members with the same
# name may have different ids if both ids equal the member index, as
# automatic ids do. A label must select members with the same name and,
# unless one of them equals its index, the same id. Members with the same
# id that is not the index must be assignable. The XTypes 1.3 rules, the
# default, require members with the same name to have the same id and vice
# versa, and nothing else.
foreach(ext final appendable)
  foreach(dir ReorderBS/UnionRules::ReorderAS ReorderAS/UnionRules::ReorderBS)
    string(REGEX REPLACE "/.*" "" name "${dir}")
    string(TOLOWER "${name}" name)
    foreach(c x y)
      xmltype_case(union_rules_reorder_${ext}_${name}_${c} XTYPES_1_4_BETA1 -E RULES_EXT=${ext}
        -e case-${c}.xml rules.xml UnionRules::${dir} case-${c}.xml)
    endforeach()
    xmltype_case(union_rules_reorder_${ext}_${name}_1_3 -E RULES_EXT=${ext}
      -q type-consistency rules.xml UnionRules::${dir})
  endforeach()
endforeach()
xmltype_case(union_rules_reorder_mutable XTYPES_1_4_BETA1 -E RULES_EXT=mutable
  -q type-consistency rules.xml UnionRules::ReorderBS/UnionRules::ReorderAS)
xmltype_case(union_rules_reorder_mutable_1_3 -E RULES_EXT=mutable
  -q type-consistency rules.xml UnionRules::ReorderBS/UnionRules::ReorderAS)

# The unions of the following cases are appendable whatever RULES_EXT
# says, but rules.xml needs it for its other unions.
set(any_ext -E RULES_EXT=final)
foreach(dir InsertBS/UnionRules::InsertAS InsertAS/UnionRules::InsertBS)
  string(REGEX REPLACE "/.*" "" name "${dir}")
  string(TOLOWER "${name}" name)
  foreach(c x y)
    xmltype_case(union_rules_insert_case_${name}_${c} XTYPES_1_4_BETA1 ${any_ext}
      -e case-${c}.xml rules.xml UnionRules::${dir} case-${c}.xml)
  endforeach()
  xmltype_case(union_rules_insert_case_${name}_1_3 ${any_ext}
    -q type-consistency rules.xml UnionRules::${dir})
endforeach()

# z of the writer and y of the reader share id 20 but not their label;
# only label 1 is shared. The helper ignores string bounds. The 1.3 rules
# refuse members with the same id and different names.
xmltype_case(union_rules_reuse_id XTYPES_1_4_BETA1 ${any_ext}
  -e case-x.xml rules.xml UnionRules::ReuseBS/UnionRules::ReuseAS case-x.xml)
xmltype_case(union_rules_reuse_id_incompatible XTYPES_1_4_BETA1 ${any_ext}
  -q type-consistency rules.xml UnionRules::ReuseCS/UnionRules::ReuseAS)
xmltype_case(union_rules_reuse_id_1_3 ${any_ext}
  -q type-consistency rules.xml UnionRules::ReuseBS/UnionRules::ReuseAS)

# A case renamed with a new id under the same label, and labels swapped
# between cases: the 1.3 rules accept them, and the reader reads the value
# as the member that the label selects in its own type, also in a mutable
# union, where the member id in the data plays no part.
foreach(ext appendable mutable)
  xmltype_case(union_rules_renamed_case_${ext} XTYPES_1_4_BETA1 -E RULES_EXT=${ext}
    -q type-consistency rules.xml UnionRules::RenamedBS/UnionRules::RenamedAS)
  xmltype_case(union_rules_swapped_labels_${ext} XTYPES_1_4_BETA1 -E RULES_EXT=${ext}
    -q type-consistency rules.xml UnionRules::SwappedBS/UnionRules::SwappedAS)
  xmltype_case(union_rules_renamed_case_${ext}_1_3 -E RULES_EXT=${ext}
    -e case-y.xml rules.xml UnionRules::RenamedBS/UnionRules::RenamedAS renamed-weight.xml)
  xmltype_case(union_rules_swapped_labels_${ext}_1_3 -E RULES_EXT=${ext}
    -e swapped-y.xml rules.xml UnionRules::SwappedBS/UnionRules::SwappedAS swapped-x.xml)
endforeach()

# A reader whose discriminator discards the values it cannot hold drops the
# samples with C, so it does not matter that its default member could not
# hold c. A reader whose enum has C would select d for it.
foreach(ext appendable mutable)
  xmltype_case(union_labels_discard_unrepresentable_${ext} -E TC_EXT=${ext}
    -d discard-c.xml -e discard-a.xml try-construct.xml UnionTC::DiscardWS/UnionTC::DiscardRS discard-a.xml)
  xmltype_case(union_labels_discard_representable_${ext} -E TC_EXT=${ext} DISC_KIND=Kind3
    -q type-consistency try-construct.xml UnionTC::DiscardWS/UnionTC::DiscardRS)
endforeach()

# A reader whose discriminator has USE_DEFAULT replaces C by A. If the
# writer has no case for C, the reader's case for A gets its default value;
# if the reader has no case for A, the writer's case for C is dropped.
# Appendable and mutable unions are delimited, so the reader handles both.
# In XCDR1, an appendable union has no DHEADER, but as a member of a mutable
# struct, the length of the member bounds it. A final union needs the same
# labels and default.
xmltype_case(union_labels_use_default_defaulted_final -E TC_EXT=final
  -q type-consistency try-construct.xml UnionTC::DefaultedWS/UnionTC::DefaultedRS)
xmltype_case(union_labels_use_default_truncated_final -E TC_EXT=final
  -q type-consistency try-construct.xml UnionTC::TruncatedWS/UnionTC::TruncatedRS)
foreach(ext appendable mutable)
  xmltype_case(union_labels_use_default_defaulted_${ext} -E TC_EXT=${ext}
    -e defaulted-a.xml try-construct.xml UnionTC::DefaultedWS/UnionTC::DefaultedRS defaulted-c.xml)
  xmltype_case(union_labels_use_default_truncated_${ext} -E TC_EXT=${ext}
    -e truncated-a.xml try-construct.xml UnionTC::TruncatedWS/UnionTC::TruncatedRS truncated-c.xml)
endforeach()

# A mutable union bounds itself, so it needs no bound from its position: as
# a member of a final or appendable struct followed by the guard, and as a
# sequence element followed by another one.
foreach(sext final appendable)
  xmltype_case(union_labels_use_default_defaulted_mutable_in_${sext} -E TC_EXT=mutable TC_SEXT=${sext}
    -e defaulted-a.xml try-construct.xml UnionTC::DefaultedWS/UnionTC::DefaultedRS defaulted-c.xml)
  xmltype_case(union_labels_use_default_truncated_mutable_in_${sext} -E TC_EXT=mutable TC_SEXT=${sext}
    -e truncated-a.xml try-construct.xml UnionTC::TruncatedWS/UnionTC::TruncatedRS truncated-c.xml)
endforeach()
xmltype_case(union_labels_use_default_defaulted_mutable_in_sequence -E TC_EXT=mutable
  -e defaulted-qa.xml try-construct.xml UnionTC::DefaultedWQ/UnionTC::DefaultedRQ defaulted-qc.xml)
xmltype_case(union_labels_use_default_truncated_mutable_in_sequence -E TC_EXT=mutable
  -e truncated-qa.xml try-construct.xml UnionTC::TruncatedWQ/UnionTC::TruncatedRQ truncated-qc.xml)

# The labels of a uint32 discriminator are bit patterns in the type object,
# so 0x80000000 is valid. A label outside the range of the discriminator
# fails to load rather than wrapping around.
xmltype_case(union_labels_uint32_high -E DISC_TYPE=uint32
  -e high.xml unsigned.xml UnionUnsigned::HighS high.xml)
foreach(bad int32:0x80000000 uint32:0x100000000 uint8:-1 uint64:0x80000000)
  string(REPLACE ":" ";" bad "${bad}")
  list(GET bad 0 type)
  list(GET bad 1 label)
  xmltype_expect_failure(union_labels_out_of_range_${type}
    "caseDiscriminator value ${label} outside the range of the discriminator"
    -E DISC_TYPE=${type} HIGH_LABEL=${label} unsigned.xml UnionUnsigned::HighS)
endforeach()
# The range is that of the type at the end of a chain of typedefs.
xmltype_case(union_labels_uint32_high_typedef -E DISC_TYPEDEF=U32
  -e high.xml unsigned.xml UnionUnsigned::HighTS high.xml)
foreach(bad U8b:-1 U8b:256 U32:-1)
  string(REPLACE ":" ";" bad "${bad}")
  list(GET bad 0 type)
  list(GET bad 1 label)
  xmltype_expect_failure(union_labels_out_of_range_typedef_${type}_${label}
    "caseDiscriminator value ${label} outside the range of the discriminator"
    -E DISC_TYPEDEF=${type} HIGH_LABEL=${label} unsigned.xml UnionUnsigned::HighTS)
endforeach()

# Discriminators of char16, int8, uint8 and int64, directly and through
# typedefs, with labels at the limits of their range. The labels of an
# int64 are int32 values, so -7 is negative and not 2^32 - 7.
foreach(s low high negative)
  xmltype_case(union_labels_kinds_${s} -E BAD_TYPE=int8
    -e kinds-${s}.xml kinds.xml UnionKinds::S kinds-${s}.xml)
endforeach()
foreach(bad char16:0x10000 char16:-1 int8:128 int8:-129 uint8:256 int64:2147483648 int64:-2147483649)
  string(REPLACE ":" ";" bad "${bad}")
  list(GET bad 0 type)
  list(GET bad 1 label)
  xmltype_expect_failure(union_labels_kinds_out_of_range_${type}_${label}
    "caseDiscriminator value ${label} outside the range of the discriminator"
    -E BAD_TYPE=${type} BAD_LABEL=${label} kinds.xml UnionKinds::BadS)
endforeach()
