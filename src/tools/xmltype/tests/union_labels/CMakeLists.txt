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
# Run them with ctest --test-dir build -R '^xmltype_union_labels_'.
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
