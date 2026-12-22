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

# XTypes 1.3 Table 17 requires strong assignability of collection elements.
# The same guard follows all three shapes. The nested sample has three rows
# of lengths 2, 0 and 1, all within the smaller bound used below.
set(types element.xml topics.xml)
set(final -E XMLTYPE_EXTENSIBILITY=final)
set(mutable -E XMLTYPE_EXTENSIBILITY=mutable)

xmltype_case(collection_seq_final_control ${final} -e flat.xml ${types} Collections::SeqBase flat.xml)
xmltype_case(collection_seq_final_added ${final} -q type-consistency ${types} Collections::SeqAdded/Collections::SeqBase)
xmltype_case(collection_seq_mutable_added ${mutable} -e flat.xml ${types} Collections::SeqAdded/Collections::SeqBase flat-added.xml)

xmltype_case(collection_nested_mutable_control ${mutable} -e nested.xml ${types} Collections::NestedBase nested.xml)
xmltype_case(collection_nested_mutable_added ${mutable} -e nested.xml ${types} Collections::NestedAdded/Collections::NestedBase nested-added.xml)
xmltype_case(collection_nested_mutable_default ${mutable} -e nested-defaulted.xml ${types} Collections::NestedBase/Collections::NestedAdded nested.xml)
xmltype_case(collection_array_mutable_added ${mutable} -e flat.xml ${types} Collections::ArrayAdded/Collections::ArrayBase flat-added.xml)

# Rename only the element field with ID 0. Check the original and the
# renamed value files as the respective endpoint types.
set(renamed Collections::NestedBase/Collections::NestedRenamed)
xmltype_case(collection_nested_names_checked ${mutable} -q type-consistency ${types} rename.xml ${renamed})
xmltype_case(collection_nested_names_ignored TCE 11101 ${mutable} -e nested-renamed.xml ${types} rename.xml ${renamed} nested.xml)
# Final elements must be strongly assignable. Their minimal identifiers
# differ in the member names, which only the relaxed interpretation (the
# default) can ignore, and only if the reader ignores member names.
xmltype_case(collection_nested_final_names_checked ${final} -q type-consistency ${types} rename.xml ${renamed})
xmltype_case(collection_nested_final_names_ignored TCE 11101 ${final} -e nested-renamed.xml ${types} rename.xml ${renamed} nested.xml)
xmltype_case(collection_nested_final_names_ignored_strict STRICT TCE 11101 ${final} -q type-consistency ${types} rename.xml ${renamed})

# Change only the inner sequence bound (4 and 2). A sequence of mutable
# elements is delimited, whereas a sequence of final structs is not. Thus
# ignoring the bounds still does not make the latter rows strongly assignable.
set(narrow Collections::NestedBase/Collections::NestedShort)
set(widen Collections::NestedShort/Collections::NestedBase)
xmltype_case(collection_nested_bounds_ignored ${mutable} -e nested.xml ${types} ${narrow} nested.xml)
xmltype_case(collection_nested_bounds_checked_narrow TCE 01001 ${mutable} -q type-consistency ${types} ${narrow})
xmltype_case(collection_nested_bounds_checked_widen TCE 01001 ${mutable} -e nested.xml ${types} ${widen} nested.xml)
xmltype_case(collection_nested_final_bounds_ignored ${final} -q type-consistency ${types} ${narrow})

# A sequence of primitives is also delimited. Changing just the bound on that
# inner sequence therefore permits strong assignment when bounds are ignored.
set(primitive Collections::NestedPrimitive/Collections::NestedPrimitiveShort)
xmltype_case(collection_nested_primitive_bounds_ignored -e nested-primitive.xml primitive.xml ${primitive} nested-primitive.xml)
xmltype_case(collection_nested_primitive_bounds_checked TCE 01001 -q type-consistency primitive.xml ${primitive})

# Appendable elements are delimited only in XCDR2. XCDR1 has nothing that
# marks the end of an appendable element of a collection, so it cannot
# encode these types, and topic creation must refuse it, also for the
# identical-type control.
function(collection_appendable name type expected input)
  set(ext_arg -E XMLTYPE_EXTENSIBILITY=appendable)
  set(args -e ${expected} ${types} ${type} ${input})
  xmltype_case(collection_${name} XCDR 2 ${ext_arg} ${args})
  if(type MATCHES "/")
    set(args -q type-consistency ${types} ${type})
  endif()
  xmltype_expect_unavailable(collection_${name} 1 ${ext_arg} ${args})
endfunction()

collection_appendable(seq_appendable_added Collections::SeqAdded/Collections::SeqBase flat.xml flat-added.xml)
collection_appendable(nested_appendable_added Collections::NestedAdded/Collections::NestedBase nested.xml nested-added.xml)
collection_appendable(array_appendable_control Collections::ArrayBase flat.xml flat.xml)
collection_appendable(array_appendable_added Collections::ArrayAdded/Collections::ArrayBase flat.xml flat-added.xml)

# Maps are not supported. The map attributes of a member or typedef are
# refused, rather than ignored, which would give a member of the value type.
foreach(form key-length key length nonbasic-key typedef)
  string(REPLACE "-" "_" name ${form})
  xmltype_expect_failure(collection_map_${name} "maps are not supported"
    map-${form}.xml CollectionsMap::S)
endforeach()
