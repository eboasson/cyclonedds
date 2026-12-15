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

set(stable_ids -E ZONE_ID=5 EPOCH_ID=32)

# Table 19 checks mutable members by ID across the entire inheritance chain.
function(inheritance_direction name writer reader)
  set(pair Inheritance::${writer}/Inheritance::${reader})
  xmltype_case(inheritance_${name}_stable_ids ${stable_ids} -e sample.xml types.xml ${pair} sample.xml)

  # Ignore names only for renumbering. This isolates an unmatched inherited
  # key from a same-name/different-ID conflict. Renumbering the non-key epoch
  # instead leaves the reader's epoch at its default and preserves both keys.
  xmltype_case(inheritance_${name}_key_id TCE 11101 -E ZONE_ID=6 EPOCH_ID=32
    -q type-consistency types.xml ${pair})
  xmltype_case(inheritance_${name}_nonkey_id TCE 11101 -E ZONE_ID=5 EPOCH_ID=34
    -e default-epoch.xml types.xml ${pair} sample.xml)
endfunction()

inheritance_direction(reordered_reader Derived Reordered)
inheritance_direction(reordered_writer Reordered Derived)

xmltype_case(inheritance_base_to_derived ${stable_ids}
  -e default-derived.xml types.xml Inheritance::Base/Inheritance::Reordered base.xml)
xmltype_case(inheritance_derived_to_base ${stable_ids}
  -e base.xml types.xml Inheritance::Reordered/Inheritance::Base sample.xml)

# An empty mutable base contributes nothing but the end of its member list.
xmltype_case(inheritance_empty_mutable_base ${stable_ids}
  -e onempty.xml types.xml Inheritance::OnEmpty/Inheritance::OnEmpty onempty.xml)

# A key member of a derived struct over a keyless base: changing a member
# of the base leaves the instance unchanged, as it would in the struct with
# the members of the base inlined, even where the base is a key elsewhere
# in the topic type (BaseFirst, BaseLast, Self and Sibling).
function(inheritance_derived_keys ext)
  set(dk -I -E XMLTYPE_EXTENSIBILITY=${ext} derived-keys.xml)
  # XCDR1 cannot represent a key that contains an appendable struct
  if(ext STREQUAL "appendable")
    list(APPEND dk XCDR 2)
  endif()
  xmltype_case(inheritance_derived_keys_${ext}_member ${dk} DerivedKeys::Member
    A dk-member.xml A dk-member-base.xml B dk-member-key.xml A dk-member.xml)
  xmltype_case(inheritance_derived_keys_${ext}_sequence ${dk} DerivedKeys::Sequence
    A dk-sequence.xml A dk-sequence-base.xml B dk-sequence-key.xml A dk-sequence.xml)
  if(ARGC GREATER 1)
    return()
  endif()
  xmltype_case(inheritance_derived_keys_${ext}_base_first ${dk} DerivedKeys::BaseFirst
    A dk-base-first.xml A dk-base-first-base.xml B dk-base-first-x.xml C dk-base-first-key.xml A dk-base-first.xml)
  xmltype_case(inheritance_derived_keys_${ext}_base_last ${dk} DerivedKeys::BaseLast
    A dk-base-last.xml A dk-base-last-base.xml B dk-base-last-x.xml C dk-base-last-key.xml A dk-base-last.xml)
  xmltype_case(inheritance_derived_keys_${ext}_self ${dk} DerivedKeys::Self
    A dk-self.xml A dk-self-base.xml B dk-self-x.xml A dk-self.xml)
  xmltype_case(inheritance_derived_keys_${ext}_sibling ${dk} DerivedKeys::Sibling
    A dk-sibling.xml A dk-sibling-base.xml B dk-sibling-y.xml C dk-sibling-key.xml A dk-sibling.xml)
endfunction()

inheritance_derived_keys(final)
inheritance_derived_keys(appendable)
# In a mutable struct, a base that is also a key elsewhere needs a flag in
# the descriptor that keeps it out of the key of the derived struct
inheritance_derived_keys(mutable NO_SHARED_BASE)
