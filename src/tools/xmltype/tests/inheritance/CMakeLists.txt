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
