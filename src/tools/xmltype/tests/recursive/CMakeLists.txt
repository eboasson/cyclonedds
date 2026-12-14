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

set(old RecursiveV1::Envelope)
set(new RecursiveV2::Envelope)
set(graphs v1.xml v2.xml)
set(evolved -E COST_TYPE=uint32)
set(extras E1=0x100000001 E2=0x200000002 E3=0x300000003)

# Each root has two edges. The first child's edge leads to a grandchild,
# and the second child is a leaf. Four node guards and three edge guards
# follow the recursive fields, with a final guard in the keyed envelope.
xmltype_case(recursive_base -e base.xml v1.xml ${old} base.xml)
xmltype_case(recursive_added ${evolved} ${extras} -e added.xml v2.xml ${new} added.xml)

# A V2 reader initializes every added field to zero. A V1 reader skips the
# three distinct 64-bit values and retains the guards that follow them.
xmltype_case(recursive_default ${evolved} E1=0 E2=0 E3=0 -e added.xml ${graphs} ${old}/${new} base.xml)
xmltype_case(recursive_skip ${evolved} ${extras} -e base.xml ${graphs} ${new}/${old} added.xml)
# Changing only the grandchild edge in the expectation must be detected.
xmltype_expect_failure(recursive_nested_value "sample differs"
  ${evolved} E1=0 E2=1 E3=0 -e added.xml ${graphs} ${old}/${new} base.xml)

# cost follows the edge back to Node. Revisiting the Node comparison must
# leave the remaining Edge members to be checked in either direction.
xmltype_case(recursive_incompatible_reader -E COST_TYPE=string -q type-consistency ${graphs} ${old}/${new})
xmltype_case(recursive_incompatible_writer -E COST_TYPE=string -q type-consistency ${graphs} ${new}/${old})

# Prune the tree, change just its envelope key, then restore both trees.
xmltype_case(recursive_instance_identity -I v1.xml ${old}
  A base.xml A pruned.xml B rekeyed.xml A base.xml B rekeyed.xml)

# The envelope holds a sequence of the same type as a tree's children,
# which the type library shares between the envelope and the tree. XCDR1
# cannot encode an appendable tree in the mutable envelope.
foreach(ext final appendable mutable)
  if(ext STREQUAL "appendable")
    set(xcdr XCDR 2)
  else()
    set(xcdr)
  endif()
  xmltype_case(recursive_shared_sequence_${ext} ${xcdr} -E TREE_EXTENSIBILITY=${ext}
    -e forest-sample.xml forest.xml Forest::Envelope forest-sample.xml)
  # The same with that sequence inside a sequence or an array.
  foreach(outer Seq Array)
    string(TOLOWER ${outer} lower)
    xmltype_case(recursive_shared_nested_${lower}_${ext} ${xcdr} -E TREE_EXTENSIBILITY=${ext}
      -e forest-nested-${lower}-sample.xml forest-nested.xml
      ForestNested::${outer}Envelope forest-nested-${lower}-sample.xml)
  endforeach()
endforeach()
