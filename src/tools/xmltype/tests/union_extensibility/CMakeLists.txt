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

set(narrow UnionExt::WriterSlot/UnionExt::ReaderSlot)
set(reverse UnionExt::ReaderSlot/UnionExt::WriterSlot)
set(wider UnionExt::WriterSlot/UnionExt::WiderSlot)

# A final union requires identical label sets. The default flag is part of
# that set, and so is every label of a member: a final reader cannot skip a
# case it does not know, nor construct one the writer did not send.
foreach(key true false)
  foreach(extra 3 default)
    xmltype_case(union_extensibility_final_reader_${extra}_key_${key}
      -E UNION_EXT=final RD_EXTRA=${extra} KEY=${key} -q type-consistency types.xml ${narrow})
    xmltype_case(union_extensibility_final_writer_${extra}_key_${key}
      -E UNION_EXT=final RD_EXTRA=${extra} KEY=${key} -q type-consistency types.xml ${reverse})
  endforeach()
endforeach()

# Writer value 3 selects no writer case but selects a reader case, through
# a reader-only label or the reader default. The reader constructs that
# case with its default value. Appendable unions need XCDR2.
foreach(ext appendable mutable)
  if(ext STREQUAL "appendable")
    set(xcdr XCDR 2)
  else()
    set(xcdr)
  endif()
  foreach(key true false)
    foreach(extra 3 default)
      xmltype_case(union_extensibility_${ext}_reader_case_${extra}_key_${key} ${xcdr}
        -E UNION_EXT=${ext} RD_EXTRA=${extra} KEY=${key} -e defaulted-case.xml types.xml ${wider} no-case.xml)
    endforeach()
  endforeach()
endforeach()
