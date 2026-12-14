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

# All cases set prevent_type_widening (TCE 11011), with which the reader is
# the wider type.

# An appendable reader with an optional member that the writer lacks matches,
# and the reader receives the samples with that member absent. The writer
# leaves it out of the tail, which is not widening: an absent optional member
# has no value that the reader would have to invent. Also when the
# appendable type is nested in a mutable one.
xmltype_case(widening_optional_tail TCE 11011
  -e a.xml types.xml Widening::AppA/Widening::AppAOpt a.xml)
xmltype_case(widening_nested_optional_tail TCE 11011
  -e o.xml types.xml Widening::OutW/Widening::OutR o.xml)

# A writer member that is optional while the reader's is not is widening:
# the writer may leave it out, and the reader would give it its default
# value. The other way around, the reader receives every value.
xmltype_case(widening_optional_writer_member TCE 11011
  -q type-consistency types.xml Widening::MW/Widening::MR)
xmltype_case(widening_optional_reader_member TCE 11011
  -e ab.xml types.xml Widening::MR/Widening::MW ab.xml)

# Unions: a discriminator value that the writer may send, but that selects
# no writer case, must not select a reader case, which the reader would
# construct with its default value. That needs a writer without a default
# member. A writer case that the reader lacks is truncated, which is fine.
# Appendable unions cannot be used with XCDR1.
foreach(pair SX/SN SL/SN SD/SN)
  string(REPLACE "/" "_" name ${pair})
  string(REPLACE "/" "/Widening::" pair "Widening::${pair}")
  string(TOLOWER ${name} name)
  xmltype_case(widening_union_${name} TCE 11011 XCDR 2 -e u1.xml types.xml ${pair} u1.xml)
endforeach()
# Writer value 4 selects the writer's default member and the reader's w
xmltype_case(widening_union_sd_sdx TCE 11011 XCDR 2
  -e u4.xml types.xml Widening::SD/Widening::SDX u4z.xml)
xmltype_case(widening_union_se3_se2d TCE 11011 XCDR 2
  -e ue.xml types.xml Widening::SE3/Widening::SE2D ue.xml)
xmltype_case(widening_union_sb2_sbd TCE 11011 XCDR 2
  -e ub.xml types.xml Widening::SB2/Widening::SBD ub.xml)
foreach(pair SN/SX SN/SL SN/SD SX/SD SE2/SE2D SB1/SBD)
  string(REPLACE "/" "_" name ${pair})
  string(REPLACE "/" "/Widening::" pair "Widening::${pair}")
  string(TOLOWER ${name} name)
  xmltype_case(widening_union_${name} TCE 11011 XCDR 2 -q type-consistency types.xml ${pair})
endforeach()
xmltype_case(widening_mutable_union_msx_msn TCE 11011
  -e u1.xml types.xml Widening::MSX/Widening::MSN u1.xml)
xmltype_case(widening_mutable_union_msn_msx TCE 11011
  -q type-consistency types.xml Widening::MSN/Widening::MSX)
