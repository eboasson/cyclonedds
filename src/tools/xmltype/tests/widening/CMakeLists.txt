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
