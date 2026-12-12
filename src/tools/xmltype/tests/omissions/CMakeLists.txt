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

# Ignore declared string and sequence bounds during matching. The wide writer
# can then send a value that succeeds or fails construction at the reader.
set(pair Omissions::Wide/Omissions::Narrow)
set(discard -E POLICY=discard)
foreach(sample absent empty fitting exact)
  xmltype_case(omissions_${sample} ${discard} -e ${sample}.xml types.xml ${pair} ${sample}.xml)
endforeach()

# Members absent from the writer schema leave reader optionals unset. In
# reverse, the old reader skips both unknown members and preserves both guards.
xmltype_case(omissions_writer_lacks_members ${discard} -e absent.xml types.xml Omissions::Old/Omissions::Narrow absent.xml)
xmltype_case(omissions_reader_lacks_members ${discard} -e absent.xml types.xml Omissions::Wide/Omissions::Old long_string.xml)

foreach(member string sequence)
  # XTypes 1.3 Table 11 gives a transmitted, unconstructible member the
  # default of its type, but an optional member whose value is not provided
  # is not present (7.2.2.4.4.4.9), so it is absent. TRIM instead keeps the
  # prefix, with the other member unaffected in either case.
  xmltype_case(omissions_${member}_use_default -E POLICY=use_default
    -e absent_${member}.xml types.xml ${pair} long_${member}.xml)
  xmltype_case(omissions_${member}_trim -E POLICY=trim
    -e exact.xml types.xml ${pair} long_${member}.xml)

  # A discarded sample has no observable guard. Use a valid control sample
  # with distinct guard values on the same matched endpoints.
  xmltype_case(omissions_${member}_discard ${discard}
    -d long_${member}.xml -e fitting.xml types.xml ${pair} fitting.xml)
endforeach()

# A fitting first sample must be detected even when its value is identical
# to the expected control.
xmltype_expect_failure(omissions_unexpected_delivery "sample marked for discard was delivered"
  ${discard} -d fitting.xml -e fitting.xml types.xml ${pair} fitting.xml)
