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

# The discriminator is 2^32 + 7, so the 64-bit default arm is active.
# The two payloads agree in their low byte and differ as complete values.
xmltype_case(union_wide_discriminator -e input.xml choice.xml Choice input.xml)
xmltype_expect_failure(union_default_payload [[received: {"_d":4294967303,"other":1}]]
  -e wrong.xml choice.xml Choice input.xml)

# Check expansion in each sample file against an independent literal value.
xmltype_case(expand_writer XCDR 2 -E XMLTYPE_VALUE=1 -e input.xml choice.xml Choice parameter.xml)
xmltype_case(expand_expected XCDR 2 -E XMLTYPE_VALUE=1 -e parameter.xml choice.xml Choice input.xml)

# A wide character discriminator, with a case for the default, in a key
# with wide strings and characters. An appendable union needs XCDR2.
xmltype_case(union_wchar_discriminator XCDR 2 -e wide-a.xml wide.xml Wide::Keyed wide-a.xml)
xmltype_case(union_wchar_discriminator_default XCDR 2 -e wide-z.xml wide.xml Wide::Keyed wide-z.xml)
