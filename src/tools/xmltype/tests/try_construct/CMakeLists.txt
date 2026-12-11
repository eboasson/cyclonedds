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

# A discriminator can be DISCARD or USE_DEFAULT, but it has no length that
# TRIM could cut. Appendable unions need XCDR2.
foreach(tc discard use_default)
  xmltype_case(try_construct_discriminator_${tc} XCDR 2
    -E DISC_TC=${tc} -e choice.xml types.xml TryConstruct::Holder choice.xml)
endforeach()
xmltype_expect_failure(try_construct_discriminator_trim
  "failed to set try_construct attribute for union discriminator: Bad Parameter"
  -E DISC_TC=trim -e choice.xml types.xml TryConstruct::Holder choice.xml)
