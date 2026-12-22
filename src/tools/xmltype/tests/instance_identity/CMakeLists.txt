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

# The XML mapping in XTypes 1.3 requires at least one member in a struct.
# Cyclone accepts empty final structs; keep those cases separate from the
# control whose sequence elements each have a uint16 member.
xmltype_case(instance_identity_empty_pair -I empty.xml Identity::EmptyPair
  A empty-pair.xml A empty-pair-update.xml A empty-pair.xml)

# A and its update differ only in non-key data. B changes the tenant, C and
# D change the sequence length. Revisit earlier instances after intervening
# writes to catch implementations comparing only with the previous write.
set(writes A base.xml A update.xml B tenant.xml A base.xml
           C one.xml D three.xml B tenant.xml C one.xml A base.xml)
set(empty_seq -I -E ELEMENT=Empty empty.xml keyed.xml Identity::Keyed)
set(cell_seq -I -E ELEMENT=Cell cell.xml keyed.xml Identity::Keyed)
xmltype_case(instance_identity_empty_sequence ${empty_seq} ${writes})

# The code in one.xml is zero-initialized. E changes that value at the
# same sequence length, then C revisits the original one-element key.
xmltype_case(instance_identity_cell_sequence ${cell_seq} ${writes}
  E one-coded.xml C one.xml E one-coded.xml A base.xml)

xmltype_expect_failure(instance_identity_wrong_same "expected same instance"
  ${cell_seq} A base.xml A tenant.xml)
xmltype_expect_failure(instance_identity_wrong_distinct "expected distinct instances"
  ${cell_seq} A base.xml B update.xml)

# Keys of float128 values: a change in the scalar, in one element of the
# array or in the nested struct selects another instance. The bytes are
# compared, so -0 is not the instance of 0.
set(f128 -I float128.xml Identity::F128Key)
xmltype_case(instance_identity_float128 ${f128}
  A f128-base.xml A f128-update.xml B f128-scalar.xml C f128-element.xml
  D f128-nested.xml Z f128-zero.xml N f128-negzero.xml A f128-base.xml)
xmltype_expect_failure(instance_identity_float128_signed_zero "expected same instance"
  ${f128} Z f128-zero.xml Z f128-negzero.xml)
