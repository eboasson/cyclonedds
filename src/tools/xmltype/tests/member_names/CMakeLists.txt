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

# Member names are unique in a struct and all its base types, and a union
# member cannot be named discriminator (XTypes 1.3 7.2.2.4.4.3 and
# 7.2.2.4.5). The Dynamic Type API refuses such a member, so loading the
# type library fails at that member.
xmltype_expect_failure(member_names_grandparent "grandparent.xml:7: add_member failed"
  grandparent.xml Names::D/Names::D)
xmltype_expect_failure(member_names_discriminator "discriminator.xml:7: add_member failed"
  discriminator.xml Names::S/Names::S)

# An empty hashid gives the hash of the member name, also where that is the
# member's own automatic id. The reader names the member's id explicitly.
# A reader with the id that earlier versions gave the member, the hash of
# the empty string, has a member with the same name and another id, which
# is not assignable.
xmltype_case(member_names_hashid_empty -e hashid_sample.xml hashid.xml Hash::Empty/Hash::ByName hashid_sample.xml)
xmltype_case(member_names_hashid_self -e hashid_sample.xml hashid.xml Hash::Self/Hash::ByName hashid_sample.xml)
xmltype_case(member_names_hashid_empty_old_id -q type-consistency hashid.xml Hash::Empty/Hash::Old)
