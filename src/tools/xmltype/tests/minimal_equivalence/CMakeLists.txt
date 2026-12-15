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

# The elements of a sequence must be strongly assignable (XTypes 1.3
# 7.2.4.3), and a final struct is not delimited, so its minimal identifier
# must equal the writer's. The relaxed interpretation, the default, ignores
# differences that do not change the type. The reader and writer are in the
# same participant, so only the local option decides.
set(types types.xml)

# Automatic hashed member ids against the same ids given explicitly: only
# the type flags differ, and the minimal type objects leave out the kind of
# automatic member ids, so the minimal identifiers are equal and the strict
# interpretation accepts them too
xmltype_case(minimal_equivalence_autohash_vs_explicit -e values.xml ${types} Equiv::AutoHashSeq/Equiv::ExplicitHashSeq values.xml)
xmltype_case(minimal_equivalence_explicit_vs_autohash -e values.xml ${types} Equiv::ExplicitHashSeq/Equiv::AutoHashSeq values.xml)
xmltype_case(minimal_equivalence_autohash_vs_explicit_strict STRICT -e values.xml ${types} Equiv::AutoHashSeq/Equiv::ExplicitHashSeq values.xml)

# A member type given through an alias against the type itself
xmltype_case(minimal_equivalence_alias_vs_plain -e values.xml ${types} Equiv::AliasedSeq/Equiv::PlainSeq values.xml)
xmltype_case(minimal_equivalence_plain_vs_alias -e values.xml ${types} Equiv::PlainSeq/Equiv::AliasedSeq values.xml)
xmltype_case(minimal_equivalence_alias_vs_plain_strict STRICT -q type-consistency ${types} Equiv::AliasedSeq/Equiv::PlainSeq)

# Another member type is another type
xmltype_case(minimal_equivalence_short_vs_plain -q type-consistency ${types} Equiv::ShortSeq/Equiv::PlainSeq)
