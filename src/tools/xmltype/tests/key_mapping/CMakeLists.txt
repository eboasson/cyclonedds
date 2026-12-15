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

# Each writer instance must remain a distinct reader instance. A key may
# therefore not pass through @try_construct substitution or truncation at
# any depth: union cases, discriminators, nested structs including their
# bases, and collection elements. In each pair, the narrow reader rejects
# the wide writer, and the wide reader takes the narrow writer's key as is.
set(vars -E TEXT_LABEL=1 WIDE_TEXT_LABEL=1 DISC_KEY=false)

function(key_mapping_pair name narrow wide sample)
  xmltype_case(key_mapping_${name}_narrow_reader ${vars} ${ARGN}
    -q type-consistency types.xml KeyMapping::${wide}/KeyMapping::${narrow})
  xmltype_case(key_mapping_${name}_wide_reader ${vars} ${ARGN}
    -e ${sample} types.xml KeyMapping::${narrow}/KeyMapping::${wide} ${sample})
endfunction()

# Writer literal D would become the reader's default literal A.
key_mapping_pair(enum EnumKeyNarrow EnumKeyWide enum-c.xml)
# A string case would be truncated, as an explicit case or as the reader's
# default case.
key_mapping_pair(string_case TextKeyNarrow TextKeyWide text.xml)
xmltype_case(key_mapping_string_case_to_default ${vars} TEXT_LABEL=default
  -q type-consistency types.xml KeyMapping::TextKeyWide/KeyMapping::TextKeyNarrow)
key_mapping_pair(enum_case KindArmKeyNarrow KindArmKeyWide kind-arm.xml)
# Discriminator D selects no case. The reader would replace it by A, which
# also selects no case, whether the discriminator is the key or the whole
# union is.
key_mapping_pair(discriminator ChoiceKeyNarrow ChoiceKeyWide choice-b.xml)
key_mapping_pair(key_discriminator ChoiceKeyNarrow ChoiceKeyWide choice-b.xml DISC_KEY=true)
# A union whose discriminator is a key is a keyed topic type itself.
key_mapping_pair(topic_key_discriminator ChoiceNarrow ChoiceWide topic-b.xml DISC_KEY=true)
# The inner union lacks case 3, in a case of the key and as its elements.
key_mapping_pair(nested_union OuterKeyNarrow OuterKeyWide outer.xml)
key_mapping_pair(union_sequence InnerSeqKeyNarrow InnerSeqKeyWide inner-seq.xml)
key_mapping_pair(enum_sequence KindSeqKeyNarrow KindSeqKeyWide kind-seq.xml)
# Sequence bounds count even when the QoS ignores them.
key_mapping_pair(sequence_bound BoundSeqKeyNarrow BoundSeqKeyWide bound-seq.xml)
key_mapping_pair(sequence_bound_ignored BoundSeqKeyNarrow BoundSeqKeyWide bound-seq.xml TCE 10001)
key_mapping_pair(member_sequence_bound BoundListKeyNarrow BoundListKeyWide bound-list.xml)
key_mapping_pair(struct_sequence LabelSeqKeyNarrow LabelSeqKeyWide label-seq.xml)
key_mapping_pair(struct_array LabelArrayKeyNarrow LabelArrayKeyWide label-array.xml)
# A bitmask with two flags cannot hold every uint8 value.
key_mapping_pair(bitmask FlagsKey OctetKey flags.xml)
key_mapping_pair(bitmask_flags FlagsKey Flags3Key flags.xml)
# The base of a nested struct without keys is part of the key.
key_mapping_pair(base_member DerivedKeyNarrow DerivedKeyWide derived.xml)

# A topic member is a key on both sides or on neither. Otherwise writer
# instances (a=1, b=2) and (a=1, b=3) would be one reader instance.
xmltype_case(key_mapping_swapped_key ${vars}
  -q type-consistency types.xml KeyMapping::KeyedOnB/KeyMapping::KeyedOnA)
xmltype_case(key_mapping_swapped_key_reverse ${vars}
  -q type-consistency types.xml KeyMapping::KeyedOnA/KeyMapping::KeyedOnB)
# Each union case pair in the key also follows the ordinary rules: a final
# struct cannot hold the writer's appendable struct. Appendable types need
# XCDR2.
xmltype_case(key_mapping_case_extensibility XCDR 2 ${vars}
  -q type-consistency types.xml KeyMapping::CellByDefaultKey/KeyMapping::CellByLabelKey)

# Data outside the key keeps the ordinary rules. With a key discriminator,
# the cases of a union may evolve in both directions.
xmltype_case(key_mapping_case_outside_key ${vars}
  -e arm.xml types.xml KeyMapping::ArmPlusKey/KeyMapping::ArmKey arm-plus.xml)
xmltype_case(key_mapping_case_outside_key_reverse ${vars}
  -e arm-zero.xml types.xml KeyMapping::ArmKey/KeyMapping::ArmPlusKey arm.xml)
# Structs with keys outside the topic key are ordinary data: their keys do
# not identify instances, so the narrower enum elements only matter for the
# values written.
xmltype_case(key_mapping_outside_key_sequence ${vars}
  -e items.xml types.xml KeyMapping::ItemsWide/KeyMapping::ItemsNarrow items.xml)
xmltype_case(key_mapping_outside_key_union_topic ${vars}
  -e item-choice.xml types.xml KeyMapping::ItemChoiceWide/KeyMapping::ItemChoiceNarrow item-choice.xml)
# A union topic whose discriminator is not a key has no key, so the key
# members of its case structs are ordinary data. A writer that leaves its
# optional b out reaches a reader for which b is a key, and the reader gets
# the default.
xmltype_case(key_mapping_outside_key_union_topic_optional -E EX=mutable
  -e key-b-zero.xml outside-key.xml OutsideKey::OptionalBChoice/OutsideKey::KeyBChoice optional-b-absent.xml)
xmltype_case(key_mapping_outside_key_union_topic_optional_reverse -E EX=mutable
  -e key-b.xml outside-key.xml OutsideKey::KeyBChoice/OutsideKey::OptionalBChoice key-b.xml)
# An enum key member outside the topic key is ordinary data: the reader's
# @try_construct handles a writer literal it lacks.
xmltype_case(key_mapping_outside_key_enum ${vars}
  -e enum-keys.xml types.xml KeyMapping::EnumKeysWide/KeyMapping::EnumKeysNarrow enum-keys.xml)
xmltype_case(key_mapping_outside_key_enum_default ${vars}
  -e enum-keys-default.xml types.xml KeyMapping::EnumKeysWide/KeyMapping::EnumKeysNarrow enum-keys-d.xml)
xmltype_case(key_mapping_outside_key_enum_reverse ${vars}
  -e enum-keys.xml types.xml KeyMapping::EnumKeysNarrow/KeyMapping::EnumKeysWide enum-keys.xml)
# Outside the topic key, the members of a derived struct follow the
# ordinary rules, whether its base has keys or not.
xmltype_case(key_mapping_outside_key_derived ${vars}
  -e id-keys.xml types.xml KeyMapping::IdKeysPlus/KeyMapping::IdKeys id-keys-plus.xml)
# A nested struct that declares no key of its own is keyed by the key of
# its base alone.
xmltype_case(key_mapping_nested_base_key ${vars}
  -e id.xml types.xml KeyMapping::IdKeyPlus/KeyMapping::IdKey id-plus.xml)

# The key members of a struct outside the topic key identify nothing, so
# they are compared as ordinary members: wherever such a struct occurs, the
# key sets may differ, and a key member may exist on one side only. Only an
# explicit must-understand makes such a member required: on the writer's
# member always, on the reader's member with the XTypes 1.3 rules, the
# default. A sequence element, a union topic, a case of a union member and
# a direct member of a struct of each extensibility. Appendable types need
# XCDR2.
function(outside_key_positions name rd wr input expected)
  xmltype_case(key_mapping_outside_key_${name}_sequence ${ARGN} -E RE=${rd} WE=${wr}
    -e outside-seq-${expected}.xml outside-key.xml OutsideKey::SeqW/OutsideKey::SeqR outside-seq-${input}.xml)
  xmltype_case(key_mapping_outside_key_${name}_union_topic ${ARGN} -E RE=${rd} WE=${wr}
    -e outside-choice-${expected}.xml outside-key.xml OutsideKey::ChoiceW/OutsideKey::ChoiceR outside-choice-${input}.xml)
  xmltype_case(key_mapping_outside_key_${name}_union_case ${ARGN} -E RE=${rd} WE=${wr}
    -e outside-case-${expected}.xml outside-key.xml OutsideKey::CaseW/OutsideKey::CaseR outside-case-${input}.xml)
  xmltype_case(key_mapping_outside_key_${name}_mutable_member ${ARGN} -E RE=${rd} WE=${wr}
    -e outside-member-${expected}.xml outside-key.xml OutsideKey::MemberW/OutsideKey::MemberR outside-member-${input}.xml)
  xmltype_case(key_mapping_outside_key_${name}_appendable_member XCDR 2 ${ARGN} -E RE=${rd} WE=${wr} OX=appendable
    -e outside-member-${expected}.xml outside-key.xml OutsideKey::MemberW/OutsideKey::MemberR outside-member-${input}.xml)
  xmltype_case(key_mapping_outside_key_${name}_final_member XCDR 2 ${ARGN} -E RE=${rd} WE=${wr} OX=final
    -e outside-member-${expected}.xml outside-key.xml OutsideKey::MemberW/OutsideKey::MemberR outside-member-${input}.xml)
endfunction()
outside_key_positions(key_set EA EAB ab ab)
outside_key_positions(key_set_reverse EAB EA ab ab)
outside_key_positions(other_key EA EB ab ab)
outside_key_positions(keyless EN EAB ab ab)
outside_key_positions(keyless_reverse EAB EN ab ab)
# The reader's b gets its default, the writer's b is dropped.
outside_key_positions(reader_only_key EAB EAO a a0)
outside_key_positions(writer_only_key EAO EAB ab a)
# A union topic also with appendable case structs.
xmltype_case(key_mapping_outside_key_reader_only_key_appendable_union_topic XCDR 2 -E RE=EAB WE=EAO EX=appendable
  -e outside-choice-a0.xml outside-key.xml OutsideKey::ChoiceW/OutsideKey::ChoiceR outside-choice-a.xml)
xmltype_case(key_mapping_outside_key_writer_only_key_appendable_union_topic XCDR 2 -E RE=EAO WE=EAB EX=appendable
  -e outside-choice-a.xml outside-key.xml OutsideKey::ChoiceW/OutsideKey::ChoiceR outside-choice-ab.xml)
# A writer-only member that must be understood is refused. A reader-only
# one is refused with the XTypes 1.3 rules, and gets its default value with
# the 1.4 Beta 1 rules.
xmltype_case(key_mapping_outside_key_must_understand_sequence -E RE=EAO WE=EAOB MU=true
  -q type-consistency outside-key.xml OutsideKey::SeqW/OutsideKey::SeqR)
xmltype_case(key_mapping_outside_key_must_understand_union_topic -E RE=EAO WE=EAOB MU=true
  -q type-consistency outside-key.xml OutsideKey::ChoiceW/OutsideKey::ChoiceR)
xmltype_case(key_mapping_outside_key_must_understand_reader_only_sequence -E RE=EAOB WE=EAO MU=true
  -q type-consistency outside-key.xml OutsideKey::SeqW/OutsideKey::SeqR)
xmltype_case(key_mapping_outside_key_must_understand_reader_only_union_topic -E RE=EAOB WE=EAO MU=true
  -q type-consistency outside-key.xml OutsideKey::ChoiceW/OutsideKey::ChoiceR)
xmltype_case(key_mapping_outside_key_must_understand_reader_only_appendable_member XCDR 2 -E RE=EAOB WE=EAO MU=true EX=appendable OX=appendable
  -q type-consistency outside-key.xml OutsideKey::MemberW/OutsideKey::MemberR)
xmltype_case(key_mapping_outside_key_must_understand_reader_only_sequence_1_4 XTYPES_1_4_BETA1 -E RE=EAOB WE=EAO MU=true
  -e outside-seq-a0.xml outside-key.xml OutsideKey::SeqW/OutsideKey::SeqR outside-seq-a.xml)
xmltype_case(key_mapping_outside_key_must_understand_reader_only_union_topic_1_4 XTYPES_1_4_BETA1 -E RE=EAOB WE=EAO MU=true
  -e outside-choice-a0.xml outside-key.xml OutsideKey::ChoiceW/OutsideKey::ChoiceR outside-choice-a.xml)
xmltype_case(key_mapping_outside_key_must_understand_reader_only_appendable_member_1_4 XTYPES_1_4_BETA1 XCDR 2 -E RE=EAOB WE=EAO MU=true EX=appendable OX=appendable
  -e outside-member-a0.xml outside-key.xml OutsideKey::MemberW/OutsideKey::MemberR outside-member-a.xml)
# As topic types, the same structs have different keys.
xmltype_case(key_mapping_key_set_topic -E EX=mutable
  -q type-consistency outside-key.xml OutsideKey::EAB/OutsideKey::EA)
xmltype_case(key_mapping_key_set_topic_reverse -E EX=mutable
  -q type-consistency outside-key.xml OutsideKey::EA/OutsideKey::EAB)

# A keyless struct used both as a key member and as an ordinary member. In
# the key, all its members are required; in the ordinary member, a writer
# may lack one or have one more. The ddsc_xtypes_assignability test of the
# same name also checks that a dispose reaches the right instance.
xmltype_case(key_mapping_keyless_struct_both_positions -E WV=PointX
  -e point-x0.xml outside-key.xml OutsideKey::PointKeyW/OutsideKey::PointKeyR point-x.xml)
xmltype_case(key_mapping_keyless_struct_both_positions_reverse -E WV=PointXYZ
  -e point-xy.xml outside-key.xml OutsideKey::PointKeyW/OutsideKey::PointKeyR point-xyz.xml)

# Inherited key members are just as ordinary outside the topic key, also
# where they exist on one side only: the writer's b is dropped, the reader's
# b gets its default. As the topic types, the keys differ.
foreach(form Der Flat)
  xmltype_case(key_mapping_outside_key_inherited_${form}_sequence -E RE=${form}A WE=${form}AB
    -e outside-seq-abc.xml outside-key.xml OutsideKey::SeqW/OutsideKey::SeqR outside-seq-abc.xml)
  xmltype_case(key_mapping_outside_key_inherited_${form}_member -E RE=${form}A WE=${form}AB
    -e outside-member-abc.xml outside-key.xml OutsideKey::MemberW/OutsideKey::MemberR outside-member-abc.xml)
  xmltype_case(key_mapping_outside_key_inherited_${form}_writer_only_sequence -E RE=${form}AO WE=${form}AB
    -e outside-seq-ac.xml outside-key.xml OutsideKey::SeqW/OutsideKey::SeqR outside-seq-abc.xml)
  xmltype_case(key_mapping_outside_key_inherited_${form}_writer_only_member -E RE=${form}AO WE=${form}AB
    -e outside-member-ac.xml outside-key.xml OutsideKey::MemberW/OutsideKey::MemberR outside-member-abc.xml)
  xmltype_case(key_mapping_outside_key_inherited_${form}_reader_only_sequence -E RE=${form}AB WE=${form}AO
    -e outside-seq-a0c.xml outside-key.xml OutsideKey::SeqW/OutsideKey::SeqR outside-seq-ac.xml)
  xmltype_case(key_mapping_outside_key_inherited_${form}_reader_only_member -E RE=${form}AB WE=${form}AO
    -e outside-member-a0c.xml outside-key.xml OutsideKey::MemberW/OutsideKey::MemberR outside-member-ac.xml)
endforeach()
xmltype_case(key_mapping_inherited_key_topic -E EX=mutable
  -q type-consistency outside-key.xml OutsideKey::DerAB/OutsideKey::DerA)

# A keyless struct whose base has a member the other side lacks. As a key
# member, the members of the base are in the key, so the key differs; as a
# sequence element, only the ordinary rules apply.
foreach(form Der Flat)
  xmltype_case(key_mapping_outside_key_keyless_base_${form} -E RB=Plain${form}R WB=Plain${form}W RE=KeyedByR WE=KeyedByW
    -e outside-seq-pq.xml outside-key.xml OutsideKey::SeqW/OutsideKey::SeqR outside-seq-extra.xml)
  xmltype_case(key_mapping_keyless_base_topic_${form} -E RB=Plain${form}R WB=Plain${form}W
    -q type-consistency outside-key.xml OutsideKey::KeyedByW/OutsideKey::KeyedByR)
endforeach()

# A union with a key discriminator as the key of a struct used as a sequence
# element: its discriminator identifies nothing, and the writer's enum may
# have fewer literals. A writer-only case is fine where the union may evolve.
foreach(ext final appendable mutable)
  if(ext STREQUAL "appendable")
    set(xcdr XCDR 2)
  else()
    set(xcdr)
  endif()
  xmltype_case(key_mapping_outside_key_key_discriminator_${ext} ${xcdr} -E UX=${ext}
    -e kind-keys.xml outside-key.xml OutsideKey::KindKeys2/OutsideKey::KindKeys3 kind-keys.xml)
  if(NOT ext STREQUAL "final")
    xmltype_case(key_mapping_outside_key_key_discriminator_${ext}_case ${xcdr} -E UX=${ext}
      -e kind-keys.xml outside-key.xml OutsideKey::KindKeys3C/OutsideKey::KindKeys3 kind-keys.xml)
  endif()
endforeach()
# The key annotation of a discriminator of a union outside the topic key
# does not matter. For a union topic it does, but between two Cyclone
# endpoints one is then keyed and the other not, which the entity kinds
# already refuse before the types are compared.
xmltype_case(key_mapping_outside_key_discriminator_flag -E RK=true WK=false
  -e disc-seq.xml outside-key.xml OutsideKey::DiscSeqW/OutsideKey::DiscSeqR disc-seq.xml)
xmltype_case(key_mapping_outside_key_discriminator_flag_reverse -E RK=false WK=true
  -e disc-seq.xml outside-key.xml OutsideKey::DiscSeqW/OutsideKey::DiscSeqR disc-seq.xml)

# A string key outside the topic key has the ordinary bound rule, which the
# QoS can relax.
xmltype_case(key_mapping_outside_key_string_bound XCDR 2 -E EX=mutable
  -e named.xml outside-key.xml OutsideKey::NamedW/OutsideKey::NamedR named.xml)
xmltype_case(key_mapping_outside_key_string_bound_enforced XCDR 2 TCE 10001 -E EX=mutable
  -q type-consistency outside-key.xml OutsideKey::NamedW/OutsideKey::NamedR)

# Final types are compared by their minimal identifiers in these positions,
# and these include key and must-understand flags. The relaxed
# interpretation of strong assignability, the default, ignores those flags;
# the strict one does not.
xmltype_case(key_mapping_outside_key_final_element -E RE=EA WE=EAB EX=final
  -e outside-seq-ab.xml outside-key.xml OutsideKey::SeqW/OutsideKey::SeqR outside-seq-ab.xml)
xmltype_case(key_mapping_outside_key_final_element_must_understand -E RE=EAO WE=EAOM EX=final
  -e outside-seq-a.xml outside-key.xml OutsideKey::SeqW/OutsideKey::SeqR outside-seq-a.xml)
xmltype_case(key_mapping_outside_key_final_element_strict STRICT -E RE=EA WE=EAB EX=final
  -q type-consistency outside-key.xml OutsideKey::SeqW/OutsideKey::SeqR)
xmltype_case(key_mapping_outside_key_final_element_must_understand_strict STRICT -E RE=EAO WE=EAOM EX=final
  -q type-consistency outside-key.xml OutsideKey::SeqW/OutsideKey::SeqR)
# As key members, final types with different keys never match, also where
# the relaxed interpretation ignores the key flags, and also for recursive
# types.
xmltype_case(key_mapping_final_key_member_set -E RE=FinalKeyless WE=FinalKeyA
  -q type-consistency outside-key.xml OutsideKey::FinalKeyW/OutsideKey::FinalKeyR)
xmltype_case(key_mapping_final_key_member_set_reverse -E RE=FinalKeyA WE=FinalKeyless
  -q type-consistency outside-key.xml OutsideKey::FinalKeyW/OutsideKey::FinalKeyR)
xmltype_case(key_mapping_final_key_member_set_recursive -E RE=FinalRecKeyA WE=FinalRecKeyAB
  -q type-consistency outside-key.xml OutsideKey::FinalKeyW/OutsideKey::FinalKeyR)
xmltype_case(key_mapping_final_key_member_set_recursive_reverse -E RE=FinalRecKeyAB WE=FinalRecKeyA
  -q type-consistency outside-key.xml OutsideKey::FinalKeyW/OutsideKey::FinalKeyR)
xmltype_case(key_mapping_final_key_member_union -E RE=FinalChoice WE=FinalChoiceKey
  -q type-consistency outside-key.xml OutsideKey::FinalKeyW/OutsideKey::FinalKeyR)
xmltype_case(key_mapping_final_key_member_union_reverse -E RE=FinalChoiceKey WE=FinalChoice
  -q type-consistency outside-key.xml OutsideKey::FinalKeyW/OutsideKey::FinalKeyR)

# Writer cases 3 and 4 both reach the reader's default case. The reader
# keeps the discriminator, so they remain distinct instances.
xmltype_case(key_mapping_gathered_default ${vars}
  -e gathered-3.xml types.xml KeyMapping::SpreadKey/KeyMapping::GatheredKey spread-3.xml)
