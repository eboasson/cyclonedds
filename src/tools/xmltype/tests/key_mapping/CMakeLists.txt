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
# Structs with keys outside the topic key follow XTypes as written: their
# keys do not identify instances, so the narrower enum elements only matter
# for the values written.
xmltype_case(key_mapping_outside_key_sequence ${vars}
  -e items.xml types.xml KeyMapping::ItemsWide/KeyMapping::ItemsNarrow items.xml)
xmltype_case(key_mapping_outside_key_union_topic ${vars}
  -e item-choice.xml types.xml KeyMapping::ItemChoiceWide/KeyMapping::ItemChoiceNarrow item-choice.xml)
# A union topic whose discriminator is not a key has no key, so the key
# members of its case structs are ordinary data. A writer that leaves its
# optional b out reaches a reader for which b is a key, and the reader gets
# the default.
xmltype_case(key_mapping_outside_key_union_topic_optional
  -e key-b-zero.xml outside-key.xml OutsideKey::OptionalBChoice/OutsideKey::KeyBChoice optional-b-absent.xml)
xmltype_case(key_mapping_outside_key_union_topic_optional_reverse
  -e key-b.xml outside-key.xml OutsideKey::KeyBChoice/OutsideKey::OptionalBChoice key-b.xml)
# An enum key member outside the topic key is ordinary data: the reader's
# @try_construct handles a writer literal it lacks.
xmltype_case(key_mapping_outside_key_enum ${vars}
  -e enum-keys.xml types.xml KeyMapping::EnumKeysWide/KeyMapping::EnumKeysNarrow enum-keys.xml)
xmltype_case(key_mapping_outside_key_enum_default ${vars}
  -e enum-keys-default.xml types.xml KeyMapping::EnumKeysWide/KeyMapping::EnumKeysNarrow enum-keys-d.xml)
xmltype_case(key_mapping_outside_key_enum_reverse ${vars}
  -e enum-keys.xml types.xml KeyMapping::EnumKeysNarrow/KeyMapping::EnumKeysWide enum-keys.xml)
# A derived struct is keyed by the key of its base, so its own members are
# not part of its KeyHolder.
xmltype_case(key_mapping_outside_key_derived ${vars}
  -e id-keys.xml types.xml KeyMapping::IdKeysPlus/KeyMapping::IdKeys id-keys-plus.xml)
# A nested struct with a key in its base is keyed by that key alone.
xmltype_case(key_mapping_nested_base_key ${vars}
  -e id.xml types.xml KeyMapping::IdKeyPlus/KeyMapping::IdKey id-plus.xml)

# Writer cases 3 and 4 both reach the reader's default case. The reader
# keeps the discriminator, so they remain distinct instances.
xmltype_case(key_mapping_gathered_default ${vars}
  -e gathered-3.xml types.xml KeyMapping::SpreadKey/KeyMapping::GatheredKey spread-3.xml)
