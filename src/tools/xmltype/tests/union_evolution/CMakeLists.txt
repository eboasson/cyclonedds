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

set(vars -E WR_DISC_KEY=false RD_DISC_KEY=false SLOT_KEY=false RD_LABEL=41)
set(keyed_disc WR_DISC_KEY=true RD_DISC_KEY=true)
set(slot UnionEvolution::WriterSlot/UnionEvolution::ReaderSlot)
set(batch UnionEvolution::WriterBatch/UnionEvolution::ReaderBatch)

# Label 3 is common. For label 9, the reader either drops the writer's
# arm or selects its default, retaining the discriminator in both cases.
xmltype_case(union_evolution_known ${vars} -e known.xml types.xml ${slot} known.xml)
xmltype_case(union_evolution_unknown ${vars} -e no-arm.xml types.xml ${slot} extra.xml)
xmltype_case(union_evolution_default ${vars} RD_LABEL=default -e extra.xml types.xml ${slot} extra.xml)

# A single sequence covers a shared label, writer-only and reader-only
# labels, a label selecting no arm on either side, and a final shared arm.
xmltype_case(union_evolution_sequence ${vars} -e batch-projected.xml types.xml ${batch} batch.xml)
xmltype_case(union_evolution_sequence_keyed_disc ${vars} ${keyed_disc}
  -e batch-projected.xml types.xml ${batch} batch.xml)

# Making just the top-level writer discriminator a key prevents matching.
# The writer's topic then has a key and the reader's has none, which the
# entity kinds already refuse before the types are compared.
xmltype_case(union_evolution_top_level_disc_key_differs ${vars} RD_LABEL=9 WR_DISC_KEY=true
  -q type-consistency types.xml UnionEvolution::WriterChoice/UnionEvolution::ReaderChoice)

# Outside the topic key, the key annotation of a union discriminator is
# ignored, here in an ordinary field of a mutable struct. Exercise both
# directions.
xmltype_case(union_evolution_erased_writer_disc_key ${vars} RD_LABEL=9 WR_DISC_KEY=true
  -e extra.xml types.xml ${slot} extra.xml)
xmltype_case(union_evolution_erased_reader_disc_key ${vars} RD_LABEL=9 RD_DISC_KEY=true
  -e extra.xml types.xml ${slot} extra.xml)

# The reader default gives every active writer arm a compatible reader arm,
# including label 9, so the union can also be the key of a struct.
xmltype_case(union_evolution_key_covered ${vars} SLOT_KEY=true RD_LABEL=default
  -e extra.xml types.xml ${slot} extra.xml)
xmltype_case(union_evolution_key_covered_keyed_disc ${vars} ${keyed_disc} SLOT_KEY=true RD_LABEL=default
  -e extra.xml types.xml ${slot} extra.xml)

# Unlike an ordinary member, a union used as a struct key also has its
# key checked. A discriminator-key mismatch prevents matching.
xmltype_case(union_evolution_key_disc_key_differs ${vars} SLOT_KEY=true RD_LABEL=9 WR_DISC_KEY=true
  -q type-consistency types.xml ${slot})

# When the union is a key and its discriminator is not, the selected arm is
# part of the key, so every active writer label must select a reader arm.
xmltype_case(union_evolution_key_uncovered ${vars} SLOT_KEY=true
  -q type-consistency types.xml ${slot})
# With a key discriminator, only the discriminator is part of the key: the
# writer-only arm is dropped as for an ordinary field, and the key survives.
xmltype_case(union_evolution_key_uncovered_keyed_disc ${vars} ${keyed_disc} SLOT_KEY=true
  -e no-arm.xml types.xml ${slot} extra.xml)
xmltype_case(union_evolution_key_writer_default_uncovered ${vars} SLOT_KEY=true RD_LABEL=default
  -q type-consistency types.xml UnionEvolution::ReaderSlot/UnionEvolution::WriterSlot)

set(arm_vars -E SLOT_KEY=true PEER_LABEL=default PEER_ARM=Arm DEFAULT_KIND=Kind)
set(multi KeyArms::Multi/KeyArms::Peer)
set(peer KeyArms::Peer/KeyArms::Multi)
set(default_pair KeyArms::Peer/KeyArms::DefaultSlot)

# The writer's second arm has two labels. Both must be covered.
xmltype_case(union_evolution_key_partly_covered_arm ${arm_vars} PEER_LABEL=FIRST
  -q type-consistency key-arms.xml ${multi})
# Explicit reader labels exhaust the writer enum, including its default.
xmltype_case(union_evolution_key_writer_default_covered ${arm_vars}
  -e enum-second.xml key-arms.xml ${peer} enum-second.xml)

# Arm and ExtendedArm have compatible values. Their keys differ because
# every field of these otherwise unkeyed structs is part of the key.
xmltype_case(union_evolution_key_reader_default_arm_keys ${arm_vars} PEER_ARM=ExtendedArm
  -q type-consistency key-arms.xml ${multi})
xmltype_case(union_evolution_key_writer_default_arm_keys ${arm_vars} PEER_ARM=ExtendedArm
  -q type-consistency key-arms.xml ${peer})
# COMMON is the only explicit label on either side. FIRST and SECOND
# select default arms with different keys.
xmltype_case(union_evolution_key_both_default_arm_keys ${arm_vars} PEER_ARM=ExtendedArm
  -q type-consistency key-arms.xml ${default_pair})

# SECOND selects the writer default. USE_DEFAULT constructs FIRST at the
# reader for an ordinary field. This conversion would change a struct key.
xmltype_case(union_evolution_key_narrow_default_discriminator ${arm_vars} DEFAULT_KIND=NarrowKind
  -q type-consistency key-arms.xml ${default_pair})
xmltype_case(union_evolution_ordinary_narrow_default_discriminator ${arm_vars} DEFAULT_KIND=NarrowKind SLOT_KEY=false
  -e enum-first.xml key-arms.xml ${default_pair} enum-second.xml)

# Writer values that select the writer's default member must select a
# compatible reader member, also for an explicit label of that default
# member, and for each label of a reader member separately. Otherwise the
# endpoints match and the reader drops or truncates the case.
set(default_vars -E RD_A_TYPE=int32 D_TYPE=int16)
set(labelled DefaultLabels::DefaultLabelledW/DefaultLabels::DefaultLabelledR)
set(reached DefaultLabels::DefaultReachedW/DefaultLabels::DefaultReachedR)
xmltype_case(union_evolution_default_label_incompatible ${default_vars} RD_A_TYPE=string
  -q type-consistency default-labels.xml ${labelled})
xmltype_case(union_evolution_default_label ${default_vars}
  -e default-labelled.xml default-labels.xml ${labelled} default-labelled.xml)
xmltype_case(union_evolution_default_reached_incompatible ${default_vars} D_TYPE=int32
  -q type-consistency default-labels.xml ${reached})
# The writer's default member has another member id than the reader's
# member that label 4 selects. The reader reads the value as that member,
# in a mutable union as in an appendable one: the member id in the data
# plays no part.
xmltype_case(union_evolution_default_reached_appendable ${default_vars} REACHED_EXT=appendable
  -e default-reached-rd.xml default-labels.xml ${reached} default-reached.xml)
xmltype_case(union_evolution_default_reached ${default_vars}
  -e default-reached-rd.xml default-labels.xml ${reached} default-reached.xml)
