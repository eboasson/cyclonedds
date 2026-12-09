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
xmltype_case(union_evolution_top_level_disc_key_differs ${vars} RD_LABEL=9 WR_DISC_KEY=true
  -q type-consistency types.xml UnionEvolution::WriterChoice/UnionEvolution::ReaderChoice)

# An ordinary field of a mutable struct is compared after erasing the key
# annotation from the union discriminator. Exercise both directions.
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
# key-holder checked. A discriminator-key mismatch prevents matching.
xmltype_case(union_evolution_key_disc_key_differs ${vars} SLOT_KEY=true RD_LABEL=9 WR_DISC_KEY=true
  -q type-consistency types.xml ${slot})
