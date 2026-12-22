// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#ifndef DDS__CDRSTREAM_H
#define DDS__CDRSTREAM_H

#include "dds/ddsrt/static_assert.h"
#include "dds/cdr/dds_cdrstream.h"

#if defined (__cplusplus)
extern "C" {
#endif

/* Normalization flags for use within Cyclone only. They are not part of
   enum dds_stream_normalize_flags, so that the installed API does not
   change, and the public documentation reserves the bits. */

/* The writer's type must be identical to the reader's type. The default
   sertype derives this for readers with DISALLOW_TYPE_COERCION, which match
   a writer with type information only if their minimal type identifiers are
   equal. A writer of the same type never leaves members out of the tail of
   an appendable type: an absent optional member is still serialized as a
   presence flag (XCDR2) or an empty member header (XCDR1). A missing tail
   therefore shows that the type differs, as can happen with a writer matched
   by type name alone, and it is an error even if the tail consists of
   optional members only. Like any normalization flag, it only adds reasons
   for an error (see enum dds_stream_normalize_flags). */
#define DDS_STREAM_NORMALIZE_PRIVATE_FLAG_EXACT_TYPE (1u << 31)

/* The data are type objects, as in the replies of the type lookup service,
   rather than a sample of an application type. Type objects of a type nest
   about twice as deep as the type, and so this flag raises the limit on
   nesting. It is the only flag that accepts data that would otherwise be
   rejected, which is harmless for reading the normalized data, because
   checking whether a value can be constructed uses the higher limit (see
   dds_stream_value_construct_fails). */
#define DDS_STREAM_NORMALIZE_PRIVATE_FLAG_TYPE_DATA (1u << 30)

/* A private flag must not coincide with a public one. List every public
   flag here. */
DDSRT_STATIC_ASSERT (((DDS_STREAM_NORMALIZE_PRIVATE_FLAG_EXACT_TYPE | DDS_STREAM_NORMALIZE_PRIVATE_FLAG_TYPE_DATA) &
                      (DDS_STREAM_NORMALIZE_FLAG_REFUSE_MISSING |
                       DDS_STREAM_NORMALIZE_FLAG_REFUSE_UNKNOWN)) == 0);

/* Instruction flags that dds_cdrstream_desc_init sets in its copy of the
   instructions, and that a topic descriptor never contains. They tell the
   serializer that it can skip a value without looking at it, which matters
   for a type that uses an empty struct, or a struct of nothing but empty
   structs, in many places: doing it member by member can take time
   exponential in the nesting depth of the type, while the value occupies
   no memory and, depending on the flag, no bytes in the serialized form.

   They are set on two kinds of instruction:
   - ADR of type EXT that is neither external nor optional: they describe
     the value of the member;
   - ADR of type ARR, SEQ or BSQ whose subtype is STU, UNI, ARR, SEQ or BSQ:
     they describe each of its elements (and not the collection itself).

   A value is data-free (DDS_OP_PRIVATE_FLAG_DATAFREE) if its type only has
   members that are data-free values of struct type or arrays of those,
   whatever the extensibility of the types. Such a value has nothing in
   memory. The other flags add that its serialized form is empty:
   - in XCDR1 (_XCDR1): the types are all final, arrays are allowed (a
     mutable struct has parameter headers, and XCDR1 does not support an
     appendable struct inside another type);
   - in XCDR2 (_XCDR2): the types are all final and there are no arrays,
     because an array of structs has a DHEADER;
   - in the key holder of a key hash (_KEYHASH): there are no arrays, and an
     appendable or mutable struct counts only if the key hash uses its key
     holder layout, as that leaves out the header.
   _XCDR2 implies all others, and each implies DDS_OP_PRIVATE_FLAG_DATAFREE.

   One more flag is about the key alone, which is all that reading,
   writing, validating and skipping a serialized key look at: the members
   with the key flag (DDS_OP_FLAG_KEY), and a union with its discriminator.
   A value is key-free (_KEY) if its type is final and each of its members
   in the key is a key-free value of struct type that is neither external
   nor optional, whatever its other members are. _XCDR2 implies it. Its
   serialized key is then empty in XCDR1 and XCDR2, and reading a key
   writes nothing into its memory, though its other members may have
   storage. When those other members are not data-free, such as an
   appendable empty struct or an integer, the flags for whole values do not
   apply, and following the members in the key can take time exponential in
   the nesting depth of the type for a key of no bytes at all.

   The bits have no meaning on these instructions in a topic descriptor (FP,
   SGN, the storage size of enums and bitmasks, and the unused bit above the
   try-construct flags of the subtype), and descriptor initialization clears
   them before setting the flags. Instructions that did not come from
   dds_cdrstream_desc_init have none of the flags, which is correct, only
   slower. */
#define DDS_OP_PRIVATE_FLAG_DATAFREE         DDS_OP_FLAG_FP
#define DDS_OP_PRIVATE_FLAG_DATAFREE_XCDR1   DDS_OP_FLAG_SGN
#define DDS_OP_PRIVATE_FLAG_DATAFREE_KEYHASH (1u << DDS_OP_FLAG_SZ_SHIFT)
#define DDS_OP_PRIVATE_FLAG_DATAFREE_XCDR2   (2u << DDS_OP_FLAG_SZ_SHIFT)
#define DDS_OP_PRIVATE_FLAG_DATAFREE_KEY     (1u << 15)
#define DDS_OP_PRIVATE_FLAGS_DATAFREE \
  (DDS_OP_PRIVATE_FLAG_DATAFREE | DDS_OP_PRIVATE_FLAG_DATAFREE_XCDR1 | \
   DDS_OP_PRIVATE_FLAG_DATAFREE_KEYHASH | DDS_OP_PRIVATE_FLAG_DATAFREE_XCDR2 | \
   DDS_OP_PRIVATE_FLAG_DATAFREE_KEY)
DDSRT_STATIC_ASSERT ((DDS_OP_PRIVATE_FLAG_DATAFREE_KEY & (DDS_OP_MASK | DDS_OP_TYPE_FLAGS_MASK | DDS_OP_TYPE_MASK | DDS_OP_SUBTYPE_MASK |
                                                          DDS_OP_FLAG_SUBTYPE_TC_DEF | DDS_OP_FLAG_SUBTYPE_TC_TRIM | DDS_OP_FLAGS_MASK)) == 0);

/* Why dds_cdrstream_desc_init_with_reason refused a descriptor */
enum dds_cdrstream_desc_refusal {
  DDS_CDRSTREAM_DESC_REFUSAL_NONE,
  DDS_CDRSTREAM_DESC_REFUSAL_MALFORMED,     /* invalid instructions or keys */
  DDS_CDRSTREAM_DESC_REFUSAL_TOO_DEEP,      /* types nested too deeply */
  DDS_CDRSTREAM_DESC_REFUSAL_TOO_LARGE,     /* a value needs too much storage */
  DDS_CDRSTREAM_DESC_REFUSAL_NO_FINITE_VALUE, /* some type in it has no finite value */
  DDS_CDRSTREAM_DESC_REFUSAL_OTHER
};

/* As dds_cdrstream_desc_init_with_nops, setting *REASON to why it fails, so
   that the caller can say so */
dds_return_t dds_cdrstream_desc_init_with_reason (struct dds_cdrstream_desc *desc, const struct dds_cdrstream_allocator *allocator,
    uint32_t size, uint32_t align, uint32_t flagset, const uint32_t *ops, uint32_t nops, const dds_key_descriptor_t *keys, uint32_t nkeys,
    enum dds_cdrstream_desc_refusal *reason)
  ddsrt_nonnull ((1, 2, 10)) ddsrt_attribute_warn_unused_result;

/* Serializes the key of SAMPLE in native byte order like
   dds_stream_write_key with DDS_CDR_KEY_SERIALIZATION_SAMPLE, but accepts a
   key of which reading allocates more storage than the storage budget of a
   serialized key of its size. That is for a key that no reader reads from a
   serialized key: that of a sample, which readers take from the data of the
   sample, and which the storage budget of the sample covers, and one that
   identifies an instance locally. */
bool dds_stream_write_key_without_budget (dds_ostream_t *os, const struct dds_cdrstream_allocator *allocator, const char *sample, const struct dds_cdrstream_desc *desc)
  ddsrt_nonnull_all ddsrt_attribute_warn_unused_result;

#ifndef NDEBUG
/* Debug builds only. Returns the number of values with try-construct
   USE_DEFAULT that normalization on the calling thread found something in
   that cannot be constructed, and the number that reading gave their default
   value because of that, since the previous call, and resets both. Values
   inside a value that gets its default value, and elements of a bounded
   sequence beyond its bound, do not count. Reading repeats the decisions of
   normalization, so for a sample that is normalized and then read, the two
   are equal. */
DDS_EXPORT void dds_stream_take_containment_counts (uint32_t *normalized, uint32_t *read)
  ddsrt_nonnull_all;
#endif

#if defined (__cplusplus)
}
#endif

#endif /* DDS__CDRSTREAM_H */
