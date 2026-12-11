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

/* A private flag must not coincide with a public one. List every public
   flag here. */
DDSRT_STATIC_ASSERT ((DDS_STREAM_NORMALIZE_PRIVATE_FLAG_EXACT_TYPE &
                      (DDS_STREAM_NORMALIZE_FLAG_PREVENT_TYPE_WIDENING |
                       DDS_STREAM_NORMALIZE_FLAG_REQUIRE_FULL_CONSUMPTION)) == 0);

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
