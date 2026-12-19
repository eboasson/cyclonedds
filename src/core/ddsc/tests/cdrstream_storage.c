// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <string.h>

#include "dds/dds.h"
#include "dds/ddsc/dds_opcodes.h"
#include "dds/cdr/dds_cdrstream.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/environ.h"
#include "test_common.h"
#include "CdrStreamStorage.h"

/* The storage that reading a sample allocates is bounded by
   DDS_STREAM_SAMPLE_STORAGE_BASE plus DDS_STREAM_SAMPLE_STORAGE_FACTOR
   times the size of the sample in the serialized form, counting each
   allocation as 16 bytes more than its size. These tests check where
   normalization draws the line, and that reading what it accepts allocates
   no more than that. */

#define ALLOCATION_COST 16u

static uint64_t budget (uint32_t size)
{
  return DDS_STREAM_SAMPLE_STORAGE_BASE + (uint64_t) DDS_STREAM_SAMPLE_STORAGE_FACTOR * size;
}

/* Tracks what reading has allocated and not yet freed, each allocation as
   16 bytes more than its size, in a header in front of it, and the most
   that ever was */
static uint64_t live, peak;

static void *count_malloc (size_t size)
{
  live += size + ALLOCATION_COST;
  if (live > peak)
    peak = live;
  char *p = ddsrt_malloc (size + 16);
  memcpy (p, &size, sizeof (size));
  return p + 16;
}

static void count_free (void *ptr)
{
  if (ptr == NULL)
    return;
  size_t size;
  memcpy (&size, (char *) ptr - 16, sizeof (size));
  live -= size + ALLOCATION_COST;
  ddsrt_free ((char *) ptr - 16);
}

static void *count_realloc (void *ptr, size_t size)
{
  void *p = count_malloc (size);
  if (ptr != NULL)
  {
    size_t old;
    memcpy (&old, (char *) ptr - 16, sizeof (old));
    memcpy (p, ptr, old < size ? old : size);
    count_free (ptr);
  }
  return p;
}

static const struct dds_cdrstream_allocator count_alloc = { count_malloc, count_realloc, count_free };

/* Normalizes the data DATA of SIZE bytes in XCDR version XV (just the key
   if KEY), and if that succeeds, reads it with an allocator that counts and
   checks that the storage it has at any one time stays within the budget,
   setting *ALLOCATED to the most. Returns whether normalization
   succeeded. */
static bool normalize_and_read_xv (const dds_topic_descriptor_t *td, unsigned char *data, uint32_t size, enum dds_cdr_enc_version xv, bool key, uint64_t *allocated)
{
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, td), DDS_RETCODE_OK);
  uint32_t actsize;
  const enum dds_stream_normalize_result res = dds_stream_normalize (data, size, false, xv, &desc, key, &actsize);
  CU_ASSERT_FATAL (res == DDS_STREAM_NORMALIZE_SUCCESS || res == DDS_STREAM_NORMALIZE_ERROR);
  if (res == DDS_STREAM_NORMALIZE_SUCCESS)
  {
    dds_istream_t is;
    dds_istream_init_well_formed (&is, actsize, data, xv);
    void *sample = ddsrt_calloc (1, desc.size);
    live = peak = 0;
    if (key)
      CU_ASSERT_FATAL (dds_stream_read_key (&is, sample, &count_alloc, &desc));
    else
      dds_stream_read_sample (&is, sample, &count_alloc, &desc);
    CU_ASSERT_LEQ (peak, budget (size));
    if (allocated)
      *allocated = peak;
    dds_stream_free_sample (sample, &count_alloc, desc.ops.ops);
    ddsrt_free (sample);
  }
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  return res == DDS_STREAM_NORMALIZE_SUCCESS;
}

/* See normalize_and_read_xv, for XCDR2 */
static bool normalize_and_read (const dds_topic_descriptor_t *td, unsigned char *data, uint32_t size, bool key, uint64_t *allocated)
{
  return normalize_and_read_xv (td, data, size, DDSI_RTPS_CDR_ENC_VERSION_2, key, allocated);
}

/* XCDR2 of an appendable struct with a sequence of N elements that are each
   a copy of the ELEMSZ bytes at ELEM, as SIZE bytes, little-endian. The
   elements need a DHEADER for the sequence, and ELEMSZ must be a multiple of
   4, so that there is no padding. */
static unsigned char *seq_data (const void *elem, uint32_t elemsz, uint32_t n, uint32_t *size)
{
  assert (elemsz % 4 == 0);
  const uint32_t content = 4 + n * elemsz;
  *size = 8 + content;
  unsigned char *data = ddsrt_malloc (*size);
  const uint32_t hdr[3] = { 4 + content, content, n };
  memcpy (data, hdr, sizeof (hdr));
  for (uint32_t i = 0; i < n; i++)
    memcpy (data + sizeof (hdr) + i * elemsz, elem, elemsz);
  return data;
}

/* The largest number of elements of ELEMSZ bytes in the serialized form and
   NATIVESZ bytes in memory in the data of seq_data that the budget allows,
   with a buffer of N * NATIVESZ + 16 bytes and EXTRA more for each element,
   or UINT32_MAX if that does not bound them */
static uint32_t seq_limit (uint32_t elemsz, uint64_t nativesz, uint64_t extra)
{
  const uint64_t per = nativesz + extra, per_budget = (uint64_t) DDS_STREAM_SAMPLE_STORAGE_FACTOR * elemsz;
  if (per <= per_budget)
    return UINT32_MAX;
  return (uint32_t) ((budget (12) - ALLOCATION_COST) / (per - per_budget));
}

static bool seq_ok (const dds_topic_descriptor_t *td, const void *elem, uint32_t elemsz, uint32_t n, uint64_t *allocated)
{
  uint32_t size;
  unsigned char *data = seq_data (elem, elemsz, n, &size);
  const bool ok = normalize_and_read (td, data, size, false, allocated);
  ddsrt_free (data);
  return ok;
}

/* Sequences of elements that are much larger in memory than in the
   serialized form are bounded, whether the data have all members or not */
CU_Test (ddsc_cdrstream_storage, large_elements)
{
  static const uint32_t bstr[2] = { 4, 0x00636261 }; /* "abc" */
  static const uint32_t ucase[2] = { 2, 7 };
  static const uint32_t ei[2] = { 4, 7 };
  const struct { const char *name; const dds_topic_descriptor_t *td; const uint32_t *elem; uint64_t nativesz; } tests[] = {
    { "bounded string", &CdrStreamStorage_SeqBStr_desc, bstr, 32768 },
    { "union", &CdrStreamStorage_SeqU_desc, ucase, sizeof (CdrStreamStorage_U) },
    { "older writer", &CdrStreamStorage_SeqEI_desc, ei, sizeof (CdrStreamStorage_EI) }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    const uint32_t limit = seq_limit (8, tests[i].nativesz, 0);
    tprintf ("%s: limit %"PRIu32"\n", tests[i].name, limit);
    CU_ASSERT_FATAL (limit > 500 && limit < 600);
    uint64_t allocated = 0;
    CU_ASSERT (seq_ok (tests[i].td, tests[i].elem, 8, limit, &allocated));
    /* the buffer is all reading allocates */
    CU_ASSERT_EQ (allocated, limit * tests[i].nativesz + ALLOCATION_COST);
    CU_ASSERT (!seq_ok (tests[i].td, tests[i].elem, 8, limit + 1, NULL));
    CU_ASSERT (!seq_ok (tests[i].td, tests[i].elem, 8, 4000, NULL));
  }
}

/* Elements that are at most 64 times as large in memory as in the serialized
   form are not bounded beyond what the size of the sample bounds, here of
   elements of 8 bytes that take 512 bytes, strings of three characters that
   take a pointer and an allocation, and external members of 4 bytes */
CU_Test (ddsc_cdrstream_storage, small_elements)
{
  static const uint32_t e512[2] = { 4, 7 };
  static const uint32_t str[2] = { 4, 0x00636261 }; /* "abc" */
  static const uint32_t ex4[1] = { 7 };
  CU_ASSERT_EQ_FATAL (sizeof (CdrStreamStorage_E512), 512);
  CU_ASSERT_EQ (seq_limit (8, sizeof (CdrStreamStorage_E512), 0), UINT32_MAX);
  CU_ASSERT (seq_ok (&CdrStreamStorage_SeqE512_desc, e512, 8, 100000, NULL));
  CU_ASSERT_EQ (seq_limit (8, sizeof (char *), 4 + ALLOCATION_COST), UINT32_MAX);
  CU_ASSERT (seq_ok (&CdrStreamStorage_SeqStr_desc, str, 8, 1000000, NULL));
  CU_ASSERT_EQ (seq_limit (4, sizeof (CdrStreamStorage_EX4), sizeof (int32_t) + ALLOCATION_COST), UINT32_MAX);
  CU_ASSERT (seq_ok (&CdrStreamStorage_SeqEX4_desc, ex4, 4, 1000000, NULL));
}

/* A serialized key is bounded in the same way */
CU_Test (ddsc_cdrstream_storage, key)
{
  /* final: sequence DHEADER, length, strings "abc" */
  const uint32_t per = 4096 - DDS_STREAM_SAMPLE_STORAGE_FACTOR * 8;
  const uint32_t limit = (uint32_t) ((budget (8) - ALLOCATION_COST) / per);
  for (uint32_t n = limit; n <= limit + 1; n++)
  {
    const uint32_t size = 8 + 8 * n;
    uint32_t *data = ddsrt_malloc (size);
    data[0] = 4 + 8 * n;
    data[1] = n;
    for (uint32_t i = 0; i < n; i++)
    {
      data[2 + 2 * i] = 4;
      data[3 + 2 * i] = 0x00636261;
    }
    uint64_t allocated = 0;
    CU_ASSERT_EQ (normalize_and_read (&CdrStreamStorage_KeyBStr_desc, (unsigned char *) data, size, true, &allocated), n == limit);
    if (n == limit)
      CU_ASSERT_EQ (allocated, (uint64_t) n * 4096 + ALLOCATION_COST);
    ddsrt_free (data);
  }
}

/* Elements of which reading constructs a default value that allocates
   much more than the bytes of the element: the member that an older writer
   of an appendable or mutable struct does not send and the case of a union
   that the data do not have, and an element or a member of which reading
   constructs the default value because something in it cannot be
   constructed */
CU_Test (ddsc_cdrstream_storage, default_values)
{
  const uint64_t x = sizeof (CdrStreamStorage_Big) + ALLOCATION_COST;
  static const uint32_t ex[] = { 4, 7 };
  static const uint32_t mx_empty[] = { 0 };
  static const uint32_t mx_v[] = { 8, 0x20000000, 7 };
  static const uint32_t ua[] = { 4, 1 };
  static const uint32_t um[] = { 8, 0x20000000, 1 };
  /* "abcd" for a string<3>, and case 1 of a union with an external member
     in the default case */
  static const uint32_t ef[] = { 5, 0x64636261, 0, 1, 7 };
  static const uint32_t mf[] = { 24, 7, 5, 0x64636261, 0, 1, 7 };
  const struct { const char *name; const dds_topic_descriptor_t *td; const uint32_t *elem; uint32_t elemsz; uint64_t nativesz; } tests[] = {
    { "appendable", &CdrStreamStorage_SeqEX_desc, ex, sizeof (ex), sizeof (CdrStreamStorage_EX) },
    { "mutable empty", &CdrStreamStorage_SeqMX_desc, mx_empty, sizeof (mx_empty), sizeof (CdrStreamStorage_MX) },
    { "mutable", &CdrStreamStorage_SeqMX_desc, mx_v, sizeof (mx_v), sizeof (CdrStreamStorage_MX) },
    { "appendable union", &CdrStreamStorage_SeqUA_desc, ua, sizeof (ua), sizeof (CdrStreamStorage_UA) },
    { "mutable union", &CdrStreamStorage_SeqUM_desc, um, sizeof (um), sizeof (CdrStreamStorage_UM) },
    { "element failure", &CdrStreamStorage_SeqEF_desc, ef, sizeof (ef), sizeof (CdrStreamStorage_EF) },
    { "member failure", &CdrStreamStorage_SeqMF_desc, mf, sizeof (mf), sizeof (CdrStreamStorage_MF) }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    const uint32_t limit = seq_limit (tests[i].elemsz, tests[i].nativesz, x);
    tprintf ("%s: limit %"PRIu32"\n", tests[i].name, limit);
    CU_ASSERT_FATAL (limit > 400 && limit < 600);
    uint64_t allocated = 0;
    CU_ASSERT (seq_ok (tests[i].td, tests[i].elem, tests[i].elemsz, limit, &allocated));
    /* the buffer and the external member of each element */
    CU_ASSERT_EQ (allocated, limit * (tests[i].nativesz + x) + ALLOCATION_COST);
    CU_ASSERT (!seq_ok (tests[i].td, tests[i].elem, tests[i].elemsz, limit + 1, NULL));
    CU_ASSERT (!seq_ok (tests[i].td, tests[i].elem, tests[i].elemsz, 8000, NULL));
  }
}

/* The same for the mutable types in XCDR1, which encodes them as parameter
   lists, as a final struct with a sequence of N elements of the ELEMSZ bytes
   at ELEM */
CU_Test (ddsc_cdrstream_storage, default_values_xcdr1)
{
  const uint64_t x = sizeof (CdrStreamStorage_Big) + ALLOCATION_COST;
  /* parameter headers: id in the low 16 bits, length in the high 16 bits */
  const uint32_t list_end = DDS_XCDR1_PL_SHORT_PID_LIST_END;
  const uint32_t mx_empty[] = { list_end };
  const uint32_t mx_v[] = { 4u << 16, 7, list_end };
  const uint32_t um[] = { 4u << 16, 1, list_end };
  const uint32_t um_other[] = { 4u << 16, 5, list_end };
  const struct { const char *name; const dds_topic_descriptor_t *td; const uint32_t *elem; uint32_t elemsz; uint64_t nativesz; uint64_t extra; } tests[] = {
    { "mutable empty", &CdrStreamStorage_FSeqMX_desc, mx_empty, sizeof (mx_empty), sizeof (CdrStreamStorage_MX), x },
    { "mutable", &CdrStreamStorage_FSeqMX_desc, mx_v, sizeof (mx_v), sizeof (CdrStreamStorage_MX), x },
    { "mutable union", &CdrStreamStorage_FSeqUM_desc, um, sizeof (um), sizeof (CdrStreamStorage_UM), x },
    /* no case for 5, and so nothing to construct */
    { "mutable union other", &CdrStreamStorage_FSeqUM_desc, um_other, sizeof (um_other), sizeof (CdrStreamStorage_UM), 0 }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    const uint64_t per = tests[i].nativesz + tests[i].extra, per_budget = (uint64_t) DDS_STREAM_SAMPLE_STORAGE_FACTOR * tests[i].elemsz;
    const uint32_t limit = (per <= per_budget) ? 1000 : (uint32_t) ((budget (4) - ALLOCATION_COST) / (per - per_budget));
    tprintf ("%s: limit %"PRIu32"\n", tests[i].name, limit);
    for (uint32_t n = limit; n <= limit + 1; n++)
    {
      const uint32_t size = 4 + n * tests[i].elemsz;
      unsigned char *data = ddsrt_malloc (size);
      memcpy (data, &n, 4);
      for (uint32_t k = 0; k < n; k++)
        memcpy (data + 4 + k * tests[i].elemsz, tests[i].elem, tests[i].elemsz);
      uint64_t allocated = 0;
      const bool ok = normalize_and_read_xv (tests[i].td, data, size, DDSI_RTPS_CDR_ENC_VERSION_1, false, &allocated);
      ddsrt_free (data);
      if (per <= per_budget || n == limit)
      {
        CU_ASSERT (ok);
        /* the buffer and what each element constructs */
        CU_ASSERT_EQ (allocated, n * per + ALLOCATION_COST);
      }
      else
      {
        CU_ASSERT (!ok);
      }
    }
  }
}

/* The default values of the members of a mutable struct that are in the
   data are not counted on top of what reading the data allocates, which
   counting exactly what reading allocates checks. Elements that allocate
   at most 64 times their size are accepted, also when they are many and
   need far more than the base. */
CU_Test (ddsc_cdrstream_storage, mutable_present)
{
  /* a = "abc", b and c absent */
  static const uint32_t ms[] = { 16, 0x40000000, 8, 4, 0x00636261 };
  const uint64_t str = 1 + ALLOCATION_COST;
  const uint64_t per = sizeof (CdrStreamStorage_MS) + 2 * str + 4 + ALLOCATION_COST;
  const uint32_t n = (uint32_t) (2 * DDS_STREAM_SAMPLE_STORAGE_BASE / per);
  CU_ASSERT_EQ (seq_limit (sizeof (ms), sizeof (CdrStreamStorage_MS), 2 * str + 4 + ALLOCATION_COST), UINT32_MAX);
  uint64_t allocated = 0;
  CU_ASSERT (seq_ok (&CdrStreamStorage_SeqMS_desc, ms, sizeof (ms), n, &allocated));
  CU_ASSERT_EQ (allocated, n * per + ALLOCATION_COST);
}

/* XCDR2 of a value of R { int32 v; sequence<R> c; @external Big x; }
   nesting DEPTH deep, with NLEAF elements of only v at the deepest level,
   as SIZE bytes */
static uint32_t *r_data (uint32_t depth, uint32_t nleaf, uint32_t *size)
{
  const uint32_t words = 4 * depth + 2 * nleaf;
  uint32_t *data = ddsrt_malloc (words * sizeof (*data));
  uint32_t *p = data;
  for (uint32_t d = 0; d < depth; d++)
  {
    const uint32_t rest = words - (uint32_t) (p - data);
    p[0] = 4 * (rest - 1);
    p[1] = d;
    p[2] = 4 * (rest - 3);
    p[3] = (d + 1 < depth) ? 1 : nleaf;
    p += 4;
  }
  for (uint32_t i = 0; i < nleaf; i++)
  {
    p[0] = 4;
    p[1] = i;
    p += 2;
  }
  *size = words * sizeof (*data);
  return data;
}

/* The budget is for the whole sample, at any depth, up to the deepest that
   normalization allows: with leaf elements, a value DEPTH deep nests DEPTH
   values in the top-level one */
CU_Test (ddsc_cdrstream_storage, nested)
{
  const uint32_t depths[] = { 1, 10, 60, DDS_MAX_SAMPLE_NESTING_DEPTH };
  for (size_t i = 0; i < sizeof (depths) / sizeof (depths[0]); i++)
  {
    tprintf ("depth %"PRIu32"\n", depths[i]);
    const uint32_t ns[] = { 100, 1000 };
    for (size_t j = 0; j < sizeof (ns) / sizeof (ns[0]); j++)
    {
      uint32_t size;
      uint32_t *data = r_data (depths[i], ns[j], &size);
      uint64_t allocated = 0;
      CU_ASSERT_EQ (normalize_and_read (&CdrStreamStorage_R_desc, (unsigned char *) data, size, false, &allocated), ns[j] == 100);
      if (ns[j] == 100)
      {
        /* x at each level and in each element, and the sequence buffers */
        const uint64_t x = sizeof (CdrStreamStorage_Big) + ALLOCATION_COST;
        CU_ASSERT_EQ (allocated, (depths[i] + ns[j]) * x + (depths[i] - 1 + ns[j]) * sizeof (CdrStreamStorage_R) + depths[i] * ALLOCATION_COST);
      }
      ddsrt_free (data);
    }
  }

  /* One deeper is refused for its depth, though it is within the budget */
  uint32_t size;
  uint32_t *data = r_data (DDS_MAX_SAMPLE_NESTING_DEPTH + 1, 100, &size);
  const uint64_t x = sizeof (CdrStreamStorage_Big) + ALLOCATION_COST;
  CU_ASSERT_LT ((DDS_MAX_SAMPLE_NESTING_DEPTH + 1 + 100) * x + (DDS_MAX_SAMPLE_NESTING_DEPTH + 100) * sizeof (CdrStreamStorage_R) + (DDS_MAX_SAMPLE_NESTING_DEPTH + 1) * ALLOCATION_COST, budget (size));
  CU_ASSERT (!normalize_and_read (&CdrStreamStorage_R_desc, (unsigned char *) data, size, false, NULL));
  ddsrt_free (data);
}

/* A reader drops a sample that exceeds the budget, and takes the others */
#define DDS_DOMAINID_PUB 0
#define DDS_DOMAINID_SUB 1
#define DDS_CONFIG "${CYCLONEDDS_URI}${CYCLONEDDS_URI:+,}<Discovery><ExternalDomainId>0</ExternalDomainId></Discovery>"

static void older_writer (const dds_topic_descriptor_t *rd_desc, uint32_t n_small, uint32_t n_large, bool large_dropped)
{
  /* N_SMALL elements, N_LARGE, then N_SMALL again: the reader gets the first
     and the last, and the second if not LARGE_DROPPED */
  char *conf_pub = ddsrt_expand_envvars (DDS_CONFIG, DDS_DOMAINID_PUB);
  char *conf_sub = ddsrt_expand_envvars (DDS_CONFIG, DDS_DOMAINID_SUB);
  const dds_entity_t dom_pub = dds_create_domain (DDS_DOMAINID_PUB, conf_pub);
  CU_ASSERT_GT_FATAL (dom_pub, 0);
  const dds_entity_t dom_sub = dds_create_domain (DDS_DOMAINID_SUB, conf_sub);
  CU_ASSERT_GT_FATAL (dom_sub, 0);
  ddsrt_free (conf_pub);
  ddsrt_free (conf_sub);
  const dds_entity_t pp_pub = dds_create_participant (DDS_DOMAINID_PUB, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp_pub, 0);
  const dds_entity_t pp_sub = dds_create_participant (DDS_DOMAINID_SUB, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp_sub, 0);
  char name[100];
  create_unique_topic_name ("ddsc_cdrstream_storage", name, sizeof (name));
  const dds_entity_t tp_pub = dds_create_topic (pp_pub, &CdrStreamStorage_Old_desc, name, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp_pub, 0);
  const dds_entity_t tp_sub = dds_create_topic (pp_sub, rd_desc, name, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp_sub, 0);
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (10));
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2 });
  const dds_entity_t wr = dds_create_writer (pp_pub, tp_pub, qos, NULL);
  CU_ASSERT_GT_FATAL (wr, 0);
  const dds_entity_t rd = dds_create_reader (pp_sub, tp_sub, qos, NULL);
  CU_ASSERT_GT_FATAL (rd, 0);
  dds_delete_qos (qos);
  sync_reader_writer (pp_sub, rd, pp_pub, wr);

  const uint32_t ns[] = { n_small, n_large, n_small };
  for (size_t i = 0; i < sizeof (ns) / sizeof (ns[0]); i++)
  {
    CdrStreamStorage_Old s = { .s = { ._length = ns[i], ._maximum = ns[i], ._buffer = ddsrt_calloc (ns[i], sizeof (CdrStreamStorage_OldE)) } };
    for (uint32_t j = 0; j < ns[i]; j++)
      s.s._buffer[j].v = (int32_t) i;
    CU_ASSERT_EQ_FATAL (dds_write (wr, &s), DDS_RETCODE_OK);
    ddsrt_free (s.s._buffer);
  }
  CU_ASSERT_EQ_FATAL (dds_wait_for_acks (wr, DDS_SECS (10)), DDS_RETCODE_OK);

  /* The writer has its acknowledgements, so the reader has had all samples */
  void *raw[3] = { NULL, NULL, NULL };
  dds_sample_info_t si[3];
  const int32_t n = dds_take (rd, raw, si, 3, 3);
  CU_ASSERT_EQ_FATAL (n, large_dropped ? 2 : 3);
  for (int32_t i = 0; i < n; i++)
  {
    /* the struct starts with the sequence in all reader types */
    const dds_sequence_t *seq = raw[i];
    const uint32_t k = (large_dropped && i > 0) ? 2 : (uint32_t) i;
    CU_ASSERT_FATAL (si[i].valid_data);
    CU_ASSERT_EQ (seq->_length, ns[k]);
    CU_ASSERT_EQ (*(const int32_t *) seq->_buffer, (int32_t) k);
  }
  CU_ASSERT_EQ (dds_return_loan (rd, raw, n), DDS_RETCODE_OK);
  dds_delete (dom_sub);
  dds_delete (dom_pub);
}

CU_Test (ddsc_cdrstream_storage, older_writer_inline)
{
  /* 32 KiB for 8 bytes: 100 elements are fine, 1000 are too many */
  CU_ASSERT_FATAL (seq_limit (8, sizeof (CdrStreamStorage_EI), 0) < 1000);
  older_writer (&CdrStreamStorage_NewI_desc, 100, 1000, true);
}

CU_Test (ddsc_cdrstream_storage, older_writer_default)
{
  /* a default value with 32 KiB for 8 bytes: 100 elements are fine, 1000
     are too many */
  CU_ASSERT_FATAL (seq_limit (8, sizeof (CdrStreamStorage_EX), sizeof (CdrStreamStorage_Big) + ALLOCATION_COST) < 1000);
  older_writer (&CdrStreamStorage_NewX_desc, 100, 1000, true);
}

CU_Test (ddsc_cdrstream_storage, older_writer_ordinary)
{
  /* members that an older writer does not know about of an ordinary kind,
     a string, a sequence, an optional and an external member: fine in a
     sequence of any length */
  const uint64_t def = 1 + ALLOCATION_COST + sizeof (int32_t) + ALLOCATION_COST;
  CU_ASSERT_FATAL (seq_limit (8, sizeof (CdrStreamStorage_ES), def) == UINT32_MAX);
  older_writer (&CdrStreamStorage_NewS_desc, 100, 50000, false);
}
