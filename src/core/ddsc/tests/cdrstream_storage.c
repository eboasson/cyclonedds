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

/* Counts what reading allocates, each allocation as 16 bytes more than its
   size, in a header in front of it */
static uint64_t counted;

static void *count_malloc (size_t size)
{
  counted += size + ALLOCATION_COST;
  char *p = ddsrt_malloc (size + 16);
  memcpy (p, &size, sizeof (size));
  return p + 16;
}

static void *count_realloc (void *ptr, size_t size)
{
  if (ptr == NULL)
    return count_malloc (size);
  counted += size + ALLOCATION_COST;
  char *p = ddsrt_realloc ((char *) ptr - 16, size + 16);
  memcpy (p, &size, sizeof (size));
  return p + 16;
}

static void count_free (void *ptr)
{
  if (ptr != NULL)
    ddsrt_free ((char *) ptr - 16);
}

static const struct dds_cdrstream_allocator count_alloc = { count_malloc, count_realloc, count_free };

/* Normalizes the XCDR2 data DATA of SIZE bytes (just the key if KEY), and if
   that succeeds, reads it with an allocator that counts and checks that it
   stays within the budget. Returns whether normalization succeeded. */
static bool normalize_and_read (const dds_topic_descriptor_t *td, unsigned char *data, uint32_t size, bool key, uint64_t *allocated)
{
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, td), DDS_RETCODE_OK);
  uint32_t actsize;
  const enum dds_stream_normalize_result res = dds_stream_normalize (data, size, false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, key, &actsize);
  CU_ASSERT_FATAL (res == DDS_STREAM_NORMALIZE_SUCCESS || res == DDS_STREAM_NORMALIZE_ERROR);
  if (res == DDS_STREAM_NORMALIZE_SUCCESS)
  {
    dds_istream_t is;
    dds_istream_init_well_formed (&is, actsize, data, DDSI_RTPS_CDR_ENC_VERSION_2);
    void *sample = ddsrt_calloc (1, desc.size);
    counted = 0;
    if (key)
      CU_ASSERT_FATAL (dds_stream_read_key (&is, sample, &count_alloc, &desc));
    else
      dds_stream_read_sample (&is, sample, &count_alloc, &desc);
    CU_ASSERT_LEQ (counted, budget (size));
    if (allocated)
      *allocated = counted;
    dds_stream_free_sample (sample, &count_alloc, desc.ops.ops);
    ddsrt_free (sample);
  }
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  return res == DDS_STREAM_NORMALIZE_SUCCESS;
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

/* A reader drops a sample that exceeds the budget, and takes the others */
#define DDS_DOMAINID_PUB 0
#define DDS_DOMAINID_SUB 1
#define DDS_CONFIG "${CYCLONEDDS_URI}${CYCLONEDDS_URI:+,}<Discovery><ExternalDomainId>0</ExternalDomainId></Discovery>"

static void older_writer (const dds_topic_descriptor_t *rd_desc, uint32_t n_ok, uint32_t n_too_many)
{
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

  /* n_ok elements, too many, then n_ok again: the reader gets the first and
     the last */
  const uint32_t ns[] = { n_ok, n_too_many, n_ok };
  for (size_t i = 0; i < sizeof (ns) / sizeof (ns[0]); i++)
  {
    CdrStreamStorage_Old s = { .s = { ._length = ns[i], ._maximum = ns[i], ._buffer = ddsrt_calloc (ns[i], sizeof (CdrStreamStorage_OldE)) } };
    for (uint32_t j = 0; j < ns[i]; j++)
      s.s._buffer[j].v = (int32_t) i;
    CU_ASSERT_EQ_FATAL (dds_write (wr, &s), DDS_RETCODE_OK);
    ddsrt_free (s.s._buffer);
  }
  CU_ASSERT_EQ_FATAL (dds_wait_for_acks (wr, DDS_SECS (10)), DDS_RETCODE_OK);

  /* The writer has its acknowledgements, so the reader has had all samples,
     and dropped the second */
  void *raw[3] = { NULL, NULL, NULL };
  dds_sample_info_t si[3];
  const int32_t n = dds_take (rd, raw, si, 3, 3);
  CU_ASSERT_EQ_FATAL (n, 2);
  for (int32_t i = 0; i < n; i++)
  {
    /* the struct starts with the sequence in all reader types */
    const dds_sequence_t *seq = raw[i];
    CU_ASSERT_FATAL (si[i].valid_data);
    CU_ASSERT_EQ (seq->_length, n_ok);
    CU_ASSERT_EQ (*(const int32_t *) seq->_buffer, 2 * i);
  }
  CU_ASSERT_EQ (dds_return_loan (rd, raw, n), DDS_RETCODE_OK);
  dds_delete (dom_sub);
  dds_delete (dom_pub);
}

CU_Test (ddsc_cdrstream_storage, older_writer_inline)
{
  /* 32 KiB for 8 bytes: 100 elements are fine, 1000 are too many */
  CU_ASSERT_FATAL (seq_limit (8, sizeof (CdrStreamStorage_EI), 0) < 1000);
  older_writer (&CdrStreamStorage_NewI_desc, 100, 1000);
}
