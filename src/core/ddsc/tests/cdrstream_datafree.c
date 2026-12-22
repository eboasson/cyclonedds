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
#include "dds/ddsc/dds_public_dynamic_type.h"
#include "dds/cdr/dds_cdrstream.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/atomics.h"
#include "dds__cdrstream.h"
#include "test_common.h"
#include "CdrStreamDataFree.h"

/* Values that have nothing in memory or in the serialized form: structs
   without members and structs of such structs. Types that use the same
   empty struct many times have exponentially many such values in a sample,
   and the serializer skips them as a whole. These tests check that the
   result is the same as without skipping, and that deep types take no
   time. */

static const struct dds_cdrstream_allocator *alloc = &dds_cdrstream_default_allocator;

#define FLAGS_ALL DDS_OP_PRIVATE_FLAGS_DATAFREE
#define FLAGS_MEMORY DDS_OP_PRIVATE_FLAG_DATAFREE

struct df_result {
  unsigned char *cdr;
  uint32_t size;
  unsigned char *key;
  uint32_t keysize;
  unsigned char *keyhash;
  uint32_t keyhashsize;
};

static void df_result_fini (struct df_result *r)
{
  ddsrt_free (r->cdr);
  ddsrt_free (r->key);
  ddsrt_free (r->keyhash);
}

static bool df_native_be (void)
{
  return DDSRT_ENDIAN == DDSRT_BIG_ENDIAN;
}

static unsigned char *df_copy (const void *src, uint32_t size)
{
  unsigned char *copy = ddsrt_malloc (size + 1);
  memcpy (copy, src, size);
  return copy;
}

/* Writes SAMPLE in the requested byte order, returning a copy of the CDR,
   or NULL if writing fails */
static unsigned char *df_write (const struct dds_cdrstream_desc *desc, const void *sample, enum dds_cdr_enc_version xv, bool be, uint32_t *size)
{
  dds_ostream_t os;
  bool ok;
  if (be)
  {
    dds_ostreamBE_t osbe;
    dds_ostreamBE_init (&osbe, alloc, 0, xv);
    ok = dds_stream_write_sampleBE (&osbe, alloc, sample, desc);
    os = osbe.x;
  }
  else
  {
    dds_ostreamLE_t osle;
    dds_ostreamLE_init (&osle, alloc, 0, xv);
    ok = dds_stream_write_sampleLE (&osle, alloc, sample, desc);
    os = osle.x;
  }
  unsigned char *copy = NULL;
  if (ok)
  {
    *size = os.m_index;
    copy = df_copy (os.m_buffer, os.m_index);
  }
  dds_ostream_fini (&os, alloc);
  return copy;
}

static void df_normalize_ok (const unsigned char *data, uint32_t size, bool bswap, enum dds_cdr_enc_version xv, const struct dds_cdrstream_desc *desc, bool just_key, uint32_t flags, unsigned char **normalized)
{
  unsigned char *copy = df_copy (data, size);
  uint32_t actsize;
  const enum dds_stream_normalize_result res = dds_stream_normalize_with_flags (copy, size, bswap, xv, desc, just_key, flags, &actsize);
  if (res != DDS_STREAM_NORMALIZE_SUCCESS)
  {
    tprintf ("normalize failed: size %"PRIu32" bswap %d xv %d just_key %d flags %"PRIx32":", size, bswap, (int) xv, just_key, flags);
    for (uint32_t i = 0; i < size; i++)
      printf (" %02x", data[i]);
    printf ("\n");
  }
  CU_ASSERT_EQ_FATAL (res, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ (actsize, size);
  if (normalized)
    *normalized = copy;
  else
    ddsrt_free (copy);
}

/* All operations of the serializer on SAMPLE, checking that they agree with
   one another */
static void df_check (const struct dds_cdrstream_desc *desc, const void *sample, enum dds_cdr_enc_version xv, bool be, bool flagged, struct df_result *res)
{
  uint32_t size;
  unsigned char *data = df_write (desc, sample, xv, be, &size);
  CU_ASSERT_NEQ_FATAL (data, NULL);
  CU_ASSERT_EQ (dds_stream_getsize_sample (sample, desc, xv), size);

  /* also with the exact type, which requires all members of an appendable
     type to be present: without the flags, an empty struct at the end looks
     like it is missing */
  unsigned char *native;
  if (flagged)
    df_normalize_ok (data, size, be != df_native_be (), xv, desc, false, DDS_STREAM_NORMALIZE_PRIVATE_FLAG_EXACT_TYPE, NULL);
  df_normalize_ok (data, size, be != df_native_be (), xv, desc, false, 0, &native);
  ddsrt_free (data);

  dds_ostream_t os;
  dds_ostream_init (&os, alloc, 0, xv);
  CU_ASSERT_FATAL (dds_stream_write_sample (&os, alloc, sample, desc));
  CU_ASSERT_MEMEQ (native, size, os.m_buffer, os.m_index);
  dds_ostream_fini (&os, alloc);

  dds_istream_t is;
  dds_istream_init_well_formed (&is, size, native, xv);
  void *rd = ddsrt_calloc (1, desc->size);
  dds_stream_read_sample (&is, rd, alloc, desc);
  CU_ASSERT_EQ (is.m_index, is.m_size);
  dds_ostream_init (&os, alloc, 0, xv);
  CU_ASSERT_FATAL (dds_stream_write_sample (&os, alloc, rd, desc));
  CU_ASSERT_MEMEQ (native, size, os.m_buffer, os.m_index);
  dds_ostream_fini (&os, alloc);
  dds_stream_free_sample (rd, alloc, desc->ops.ops);
  ddsrt_free (rd);

  dds_ostream_t osk1, osk2;
  dds_istream_init_well_formed (&is, size, native, xv);
  dds_ostream_init (&osk1, alloc, 16, xv);
  CU_ASSERT_FATAL (dds_stream_extract_key_from_data (&is, &osk1, alloc, desc));
  dds_ostream_init (&osk2, alloc, 16, xv);
  CU_ASSERT_FATAL (dds_stream_write_key (&osk2, DDS_CDR_KEY_SERIALIZATION_SAMPLE, alloc, sample, desc));
  CU_ASSERT_MEMEQ (osk1.m_buffer, osk1.m_index, osk2.m_buffer, osk2.m_index);
  CU_ASSERT_EQ (dds_stream_getsize_key (sample, desc, xv), osk2.m_index);
  df_normalize_ok (osk2.m_buffer, osk2.m_index, false, xv, desc, true, 0, NULL);
  dds_istream_init_well_formed (&is, osk2.m_index, osk2.m_buffer, xv);
  rd = ddsrt_calloc (1, desc->size);
  CU_ASSERT (dds_stream_read_key (&is, rd, alloc, desc));
  dds_ostream_t osk3;
  dds_ostream_init (&osk3, alloc, 16, xv);
  CU_ASSERT_FATAL (dds_stream_write_key (&osk3, DDS_CDR_KEY_SERIALIZATION_SAMPLE, alloc, rd, desc));
  CU_ASSERT_MEMEQ (osk2.m_buffer, osk2.m_index, osk3.m_buffer, osk3.m_index);
  dds_ostream_fini (&osk3, alloc);
  dds_stream_free_sample (rd, alloc, desc->ops.ops);
  ddsrt_free (rd);

  char buf[48];
  dds_istream_init_well_formed (&is, osk2.m_index, osk2.m_buffer, xv);
  (void) dds_stream_print_key (&is, desc, buf, sizeof (buf));
  dds_istream_init_well_formed (&is, size, native, xv);
  (void) dds_stream_print_sample (&is, desc, buf, sizeof (buf));
  tprintf ("XCDR%d %s size %"PRIu32": %s\n", xv == DDSI_RTPS_CDR_ENC_VERSION_1 ? 1 : 2, be ? "BE" : "LE", size, buf);

  dds_ostreamBE_t oskh;
  dds_ostreamBE_init (&oskh, alloc, 16, DDSI_RTPS_CDR_ENC_VERSION_2);
  CU_ASSERT_FATAL (dds_stream_write_keyBE (&oskh, DDS_CDR_KEY_SERIALIZATION_KEYHASH, alloc, sample, desc));

  res->cdr = native;
  res->size = size;
  res->key = df_copy (osk2.m_buffer, osk2.m_index);
  res->keysize = osk2.m_index;
  res->keyhash = df_copy (oskh.x.m_buffer, oskh.x.m_index);
  res->keyhashsize = oskh.x.m_index;
  dds_ostream_fini (&osk1, alloc);
  dds_ostream_fini (&osk2, alloc);
  dds_ostreamBE_fini (&oskh, alloc);
}

static void df_result_eq (const struct df_result *a, const struct df_result *b)
{
  CU_ASSERT_MEMEQ (a->cdr, a->size, b->cdr, b->size);
  CU_ASSERT_MEMEQ (a->key, a->keysize, b->key, b->keysize);
  CU_ASSERT_MEMEQ (a->keyhash, a->keyhashsize, b->keyhash, b->keyhashsize);
}

/* Removes the flags from the instructions of DESC, which are those of RAW
   except for the flags, returning the instructions with the flags */
static uint32_t *df_unflag (struct dds_cdrstream_desc *desc, const uint32_t *raw, uint32_t *nflagged)
{
  uint32_t *saved = ddsrt_malloc (desc->ops.nops * sizeof (*desc->ops.ops));
  memcpy (saved, desc->ops.ops, desc->ops.nops * sizeof (*desc->ops.ops));
  *nflagged = 0;
  for (uint32_t i = 0; i < desc->ops.nops; i++)
  {
    if (desc->ops.ops[i] == raw[i])
      continue;
    CU_ASSERT_EQ (DDS_OP (raw[i]), DDS_OP_ADR);
    CU_ASSERT_EQ ((desc->ops.ops[i] ^ raw[i]) & ~DDS_OP_PRIVATE_FLAGS_DATAFREE, 0);
    CU_ASSERT_EQ (raw[i] & DDS_OP_PRIVATE_FLAG_DATAFREE_KEYHASH, 0);
    desc->ops.ops[i] = raw[i];
    (*nflagged)++;
  }
  return saved;
}

static void df_reflag (struct dds_cdrstream_desc *desc, uint32_t *saved)
{
  memcpy (desc->ops.ops, saved, desc->ops.nops * sizeof (*desc->ops.ops));
  ddsrt_free (saved);
}

/* The first ADR instruction of type TYPE, or for TYPE = DDS_OP_VAL_STU the
   first that is a struct member or a collection of structs. The other words
   of the program are small, so a linear search suffices. */
static const uint32_t *df_find_adr (const struct dds_cdrstream_desc *desc, uint32_t type)
{
  for (uint32_t i = 0; i < desc->ops.nops; i++)
  {
    const uint32_t insn = desc->ops.ops[i];
    if (DDS_OP (insn) != DDS_OP_ADR)
      continue;
    if (type == DDS_OP_VAL_STU)
    {
      if (DDS_OP_TYPE (insn) == DDS_OP_VAL_EXT || ((DDS_OP_TYPE (insn) == DDS_OP_VAL_ARR || DDS_OP_TYPE (insn) == DDS_OP_VAL_SEQ) && DDS_OP_SUBTYPE (insn) == DDS_OP_VAL_STU))
        return &desc->ops.ops[i];
    }
    else if (DDS_OP_TYPE (insn) == type)
      return &desc->ops.ops[i];
  }
  CU_ASSERT_FATAL (0);
  return NULL;
}

static uint32_t df_first_flags (const struct dds_cdrstream_desc *desc)
{
  return *df_find_adr (desc, DDS_OP_VAL_STU) & DDS_OP_PRIVATE_FLAGS_DATAFREE;
}

#define DF_ANY UINT32_MAX
#define DF_SKIP (UINT32_MAX - 1)

/* Checks SAMPLE in all supported encodings and byte orders, with and
   without the flags. EXPECT_SIZE is the size in XCDR1 and XCDR2, 0 if not
   supported, DF_ANY if not checked, DF_SKIP to skip the encoding */
static void df_run_desc (struct dds_cdrstream_desc *desc, const uint32_t *raw, const void *sample, const uint32_t expect_size[2], bool compare_unflagged, struct df_result out[2])
{
  const uint32_t reprs = dds_stream_supported_data_representations (desc->ops.ops);
  for (int v = 0; v < 2; v++)
  {
    const enum dds_cdr_enc_version xv = v ? DDSI_RTPS_CDR_ENC_VERSION_2 : DDSI_RTPS_CDR_ENC_VERSION_1;
    const bool supported = (reprs & (v ? DDS_DATA_REPRESENTATION_FLAG_XCDR2 : DDS_DATA_REPRESENTATION_FLAG_XCDR1)) != 0;
    CU_ASSERT_EQ (supported, expect_size[v] != 0);
    memset (&out[v], 0, sizeof (out[v]));
    if (!supported || expect_size[v] == DF_SKIP)
      continue;
    for (int be = 1; be >= 0; be--)
    {
      struct df_result r;
      df_check (desc, sample, xv, be, true, &r);
      if (expect_size[v] != DF_ANY)
        CU_ASSERT_EQ (r.size, expect_size[v]);
      if (compare_unflagged)
      {
        uint32_t nflagged;
        uint32_t *saved = df_unflag (desc, raw, &nflagged);
        CU_ASSERT_GT (nflagged, 0);
        struct df_result u;
        df_check (desc, sample, xv, be, false, &u);
        df_result_eq (&r, &u);
        df_result_fini (&u);
        df_reflag (desc, saved);
      }
      if (be)
        df_result_fini (&r);
      else
        out[v] = r;
    }
  }
}

struct df_idl_case {
  const dds_topic_descriptor_t *desc;
  const void *sample;
  uint32_t size[2];
  uint32_t flags;     /* expected flags of the first struct member ... */
  uint32_t flagmask;  /* ... for the bits in this mask */
};

static void df_run_idl (const struct df_idl_case *c, dds_entity_t pp)
{
  tprintf ("%s\n", c->desc->m_typename);
  char name[100];
  create_unique_topic_name ("ddsc_cdrstream_datafree", name, sizeof (name));
  const dds_entity_t tp = dds_create_topic (pp, c->desc, name, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp, 0);
  dds_typeinfo_t *ti;
  CU_ASSERT_EQ_FATAL (dds_get_typeinfo (tp, &ti), DDS_RETCODE_OK);
  dds_topic_descriptor_t *tbdesc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, pp, ti, 0, &tbdesc), DDS_RETCODE_OK);
  dds_free_typeinfo (ti);

  struct dds_cdrstream_desc desc, tb;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, c->desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&tb, tbdesc), DDS_RETCODE_OK);
  CU_ASSERT_EQ ((df_first_flags (&desc) & c->flagmask), c->flags);
  CU_ASSERT_EQ ((df_first_flags (&tb) & c->flagmask), c->flags);
  /* the flags are only in the copy of the instructions */
  for (uint32_t i = 0; i < c->desc->m_nops; i++)
    if (DDS_OP (c->desc->m_ops[i]) == DDS_OP_ADR && DDS_OP_TYPE (c->desc->m_ops[i]) == DDS_OP_VAL_EXT)
      CU_ASSERT_EQ (c->desc->m_ops[i] & DDS_OP_PRIVATE_FLAG_DATAFREE_KEYHASH, 0);

  struct df_result r[2], rtb[2];
  df_run_desc (&desc, c->desc->m_ops, c->sample, c->size, true, r);
  df_run_desc (&tb, tbdesc->m_ops, c->sample, c->size, true, rtb);
  for (int v = 0; v < 2; v++)
  {
    if (c->size[v] == 0)
      continue;
    df_result_eq (&r[v], &rtb[v]);
    df_result_fini (&r[v]);
    df_result_fini (&rtb[v]);
  }

  dds_cdrstream_desc_fini (&desc, alloc);
  dds_cdrstream_desc_fini (&tb, alloc);
  dds_delete (tp);
  dds_delete_topic_descriptor (tbdesc);
}

#define D(n) CdrStreamDataFree_ ## n

CU_Test (ddsc_cdrstream_datafree, idl)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  const uint32_t no_xcdr = DDS_OP_PRIVATE_FLAG_DATAFREE_XCDR1 | DDS_OP_PRIVATE_FLAG_DATAFREE_XCDR2;
  D(L10) *l10 = D(L10__alloc) ();
  const struct df_idl_case cases[] = {
    { &D(TF_desc), &(D(TF)) { .v = 1, .w = 2 }, { 6, 6 }, FLAGS_ALL, FLAGS_ALL },
    { &D(TP_desc), &(D(TP)) { .v = 1, .w = 2 }, { 6, 10 }, FLAGS_ALL, FLAGS_ALL },
    { &D(TM_desc), &(D(TM)) { .v = 1, .w = 2 }, { 48, 26 }, FLAGS_ALL, FLAGS_ALL },
    { &D(TK_desc), &(D(TK)) { .v = 1, .w = 2 }, { 6, 6 }, FLAGS_ALL, FLAGS_ALL },
    /* the headers of A4 make it exponential in XCDR2, also in the key hash
       as there is no key holder layout for a key member that is a struct */
    { &D(TKA_desc), &(D(TKA)) { .v = 1, .w = 2 }, { 0, 134 }, FLAGS_MEMORY, FLAGS_ALL },
    { &D(TO_desc), &(D(TO)) { .v = 1, .w = 2 }, { 18, 8 }, 0, FLAGS_ALL },
    { &D(TO_desc), &(D(TO)) { .v = 1, .m = l10, .w = 2 }, { 18, 8 }, 0, FLAGS_ALL },
    { &D(TE_desc), &(D(TE)) { .v = 1, .m = l10, .w = 2 }, { 6, 6 }, 0, FLAGS_ALL },
    { &D(TPA_desc), &(D(TPA)) { .v = 1, .w = 2 }, { 0, 8198 }, FLAGS_MEMORY, FLAGS_MEMORY | no_xcdr },
    { &D(TPT_desc), &(D(TPT)) { .v = 1 }, { 4, 8 }, FLAGS_ALL, FLAGS_ALL },
    /* a union always has a discriminator, the case has the flags */
    { &D(TU_desc), &(D(TU)) { .v = 1, .m = { ._d = 1 }, .w = 2 }, { 8, 8 }, 0, FLAGS_ALL },
    { &D(TU_desc), &(D(TU)) { .v = 1, .m = { ._d = 2, ._u.i = 3 }, .w = 2 }, { 14, 14 }, 0, FLAGS_ALL }
  };
  for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); i++)
    df_run_idl (&cases[i], pp);
  dds_free (l10);
  dds_delete (pp);
}

#undef D

/* Types built with the dynamic type API */

enum df_shape {
  DF_PAIR,     /* L(k) { L(k-1) a; L(k-1) b; } */
  DF_ARRAY,    /* L(k) { L(k-1) a[2]; } */
  DF_DERIVED   /* L(k) : L(k-1) { L(k-1) ak; } */
};

static dds_dynamic_type_t df_level (dds_entity_t pp, const char *prefix, int depth, enum df_shape shape, enum dds_dynamic_type_extensibility ext)
{
  char name[32];
  (void) snprintf (name, sizeof (name), "%s0", prefix);
  dds_dynamic_type_t l = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&l, ext), DDS_RETCODE_OK);
  for (int k = 1; k <= depth; k++)
  {
    (void) snprintf (name, sizeof (name), "%s%d", prefix, k);
    dds_dynamic_type_descriptor_t d = { .kind = DDS_DYNAMIC_STRUCTURE, .name = name };
    if (shape == DF_DERIVED)
      d.base_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&l));
    dds_dynamic_type_t n = dds_dynamic_type_create (pp, d);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&n, ext), DDS_RETCODE_OK);
    if (shape == DF_ARRAY)
    {
      const uint32_t bound = 2;
      (void) snprintf (name, sizeof (name), "%s%d_a", prefix, k);
      dds_dynamic_type_t arr = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) {
        .kind = DDS_DYNAMIC_ARRAY, .name = name, .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&l)), .bounds = &bound, .num_bounds = 1 });
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&n, DDS_DYNAMIC_MEMBER (arr, "a")), DDS_RETCODE_OK);
    }
    else if (shape == DF_DERIVED)
    {
      /* names must differ from those in the base types */
      (void) snprintf (name, sizeof (name), "a%d", k);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&n, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&l), name)), DDS_RETCODE_OK);
    }
    else
    {
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&n, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&l), "a")), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&n, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&l), "b")), DDS_RETCODE_OK);
    }
    dds_dynamic_type_unref (&l);
    l = n;
  }
  return l;
}

enum df_member {
  DFM_PLAIN,
  DFM_KEY,
  DFM_SEQUENCE,
  DFM_KEY_SEQUENCE,
  DFM_UNION,
  DFM_BASE
};

/* T { @key int32 v; <member> m; }, with M of type L, or T : L { int32 v; } */
static dds_dynamic_type_t df_top (dds_entity_t pp, dds_dynamic_type_t l, enum df_member member, enum dds_dynamic_type_extensibility ext)
{
  dds_dynamic_type_descriptor_t d = { .kind = DDS_DYNAMIC_STRUCTURE, .name = "T" };
  if (member == DFM_BASE)
    d.base_type = DDS_DYNAMIC_TYPE_SPEC (l);
  dds_dynamic_type_t t = dds_dynamic_type_create (pp, d);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&t, ext), DDS_RETCODE_OK);
  /* a derived type cannot add keys, and its member ids follow those of the
     base type */
  if (member == DFM_BASE)
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "v")), DDS_RETCODE_OK);
  else
  {
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "v", 1)), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&t, 1, true), DDS_RETCODE_OK);
  }
  switch (member)
  {
    case DFM_PLAIN: case DFM_KEY:
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_ID (l, "m", 2)), DDS_RETCODE_OK);
      if (member == DFM_KEY)
        CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&t, 2, true), DDS_RETCODE_OK);
      break;
    case DFM_SEQUENCE: case DFM_KEY_SEQUENCE: {
      dds_dynamic_type_t s = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) {
        .kind = DDS_DYNAMIC_SEQUENCE, .name = "S", .element_type = DDS_DYNAMIC_TYPE_SPEC (l) });
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_ID (s, "m", 2)), DDS_RETCODE_OK);
      if (member == DFM_KEY_SEQUENCE)
        CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&t, 2, true), DDS_RETCODE_OK);
      break;
    }
    case DFM_UNION: {
      dds_dynamic_type_t u = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) {
        .kind = DDS_DYNAMIC_UNION, .name = "U", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT8) });
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&u, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER (l, "l", 1, ((int32_t[]) { 1 }))), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "i", 1, ((int32_t[]) { 2 }))), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_ID (u, "m", 2)), DDS_RETCODE_OK);
      break;
    }
    case DFM_BASE:
      break;
  }
  return t;
}

struct df_tb {
  dds_typeinfo_t *ti;
  dds_topic_descriptor_t *td;
  struct dds_cdrstream_desc desc;
};

static void df_tb_init (struct df_tb *tb, dds_entity_t pp, dds_dynamic_type_t *t)
{
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (t, &tb->ti), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, pp, tb->ti, 0, &tb->td), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&tb->desc, tb->td), DDS_RETCODE_OK);
  dds_dynamic_type_unref (t);
}

static void df_tb_fini (struct df_tb *tb)
{
  dds_cdrstream_desc_fini (&tb->desc, alloc);
  dds_delete_topic_descriptor (tb->td);
  dds_free_typeinfo (tb->ti);
}

struct df_tb_case {
  const char *name;
  enum df_shape shape;
  enum dds_dynamic_type_extensibility lext, text;
  enum df_member member;
  uint32_t size[2];
};

/* A sample with 1234 in V, and for a sequence in M three elements */
static void *df_tb_sample (const struct dds_cdrstream_desc *desc, enum df_member member)
{
  static unsigned char elems[8];
  char *sample = ddsrt_calloc (1, desc->size);
  memcpy (sample, &(int32_t) { 1234 }, sizeof (int32_t));
  if (member == DFM_SEQUENCE || member == DFM_KEY_SEQUENCE)
  {
    dds_sequence_t *seq = (dds_sequence_t *) (sample + df_find_adr (desc, DDS_OP_VAL_SEQ)[1]);
    seq->_length = seq->_maximum = 3;
    seq->_buffer = elems;
  }
  return sample;
}

static void df_run_tb (dds_entity_t pp, const struct df_tb_case *c, int depth, bool compare_unflagged)
{
  tprintf ("%s depth %d\n", c->name, depth);
  dds_dynamic_type_t l = df_level (pp, "L", depth, c->shape, c->lext);
  dds_dynamic_type_t t = df_top (pp, l, c->member, c->text);
  struct df_tb tb;
  df_tb_init (&tb, pp, &t);
  char *sample = df_tb_sample (&tb.desc, c->member);
  if (c->member == DFM_UNION)
  {
    /* select the case with the empty struct */
    sample[df_find_adr (&tb.desc, DDS_OP_VAL_UNI)[1]] = 1;
  }
  struct df_result r[2];
  df_run_desc (&tb.desc, tb.td->m_ops, sample, c->size, compare_unflagged, r);
  for (int v = 0; v < 2; v++)
    df_result_fini (&r[v]);
  ddsrt_free (sample);
  df_tb_fini (&tb);
}

#define F DDS_DYNAMIC_TYPE_EXT_FINAL
#define A DDS_DYNAMIC_TYPE_EXT_APPENDABLE
#define M DDS_DYNAMIC_TYPE_EXT_MUTABLE

/* Types with 2^30 empty structs */
CU_Test (ddsc_cdrstream_datafree, deep, .timeout = 60)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  const struct df_tb_case cases[] = {
    { "final", DF_PAIR, F, F, DFM_PLAIN, { 4, 4 } },
    { "appendable", DF_PAIR, F, A, DFM_PLAIN, { 4, 8 } },
    { "mutable", DF_PAIR, F, M, DFM_PLAIN, { 32, 20 } },
    { "key", DF_PAIR, F, F, DFM_KEY, { 4, 4 } },
    { "appendable key", DF_PAIR, F, A, DFM_KEY, { 4, 8 } },
    { "mutable key", DF_PAIR, F, M, DFM_KEY, { 32, 20 } },
    { "sequence", DF_PAIR, F, F, DFM_SEQUENCE, { 8, 12 } },
    { "union", DF_PAIR, F, F, DFM_UNION, { 5, 5 } },
    { "base", DF_PAIR, F, F, DFM_BASE, { 4, 4 } },
    { "derived", DF_DERIVED, F, F, DFM_PLAIN, { 4, 4 } },
    /* arrays of structs have a header in XCDR2, which makes the size
       exponential: 4 + 4 * (2^5 - 2) at depth 4 */
    { "array", DF_ARRAY, F, F, DFM_PLAIN, { 4, 64 } }
  };
  for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); i++)
  {
    struct df_tb_case c = cases[i];
    df_run_tb (pp, &c, 4, true);
    if (c.shape == DF_ARRAY)
      c.size[1] = DF_SKIP;
    df_run_tb (pp, &c, 30, false);
  }
  dds_delete (pp);
}

/* Members missing from the data, so that reading constructs their default
   values: appendable and mutable empty structs do have something in the
   serialized form, but not in memory */
CU_Test (ddsc_cdrstream_datafree, defaults, .timeout = 60)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  const struct {
    enum dds_dynamic_type_extensibility lext, text;
    unsigned char data[12];
    uint32_t size;
  } cases[] = {
    { A, A, { 4,0,0,0, 0xd2,0x04,0,0 }, 8 },
    { M, A, { 4,0,0,0, 0xd2,0x04,0,0 }, 8 },
    { A, M, { 8,0,0,0, 1,0,0,0xa0, 0xd2,0x04,0,0 }, 12 },
    { F, A, { 4,0,0,0, 0xd2,0x04,0,0 }, 8 }
  };
  for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); i++)
  {
    for (int depth = 2; depth <= 30; depth += 28)
    {
      tprintf ("case %zu depth %d\n", i, depth);
      dds_dynamic_type_t l = df_level (pp, "L", depth, DF_PAIR, cases[i].lext);
      dds_dynamic_type_t t = df_top (pp, l, DFM_PLAIN, cases[i].text);
      struct df_tb tb;
      df_tb_init (&tb, pp, &t);
      CU_ASSERT_NEQ (df_first_flags (&tb.desc) & FLAGS_MEMORY, 0);
      unsigned char data[sizeof (cases[i].data)];
      memcpy (data, cases[i].data, sizeof (data));
      uint32_t actsize;
      CU_ASSERT_EQ_FATAL (dds_stream_normalize (data, cases[i].size, df_native_be (), DDSI_RTPS_CDR_ENC_VERSION_2, &tb.desc, false, &actsize), DDS_STREAM_NORMALIZE_SUCCESS);
      dds_istream_t is;
      dds_istream_init_well_formed (&is, cases[i].size, data, DDSI_RTPS_CDR_ENC_VERSION_2);
      void *rd = ddsrt_calloc (1, tb.desc.size);
      dds_stream_read_sample (&is, rd, alloc, &tb.desc);
      CU_ASSERT_EQ (*(int32_t *) rd, 1234);
      if (cases[i].lext == F)
      {
        /* writing gives the same, but with an appendable or mutable member
           the size is exponential */
        dds_ostream_t os;
        dds_ostream_init (&os, alloc, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
        CU_ASSERT_FATAL (dds_stream_write_sample (&os, alloc, rd, &tb.desc));
        CU_ASSERT_MEMEQ (os.m_buffer, os.m_index, data, cases[i].size);
        dds_ostream_fini (&os, alloc);
      }
      dds_stream_free_sample (rd, alloc, tb.desc.ops.ops);
      ddsrt_free (rd);
      df_tb_fini (&tb);
    }
  }
  dds_delete (pp);
}

/* Data of an appendable type from a writer of an older version of it, with
   only the first member, the key: the members after it are absent, also
   those that would have no bytes in the serialized form */
CU_Test (ddsc_cdrstream_datafree, older_writer)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  enum { DFO_STRUCT, DFO_ARRAY, DFO_SEQUENCE };
  const struct { int kind; bool optional, external; } cases[] = {
    { DFO_STRUCT, false, false },
    { DFO_STRUCT, true, false },
    { DFO_ARRAY, false, false },
    { DFO_ARRAY, true, false },
    { DFO_ARRAY, true, true },
    { DFO_SEQUENCE, false, false },
    { DFO_SEQUENCE, true, false }
  };
  for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); i++)
  {
    tprintf ("case %zu\n", i);
    /* T { @key int32 v; <case> E m; int16 w; } */
    dds_dynamic_type_t e = df_level (pp, "E", 0, DF_PAIR, F);
    dds_dynamic_type_t m;
    switch (cases[i].kind)
    {
      case DFO_ARRAY: {
        const uint32_t bound = 1;
        m = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) {
          .kind = DDS_DYNAMIC_ARRAY, .name = "EA", .element_type = DDS_DYNAMIC_TYPE_SPEC (e), .bounds = &bound, .num_bounds = 1 });
        break;
      }
      case DFO_SEQUENCE:
        m = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) {
          .kind = DDS_DYNAMIC_SEQUENCE, .name = "ES", .element_type = DDS_DYNAMIC_TYPE_SPEC (e) });
        break;
      default:
        m = e;
        break;
    }
    dds_dynamic_type_t t = df_top (pp, m, DFM_PLAIN, A);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_INT16, "w", 3)), DDS_RETCODE_OK);
    if (cases[i].optional)
      CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_optional (&t, 2, true), DDS_RETCODE_OK);
    if (cases[i].external)
      CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_external (&t, 2, true), DDS_RETCODE_OK);
    struct df_tb tb;
    df_tb_init (&tb, pp, &t);
    char *sample = ddsrt_calloc (1, tb.desc.size);
    memcpy (sample, &(int32_t) { 1234 }, sizeof (int32_t));
    const uint32_t reprs = dds_stream_supported_data_representations (tb.desc.ops.ops);
    for (int v = 1; v <= 2; v++)
    {
      const enum dds_cdr_enc_version xv = (v == 1) ? DDSI_RTPS_CDR_ENC_VERSION_1 : DDSI_RTPS_CDR_ENC_VERSION_2;
      if (!(reprs & ((v == 1) ? DDS_DATA_REPRESENTATION_FLAG_XCDR1 : DDS_DATA_REPRESENTATION_FLAG_XCDR2)))
        continue;
      /* a writer of this type sends all members */
      uint32_t size;
      unsigned char *data = df_write (&tb.desc, sample, xv, df_native_be (), &size);
      CU_ASSERT_NEQ_FATAL (data, NULL);
      df_normalize_ok (data, size, false, xv, &tb.desc, false, DDS_STREAM_NORMALIZE_PRIVATE_FLAG_EXACT_TYPE, NULL);
      ddsrt_free (data);
      /* one of the older type only the key, in XCDR2 with a DHEADER */
      const uint32_t old[2] = { 4, 1234 };
      const uint32_t oldsize = (v == 1) ? 4 : 8;
      data = df_copy ((v == 1) ? &old[1] : &old[0], oldsize);
      uint32_t actsize;
      CU_ASSERT_EQ (dds_stream_normalize_with_flags (data, oldsize, false, xv, &tb.desc, false, DDS_STREAM_NORMALIZE_PRIVATE_FLAG_EXACT_TYPE, &actsize), DDS_STREAM_NORMALIZE_ERROR);
      CU_ASSERT_EQ (dds_stream_normalize (data, oldsize, false, xv, &tb.desc, false, &actsize), DDS_STREAM_NORMALIZE_SUCCESS);
      dds_istream_t is;
      dds_istream_init_well_formed (&is, oldsize, data, xv);
      void *rd = ddsrt_calloc (1, tb.desc.size);
      dds_stream_read_sample (&is, rd, alloc, &tb.desc);
      CU_ASSERT_EQ (*(int32_t *) rd, 1234);
      dds_stream_free_sample (rd, alloc, tb.desc.ops.ops);
      ddsrt_free (rd);
      ddsrt_free (data);
    }
    ddsrt_free (sample);
    df_tb_fini (&tb);
  }
  dds_delete (pp);
}

/* Sequences with many elements that have nothing in the serialized form
   still cost time and memory in reading, and the number of such elements in
   a sample is limited: each counts as 16 bytes against the storage budget of
   the sample, as does the buffer, which here has no size */
CU_Test (ddsc_cdrstream_datafree, sequence_budget, .timeout = 60)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  for (int depth = 0; depth <= 30; depth += 30)
  {
    dds_dynamic_type_t l = df_level (pp, "L", depth, DF_PAIR, F);
    dds_dynamic_type_t s = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_SEQUENCE, .name = "S", .element_type = DDS_DYNAMIC_TYPE_SPEC (l) });
    dds_dynamic_type_t t = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "T" });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&t, F), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER (s, "s")), DDS_RETCODE_OK);
    struct df_tb tb;
    df_tb_init (&tb, pp, &t);
    for (int v = 1; v <= 2; v++)
    {
      const uint32_t limit = (uint32_t) ((DDS_STREAM_SAMPLE_STORAGE_BASE + DDS_STREAM_SAMPLE_STORAGE_FACTOR * (v == 1 ? 4u : 8u) - 16u) / 16u);
      const uint32_t lengths[] = { limit, limit + 1, UINT32_MAX };
      for (size_t i = 0; i < sizeof (lengths) / sizeof (lengths[0]); i++)
      {
        tprintf ("depth %d XCDR%d length %"PRIu32"\n", depth, v, lengths[i]);
        uint32_t data[2];
        uint32_t size;
        enum dds_cdr_enc_version xv;
        if (v == 1)
        {
          xv = DDSI_RTPS_CDR_ENC_VERSION_1;
          data[0] = lengths[i];
          size = 4;
        }
        else
        {
          xv = DDSI_RTPS_CDR_ENC_VERSION_2;
          data[0] = 4;
          data[1] = lengths[i];
          size = 8;
        }
        uint32_t actsize;
        const enum dds_stream_normalize_result res = dds_stream_normalize (data, size, false, xv, &tb.desc, false, &actsize);
        CU_ASSERT_EQ (res, (lengths[i] <= limit) ? DDS_STREAM_NORMALIZE_SUCCESS : DDS_STREAM_NORMALIZE_ERROR);
        if (res != DDS_STREAM_NORMALIZE_SUCCESS)
          continue;
        dds_istream_t is;
        dds_istream_init_well_formed (&is, size, data, xv);
        void *rd = ddsrt_calloc (1, tb.desc.size);
        dds_stream_read_sample (&is, rd, alloc, &tb.desc);
        CU_ASSERT_EQ (((dds_sequence_t *) rd)->_length, lengths[i]);
        dds_ostream_t os;
        dds_ostream_init (&os, alloc, 0, xv);
        CU_ASSERT_FATAL (dds_stream_write_sample (&os, alloc, rd, &tb.desc));
        CU_ASSERT_MEMEQ (os.m_buffer, os.m_index, data, size);
        dds_ostream_fini (&os, alloc);
        dds_stream_free_sample (rd, alloc, tb.desc.ops.ops);
        ddsrt_free (rd);
      }
    }
    df_tb_fini (&tb);
  }
  dds_delete (pp);
}

/* L(k) { @external L(k-1) a; @external L(k-1) b; }, optionally also with
   @optional: without it, a value of L(k) has 2^(k+1) - 2 external objects */
static dds_dynamic_type_t df_level_external (dds_entity_t pp, int depth, bool optional)
{
  char name[32];
  dds_dynamic_type_t l = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "X0" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&l, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  for (int k = 1; k <= depth; k++)
  {
    (void) snprintf (name, sizeof (name), "X%d", k);
    dds_dynamic_type_t n = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&n, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
    for (int i = 0; i < 2; i++)
    {
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&n, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&l), i ? "b" : "a")), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_external (&n, DDS_DYNAMIC_MEMBER_ID_AUTO, true), DDS_RETCODE_OK);
      if (optional)
        CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_optional (&n, DDS_DYNAMIC_MEMBER_ID_AUTO, true), DDS_RETCODE_OK);
    }
    dds_dynamic_type_unref (&l);
    l = n;
  }
  return l;
}

/* Whether descriptor initialization accepts type T, which is consumed; if
   it does and DATA is not null, check that the sample in DATA (XCDR2,
   native byte order) reads, writes and frees. The type library accepts T
   regardless, but the type builder refuses what descriptor initialization
   refuses, with the same error. */
static bool df_accepts (dds_entity_t pp, dds_dynamic_type_t *t, const void *data, uint32_t size)
{
  dds_typeinfo_t *ti;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (t, &ti), DDS_RETCODE_OK);
  dds_topic_descriptor_t *td;
  const dds_return_t build_ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, pp, ti, 0, &td);
  dds_dynamic_type_unref (t);
  CU_ASSERT_FATAL (build_ret == DDS_RETCODE_OK || build_ret == DDS_RETCODE_UNSUPPORTED);
  if (build_ret != DDS_RETCODE_OK)
  {
    dds_free_typeinfo (ti);
    return false;
  }
  struct dds_cdrstream_desc desc;
  const dds_return_t ret = dds_cdrstream_desc_from_topic_desc (&desc, td);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  /* creating a topic does the same */
  char name[100];
  create_unique_topic_name ("ddsc_cdrstream_datafree", name, sizeof (name));
  const dds_entity_t tp = dds_create_topic (pp, td, name, NULL, NULL);
  CU_ASSERT_EQ (tp > 0, ret == DDS_RETCODE_OK);
  if (tp > 0)
    dds_delete (tp);
  if (ret == DDS_RETCODE_OK && data)
  {
    unsigned char *copy = df_copy (data, size);
    uint32_t actsize;
    CU_ASSERT_EQ_FATAL (dds_stream_normalize (copy, size, false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actsize), DDS_STREAM_NORMALIZE_SUCCESS);
    dds_istream_t is;
    dds_istream_init_well_formed (&is, size, copy, DDSI_RTPS_CDR_ENC_VERSION_2);
    void *rd = ddsrt_calloc (1, desc.size);
    dds_stream_read_sample (&is, rd, alloc, &desc);
    dds_ostream_t os;
    dds_ostream_init (&os, alloc, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
    CU_ASSERT_FATAL (dds_stream_write_sample (&os, alloc, rd, &desc));
    CU_ASSERT_MEMEQ (os.m_buffer, os.m_index, data, size);
    dds_ostream_fini (&os, alloc);
    dds_stream_free_sample (rd, alloc, desc.ops.ops);
    ddsrt_free (rd);
    ddsrt_free (copy);
  }
  if (ret == DDS_RETCODE_OK)
    dds_cdrstream_desc_fini (&desc, alloc);
  dds_delete_topic_descriptor (td);
  dds_free_typeinfo (ti);
  return ret == DDS_RETCODE_OK;
}

/* T { int32 v; } with member M added */
static dds_dynamic_type_t df_top_with (dds_entity_t pp, dds_dynamic_member_descriptor_t m)
{
  dds_dynamic_type_t t = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "T" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&t, F), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "v")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, m), DDS_RETCODE_OK);
  return t;
}

/* External members that are not optional have storage of their own even
   when they have no bytes in the serialized form, so that reading even a
   few bytes can require any number of allocations, and a type that needs
   too many of them for a value is refused */
CU_Test (ddsc_cdrstream_datafree, external_objects, .timeout = 60)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  /* v = 1234, followed by nothing (4 bytes), the presence flags of two
     optional members (6 bytes) or the DHEADER of an empty array (8 bytes) */
  const uint32_t vn[] = { 1234, 0 };

  /* 2^16 - 2 and 2^17 - 2 objects in a member */
  for (int depth = 15; depth <= 16; depth++)
  {
    tprintf ("external pairs depth %d\n", depth);
    dds_dynamic_type_t t = df_top_with (pp, DDS_DYNAMIC_MEMBER (df_level_external (pp, depth, false), "m"));
    CU_ASSERT_EQ (df_accepts (pp, &t, vn, 4), depth == 15);
  }

  /* optional members are absent unless the data say otherwise */
  tprintf ("optional external pairs\n");
  dds_dynamic_type_t t = df_top_with (pp, DDS_DYNAMIC_MEMBER (df_level_external (pp, 30, true), "m"));
  CU_ASSERT (df_accepts (pp, &t, vn, 6));

  /* an array multiplies them: 2^16 and 2^16 + 1 */
  for (uint32_t bound = 32768; bound <= 32769; bound++)
  {
    tprintf ("array of %"PRIu32" external pairs\n", bound);
    dds_dynamic_type_t arr = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_ARRAY, .name = "XA", .element_type = DDS_DYNAMIC_TYPE_SPEC (df_level_external (pp, 1, false)), .bounds = &bound, .num_bounds = 1 });
    t = df_top_with (pp, DDS_DYNAMIC_MEMBER (arr, "m"));
    CU_ASSERT_EQ (df_accepts (pp, &t, vn, 8), bound == 32768);
  }

  /* each element of a sequence and each union case has to be within the
     limit, as data with an element or a discriminator selecting it can be
     small */
  for (int depth = 15; depth <= 16; depth++)
  {
    tprintf ("sequence depth %d\n", depth);
    dds_dynamic_type_t s = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_SEQUENCE, .name = "XS", .element_type = DDS_DYNAMIC_TYPE_SPEC (df_level_external (pp, depth, false)) });
    t = df_top_with (pp, DDS_DYNAMIC_MEMBER (s, "m"));
    CU_ASSERT_EQ (df_accepts (pp, &t, NULL, 0), depth == 15);

    tprintf ("union depth %d\n", depth);
    dds_dynamic_type_t u = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_UNION, .name = "XU", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT8) });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&u, F), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_INT32, "i", 1, ((int32_t[]) { 0 }))), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER (df_level_external (pp, depth, false), "x", 1, ((int32_t[]) { 1 }))), DDS_RETCODE_OK);
    t = df_top_with (pp, DDS_DYNAMIC_MEMBER (u, "m"));
    CU_ASSERT_EQ (df_accepts (pp, &t, NULL, 0), depth == 15);
  }
  dds_delete (pp);
}

/* The bytes that those external objects take count as well, as do the
   strings that constructing a value allocates, and a type that needs more
   than it could have inline is refused: 2^11 objects of 1 MiB are
   accepted, 2^12 are not, and 2^12 objects of 512 KiB are refused because
   they also need 65536 strings each */
CU_Test (ddsc_cdrstream_datafree, external_storage)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  const struct { const dds_topic_descriptor_t *desc; bool valid; } tests[] = {
    { &CdrStreamDataFree_TBG11_desc, true }, { &CdrStreamDataFree_TBG12_desc, false },
    { &CdrStreamDataFree_TSG11_desc, true }, { &CdrStreamDataFree_TSG12_desc, false }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("%s\n", tests[i].desc->m_typename);
    struct dds_cdrstream_desc desc;
    const dds_return_t ret = dds_cdrstream_desc_from_topic_desc (&desc, tests[i].desc);
    CU_ASSERT_EQ (ret, tests[i].valid ? DDS_RETCODE_OK : DDS_RETCODE_UNSUPPORTED);
    if (ret == DDS_RETCODE_OK)
      dds_cdrstream_desc_fini (&desc, alloc);
    char name[100];
    create_unique_topic_name ("ddsc_cdrstream_datafree", name, sizeof (name));
    const dds_entity_t tp = dds_create_topic (pp, tests[i].desc, name, NULL, NULL);
    CU_ASSERT_EQ (tp > 0, tests[i].valid);
  }
  dds_delete (pp);
}

/* A type that contains itself through its members that are not optional,
   such as external ones, or through every case of a union that its
   discriminator can select, has no finite value, and is refused, as is a
   type that uses it anywhere, also in a sequence, an optional member or a
   case of a union that is not the default. A type that only has an
   infinite default value is accepted: constructing the default value of a
   member that is missing from the data follows external members and the
   case of a union that the default value of the discriminator selects (0,
   or the default literal of an enum), which is not the default case if a
   label is 0, and data in which such a member is missing is invalid, also
   in a sequence element. A type that contains itself through an optional
   member or another case has a finite default value. */
CU_Test (ddsc_cdrstream_datafree, infinite_default)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  enum outcome { REFUSED, TAIL_OK, TAIL_INVALID };
  const struct { const dds_topic_descriptor_t *desc; enum outcome outcome; } tests[] = {
    { &CdrStreamDataFree_RF_desc, REFUSED }, { &CdrStreamDataFree_RX_desc, REFUSED }, { &CdrStreamDataFree_RM_desc, REFUSED },
    { &CdrStreamDataFree_UA_desc, REFUSED }, { &CdrStreamDataFree_TUA_desc, REFUSED },
    { &CdrStreamDataFree_RXS_desc, REFUSED }, { &CdrStreamDataFree_RXO_desc, REFUSED }, { &CdrStreamDataFree_RXU_desc, REFUSED },
    { &CdrStreamDataFree_RU_desc, TAIL_INVALID }, { &CdrStreamDataFree_RD_desc, TAIL_INVALID }, { &CdrStreamDataFree_RW_desc, TAIL_INVALID },
    { &CdrStreamDataFree_AU4_desc, TAIL_INVALID }, { &CdrStreamDataFree_AU5_desc, TAIL_INVALID }, { &CdrStreamDataFree_RUS_desc, TAIL_INVALID },
    { &CdrStreamDataFree_RO_desc, TAIL_OK }, { &CdrStreamDataFree_RV_desc, TAIL_OK }, { &CdrStreamDataFree_RE_desc, TAIL_OK },
    { &CdrStreamDataFree_RL_desc, TAIL_OK }, { &CdrStreamDataFree_ROS_desc, TAIL_OK }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("%s\n", tests[i].desc->m_typename);
    struct dds_cdrstream_desc desc;
    const dds_return_t ret = dds_cdrstream_desc_from_topic_desc (&desc, tests[i].desc);
    CU_ASSERT_EQ (ret, (tests[i].outcome != REFUSED) ? DDS_RETCODE_OK : DDS_RETCODE_UNSUPPORTED);
    char name[100];
    create_unique_topic_name ("ddsc_cdrstream_datafree", name, sizeof (name));
    const dds_entity_t tp = dds_create_topic (pp, tests[i].desc, name, NULL, NULL);
    CU_ASSERT_EQ (tp > 0, tests[i].outcome != REFUSED);
    if (ret != DDS_RETCODE_OK)
      continue;
    /* all but v missing: DHEADER, v; for RUS and ROS that in a sequence
       element: DHEADER, DHEADER, length, DHEADER, v */
    const bool in_seq = (tests[i].desc == &CdrStreamDataFree_ROS_desc || tests[i].desc == &CdrStreamDataFree_RUS_desc);
    const uint32_t data_top[] = { 4, 1234 }, data_seq[] = { 16, 12, 1, 4, 1234 };
    const uint32_t *data = in_seq ? data_seq : data_top;
    const uint32_t size = in_seq ? (uint32_t) sizeof (data_seq) : (uint32_t) sizeof (data_top);
    unsigned char *copy = df_copy (data, size);
    uint32_t actsize;
    const enum dds_stream_normalize_result nres = dds_stream_normalize (copy, size, false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actsize);
    if (tests[i].outcome == TAIL_INVALID)
    {
      CU_ASSERT_EQ (nres, DDS_STREAM_NORMALIZE_ERROR);
      ddsrt_free (copy);
      dds_cdrstream_desc_fini (&desc, alloc);
      continue;
    }
    CU_ASSERT_EQ_FATAL (nres, DDS_STREAM_NORMALIZE_SUCCESS);
    dds_istream_t is;
    dds_istream_init_well_formed (&is, size, copy, DDSI_RTPS_CDR_ENC_VERSION_2);
    void *rd = ddsrt_calloc (1, desc.size);
    dds_stream_read_sample (&is, rd, alloc, &desc);
    if (in_seq)
    {
      const CdrStreamDataFree_ROS *ros = rd;
      CU_ASSERT_EQ_FATAL (ros->s._length, 1);
      CU_ASSERT_EQ (ros->s._buffer[0].v, 1234);
      CU_ASSERT_EQ (ros->s._buffer[0].next, NULL);
    }
    else
    {
      CU_ASSERT_EQ (*(int32_t *) rd, 1234);
    }
    dds_stream_free_sample (rd, alloc, desc.ops.ops);
    ddsrt_free (rd);
    ddsrt_free (copy);
    dds_cdrstream_desc_fini (&desc, alloc);
  }
  dds_delete (pp);
}

/* A union of which only the default value is infinite works as a topic, in
   XCDR1 and in XCDR2, with a value that does not contain itself and with
   one that contains such a value */
CU_Test (ddsc_cdrstream_datafree, infinite_default_union_topic, .timeout = 30)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  const dds_data_representation_id_t reps[] = { DDS_DATA_REPRESENTATION_XCDR1, DDS_DATA_REPRESENTATION_XCDR2 };
  for (size_t r = 0; r < sizeof (reps) / sizeof (reps[0]); r++)
  {
    tprintf ("data representation %d\n", (int) reps[r]);
    char name[100];
    create_unique_topic_name ("ddsc_cdrstream_datafree", name, sizeof (name));
    dds_qos_t *qos = dds_create_qos ();
    dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);
    dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
    dds_qset_data_representation (qos, 1, &reps[r]);
    const dds_entity_t tp = dds_create_topic (pp, &CdrStreamDataFree_U4_desc, name, qos, NULL);
    CU_ASSERT_GT_FATAL (tp, 0);
    const dds_entity_t rd = dds_create_reader (pp, tp, qos, NULL);
    CU_ASSERT_GT_FATAL (rd, 0);
    const dds_entity_t wr = dds_create_writer (pp, tp, qos, NULL);
    CU_ASSERT_GT_FATAL (wr, 0);
    dds_delete_qos (qos);

    CdrStreamDataFree_U4 inner = { ._d = true, ._u = { .x = 6 } };
    const CdrStreamDataFree_U4 samples[] = {
      { ._d = true, ._u = { .x = 5 } },
      { ._d = false, ._u = { .v = &inner } }
    };
    for (size_t i = 0; i < sizeof (samples) / sizeof (samples[0]); i++)
      CU_ASSERT_EQ_FATAL (dds_write (wr, &samples[i]), DDS_RETCODE_OK);

    void *ptrs[2] = { NULL, NULL };
    dds_sample_info_t si[2];
    int32_t n = 0;
    for (int retry = 0; retry < 100 && n < 2; retry++)
    {
      /* local delivery is synchronous, but be lenient */
      n = dds_read (rd, ptrs, si, 2, 2);
      if (n < 2)
      {
        if (n > 0)
          (void) dds_return_loan (rd, ptrs, n);
        n = 0;
        dds_sleepfor (DDS_MSECS (10));
      }
    }
    CU_ASSERT_EQ_FATAL (n, 2);
    const CdrStreamDataFree_U4 *s0 = ptrs[0], *s1 = ptrs[1];
    CU_ASSERT (s0->_d);
    CU_ASSERT_EQ (s0->_u.x, 5);
    CU_ASSERT (!s1->_d);
    CU_ASSERT_NEQ_FATAL (s1->_u.v, NULL);
    CU_ASSERT (s1->_u.v->_d);
    CU_ASSERT_EQ (s1->_u.v->_u.x, 6);
    CU_ASSERT_EQ (dds_return_loan (rd, ptrs, n), DDS_RETCODE_OK);
    CU_ASSERT_EQ (dds_delete (tp), DDS_RETCODE_OK);
  }
  dds_delete (pp);
}

/* Normalizes the little-endian DATA of SIZE bytes, returning the result and
   the normalized copy in *COPY if it succeeds */
static enum dds_stream_normalize_result df_normalize_le (const unsigned char *data, uint32_t size, enum dds_cdr_enc_version xv, const struct dds_cdrstream_desc *desc, unsigned char **copy)
{
  *copy = df_copy (data, size);
  uint32_t actsize;
  const enum dds_stream_normalize_result res = dds_stream_normalize (*copy, size, df_native_be (), xv, desc, false, &actsize);
  if (res != DDS_STREAM_NORMALIZE_SUCCESS)
  {
    ddsrt_free (*copy);
    *copy = NULL;
  }
  return res;
}

/* Reads normalized data into a new sample, which the caller frees */
static void *df_read_new (const unsigned char *data, uint32_t size, enum dds_cdr_enc_version xv, const struct dds_cdrstream_desc *desc)
{
  dds_istream_t is;
  dds_istream_init_well_formed (&is, size, data, xv);
  void *sample = ddsrt_calloc (1, desc->size);
  dds_stream_read_sample (&is, sample, alloc, desc);
  return sample;
}

/* Reading a mutable struct of which the data lack a member with an infinite
   default value would construct it, so the data are invalid, in XCDR1 and
   in XCDR2; without a member with a finite default value they are fine, and
   reading gives the member that is there */
CU_Test (ddsc_cdrstream_datafree, infinite_default_mutable_member)
{
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamDataFree_MU4_desc), DDS_RETCODE_OK);
  static const struct {
    enum dds_cdr_enc_version xv;
    const char *what;
    uint32_t size;
    unsigned char data[16];
    bool valid;
  } tests[] = {
    /* v = 1234 (id 0), u missing */
    { DDSI_RTPS_CDR_ENC_VERSION_1, "xcdr1 without u", 12, {
      0x00,0x00,0x04,0x00, 0xd2,0x04,0x00,0x00, 0x02,0x3f,0x00,0x00 }, false },
    { DDSI_RTPS_CDR_ENC_VERSION_2, "xcdr2 without u", 12, {
      0x08,0x00,0x00,0x00, 0x00,0x00,0x00,0x20, 0xd2,0x04,0x00,0x00 }, false },
    /* v missing, u = { TRUE, x = 7 } (id 1) */
    { DDSI_RTPS_CDR_ENC_VERSION_1, "xcdr1 without v", 16, {
      0x01,0x00,0x08,0x00, 0x01,0x00,0x00,0x00, 0x07,0x00,0x00,0x00, 0x02,0x3f,0x00,0x00 }, true },
    { DDSI_RTPS_CDR_ENC_VERSION_2, "xcdr2 without v", 16, {
      0x0c,0x00,0x00,0x00, 0x01,0x00,0x00,0x30, 0x01,0x00,0x00,0x00, 0x07,0x00,0x00,0x00 }, true },
    /* u = { FALSE, v -> { TRUE, x = 7 } }, v missing: the discriminator
       of the inner union follows that of the outer one */
    { DDSI_RTPS_CDR_ENC_VERSION_1, "xcdr1 nested u", 16, {
      0x01,0x00,0x08,0x00, 0x00,0x01,0x00,0x00, 0x07,0x00,0x00,0x00, 0x02,0x3f,0x00,0x00 }, true },
    { DDSI_RTPS_CDR_ENC_VERSION_2, "xcdr2 nested u", 16, {
      0x0c,0x00,0x00,0x00, 0x01,0x00,0x00,0x30, 0x00,0x01,0x00,0x00, 0x07,0x00,0x00,0x00 }, true }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("%s\n", tests[i].what);
    unsigned char *copy;
    const enum dds_stream_normalize_result res = df_normalize_le (tests[i].data, tests[i].size, tests[i].xv, &desc, &copy);
    CU_ASSERT_EQ (res, tests[i].valid ? DDS_STREAM_NORMALIZE_SUCCESS : DDS_STREAM_NORMALIZE_ERROR);
    if (res != DDS_STREAM_NORMALIZE_SUCCESS)
      continue;
    CdrStreamDataFree_MU4 *s = df_read_new (copy, tests[i].size, tests[i].xv, &desc);
    CU_ASSERT_EQ (s->v, 0);
    if (s->u._d)
      CU_ASSERT_EQ (s->u._u.x, 7);
    else
    {
      CU_ASSERT_NEQ_FATAL (s->u._u.v, NULL);
      CU_ASSERT (s->u._u.v->_d);
      CU_ASSERT_EQ (s->u._u.v->_u.x, 7);
    }
    dds_stream_free_sample (s, alloc, desc.ops.ops);
    ddsrt_free (s);
    ddsrt_free (copy);
  }
  dds_cdrstream_desc_fini (&desc, alloc);
}

/* An appendable struct that ends before a member with an infinite default
   value is invalid, also if the members before it are all there; with the
   member it is fine */
CU_Test (ddsc_cdrstream_datafree, infinite_default_appendable_tail)
{
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamDataFree_AU4_desc), DDS_RETCODE_OK);
  const unsigned char shortdata[] = { 0x04,0x00,0x00,0x00, 0xd2,0x04,0x00,0x00 };
  const unsigned char fulldata[] = { 0x0c,0x00,0x00,0x00, 0xd2,0x04,0x00,0x00, 0x01,0x00,0x00,0x00, 0x07,0x00,0x00,0x00 };
  unsigned char *copy;
  CU_ASSERT_EQ (df_normalize_le (shortdata, (uint32_t) sizeof (shortdata), DDSI_RTPS_CDR_ENC_VERSION_2, &desc, &copy), DDS_STREAM_NORMALIZE_ERROR);
  CU_ASSERT_EQ_FATAL (df_normalize_le (fulldata, (uint32_t) sizeof (fulldata), DDSI_RTPS_CDR_ENC_VERSION_2, &desc, &copy), DDS_STREAM_NORMALIZE_SUCCESS);
  CdrStreamDataFree_AU4 *s = df_read_new (copy, (uint32_t) sizeof (fulldata), DDSI_RTPS_CDR_ENC_VERSION_2, &desc);
  CU_ASSERT_EQ (s->v, 1234);
  CU_ASSERT (s->u._d);
  CU_ASSERT_EQ (s->u._u.x, 7);
  dds_stream_free_sample (s, alloc, desc.ops.ops);
  ddsrt_free (s);
  ddsrt_free (copy);
  dds_cdrstream_desc_fini (&desc, alloc);
}

/* An appendable union of which the data have the discriminator but not the
   case is invalid if the case has an infinite default value, and else gets
   the default value of the case */
CU_Test (ddsc_cdrstream_datafree, infinite_default_absent_case)
{
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamDataFree_UP_desc), DDS_RETCODE_OK);
  const unsigned char data_false[] = { 0x01,0x00,0x00,0x00, 0x00 };
  const unsigned char data_true[] = { 0x01,0x00,0x00,0x00, 0x01 };
  unsigned char *copy;
  CU_ASSERT_EQ (df_normalize_le (data_false, (uint32_t) sizeof (data_false), DDSI_RTPS_CDR_ENC_VERSION_2, &desc, &copy), DDS_STREAM_NORMALIZE_ERROR);
  CU_ASSERT_EQ_FATAL (df_normalize_le (data_true, (uint32_t) sizeof (data_true), DDSI_RTPS_CDR_ENC_VERSION_2, &desc, &copy), DDS_STREAM_NORMALIZE_SUCCESS);
  CdrStreamDataFree_UP *s = df_read_new (copy, (uint32_t) sizeof (data_true), DDSI_RTPS_CDR_ENC_VERSION_2, &desc);
  CU_ASSERT (s->_d);
  CU_ASSERT_EQ (s->_u.x, 0);
  dds_stream_free_sample (s, alloc, desc.ops.ops);
  ddsrt_free (s);
  ddsrt_free (copy);
  dds_cdrstream_desc_fini (&desc, alloc);
}

/* A try-construct USE_DEFAULT for a member of which the default value is
   infinite discards the sample instead, as DISCARD does, while a TRIM of a
   string in the member works as it always does */
CU_Test (ddsc_cdrstream_datafree, infinite_default_use_default)
{
  /* DHEADER, v = 1234, u = { TRUE, "abc" } */
  const unsigned char data[] = {
    0x10,0x00,0x00,0x00, 0xd2,0x04,0x00,0x00, 0x01,0x00,0x00,0x00, 0x04,0x00,0x00,0x00, 'a','b','c',0
  };
  const unsigned char data_ok[] = {
    0x0f,0x00,0x00,0x00, 0xd2,0x04,0x00,0x00, 0x01,0x00,0x00,0x00, 0x03,0x00,0x00,0x00, 'a','b',0
  };
  struct dds_cdrstream_desc desc6, desc7;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc6, &CdrStreamDataFree_DU6_desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc7, &CdrStreamDataFree_DU7_desc), DDS_RETCODE_OK);
  unsigned char *copy;
  CU_ASSERT_EQ (df_normalize_le (data, (uint32_t) sizeof (data), DDSI_RTPS_CDR_ENC_VERSION_2, &desc6, &copy), DDS_STREAM_NORMALIZE_DISCARD);

  CU_ASSERT_EQ_FATAL (df_normalize_le (data_ok, (uint32_t) sizeof (data_ok), DDSI_RTPS_CDR_ENC_VERSION_2, &desc6, &copy), DDS_STREAM_NORMALIZE_SUCCESS);
  CdrStreamDataFree_DU6 *s6 = df_read_new (copy, (uint32_t) sizeof (data_ok), DDSI_RTPS_CDR_ENC_VERSION_2, &desc6);
  CU_ASSERT_EQ (s6->v, 1234);
  CU_ASSERT (s6->u._d);
  CU_ASSERT_STREQ (s6->u._u.s, "ab");
  dds_stream_free_sample (s6, alloc, desc6.ops.ops);
  ddsrt_free (s6);
  ddsrt_free (copy);

  CU_ASSERT_EQ_FATAL (df_normalize_le (data, (uint32_t) sizeof (data), DDSI_RTPS_CDR_ENC_VERSION_2, &desc7, &copy), DDS_STREAM_NORMALIZE_SUCCESS);
  CdrStreamDataFree_DU7 *s7 = df_read_new (copy, (uint32_t) sizeof (data), DDSI_RTPS_CDR_ENC_VERSION_2, &desc7);
  CU_ASSERT_EQ (s7->v, 1234);
  CU_ASSERT (s7->u._d);
  CU_ASSERT_STREQ (s7->u._u.s, "ab");
  dds_stream_free_sample (s7, alloc, desc7.ops.ops);
  ddsrt_free (s7);
  ddsrt_free (copy);

  dds_cdrstream_desc_fini (&desc6, alloc);
  dds_cdrstream_desc_fini (&desc7, alloc);
}

struct df_refusal_log {
  const char *type_name;
  const char *reason;
  ddsrt_atomic_uint32_t count;
};

static void df_refusal_logsink (void *varg, const dds_log_data_t *msg)
{
  struct df_refusal_log *arg = varg;
  if ((msg->priority & DDS_LC_ERROR) && strstr (msg->message, arg->type_name) && strstr (msg->message, arg->reason))
    ddsrt_atomic_inc32 (&arg->count);
}

/* Creating a topic of a type that the serializer cannot handle fails with
   DDS_RETCODE_UNSUPPORTED and logs an error naming the type and why */
CU_Test (ddsc_cdrstream_datafree, refusal_logged)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  const struct { const dds_topic_descriptor_t *desc; const char *reason; } tests[] = {
    { &CdrStreamDataFree_UA_desc, "without finite values" },
    { &CdrStreamDataFree_RF_desc, "without finite values" },
    { &CdrStreamDataFree_TBG12_desc, "more storage" }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("%s\n", tests[i].desc->m_typename);
    struct df_refusal_log log = { .type_name = tests[i].desc->m_typename, .reason = tests[i].reason };
    ddsrt_atomic_st32 (&log.count, 0);
    dds_set_log_sink (df_refusal_logsink, &log);
    char name[100];
    create_unique_topic_name ("ddsc_cdrstream_datafree", name, sizeof (name));
    const dds_entity_t tp = dds_create_topic (pp, tests[i].desc, name, NULL, NULL);
    dds_set_log_sink (NULL, NULL);
    CU_ASSERT_EQ (tp, DDS_RETCODE_UNSUPPORTED);
    CU_ASSERT_EQ (ddsrt_atomic_ld32 (&log.count), 1);
  }
  dds_delete (pp);
}

/* A sequence of structs in a key has a key holder layout for the elements,
   which leaves out their headers in the key hash: then appendable and
   mutable empty structs have no bytes in a key hash */
CU_Test (ddsc_cdrstream_datafree, keyhash, .timeout = 60)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  const enum dds_dynamic_type_extensibility exts[] = { F, A, M };
  for (size_t i = 0; i < sizeof (exts) / sizeof (exts[0]); i++)
  {
    unsigned char *keyhash[2] = { NULL, NULL };
    uint32_t keyhashsize[2] = { 0, 0 };
    for (int k = 0; k < 2; k++)
    {
      const int depth = k ? 30 : 4;
      tprintf ("extensibility %d depth %d\n", (int) exts[i], depth);
      dds_dynamic_type_t l = df_level (pp, "L", depth, DF_PAIR, exts[i]);
      dds_dynamic_type_t t = df_top (pp, l, DFM_KEY_SEQUENCE, F);
      struct df_tb tb;
      df_tb_init (&tb, pp, &t);
      CU_ASSERT_EQ (*df_find_adr (&tb.desc, DDS_OP_VAL_SEQ) & FLAGS_ALL,
                    (exts[i] == F) ? FLAGS_ALL : (FLAGS_MEMORY | DDS_OP_PRIVATE_FLAG_DATAFREE_KEYHASH));
      char *sample = df_tb_sample (&tb.desc, DFM_KEY_SEQUENCE);
      if (k == 0 || exts[i] == F)
      {
        /* the serialized forms of the others are exponential in size */
        struct df_result r[2];
        df_run_desc (&tb.desc, tb.td->m_ops, sample, (uint32_t[]) { exts[i] == F ? 8 : exts[i] == M ? DF_ANY : 0, DF_ANY }, k == 0, r);
        for (int v = 0; v < 2; v++)
          df_result_fini (&r[v]);
      }
      dds_ostreamBE_t os;
      dds_ostreamBE_init (&os, alloc, 16, DDSI_RTPS_CDR_ENC_VERSION_2);
      CU_ASSERT_FATAL (dds_stream_write_keyBE (&os, DDS_CDR_KEY_SERIALIZATION_KEYHASH, alloc, sample, &tb.desc));
      keyhash[k] = df_copy (os.x.m_buffer, os.x.m_index);
      keyhashsize[k] = os.x.m_index;
      dds_ostreamBE_fini (&os, alloc);
      ddsrt_free (sample);
      df_tb_fini (&tb);
    }
    CU_ASSERT_MEMEQ (keyhash[0], keyhashsize[0], keyhash[1], keyhashsize[1]);
    ddsrt_free (keyhash[0]);
    ddsrt_free (keyhash[1]);
  }
  dds_delete (pp);
}

/* L(k) { @key L(k-1) a; @key L(k-1) b; } with L0 { @key E e; X x; }, where E
   is an empty final struct and X an empty appendable struct, or an int32 if
   WITH_STORAGE. The key of L(k) has no bytes, but its value has 2^k
   DHEADERs or int32s, so that the flags for whole values do not apply. */
static dds_dynamic_type_t df_level_keyfree (dds_entity_t pp, int depth, bool with_storage)
{
  char name[32];
  dds_dynamic_type_t e = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "E" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&e, F), DDS_RETCODE_OK);
  dds_dynamic_type_t l = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "K0" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&l, F), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&l, DDS_DYNAMIC_MEMBER_ID (e, "e", 1)), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&l, 1, true), DDS_RETCODE_OK);
  if (with_storage)
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&l, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "x", 2)), DDS_RETCODE_OK);
  else
  {
    dds_dynamic_type_t x = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "X" });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&x, A), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&l, DDS_DYNAMIC_MEMBER_ID (x, "x", 2)), DDS_RETCODE_OK);
  }
  for (int k = 1; k <= depth; k++)
  {
    (void) snprintf (name, sizeof (name), "K%d", k);
    dds_dynamic_type_t n = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&n, F), DDS_RETCODE_OK);
    for (uint32_t i = 1; i <= 2; i++)
    {
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&n, DDS_DYNAMIC_MEMBER_ID (dds_dynamic_type_ref (&l), (i == 1) ? "a" : "b", i)), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&n, i, true), DDS_RETCODE_OK);
    }
    dds_dynamic_type_unref (&l);
    l = n;
  }
  return l;
}

/* The operations on the serialized key KEY (XCDR2, native byte order) that
   a reader does with it, checking that they agree with one another: the
   normalized key and the key hash extracted from it go in RES */
static void df_key_check (const struct dds_cdrstream_desc *desc, const void *key, uint32_t keysize, struct df_result *res)
{
  const enum dds_cdr_enc_version xv = DDSI_RTPS_CDR_ENC_VERSION_2;
  unsigned char *native;
  df_normalize_ok (key, keysize, false, xv, desc, true, 0, &native);

  dds_istream_t is;
  dds_istream_init_well_formed (&is, keysize, native, xv);
  void *rd = ddsrt_calloc (1, desc->size);
  CU_ASSERT_FATAL (dds_stream_read_key (&is, rd, alloc, desc));
  CU_ASSERT_EQ (is.m_index, keysize);
  dds_ostream_t os;
  dds_ostream_init (&os, alloc, 0, xv);
  CU_ASSERT_FATAL (dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, alloc, rd, desc));
  CU_ASSERT_MEMEQ (native, keysize, os.m_buffer, os.m_index);
  dds_ostream_fini (&os, alloc);
  dds_ostreamBE_t oskh1;
  dds_ostreamBE_init (&oskh1, alloc, 16, xv);
  CU_ASSERT_FATAL (dds_stream_write_keyBE (&oskh1, DDS_CDR_KEY_SERIALIZATION_KEYHASH, alloc, rd, desc));
  dds_stream_free_sample (rd, alloc, desc->ops.ops);
  ddsrt_free (rd);

  dds_istream_init_well_formed (&is, keysize, native, xv);
  dds_ostream_init (&os, alloc, 0, xv);
  CU_ASSERT_FATAL (dds_stream_extract_key_from_key (&is, &os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, alloc, desc));
  CU_ASSERT_EQ (is.m_index, keysize);
  CU_ASSERT_MEMEQ (native, keysize, os.m_buffer, os.m_index);
  dds_ostream_fini (&os, alloc);

  dds_istream_init_well_formed (&is, keysize, native, xv);
  dds_ostreamBE_t oskh2;
  dds_ostreamBE_init (&oskh2, alloc, 16, xv);
  CU_ASSERT_FATAL (dds_stream_extract_keyBE_from_key (&is, &oskh2, DDS_CDR_KEY_SERIALIZATION_KEYHASH, alloc, desc));
  CU_ASSERT_EQ (is.m_index, keysize);
  CU_ASSERT_MEMEQ (oskh1.x.m_buffer, oskh1.x.m_index, oskh2.x.m_buffer, oskh2.x.m_index);

  res->cdr = NULL;
  res->size = 0;
  res->key = native;
  res->keysize = keysize;
  res->keyhash = df_copy (oskh2.x.m_buffer, oskh2.x.m_index);
  res->keyhashsize = oskh2.x.m_index;
  dds_ostreamBE_fini (&oskh1, alloc);
  dds_ostreamBE_fini (&oskh2, alloc);
}

/* A union member of a struct that is not in the key does not matter for
   whether the key is empty, also when the union is in the member list of
   the struct, as in older descriptors: K1 { @key K0 a; }, K0 { @key E e; U
   u; } with U { case 1: int32 x; } inline, and E an empty struct. A union
   type itself is in the key with its discriminator, so K2 { @key U u; }
   has a key with bytes. */
CU_Test (ddsc_cdrstream_datafree, key_inline_union)
{
  struct lu_E { char dummy; };
  struct lu_U { int32_t _d; union { int32_t x; } _u; };
  struct lu_K0 { struct lu_E e; struct lu_U u; };
  struct lu_K1 { struct lu_K0 a; };
  const uint32_t k1_ops[] = {
    /* K1 */
    DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_EXT, offsetof (struct lu_K1, a), (3u << 16u) + 4u /* K0 */,
    DDS_OP_RTS,
    /* K0 */
    DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_EXT, offsetof (struct lu_K0, e), (3u << 16u) + 12u /* E */,
    DDS_OP_ADR | DDS_OP_TYPE_UNI | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN, offsetof (struct lu_K0, u) + offsetof (struct lu_U, _d), 1u, (8u << 16u) + 4u,
    DDS_OP_JEQ4 | DDS_OP_TYPE_4BY, 1, offsetof (struct lu_K0, u) + offsetof (struct lu_U, _u.x), 0u,
    DDS_OP_RTS,
    /* E */
    DDS_OP_RTS
  };
  struct lu_K2 { struct lu_U u; };
  const uint32_t k2_ops[] = {
    /* K2 */
    DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_EXT, offsetof (struct lu_K2, u), (3u << 16u) + 4u /* U */,
    DDS_OP_RTS,
    /* U */
    DDS_OP_ADR | DDS_OP_TYPE_UNI | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN, offsetof (struct lu_U, _d), 1u, (8u << 16u) + 4u,
    DDS_OP_JEQ4 | DDS_OP_TYPE_4BY, 1, offsetof (struct lu_U, _u.x), 0u,
    DDS_OP_RTS
  };
  const struct { const uint32_t *ops; uint32_t nops; uint32_t size; bool keyfree; } tests[] = {
    { k1_ops, (uint32_t) (sizeof (k1_ops) / sizeof (k1_ops[0])), (uint32_t) sizeof (struct lu_K1), true },
    { k2_ops, (uint32_t) (sizeof (k2_ops) / sizeof (k2_ops[0])), (uint32_t) sizeof (struct lu_K2), false }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_init_with_nops (&desc, alloc, tests[i].size, 4, 0, tests[i].ops, tests[i].nops, NULL, 0), DDS_RETCODE_OK);
    CU_ASSERT_EQ (desc.ops.ops[0] & DDS_OP_PRIVATE_FLAG_DATAFREE_KEY, tests[i].keyfree ? DDS_OP_PRIVATE_FLAG_DATAFREE_KEY : 0);
    dds_cdrstream_desc_fini (&desc, alloc);
  }
}

/* Keys that have no bytes while the values do, which the flags for values
   do not cover: reading such a key, also to compute its key hash, is as
   quick as for a key of a type that has no bytes at all. With int32s in it,
   the value has storage, which reading a key leaves alone. A key with a
   sequence of these has many elements in a few bytes. */
CU_Test (ddsc_cdrstream_datafree, key_projection, .timeout = 60)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  const enum df_member members[] = { DFM_KEY, DFM_KEY_SEQUENCE };
  for (int with_storage = 0; with_storage <= 1; with_storage++)
  {
    for (size_t i = 0; i < sizeof (members) / sizeof (members[0]); i++)
    {
      const bool is_seq = (members[i] == DFM_KEY_SEQUENCE);
      struct df_result kr[2];
      memset (kr, 0, sizeof (kr));
      for (int k = 0; k < (with_storage ? 1 : 2); k++)
      {
        const int depth = k ? 30 : 4;
        tprintf ("storage %d %s depth %d\n", with_storage, is_seq ? "sequence" : "member", depth);
        dds_dynamic_type_t t = df_top (pp, df_level_keyfree (pp, depth, with_storage), members[i], F);
        struct df_tb tb;
        df_tb_init (&tb, pp, &t);
        const uint32_t *m_op = df_find_adr (&tb.desc, DDS_OP_VAL_STU);
        CU_ASSERT_EQ (*m_op & (DDS_OP_PRIVATE_FLAG_DATAFREE | DDS_OP_PRIVATE_FLAG_DATAFREE_XCDR1 | DDS_OP_PRIVATE_FLAG_DATAFREE_XCDR2 | DDS_OP_PRIVATE_FLAG_DATAFREE_KEY),
                      DDS_OP_PRIVATE_FLAG_DATAFREE_KEY | (with_storage ? 0 : DDS_OP_PRIVATE_FLAG_DATAFREE));

        /* v = 1234, and for a sequence three elements */
        char *sample = ddsrt_calloc (1, tb.desc.size);
        memcpy (sample, &(int32_t) { 1234 }, sizeof (int32_t));
        if (is_seq)
        {
          dds_sequence_t *seq = (dds_sequence_t *) (sample + m_op[1]);
          seq->_length = seq->_maximum = 3;
          seq->_buffer = ddsrt_calloc (3, m_op[2] > 0 ? m_op[2] : 1);
          seq->_release = true;
        }
        if (k == 0)
        {
          struct df_result r[2];
          df_run_desc (&tb.desc, tb.td->m_ops, sample, (uint32_t[]) { with_storage ? DF_ANY : 0, DF_ANY }, true, r);
          for (int v = 0; v < 2; v++)
            df_result_fini (&r[v]);
        }

        /* the key of the sample is v, and the DHEADER and length of the
           sequence; with many more elements it has the same size */
        const uint32_t key_expected[] = { 1234, 4, 3 };
        const uint32_t key_many[] = { 1234, 4, 1000 };
        const uint32_t keysize = is_seq ? 12 : 4;
        dds_ostream_t os;
        dds_ostream_init (&os, alloc, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
        CU_ASSERT_FATAL (dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, alloc, sample, &tb.desc));
        CU_ASSERT_MEMEQ (os.m_buffer, os.m_index, key_expected, keysize);
        dds_ostream_fini (&os, alloc);
        df_key_check (&tb.desc, key_many, keysize, &kr[k]);
        if (k == 0)
        {
          uint32_t nflagged;
          uint32_t *saved = df_unflag (&tb.desc, tb.td->m_ops, &nflagged);
          CU_ASSERT_GT (nflagged, 0);
          struct df_result u;
          df_key_check (&tb.desc, key_many, keysize, &u);
          df_result_eq (&kr[k], &u);
          df_result_fini (&u);
          df_reflag (&tb.desc, saved);
        }
        dds_stream_free_sample (sample, alloc, tb.desc.ops.ops);
        ddsrt_free (sample);
        df_tb_fini (&tb);
      }
      if (!with_storage)
        df_result_eq (&kr[0], &kr[1]);
      for (int k = 0; k < 2; k++)
        df_result_fini (&kr[k]);
    }
  }
  dds_delete (pp);
}

#undef F
#undef A
#undef M
