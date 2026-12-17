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
#include <wchar.h>

#include "dds/dds.h"
#include "dds/cdr/dds_cdrstream.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/md5.h"
#include "dds/ddsi/ddsi_serdata.h"
#include "dds/ddsi/ddsi_protocol.h"
#include "test_common.h"
#include "TypeBuilderTypes.h"

/* Round trips of samples through the serializer, with the descriptor that
   idlc generated and with the one the type builder makes from its type
   information: writing in both byte orders and both encodings, normalizing,
   reading, keys, key hashes and printing */

typedef bool (*wide_eq_fn) (const void *a, const void *b);

struct wide_case {
  const dds_topic_descriptor_t *desc;
  const void *sample;
  wide_eq_fn eq;
  wide_eq_fn eq_key;
};

static const struct dds_cdrstream_allocator *alloc = &dds_cdrstream_default_allocator;

/* Writes SAMPLE in the requested byte order, returning a copy of the CDR in
   memory that normalizing may modify, or NULL if writing fails */
static void *wide_write (const struct dds_cdrstream_desc *desc, const void *sample, enum dds_cdr_enc_version xv, bool be, uint32_t *size)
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
  void *copy = NULL;
  if (ok)
  {
    *size = os.m_index;
    copy = ddsrt_malloc (os.m_index + 1);
    memcpy (copy, os.m_buffer, os.m_index);
  }
  dds_ostream_fini (&os, alloc);
  return copy;
}

static bool wide_native_be (void)
{
  return DDSRT_ENDIAN == DDSRT_BIG_ENDIAN;
}

/* Returns the native CDR of the sample in VERSION in *CDR, for comparing
   the output of the idlc and type builder descriptors */
static void wide_roundtrip (const struct wide_case *c, const struct dds_cdrstream_desc *desc, enum dds_cdr_enc_version xv, bool be, unsigned char **cdr, uint32_t *cdrsize)
{
  uint32_t size;
  unsigned char *data = wide_write (desc, c->sample, xv, be, &size);
  CU_ASSERT_NEQ_FATAL (data, NULL);
  CU_ASSERT_EQ (dds_stream_getsize_sample (c->sample, desc, xv), size);

  uint32_t actsize;
  CU_ASSERT_EQ_FATAL (dds_stream_normalize (data, size, be != wide_native_be (), xv, desc, false, &actsize), DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ (actsize, size);

  /* normalizing gives the native representation */
  dds_ostream_t os;
  dds_ostream_init (&os, alloc, 0, xv);
  CU_ASSERT_FATAL (dds_stream_write_sample (&os, alloc, c->sample, desc));
  CU_ASSERT_MEMEQ (data, size, os.m_buffer, os.m_index);
  dds_ostream_fini (&os, alloc);

  dds_istream_t is;
  dds_istream_init_well_formed (&is, size, data, xv);
  void *rd = ddsrt_calloc (1, desc->size);
  dds_stream_read_sample (&is, rd, alloc, desc);
  CU_ASSERT_EQ (is.m_index, is.m_size);
  CU_ASSERT (c->eq (c->sample, rd));

  /* writing what was read gives the same */
  dds_ostream_init (&os, alloc, 0, xv);
  CU_ASSERT_FATAL (dds_stream_write_sample (&os, alloc, rd, desc));
  CU_ASSERT_MEMEQ (data, size, os.m_buffer, os.m_index);
  dds_ostream_fini (&os, alloc);
  dds_stream_free_sample (rd, alloc, desc->ops.ops);
  ddsrt_free (rd);

  /* the key from the data and that of the sample */
  dds_ostream_t osk1, osk2;
  dds_istream_init_well_formed (&is, size, data, xv);
  dds_ostream_init (&osk1, alloc, 0, xv);
  CU_ASSERT_FATAL (dds_stream_extract_key_from_data (&is, &osk1, alloc, desc));
  dds_ostream_init (&osk2, alloc, 0, xv);
  CU_ASSERT_FATAL (dds_stream_write_key (&osk2, DDS_CDR_KEY_SERIALIZATION_SAMPLE, alloc, c->sample, desc));
  CU_ASSERT_MEMEQ (osk1.m_buffer, osk1.m_index, osk2.m_buffer, osk2.m_index);
  CU_ASSERT_EQ (dds_stream_getsize_key (c->sample, desc, xv), osk2.m_index);
  CU_ASSERT_EQ_FATAL (dds_stream_normalize (osk2.m_buffer, osk2.m_index, false, xv, desc, true, &actsize), DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ (actsize, osk2.m_index);
  dds_istream_init_well_formed (&is, osk2.m_index, osk2.m_buffer, xv);
  rd = ddsrt_calloc (1, desc->size);
  dds_stream_read_key (&is, rd, alloc, desc);
  CU_ASSERT_EQ (is.m_index, is.m_size);
  CU_ASSERT (c->eq_key (c->sample, rd));
  dds_stream_free_sample (rd, alloc, desc->ops.ops);
  ddsrt_free (rd);

  char buf[512];
  dds_istream_init_well_formed (&is, osk2.m_index, osk2.m_buffer, xv);
  (void) dds_stream_print_key (&is, desc, buf, sizeof (buf));
  tprintf ("key: %s\n", buf);
  dds_ostream_fini (&osk1, alloc);
  dds_ostream_fini (&osk2, alloc);

  dds_istream_init_well_formed (&is, size, data, xv);
  (void) dds_stream_print_sample (&is, desc, buf, sizeof (buf));
  tprintf ("sample: %s\n", buf);

  *cdr = data;
  *cdrsize = size;
}

/* The key hash: the XCDR2 big-endian key, or its MD5 hash if it may be
   longer than 16 bytes */
static void wide_keyhash (dds_entity_t topic, const void *sample, const struct dds_cdrstream_desc *desc, unsigned char keyhash[16])
{
  const struct ddsi_sertype *sertype;
  CU_ASSERT_EQ_FATAL (dds_get_entity_sertype (topic, &sertype), DDS_RETCODE_OK);
  struct ddsi_serdata *sd;
  CU_ASSERT_EQ_FATAL (ddsi_serdata_from_sample_err (&sd, sertype, SDK_DATA, sample), DDS_RETCODE_OK);
  struct ddsi_keyhash kh;
  ddsi_serdata_get_keyhash (sd, &kh, false);
  ddsi_serdata_unref (sd);
  memcpy (keyhash, kh.value, 16);

  dds_ostreamBE_t os;
  dds_ostreamBE_init (&os, alloc, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  CU_ASSERT_FATAL (dds_stream_write_keyBE (&os, DDS_CDR_KEY_SERIALIZATION_KEYHASH, alloc, sample, desc));
  unsigned char expected[16] = { 0 };
  if ((desc->flagset & DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH) && os.x.m_index <= 16)
    memcpy (expected, os.x.m_buffer, os.x.m_index);
  else
  {
    ddsrt_md5_state_t md5st;
    ddsrt_md5_init (&md5st);
    ddsrt_md5_append (&md5st, os.x.m_buffer, os.x.m_index);
    ddsrt_md5_finish (&md5st, expected);
  }
  CU_ASSERT_MEMEQ (keyhash, 16, expected, 16);
  dds_ostreamBE_fini (&os, alloc);
}

static void wide_run (const struct wide_case *cases, size_t ncases)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  for (size_t i = 0; i < ncases; i++)
  {
    const struct wide_case *c = &cases[i];
    tprintf ("case %zu: %s\n", i, c->desc->m_typename);
    char name[100];
    create_unique_topic_name ("ddsc_wide_types", name, sizeof (name));
    const dds_entity_t tp = dds_create_topic (pp, c->desc, name, NULL, NULL);
    CU_ASSERT_GT_FATAL (tp, 0);
    dds_typeinfo_t *ti;
    CU_ASSERT_EQ_FATAL (dds_get_typeinfo (tp, &ti), DDS_RETCODE_OK);
    dds_topic_descriptor_t *tbdesc;
    CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, pp, ti, 0, &tbdesc), DDS_RETCODE_OK);
    dds_free_typeinfo (ti);
    create_unique_topic_name ("ddsc_wide_types", name, sizeof (name));
    const dds_entity_t tbtp = dds_create_topic (pp, tbdesc, name, NULL, NULL);
    CU_ASSERT_GT_FATAL (tbtp, 0);

    struct dds_cdrstream_desc desc, tb;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, c->desc), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&tb, tbdesc), DDS_RETCODE_OK);
    const uint32_t reprs = dds_stream_supported_data_representations (desc.ops.ops);
    CU_ASSERT_FATAL (reprs & DDS_DATA_REPRESENTATION_FLAG_XCDR2);
    CU_ASSERT_EQ (dds_stream_supported_data_representations (tb.ops.ops), reprs);
    for (int v = 0; v < 2; v++)
    {
      const enum dds_cdr_enc_version xv = v ? DDSI_RTPS_CDR_ENC_VERSION_2 : DDSI_RTPS_CDR_ENC_VERSION_1;
      if (!(reprs & (v ? DDS_DATA_REPRESENTATION_FLAG_XCDR2 : DDS_DATA_REPRESENTATION_FLAG_XCDR1)))
        continue;
      for (int be = 0; be < 2; be++)
      {
        tprintf ("XCDR%d %s\n", v + 1, be ? "BE" : "LE");
        unsigned char *cdr, *tbcdr;
        uint32_t cdrsize, tbcdrsize;
        wide_roundtrip (c, &desc, xv, be, &cdr, &cdrsize);
        wide_roundtrip (c, &tb, xv, be, &tbcdr, &tbcdrsize);
        CU_ASSERT_MEMEQ (cdr, cdrsize, tbcdr, tbcdrsize);
        ddsrt_free (cdr);
        ddsrt_free (tbcdr);
      }
    }

    unsigned char kh[16], tbkh[16];
    wide_keyhash (tp, c->sample, &desc, kh);
    wide_keyhash (tbtp, c->sample, &tb, tbkh);
    CU_ASSERT_MEMEQ (kh, 16, tbkh, 16);

    dds_cdrstream_desc_fini (&desc, alloc);
    dds_cdrstream_desc_fini (&tb, alloc);
    dds_delete (tbtp);
    dds_delete (tp);
    dds_delete_topic_descriptor (tbdesc);
  }
  dds_delete (pp);
}

#define W(n) TypeBuilderWide_ ## n

static bool eq_uf (const W(uf) *a, const W(uf) *b)
{
  if (a->_d != b->_d)
    return false;
  switch (a->_d)
  {
    case L'a': return a->_u.a == b->_u.a;
    case 0xe9: case 0x20ac: return strcmp (a->_u.b, b->_u.b) == 0;
    default: return a->_u.c == b->_u.c;
  }
}

static bool eq_ua (const W(ua) *a, const W(ua) *b)
{
  if (a->_d != b->_d)
    return false;
  switch (a->_d)
  {
    case L'a': return a->_u.a == b->_u.a;
    case 0xffff: return a->_u.b == b->_u.b;
    default: return true;
  }
}

static bool eq_um (const W(um) *a, const W(um) *b)
{
  if (a->_d != b->_d)
    return false;
  switch (a->_d)
  {
    case L'a': return a->_u.a == b->_u.a;
    case L'z': return wcscmp (a->_u.w, b->_u.w) == 0;
    default: return a->_u.d == b->_u.d;
  }
}

static bool eq_ud (const W(ud) *a, const W(ud) *b)
{
  if (a->_d != b->_d)
    return false;
  switch (a->_d)
  {
    case L'x': return a->_u.x == b->_u.x;
    case L'y': return a->_u.y._length == b->_u.y._length && memcmp (a->_u.y._buffer, b->_u.y._buffer, a->_u.y._length * sizeof (*a->_u.y._buffer)) == 0;
    default: return true;
  }
}

static bool eq_t (const void *va, const void *vb)
{
  const W(t) *a = va, *b = vb;
  return a->k == b->k && eq_uf (&a->f, &b->f) && eq_ua (&a->a, &b->a) && eq_um (&a->m, &b->m) && eq_ud (&a->d, &b->d);
}

static bool eq_key_t (const void *va, const void *vb)
{
  const W(t) *a = va, *b = vb;
  return a->k == b->k;
}

#define EQ_KEYED(t, eq_u) \
  static bool eq_##t (const void *va, const void *vb) { \
    const W(t) *a = va, *b = vb; \
    return eq_##eq_u (&a->u, &b->u) && a->v == b->v; \
  } \
  static bool eq_key_##t (const void *va, const void *vb) { \
    const W(t) *a = va, *b = vb; \
    return eq_##eq_u (&a->u, &b->u); \
  }
EQ_KEYED (tkf, uf)
EQ_KEYED (tka, ua)
EQ_KEYED (tkm, um)
#undef EQ_KEYED

static bool eq_tkd (const void *va, const void *vb)
{
  const W(tkd) *a = va, *b = vb;
  return eq_ud (&a->u, &b->u) && a->v == b->v;
}

/* only the discriminator is in the key */
static bool eq_key_tkd (const void *va, const void *vb)
{
  const W(tkd) *a = va, *b = vb;
  return a->u._d == b->u._d;
}

static int32_t seq3[] = { 1, -2, 3 };

#define C(t, ...) { &W(t##_desc), &(W(t)) { __VA_ARGS__ }, eq_##t, eq_key_##t }
CU_Test (ddsc_wide_types, union_discriminator)
{
  const struct wide_case cases[] = {
    C(t, .k = 1, .f = { ._d = L'a', ._u.a = 5 }, .a = { ._d = 0xffff, ._u.b = 7 },
      .m = { ._d = L'z', ._u.w = (wchar_t *) L"\u00e9t\u00e9" },
      .d = { ._d = L'y', ._u.y = { ._length = 3, ._maximum = 3, ._buffer = seq3 } }),
    /* default cases, and a discriminator without a case */
    C(t, .k = 2, .f = { ._d = L'q', ._u.c = -3 }, .a = { ._d = L'b' },
      .m = { ._d = 0x4e2d, ._u.d = 2.5 }, .d = { ._d = L'x', ._u.x = 9 }),
    C(tkf, .u = { ._d = L'a', ._u.a = 5 }, .v = 1),
    C(tkf, .u = { ._d = 0xe9, ._u.b = (char *) "x" }, .v = 2),
    C(tkf, .u = { ._d = 0x20ac, ._u.b = (char *) "euro" }, .v = 3),
    C(tkf, .u = { ._d = 0xfffe, ._u.c = 4 }, .v = 4),
    C(tka, .u = { ._d = L'a', ._u.a = -1 }, .v = 5),
    C(tka, .u = { ._d = 0xffff, ._u.b = 0xa5 }, .v = 6),
    C(tka, .u = { ._d = 0x100 }, .v = 7),
    C(tkm, .u = { ._d = L'a', ._u.a = 8 }, .v = 8),
    C(tkm, .u = { ._d = L'z', ._u.w = (wchar_t *) L"w" }, .v = 9),
    C(tkm, .u = { ._d = 0x7ff, ._u.d = -0.5 }, .v = 10),
    C(tkd, .u = { ._d = L'x', ._u.x = 11 }, .v = 11),
    C(tkd, .u = { ._d = L'y', ._u.y = { ._length = 3, ._maximum = 3, ._buffer = seq3 } }, .v = 12)
  };
  wide_run (cases, sizeof (cases) / sizeof (cases[0]));
}
#undef C

static bool wseq_eq (const dds_sequence_wstring *a, const dds_sequence_wstring *b)
{
  if (a->_length != b->_length)
    return false;
  for (uint32_t i = 0; i < a->_length; i++)
    if (wcscmp (a->_buffer[i], b->_buffer[i]) != 0)
      return false;
  return true;
}

static bool eq_key_kw (const void *va, const void *vb)
{
  const W(kw) *a = va, *b = vb;
  return wcscmp (a->a, b->a) == 0;
}

static bool eq_kw (const void *va, const void *vb)
{
  const W(kw) *a = va, *b = vb;
  return eq_key_kw (a, b) && a->v == b->v;
}

static bool eq_key_kbw (const void *va, const void *vb)
{
  const W(kbw) *a = va, *b = vb;
  return wcscmp (a->a, b->a) == 0;
}

static bool eq_kbw (const void *va, const void *vb)
{
  const W(kbw) *a = va, *b = vb;
  return eq_key_kbw (a, b) && a->v == b->v;
}

static bool eq_key_kwc (const void *va, const void *vb)
{
  const W(kwc) *a = va, *b = vb;
  return a->a == b->a && memcmp (a->b, b->b, sizeof (a->b)) == 0;
}

static bool eq_kwc (const void *va, const void *vb)
{
  const W(kwc) *a = va, *b = vb;
  return eq_key_kwc (a, b) && a->v == b->v;
}

static bool eq_key_kwcoll (const void *va, const void *vb)
{
  const W(kwcoll) *a = va, *b = vb;
  return wseq_eq (&a->a, &b->a) && wcscmp (a->b[0], b->b[0]) == 0 && wcscmp (a->b[1], b->b[1]) == 0;
}

static bool eq_kwcoll (const void *va, const void *vb)
{
  const W(kwcoll) *a = va, *b = vb;
  return eq_key_kwcoll (a, b) && a->v == b->v;
}

static wchar_t *wstrs[] = { (wchar_t *) L"", (wchar_t *) L"a\u20acb", (wchar_t *) L"\U0001f600" };

#define C(t, ...) { &W(t##_desc), &(W(t)) { __VA_ARGS__ }, eq_##t, eq_key_##t }
CU_Test (ddsc_wide_types, wstring_key)
{
  /* a wchar_t is 2 bytes on Windows, where U+1F600 is a surrogate pair in
     memory as well */
  const struct wide_case cases[] = {
    C(kw, .a = (wchar_t *) L"", .v = 1),
    C(kw, .a = (wchar_t *) L"\u00e9t\u00e9 \U0001f600", .v = 2),
    C(kbw, .a = L"abcde", .v = 3),
    C(kbw, .a = L"\u20ac", .v = 4),
    C(kwc, .a = L'a', .b = { 0x20ac, 0xffff, 0 }, .v = 5),
    C(kwcoll, .a = { ._length = 3, ._maximum = 3, ._buffer = wstrs }, .b = { L"xyz", L"" }, .v = 6),
    C(kwcoll, .a = { ._length = 0 }, .b = { L"\u00e9", L"\U0001f600" }, .v = 7)
  };
  wide_run (cases, sizeof (cases) / sizeof (cases[0]));
}
#undef C

/* The key hash of a wide string key is its XCDR2 big-endian
   representation: the length in bytes and the UTF-16 code units, which
   only fits in 16 bytes if the string is bounded and short enough */
CU_Test (ddsc_wide_types, wstring_keyhash)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  char name[100];
  unsigned char kh[16];
  struct dds_cdrstream_desc desc;

  create_unique_topic_name ("ddsc_wide_types", name, sizeof (name));
  dds_entity_t tp = dds_create_topic (pp, &W(kbw_desc), name, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp, 0);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &W(kbw_desc)), DDS_RETCODE_OK);
  CU_ASSERT (desc.flagset & DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH);
  const W(kbw) kbw = { .a = L"a\u20ac", .v = 2 };
  const unsigned char kbw_kh[16] = { 0, 0, 0, 4, 0x00, 0x61, 0x20, 0xac };
  wide_keyhash (tp, &kbw, &desc, kh);
  CU_ASSERT_MEMEQ (kh, 16, kbw_kh, 16);
  dds_cdrstream_desc_fini (&desc, alloc);
  dds_delete (tp);

  create_unique_topic_name ("ddsc_wide_types", name, sizeof (name));
  tp = dds_create_topic (pp, &W(kw_desc), name, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp, 0);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &W(kw_desc)), DDS_RETCODE_OK);
  CU_ASSERT (!(desc.flagset & DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH));
  const W(kw) kw = { .a = (wchar_t *) L"\U0001f600", .v = 2 };
  const unsigned char kw_key[] = { 0, 0, 0, 4, 0xd8, 0x3d, 0xde, 0x00 };
  unsigned char kw_kh[16];
  ddsrt_md5_state_t md5st;
  ddsrt_md5_init (&md5st);
  ddsrt_md5_append (&md5st, kw_key, sizeof (kw_key));
  ddsrt_md5_finish (&md5st, kw_kh);
  wide_keyhash (tp, &kw, &desc, kh);
  CU_ASSERT_MEMEQ (kh, 16, kw_kh, 16);
  dds_cdrstream_desc_fini (&desc, alloc);
  dds_delete (pp);
}

/* The key hash of a key that is a discriminator, and of a union key that
   is not of fixed size */
CU_Test (ddsc_wide_types, union_discriminator_keyhash)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  char name[100];
  unsigned char kh[16];

  create_unique_topic_name ("ddsc_wide_types", name, sizeof (name));
  dds_entity_t tp = dds_create_topic (pp, &W(tkd_desc), name, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp, 0);
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &W(tkd_desc)), DDS_RETCODE_OK);
  CU_ASSERT (desc.flagset & DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH);
  const W(tkd) tkd = { .u = { ._d = 0x20ac, ._u.x = 1 }, .v = 2 };
  const unsigned char tkd_kh[16] = { 0x20, 0xac };
  wide_keyhash (tp, &tkd, &desc, kh);
  CU_ASSERT_MEMEQ (kh, 16, tkd_kh, 16);
  dds_cdrstream_desc_fini (&desc, alloc);
  dds_delete (tp);

  create_unique_topic_name ("ddsc_wide_types", name, sizeof (name));
  tp = dds_create_topic (pp, &W(tkf_desc), name, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp, 0);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &W(tkf_desc)), DDS_RETCODE_OK);
  CU_ASSERT (!(desc.flagset & DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH));
  const W(tkf) tkf = { .u = { ._d = L'a', ._u.a = 5 }, .v = 2 };
  const unsigned char tkf_key[] = { 0x00, 0x61, 0, 0, 0, 0, 0, 5 };
  unsigned char tkf_kh[16];
  ddsrt_md5_state_t md5st;
  ddsrt_md5_init (&md5st);
  ddsrt_md5_append (&md5st, tkf_key, sizeof (tkf_key));
  ddsrt_md5_finish (&md5st, tkf_kh);
  wide_keyhash (tp, &tkf, &desc, kh);
  CU_ASSERT_MEMEQ (kh, 16, tkf_kh, 16);
  dds_cdrstream_desc_fini (&desc, alloc);
  dds_delete (pp);
}

/* A discriminator is a UTF-16 code unit, so writing a surrogate or a value
   outside 16 bits fails, as does reading a surrogate */
CU_Test (ddsc_wide_types, union_discriminator_invalid)
{
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &W(tkd_desc)), DDS_RETCODE_OK);
  const wchar_t invalid[] = { (wchar_t) 0xd800, (wchar_t) 0xdfff, (sizeof (wchar_t) > 2) ? (wchar_t) 0x10000 : (wchar_t) 0xdc00 };
  for (size_t i = 0; i < sizeof (invalid) / sizeof (invalid[0]); i++)
  {
    const W(tkd) s = { .u = { ._d = invalid[i] } };
    for (int v = 0; v < 2; v++)
    {
      const enum dds_cdr_enc_version xv = v ? DDSI_RTPS_CDR_ENC_VERSION_2 : DDSI_RTPS_CDR_ENC_VERSION_1;
      uint32_t size;
      CU_ASSERT_EQ (wide_write (&desc, &s, xv, false, &size), NULL);
      CU_ASSERT_EQ (wide_write (&desc, &s, xv, true, &size), NULL);
      CU_ASSERT_EQ (dds_stream_getsize_sample ((const char *) &s, &desc, xv), SIZE_MAX);
      CU_ASSERT_EQ (dds_stream_getsize_key ((const char *) &s, &desc, xv), SIZE_MAX);
      dds_ostream_t os;
      dds_ostream_init (&os, alloc, 0, xv);
      CU_ASSERT (!dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, alloc, (const char *) &s, &desc));
      dds_ostream_fini (&os, alloc);
    }
  }

  /* the discriminator, then the case value or nothing, then v */
  for (int be = 0; be < 2; be++)
  {
    static const uint32_t discs[] = { 0xd7ff, 0xd800, 0xdbff, 0xdc00, 0xdfff, 0xe000 };
    for (size_t i = 0; i < sizeof (discs) / sizeof (discs[0]); i++)
    {
      const uint32_t disc = discs[i];
      unsigned char cdr[8] = { 0 };
      cdr[be ? 0 : 1] = (unsigned char) (disc >> 8);
      cdr[be ? 1 : 0] = (unsigned char) disc;
      const bool valid = disc < 0xd800 || disc >= 0xe000;
      uint32_t actsize;
      tprintf ("%s discriminator 0x%"PRIx32" (%s)\n", be ? "BE" : "LE", disc, valid ? "valid" : "invalid");
      union { uint32_t align; unsigned char d[8]; } copy;
      memcpy (copy.d, cdr, sizeof (copy.d));
      CU_ASSERT_EQ (dds_stream_normalize (copy.d, sizeof (copy.d), be != wide_native_be (), DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actsize) == DDS_STREAM_NORMALIZE_SUCCESS, valid);
      memcpy (copy.d, cdr, 2);
      CU_ASSERT_EQ (dds_stream_normalize (copy.d, 2, be != wide_native_be (), DDSI_RTPS_CDR_ENC_VERSION_2, &desc, true, &actsize) == DDS_STREAM_NORMALIZE_SUCCESS, valid);
    }
  }
  dds_cdrstream_desc_fini (&desc, alloc);
}

/* Reading a case value that cannot be constructed gives the union its
   default with USE_DEFAULT: the discriminator is 0, for which there is no
   case */
CU_Test (ddsc_wide_types, union_discriminator_use_default)
{
  struct dds_cdrstream_desc wdesc, rdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&wdesc, &W(tcw_desc)), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rdesc, &W(tcr_desc)), DDS_RETCODE_OK);
  const W(tcw) ws[] = {
    { .u = { ._d = L'a', ._u.s = "ab" }, .v = 1 },
    { .u = { ._d = L'a', ._u.s = "abc" }, .v = 2 },
    { .u = { ._d = L'b', ._u.l = 3 }, .v = 3 }
  };
  for (size_t i = 0; i < sizeof (ws) / sizeof (ws[0]); i++)
  {
    for (int v = 0; v < 2; v++)
    {
      const enum dds_cdr_enc_version xv = v ? DDSI_RTPS_CDR_ENC_VERSION_2 : DDSI_RTPS_CDR_ENC_VERSION_1;
      for (int be = 0; be < 2; be++)
      {
        uint32_t size, actsize;
        unsigned char *data = wide_write (&wdesc, &ws[i], xv, be, &size);
        CU_ASSERT_NEQ_FATAL (data, NULL);
        CU_ASSERT_EQ_FATAL (dds_stream_normalize (data, size, be != wide_native_be (), xv, &rdesc, false, &actsize), DDS_STREAM_NORMALIZE_SUCCESS);
        dds_istream_t is;
        dds_istream_init_well_formed (&is, actsize, data, xv);
        W(tcr) r;
        memset (&r, 0, sizeof (r));
        dds_stream_read_sample (&is, &r, alloc, &rdesc);
        CU_ASSERT_EQ (r.v, ws[i].v);
        switch (i)
        {
          case 0:
            CU_ASSERT_EQ (r.u._d, L'a');
            CU_ASSERT_STREQ (r.u._u.s, "ab");
            break;
          case 1:
            CU_ASSERT_EQ (r.u._d, 0);
            break;
          case 2:
            CU_ASSERT_EQ (r.u._d, L'b');
            CU_ASSERT_EQ (r.u._u.l, 3);
            break;
        }
        dds_stream_free_sample (&r, alloc, rdesc.ops.ops);
        ddsrt_free (data);
      }
    }
  }
  dds_cdrstream_desc_fini (&wdesc, alloc);
  dds_cdrstream_desc_fini (&rdesc, alloc);
}

static bool eq_key_kwf (const void *va, const void *vb)
{
  const W(kwf) *a = va, *b = vb;
  return a->a == b->a && a->b[0] == b->b[0] && a->b[1] == b->b[1];
}

static bool eq_kwf (const void *va, const void *vb)
{
  const W(kwf) *a = va, *b = vb;
  return eq_key_kwf (a, b) && a->v == b->v;
}

/* Wide characters as keys of a final type, as such and in an array, with
   the descriptor of idlc and that of the type builder */
#define C(t, ...) { &W(t##_desc), &(W(t)) { __VA_ARGS__ }, eq_##t, eq_key_##t }
CU_Test (ddsc_wide_types, wchar_key)
{
  const struct wide_case cases[] = {
    C(kwf, .a = L'a', .b = { 0x20ac, 0xffff }, .v = 1),
    C(kwf, .a = 0, .b = { 0xd7ff, 0xe000 }, .v = 2)
  };
  wide_run (cases, sizeof (cases) / sizeof (cases[0]));
}
#undef C

#undef W
