// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <stdio.h>
#include <string.h>
#include <inttypes.h>

#include "dds/dds.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/string.h"
#include "dds/ddsc/dds_opcodes.h"
#include "dds/cdr/dds_cdrstream.h"
#include "dds/ddsi/ddsi_typelib.h"
#include "CUnit/Test.h"
#include "test_common.h"
#include "test_util.h"
#include "DerivedKeys.h"
#include "DerivedKeysKeylist.h"

/* A struct that declares key members of its own and derives from a struct
   that may have none (XTypes 1.3 does not allow it, 1.4 Beta 1
   does) has the key of the struct with the members of its bases inlined:
   the same key members in the same order, the same sample and key bytes,
   the same key hash and the same instances. The flattened types in
   DerivedKeys.idl are the reference.

   Topics of such types need Compatibility/AllowDerivedKeys. Without it,
   everything that does not need a topic is the same, and creating a topic
   of the derived type fails while the flattened type remains usable. */

static dds_entity_t dom, pp;
static bool dk_allow;

static void derived_keys_init_setting (bool allow)
{
  dk_allow = allow;
  dom = test_create_domain_from_env (0, allow ? "<Compatibility><AllowDerivedKeys>true</AllowDerivedKeys></Compatibility>" : "");
  CU_ASSERT_GT_FATAL (dom, 0);
  pp = dds_create_participant (0, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
}

static void derived_keys_init (void)
{
  derived_keys_init_setting (true);
}

static void derived_keys_off_init (void)
{
  derived_keys_init_setting (false);
}

static void derived_keys_fini (void)
{
  CU_ASSERT_EQ (dds_delete (dom), DDS_RETCODE_OK);
}

/* Every leaf of the flattened types has its own value, which changes by one
   if the leaf has index "vary" */
#define LEAF(T, x, n) ((x) = (T) (10 * (n) + 1 + (vary == (n))))
#define FILL_TB(x, n) do { LEAF (int32_t, (x).a, (n)); LEAF (uint8_t, (x).b, (n) + 1); } while (0)
#define FILL_TE(x, n) do { FILL_TB (x, n); LEAF (int16_t, (x).e, (n) + 2); } while (0)
#define FILL_TD(x, n) do { FILL_TB (x, n); LEAF (uint8_t, (x).k, (n) + 2); LEAF (int32_t, (x).d, (n) + 3); } while (0)

#define DEFINE_FILLS(M) \
  static void fill_##M##_top (void *vs, int vary) { \
    DerivedKeys_##M##_top_TD *s = vs; FILL_TD (*s, 0); } \
  static void fill_##M##_member (void *vs, int vary) { \
    DerivedKeys_##M##_member_TO *s = vs; LEAF (uint8_t, s->p, 0); FILL_TD (s->o, 1); LEAF (int64_t, s->q, 5); } \
  static void fill_##M##_seq (void *vs, int vary) { \
    static DerivedKeys_##M##_seq_TD o[2]; \
    DerivedKeys_##M##_seq_TO *s = vs; LEAF (uint8_t, s->p, 0); FILL_TD (o[0], 1); FILL_TD (o[1], 5); LEAF (int64_t, s->q, 9); \
    s->o._buffer = o; s->o._length = s->o._maximum = 2; s->o._release = false; } \
  static void fill_##M##_base_first (void *vs, int vary) { \
    DerivedKeys_##M##_base_first_TO *s = vs; LEAF (uint8_t, s->p, 0); FILL_TB (s->x, 1); FILL_TD (s->o, 3); } \
  static void fill_##M##_base_last (void *vs, int vary) { \
    DerivedKeys_##M##_base_last_TO *s = vs; LEAF (uint8_t, s->p, 0); FILL_TD (s->o, 1); FILL_TB (s->x, 5); } \
  static void fill_##M##_self (void *vs, int vary) { \
    DerivedKeys_##M##_self_TD *s = vs; LEAF (int32_t, s->a, 0); LEAF (uint8_t, s->b, 1); FILL_TB (s->x, 2); LEAF (int32_t, s->d, 4); } \
  static void fill_##M##_sibling (void *vs, int vary) { \
    DerivedKeys_##M##_sibling_TO *s = vs; LEAF (uint8_t, s->p, 0); FILL_TE (s->y, 1); FILL_TD (s->o, 4); } \
  static void fill_##M##_low_id_top (void *vs, int vary) { \
    DerivedKeys_##M##_low_id_top_TD *s = vs; FILL_TD (*s, 0); } \
  static void fill_##M##_low_id_member (void *vs, int vary) { \
    DerivedKeys_##M##_low_id_member_TO *s = vs; LEAF (uint8_t, s->p, 0); FILL_TD (s->o, 1); LEAF (int64_t, s->q, 5); }

DEFINE_FILLS (Final)
DEFINE_FILLS (Appendable)
DEFINE_FILLS (Mutable)

#undef DEFINE_FILLS
#undef FILL_TD
#undef FILL_TE
#undef FILL_TB
#undef LEAF

enum dk_ext { DK_FINAL, DK_APPENDABLE, DK_MUTABLE, DK_NEXT };
static const char *dk_ext_names[] = { "final", "appendable", "mutable" };

/* The types of a scenario as dynamic types: structs in dependency order, the
   last one is the topic type, member ids as idlc assigns them */
enum dk_kind { DK_OCTET, DK_SHORT, DK_LONG, DK_LLONG, DK_STRUCT, DK_SEQ };
struct dk_member { const char *name; enum dk_kind kind; int ref; bool key; uint32_t id; };
struct dk_struct { const char *name; int base; uint32_t n; struct dk_member m[3]; };
struct dk_types { uint32_t n; struct dk_struct s[4]; };

#define DK_TB { "TB", -1, 2, { { "a", DK_LONG, -1, false, 0 }, { "b", DK_OCTET, -1, false, 1 } } }
#define DK_TD(base) { "TD", base, 2, { { "k", DK_OCTET, -1, true, 2 }, { "d", DK_LONG, -1, false, 3 } } }
#define DK_TB_LOW_ID { "TB", -1, 2, { { "a", DK_LONG, -1, true, 10 }, { "b", DK_OCTET, -1, false, 11 } } }
#define DK_TD_LOW_ID(base) { "TD", base, 2, { { "k", DK_OCTET, -1, true, 5 }, { "d", DK_LONG, -1, false, 6 } } }
#define DK_TO(o, kind) { "TO", -1, 3, { { "p", DK_OCTET, -1, false, 0 }, { "o", kind, o, true, 1 }, { "q", DK_LLONG, -1, false, 2 } } }

struct dk_scenario {
  const char *name;
  int nleaves;
  bool keyless_base; /* TD derives from a keyless base */
  struct dk_types types;
  const dds_topic_descriptor_t *flat[DK_NEXT];
  void (*fill[DK_NEXT]) (void *vs, int vary);
  const dds_topic_descriptor_t *keylist[DK_NEXT];
};

#define DK_DESCS(scenario, topic) \
  { &DerivedKeys_Final_##scenario##_##topic##_desc, &DerivedKeys_Appendable_##scenario##_##topic##_desc, &DerivedKeys_Mutable_##scenario##_##topic##_desc }, \
  { fill_Final_##scenario, fill_Appendable_##scenario, fill_Mutable_##scenario }
#define DK_KEYLIST(scenario, topic) \
  { &DerivedKeysKeylist_Final_##scenario##_##topic##_desc, &DerivedKeysKeylist_Appendable_##scenario##_##topic##_desc, &DerivedKeysKeylist_Mutable_##scenario##_##topic##_desc }

static const struct dk_scenario dk_scenarios[] = {
  { "top", 4, true, { 2, { DK_TB, DK_TD (0) } },
    DK_DESCS (top, TD), DK_KEYLIST (top, TD) },
  { "member", 6, true, { 3, { DK_TB, DK_TD (0), DK_TO (1, DK_STRUCT) } },
    DK_DESCS (member, TO), DK_KEYLIST (member, TO) },
  { "seq", 10, true, { 3, { DK_TB, DK_TD (0), DK_TO (1, DK_SEQ) } },
    DK_DESCS (seq, TO), { NULL, NULL, NULL } },
  { "base_first", 7, true, { 3, { DK_TB, DK_TD (0),
      { "TO", -1, 3, { { "p", DK_OCTET, -1, false, 0 }, { "x", DK_STRUCT, 0, true, 1 }, { "o", DK_STRUCT, 1, true, 2 } } } } },
    DK_DESCS (base_first, TO), DK_KEYLIST (base_first, TO) },
  { "base_last", 7, true, { 3, { DK_TB, DK_TD (0),
      { "TO", -1, 3, { { "p", DK_OCTET, -1, false, 0 }, { "o", DK_STRUCT, 1, true, 1 }, { "x", DK_STRUCT, 0, true, 2 } } } } },
    DK_DESCS (base_last, TO), DK_KEYLIST (base_last, TO) },
  { "self", 5, true, { 2, { DK_TB,
      { "TD", 0, 2, { { "x", DK_STRUCT, 0, true, 2 }, { "d", DK_LONG, -1, false, 3 } } } } },
    DK_DESCS (self, TD), { NULL, NULL, NULL } },
  { "sibling", 8, true, { 4, { DK_TB, { "TE", 0, 1, { { "e", DK_SHORT, -1, false, 2 } } }, DK_TD (0),
      { "TO", -1, 3, { { "p", DK_OCTET, -1, false, 0 }, { "y", DK_STRUCT, 1, true, 1 }, { "o", DK_STRUCT, 2, true, 2 } } } } },
    DK_DESCS (sibling, TO), DK_KEYLIST (sibling, TO) },
  { "low_id_top", 4, false, { 2, { DK_TB_LOW_ID, DK_TD_LOW_ID (0) } },
    DK_DESCS (low_id_top, TD), DK_KEYLIST (low_id_top, TD) },
  { "low_id_member", 6, false, { 3, { DK_TB_LOW_ID, DK_TD_LOW_ID (0), DK_TO (1, DK_STRUCT) } },
    DK_DESCS (low_id_member, TO), DK_KEYLIST (low_id_member, TO) }
};

#undef DK_KEYLIST
#undef DK_DESCS
#undef DK_TO
#undef DK_TD_LOW_ID
#undef DK_TB_LOW_ID
#undef DK_TD
#undef DK_TB

/* The number of PLM instructions that say that the members of the base are
   not part of the key: those of a mutable struct with a key of its own and a
   keyless base */
static uint32_t dk_count_base_not_key (const dds_topic_descriptor_t *desc)
{
  uint32_t n = 0;
  for (uint32_t i = 0; i < desc->m_nops; i++)
  {
    const uint32_t insn = desc->m_ops[i];
    if (DDS_OP (insn) == DDS_OP_PLM && (DDS_PLM_FLAGS (insn) & DDS_OP_FLAG_BASE) && (DDS_PLM_FLAGS (insn) & DDS_PLM_FLAG_BASE_NOT_KEY))
      n++;
  }
  return n;
}

static const struct dds_cdrstream_allocator *dk_alloc = &dds_cdrstream_default_allocator;

struct dk_bytes { unsigned char *d; uint32_t n; };

static void dk_take_os (struct dk_bytes *b, dds_ostream_t *os)
{
  b->n = os->m_index;
  b->d = ddsrt_memdup (os->m_buffer, os->m_index);
  dds_ostream_fini (os, dk_alloc);
}

static void dk_take_osBE (struct dk_bytes *b, dds_ostreamBE_t *os)
{
  b->n = os->x.m_index;
  b->d = ddsrt_memdup (os->x.m_buffer, os->x.m_index);
  dds_ostreamBE_fini (os, dk_alloc);
}

static bool dk_equal (const struct dk_bytes *a, const struct dk_bytes *b)
{
  return a->n == b->n && memcmp (a->d, b->d, a->n) == 0;
}

static void dk_free (struct dk_bytes *b)
{
  ddsrt_free (b->d);
  b->d = NULL;
}

/* Sample, key and key hash of a sample of the flattened type */
struct dk_ser { struct dk_bytes sample, key, keyhash; };

static void dk_serialize (struct dk_ser *ser, const struct dds_cdrstream_desc *desc, const void *sample, enum dds_cdr_enc_version xcdrv)
{
  dds_ostream_t os;
  dds_ostreamBE_t osBE;
  dds_ostream_init (&os, dk_alloc, 0, xcdrv);
  CU_ASSERT_FATAL (dds_stream_write_sample (&os, dk_alloc, sample, desc));
  dk_take_os (&ser->sample, &os);
  dds_ostream_init (&os, dk_alloc, 0, xcdrv);
  CU_ASSERT_FATAL (dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, dk_alloc, sample, desc));
  dk_take_os (&ser->key, &os);
  dds_ostreamBE_init (&osBE, dk_alloc, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  CU_ASSERT_FATAL (dds_stream_write_keyBE (&osBE, DDS_CDR_KEY_SERIALIZATION_KEYHASH, dk_alloc, sample, desc));
  dk_take_osBE (&ser->keyhash, &osBE);
}

static void dk_ser_fini (struct dk_ser *ser)
{
  dk_free (&ser->sample);
  dk_free (&ser->key);
  dk_free (&ser->keyhash);
}

/* A sample of the derived type, read from the serialized flattened sample */
static void *dk_read_sample (const dds_topic_descriptor_t *tdesc, const struct dds_cdrstream_desc *desc, const struct dk_bytes *sample, enum dds_cdr_enc_version xcdrv)
{
  unsigned char *copy = ddsrt_memdup (sample->d, sample->n);
  uint32_t actual_size;
  CU_ASSERT_EQ_FATAL (dds_stream_normalize (copy, sample->n, false, xcdrv, desc, false, &actual_size), DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (actual_size, sample->n);
  void *s = ddsrt_calloc (1, tdesc->m_size);
  dds_istream_t is;
  dds_istream_init_well_formed (&is, sample->n, copy, xcdrv);
  dds_stream_read_sample (&is, s, dk_alloc, desc);
  ddsrt_free (copy);
  return s;
}

static void dk_free_sample (void *s, const struct dds_cdrstream_desc *desc)
{
  dds_stream_free_sample (s, dk_alloc, desc->ops.ops);
  ddsrt_free (s);
}

/* Key names without the "parent." that final and appendable derived structs
   have for the members of their bases */
static void dk_strip_parent (char *dst, size_t size, const char *src)
{
  size_t i = 0;
  while (*src && i + 1 < size)
  {
    if (strncmp (src, "parent.", 7) == 0)
      src += 7;
    else
      dst[i++] = *src++;
  }
  dst[i] = 0;
}

#define DK_KEY_FLAGS (DDS_TOPIC_FIXED_KEY | DDS_TOPIC_FIXED_KEY_XCDR2 | DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH | \
  DDS_TOPIC_KEY_MUTABLE | DDS_TOPIC_KEY_APPENDABLE | DDS_TOPIC_KEY_SEQUENCE | DDS_TOPIC_KEY_ARRAY_NONPRIM | \
  DDS_TOPIC_KEY_UNION | DDS_TOPIC_KEY_NO_ALLOC)

static void dk_check_key_descriptors (const dds_topic_descriptor_t *derived, const dds_topic_descriptor_t *flat)
{
  CU_ASSERT_EQ_FATAL (derived->m_nkeys, flat->m_nkeys);
  for (uint32_t k = 0; k < flat->m_nkeys; k++)
  {
    char dname[100], fname[100];
    dk_strip_parent (dname, sizeof (dname), derived->m_keys[k].m_name);
    dk_strip_parent (fname, sizeof (fname), flat->m_keys[k].m_name);
    tprintf ("  key %"PRIu32": %s (%"PRIu32") flat %s (%"PRIu32")\n", k, derived->m_keys[k].m_name, derived->m_keys[k].m_idx, flat->m_keys[k].m_name, flat->m_keys[k].m_idx);
    CU_ASSERT_STREQ (dname, fname);
    CU_ASSERT_EQ (derived->m_keys[k].m_idx, flat->m_keys[k].m_idx);
  }
  CU_ASSERT_EQ (derived->m_flagset & DK_KEY_FLAGS, flat->m_flagset & DK_KEY_FLAGS);
}

static void dk_check_serialization (const dds_topic_descriptor_t *derived, const dds_topic_descriptor_t *flat, void (*fill) (void *vs, int vary), int nleaves)
{
  struct dds_cdrstream_desc ddesc, fdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&ddesc, derived), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&fdesc, flat), DDS_RETCODE_OK);
  const uint32_t reprs = dds_stream_supported_data_representations (flat->m_ops);
  CU_ASSERT_EQ (dds_stream_supported_data_representations (derived->m_ops), reprs);
  void *fs = ddsrt_malloc (flat->m_size);
  for (int v = 1; v <= 2; v++)
  {
    const enum dds_cdr_enc_version xcdrv = (v == 1) ? DDSI_RTPS_CDR_ENC_VERSION_1 : DDSI_RTPS_CDR_ENC_VERSION_2;
    if (!(reprs & (v == 1 ? DDS_DATA_REPRESENTATION_FLAG_XCDR1 : DDS_DATA_REPRESENTATION_FLAG_XCDR2)))
      continue;
    for (int vary = -1; vary < nleaves; vary++)
    {
      memset (fs, 0, flat->m_size);
      fill (fs, vary);
      struct dk_ser f, d;
      dk_serialize (&f, &fdesc, fs, xcdrv);

      void *ds = dk_read_sample (derived, &ddesc, &f.sample, xcdrv);
      dk_serialize (&d, &ddesc, ds, xcdrv);
      CU_ASSERT (dk_equal (&d.sample, &f.sample));
      CU_ASSERT (dk_equal (&d.key, &f.key));
      CU_ASSERT (dk_equal (&d.keyhash, &f.keyhash));
      if (!dk_equal (&d.key, &f.key) || !dk_equal (&d.keyhash, &f.keyhash))
        tprintf ("  XCDR%d, leaf %d: key or key hash differs from the flattened type\n", v, vary);
      CU_ASSERT_EQ (dds_stream_getsize_sample (ds, &ddesc, xcdrv), f.sample.n);
      CU_ASSERT_EQ (dds_stream_getsize_key (ds, &ddesc, xcdrv), f.key.n);

      /* Key from the serialized sample and the key hash from the serialized
         key, as a reader computes them */
      dds_istream_t is;
      dds_ostream_t os;
      dds_ostreamBE_t osBE;
      struct dk_bytes kd, kh;
      dds_istream_init_well_formed (&is, f.sample.n, f.sample.d, xcdrv);
      dds_ostream_init (&os, dk_alloc, 0, xcdrv);
      CU_ASSERT_FATAL (dds_stream_extract_key_from_data (&is, &os, dk_alloc, &ddesc));
      dk_take_os (&kd, &os);
      CU_ASSERT (dk_equal (&kd, &f.key));
      dk_free (&kd);
      unsigned char *key = ddsrt_memdup (f.key.d, f.key.n);
      uint32_t actual_size;
      CU_ASSERT_EQ_FATAL (dds_stream_normalize (key, f.key.n, false, xcdrv, &ddesc, true, &actual_size), DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ (actual_size, f.key.n);
      dds_istream_init_well_formed (&is, f.key.n, key, xcdrv);
      dds_ostreamBE_init (&osBE, dk_alloc, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
      CU_ASSERT_FATAL (dds_stream_extract_keyBE_from_key (&is, &osBE, DDS_CDR_KEY_SERIALIZATION_KEYHASH, dk_alloc, &ddesc));
      dk_take_osBE (&kh, &osBE);
      CU_ASSERT (dk_equal (&kh, &f.keyhash));
      dk_free (&kh);

      /* A sample with only the key, as an instance holds it */
      void *ks = ddsrt_calloc (1, derived->m_size);
      dds_istream_init_well_formed (&is, f.key.n, key, xcdrv);
      CU_ASSERT_FATAL (dds_stream_read_key (&is, ks, dk_alloc, &ddesc));
      dds_ostream_init (&os, dk_alloc, 0, xcdrv);
      CU_ASSERT_FATAL (dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, dk_alloc, ks, &ddesc));
      dk_take_os (&kd, &os);
      CU_ASSERT (dk_equal (&kd, &f.key));
      dk_free (&kd);
      dk_free_sample (ks, &ddesc);
      ddsrt_free (key);

      dk_free_sample (ds, &ddesc);
      dk_ser_fini (&d);
      dk_ser_fini (&f);
    }
  }
  ddsrt_free (fs);
  dds_cdrstream_desc_fini (&fdesc, dk_alloc);
  dds_cdrstream_desc_fini (&ddesc, dk_alloc);
}

struct dk_instances {
  dds_instance_handle_t handles[16];
  uint32_t n_instances, n_disposed;
};

/* Write a sample for each leaf variation, dispose those that have another
   key than the first, as told by the flattened type, and count what the
   reader sees */
static void dk_write_instances (struct dk_instances *res, const dds_topic_descriptor_t *tdesc, const dds_topic_descriptor_t *flat, void (*fill) (void *vs, int vary), int nleaves, const bool *disposed)
{
  static uint32_t topic_seq;
  char topic_name[100];
  create_unique_topic_name ("ddsc_derived_keys", topic_name, sizeof (topic_name));
  (void) snprintf (topic_name + strlen (topic_name), sizeof (topic_name) - strlen (topic_name), "_%"PRIu32, topic_seq++);
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  const dds_entity_t tp = dds_create_topic (pp, tdesc, topic_name, qos, NULL);
  CU_ASSERT_GT_FATAL (tp, 0);
  const dds_entity_t rd = dds_create_reader (pp, tp, qos, NULL);
  CU_ASSERT_GT_FATAL (rd, 0);
  const dds_entity_t wr = dds_create_writer (pp, tp, qos, NULL);
  CU_ASSERT_GT_FATAL (wr, 0);
  dds_delete_qos (qos);

  struct dds_cdrstream_desc desc, fdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, tdesc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&fdesc, flat), DDS_RETCODE_OK);
  void *fs = ddsrt_malloc (flat->m_size);
  CU_ASSERT_FATAL (nleaves + 1 <= (int) (sizeof (res->handles) / sizeof (res->handles[0])));
  for (int pass = 0; pass < 2; pass++)
  {
    for (int vary = -1; vary < nleaves; vary++)
    {
      if (pass == 1 && !disposed[vary + 1])
        continue;
      memset (fs, 0, flat->m_size);
      fill (fs, vary);
      struct dk_ser f;
      dk_serialize (&f, &fdesc, fs, DDSI_RTPS_CDR_ENC_VERSION_2);
      void *s = (tdesc == flat) ? fs : dk_read_sample (tdesc, &desc, &f.sample, DDSI_RTPS_CDR_ENC_VERSION_2);
      if (pass == 0)
      {
        CU_ASSERT_EQ_FATAL (dds_register_instance (wr, &res->handles[vary + 1], s), DDS_RETCODE_OK);
        CU_ASSERT_EQ_FATAL (dds_write (wr, s), DDS_RETCODE_OK);
      }
      else
      {
        CU_ASSERT_EQ_FATAL (dds_dispose (wr, s), DDS_RETCODE_OK);
      }
      if (s != fs)
        dk_free_sample (s, &desc);
      dk_ser_fini (&f);
    }
  }
  ddsrt_free (fs);
  dds_cdrstream_desc_fini (&fdesc, dk_alloc);
  dds_cdrstream_desc_fini (&desc, dk_alloc);

  /* Local delivery is synchronous */
  void *ptrs[32] = { NULL };
  dds_sample_info_t si[32];
  const int32_t n = dds_take (rd, ptrs, si, 32, 32);
  CU_ASSERT_GT_FATAL (n, 0);
  dds_instance_handle_t seen[32];
  res->n_instances = res->n_disposed = 0;
  for (int32_t i = 0; i < n; i++)
  {
    uint32_t j;
    for (j = 0; j < res->n_instances && seen[j] != si[i].instance_handle; j++)
      ;
    if (j == res->n_instances)
    {
      seen[res->n_instances++] = si[i].instance_handle;
      if (si[i].instance_state == DDS_NOT_ALIVE_DISPOSED_INSTANCE_STATE)
        res->n_disposed++;
    }
  }
  CU_ASSERT_EQ (dds_return_loan (rd, ptrs, n), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_delete (tp), DDS_RETCODE_OK);
}

static void dk_check_instances (const dds_topic_descriptor_t *derived, const dds_topic_descriptor_t *flat, void (*fill) (void *vs, int vary), int nleaves)
{
  /* Dispose the instances whose key differs from that of the first sample
     in the flattened type */
  bool disposed[16] = { false };
  struct dds_cdrstream_desc fdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&fdesc, flat), DDS_RETCODE_OK);
  void *fs = ddsrt_malloc (flat->m_size);
  struct dk_ser first;
  memset (fs, 0, flat->m_size);
  fill (fs, -1);
  dk_serialize (&first, &fdesc, fs, DDSI_RTPS_CDR_ENC_VERSION_2);
  for (int vary = 0; vary < nleaves; vary++)
  {
    struct dk_ser f;
    memset (fs, 0, flat->m_size);
    fill (fs, vary);
    dk_serialize (&f, &fdesc, fs, DDSI_RTPS_CDR_ENC_VERSION_2);
    disposed[vary + 1] = !dk_equal (&f.key, &first.key);
    dk_ser_fini (&f);
  }
  dk_ser_fini (&first);
  ddsrt_free (fs);
  dds_cdrstream_desc_fini (&fdesc, dk_alloc);

  struct dk_instances f, d;
  dk_write_instances (&f, flat, flat, fill, nleaves, disposed);
  dk_write_instances (&d, derived, flat, fill, nleaves, disposed);
  for (int i = 0; i <= nleaves; i++)
    for (int j = i + 1; j <= nleaves; j++)
      CU_ASSERT_EQ ((d.handles[i] == d.handles[j]), (f.handles[i] == f.handles[j]));
  tprintf ("  instances %"PRIu32" disposed %"PRIu32", flat %"PRIu32" disposed %"PRIu32"\n", d.n_instances, d.n_disposed, f.n_instances, f.n_disposed);
  CU_ASSERT_EQ (d.n_instances, f.n_instances);
  CU_ASSERT_EQ (d.n_disposed, f.n_disposed);
  CU_ASSERT_GT (f.n_disposed, 0);
}

/* Without the setting, a topic of the derived type cannot be created, one of
   the flattened type can */
static void dk_check_refused (const dds_topic_descriptor_t *derived, const dds_topic_descriptor_t *flat)
{
  char topic_name[100];
  create_unique_topic_name ("ddsc_derived_keys", topic_name, sizeof (topic_name));
  CU_ASSERT_EQ (dds_create_topic (pp, derived, topic_name, NULL, NULL), DDS_RETCODE_BAD_PARAMETER);
  const dds_entity_t tp = dds_create_topic (pp, flat, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp, 0);
  CU_ASSERT_EQ (dds_delete (tp), DDS_RETCODE_OK);
}

static void dk_check (const dds_topic_descriptor_t *derived, const struct dk_scenario *sc, enum dk_ext ext)
{
  CU_ASSERT_EQ (dk_count_base_not_key (derived), (ext == DK_MUTABLE && sc->keyless_base) ? 1u : 0u);
  dk_check_key_descriptors (derived, sc->flat[ext]);
  dk_check_serialization (derived, sc->flat[ext], sc->fill[ext], sc->nleaves);
  if (dk_allow)
    dk_check_instances (derived, sc->flat[ext], sc->fill[ext], sc->nleaves);
  else
    dk_check_refused (derived, sc->flat[ext]);
}

/* What the type builder makes of the type information of a descriptor */
static dds_topic_descriptor_t *dk_type_builder_desc (dds_typeinfo_t *type_info)
{
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, pp, type_info, 0, &desc), DDS_RETCODE_OK);
  return desc;
}

/* Types with #pragma keylist from idlc, and the type builder from their
   type information */
static void dk_keylist (void)
{
  for (size_t s = 0; s < sizeof (dk_scenarios) / sizeof (dk_scenarios[0]); s++)
  {
    const struct dk_scenario *sc = &dk_scenarios[s];
    for (enum dk_ext ext = DK_FINAL; ext < DK_NEXT; ext++)
    {
      if (sc->keylist[ext] == NULL)
        continue;
      const dds_topic_descriptor_t *idlc = sc->keylist[ext];
      tprintf ("%s %s: idlc\n", sc->name, dk_ext_names[ext]);
      dk_check (idlc, sc, ext);

      /* The type is in the type library only if a topic of the type
         exists, which the setting allows; the dynamic types cover the
         type builder without the setting */
      if (!dk_allow)
        continue;
      tprintf ("%s %s: type builder\n", sc->name, dk_ext_names[ext]);
      dds_typeinfo_t *type_info = ddsi_typeinfo_deser (idlc->type_information.data, idlc->type_information.sz);
      CU_ASSERT_NEQ_FATAL (type_info, NULL);
      dds_topic_descriptor_t *tb = dk_type_builder_desc (type_info);
      CU_ASSERT_EQ (tb->m_nops, idlc->m_nops);
      CU_ASSERT_MEMEQ (tb->m_ops, tb->m_nops * sizeof (*tb->m_ops), idlc->m_ops, idlc->m_nops * sizeof (*idlc->m_ops));
      CU_ASSERT_EQ_FATAL (tb->m_nkeys, idlc->m_nkeys);
      for (uint32_t k = 0; k < idlc->m_nkeys; k++)
      {
        CU_ASSERT_STREQ (tb->m_keys[k].m_name, idlc->m_keys[k].m_name);
        CU_ASSERT_EQ (tb->m_keys[k].m_idx, idlc->m_keys[k].m_idx);
        CU_ASSERT_EQ (tb->m_keys[k].m_offset, idlc->m_keys[k].m_offset);
      }
      dk_check (tb, sc, ext);
      dds_delete_topic_descriptor (tb);
      dds_free_typeinfo (type_info);
    }
  }
}

CU_Test (ddsc_derived_keys, keylist, .init = derived_keys_init, .fini = derived_keys_fini, .timeout = 30)
{
  dk_keylist ();
}

CU_Test (ddsc_derived_keys, keylist_setting_off, .init = derived_keys_off_init, .fini = derived_keys_fini, .timeout = 30)
{
  dk_keylist ();
}

static dds_dynamic_type_t dk_create_struct (const struct dk_types *types, dds_dynamic_type_t *dtypes, uint32_t i, const char *prefix, enum dk_ext ext)
{
  static const enum dds_dynamic_type_extensibility dext[] = { DDS_DYNAMIC_TYPE_EXT_FINAL, DDS_DYNAMIC_TYPE_EXT_APPENDABLE, DDS_DYNAMIC_TYPE_EXT_MUTABLE };
  static const dds_dynamic_type_kind_t prim[] = { [DK_OCTET] = DDS_DYNAMIC_BYTE, [DK_SHORT] = DDS_DYNAMIC_INT16, [DK_LONG] = DDS_DYNAMIC_INT32, [DK_LLONG] = DDS_DYNAMIC_INT64 };
  const struct dk_struct *ts = &types->s[i];
  char name[100];
  (void) snprintf (name, sizeof (name), "%s::%s", prefix, ts->name);
  dds_dynamic_type_t t = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRUCTURE, .name = name,
    .base_type = (ts->base >= 0) ? DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&dtypes[ts->base])) : (dds_dynamic_type_spec_t) { 0 } });
  CU_ASSERT_EQ_FATAL (t.ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&t, dext[ext]), DDS_RETCODE_OK);
  for (uint32_t m = 0; m < ts->n; m++)
  {
    const struct dk_member *tm = &ts->m[m];
    dds_dynamic_member_descriptor_t md;
    switch (tm->kind)
    {
      case DK_STRUCT:
        md = DDS_DYNAMIC_MEMBER_ID (dds_dynamic_type_ref (&dtypes[tm->ref]), tm->name, tm->id);
        break;
      case DK_SEQ: {
        char seqname[100];
        (void) snprintf (seqname, sizeof (seqname), "%s::seq_%s", prefix, types->s[tm->ref].name);
        dds_dynamic_type_t seq = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) {
          .kind = DDS_DYNAMIC_SEQUENCE, .name = seqname, .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&dtypes[tm->ref])) });
        CU_ASSERT_EQ_FATAL (seq.ret, DDS_RETCODE_OK);
        md = DDS_DYNAMIC_MEMBER_ID (seq, tm->name, tm->id);
        break;
      }
      default:
        md = DDS_DYNAMIC_MEMBER_ID_PRIM (prim[tm->kind], tm->name, tm->id);
        break;
    }
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, md), DDS_RETCODE_OK);
    if (tm->key)
      CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&t, tm->id, true), DDS_RETCODE_OK);
  }
  return t;
}

/* Dynamic types, which is also what XML types are; registering them does
   not need the setting */
static void dk_dynamic (void)
{
  for (size_t s = 0; s < sizeof (dk_scenarios) / sizeof (dk_scenarios[0]); s++)
  {
    const struct dk_scenario *sc = &dk_scenarios[s];
    for (enum dk_ext ext = DK_FINAL; ext < DK_NEXT; ext++)
    {
      tprintf ("%s %s: dynamic type\n", sc->name, dk_ext_names[ext]);
      char prefix[100];
      (void) snprintf (prefix, sizeof (prefix), "DerivedKeysDynamic::%s::%s", dk_ext_names[ext], sc->name);
      dds_dynamic_type_t dtypes[4];
      for (uint32_t i = 0; i < sc->types.n; i++)
        dtypes[i] = dk_create_struct (&sc->types, dtypes, i, prefix, ext);
      dds_typeinfo_t *type_info;
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&dtypes[sc->types.n - 1], &type_info), DDS_RETCODE_OK);
      dds_topic_descriptor_t *tb = dk_type_builder_desc (type_info);
      dk_check (tb, sc, ext);
      dds_delete_topic_descriptor (tb);
      dds_free_typeinfo (type_info);
      for (uint32_t i = 0; i < sc->types.n; i++)
        dds_dynamic_type_unref (&dtypes[i]);
    }
  }
}

CU_Test (ddsc_derived_keys, dynamic, .init = derived_keys_init, .fini = derived_keys_fini, .timeout = 30)
{
  dk_dynamic ();
}

CU_Test (ddsc_derived_keys, dynamic_setting_off, .init = derived_keys_off_init, .fini = derived_keys_fini, .timeout = 30)
{
  dk_dynamic ();
}
