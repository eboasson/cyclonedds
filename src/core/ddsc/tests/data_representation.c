// Copyright(c) 2021 to 2022 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include "CUnit/Theory.h"
#include "dds/dds.h"
#include "dds/ddsrt/environ.h"
#include "dds/ddsrt/misc.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/bswap.h"
#include "dds/ddsrt/string.h"
#include "dds/ddsi/ddsi_xqos.h"
#include "dds/cdr/dds_cdrstream.h"
#include "test_util.h"
#include "dds__entity.h"
#include "dds__serdata_default.h"
#include "DataRepresentationTypes.h"
#include "CdrStreamXcdr1Delimit.h"
#include "data_representation_cases.h"
#include "data_representation_cases_expected.h"

#define DDS_DOMAINID1 0
#define DDS_DOMAINID2 1
#define DDS_CONFIG "${CYCLONEDDS_URI}${CYCLONEDDS_URI:+,}<Discovery><ExternalDomainId>0</ExternalDomainId></Discovery>"

#define MAX_DR 10
#define DESC(n) DataRepresentationTypes_ ## n ## _desc
#define XCDR1 DDS_DATA_REPRESENTATION_XCDR1
#define XCDR2 DDS_DATA_REPRESENTATION_XCDR2

static dds_entity_t d1, d2, dp1, dp2;

typedef void * (*sample_init_fn) (void);
typedef void (*sample_free_fn) (void *);
typedef bool (*sample_equal_fn) (const void *a, const void *b);

static void data_representation_init (void)
{
  char * conf = ddsrt_expand_envvars (DDS_CONFIG, DDS_DOMAINID1);
  d1 = dds_create_domain (DDS_DOMAINID1, conf);
  CU_ASSERT_GT_FATAL (d1, 0);
  ddsrt_free (conf);
  conf = ddsrt_expand_envvars (DDS_CONFIG, DDS_DOMAINID2);
  d2 = dds_create_domain (DDS_DOMAINID2, conf);
  CU_ASSERT_GT_FATAL (d2, 0);
  ddsrt_free (conf);

  dp1 = dds_create_participant (DDS_DOMAINID1, NULL, NULL);
  CU_ASSERT_GT_FATAL (dp1, 0);
  dp2 = dds_create_participant (DDS_DOMAINID2, NULL, NULL);
  CU_ASSERT_GT_FATAL (dp2, 0);
}

static void data_representation_fini (void)
{
  dds_delete (d1);
  dds_delete (d2);
}

static void *sample_init_type1 (void)
{
  DataRepresentationTypes_Type1 *sample = ddsrt_malloc (sizeof (*sample));
  sample->t1.s1 = 1;
  sample->t1.s2 = 2;
  sample->t1.s3 = 3;
  sample->t1.s4 = ddsrt_malloc (sizeof (*sample->t1.s4));
  *sample->t1.s4 = 4;
  sample->t1.s5 = NULL;
  sample->t2 = 100;
  sample->t3 = ddsrt_strdup ("test");
  return sample;
}
static bool sample_equal_type1 (const void *a_ptr, const void *b_ptr)
{
  DataRepresentationTypes_Type1 *a = (DataRepresentationTypes_Type1 *) a_ptr,
    *b = (DataRepresentationTypes_Type1 *) b_ptr;
  if (a->t1.s1 != b->t1.s1 || a->t1.s2 != b->t1.s2 || a->t1.s3 != b->t1.s3 || a->t2 != b->t2)
    return false;
  if (strcmp (a->t3, b->t3))
    return false;
  if ((a->t1.s4 && !b->t1.s4) || (!a->t1.s4 && b->t1.s4) || (a->t1.s4 && b->t1.s4 && *(a->t1.s4) != *(b->t1.s4)))
    return false;
  if ((a->t1.s5 && !b->t1.s5) || (!a->t1.s5 && b->t1.s5) || (a->t1.s5 && b->t1.s5 && *(a->t1.s5) != *(b->t1.s5)))
    return false;
  return true;
}
static void sample_free_type1 (void *p)
{
  DataRepresentationTypes_Type1 *sample = (DataRepresentationTypes_Type1 *) p;
  if (sample->t3 != NULL)
    ddsrt_free (sample->t3);
  if (sample->t1.s4 != NULL)
    ddsrt_free (sample->t1.s4);
  if (sample->t1.s5 != NULL)
    ddsrt_free (sample->t1.s5);
  ddsrt_free (sample);
}

static void *sample_init_type2 (void)
{
  DataRepresentationTypes_Type2 *sample = ddsrt_malloc (sizeof (*sample));
  for (uint32_t n = 0; n < sizeof (sample->t1) / sizeof (*sample->t1); n++)
    sample->t1[n] = (char) n;
  sample->t2 = 100;
  return sample;
}
static bool sample_equal_type2 (const void *a_ptr, const void *b_ptr)
{
  DataRepresentationTypes_Type2 *a = (DataRepresentationTypes_Type2 *) a_ptr,
    *b = (DataRepresentationTypes_Type2 *) b_ptr;
  return !memcmp (a->t1, b->t1, sizeof (a->t1) / sizeof (*a->t1)) && a->t2 == b->t2;
}
static void sample_free_type2 (void *p)
{
  DataRepresentationTypes_Type2 *sample = (DataRepresentationTypes_Type2 *) p;
  ddsrt_free (sample);
}

static void *sample_init_type3 (void)
{
  DataRepresentationTypes_Type3 *sample = ddsrt_malloc (sizeof (*sample));
  sample->t1 = 111;
  for (uint32_t n = 0; n < sizeof (sample->t2) / sizeof (*sample->t2); n++)
    sample->t2[n] = n;
  sample->t3 = 333;
  sample->t4 = ddsrt_malloc (sizeof (*sample->t4));
  *sample->t4 = 444;
  return sample;
}
static bool sample_equal_type3 (const void *a_ptr, const void *b_ptr)
{
  DataRepresentationTypes_Type3 *a = (DataRepresentationTypes_Type3 *) a_ptr,
    *b = (DataRepresentationTypes_Type3 *) b_ptr;
  if (a->t1 != b->t1)
    return false;
  if (memcmp (a->t2, b->t2, sizeof (a->t2) / sizeof (*a->t2)))
    return false;
  if (a->t3 != b->t3)
    return false;
  if ((a->t4 && !b->t4) || (!a->t4 && b->t4) || (a->t4 && b->t4 && *(a->t4) != *(b->t4)))
    return false;
  return true;
}
static void sample_free_type3 (void *p)
{
  DataRepresentationTypes_Type3 *sample = (DataRepresentationTypes_Type3 *) p;
  if (sample->t4 != NULL)
    ddsrt_free (sample->t4);
  ddsrt_free (sample);
}

static dds_instance_handle_t write_read_sample (dds_entity_t ws, dds_entity_t wr, dds_entity_t rd, void *sample, sample_equal_fn sample_equal)
{
  dds_attach_t triggered;
  dds_return_t ret = dds_write (wr, sample);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_waitset_wait (ws, &triggered, 1, DDS_SECS(5));
  CU_ASSERT_EQ_FATAL (ret, 1);
  uint32_t st = 0;
  dds_get_status_changes (rd, &st);
  void * rds[1] = { NULL };
  dds_sample_info_t si[1];
  ret = dds_read (rd, rds, si, 1, 1);
  CU_ASSERT_EQ_FATAL (ret, 1);
  if (sample_equal)
  {
    bool eq = sample_equal (sample, rds[0]);
    CU_ASSERT_FATAL (eq);
  }
  dds_return_loan (rd, rds, 1);
  return dds_lookup_instance (rd, sample);
}

CU_Test (ddsc_data_representation, xcdr1_xcdr2, .init = data_representation_init, .fini = data_representation_fini)
{
  static const struct {
    const dds_topic_descriptor_t *desc;
    sample_init_fn sample_init;
    sample_equal_fn sample_equal;
    sample_free_fn sample_free;
  } tests[] = {
    { &DESC(Type1), sample_init_type1, sample_equal_type1, sample_free_type1 },
    { &DESC(Type2), sample_init_type2, sample_equal_type2, sample_free_type2 },
    { &DESC(Type3), sample_init_type3, sample_equal_type3, sample_free_type3 }
  };

  dds_return_t ret;
  dds_qos_t *qos_xcdr1 = dds_create_qos (), *qos_xcdr2 = dds_create_qos (), *qos_xcdr_both = dds_create_qos ();
  dds_qset_history(qos_xcdr1, DDS_HISTORY_KEEP_ALL, DDS_LENGTH_UNLIMITED);
  dds_qset_durability(qos_xcdr1, DDS_DURABILITY_TRANSIENT_LOCAL);
  dds_qset_reliability(qos_xcdr1, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);
  dds_qset_data_representation (qos_xcdr1, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR1 });

  ret = dds_copy_qos (qos_xcdr2, qos_xcdr1);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  dds_qset_data_representation (qos_xcdr2, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2 });

  ret = dds_copy_qos (qos_xcdr_both, qos_xcdr1);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  dds_qset_data_representation (qos_xcdr_both, 2, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2, DDS_DATA_REPRESENTATION_XCDR1 });

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    char topicname[100];
    create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);

    dds_entity_t tp1 = dds_create_topic (dp1, tests[i].desc, topicname, NULL, NULL);
    CU_ASSERT_GT_FATAL (tp1, 0);
    dds_entity_t tp2 = dds_create_topic (dp2, tests[i].desc, topicname, NULL, NULL);
    CU_ASSERT_GT_FATAL (tp2, 0);

    dds_entity_t rd = dds_create_reader (dp2, tp2, qos_xcdr_both, NULL);
    CU_ASSERT_GT_FATAL (rd, 0);

    dds_entity_t wr1 = dds_create_writer (dp1, tp1, qos_xcdr1, NULL);
    CU_ASSERT_GT_FATAL (wr1, 0);
    sync_reader_writer (dp2, rd, dp1, wr1);

    dds_entity_t wr2 = dds_create_writer (dp1, tp1, qos_xcdr2, NULL);
    CU_ASSERT_GT_FATAL (wr2, 0);
    sync_reader_writer (dp2, rd, dp1, wr2);

    ret = dds_set_status_mask (rd, DDS_DATA_AVAILABLE_STATUS);
    CU_ASSERT_EQ_FATAL (ret, 0);
    dds_entity_t ws = dds_create_waitset (dp2);
    CU_ASSERT_GT_FATAL (ws, 0);
    ret = dds_waitset_attach (ws, rd, rd);
    CU_ASSERT_EQ_FATAL (ret, 0);

    void *sample = tests[i].sample_init ();
    dds_instance_handle_t ih1 = write_read_sample (ws, wr1, rd, sample, tests[i].sample_equal);
    dds_instance_handle_t ih2 = write_read_sample (ws, wr2, rd, sample, tests[i].sample_equal);
    tests[i].sample_free (sample);
    CU_ASSERT_NEQ_FATAL (ih1, DDS_HANDLE_NIL);
    CU_ASSERT_EQ_FATAL (ih1, ih2);
  }

  dds_delete_qos (qos_xcdr1);
  dds_delete_qos (qos_xcdr2);
  dds_delete_qos (qos_xcdr_both);
}

static void *sample_init_final (void)
{
  DataRepresentationTypes_TypeFinal *sample = ddsrt_malloc (sizeof (*sample));
  sample->a = 1;
  return sample;
}
static void *sample_init_mutable (void)
{
  DataRepresentationTypes_TypeMutable *sample = ddsrt_malloc (sizeof (*sample));
  sample->a = 1;
  return sample;
}

static void take_one (dds_entity_t ws, dds_entity_t rd, dds_sample_info_t *si)
{
  dds_attach_t triggered;
  CU_ASSERT_EQ_FATAL (dds_waitset_wait (ws, &triggered, 1, DDS_SECS (5)), 1);
  void *rds[1] = { NULL };
  CU_ASSERT_EQ_FATAL (dds_take (rd, rds, si, 1, 1), 1);
  dds_return_loan (rd, rds, 1);
}

/* The instance operations on a reader or writer must use the sertype derived
   for the entity's data representation: the key-to-instance map only matches
   serdata created with that sertype.  Each type is used with the
   representation that the topic uses by default and with the other one. */
CU_Test (ddsc_data_representation, instance_ops, .init = data_representation_init, .fini = data_representation_fini)
{
  static const struct {
    const dds_topic_descriptor_t *desc;
    sample_init_fn sample_init;
    sample_free_fn sample_free;
  } tests[] = {
    { &DESC(Type1), sample_init_type1, sample_free_type1 }, // XCDR2 by default
    { &DESC(Type2), sample_init_type2, sample_free_type2 }, // XCDR1 by default
    { &DESC(TypeFinal), sample_init_final, ddsrt_free }, // keyless, XCDR1 by default
    { &DESC(TypeMutable), sample_init_mutable, ddsrt_free } // keyless, XCDR2 by default
  };
  static const dds_data_representation_id_t reprs[] = { XCDR1, XCDR2 };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    for (uint32_t j = 0; j < sizeof (reprs) / sizeof (reprs[0]); j++)
    {
      tprintf ("instance_ops: %s xcdr%d\n", tests[i].desc->m_typename, reprs[j] == XCDR1 ? 1 : 2);
      char topicname[100];
      create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);
      dds_entity_t tp = dds_create_topic (dp1, tests[i].desc, topicname, NULL, NULL);
      CU_ASSERT_GT_FATAL (tp, 0);
      dds_qos_t *qos = dds_create_qos ();
      dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, DDS_LENGTH_UNLIMITED);
      dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);
      dds_qset_writer_data_lifecycle (qos, false);
      dds_qset_data_representation (qos, 1, &reprs[j]);
      dds_entity_t rd = dds_create_reader (dp1, tp, qos, NULL);
      CU_ASSERT_GT_FATAL (rd, 0);
      dds_entity_t wr = dds_create_writer (dp1, tp, qos, NULL);
      CU_ASSERT_GT_FATAL (wr, 0);
      dds_delete_qos (qos);
      sync_reader_writer (dp1, rd, dp1, wr);
      dds_entity_t rdcond = dds_create_readcondition (rd, DDS_ANY_STATE);
      CU_ASSERT_GT_FATAL (rdcond, 0);
      CU_ASSERT_EQ_FATAL (dds_set_status_mask (rd, DDS_DATA_AVAILABLE_STATUS), DDS_RETCODE_OK);
      dds_entity_t ws = dds_create_waitset (dp1);
      CU_ASSERT_GT_FATAL (ws, 0);
      CU_ASSERT_EQ_FATAL (dds_waitset_attach (ws, rd, rd), DDS_RETCODE_OK);

      void *sample = tests[i].sample_init ();
      dds_instance_handle_t ih;
      CU_ASSERT_EQ_FATAL (dds_register_instance (wr, &ih, sample), DDS_RETCODE_OK);
      CU_ASSERT_NEQ_FATAL (ih, DDS_HANDLE_NIL);
      CU_ASSERT_EQ (dds_lookup_instance (wr, sample), ih);

      // reader and writer use the same representation, hence the same instance
      dds_sample_info_t si;
      CU_ASSERT_EQ_FATAL (dds_write (wr, sample), DDS_RETCODE_OK);
      take_one (ws, rd, &si);
      CU_ASSERT_FATAL (si.valid_data);
      CU_ASSERT_EQ (si.instance_handle, ih);
      CU_ASSERT_EQ (dds_lookup_instance (rd, sample), ih);

      // the key returned for the handle identifies the same instance
      const dds_entity_t ents[] = { wr, rd, rdcond };
      for (uint32_t k = 0; k < sizeof (ents) / sizeof (ents[0]); k++)
      {
        void *key = dds_alloc (tests[i].desc->m_size);
        CU_ASSERT_EQ (dds_instance_get_key (ents[k], ih, key), DDS_RETCODE_OK);
        CU_ASSERT_EQ (dds_lookup_instance (ents[k] == rdcond ? rd : ents[k], key), ih);
        dds_sample_free (key, tests[i].desc, DDS_FREE_ALL);
      }

      CU_ASSERT_EQ_FATAL (dds_dispose_ih (wr, ih), DDS_RETCODE_OK);
      take_one (ws, rd, &si);
      CU_ASSERT (!si.valid_data);
      CU_ASSERT_EQ (si.instance_handle, ih);
      CU_ASSERT_EQ (si.instance_state, DDS_NOT_ALIVE_DISPOSED_INSTANCE_STATE);

      // write again so that unregistering it yields a state change
      CU_ASSERT_EQ_FATAL (dds_write (wr, sample), DDS_RETCODE_OK);
      take_one (ws, rd, &si);
      CU_ASSERT_EQ_FATAL (dds_unregister_instance_ih (wr, ih), DDS_RETCODE_OK);
      take_one (ws, rd, &si);
      CU_ASSERT (!si.valid_data);
      CU_ASSERT_EQ (si.instance_handle, ih);
      CU_ASSERT_EQ (si.instance_state, DDS_NOT_ALIVE_NO_WRITERS_INSTANCE_STATE);

      tests[i].sample_free (sample);
      dds_delete (ws);
      dds_delete (rd);
      dds_delete (wr);
      dds_delete (tp);
    }
  }
}

CU_Test(ddsc_data_representation, matching, .init = data_representation_init, .fini = data_representation_fini)
{
  static const struct {
    bool match;
    const dds_data_representation_id_t ids_rd[MAX_DR];
    uint32_t n_ids_rd;
    const dds_data_representation_id_t ids_wr[MAX_DR];
    uint32_t n_ids_wr;
  } tests[] = {
    { true,  { XCDR2, XCDR1 }, 2, { XCDR2 }, 1 },
    { true,  { XCDR1, XCDR2 }, 2, { XCDR2 }, 1 },
    { true,  { XCDR2, XCDR1 }, 2, { XCDR1 }, 1 },
    { true,  { XCDR1, XCDR2 }, 2, { XCDR1 }, 1 },
    { false, { XCDR2 },        1, { XCDR1 }, 1 },
    { false, { XCDR1 },        1, { XCDR2 }, 1 },
    { true,  { -1 },           0, { -1 },    0 },
    { true,  { -1 },           0, { XCDR1 }, 1 },
    { true,  { -1 },           0, { XCDR2 }, 1 },
    { false, { XCDR1 },        1, { -1 },    0 },
    { true,  { XCDR2 },        1, { -1 },    0 },
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    dds_return_t ret;
    tprintf ("running test %u: %s %u/%u\n", i, tests[i].match ? "true" : "false", tests[i].n_ids_rd, tests[i].n_ids_wr);
    dds_qos_t *qos_rd = dds_create_qos (), *qos_wr = dds_create_qos ();
    dds_qset_history(qos_rd, DDS_HISTORY_KEEP_ALL, DDS_LENGTH_UNLIMITED);
    dds_qset_durability(qos_rd, DDS_DURABILITY_TRANSIENT_LOCAL);
    dds_qset_reliability(qos_rd, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);

    ret = dds_copy_qos (qos_wr, qos_rd);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

    if (tests[i].n_ids_rd > 0)
      dds_qset_data_representation (qos_rd, tests[i].n_ids_rd, tests[i].ids_rd);
    if (tests[i].n_ids_wr > 0)
      dds_qset_data_representation (qos_wr, tests[i].n_ids_wr, tests[i].ids_wr);

    char topicname[100];
    create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);
    dds_entity_t tp1 = dds_create_topic (dp1, &DataRepresentationTypes_Type1_desc, topicname, NULL, NULL);
    CU_ASSERT_GT_FATAL (tp1, 0);
    dds_entity_t tp2 = dds_create_topic (dp2, &DataRepresentationTypes_Type1_desc, topicname, NULL, NULL);
    CU_ASSERT_GT_FATAL (tp2, 0);

    dds_entity_t rd = dds_create_reader (dp2, tp2, qos_rd, NULL);
    CU_ASSERT_GT_FATAL (rd, 0);

    dds_entity_t wr = dds_create_writer (dp1, tp1, qos_wr, NULL);
    CU_ASSERT_GT_FATAL (wr, 0);

    if (tests[i].match)
    {
      sync_reader_writer (dp2, rd, dp1, wr);

      ret = dds_set_status_mask (rd, DDS_DATA_AVAILABLE_STATUS);
      CU_ASSERT_EQ_FATAL (ret, 0);
      dds_entity_t ws = dds_create_waitset (dp2);
      CU_ASSERT_GT_FATAL (ws, 0);
      ret = dds_waitset_attach (ws, rd, rd);
      CU_ASSERT_EQ_FATAL (ret, 0);
      DataRepresentationTypes_Type1 sample = { { 1, 2, 3 }, "test", 4 };
      (void) write_read_sample (ws, wr, rd, &sample, NULL);

      dds_attach_t triggered;
      dds_sample_info_t si[1];
      void * rds[1] = { NULL };
      ret = dds_dispose (wr, &sample);
      CU_ASSERT_EQ_FATAL (ret, 0);
      ret = dds_waitset_wait (ws, &triggered, 1, DDS_SECS(5));
      CU_ASSERT_EQ_FATAL (ret, 1);
      ret = dds_read (rd, rds, si, 1, 1);
      CU_ASSERT_EQ_FATAL (ret, 1);
      CU_ASSERT_EQ_FATAL (si->instance_state, DDS_NOT_ALIVE_DISPOSED_INSTANCE_STATE);
      ret = dds_return_loan (rd, rds, 1);
      CU_ASSERT_EQ_FATAL (ret, 0);
    }
    else
      no_sync_reader_writer (dp2, rd, dp1, wr, DDS_MSECS (200));

    dds_delete_qos (qos_rd);
    dds_delete_qos (qos_wr);
  }
}

typedef struct datarep_ids {
    const dds_data_representation_id_t d[MAX_DR];
    uint32_t n;
} datarep_ids_t;

typedef struct datarep_qos_exp {
    datarep_ids_t set;
    bool valid;
    datarep_ids_t exp;
} datarep_qos_exp_t;

static dds_qos_t *get_qos (const datarep_qos_exp_t *d)
{
  dds_qos_t *qos = dds_create_qos ();
  if (d->set.n > 0)
    dds_qset_data_representation (qos, d->set.n, d->set.d);
  return qos;
}

static void exp_qos (dds_entity_t ent, const datarep_qos_exp_t *d)
{
  uint32_t n = 0;
  dds_data_representation_id_t *values;
  dds_qos_t *qos = dds_create_qos ();
  dds_return_t ret = dds_get_qos (ent, qos);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  bool qget = dds_qget_data_representation (qos, &n, &values);
  CU_ASSERT_FATAL (qget);
  CU_ASSERT_EQ_FATAL (n, d->exp.n);
  for (uint32_t i = 0; i < n; i++)
    CU_ASSERT_EQ_FATAL (values[i], d->exp.d[i]);
  dds_free (values);
  dds_delete_qos (qos);
}

CU_Test(ddsc_data_representation, data_type_props, .init = data_representation_init, .fini = data_representation_fini)
{
#define X_ { { -1 }, 0 }
#define X1 { { XCDR1 }, 1 }
#define X1_2 { { XCDR1, XCDR2 }, 2 }
#define X2 { { XCDR2 }, 1 }
#define X2_1 { { XCDR2, XCDR1 }, 2 }
  static const struct {
    const dds_topic_descriptor_t *desc;
    datarep_qos_exp_t tp;
    datarep_qos_exp_t rd;
    datarep_qos_exp_t wr;
  } tests[] = {
    //Descriptor                   /tp                   /rd                   /wr
    { &DESC(TypeFinal),            { X_,   true, X1_2 }, { X_,   true, X1_2 }, { X_,   true, X1 } },
    { &DESC(TypeFinal),            { X1,   true, X1   }, { X1,   true, X1   }, { X1,   true, X1 } },
    { &DESC(TypeFinal),            { X2,   true, X2   }, { X2,   true, X2   }, { X2,   true, X2 } },
    { &DESC(TypeFinal),            { X2,   true, X2   }, { X_,   true, X2   }, { X_,   true, X2 } },
    { &DESC(TypeFinal),            { X1_2, true, X1_2 }, { X_,   true, X1_2 }, { X_,   true, X1 } },
    { &DESC(TypeFinal),            { X1_2, true, X1_2 }, { X2_1, true, X2_1 }, { X_,   true, X1 } },
    { &DESC(TypeFinal),            { X_,   true, X1_2 }, { X2,   true, X2   }, { X1,   true, X1 } },

    { &DESC(TypeFinalOptional),    { X_,   true, X2_1 }, { X_,   true, X2_1 }, { X_,   true, X2 } },
    { &DESC(TypeFinalOptional),    { X1,   true, X1   }, { X_,   true, X1   }, { X_,   true, X1 } },
    { &DESC(TypeFinalOptional),    { X2,   true, X2   }, { X1,   true, X1   }, { X1,   true, X1 } },
    { &DESC(TypeFinalOptional),    { X1_2, true, X1_2 }, { X1,   true, X1   }, { X1,   true, X1 } },
    { &DESC(TypeFinalOptional),    { X_,   true, X2_1 }, { X2_1, true, X2_1 }, { X1,   true, X1 } },
    { &DESC(TypeFinalOptional),    { X_,   true, X2_1 }, { X_,   true, X2_1 }, { X2_1, true, X2 } },

    { &DESC(TypeAppendable),       { X_,   true, X2_1 }, { X_,   true,  X2_1 },{ X_,   true,  X2 } },
    { &DESC(TypeAppendable),       { X1,   true, X1 },   { X_,   true,  X1 },  { X_,   true,  X1 } },
    { &DESC(TypeAppendable),       { X2_1, true, X2_1 }, { X_,   true,  X2_1 },{ X_,   true,  X2 } },
    { &DESC(TypeAppendable),       { X2,   true, X2 },   { X_,   true,  X2 },  { X_,   true,  X2 } },
    { &DESC(TypeAppendable),       { X2,   true, X2 },   { X1,   true,  X1 },  { X2,   true,  X2 } },
    { &DESC(TypeAppendable),       { X2,   true, X2 },   { X2_1, true,  X2_1 },{ X2_1, true,  X2 } },

    { &DESC(TypeMutable),          { X_,   true,  X2_1 },{ X_,   true,  X2_1 },{ X_,   true,  X2 } },
    { &DESC(TypeMutable),          { X2_1, true,  X2_1 },{ X_,   true,  X2_1 },{ X_,   true,  X2 } },
    { &DESC(TypeMutable),          { X2,   true,  X2 },  { X_,   true,  X2 },  { X_,   true,  X2 } },

    { &DESC(TypeNestedAppendable), { X_,   true,  X2 },  { X_,   true,  X2 },  { X_,   true,  X2 } },
    { &DESC(TypeNestedAppendable), { X2_1, false, X_ },  { X_,   false, X_ },  { X_,   false, X_ } },
    { &DESC(TypeNestedAppendable), { X2,   true,  X2 },  { X_,   true,  X2 },  { X_,   true,  X2 } },

    { &DESC(TypeNestedMutable),    { X_,   true,  X2_1 },{ X_,   true,  X2_1 },{ X_,   true,  X2 } },
    { &DESC(TypeNestedMutable),    { X2_1, true,  X2_1 },{ X_,   true,  X2_1 },{ X_,   true,  X2 } },
    { &DESC(TypeNestedMutable),    { X2,   true,  X2 },  { X_,   true,  X2 },  { X_,   true,  X2 } },

    { &DESC(TypeNestedMutableArr), { X_,   true,  X2_1 },{ X_,   true,  X2_1 },{ X_,   true,  X2 } },
    { &DESC(TypeNestedMutableArr), { X1,   true,  X1 },  { X_,   true,  X1 },  { X_,   true,  X1 } },
    { &DESC(TypeNestedMutableSeq), { X_,   true,  X2_1 },{ X_,   true,  X2_1 },{ X_,   true,  X2 } },
    { &DESC(TypeNestedMutableSeq), { X1,   true,  X1 },  { X_,   true,  X1 },  { X_,   true,  X1 } },
    { &DESC(TypeNestedMutableUni), { X_,   true,  X2_1 },{ X_,   true,  X2_1 },{ X_,   true,  X2 } },
    { &DESC(TypeNestedMutableUni), { X1,   true,  X1 },  { X_,   true,  X1 },  { X_,   true,  X1 } }
  };
#undef X_
#undef X1
#undef X1_2
#undef X2
#undef X2_1

  char topicname[100];

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("running test %u for type %s: ", i, tests[i].desc->m_typename);
    fflush (stdout);
    create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);

    printf ("tp ");
    fflush(stdout);
    dds_qos_t *qos_tp = get_qos (&tests[i].tp);
    dds_entity_t tp = dds_create_topic (dp1, tests[i].desc, topicname, qos_tp, NULL);
    CU_ASSERT_EQ_FATAL (tp > 0, tests[i].tp.valid);
    if (tests[i].tp.valid)
      exp_qos (tp, &tests[i].tp);
    dds_delete_qos (qos_tp);

    if (tests[i].tp.valid)
    {
      printf ("rd ");
      fflush (stdout);
      dds_qos_t *qos_rd = get_qos (&tests[i].rd);
      dds_entity_t rd = dds_create_reader (dp1, tp, qos_rd, NULL);
      CU_ASSERT_EQ_FATAL (rd > 0, tests[i].rd.valid);
      if (tests[i].rd.valid)
        exp_qos (rd, &tests[i].rd);
      dds_delete_qos (qos_rd);

      printf ("wr ");
      fflush (stdout);
      dds_qos_t *qos_wr = get_qos (&tests[i].wr);
      dds_entity_t wr = dds_create_writer (dp1, tp, qos_wr, NULL);
      CU_ASSERT_EQ_FATAL (wr > 0, tests[i].wr.valid);
      if (tests[i].wr.valid)
        exp_qos (wr, &tests[i].wr);
      dds_delete_qos (qos_wr);
    }
    printf ("\n");
    fflush (stdout);
  }
}

CU_Test (ddsc_data_representation, update_qos, .init = data_representation_init, .fini = data_representation_fini)
{
  dds_return_t ret;

  char topicname[100];
  create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);
  dds_entity_t tp1 = dds_create_topic (dp1, &DESC(TypeFinal), topicname, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp1, 0);

  enum { RD, WR, TP } tests[] = { RD, WR, TP };
  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    dds_entity_t ent = 0;
    switch (tests[i]) {
      case RD: tprintf("RD\n"); ent = dds_create_reader (dp1, tp1, NULL, NULL); break;
      case WR: tprintf("WR\n"); ent = dds_create_writer (dp1, tp1, NULL, NULL); break;
      case TP: tprintf("TP\n"); ent = tp1; break;
    }
    CU_ASSERT_GT_FATAL (ent, 0);

    {
      // data representation should be implicitly set to XCDR1, XCDR2
      datarep_qos_exp_t exp = { .exp = { { XCDR1, XCDR2 }, 2 } };
      if (tests[i] == WR)
        exp.exp.n = 1;
      exp_qos (ent, &exp);

      // change a mutable qos: allowed, and implicit data representation should remain unchanged
      dds_qos_t *qos = dds_create_qos ();
      dds_qset_userdata (qos, "test", 5);
      ret = dds_set_qos (ent, qos);
      CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
      exp_qos (ent, &exp);

      // change data representation: not allowed
      dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { XCDR2 });
      ret = dds_set_qos (ent, qos);
      CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_IMMUTABLE_POLICY);
      dds_delete_qos (qos);
    }

    {
      // get qos from entity, update mutable qos policy and set qos to entity
      dds_qos_t *qos = dds_create_qos ();
      ret = dds_get_qos (ent, qos);
      CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
      dds_qset_partition1 (qos, "test1");
      ret = dds_set_qos (ent, qos);
      CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
      dds_delete_qos (qos);
    }
  }
}


CU_Test(ddsc_data_representation, qos_annotation, .init = data_representation_init, .fini = data_representation_fini)
{
#define X_ { { -1 }, 0 }
#define X1 { { XCDR1 }, 1 }
#define X1_2 { { XCDR1, XCDR2 }, 2 }
#define X2 { { XCDR2 }, 1 }
#define X2_1 { { XCDR2, XCDR1 }, 2 }
  static const struct {
    const dds_topic_descriptor_t *desc;
    datarep_qos_exp_t tp[4];
  } tests[] = {
    { &DESC(TypeXcdr1),          { { X_, true,  X1 },   { X1, true,  X1 }, { X2, false, X_ }, { X1_2, false, X_   } } },
    { &DESC(TypeXcdr2),          { { X_, true,  X2 },   { X1, false, X_ }, { X2, true,  X2 }, { X1_2, false, X_   } } },
    { &DESC(TypeXcdr1_2),        { { X_, true,  X1_2 }, { X1, true,  X1 }, { X2, true,  X2 }, { X1_2, true,  X1_2 } } },
    { &DESC(TypeXcdr1_xml_2),    { { X_, true,  X1_2 }, { X1, true,  X1 }, { X2, true,  X2 }, { X1_2, true,  X1_2 } } },
    { &DESC(TypeXcdr1_other),    { { X_, true,  X1 },   { X1, true,  X1 }, { X2, false, X_ }, { X1_2, false, X_   } } },
    { &DESC(TypeXcdr2_other),    { { X_, true,  X2 },   { X1, false, X_ }, { X2, true,  X2 }, { X1_2, false, X_   } } },
    { &DESC(TypeXcdrA1),         { { X_, true,  X1 },   { X1, true,  X1 }, { X2, false, X_ }, { X1_2, false, X_   } } },
    { &DESC(TypeXcdrA2),         { { X_, true,  X2 },   { X1, false, X_ }, { X2, true,  X2 }, { X1_2, false, X_   } } },
    { &DESC(TypeXcdrA1_2),       { { X_, true,  X2_1 }, { X1, true,  X1 }, { X2, true,  X2 }, { X1_2, true,  X1_2 } } },
    { &DESC(TypeXcdrNestedA),    { { X_, true,  X2 },   { X1, false, X_ }, { X2, true,  X2 }, { X1_2, false, X_   } } },
    { &DESC(TypeXcdrOptNestedA), { { X_, true,  X1 },   { X1, true,  X1 }, { X2, false, X_ }, { X1_2, false, X_   } } },
    { &DESC(TypeXcdrNested2),    { { X_, true,  X2 },   { X1, false, X_ }, { X2, true,  X2 }, { X1_2, false, X_   } } },
  };
#undef X_
#undef X1
#undef X1_2
#undef X2
#undef X2_1

  char topicname[100];
  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("running tests for type %s ", tests[i].desc->m_typename);
    fflush (stdout);
    for (uint32_t t = 0; t < 4; t++)
    {
      printf (".");
      fflush (stdout);
      dds_qos_t *qos_tp = get_qos (&tests[i].tp[t]);
      create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);
      dds_entity_t tp = dds_create_topic (dp1, tests[i].desc, topicname, qos_tp, NULL);
      CU_ASSERT_EQ_FATAL (tp > 0, tests[i].tp[t].valid);
      if (tests[i].tp[t].valid)
        exp_qos (tp, &tests[i].tp[t]);
      dds_delete_qos (qos_tp);
    }
    printf ("\n");
    fflush (stdout);
  }

  /* A type that contains an XCDR2-only type is restricted to XCDR2, so that
     a writer cannot use XCDR1 */
  create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);
  dds_entity_t tp = dds_create_topic (dp1, &DESC(TypeXcdrNested2), topicname, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp, 0);
  dds_qos_t *qos_wr = dds_create_qos ();
  dds_qset_data_representation (qos_wr, 1, (dds_data_representation_id_t[]) { XCDR1 });
  dds_entity_t wr = dds_create_writer (dp1, tp, qos_wr, NULL);
  CU_ASSERT_EQ (wr, DDS_RETCODE_BAD_PARAMETER);
  dds_delete_qos (qos_wr);
  wr = dds_create_writer (dp1, tp, NULL, NULL);
  CU_ASSERT_GT_FATAL (wr, 0);
  exp_qos (wr, &(datarep_qos_exp_t) { .exp = { { XCDR2 }, 1 } });
}

/* Two descriptors of the same type that differ only in the data
   representations they allow, such as those of different versions of idlc,
   give separate sertypes, each with its own restriction, whichever topic is
   created first */
CU_Test (ddsc_data_representation, sertype_restriction, .init = data_representation_init, .fini = data_representation_fini)
{
  const dds_topic_descriptor_t *d = &DESC (TypeXcdr1_2);
  CU_ASSERT_FATAL (d->m_flagset & DDS_TOPIC_RESTRICT_DATA_REPRESENTATION);
  CU_ASSERT_EQ_FATAL (d->restrict_data_representation, DDS_DATA_REPRESENTATION_FLAG_XCDR1 | DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  const dds_topic_descriptor_t narrow = {
    .m_size = d->m_size, .m_align = d->m_align, .m_flagset = d->m_flagset, .m_nkeys = d->m_nkeys,
    .m_typename = d->m_typename, .m_keys = d->m_keys, .m_nops = d->m_nops, .m_ops = d->m_ops, .m_meta = d->m_meta,
    .type_information = d->type_information, .type_mapping = d->type_mapping,
    .restrict_data_representation = DDS_DATA_REPRESENTATION_FLAG_XCDR2
  };
  const dds_topic_descriptor_t *descs[2][2] = { { d, &narrow }, { &narrow, d } };

  for (uint32_t order = 0; order < 2; order++)
  {
    dds_entity_t pp = dds_create_participant (DDS_DOMAINID1, NULL, NULL);
    CU_ASSERT_GT_FATAL (pp, 0);
    dds_qos_t *qos = dds_create_qos ();
    dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { XCDR2 });
    dds_entity_t tps[2];
    for (uint32_t i = 0; i < 2; i++)
    {
      char topicname[100];
      create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);
      tps[i] = dds_create_topic (i == 0 ? dp1 : pp, descs[order][i], topicname, qos, NULL);
      CU_ASSERT_GT_FATAL (tps[i], 0);
    }
    dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { XCDR1 });
    for (uint32_t i = 0; i < 2; i++)
    {
      dds_entity_t wr = dds_create_writer (i == 0 ? dp1 : pp, tps[i], qos, NULL);
      if (descs[order][i] == d)
      {
        CU_ASSERT_GT (wr, 0);
        dds_delete (wr);
      }
      else
      {
        CU_ASSERT_EQ (wr, DDS_RETCODE_BAD_PARAMETER);
      }
    }
    dds_delete_qos (qos);
    dds_delete (tps[0]);
    dds_delete (pp);
  }
}

#define CASE_DESC(n) DataRepresentationCases_ ## n ## _desc

/* The restrictions and supported data representations that idlc determined
   for data_representation_cases.idl, which the idlc test checks against the
   same table, hold for the compiled descriptors, and topic creation follows
   them. A type that the serializer cannot encode in any representation it
   allows cannot be used, whatever the QoS. */
CU_Test (ddsc_data_representation, cases, .init = data_representation_init, .fini = data_representation_fini)
{
  static const struct {
    const dds_topic_descriptor_t *desc;
    uint32_t restricted;
    uint32_t supported;
    bool unencodable;
  } tests[] = {
#define X(name_, restricted_, supported_, unencodable_, narrowed_) \
    { &CASE_DESC (name_), restricted_, supported_, unencodable_ },
    DATA_REPRESENTATION_CASES (X)
#undef X
  };
  static const datarep_qos_exp_t qos_set[] = {
    { .set = { { -1 }, 0 } },
    { .set = { { XCDR1 }, 1 } },
    { .set = { { XCDR2 }, 1 } }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    const dds_topic_descriptor_t *desc = tests[i].desc;
    tprintf ("%s\n", desc->m_typename);
    CU_ASSERT_EQ ((desc->m_flagset & DDS_TOPIC_RESTRICT_DATA_REPRESENTATION) != 0, tests[i].restricted != 0);
    if (tests[i].restricted)
      CU_ASSERT_EQ (desc->restrict_data_representation, tests[i].restricted);
    CU_ASSERT_EQ (dds_stream_supported_data_representations (desc->m_ops), tests[i].supported);

    const uint32_t allowed = (tests[i].restricted ? tests[i].restricted : DDS_DATA_REPRESENTATION_RESTRICT_DEFAULT) & tests[i].supported;
    CU_ASSERT_EQ ((allowed & DDS_DATA_REPRESENTATION_RESTRICT_DEFAULT) == 0, tests[i].unencodable);
    for (uint32_t q = 0; q < sizeof (qos_set) / sizeof (qos_set[0]); q++)
    {
      char topicname[100];
      create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);
      dds_qos_t *qos = get_qos (&qos_set[q]);
      dds_entity_t tp = dds_create_topic (dp1, desc, topicname, qos, NULL);
      dds_delete_qos (qos);
      if (tests[i].unencodable)
        CU_ASSERT_EQ (tp, DDS_RETCODE_UNSUPPORTED);
      else if (qos_set[q].set.n == 0 || (allowed & (1u << qos_set[q].set.d[0])))
        CU_ASSERT_GT (tp, 0);
      else
        CU_ASSERT_EQ (tp, DDS_RETCODE_BAD_PARAMETER);
    }
  }
}

static bool unsupported_logged;

static void log_unsupported (void *ptr, const dds_log_data_t *data)
{
  const char *typename = ptr;
  if (strstr (data->message, typename) && strstr (data->message, "none of its allowed data representations is supported"))
    unsupported_logged = true;
}

/* A type that allows only XML, which the C binding does not support, cannot
   be used, with an error in the log */
CU_Test (ddsc_data_representation, unusable_type, .init = data_representation_init, .fini = data_representation_fini)
{
  const dds_topic_descriptor_t *desc = &CASE_DESC (XmlOnly);
  CU_ASSERT_FATAL (desc->m_flagset & DDS_TOPIC_RESTRICT_DATA_REPRESENTATION);
  CU_ASSERT_EQ_FATAL (desc->restrict_data_representation, DDS_DATA_REPRESENTATION_FLAG_XML);

  static const datarep_qos_exp_t qos_set[] = {
    { .set = { { -1 }, 0 } },
    { .set = { { XCDR1 }, 1 } },
    { .set = { { XCDR2 }, 1 } }
  };
  dds_set_log_mask (DDS_LC_ERROR);
  dds_set_log_sink (&log_unsupported, (void *) desc->m_typename);
  for (uint32_t q = 0; q < sizeof (qos_set) / sizeof (qos_set[0]); q++)
  {
    char topicname[100];
    create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);
    dds_qos_t *qos = get_qos (&qos_set[q]);
    unsupported_logged = false;
    dds_entity_t tp = dds_create_topic (dp1, desc, topicname, qos, NULL);
    dds_delete_qos (qos);
    CU_ASSERT_EQ (tp, DDS_RETCODE_UNSUPPORTED);
    CU_ASSERT (unsupported_logged);
  }
  dds_set_log_sink (NULL, NULL);
}

/* A sertype is not made for a type that the serializer cannot encode in any
   representation the type allows, and the topic creation that takes a
   sertype refuses one that allows none of XCDR1 and XCDR2, also with an
   error in the log */
CU_Test (ddsc_data_representation, unusable_sertype, .init = data_representation_init, .fini = data_representation_fini)
{
  const dds_topic_descriptor_t *descs[] = { &CASE_DESC (XmlOnly), &CASE_DESC (SE), &CASE_DESC (AE) };
  struct dds_entity *pp;
  CU_ASSERT_EQ_FATAL (dds_entity_pin (dp1, &pp), DDS_RETCODE_OK);
  dds_set_log_mask (DDS_LC_ERROR);
  for (size_t i = 0; i < sizeof (descs) / sizeof (descs[0]); i++)
  {
    dds_set_log_sink (&log_unsupported, (void *) descs[i]->m_typename);
    unsupported_logged = false;
    struct dds_sertype_default *st = ddsrt_malloc (sizeof (*st));
    dds_return_t ret = dds_sertype_default_init (pp->m_domain, st, descs[i], DDS_DATA_REPRESENTATION_XCDR2);
    CU_ASSERT_EQ (ret, DDS_RETCODE_UNSUPPORTED);
    CU_ASSERT (unsupported_logged);
    ddsrt_free (st);
  }

  const dds_topic_descriptor_t *desc = &DESC (TypeXcdr1_2);
  struct dds_sertype_default *st = ddsrt_malloc (sizeof (*st));
  CU_ASSERT_EQ_FATAL (dds_sertype_default_init (pp->m_domain, st, desc, DDS_DATA_REPRESENTATION_XCDR2), DDS_RETCODE_OK);
  dds_entity_unpin (pp);
  st->c.allowed_data_representation = DDS_DATA_REPRESENTATION_FLAG_XML;
  struct ddsi_sertype *sertype = &st->c;
  char topicname[100];
  create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);
  dds_set_log_sink (&log_unsupported, (void *) desc->m_typename);
  unsupported_logged = false;
  dds_entity_t tp = dds_create_topic_sertype (dp1, topicname, &sertype, NULL, NULL, NULL);
  CU_ASSERT_EQ (tp, DDS_RETCODE_UNSUPPORTED);
  CU_ASSERT (unsupported_logged);
  ddsi_sertype_unref (sertype);
  dds_set_log_sink (NULL, NULL);
}

/* XCDR1 encodes a mutable union as a parameter list, also inside a final
   struct, so a type restricted to XCDR1 can contain one */
CU_Test (ddsc_data_representation, mutable_union_xcdr1, .init = data_representation_init, .fini = data_representation_fini)
{
  char topicname[100];
  create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);
  dds_entity_t tp = dds_create_topic (dp1, &CASE_DESC (HoldMU), topicname, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp, 0);
  exp_qos (tp, &(datarep_qos_exp_t) { .exp = { { XCDR1 }, 1 } });

  dds_qos_t *qos = dds_create_qos ();
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, DDS_LENGTH_UNLIMITED);
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);
  dds_entity_t rd = dds_create_reader (dp1, tp, qos, NULL);
  CU_ASSERT_GT_FATAL (rd, 0);
  dds_entity_t wr = dds_create_writer (dp1, tp, qos, NULL);
  CU_ASSERT_GT_FATAL (wr, 0);
  dds_delete_qos (qos);
  exp_qos (wr, &(datarep_qos_exp_t) { .exp = { { XCDR1 }, 1 } });
  sync_reader_writer (dp1, rd, dp1, wr);
  CU_ASSERT_EQ_FATAL (dds_set_status_mask (rd, DDS_DATA_AVAILABLE_STATUS), DDS_RETCODE_OK);
  dds_entity_t ws = dds_create_waitset (dp1);
  CU_ASSERT_GT_FATAL (ws, 0);
  CU_ASSERT_EQ_FATAL (dds_waitset_attach (ws, rd, rd), DDS_RETCODE_OK);

  static char str[] = "mutable union in XCDR1";
  DataRepresentationCases_HoldMU samples[2];
  samples[0].u._d = 1;
  samples[0].u._u.a = 123;
  samples[1].u._d = 2;
  samples[1].u._u.b = str;
  for (uint32_t i = 0; i < sizeof (samples) / sizeof (samples[0]); i++)
  {
    CU_ASSERT_EQ_FATAL (dds_write (wr, &samples[i]), DDS_RETCODE_OK);
    dds_attach_t triggered;
    CU_ASSERT_EQ_FATAL (dds_waitset_wait (ws, &triggered, 1, DDS_SECS (5)), 1);
    void *rds[1] = { NULL };
    dds_sample_info_t si;
    CU_ASSERT_EQ_FATAL (dds_take (rd, rds, &si, 1, 1), 1);
    CU_ASSERT_FATAL (si.valid_data);
    const DataRepresentationCases_HoldMU *s = rds[0];
    CU_ASSERT_EQ (s->u._d, samples[i].u._d);
    if (samples[i].u._d == 1)
      CU_ASSERT_EQ (s->u._u.a, samples[i].u._u.a);
    else
      CU_ASSERT_STREQ (s->u._u.b, samples[i].u._u.b);
    dds_return_loan (rd, rds, 1);
  }
  dds_delete (ws);
}

/* A reader refuses received data in a representation that the type does
   not allow, as a writer of the type cannot use it: XCDR1 for a type that
   allows only XCDR2, because of its annotation or because XCDR1 cannot
   delimit an appendable struct in it, and XCDR2 for a type that allows only
   XCDR1. The same holds for a serialized key. */
CU_Test (ddsc_data_representation, receive_restriction, .init = data_representation_init, .fini = data_representation_fini)
{
  const struct {
    const dds_topic_descriptor_t *desc;
    uint32_t allowed;
    bool dheader; /* the member is an appendable struct */
  } tests[] = {
    { &DESC (TypeXcdr1), DDS_DATA_REPRESENTATION_FLAG_XCDR1, false },
    { &DESC (TypeXcdr2), DDS_DATA_REPRESENTATION_FLAG_XCDR2, false },
    { &DESC (TypeXcdr1_2), DDS_DATA_REPRESENTATION_FLAG_XCDR1 | DDS_DATA_REPRESENTATION_FLAG_XCDR2, false },
    { &DESC (TypeXcdrNestedA), DDS_DATA_REPRESENTATION_FLAG_XCDR2, true },
    { &DESC (TypeNestedAppendable), DDS_DATA_REPRESENTATION_FLAG_XCDR2, true }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("%s\n", tests[i].desc->m_typename);
    char topicname[100];
    create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);
    const dds_entity_t tp = dds_create_topic (dp1, tests[i].desc, topicname, NULL, NULL);
    CU_ASSERT_GT_FATAL (tp, 0);
    const struct ddsi_sertype *st;
    CU_ASSERT_EQ_FATAL (dds_get_entity_sertype (tp, &st), DDS_RETCODE_OK);
    CU_ASSERT_EQ (st->allowed_data_representation & (DDS_DATA_REPRESENTATION_FLAG_XCDR1 | DDS_DATA_REPRESENTATION_FLAG_XCDR2), tests[i].allowed);
    for (int v = 1; v <= 2; v++)
    {
      const bool allowed = (tests[i].allowed & ((v == 1) ? DDS_DATA_REPRESENTATION_FLAG_XCDR1 : DDS_DATA_REPRESENTATION_FLAG_XCDR2)) != 0;
      for (int be = 0; be <= 1; be++)
      {
        /* the encapsulation header, then 1234 for the member, which in
           XCDR2 an appendable struct precedes with a DHEADER */
        unsigned char data[12] = { 0, (unsigned char) (((v == 1) ? 0 : 6) + (be ? 0 : 1)), 0, 0 };
        uint32_t size = 4;
        const uint32_t words[2] = { 4, 1234 };
        for (int w = (v == 2 && tests[i].dheader) ? 0 : 1; w < 2; w++, size += 4)
        {
          const uint32_t x = be ? ddsrt_toBE4u (words[w]) : ddsrt_toLE4u (words[w]);
          memcpy (data + size, &x, 4);
        }
        tprintf ("XCDR%d %s: %s\n", v, be ? "BE" : "LE", allowed ? "accepted" : "refused");
        const ddsrt_iovec_t iov = { .iov_base = data, .iov_len = size };
        struct ddsi_serdata *sd = ddsi_serdata_from_ser_iov (st, SDK_DATA, 1, &iov, size);
        CU_ASSERT_EQ (sd != NULL, allowed);
        if (sd != NULL)
        {
          void *sample = ddsi_sertype_alloc_sample (st);
          CU_ASSERT_FATAL (ddsi_serdata_to_sample (sd, sample, NULL, NULL));
          CU_ASSERT_EQ (*(int32_t *) sample, 1234);
          ddsi_sertype_free_sample (st, sample, DDS_FREE_ALL);
          ddsi_serdata_unref (sd);
        }
        /* the types have no key, so that the key has no bytes */
        const ddsrt_iovec_t iovk = { .iov_base = data, .iov_len = 4 };
        sd = ddsi_serdata_from_ser_iov (st, SDK_KEY, 1, &iovk, 4);
        CU_ASSERT_EQ (sd != NULL, allowed);
        if (sd != NULL)
          ddsi_serdata_unref (sd);
      }
    }
    dds_delete (tp);
  }
}

/* Checks that a topic, a reader and a writer of a type with descriptor DESC
   in participant PP allow XCDR1 if and only if XCDR1, also if XCDR1 comes
   after XCDR2 in their QoS, and that they default to XCDR2 */
static void check_xcdr1_allowed (dds_entity_t pp, const dds_topic_descriptor_t *desc, bool xcdr1)
{
#define X_ { { -1 }, 0 }
#define X1 { { XCDR1 }, 1 }
#define X1_2 { { XCDR1, XCDR2 }, 2 }
#define X2 { { XCDR2 }, 1 }
#define X2_1 { { XCDR2, XCDR1 }, 2 }
  static const datarep_qos_exp_t tp_set[] = {
    { X_, true, X2_1 }, { X1, true, X1 }, { X1_2, true, X1_2 }, { X2_1, true, X2_1 }, { X2, true, X2 }
  };
  static const datarep_qos_exp_t rd_set[] = {
    { X_, true, X2_1 }, { X1, true, X1 }, { X1_2, true, X1_2 }, { X2_1, true, X2_1 }, { X2, true, X2 }
  };
  static const datarep_qos_exp_t wr_set[] = {
    { X_, true, X2 }, { X1, true, X1 }, { X1_2, true, X1 }, { X2_1, true, X2 }, { X2, true, X2 }
  };
  /* without XCDR1, the topic default narrows */
  static const datarep_qos_exp_t tp_default_x2 = { X_, true, X2 };
#undef X_
#undef X1
#undef X1_2
#undef X2
#undef X2_1
  tprintf ("%s: XCDR1 %s\n", desc->m_typename, xcdr1 ? "allowed" : "refused");
  char topicname[100];
  for (size_t q = 0; q < sizeof (tp_set) / sizeof (tp_set[0]); q++)
  {
    const bool has_xcdr1 = tp_set[q].set.n > 0 && (tp_set[q].set.d[0] == XCDR1 || (tp_set[q].set.n > 1 && tp_set[q].set.d[1] == XCDR1));
    create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);
    dds_qos_t *qos = get_qos (&tp_set[q]);
    const dds_entity_t tp = dds_create_topic (pp, desc, topicname, qos, NULL);
    dds_delete_qos (qos);
    if (has_xcdr1 && !xcdr1)
      CU_ASSERT_EQ (tp, DDS_RETCODE_BAD_PARAMETER);
    else
    {
      CU_ASSERT_GT_FATAL (tp, 0);
      exp_qos (tp, (q == 0 && !xcdr1) ? &tp_default_x2 : &tp_set[q]);
      dds_delete (tp);
    }
  }

  create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);
  const dds_entity_t tp = dds_create_topic (pp, desc, topicname, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp, 0);
  const struct ddsi_sertype *st;
  CU_ASSERT_EQ_FATAL (dds_get_entity_sertype (tp, &st), DDS_RETCODE_OK);
  CU_ASSERT_EQ ((st->allowed_data_representation & DDS_DATA_REPRESENTATION_FLAG_XCDR1) != 0, xcdr1);
  CU_ASSERT_NEQ (st->allowed_data_representation & DDS_DATA_REPRESENTATION_FLAG_XCDR2, 0);
  for (size_t q = 1; q < sizeof (rd_set) / sizeof (rd_set[0]); q++)
  {
    const bool has_xcdr1 = rd_set[q].set.d[0] == XCDR1 || (rd_set[q].set.n > 1 && rd_set[q].set.d[1] == XCDR1);
    dds_qos_t *qos = get_qos (&rd_set[q]);
    const dds_entity_t rd = dds_create_reader (pp, tp, qos, NULL);
    dds_delete_qos (qos);
    qos = get_qos (&wr_set[q]);
    const dds_entity_t wr = dds_create_writer (pp, tp, qos, NULL);
    dds_delete_qos (qos);
    if (has_xcdr1 && !xcdr1)
    {
      CU_ASSERT_EQ (rd, DDS_RETCODE_BAD_PARAMETER);
      CU_ASSERT_EQ (wr, DDS_RETCODE_BAD_PARAMETER);
    }
    else
    {
      CU_ASSERT_GT_FATAL (rd, 0);
      CU_ASSERT_GT_FATAL (wr, 0);
      exp_qos (rd, &rd_set[q]);
      exp_qos (wr, &wr_set[q]);
      dds_delete (rd);
      dds_delete (wr);
    }
  }
  dds_delete (tp);
}

/* A dynamic type: a struct of extensibility EXT with a key, an appendable
   struct and an int32 */
static dds_dynamic_type_t xcdr1_dynamic_type (dds_entity_t pp, enum dds_dynamic_type_extensibility ext, const char *name)
{
  dds_dynamic_type_t a = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "xcdr1_dynamic_A" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&a, DDS_DYNAMIC_TYPE_EXT_APPENDABLE), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&a, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "x")), DDS_RETCODE_OK);
  dds_dynamic_type_t t = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&t, ext), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "k")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&t, 0, true), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER (a, "a")), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "after")), DDS_RETCODE_OK);
  return t;
}

/* XCDR1 has no header that delimits an appendable struct, and so a type in
   which nothing else delimits one does not allow XCDR1: a topic, a reader or
   a writer of it with XCDR1 in its data representation QoS cannot be made,
   for types from idlc, from the Dynamic Type API and from type information
   through the type builder. Types in which something does delimit each
   appendable value, such as the end of the sample, the parameter header of a
   member of a mutable type or an optional member, allow XCDR1. */
#define XD(n) CdrStreamXcdr1Delimit_ ## n ## _desc
CU_Test (ddsc_data_representation, undelimited_appendable_xcdr1, .init = data_representation_init, .fini = data_representation_fini)
{
  static const struct {
    const dds_topic_descriptor_t *desc;
    bool xcdr1;
  } idlc_types[] = {
    { &XD (Member), false }, { &XD (Tail), false }, { &XD (Seq), false }, { &XD (Arr), false },
    { &XD (InCase), false }, { &XD (InUnion), false }, { &XD (InAppendable), false },
    { &XD (MutableSeq), false }, { &XD (OptionalSeq), false },
    { &XD (Top), true }, { &XD (InMutable), true }, { &XD (Optional), true },
    { &XD (Derived), true }, { &XD (MutableUnion), true }
  };
  for (size_t i = 0; i < sizeof (idlc_types) / sizeof (idlc_types[0]); i++)
  {
    check_xcdr1_allowed (dp1, idlc_types[i].desc, idlc_types[i].xcdr1);

    /* the same type through its type information and the type builder */
    char topicname[100];
    create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);
    const dds_entity_t tp = dds_create_topic (dp1, idlc_types[i].desc, topicname, NULL, NULL);
    CU_ASSERT_GT_FATAL (tp, 0);
    dds_typeinfo_t *ti;
    CU_ASSERT_EQ_FATAL (dds_get_typeinfo (tp, &ti), DDS_RETCODE_OK);
    dds_topic_descriptor_t *td;
    CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, dp1, ti, 0, &td), DDS_RETCODE_OK);
    check_xcdr1_allowed (dp1, td, idlc_types[i].xcdr1);
    dds_delete_topic_descriptor (td);
    dds_free_typeinfo (ti);
    dds_delete (tp);
  }

  static const struct {
    enum dds_dynamic_type_extensibility ext;
    const char *name;
    bool xcdr1;
  } dynamic_types[] = {
    { DDS_DYNAMIC_TYPE_EXT_FINAL, "xcdr1_dynamic_final", false },
    { DDS_DYNAMIC_TYPE_EXT_APPENDABLE, "xcdr1_dynamic_appendable", false },
    { DDS_DYNAMIC_TYPE_EXT_MUTABLE, "xcdr1_dynamic_mutable", true }
  };
  for (size_t i = 0; i < sizeof (dynamic_types) / sizeof (dynamic_types[0]); i++)
  {
    dds_dynamic_type_t t = xcdr1_dynamic_type (dp1, dynamic_types[i].ext, dynamic_types[i].name);
    dds_typeinfo_t *ti;
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&t, &ti), DDS_RETCODE_OK);
    dds_topic_descriptor_t *td;
    CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, dp1, ti, 0, &td), DDS_RETCODE_OK);
    check_xcdr1_allowed (dp1, td, dynamic_types[i].xcdr1);
    dds_delete_topic_descriptor (td);
    dds_free_typeinfo (ti);
    dds_dynamic_type_unref (&t);
  }
}

/* Waits for the incompatible QoS status STATUS of ENTITY and checks that
   the data representation caused it */
static void wait_incompatible_data_representation (dds_entity_t pp, dds_entity_t entity, uint32_t status)
{
  CU_ASSERT_EQ_FATAL (dds_set_status_mask (entity, status), DDS_RETCODE_OK);
  const dds_entity_t ws = dds_create_waitset (pp);
  CU_ASSERT_GT_FATAL (ws, 0);
  CU_ASSERT_EQ_FATAL (dds_waitset_attach (ws, entity, entity), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_waitset_wait (ws, NULL, 0, DDS_SECS (10)), 1);
  dds_qos_policy_id_t policy;
  if (status == DDS_REQUESTED_INCOMPATIBLE_QOS_STATUS)
  {
    dds_requested_incompatible_qos_status_t st;
    CU_ASSERT_EQ_FATAL (dds_get_requested_incompatible_qos_status (entity, &st), DDS_RETCODE_OK);
    policy = st.last_policy_id;
  }
  else
  {
    dds_offered_incompatible_qos_status_t st;
    CU_ASSERT_EQ_FATAL (dds_get_offered_incompatible_qos_status (entity, &st), DDS_RETCODE_OK);
    policy = st.last_policy_id;
  }
  CU_ASSERT_EQ (policy, DDS_DATA_REPRESENTATION_QOS_POLICY_ID);
  dds_delete (ws);
}

/* A remote reader or writer that requests or offers only XCDR1 for a type
   that does not allow XCDR1, as Member, does not match, and one that also
   requests XCDR2 matches and gets XCDR2. The remote side uses a sertype that
   claims to allow XCDR1 to make such endpoints; writing XCDR1 with it fails,
   as the serializer cannot encode the type in XCDR1. */
CU_Test (ddsc_data_representation, undelimited_appendable_xcdr1_matching, .init = data_representation_init, .fini = data_representation_fini)
{
  char topicname[100];
  create_unique_topic_name ("ddsc_data_representation", topicname, sizeof topicname);
  const dds_entity_t tp1 = dds_create_topic (dp1, &XD (Member), topicname, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp1, 0);

  struct dds_entity *pp;
  CU_ASSERT_EQ_FATAL (dds_entity_pin (dp2, &pp), DDS_RETCODE_OK);
  struct dds_sertype_default *st = ddsrt_malloc (sizeof (*st));
  CU_ASSERT_EQ_FATAL (dds_sertype_default_init (pp->m_domain, st, &XD (Member), DDS_DATA_REPRESENTATION_XCDR2), DDS_RETCODE_OK);
  dds_entity_unpin (pp);
  CU_ASSERT_EQ_FATAL (st->c.allowed_data_representation & DDS_DATA_REPRESENTATION_FLAG_XCDR1, 0);
  st->c.allowed_data_representation |= DDS_DATA_REPRESENTATION_FLAG_XCDR1;
  struct ddsi_sertype *sertype = &st->c;
  const dds_entity_t tp2 = dds_create_topic_sertype (dp2, topicname, &sertype, NULL, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp2, 0);

  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);
  dds_qos_t *qos_x1 = dds_create_qos ();
  CU_ASSERT_EQ_FATAL (dds_copy_qos (qos_x1, qos), DDS_RETCODE_OK);
  dds_qset_data_representation (qos_x1, 1, (dds_data_representation_id_t[]) { XCDR1 });
  dds_qos_t *qos_x12 = dds_create_qos ();
  CU_ASSERT_EQ_FATAL (dds_copy_qos (qos_x12, qos), DDS_RETCODE_OK);
  dds_qset_data_representation (qos_x12, 2, (dds_data_representation_id_t[]) { XCDR1, XCDR2 });

  /* a remote writer that offers XCDR1 */
  const dds_entity_t rd1 = dds_create_reader (dp1, tp1, qos, NULL);
  CU_ASSERT_GT_FATAL (rd1, 0);
  const dds_entity_t wr2 = dds_create_writer (dp2, tp2, qos_x1, NULL);
  CU_ASSERT_GT_FATAL (wr2, 0);
  wait_incompatible_data_representation (dp1, rd1, DDS_REQUESTED_INCOMPATIBLE_QOS_STATUS);
  const CdrStreamXcdr1Delimit_Member sample = { .k = 1, .a = { .a1 = 2, .a2 = 3 }, .after = 4 };
  CU_ASSERT_LT (dds_write (wr2, &sample), 0);
  dds_delete (rd1);
  dds_delete (wr2);

  /* a remote reader that requests only XCDR1, and one that also requests
     XCDR2 */
  const dds_entity_t wr1 = dds_create_writer (dp1, tp1, qos, NULL);
  CU_ASSERT_GT_FATAL (wr1, 0);
  const dds_entity_t rd2 = dds_create_reader (dp2, tp2, qos_x1, NULL);
  CU_ASSERT_GT_FATAL (rd2, 0);
  wait_incompatible_data_representation (dp1, wr1, DDS_OFFERED_INCOMPATIBLE_QOS_STATUS);
  const dds_entity_t rd3 = dds_create_reader (dp2, tp2, qos_x12, NULL);
  CU_ASSERT_GT_FATAL (rd3, 0);
  sync_reader_writer (dp2, rd3, dp1, wr1);
  CU_ASSERT_EQ_FATAL (dds_set_status_mask (rd3, DDS_DATA_AVAILABLE_STATUS), DDS_RETCODE_OK);
  const dds_entity_t ws = dds_create_waitset (dp2);
  CU_ASSERT_GT_FATAL (ws, 0);
  CU_ASSERT_EQ_FATAL (dds_waitset_attach (ws, rd3, rd3), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_write (wr1, &sample), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_waitset_wait (ws, NULL, 0, DDS_SECS (10)), 1);
  void *raw[1] = { NULL };
  dds_sample_info_t si;
  CU_ASSERT_EQ_FATAL (dds_take (rd3, raw, &si, 1, 1), 1);
  CU_ASSERT_FATAL (si.valid_data);
  const CdrStreamXcdr1Delimit_Member *r = raw[0];
  CU_ASSERT_EQ (r->a.a2, 3);
  CU_ASSERT_EQ (r->after, 4);
  CU_ASSERT_EQ (dds_return_loan (rd3, raw, 1), DDS_RETCODE_OK);
  dds_delete (ws);

  dds_delete_qos (qos_x12);
  dds_delete_qos (qos_x1);
  dds_delete_qos (qos);
}
#undef XD
