// Copyright(c) 2006 to 2022 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <assert.h>
#include <limits.h>

#include "dds/ddsrt/cdtors.h"
#include "dds/ddsrt/misc.h"
#include "dds/ddsrt/process.h"
#include "dds/ddsrt/threads.h"
#include "dds/ddsrt/environ.h"
#include "dds/ddsrt/atomics.h"
#include "dds/ddsrt/time.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/log.h"
#include "dds/ddsrt/string.h"
#include "dds/ddsrt/io.h"
#include "dds/ddsi/ddsi_entity.h"
#include "dds/ddsi/ddsi_entity_index.h"
#include "dds/ddsi/ddsi_typelib.h"
#include "dds/ddsi/ddsi_xt_typelookup.h"
#include "ddsi__xt_impl.h"
#include "ddsi__addrset.h"
#include "ddsi__endpoint_match.h"
#include "ddsi__proxy_endpoint.h"
#include "ddsi__proxy_participant.h"
#include "ddsi__plist.h"
#include "ddsi__typelookup.h"
#include "ddsi__typewrap.h"
#include "ddsi__vendor.h"
#include "dds/cdr/dds_cdrstream.h"
#include "dds/dds.h"
#include "dds/version.h"
#include "dds__entity.h"
#include "config_env.h"
#include "test_common.h"
#include "xtypes_common.h"

#include "CdrStreamTryconstruct.h"
#include "CdrStreamUnionCase.h"
#include "XSpace.h"
#include "XSpaceEnum.h"
#include "XSpaceEnumUnion.h"
#include "XSpaceMustUnderstand.h"
#include "XSpaceNestedKey.h"
#include "XSpaceTypeConsistencyEnforcement.h"
#include "XSpaceUnionLabels.h"
#include "XSpaceMinimalEquivalence.h"
#include "XSpaceMinimalEquivalenceFlags.h"
#include "XSpaceMinimalEquivalenceFlagsLegacy.h"
#include "XSpaceMinimalEquivalenceLabels.h"
#include "XSpaceArrayTrim.h"
#include "XSpaceBitmaskCollections.h"
#include "XSpaceNoTypeInfo.h"
#include "TypeBuilderTypes.h"
#include "DerivedKeysPragma.h"

#define DDS_DOMAINID_PUB 0
#define DDS_DOMAINID_SUB 1
#define DDS_CONFIG "${CYCLONEDDS_URI}${CYCLONEDDS_URI:+,}<Discovery><ExternalDomainId>0</ExternalDomainId></Discovery>"

static dds_entity_t g_domain1 = 0;
static dds_entity_t g_participant1 = 0;
static dds_entity_t g_publisher1 = 0;

static dds_entity_t g_domain2 = 0;
static dds_entity_t g_participant2 = 0;
static dds_entity_t g_subscriber2 = 0;

typedef void (*sample_init) (void *s);
typedef void (*sample_check) (void *s1, void *s2);

/* Creates the domains of these tests, with EXTRA added to the configuration
   of both */
static void xtypes_assignability_init_config (const char *extra)
{
  /* Domains for pub and sub use a different internal domain id, but the external
   * domain id in configuration is 0, so that both domains will map to the same port number.
   * This allows to create two domains in a single test process. */
  char *conf1 = ddsrt_expand_envvars (DDS_CONFIG, DDS_DOMAINID_PUB);
  char *conf2 = ddsrt_expand_envvars (DDS_CONFIG, DDS_DOMAINID_SUB);
  char *full1 = NULL, *full2 = NULL;
  (void) ddsrt_asprintf (&full1, "%s%s", conf1, extra);
  (void) ddsrt_asprintf (&full2, "%s%s", conf2, extra);
  g_domain1 = dds_create_domain (DDS_DOMAINID_PUB, full1);
  g_domain2 = dds_create_domain (DDS_DOMAINID_SUB, full2);
  dds_free (full1);
  dds_free (full2);
  dds_free (conf1);
  dds_free (conf2);

  g_participant1 = dds_create_participant (DDS_DOMAINID_PUB, NULL, NULL);
  CU_ASSERT_GT_FATAL (g_participant1, 0);
  g_participant2 = dds_create_participant (DDS_DOMAINID_SUB, NULL, NULL);
  CU_ASSERT_GT_FATAL (g_participant2, 0);

  g_publisher1 = dds_create_publisher (g_participant1, NULL, NULL);
  CU_ASSERT_GT_FATAL (g_publisher1, 0);
  g_subscriber2 = dds_create_subscriber (g_participant2, NULL, NULL);
  CU_ASSERT_GT_FATAL (g_subscriber2, 0);
}

static void xtypes_assignability_init (void)
{
  xtypes_assignability_init_config ("");
}

#define XTYPES_1_4_BETA1_CONFIG "<Compatibility><AssignabilityRules>xtypes-1.4-beta1</AssignabilityRules></Compatibility>"

/* Both domains with the XTypes 1.4 Beta 1 rules where they differ from 1.3 */
static void xtypes_assignability_init_1_4_beta1 (void)
{
  xtypes_assignability_init_config (XTYPES_1_4_BETA1_CONFIG);
}

static void xtypes_assignability_fini (void)
{
  dds_delete (g_domain2);
  dds_delete (g_domain1);
}

static bool reader_wait_for_status (dds_entity_t pp, dds_entity_t rd, dds_duration_t dur)
{
  dds_attach_t triggered;
  dds_entity_t ws = dds_create_waitset (pp);
  CU_ASSERT_GT_FATAL (ws, 0);
  dds_return_t ret = dds_waitset_attach (ws, rd, rd);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_waitset_wait (ws, &triggered, 1, dur);
  if (ret > 0)
    CU_ASSERT_EQ_FATAL (rd, (dds_entity_t)(intptr_t) triggered);
  dds_delete (ws);
  return ret > 0;
}

static dds_entity_t do_test (const dds_topic_descriptor_t *rd_desc, const dds_qos_t *add_rd_qos, const dds_topic_descriptor_t *wr_desc, const dds_qos_t *add_wr_qos, bool assignable, sample_init fn_init, bool read_sample, sample_check fn_check)
{
  dds_return_t ret;
  char topic_name[100];
  create_unique_topic_name ("ddsc_xtypes_assignability", topic_name, sizeof (topic_name));
  dds_entity_t topic_wr = dds_create_topic (g_participant1, wr_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_wr, 0);
  dds_entity_t topic_rd = dds_create_topic (g_participant2, rd_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_rd, 0);

  dds_qos_t *qos = dds_create_qos (), *wrqos = dds_create_qos (), *rdqos = dds_create_qos ();
  CU_ASSERT_NEQ_FATAL (qos, NULL);
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (10));
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2 });
  if (add_wr_qos)
    dds_copy_qos (wrqos, add_wr_qos);
  dds_merge_qos (wrqos, qos);
  dds_entity_t writer = dds_create_writer (g_participant1, topic_wr, wrqos, NULL);
  CU_ASSERT_GT_FATAL (writer, 0);

  if (add_rd_qos)
    dds_copy_qos (rdqos, add_rd_qos);
  dds_merge_qos (rdqos, qos);
  dds_entity_t reader = dds_create_reader (g_participant2, topic_rd, rdqos, NULL);
  CU_ASSERT_GT_FATAL (reader, 0);

  dds_delete_qos (qos);
  dds_delete_qos (wrqos);
  dds_delete_qos (rdqos);

  if (assignable)
  {
    sync_reader_writer (g_participant2, reader, g_participant1, writer);
    ret = dds_set_status_mask (reader, DDS_DATA_AVAILABLE_STATUS);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

    if (fn_init)
    {
      void * wr_sample = dds_alloc (wr_desc->m_size);
      fn_init (wr_sample);
      ret = dds_write (writer, wr_sample);
      CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

      void * rd_sample = dds_alloc (rd_desc->m_size);
      void * rd_samples[1];
      rd_samples[0] = rd_sample;
      dds_sample_info_t info;
      bool data = reader_wait_for_status (g_participant2, reader, read_sample ? DDS_SECS (5) : DDS_MSECS (500));
      CU_ASSERT_EQ (data, read_sample);
      if (data)
      {
        ret = dds_take (reader, rd_samples, &info, 1, 1);
        CU_ASSERT_EQ_FATAL (ret, 1);
        CU_ASSERT_FATAL (info.valid_data);
        if (fn_check)
          fn_check (wr_sample, rd_sample);
      }
      dds_sample_free (wr_sample, wr_desc, DDS_FREE_ALL);
      dds_sample_free (rd_sample, rd_desc, DDS_FREE_ALL);
    }
  }
  else
  {
    no_sync_reader_writer (g_participant2, reader, g_participant1, writer, DDS_MSECS (200));
  }
  return reader;
}

/* Some basic tests */
static void sample_init_XType1 (void *ptr)
{
  XSpace_XType1 *sample = (XSpace_XType1 *) ptr;
  sample->long_1 = 1;
  sample->long_2 = 2;
  sample->bm_3 = XSpace_flag0 | XSpace_flag1;
}
static void sample_init_XType1a (void *ptr)
{
  XSpace_XType1a *sample = (XSpace_XType1a *) ptr;
  sample->long_1 = 1;
  sample->long_2 = 2;
  sample->bm_3 = 3;
}
static void sample_check_XType1_1a (void *ptr1, void *ptr2)
{
  XSpace_XType1 *s_wr = (XSpace_XType1 *) ptr1;
  XSpace_XType1a *s_rd = (XSpace_XType1a *) ptr2;
  CU_ASSERT_EQ_FATAL (s_rd->long_1, s_wr->long_1);
  CU_ASSERT_EQ_FATAL (s_rd->long_2, s_wr->long_2);
  CU_ASSERT_EQ_FATAL (s_rd->bm_3, s_wr->bm_3);
}
static void sample_check_XType1a_1 (void *ptr1, void *ptr2)
{
  XSpace_XType1a *s_wr = (XSpace_XType1a *) ptr1;
  XSpace_XType1 *s_rd = (XSpace_XType1 *) ptr2;
  CU_ASSERT_EQ_FATAL (s_rd->long_1, s_wr->long_1);
  CU_ASSERT_EQ_FATAL (s_rd->long_2, s_wr->long_2);
  CU_ASSERT_EQ_FATAL (s_rd->bm_3, s_wr->bm_3);
}

static void sample_init_XType2 (void *ptr)
{
  XSpace_XType2 *sample = (XSpace_XType2 *) ptr;
  sample->long_1 = 1;
  sample->long_2 = 2;
}
static void sample_init_XType2a (void *ptr)
{
  XSpace_XType2a *sample = (XSpace_XType2a *) ptr;
  sample->long_1 = 1;
  sample->long_2 = 2;
  sample->long_3 = 3;
}
static void sample_check_XType2_2a (void *ptr1, void *ptr2)
{
  XSpace_XType2 *s_wr = (XSpace_XType2 *) ptr1;
  XSpace_XType2a *s_rd = (XSpace_XType2a *) ptr2;
  CU_ASSERT_EQ_FATAL (s_rd->long_1, s_wr->long_1);
  CU_ASSERT_EQ_FATAL (s_rd->long_2, s_wr->long_2);
  CU_ASSERT_EQ_FATAL (s_rd->long_3, 0);
}
static void sample_check_XType2a_2 (void *ptr1, void *ptr2)
{
  XSpace_XType2a *s_wr = (XSpace_XType2a *) ptr1;
  XSpace_XType2 *s_rd = (XSpace_XType2 *) ptr2;
  CU_ASSERT_EQ_FATAL (s_rd->long_1, s_wr->long_1);
  CU_ASSERT_EQ_FATAL (s_rd->long_2, s_wr->long_2);
}

static void sample_init_XType3 (void *ptr)
{
  XSpace_XType3 *sample = (XSpace_XType3 *) ptr;
  sample->long_2 = 2;
  sample->struct_3.long_4 = 4;
  sample->struct_3.long_5 = 5;
}
static void sample_init_XType3a (void *ptr)
{
  XSpace_XType3a *sample = (XSpace_XType3a *) ptr;
  sample->long_1 = 1;
  sample->long_2 = 2;
  sample->struct_3.long_4 = 4;
}
static void sample_check_XType3_3a (void *ptr1, void *ptr2)
{
  XSpace_XType3 *s_wr = (XSpace_XType3 *) ptr1;
  XSpace_XType3a *s_rd = (XSpace_XType3a *) ptr2;
  CU_ASSERT_EQ_FATAL (s_rd->long_1, 0);
  CU_ASSERT_EQ_FATAL (s_rd->long_2, s_wr->long_2);
  CU_ASSERT_EQ_FATAL (s_rd->struct_3.long_4, s_wr->struct_3.long_4);
}
static void sample_check_XType3a_3 (void *ptr1, void *ptr2)
{
  XSpace_XType3a *s_wr = (XSpace_XType3a *) ptr1;
  XSpace_XType3 *s_rd = (XSpace_XType3 *) ptr2;
  CU_ASSERT_EQ_FATAL (s_rd->long_2, s_wr->long_2);
  CU_ASSERT_EQ_FATAL (s_rd->struct_3.long_4, s_wr->struct_3.long_4);
  CU_ASSERT_EQ_FATAL (s_rd->struct_3.long_5, 0);
}

static void sample_init_XType4 (void *ptr)
{
  XSpace_XType4 *sample = (XSpace_XType4 *) ptr;
  uint32_t *s1 = ddsrt_malloc (999 * sizeof (*s1));
  for (uint32_t n = 0; n < 999; n++) s1[n] = n;
  uint32_t *s2 = ddsrt_malloc (10 * sizeof (*s2));
  for (uint32_t n = 0; n < 10; n++) s2[n] = n;
  sample->seq_1 = (dds_sequence_uint32) { ._length = 999, ._maximum = 999, ._buffer = s1, ._release = true };
  sample->seq_2 = (dds_sequence_uint32) { ._length = 10, ._maximum = 10, ._buffer = s2, ._release = true };
}
static void sample_init_XType4a (void *ptr)
{
  XSpace_XType4a *sample = (XSpace_XType4a *) ptr;
  uint32_t *s1 = ddsrt_malloc (999 * sizeof (*s1));
  for (uint32_t n = 0; n < 999; n++) s1[n] = n;
  uint32_t *s2 = ddsrt_malloc (5 * sizeof (*s2));
  for (uint32_t n = 0; n < 5; n++) s2[n] = n;
  sample->seq_1 = (dds_sequence_uint32) { ._length = 999, ._maximum = 999, ._buffer = s1, ._release = true };
  sample->seq_2 = (dds_sequence_uint32) { ._length = 5, ._maximum = 5, ._buffer = s2, ._release = true };
}
static void sample_check_XType4a_4 (void *ptr1, void *ptr2)
{
  XSpace_XType4a *s_wr = (XSpace_XType4a *) ptr1;
  XSpace_XType4 *s_rd = (XSpace_XType4 *) ptr2;
  CU_ASSERT_FATAL (s_rd->seq_1._length == s_wr->seq_1._length && s_rd->seq_1._length == 999);
  CU_ASSERT_FATAL (s_rd->seq_2._length == s_wr->seq_2._length && s_rd->seq_2._length == 5);
  for (uint32_t n = 0; n < 999; n++)
    CU_ASSERT_FATAL (s_rd->seq_1._buffer[n] == s_wr->seq_1._buffer[n] && s_rd->seq_1._buffer[n] == n);
  for (uint32_t n = 0; n < 5; n++)
    CU_ASSERT_FATAL (s_rd->seq_2._buffer[n] == s_wr->seq_2._buffer[n] && s_rd->seq_2._buffer[n] == n);
}

static void sample_init_XType5a (void *ptr)
{
  XSpace_XType5a *sample = (XSpace_XType5a *) ptr;
  for (uint32_t n = 0; n < 999; n++) sample->str_1[n] = 'a';
  for (uint32_t n = 0; n < 5; n++) sample->str_2[n] = 'a';
  sample->str_1[999] = '\0';
  sample->str_2[5] = '\0';
}
static void sample_check_XType5a_5 (void *ptr1, void *ptr2)
{
  XSpace_XType5a *s_wr = (XSpace_XType5a *) ptr1;
  XSpace_XType5 *s_rd = (XSpace_XType5 *) ptr2;
  CU_ASSERT_EQ_FATAL (strlen (s_rd->str_1), strlen (s_wr->str_1));
  CU_ASSERT_EQ (strlen (s_rd->str_1), 999);
  CU_ASSERT_EQ_FATAL (strlen (s_rd->str_2), strlen (s_wr->str_2));
  CU_ASSERT_EQ_FATAL (strlen (s_rd->str_2), 5);
  CU_ASSERT_STREQ_FATAL (s_rd->str_1, s_wr->str_1);
  CU_ASSERT_STREQ_FATAL (s_rd->str_2, s_wr->str_2);
}

#define D(n) XSpace_ ## n ## _desc
#define I(n) sample_init_ ## n
#define C(n) sample_check_ ## n
CU_TheoryDataPoints (ddsc_xtypes_assignability, basic) = {
  CU_DataPoints (const char *,                   "mutable_bitmask",
  /*                                             |                      */"appendable_field",
  /*                                             |                       |                       */"appendable_nested",
  /*                                             |                       |                        |              */"mutable_seq",
  /*                                             |                       |                        |               |              */"strlen_keys"      ),
  CU_DataPoints (const dds_topic_descriptor_t *, &D(XType1),             &D(XType2),              &D(XType3),     &D(XType4),     &D(XType5),         ),
  CU_DataPoints (const dds_topic_descriptor_t *, &D(XType1a),            &D(XType2a),             &D(XType3a),    &D(XType4a),    &D(XType5a),        ),
  CU_DataPoints (sample_init,                    I(XType1),              I(XType2),               I(XType3),      I(XType4),      NULL,               ),
  CU_DataPoints (sample_init,                    I(XType1a),             I(XType2a),              I(XType3a),     I(XType4a),     I(XType5a),         ),
  CU_DataPoints (sample_check,                   C(XType1_1a),           C(XType2_2a),            C(XType3_3a),   NULL,           NULL,               ),
  CU_DataPoints (sample_check,                   C(XType1a_1),           C(XType2a_2),            C(XType3a_3),   C(XType4a_4),   C(XType5a_5),       ),
};

CU_Theory ((const char *descr, const dds_topic_descriptor_t *desc1, const dds_topic_descriptor_t *desc2, sample_init fn_init1, sample_init fn_init2, sample_check fn_check1, sample_check fn_check2),
    ddsc_xtypes_assignability, basic, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  for (int t = 0; t <= 1; t++)
  {
    tprintf ("Running test xtypes_basic: %s (run %d/2)\n", descr, t + 1);
    sample_init i = t ? fn_init2 : fn_init1;
    sample_check c = t ? fn_check2 : fn_check1;
    do_test (t ? desc1 : desc2, NULL, t ? desc2 : desc1, NULL, i != NULL, i, c != NULL, c);
  }
}
#undef D
#undef I
#undef C

static void sample_init_TBT (void *ptr)
{
  TypeBuilderTypes_t45 *sample = ptr;
  sample->parent.parent.n2_1 = 1;
  sample->parent.parent.n2_2 = 2;
  sample->parent.n1_1 = 3;
  sample->t1 = 4;
}
static void sample_check_TBT_n2 (void *ptr1, void *ptr2)
{
  TypeBuilderTypes_t45 *s_wr = ptr1;
  TypeBuilderTypes_t45_n2 *s_rd = ptr2;
  CU_ASSERT_EQ_FATAL (s_wr->parent.parent.n2_1, s_rd->n2_1);
  CU_ASSERT_EQ_FATAL (s_wr->parent.parent.n2_2, s_rd->n2_2);
}
static void sample_check_TBT_n1 (void *ptr1, void *ptr2)
{
  TypeBuilderTypes_t45 *s_wr = ptr1;
  TypeBuilderTypes_t45_n1 *s_rd = ptr2;
  sample_check_TBT_n2 (ptr1, ptr2);
  CU_ASSERT_EQ_FATAL (s_wr->parent.n1_1, s_rd->n1_1);
}

#define D(n) TypeBuilderTypes_ ## n ## _desc
#define I(n) sample_init_ ## n
#define C(n) sample_check_ ## n
CU_TheoryDataPoints (ddsc_xtypes_assignability, inheritance) = {
  CU_DataPoints (const char *,                   "final/1",
  /*                                             |         */"final/2",
  /*                                             |           |         */"append/1",
  /*                                             |           |           |          */"append/2",
  /*                                             |           |           |            |          */"mutable/1",
  /*                                             |           |           |            |            |           */"mutable/2"),
  CU_DataPoints (const dds_topic_descriptor_t *, &D(t45),    &D(t45),    &D(t46),     &D(t46),     &D(t47),      &D(t47)    ),
  CU_DataPoints (const dds_topic_descriptor_t *, &D(t45_n1), &D(t45_n2), &D(t46_n1),  &D(t46_n2),  &D(t47_n1),   &D(t47_n2) ),
  CU_DataPoints (sample_init,                    I(TBT),     I(TBT),     I(TBT),      I(TBT),      I(TBT),       I(TBT)     ),
  CU_DataPoints (sample_check,                   C(TBT_n1),  C(TBT_n2),  C(TBT_n1),   C(TBT_n2),   C(TBT_n1),    C(TBT_n2)  ),
  CU_DataPoints (bool,                           false,      false,      true,        true,        true,         true       )
};

CU_Theory ((const char *descr, const dds_topic_descriptor_t *desc1, const dds_topic_descriptor_t *desc2, sample_init fn_init, sample_check fn_check, bool assignable),
    ddsc_xtypes_assignability, inheritance, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  // final types are not assignable even if the reader is subscribing to the base type of the writer
  // see XTypes 1.3 Table 19:
  //
  // > For the purposes of the above conditions, members belonging to base types of T1 or T2 shall be considered
  // > “expanded” inside T1 or T2 respectively, as if they had been directly defined as part of the sub-type.
  //
  // most impractical, especially considering that inheriting from appendable base types is somewhat unsafe because
  // of id collisions ...
  tprintf ("Running test xtypes_inheritance: %s\n", descr);
  fflush (stdout);
  do_test (desc2, NULL, desc1, NULL, assignable, fn_init, true, fn_check);
}
#undef D
#undef I
#undef C


/* Must-understand test cases */
static void sample_init_mu_wr1_2 (void *ptr)
{
  XSpaceMustUnderstand_wr1_2 *sample = (XSpaceMustUnderstand_wr1_2 *) ptr;
  sample->f1 = 1;
}
static void sample_init_mu_wr1_3a (void *ptr)
{
  XSpaceMustUnderstand_wr1_3 *sample = (XSpaceMustUnderstand_wr1_3 *) ptr;
  sample->f1 = 1;
  sample->f2 = NULL;
}
static void sample_init_mu_wr1_3b (void *ptr)
{
  XSpaceMustUnderstand_wr1_3 *sample = (XSpaceMustUnderstand_wr1_3 *) ptr;
  sample->f1 = 1;
  sample->f2 = dds_alloc (sizeof (*sample->f2));
  *(sample->f2) = 1;
}
static void sample_init_mu_wr1_4a (void *ptr)
{
  XSpaceMustUnderstand_wr1_4 *sample = (XSpaceMustUnderstand_wr1_4 *) ptr;
  sample->f1 = dds_alloc (sizeof (*sample->f1));
  *(sample->f1) = 1;
}
static void sample_init_mu_wr1_4b (void *ptr)
{
  XSpaceMustUnderstand_wr1_4 *sample = (XSpaceMustUnderstand_wr1_4 *) ptr;
  sample->f1 = NULL;
}

static void sample_init_mu_wr2_1a (void *ptr)
{
  XSpaceMustUnderstand_wr2_1 *sample = (XSpaceMustUnderstand_wr2_1 *) ptr;
  sample->f1.f1 = 1;
  sample->f1.f2 = NULL;
}
static void sample_init_mu_wr2_1b (void *ptr)
{
  XSpaceMustUnderstand_wr2_1 *sample = (XSpaceMustUnderstand_wr2_1 *) ptr;
  sample->f1.f1 = 1;
  sample->f1.f2 = dds_alloc (sizeof (*sample->f1.f2));
  *(sample->f1.f2) = 1;
}

#define D(n) XSpaceMustUnderstand_ ## n ## _desc
#define I(n) sample_init_ ## n
CU_TheoryDataPoints (ddsc_xtypes_assignability, must_understand) = {
  CU_DataPoints (const dds_topic_descriptor_t *,  &D(rd1),   &D(rd1),     &D(rd1),      &D(rd1),      &D(rd1),      &D(rd1),      &D(rd2),      &D(rd2)      ),
  CU_DataPoints (const dds_topic_descriptor_t *,  &D(wr1_1), &D(wr1_2),   &D(wr1_3),    &D(wr1_3),    &D(wr1_4),    &D(wr1_4),    &D(wr2_1),    &D(wr2_1)    ),
  CU_DataPoints (bool,                            false,     true,        true,         true,         true,         true,         true,         true         ),
  CU_DataPoints (sample_init,                     0,         I(mu_wr1_2), I(mu_wr1_3a), I(mu_wr1_3b), I(mu_wr1_4a), I(mu_wr1_4b), I(mu_wr2_1a), I(mu_wr2_1b) ),
  CU_DataPoints (bool,                            false,     true,        true,         false,        true,         true,         true,         false        )
};

CU_Theory ((const dds_topic_descriptor_t *rd_desc, const dds_topic_descriptor_t *wr_desc, bool assignable, sample_init fn_init, bool read_sample),
    ddsc_xtypes_assignability, must_understand, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  tprintf ("Running test xtypes_must_understand: %s %s\n", wr_desc->m_typename, rd_desc->m_typename);
  do_test (rd_desc, NULL, wr_desc, NULL, assignable, fn_init, read_sample, 0);
}
#undef D
#undef I

/* Type consistency enforcement policy test cases (ignore seq/str bounds, prevent type widening, allow type coercion) */
#define D(n) (&XSpaceTypeConsistencyEnforcement_ ## n ## _desc)
#define I(n) sample_init_tce_ ## n
#define C(n) sample_check_tce_ ## n
#define ALLOW   DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION
#define DISALW  DDS_TYPE_CONSISTENCY_DISALLOW_TYPE_COERCION
#define DT true
#define DF false
#define DDS_TD_T const dds_topic_descriptor_t *
#define DDS_TCE_T dds_type_consistency_kind_t

/* Note: for most of these cases the pattern is that t_1 is the reader type and t_N with N
   > 1 the writer type. However, for type-widening it is inverted. The reason is that the
   implementation of the assignability check and of this test case followed the naming in
   the specification, but that meaning in the specification of T1 and T2 is effectively
   reversed in the section describing type-widening. Yay. */
CU_TheoryDataPoints (ddsc_xtypes_assignability, type_consistency_enforcement) = {
  CU_DataPoints (const char *,
                            "wr seq bound > rd seq bound, but ignore_seq_bounds",
                                     "wr seq bound > rd seq bound, !ignore_seq_bounds",
                                              "wr seq unbounded > rd seq bound, !ignore_seq_bounds",
                                                       "wr seq bound < rd seq unbound, !ignore_seq_bounds",
                                                                "disallow coercion, same type",
                                                                         "disallow coercion, different (assignable) type",
                                                                                  "wr str bound > rd str bound, but ignore_str_bounds",
                                                                                           "wr str bound > rd str bound, !ignore_str_bounds",
                                                                                                    "wr str unbounded > rd str bound, !ignore_str_bounds",
                                                                                                             "wr str bound < rd str unbound, !ignore_str_bounds",
                                                                                                                      "member names different, !ignore_member_names",
                                                                                                                               "member names different, ignore_member_names",
                                                                                                                                        "union member names different, !ignore_member_names",
                                                                                                                                                 "union member names different, !ignore_member_names",
                                                                                                                                                          "widen type, !prevent_type_widening",
                                                                                                                                                                   "widen type, prevent_type_widening",
                                                                                                                                                                            "same members, prevent_type_widening",
                                                                                                                                                                                     "widen with optional member, prevent_type_widening",
                                                                                                                                                                                              "widen mutable type, !prevent_type_widening",
                                                                                                                                                                                                       "widen mutable type, prevent_type_widening",
                                                                                                                                                                                                                "widen union type, !prevent_type_widening",
                                                                                                                                                                                                                         "widen union type, prevent_type_widening",
                                                                                                                                                                                                                                  "narrow union type, prevent_type_widening"),
  CU_DataPoints (DDS_TD_T,  D(t1_1), D(t1_1), D(t1_1), D(t1_3), D(t1_1), D(t1_1), D(t2_1), D(t2_1), D(t2_1), D(t2_3), D(t3_1), D(t3_1), D(t4_1), D(t4_1), D(t5_2), D(t5_2), D(t5_3), D(t5_4), D(t6_2), D(t6_2), D(t7_2), D(t7_2), D(t7_1)    ),
  CU_DataPoints (DDS_TD_T,  D(t1_2), D(t1_2), D(t1_3), D(t1_1), D(t1_1), D(t1_3), D(t2_2), D(t2_2), D(t2_3), D(t2_1), D(t3_2), D(t3_2), D(t4_2), D(t4_2), D(t5_1), D(t5_1), D(t5_1), D(t5_1), D(t6_1), D(t6_1), D(t7_1), D(t7_1), D(t7_2)    ),

  CU_DataPoints (DDS_TCE_T, ALLOW  , ALLOW  , ALLOW  , ALLOW  , DISALW , DISALW , ALLOW  , ALLOW  , ALLOW  , ALLOW  , ALLOW  , ALLOW  , ALLOW  , ALLOW  , ALLOW  , ALLOW  , ALLOW  , ALLOW  , ALLOW  , ALLOW  , ALLOW  , ALLOW  , ALLOW      ),  // allow/disallow type coercion
  CU_DataPoints (bool,      DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , false  , true   , true   , true   , false  , true   , false  , true   , true       ),  // prevent_type_widening
  CU_DataPoints (bool,      true   , false  , false  , false  , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT         ),  // ignore_seq_bounds
  CU_DataPoints (bool,      DT     , DT     , DT     , DT     , DT     , DT     , true   , false  , false  , false  , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT     , DT         ),  // ignore_str_bounds
  CU_DataPoints (bool,      DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , false  , true   , false  , true   , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF         ),  // ignore_member_names
  CU_DataPoints (bool,      DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF     , DF         ),  // force_type_validation

  CU_DataPoints (bool,      true   , false  , false  , true   , true   , false  , true   , false  , false  , true   , false  , true   , false  , true   , true   , false  , false  , true   , true   , false  , true   , false  , true       ),  // expect match
};

CU_Theory ((const char *test, const dds_topic_descriptor_t *rd_desc, const dds_topic_descriptor_t *wr_desc, dds_type_consistency_kind_t kind,
    bool prevent_type_widening, bool ignore_seq_bounds, bool ignore_str_bounds, bool ignore_member_names, bool force_type_validation, bool assignable),
  ddsc_xtypes_assignability, type_consistency_enforcement, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  tprintf ("Running test xtypes_type_consistency_enforcement: %s wr %s rd %s\n", test, wr_desc->m_typename, rd_desc->m_typename);
  dds_qos_t *rd_qos = dds_create_qos ();
  dds_qset_type_consistency (rd_qos, kind, ignore_seq_bounds, ignore_str_bounds, ignore_member_names, prevent_type_widening, force_type_validation);
  do_test (rd_desc, rd_qos, wr_desc, NULL, assignable, 0, false, 0);
  dds_delete_qos (rd_qos);
}
#undef D
#undef I
#undef C
#undef ALLOW
#undef DISALLOW
#undef DT
#undef DF
#undef DDS_TD_T
#undef DDS_TCE_T

#define D(n) (&XSpaceTypeConsistencyEnforcement_ ## n ## _desc)
CU_Test (ddsc_xtypes_assignability, type_widening, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  static const struct {
    const dds_topic_descriptor_t *rd_desc;
    const dds_topic_descriptor_t *wr_desc;
    bool assignable[2]; /* !prevent type widening, p t w */
  } tests[] = {
    // same struct type (not really interesting)
    { D (t5_1), D (t5_1), { true, true } },
    { D (t5_2), D (t5_2), { true, true } },
    { D (t5_3), D (t5_3), { true, true } },
    { D (t5_4), D (t5_4), { true, true } },
    { D (t6_1), D (t6_1), { true, true } },
    { D (t6_2), D (t6_2), { true, true } },
    // read narrow, write wide: all ok
    { D (t5_1), D (t5_2), { true, true } },
    { D (t5_1), D (t5_3), { true, true } },
    { D (t5_1), D (t5_4), { true, true } },
    { D (t6_1), D (t6_2), { true, true } },
    // read wide, write narrow: not all ok
    { D (t5_2), D (t5_1), { true, false } },
    { D (t5_3), D (t5_1), { true, false } },
    { D (t5_4), D (t5_1), { true, true } },
    { D (t6_2), D (t6_1), { true, false } },
    // the writer may leave out an optional member, which the reader would
    // then give its default value
    { D (t6_2), D (t6_3), { true, false } },
    { D (t6_3), D (t6_2), { true, true } },
    // unions: a discriminator value that the writer may send without a
    // member must not select a member at the reader; writer cases that the
    // reader lacks are truncated
    { D (t7_1), D (t7_2), { true, true } },
    { D (t7_2), D (t7_1), { true, false } },
    { D (t7_3), D (t7_1), { true, false } },
    { D (t7_1), D (t7_3), { true, true } },
    { D (t7_4), D (t7_1), { true, false } },
    { D (t7_1), D (t7_4), { true, true } },
    // every writer value selects the writer's default member; this needs
    // the default flag in the minimal type
    { D (t7_4), D (t7_3), { true, true } },
    { D (t7_3), D (t7_3), { true, true } },
    { D (t8_3), D (t8_2), { true, true } },
    { D (t8_3), D (t8_1), { true, false } },
    { D (t8_2), D (t8_1), { true, false } },
    { D (t8_1), D (t8_2), { true, true } },
    { D (t9_3), D (t9_2), { true, true } },
    { D (t9_3), D (t9_1), { true, false } },
    { D (t9_2), D (t9_1), { true, false } },
    { D (t9_1), D (t9_2), { true, true } }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    for (int ptw = 0; ptw <= 1; ptw++)
    {
      tprintf ("Running test type_widening: rd %s wr %s ptw %d\n", tests[i].rd_desc->m_typename, tests[i].wr_desc->m_typename, ptw);
      dds_qos_t *qos = dds_create_qos ();
      dds_qset_type_consistency (qos, DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, true, true, false, (ptw != 0), false);
      do_test (tests[i].rd_desc, qos, tests[i].wr_desc, NULL, tests[i].assignable[ptw], 0, false, 0);
      dds_delete_qos (qos);
    }
  }
}
#undef D

/* The two families use distinct generated C types. Check the actual members
   in each, including the guard after the shorter/longer nested value. */
#define NESTED_KEY_SAMPLES(mod) \
  static void init_##mod##_short (void *ptr) \
  { \
    *(mod##_ShortY *) ptr = (mod##_ShortY) { .x = { .v = 13, .k = 11 }, .y.v = 29, .guard = 0x73519bdfu }; \
  } \
  static void init_##mod##_full (void *ptr) \
  { \
    *(mod##_Full *) ptr = (mod##_Full) { .x = { .v = 13, .k = 11 }, .y = { .v = 29, .k = 23 }, .guard = 0x73519bdfu }; \
  } \
  static void check_##mod##_full (void *writer, void *reader) \
  { \
    const mod##_ShortY *wr = writer; \
    const mod##_Full *rd = reader; \
    CU_ASSERT_EQ (rd->x.v, wr->x.v); \
    CU_ASSERT_EQ (rd->x.k, wr->x.k); \
    CU_ASSERT_EQ (rd->y.v, wr->y.v); \
    CU_ASSERT_EQ (rd->y.k, 0); \
    CU_ASSERT_EQ (rd->guard, wr->guard); \
  } \
  static void check_##mod##_short (void *writer, void *reader) \
  { \
    const mod##_Full *wr = writer; \
    const mod##_ShortY *rd = reader; \
    CU_ASSERT_EQ (rd->x.v, wr->x.v); \
    CU_ASSERT_EQ (rd->x.k, wr->x.k); \
    CU_ASSERT_EQ (rd->y.v, wr->y.v); \
    CU_ASSERT_EQ (rd->guard, wr->guard); \
  } \
  static void check_##mod##_mu (void *writer, void *reader) \
  { \
    const mod##_ShortY *wr = writer; \
    const mod##_MustUnderstandY *rd = reader; \
    CU_ASSERT_EQ (rd->x.v, wr->x.v); \
    CU_ASSERT_EQ (rd->x.k, wr->x.k); \
    CU_ASSERT_EQ (rd->y.v, wr->y.v); \
    CU_ASSERT_EQ (rd->y.k, 0); \
    CU_ASSERT_EQ (rd->guard, wr->guard); \
  }
NESTED_KEY_SAMPLES (MutableInner)
NESTED_KEY_SAMPLES (AppendableInner)
#undef NESTED_KEY_SAMPLES

/* Rebuild the reader's descriptor in the writer's domain so that the reader
   domain hasn't registered this static descriptor before it creates its topic. */
static dds_topic_descriptor_t *rebuild_nested_key_descriptor (const dds_topic_descriptor_t *desc)
{
  char name[100];
  create_unique_topic_name ("nested_key_type", name, sizeof (name));
  const dds_entity_t topic = dds_create_topic (g_participant1, desc, name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_typeinfo_t *info;
  CU_ASSERT_EQ_FATAL (dds_get_typeinfo (topic, &info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *rebuilt;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant1, info, 0, &rebuilt), DDS_RETCODE_OK);
  dds_free_typeinfo (info);
  dds_delete (topic);
  return rebuilt;
}

static void nested_key_delivery (const dds_topic_descriptor_t *short_y, const dds_topic_descriptor_t *full,
    sample_init init_short, sample_init init_full, sample_check check_full, sample_check check_short,
    bool rebuild, dds_data_representation_id_t repr)
{
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_data_representation (qos, 1, &repr);
  dds_qset_type_consistency (qos, DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, true, true, false, false, true);
  dds_topic_descriptor_t *rd_full = rebuild ? rebuild_nested_key_descriptor (full) : NULL;
  dds_topic_descriptor_t *rd_short = rebuild ? rebuild_nested_key_descriptor (short_y) : NULL;
  do_test (rebuild ? rd_full : full, qos, short_y, qos, true, init_short, true, check_full);
  do_test (rebuild ? rd_short : short_y, qos, full, qos, true, init_full, true, check_short);
  if (rebuild)
  {
    dds_delete_topic_descriptor (rd_full);
    dds_delete_topic_descriptor (rd_short);
  }
  dds_delete_qos (qos);
}

static void check_declared_key_in_ordinary_member (bool rebuild)
{
  static const dds_data_representation_id_t repr[] = { DDS_DATA_REPRESENTATION_XCDR1, DDS_DATA_REPRESENTATION_XCDR2 };
  for (size_t i = 0; i < sizeof (repr) / sizeof (repr[0]); i++)
  {
    nested_key_delivery (&MutableInner_ShortY_desc, &MutableInner_Full_desc, init_MutableInner_short, init_MutableInner_full,
      check_MutableInner_full, check_MutableInner_short, rebuild, repr[i]);
    nested_key_delivery (&AppendableInner_ShortY_desc, &AppendableInner_Full_desc, init_AppendableInner_short, init_AppendableInner_full,
      check_AppendableInner_full, check_AppendableInner_short, rebuild, repr[i]);
  }
}

CU_Test (ddsc_xtypes_assignability, declared_key_in_ordinary_member, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  check_declared_key_in_ordinary_member (false);
}

CU_Test (ddsc_xtypes_assignability, declared_key_in_ordinary_member_from_typeobject, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  check_declared_key_in_ordinary_member (true);
}

/* With the XTypes 1.4 Beta 1 rules, a must-understand member of the reader
   that the writer lacks gets its default value. The 1.3 rules, the default,
   refuse the pair, see the next test. */
CU_Test (ddsc_xtypes_assignability, reader_only_must_understand, .init = xtypes_assignability_init_1_4_beta1, .fini = xtypes_assignability_fini)
{
  static const dds_data_representation_id_t repr[] = { DDS_DATA_REPRESENTATION_XCDR1, DDS_DATA_REPRESENTATION_XCDR2 };
  for (size_t i = 0; i < sizeof (repr) / sizeof (repr[0]); i++)
  {
    dds_qos_t *qos = dds_create_qos ();
    dds_qset_data_representation (qos, 1, &repr[i]);
    dds_qset_type_consistency (qos, DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, true, true, false, false, true);
    do_test (&MutableInner_MustUnderstandY_desc, qos, &MutableInner_ShortY_desc, qos, true, init_MutableInner_short, true, check_MutableInner_mu);
    do_test (&AppendableInner_MustUnderstandY_desc, qos, &AppendableInner_ShortY_desc, qos, true, init_AppendableInner_short, true, check_AppendableInner_mu);
    dds_delete_qos (qos);
  }
}

CU_Test (ddsc_xtypes_assignability, declared_key_matching_controls, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  /* ShortX changes the topic key, in both directions. Explicit non-optional
     MU on y.k counts outside the topic key, where y.k is not a key: the
     reader must know a must-understand member of the writer, and with the
     XTypes 1.3 rules, the default, the writer must have one of the reader.
     With the 1.4 Beta 1 rules, a reader-only one is fine, see the previous
     test. */
  static const struct { const dds_topic_descriptor_t *rd, *wr; } pairs[] = {
    { &MutableInner_Full_desc, &MutableInner_ShortX_desc },
    { &MutableInner_ShortX_desc, &MutableInner_Full_desc },
    { &MutableInner_ShortY_desc, &MutableInner_MustUnderstandY_desc },
    { &MutableInner_MustUnderstandY_desc, &MutableInner_ShortY_desc },
    { &AppendableInner_Full_desc, &AppendableInner_ShortX_desc },
    { &AppendableInner_ShortX_desc, &AppendableInner_Full_desc },
    { &AppendableInner_ShortY_desc, &AppendableInner_MustUnderstandY_desc },
    { &AppendableInner_MustUnderstandY_desc, &AppendableInner_ShortY_desc }
  };
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_type_consistency (qos, DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, true, true, false, false, true);
  for (size_t i = 0; i < sizeof (pairs) / sizeof (pairs[0]); i++)
  {
    dds_entity_t reader = do_test (pairs[i].rd, qos, pairs[i].wr, NULL, false, NULL, false, NULL);
    CU_ASSERT_EQ_FATAL (dds_set_status_mask (reader, DDS_REQUESTED_INCOMPATIBLE_QOS_STATUS), DDS_RETCODE_OK);
    CU_ASSERT_FATAL (reader_wait_for_status (g_participant2, reader, DDS_SECS (5)));
    dds_requested_incompatible_qos_status_t status;
    CU_ASSERT_EQ_FATAL (dds_get_requested_incompatible_qos_status (reader, &status), DDS_RETCODE_OK);
    CU_ASSERT_EQ (status.last_policy_id, DDS_TYPE_CONSISTENCY_ENFORCEMENT_QOS_POLICY_ID);
  }
  dds_delete_qos (qos);
}

/* Union topics with a case struct that has key members. The writer's
   OptB leaves its optional b unset, the reader's Full has b as a key. */
#define UNION_TOPIC_SAMPLES(mod) \
  static void init_##mod##_optb (void *ptr) \
  { \
    *(mod##_OptB *) ptr = (mod##_OptB) { ._d = 1, ._u.e = { .a = 13, .b = NULL, .c = 0x73519bdf } }; \
  } \
  static void init_##mod##_full (void *ptr) \
  { \
    *(mod##_Full *) ptr = (mod##_Full) { ._d = 1, ._u.e = { .a = 13, .b = 23, .c = 0x73519bdf } }; \
  } \
  static void check_##mod##_full (void *writer, void *reader) \
  { \
    const mod##_OptB *wr = writer; \
    const mod##_Full *rd = reader; \
    CU_ASSERT_EQ (rd->_d, wr->_d); \
    CU_ASSERT_EQ (rd->_u.e.a, wr->_u.e.a); \
    CU_ASSERT_EQ (rd->_u.e.b, 0); \
    CU_ASSERT_EQ (rd->_u.e.c, wr->_u.e.c); \
  } \
  static void check_##mod##_optb (void *writer, void *reader) \
  { \
    const mod##_Full *wr = writer; \
    const mod##_OptB *rd = reader; \
    CU_ASSERT_EQ (rd->_d, wr->_d); \
    CU_ASSERT_EQ (rd->_u.e.a, wr->_u.e.a); \
    CU_ASSERT_FATAL (rd->_u.e.b != NULL); \
    CU_ASSERT_EQ (*rd->_u.e.b, wr->_u.e.b); \
    CU_ASSERT_EQ (rd->_u.e.c, wr->_u.e.c); \
  }
UNION_TOPIC_SAMPLES (MutableUnionTopic)
UNION_TOPIC_SAMPLES (AppendableUnionTopic)
#undef UNION_TOPIC_SAMPLES

static void check_key_in_union_topic_case (bool rebuild)
{
  /* An appendable union needs XCDR2 */
  static const dds_data_representation_id_t repr[] = { DDS_DATA_REPRESENTATION_XCDR1, DDS_DATA_REPRESENTATION_XCDR2 };
  for (size_t i = 0; i < sizeof (repr) / sizeof (repr[0]); i++)
  {
    nested_key_delivery (&MutableUnionTopic_OptB_desc, &MutableUnionTopic_Full_desc, init_MutableUnionTopic_optb, init_MutableUnionTopic_full,
      check_MutableUnionTopic_full, check_MutableUnionTopic_optb, rebuild, repr[i]);
    if (repr[i] == DDS_DATA_REPRESENTATION_XCDR2)
      nested_key_delivery (&AppendableUnionTopic_OptB_desc, &AppendableUnionTopic_Full_desc, init_AppendableUnionTopic_optb, init_AppendableUnionTopic_full,
        check_AppendableUnionTopic_full, check_AppendableUnionTopic_optb, rebuild, repr[i]);
  }
}

CU_Test (ddsc_xtypes_assignability, key_in_union_topic_case, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  check_key_in_union_topic_case (false);
}

CU_Test (ddsc_xtypes_assignability, key_in_union_topic_case_from_typeobject, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  check_key_in_union_topic_case (true);
}

/* A keyless struct is entirely key as a key member and ordinary data as an
   ordinary member. Where only its ordinary use differs, the writer's
   instances map one-to-one to the reader's, also for a dispose. */
static const KeylessBothPositions_Full keyless_full[2] = {
  { .k = { .x = 1, .y = 2 }, .v = { .x = 3, .y = 4 }, .guard = 0x73519bdfu },
  { .k = { .x = 1, .y = 5 }, .v = { .x = 6, .y = 7 }, .guard = 0x73519bdfu }
};
static const KeylessBothPositions_ShortV keyless_short[2] = {
  { .k = { .x = 1, .y = 2 }, .v = { .x = 3 }, .guard = 0x73519bdfu },
  { .k = { .x = 1, .y = 5 }, .v = { .x = 6 }, .guard = 0x73519bdfu }
};

static void check_keyless_full (const void *writer, const void *reader)
{
  const KeylessBothPositions_ShortV *wr = writer;
  const KeylessBothPositions_Full *rd = reader;
  CU_ASSERT_EQ (rd->k.x, wr->k.x);
  CU_ASSERT_EQ (rd->k.y, wr->k.y);
  CU_ASSERT_EQ (rd->v.x, wr->v.x);
  CU_ASSERT_EQ (rd->v.y, 0);
  CU_ASSERT_EQ (rd->guard, wr->guard);
}

static void check_keyless_short (const void *writer, const void *reader)
{
  const KeylessBothPositions_Full *wr = writer;
  const KeylessBothPositions_ShortV *rd = reader;
  CU_ASSERT_EQ (rd->k.x, wr->k.x);
  CU_ASSERT_EQ (rd->k.y, wr->k.y);
  CU_ASSERT_EQ (rd->v.x, wr->v.x);
  CU_ASSERT_EQ (rd->guard, wr->guard);
}

static void keyless_take_one (dds_entity_t reader, void *sample, dds_sample_info_t *info)
{
  CU_ASSERT_FATAL (reader_wait_for_status (g_participant2, reader, DDS_SECS (5)));
  void *ptrs[1] = { sample };
  CU_ASSERT_EQ_FATAL (dds_take (reader, ptrs, info, 1, 1), 1);
}

/* WR_SAMPLES are of type WR_DESC, RD_KEYS the same instances as samples of
   type RD_DESC */
static void check_keyless_both_positions (const dds_topic_descriptor_t *rd_desc, const dds_topic_descriptor_t *wr_desc,
    const void *wr_samples[2], const void *rd_keys[2], void (*check) (const void *writer, const void *reader), dds_data_representation_id_t repr)
{
  tprintf ("keyless_struct_both_positions: rd %s wr %s xcdr%d\n", rd_desc->m_typename, wr_desc->m_typename, repr == DDS_DATA_REPRESENTATION_XCDR1 ? 1 : 2);
  char topic_name[100];
  create_unique_topic_name ("ddsc_xtypes_keyless_both_positions", topic_name, sizeof (topic_name));
  const dds_entity_t topic_wr = dds_create_topic (g_participant1, wr_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_wr, 0);
  const dds_entity_t topic_rd = dds_create_topic (g_participant2, rd_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_rd, 0);
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (10));
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  dds_qset_data_representation (qos, 1, &repr);
  dds_qset_type_consistency (qos, DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, true, true, false, false, true);
  const dds_entity_t writer = dds_create_writer (g_participant1, topic_wr, qos, NULL);
  CU_ASSERT_GT_FATAL (writer, 0);
  const dds_entity_t reader = dds_create_reader (g_participant2, topic_rd, qos, NULL);
  CU_ASSERT_GT_FATAL (reader, 0);
  dds_delete_qos (qos);
  sync_reader_writer (g_participant2, reader, g_participant1, writer);
  CU_ASSERT_EQ_FATAL (dds_set_status_mask (reader, DDS_DATA_AVAILABLE_STATUS), DDS_RETCODE_OK);

  void *sample = dds_alloc (rd_desc->m_size);
  dds_sample_info_t info;
  dds_instance_handle_t ih[2];
  for (int i = 0; i < 2; i++)
  {
    CU_ASSERT_EQ_FATAL (dds_write (writer, wr_samples[i]), DDS_RETCODE_OK);
    keyless_take_one (reader, sample, &info);
    CU_ASSERT_FATAL (info.valid_data);
    check (wr_samples[i], sample);
    ih[i] = info.instance_handle;
    CU_ASSERT_EQ (dds_lookup_instance (reader, rd_keys[i]), ih[i]);
  }
  CU_ASSERT_NEQ (ih[0], ih[1]);

  CU_ASSERT_EQ_FATAL (dds_dispose (writer, wr_samples[0]), DDS_RETCODE_OK);
  keyless_take_one (reader, sample, &info);
  CU_ASSERT (!info.valid_data);
  CU_ASSERT_EQ (info.instance_state, DDS_NOT_ALIVE_DISPOSED_INSTANCE_STATE);
  CU_ASSERT_EQ (info.instance_handle, ih[0]);

  dds_sample_free (sample, rd_desc, DDS_FREE_ALL);
  dds_delete (reader);
  dds_delete (writer);
}

CU_Test (ddsc_xtypes_assignability, keyless_struct_both_positions, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  static const dds_data_representation_id_t repr[] = { DDS_DATA_REPRESENTATION_XCDR1, DDS_DATA_REPRESENTATION_XCDR2 };
  const void *full[2] = { &keyless_full[0], &keyless_full[1] };
  const void *short_v[2] = { &keyless_short[0], &keyless_short[1] };
  for (size_t i = 0; i < sizeof (repr) / sizeof (repr[0]); i++)
  {
    check_keyless_both_positions (&KeylessBothPositions_Full_desc, &KeylessBothPositions_ShortV_desc, short_v, full, check_keyless_full, repr[i]);
    check_keyless_both_positions (&KeylessBothPositions_ShortV_desc, &KeylessBothPositions_Full_desc, full, short_v, check_keyless_short, repr[i]);
  }
}

static void init_shared_appendable_plain (void *ptr)
{
  TypeBuilderTypes_t85_plain_writer *wr = ptr;
  *wr = (TypeBuilderTypes_t85_plain_writer) { .ordinary = { 12 }, .key_fields = { 34, 56 } };
}

static void check_shared_appendable_plain (void *writer, void *reader)
{
  const TypeBuilderTypes_t85_plain_writer *wr = writer;
  const TypeBuilderTypes_t85_plain_reader *rd = reader;
  CU_ASSERT_EQ (rd->ordinary.first, wr->ordinary.first);
  CU_ASSERT_EQ (rd->ordinary.added, 0);
  CU_ASSERT_EQ (rd->key_fields.first, wr->key_fields.first);
  CU_ASSERT_EQ (rd->key_fields.added, wr->key_fields.added);
}

CU_Test (ddsc_xtypes_assignability, shared_appendable_in_struct_key, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  do_test (&TypeBuilderTypes_t85_plain_reader_desc, NULL, &TypeBuilderTypes_t85_plain_writer_desc, NULL,
           true, init_shared_appendable_plain, true, check_shared_appendable_plain);
}

static void init_shared_appendable (void *ptr)
{
  TypeBuilderTypes_t85_writer *wr = ptr;
  *wr = (TypeBuilderTypes_t85_writer) { .ordinary = { 12 }, .choice = { ._d = 1, ._u.fields = { 34, 56 } } };
}

static void check_shared_appendable (void *writer, void *reader)
{
  const TypeBuilderTypes_t85_writer *wr = writer;
  const TypeBuilderTypes_t85_reader *rd = reader;
  CU_ASSERT_EQ (rd->ordinary.first, wr->ordinary.first);
  CU_ASSERT_EQ (rd->ordinary.added, 0);
  CU_ASSERT_EQ (rd->choice._d, wr->choice._d);
  CU_ASSERT_EQ (rd->choice._u.fields.first, wr->choice._u.fields.first);
  CU_ASSERT_EQ (rd->choice._u.fields.added, wr->choice._u.fields.added);
}

CU_Test (ddsc_xtypes_assignability, shared_appendable_in_union_key, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  do_test (&TypeBuilderTypes_t85_reader_desc, NULL, &TypeBuilderTypes_t85_writer_desc, NULL,
           true, init_shared_appendable, true, check_shared_appendable);
}

CU_Test (ddsc_xtypes_assignability, require_appendable_union_key_fields)
{
  const TypeBuilderTypes_t85_short_key sample = { .ordinary = { 12, 34 }, .choice = { ._d = 1, ._u.fields = { 56 } } };
  struct dds_cdrstream_desc wr, rd;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&wr, &TypeBuilderTypes_t85_short_key_desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rd, &TypeBuilderTypes_t85_reader_desc), DDS_RETCODE_OK);
  for (unsigned int key_only = 0; key_only <= 1; key_only++)
  {
    dds_ostream_t os;
    dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
    if (key_only)
      CU_ASSERT_FATAL (dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, &dds_cdrstream_default_allocator, (const char *) &sample, &wr));
    else
      CU_ASSERT_FATAL (dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &wr));
    uint32_t size;
    CU_ASSERT_EQ (dds_stream_normalize (os.m_buffer, os.m_index, false, DDSI_RTPS_CDR_ENC_VERSION_2, &rd, key_only != 0, &size), DDS_STREAM_NORMALIZE_ERROR);
    dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  }
  dds_cdrstream_desc_fini (&rd, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&wr, &dds_cdrstream_default_allocator);
}

/* Type consistency enforcement policy test case for force_type_validation */
CU_Test (ddsc_xtypes_assignability, type_consistency_enforcement_force_validation, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  for (uint32_t n = 0; n <= 1; n++)
  {
    bool force_type_validation = (n == 1);
    tprintf ("Running test type_consistency_enforcement_force_validation: force_type_validation = %s\n", force_type_validation ? "true" : "false");
    dds_qos_t *rd_qos = dds_create_qos ();
    dds_qset_type_consistency (rd_qos, DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, true, true, false, false, force_type_validation);
    do_test (&XSpaceNoTypeInfo_t1_desc, rd_qos, &XSpaceNoTypeInfo_t1_desc, NULL, !force_type_validation, 0, false, 0);
    dds_delete_qos (rd_qos);
  }
}


/* Enum extensibility test cases */
static void sample_init_en_wr1_1 (void *ptr)
{
  XSpaceEnum_wr1_1 *sample = (XSpaceEnum_wr1_1 *) ptr;
  sample->f1 = XSpaceEnum_F1;
}
static void sample_init_en_wr2_1 (void *ptr)
{
  XSpaceEnum_wr2_1 *sample = (XSpaceEnum_wr2_1 *) ptr;
  sample->f1 = XSpaceEnum_A1;
}
static void sample_init_en_wr2_3 (void *ptr)
{
  XSpaceEnumPlus_wr2_3 *sample = (XSpaceEnumPlus_wr2_3 *) ptr;
  sample->f1 = XSpaceEnumPlus_A1;
}
static void sample_init_en_wr2_4 (void *ptr)
{
  XSpaceEnumMin_wr2_4 *sample = (XSpaceEnumMin_wr2_4 *) ptr;
  sample->f1 = XSpaceEnumMin_A1;
}

#define D(n) XSpaceEnum_ ## n ## _desc
#define DP(n) XSpaceEnumPlus_ ## n ## _desc
#define DM(n) XSpaceEnumMin_ ## n ## _desc
#define DL(n) XSpaceEnumLabel_ ## n ## _desc
#define DV(n) XSpaceEnumValue_ ## n ## _desc
#define I(n) sample_init_ ## n
CU_TheoryDataPoints (ddsc_xtypes_assignability, enum_extensibility) = {
  CU_DataPoints (const dds_topic_descriptor_t *,  &D(rd1),     &D(rd1),   &D(rd1),    &D(rd1),    &D(rd1),    &D(rd2),     &D(rd2),   &D(rd2),     &D(rd2),     &D(rd2),     &D(rd2)     ),
  CU_DataPoints (const dds_topic_descriptor_t *,  &D(wr1_1),   &D(wr1_2), &DP(wr1_3), &DM(wr1_4), &DL(wr1_5), &D(wr2_1),   &D(wr2_2), &DP(wr2_3),  &DM(wr2_4),  &DL(wr2_5),  &DV(wr2_6)  ),
  CU_DataPoints (bool,                            true,        false,     false,      false,      false,      true,        false,     true,        true,        false,       false       ),
  CU_DataPoints (sample_init,                     I(en_wr1_1), 0,         0,          0,          0,          I(en_wr2_1), 0,         I(en_wr2_3), I(en_wr2_4), 0,           0           ),
  CU_DataPoints (bool,                            true,        false,     false,      false,      false,      true,        false,     true,        true,        false,       false       )
};

CU_Theory ((const dds_topic_descriptor_t *rd_desc, const dds_topic_descriptor_t *wr_desc, bool assignable, sample_init fn_init, bool read_sample),
    ddsc_xtypes_assignability, enum_extensibility, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  tprintf ("Running test xtypes_enum: %s %s\n", wr_desc->m_typename, rd_desc->m_typename);
  do_test (rd_desc, NULL, wr_desc, NULL, assignable, fn_init, read_sample, 0);
}

/* A literal with the same name must have the same value, also in an
   appendable enum (XTypes 1.3 Table 18) */
CU_Test (ddsc_xtypes_assignability, enum_value_changed, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  do_test (&DV(rd2_6), NULL, &D(wr2_1), NULL, false, 0, false, 0);
}

#undef D
#undef DP
#undef DM
#undef DL
#undef DV
#undef I

/* Enum width test cases: the bit bound selects the serialized width. All
   the struct types have the same C layout, so XSpaceEnumWidth32_s serves for
   writing and reading each of them. */
#define DW(w) XSpaceEnumWidth ## w ## _s_desc
CU_TheoryDataPoints (ddsc_xtypes_assignability, enum_width) = {
  CU_DataPoints (const dds_topic_descriptor_t *, &DW(8),  &DW(8),  &DW(16), &DW(32), &DW(8),  &DW(32), &XSpaceEnumWidth8_s_alt_desc),
  CU_DataPoints (const dds_topic_descriptor_t *, &DW(32), &DW(16), &DW(32), &DW(8),  &DW(7),  &DW(32), &DW(8)),
  CU_DataPoints (bool,                          false,    false,   false,   false,   true,    true,    true)
};

CU_Theory ((const dds_topic_descriptor_t *rd_desc, const dds_topic_descriptor_t *wr_desc, bool assignable),
    ddsc_xtypes_assignability, enum_width, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  tprintf ("Running test xtypes_enum_width: %s %s\n", wr_desc->m_typename, rd_desc->m_typename);
  char topic_name[100];
  create_unique_topic_name ("ddsc_xtypes_assignability", topic_name, sizeof (topic_name));
  dds_entity_t topic_wr = dds_create_topic (g_participant1, wr_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_wr, 0);
  dds_entity_t topic_rd = dds_create_topic (g_participant2, rd_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_rd, 0);
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (10));
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2 });
  dds_entity_t writer = dds_create_writer (g_participant1, topic_wr, qos, NULL);
  CU_ASSERT_GT_FATAL (writer, 0);
  dds_entity_t reader = dds_create_reader (g_participant2, topic_rd, qos, NULL);
  CU_ASSERT_GT_FATAL (reader, 0);
  dds_delete_qos (qos);
  if (!assignable)
  {
    no_sync_reader_writer (g_participant2, reader, g_participant1, writer, DDS_MSECS (200));
    return;
  }

  /* Two writer instances that differ only in the second key field must be
     two reader instances with the values the writer sent. */
  sync_reader_writer (g_participant2, reader, g_participant1, writer);
  dds_return_t ret = dds_set_status_mask (reader, DDS_DATA_AVAILABLE_STATUS);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  for (uint8_t y = 5; y <= 6; y++)
  {
    ret = dds_write (writer, &(XSpaceEnumWidth32_s) { .k = XSpaceEnumWidth32_W1, .y = y });
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  }
  XSpaceEnumWidth32_s samples[2];
  void *ptrs[2] = { &samples[0], &samples[1] };
  dds_sample_info_t infos[2];
  int32_t n = 0;
  dds_time_t tend = dds_time () + DDS_SECS (5);
  while (n < 2 && dds_time () < tend)
  {
    reader_wait_for_status (g_participant2, reader, DDS_MSECS (100));
    ret = dds_take (reader, ptrs + n, infos + n, 2 - (size_t) n, 2 - (uint32_t) n);
    CU_ASSERT_GEQ_FATAL (ret, 0);
    n += ret;
  }
  CU_ASSERT_EQ_FATAL (n, 2);
  CU_ASSERT_NEQ (infos[0].instance_handle, infos[1].instance_handle);
  for (int32_t i = 0; i < n; i++)
  {
    CU_ASSERT_FATAL (infos[i].valid_data);
    CU_ASSERT_EQ (samples[i].k, XSpaceEnumWidth32_W1);
  }
  CU_ASSERT ((samples[0].y == 5 && samples[1].y == 6) || (samples[0].y == 6 && samples[1].y == 5));
}
#undef DW

/* Bitmask extensibility test cases */
#define DB(n) XSpaceBitmask_ ## n ## _desc
CU_TheoryDataPoints (ddsc_xtypes_assignability, bitmask_extensibility) = {
  CU_DataPoints (const dds_topic_descriptor_t *, &DB(rd_f),     &DB(rd_f),          &DB(rd_f),         &DB(rd_f),        &DB(rd_f),        &DB(rd_a),     &DB(rd_a),          &DB(rd_a),         &DB(rd_a),        &DB(rd_a)        ),
  CU_DataPoints (const dds_topic_descriptor_t *, &DB(wr_f),     &DB(wr_f_plus),     &DB(wr_f_min),     &DB(wr_a_plus),   &DB(wr_f_wide),   &DB(wr_a),     &DB(wr_a_plus),     &DB(wr_a_min),     &DB(wr_f_plus),   &DB(wr_a_wide)   ),
  CU_DataPoints (bool,                          true,          true,              true,             true,             false,            true,          true,              true,             true,             false            )
};

CU_Theory ((const dds_topic_descriptor_t *rd_desc, const dds_topic_descriptor_t *wr_desc, bool assignable),
    ddsc_xtypes_assignability, bitmask_extensibility, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  tprintf ("Running test xtypes_bitmask: %s %s\n", wr_desc->m_typename, rd_desc->m_typename);
  do_test (rd_desc, NULL, wr_desc, NULL, assignable, 0, false, 0);
}

#undef DB

static void sample_init_bm_wr_a_plus (void *ptr)
{
  XSpaceBitmask_wr_a_plus *sample = ptr;
  sample->f1 = XSpaceBitmask_BMAP0 | XSpaceBitmask_BMAP2;
}

static void sample_check_bm_rd_a (void *wrptr, void *rdptr)
{
  (void) wrptr;
  const XSpaceBitmask_rd_a *sample = rdptr;
  CU_ASSERT_EQ (sample->f1, XSpaceBitmask_BMA0);
}

CU_Test (ddsc_xtypes_assignability, bitmask_unknown_flag_construction, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  /* XTypes 1.3 Table 18: a reader keeps the bits that both bitmasks name,
     a flag that it does not know does not cost it the sample */
  do_test (&XSpaceBitmask_rd_a_desc, NULL, &XSpaceBitmask_wr_a_plus_desc, NULL, true, sample_init_bm_wr_a_plus, true, sample_check_bm_rd_a);

  /* A reader that wants no projection at all disallows type coercion */
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_type_consistency (qos, DDS_TYPE_CONSISTENCY_DISALLOW_TYPE_COERCION, false, false, false, false, false);
  do_test (&XSpaceBitmask_rd_a_desc, qos, &XSpaceBitmask_wr_a_plus_desc, NULL, false, 0, false, 0);
  dds_delete_qos (qos);
}

static void take_one_bm_flat (dds_entity_t reader, uint8_t f, uint32_t g)
{
  /* The writer is local, so everything that will arrive has arrived once
     dds_write returns */
  XSpaceBmFlatP_S samples[2];
  void *ptrs[2] = { &samples[0], &samples[1] };
  dds_sample_info_t infos[2];
  const int32_t n = dds_take (reader, ptrs, infos, 2, 2);
  CU_ASSERT_EQ_FATAL (n, 1);
  CU_ASSERT_FATAL (infos[0].valid_data);
  CU_ASSERT_EQ (samples[0].f, f);
  CU_ASSERT_EQ (samples[0].g, g);
}

CU_Test (ddsc_xtypes_assignability, bitmask_write_unnamed_bit_flat, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  /* A writer refuses a bitmask value with a bit that the bitmask does not
     name. That must hold for a flat type as well, whose samples could be
     copied as they are, so that no reader sees the value: not a reader of
     the same type, which gets the sample without conversion, and not one of
     an identical type, which gets it after conversion. */
  static const dds_data_representation_id_t reps[] = { DDS_DATA_REPRESENTATION_XCDR1, DDS_DATA_REPRESENTATION_XCDR2 };
  for (size_t i = 0; i < sizeof (reps) / sizeof (reps[0]); i++)
  {
    tprintf ("data representation %d\n", (int) reps[i]);
    char topic_name[100];
    create_unique_topic_name ("ddsc_xtypes_assignability", topic_name, sizeof (topic_name));
    dds_entity_t topic_p = dds_create_topic (g_participant1, &XSpaceBmFlatP_S_desc, topic_name, NULL, NULL);
    CU_ASSERT_GT_FATAL (topic_p, 0);
    dds_entity_t topic_q = dds_create_topic (g_participant1, &XSpaceBmFlatQ_S_desc, topic_name, NULL, NULL);
    CU_ASSERT_GT_FATAL (topic_q, 0);

    dds_qos_t *qos = dds_create_qos ();
    dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (10));
    dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
    dds_qset_data_representation (qos, 2, reps);
    dds_entity_t reader_p = dds_create_reader (g_participant1, topic_p, qos, NULL);
    CU_ASSERT_GT_FATAL (reader_p, 0);
    dds_entity_t reader_q = dds_create_reader (g_participant1, topic_q, qos, NULL);
    CU_ASSERT_GT_FATAL (reader_q, 0);
    dds_qset_data_representation (qos, 1, &reps[i]);
    dds_entity_t writer = dds_create_writer (g_participant1, topic_p, qos, NULL);
    CU_ASSERT_GT_FATAL (writer, 0);
    dds_delete_qos (qos);
    sync_reader_writer (g_participant1, reader_p, g_participant1, writer);
    sync_reader_writer (g_participant1, reader_q, g_participant1, writer);

    dds_return_t ret = dds_write (writer, &(XSpaceBmFlatP_S) { .f = XSpaceBmFlatP_F0 | 4, .g = 7 });
    CU_ASSERT_NEQ (ret, DDS_RETCODE_OK);
    ret = dds_write (writer, &(XSpaceBmFlatP_S) { .f = XSpaceBmFlatP_F0, .g = 8 });
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    take_one_bm_flat (reader_p, XSpaceBmFlatP_F0, 8);
    take_one_bm_flat (reader_q, XSpaceBmFlatQ_F0, 8);

    dds_delete (writer);
    dds_delete (reader_q);
    dds_delete (reader_p);
    dds_delete (topic_q);
    dds_delete (topic_p);
  }
}

/* Union discriminator enum defaulting test cases */
static void sample_init_enum_union_extra_explicit_long (void *ptr)
{
  XSpaceEnumUnionWr_extra_explicit_long *sample = (XSpaceEnumUnionWr_extra_explicit_long *) ptr;
  sample->_d = XSpaceEnumUnionWr_C;
  sample->_u.c = 42;
}

static void sample_check_enum_union_extra_explicit_long (void *wrptr, void *rdptr)
{
  XSpaceEnumUnionWr_extra_explicit_long *wr_sample = (XSpaceEnumUnionWr_extra_explicit_long *) wrptr;
  XSpaceEnumUnionRd_explicit_default_string *rd_sample = (XSpaceEnumUnionRd_explicit_default_string *) rdptr;
  CU_ASSERT_EQ_FATAL (wr_sample->_d, XSpaceEnumUnionWr_C);
  CU_ASSERT_EQ_FATAL (rd_sample->_d, XSpaceEnumUnionRd_A);
  CU_ASSERT_EQ_FATAL (rd_sample->_u.a, wr_sample->_u.c);
}

static void sample_init_enum_union_extra_default_long (void *ptr)
{
  XSpaceEnumUnionWr_extra_default_long *sample = (XSpaceEnumUnionWr_extra_default_long *) ptr;
  sample->_d = XSpaceEnumUnionWr_C;
  sample->_u.x = 73;
}

static void sample_check_enum_union_extra_default_long (void *wrptr, void *rdptr)
{
  XSpaceEnumUnionWr_extra_default_long *wr_sample = (XSpaceEnumUnionWr_extra_default_long *) wrptr;
  XSpaceEnumUnionRd_explicit_long *rd_sample = (XSpaceEnumUnionRd_explicit_long *) rdptr;
  CU_ASSERT_EQ_FATAL (wr_sample->_d, XSpaceEnumUnionWr_C);
  CU_ASSERT_EQ_FATAL (rd_sample->_d, XSpaceEnumUnionRd_A);
  CU_ASSERT_EQ_FATAL (rd_sample->_u.a, wr_sample->_u.x);
}

static void sample_init_bitmask_uint8_default_long (void *ptr)
{
  XSpaceEnumUnionWr_uint8_default_long *sample = (XSpaceEnumUnionWr_uint8_default_long *) ptr;
  sample->_d = 4;
  sample->_u.x = 91;
}

static void sample_check_bitmask_uint8_default_long (void *wrptr, void *rdptr)
{
  XSpaceEnumUnionWr_uint8_default_long *wr_sample = (XSpaceEnumUnionWr_uint8_default_long *) wrptr;
  XSpaceEnumUnionRd_bitmask_uint_default_long *rd_sample = (XSpaceEnumUnionRd_bitmask_uint_default_long *) rdptr;
  CU_ASSERT_EQ_FATAL (wr_sample->_d, 4);
  CU_ASSERT_EQ_FATAL (rd_sample->_d, 0);
  CU_ASSERT_EQ_FATAL (rd_sample->_u.z, wr_sample->_u.x);
}

/* The writer has no case for C, the reader replaces it by A, whose case
   gets its default value */
static void sample_init_enum_union_extra_implicit_none (void *ptr)
{
  XSpaceEnumUnionWr_extra_implicit_none *sample = (XSpaceEnumUnionWr_extra_implicit_none *) ptr;
  sample->_d = XSpaceEnumUnionWr_C;
}

static void sample_check_enum_union_extra_implicit_none (void *wrptr, void *rdptr)
{
  XSpaceEnumUnionWr_extra_implicit_none *wr_sample = (XSpaceEnumUnionWr_extra_implicit_none *) wrptr;
  XSpaceEnumUnionRd_explicit_long *rd_sample = (XSpaceEnumUnionRd_explicit_long *) rdptr;
  CU_ASSERT_EQ_FATAL (wr_sample->_d, XSpaceEnumUnionWr_C);
  CU_ASSERT_EQ_FATAL (rd_sample->_d, XSpaceEnumUnionRd_A);
  CU_ASSERT_EQ_FATAL (rd_sample->_u.a, 0);
}

/* The writer has no case for bit B2, the reader replaces the value by 0,
   whose case gets its default value. The writer's type is a bitmask or a
   uint8 with the same layout. */
static void sample_init_bitmask_implicit_none (void *ptr)
{
  XSpaceEnumUnionWr_bitmask_implicit_none *sample = (XSpaceEnumUnionWr_bitmask_implicit_none *) ptr;
  sample->_d = XSpaceEnumUnionWr_B2;
}

static void sample_check_bitmask_implicit_none (void *wrptr, void *rdptr)
{
  XSpaceEnumUnionWr_bitmask_implicit_none *wr_sample = (XSpaceEnumUnionWr_bitmask_implicit_none *) wrptr;
  XSpaceEnumUnionRd_bitmask_uint_default_long *rd_sample = (XSpaceEnumUnionRd_bitmask_uint_default_long *) rdptr;
  CU_ASSERT_EQ_FATAL (wr_sample->_d, XSpaceEnumUnionWr_B2);
  CU_ASSERT_EQ_FATAL (rd_sample->_d, 0);
  CU_ASSERT_EQ_FATAL (rd_sample->_u.z, 0);
}

static void sample_init_uint8_implicit_none (void *ptr)
{
  XSpaceEnumUnionWr_uint8_implicit_none *sample = (XSpaceEnumUnionWr_uint8_implicit_none *) ptr;
  sample->_d = 4;
}

static void sample_check_uint8_implicit_none (void *wrptr, void *rdptr)
{
  XSpaceEnumUnionWr_uint8_implicit_none *wr_sample = (XSpaceEnumUnionWr_uint8_implicit_none *) wrptr;
  XSpaceEnumUnionRd_bitmask_uint_default_long *rd_sample = (XSpaceEnumUnionRd_bitmask_uint_default_long *) rdptr;
  CU_ASSERT_EQ_FATAL (wr_sample->_d, 4);
  CU_ASSERT_EQ_FATAL (rd_sample->_d, 0);
  CU_ASSERT_EQ_FATAL (rd_sample->_u.z, 0);
}

CU_Test (ddsc_xtypes_assignability, enum_union_discriminator_try_construct_default, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  do_test (&XSpaceEnumUnionRd_explicit_default_string_desc, NULL, &XSpaceEnumUnionWr_extra_explicit_long_desc, NULL, true, sample_init_enum_union_extra_explicit_long, true, sample_check_enum_union_extra_explicit_long);
  do_test (&XSpaceEnumUnionRd_explicit_long_desc, NULL, &XSpaceEnumUnionWr_extra_default_long_desc, NULL, true, sample_init_enum_union_extra_default_long, true, sample_check_enum_union_extra_default_long);
  do_test (&XSpaceEnumUnionRd_explicit_default_string_desc, NULL, &XSpaceEnumUnionWr_extra_explicit_string_desc, NULL, false, 0, false, 0);
  do_test (&XSpaceEnumUnionRd_explicit_long_desc, NULL, &XSpaceEnumUnionWr_extra_default_string_desc, NULL, false, 0, false, 0);
  do_test (&XSpaceEnumUnionRd_explicit_long_desc, NULL, &XSpaceEnumUnionWr_extra_implicit_none_desc, NULL, true, sample_init_enum_union_extra_implicit_none, true, sample_check_enum_union_extra_implicit_none);
}

CU_Test (ddsc_xtypes_assignability, bitmask_uint_union_discriminator_try_construct_default, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  do_test (&XSpaceEnumUnionRd_bitmask_uint_default_long_desc, NULL, &XSpaceEnumUnionWr_uint8_default_long_desc, NULL, true, sample_init_bitmask_uint8_default_long, true, sample_check_bitmask_uint8_default_long);
  do_test (&XSpaceEnumUnionRd_bitmask_uint_default_long_desc, NULL, &XSpaceEnumUnionWr_uint8_default_string_desc, NULL, false, 0, false, 0);
  do_test (&XSpaceEnumUnionRd_bitmask_uint_default_long_desc, NULL, &XSpaceEnumUnionWr_bitmask_implicit_none_desc, NULL, true, sample_init_bitmask_implicit_none, true, sample_check_bitmask_implicit_none);
  do_test (&XSpaceEnumUnionRd_bitmask_uint_default_long_desc, NULL, &XSpaceEnumUnionWr_uint8_implicit_none_desc, NULL, true, sample_init_uint8_implicit_none, true, sample_check_uint8_implicit_none);
}

/* A reader whose discriminator discards the values it cannot hold drops
   the samples with writer label C, so the type of c does not matter: the
   reader's default member s, which C would otherwise select, cannot hold
   it. The sample with label A that follows it arrives. */
CU_Test (ddsc_xtypes_assignability, enum_union_discriminator_discard_skips_labels, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  char topic_name[100];
  create_unique_topic_name ("ddsc_xtypes_assignability", topic_name, sizeof (topic_name));
  dds_entity_t topic_wr = dds_create_topic (g_participant1, &XSpaceEnumUnionWr_extra_explicit_long_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_wr, 0);
  dds_entity_t topic_rd = dds_create_topic (g_participant2, &XSpaceEnumUnionRd_discard_default_string_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_rd, 0);
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (10));
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2 });
  dds_entity_t writer = dds_create_writer (g_participant1, topic_wr, qos, NULL);
  CU_ASSERT_GT_FATAL (writer, 0);
  dds_entity_t reader = dds_create_reader (g_participant2, topic_rd, qos, NULL);
  CU_ASSERT_GT_FATAL (reader, 0);
  dds_delete_qos (qos);
  sync_reader_writer (g_participant2, reader, g_participant1, writer);
  dds_return_t ret = dds_set_status_mask (reader, DDS_DATA_AVAILABLE_STATUS);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  ret = dds_write (writer, &(XSpaceEnumUnionWr_extra_explicit_long) { ._d = XSpaceEnumUnionWr_C, ._u.c = 42 });
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_write (writer, &(XSpaceEnumUnionWr_extra_explicit_long) { ._d = XSpaceEnumUnionWr_A, ._u.a = 17 });
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  /* Delivery is in order, so the first sample was dropped if only the
     second one is there */
  CU_ASSERT_FATAL (reader_wait_for_status (g_participant2, reader, DDS_SECS (5)));
  XSpaceEnumUnionRd_discard_default_string samples[2];
  memset (samples, 0, sizeof (samples));
  void *ptrs[2] = { &samples[0], &samples[1] };
  dds_sample_info_t infos[2];
  const int32_t n = dds_take (reader, ptrs, infos, 2, 2);
  CU_ASSERT_EQ_FATAL (n, 1);
  CU_ASSERT_FATAL (infos[0].valid_data);
  CU_ASSERT_EQ (samples[0]._d, XSpaceEnumUnionRd_A);
  CU_ASSERT_EQ (samples[0]._u.a, 17);
  dds_sample_free (&samples[0], &XSpaceEnumUnionRd_discard_default_string_desc, DDS_FREE_CONTENTS);
}

/* A union with a uint32 discriminator and a label of 2^31 or more, which
   the type object holds as a negative int32. The reader in the other
   domain validates the writer's type object, and takes the sample. */
static void sample_init_union_uint32_high_label (void *ptr)
{
  XSpaceUnionLabels_UHigh *sample = ptr;
  sample->_d = UINT32_C (0x80000000);
  sample->_u.b = 77;
}

static void sample_check_union_uint32_high_label (void *wrptr, void *rdptr)
{
  (void) wrptr;
  const XSpaceUnionLabels_UHigh *rd = rdptr;
  CU_ASSERT_EQ_FATAL (rd->_d, UINT32_C (0x80000000));
  CU_ASSERT_EQ (rd->_u.b, 77);
}

CU_Test (ddsc_xtypes_assignability, union_uint32_high_label, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  do_test (&XSpaceUnionLabels_UHigh_desc, NULL, &XSpaceUnionLabels_UHigh_desc, NULL, true, sample_init_union_uint32_high_label, true, sample_check_union_uint32_high_label);
}

static void count_historical_conversion_warnings (void *arg, const dds_log_data_t *msg)
{
  if ((msg->priority & DDS_LC_WARNING) && strstr (msg->message, "failed in topic type conversion"))
    ddsrt_atomic_inc32 (arg);
}

CU_Test (ddsc_xtypes_assignability, historical_discard)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  char name[100];
  create_unique_topic_name ("historical_discard", name, sizeof (name));
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (1));
  dds_qset_durability (qos, DDS_DURABILITY_TRANSIENT_LOCAL);
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  dds_qset_durability_service (qos, 0, DDS_HISTORY_KEEP_ALL, 0, DDS_LENGTH_UNLIMITED, DDS_LENGTH_UNLIMITED, DDS_LENGTH_UNLIMITED);
  dds_qset_type_consistency (qos, DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, true, true, false, false, true);
  dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2 });
  const dds_entity_t wtopic = dds_create_topic (pp, &CdrStreamTryconstruct_mutable_wide_desc, name, qos, NULL);
  const dds_entity_t rtopic = dds_create_topic (pp, &CdrStreamTryconstruct_mutable_narrow_desc, name, qos, NULL);
  CU_ASSERT_GT_FATAL (wtopic, 0);
  CU_ASSERT_GT_FATAL (rtopic, 0);
  const dds_entity_t wr = dds_create_writer (pp, wtopic, qos, NULL);
  CU_ASSERT_GT_FATAL (wr, 0);
  char oversized[9] = "oversize", fitting[9] = "fits";
  CU_ASSERT_EQ_FATAL (dds_write (wr, &(CdrStreamTryconstruct_mutable_wide){ .text = &oversized, .guard = 1 }), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_write (wr, &(CdrStreamTryconstruct_mutable_wide){ .text = &fitting, .guard = 2 }), DDS_RETCODE_OK);

  /* Creating a local reliable reader replays the writer's retained samples. */
  ddsrt_atomic_uint32_t warnings = DDSRT_ATOMIC_UINT32_INIT (0);
  dds_set_log_sink (count_historical_conversion_warnings, &warnings);
  const dds_entity_t rd = dds_create_reader (pp, rtopic, qos, NULL);
  dds_set_log_sink (NULL, NULL);
  dds_delete_qos (qos);
  CU_ASSERT_GT_FATAL (rd, 0);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&warnings), 0);
  void *samples[2] = { NULL, NULL };
  dds_sample_info_t si[2];
  CU_ASSERT_EQ_FATAL (dds_take (rd, samples, si, 2, 2), 1);
  const CdrStreamTryconstruct_mutable_narrow *sample = samples[0];
  CU_ASSERT_FATAL (si[0].valid_data && sample->text);
  CU_ASSERT_STREQ (*sample->text, fitting);
  CU_ASSERT_EQ (sample->guard, 2);
  CU_ASSERT_EQ (dds_return_loan (rd, samples, 1), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_delete (pp), DDS_RETCODE_OK);
}

/* The writer type has no case for discriminator value 3 in the appendable
   union key, so it sends only the discriminator, in sample data as well as
   in the serialized key of a dispose or unregister. The reader selects a case
   for 3 and constructs it with its default value. All messages must map to
   the instance of that reader value. */
static void take_one (dds_entity_t reader, CdrStreamUnionCase_RdKey *sample, dds_sample_info_t *info)
{
  CU_ASSERT_FATAL (reader_wait_for_status (g_participant2, reader, DDS_SECS (5)));
  void *ptrs[1] = { sample };
  CU_ASSERT_EQ_FATAL (dds_take (reader, ptrs, info, 1, 1), 1);
}

static void check_union_omitted_case_instance (const dds_topic_descriptor_t *rd_desc)
{
  char topic_name[100];
  create_unique_topic_name ("ddsc_xtypes_union_omitted_case", topic_name, sizeof (topic_name));
  const dds_entity_t topic_wr = dds_create_topic (g_participant1, &CdrStreamUnionCase_WrKey_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_wr, 0);
  const dds_entity_t topic_rd = dds_create_topic (g_participant2, rd_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_rd, 0);
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (10));
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2 });
  dds_qset_writer_data_lifecycle (qos, false);
  const dds_entity_t writer = dds_create_writer (g_participant1, topic_wr, qos, NULL);
  CU_ASSERT_GT_FATAL (writer, 0);
  const dds_entity_t reader = dds_create_reader (g_participant2, topic_rd, qos, NULL);
  CU_ASSERT_GT_FATAL (reader, 0);
  dds_delete_qos (qos);
  sync_reader_writer (g_participant2, reader, g_participant1, writer);
  CU_ASSERT_EQ_FATAL (dds_set_status_mask (reader, DDS_DATA_AVAILABLE_STATUS), DDS_RETCODE_OK);

  /* RdKey and RdDefKey have the same layout */
  const CdrStreamUnionCase_WrKey wr_sample = { .k = { ._d = 3 }, .guard = 0x11223344 };
  const CdrStreamUnionCase_RdKey rd_expected = { .k = { ._d = 3, ._u.b = 0 }, .guard = 0x11223344 };
  CdrStreamUnionCase_RdKey sample;
  dds_sample_info_t info;

  CU_ASSERT_EQ_FATAL (dds_write (writer, &wr_sample), DDS_RETCODE_OK);
  memset (&sample, 0, sizeof (sample));
  take_one (reader, &sample, &info);
  CU_ASSERT_FATAL (info.valid_data);
  CU_ASSERT_EQ (sample.k._d, 3);
  CU_ASSERT_EQ (sample.k._u.b, 0);
  CU_ASSERT_EQ (sample.guard, 0x11223344);
  const dds_instance_handle_t rd_ih = info.instance_handle;
  CU_ASSERT_EQ (dds_lookup_instance (reader, &rd_expected), rd_ih);

  CU_ASSERT_EQ_FATAL (dds_dispose (writer, &wr_sample), DDS_RETCODE_OK);
  take_one (reader, &sample, &info);
  CU_ASSERT (!info.valid_data);
  CU_ASSERT_EQ (info.instance_state, DDS_NOT_ALIVE_DISPOSED_INSTANCE_STATE);
  CU_ASSERT_EQ (info.instance_handle, rd_ih);

  CU_ASSERT_EQ_FATAL (dds_write (writer, &wr_sample), DDS_RETCODE_OK);
  take_one (reader, &sample, &info);
  CU_ASSERT_FATAL (info.valid_data);
  CU_ASSERT_EQ (info.instance_state, DDS_ALIVE_INSTANCE_STATE);
  CU_ASSERT_EQ (info.instance_handle, rd_ih);

  CU_ASSERT_EQ_FATAL (dds_unregister_instance (writer, &wr_sample), DDS_RETCODE_OK);
  take_one (reader, &sample, &info);
  CU_ASSERT (!info.valid_data);
  CU_ASSERT_EQ (info.instance_state, DDS_NOT_ALIVE_NO_WRITERS_INSTANCE_STATE);
  CU_ASSERT_EQ (info.instance_handle, rd_ih);

  dds_delete (reader);
  dds_delete (writer);
}

CU_Test (ddsc_xtypes_assignability, appendable_union_omitted_case_instance, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  check_union_omitted_case_instance (&CdrStreamUnionCase_RdKey_desc);
  check_union_omitted_case_instance (&CdrStreamUnionCase_RdDefKey_desc);
}

/* The union examples of XTypes 1.4 Beta 1. All types here have the same
   layout in C, a discriminator followed by a union of an int32_t x and an
   int64_t y (or the renamed versions of y). */
static int32_t union_labels_disc;

static void sample_init_union_labels (void *ptr)
{
  XSpaceUnionLabels_F_U11 *sample = ptr;
  sample->_d = union_labels_disc;
  if (union_labels_disc == 1)
    sample->_u.x = -17;
  else
    sample->_u.y = INT64_C (1234567890123);
}

static void sample_check_union_labels (void *wrptr, void *rdptr)
{
  const XSpaceUnionLabels_F_U11 *wr = wrptr, *rd = rdptr;
  CU_ASSERT_EQ_FATAL (rd->_d, wr->_d);
  if (wr->_d == 1)
    CU_ASSERT_EQ (rd->_u.x, wr->_u.x);
  else
    CU_ASSERT_EQ (rd->_u.y, wr->_u.y);
}

static void union_labels_test (const dds_topic_descriptor_t *rd_desc, const dds_qos_t *rd_qos, const dds_topic_descriptor_t *wr_desc, bool assignable)
{
  tprintf ("reader %s, writer %s: %s\n", rd_desc->m_typename, wr_desc->m_typename, assignable ? "match" : "no match");
  if (!assignable)
  {
    dds_delete (do_test (rd_desc, rd_qos, wr_desc, NULL, false, 0, false, 0));
    return;
  }
  for (union_labels_disc = 1; union_labels_disc <= 2; union_labels_disc++)
    dds_delete (do_test (rd_desc, rd_qos, wr_desc, NULL, true, sample_init_union_labels, true, sample_check_union_labels));
}

#define D(n) (&XSpaceUnionLabels_ ## n ## _desc)
/* Example 7.2.5.5.9.1, with the XTypes 1.4 Beta 1 rules: reordering the
   cases of a final or appendable union with automatic member ids keeps it
   assignable, for a mutable union it takes hashed ids. */
CU_Test (ddsc_xtypes_assignability, union_case_reorder, .init = xtypes_assignability_init_1_4_beta1, .fini = xtypes_assignability_fini)
{
  static const struct {
    const dds_topic_descriptor_t *u11, *u12;
    bool assignable;
  } tests[] = {
    { D(F_U11), D(F_U12), true },
    { D(A_U11), D(A_U12), true },
    { D(M_U11), D(M_U12), false },
    { D(H_U11), D(H_U12), true }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    union_labels_test (tests[i].u11, NULL, tests[i].u12, tests[i].assignable);
    union_labels_test (tests[i].u12, NULL, tests[i].u11, tests[i].assignable);
  }
}

/* The same with the XTypes 1.3 rules, the default: members with the same
   name need the same id for every extensibility, so only hashed ids allow
   reordering the cases. */
CU_Test (ddsc_xtypes_assignability, union_case_reorder_1_3, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  static const struct {
    const dds_topic_descriptor_t *u11, *u12;
    bool assignable;
  } tests[] = {
    { D(F_U11), D(F_U12), false },
    { D(A_U11), D(A_U12), false },
    { D(M_U11), D(M_U12), false },
    { D(H_U11), D(H_U12), true }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    union_labels_test (tests[i].u11, NULL, tests[i].u12, tests[i].assignable);
    union_labels_test (tests[i].u12, NULL, tests[i].u11, tests[i].assignable);
  }
}

/* Example 7.2.5.5.9.2, with the XTypes 1.4 Beta 1 rules: label 2 selects
   members with different names and ids, or different ids. Only a renamed
   member that keeps its id is acceptable, and then only if member names are
   ignored. */
CU_Test (ddsc_xtypes_assignability, union_case_redefinition, .init = xtypes_assignability_init_1_4_beta1, .fini = xtypes_assignability_fini)
{
  dds_qos_t *ignore_names = dds_create_qos ();
  dds_qset_type_consistency (ignore_names, DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, false, false, true, false, false);
  union_labels_test (D(U11), NULL, D(U12), false);
  union_labels_test (D(U12), NULL, D(U11), false);
  union_labels_test (D(U11), ignore_names, D(U12), false);
  union_labels_test (D(U11), NULL, D(U12y), false);
  union_labels_test (D(U11), ignore_names, D(U12y), false);
  union_labels_test (D(U11), NULL, D(U13), false);
  union_labels_test (D(U13), NULL, D(U11), false);
  union_labels_test (D(U11), ignore_names, D(U13), true);
  union_labels_test (D(U13), ignore_names, D(U11), true);
  dds_delete_qos (ignore_names);
}

/* The same with the XTypes 1.3 rules, the default: only members with the
   same name and different ids, or the other way around, are refused, and
   not if member names are ignored. What the writer writes as weight, the
   reader reads as y. */
CU_Test (ddsc_xtypes_assignability, union_case_redefinition_1_3, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  dds_qos_t *ignore_names = dds_create_qos ();
  dds_qset_type_consistency (ignore_names, DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, false, false, true, false, false);
  union_labels_test (D(U11), NULL, D(U12), true);
  union_labels_test (D(U12), NULL, D(U11), true);
  union_labels_test (D(U11), ignore_names, D(U12), true);
  union_labels_test (D(U11), NULL, D(U12y), false);
  union_labels_test (D(U11), ignore_names, D(U12y), true);
  union_labels_test (D(U11), NULL, D(U13), false);
  union_labels_test (D(U13), NULL, D(U11), false);
  union_labels_test (D(U11), ignore_names, D(U13), true);
  union_labels_test (D(U13), ignore_names, D(U11), true);
  dds_delete_qos (ignore_names);
}
#undef D

static bool wait_for_status_count (dds_entity_t entity, uint32_t status, int32_t expected, dds_duration_t timeout)
{
  const dds_time_t tend = dds_time () + timeout;
  int32_t count = 0;
  do {
    if (status == DDS_REQUESTED_INCOMPATIBLE_QOS_STATUS) {
      dds_requested_incompatible_qos_status_t st;
      CU_ASSERT_EQ_FATAL (dds_get_requested_incompatible_qos_status (entity, &st), DDS_RETCODE_OK);
      count = (int32_t) st.total_count;
      if (count > 0)
        CU_ASSERT_EQ (st.last_policy_id, DDS_TYPE_CONSISTENCY_ENFORCEMENT_QOS_POLICY_ID);
    } else if (status == DDS_OFFERED_INCOMPATIBLE_QOS_STATUS) {
      dds_offered_incompatible_qos_status_t st;
      CU_ASSERT_EQ_FATAL (dds_get_offered_incompatible_qos_status (entity, &st), DDS_RETCODE_OK);
      count = (int32_t) st.total_count;
      if (count > 0)
        CU_ASSERT_EQ (st.last_policy_id, DDS_TYPE_CONSISTENCY_ENFORCEMENT_QOS_POLICY_ID);
    } else if (status == DDS_SUBSCRIPTION_MATCHED_STATUS) {
      dds_subscription_matched_status_t st;
      CU_ASSERT_EQ_FATAL (dds_get_subscription_matched_status (entity, &st), DDS_RETCODE_OK);
      count = (int32_t) st.current_count;
    } else {
      dds_publication_matched_status_t st;
      CU_ASSERT_EQ_FATAL (dds_get_publication_matched_status (entity, &st), DDS_RETCODE_OK);
      count = (int32_t) st.current_count;
    }
    if (count == expected)
      return true;
    dds_sleepfor (DDS_MSECS (10));
  } while (dds_time () < tend);
  printf ("status %"PRIx32": count %"PRId32", expected %"PRId32"\n", status, count, expected);
  return false;
}

#define STRICT_ASSIGNABILITY_CONFIG "<Compatibility><StrictAssignability>true</StrictAssignability></Compatibility>"

/* Creates domain DOMAINID with the configuration of these tests, plus
   EXTRA, and returns a participant in it */
static dds_entity_t create_participant_config (dds_domainid_t domainid, const char *extra, dds_entity_t *domain)
{
  char *conf = ddsrt_expand_envvars (DDS_CONFIG, domainid);
  char *full = NULL;
  (void) ddsrt_asprintf (&full, "%s%s", conf, extra);
  *domain = dds_create_domain (domainid, full);
  CU_ASSERT_GT_FATAL (*domain, 0);
  dds_free (full);
  dds_free (conf);
  const dds_entity_t pp = dds_create_participant (domainid, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  return pp;
}

/* Creates domain DOMAINID with the configuration of these tests, plus the
   strict interpretation of strong assignability if STRICT, and returns a
   participant in it */
static dds_entity_t create_participant_strictness (dds_domainid_t domainid, bool strict, dds_entity_t *domain)
{
  return create_participant_config (domainid, strict ? STRICT_ASSIGNABILITY_CONFIG : "", domain);
}

/* Waits until reader or writer ENTITY has reported an incompatible type consistency policy
   at least once: with a remote peer, the check repeats when a type gets
   resolved */
static bool wait_for_incompatible (dds_entity_t entity, bool is_reader, dds_duration_t timeout)
{
  const dds_time_t tend = dds_time () + timeout;
  do {
    uint32_t count;
    uint32_t policy;
    if (is_reader)
    {
      dds_requested_incompatible_qos_status_t st;
      CU_ASSERT_EQ_FATAL (dds_get_requested_incompatible_qos_status (entity, &st), DDS_RETCODE_OK);
      count = st.total_count;
      policy = st.last_policy_id;
    }
    else
    {
      dds_offered_incompatible_qos_status_t st;
      CU_ASSERT_EQ_FATAL (dds_get_offered_incompatible_qos_status (entity, &st), DDS_RETCODE_OK);
      count = st.total_count;
      policy = st.last_policy_id;
    }
    if (count > 0)
      return policy == DDS_TYPE_CONSISTENCY_ENFORCEMENT_QOS_POLICY_ID;
    dds_sleepfor (DDS_MSECS (10));
  } while (dds_time () < tend);
  return false;
}

/* Checks that a reader and a writer match or report the type consistency
   policy as incompatible on both sides */
static void check_match_or_incompatible (dds_entity_t reader, dds_entity_t writer, bool match)
{
  if (match)
  {
    CU_ASSERT (wait_for_status_count (reader, DDS_SUBSCRIPTION_MATCHED_STATUS, 1, DDS_SECS (5)));
    CU_ASSERT (wait_for_status_count (writer, DDS_PUBLICATION_MATCHED_STATUS, 1, DDS_SECS (5)));
  }
  else
  {
    CU_ASSERT (wait_for_incompatible (reader, true, DDS_SECS (5)));
    CU_ASSERT (wait_for_incompatible (writer, false, DDS_SECS (5)));
    CU_ASSERT (wait_for_status_count (reader, DDS_SUBSCRIPTION_MATCHED_STATUS, 0, 0));
    CU_ASSERT (wait_for_status_count (writer, DDS_PUBLICATION_MATCHED_STATUS, 0, 0));
  }
}

/* Creates a writer of WR_DESC and a reader of RD_DESC in two domain
   instances, for every combination of Compatibility/AssignabilityRules in
   them, and checks that each side matches if its own setting accepts the
   pair: MATCH_1_3 with the default, MATCH_1_4 with xtypes-1.4-beta1. The
   setting is not sent, so with different settings a reader and a writer
   may match on one side only. If both sides match and FN_INIT is given,
   checks that a sample written arrives as FN_CHECK expects. */
static void check_assignability_rules_setting (const dds_topic_descriptor_t *rd_desc, const dds_topic_descriptor_t *wr_desc, const dds_qos_t *add_qos, bool match_1_3, bool match_1_4, sample_init fn_init, sample_check fn_check)
{
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (10));
  dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2 });
  if (add_qos)
    dds_merge_qos (qos, add_qos);
  for (int pub_1_4 = 0; pub_1_4 <= 1; pub_1_4++)
  {
    for (int sub_1_4 = 0; sub_1_4 <= 1; sub_1_4++)
    {
      tprintf ("rd %s wr %s: writer %s, reader %s\n", rd_desc->m_typename, wr_desc->m_typename,
               pub_1_4 ? "xtypes-1.4-beta1" : "xtypes-1.3", sub_1_4 ? "xtypes-1.4-beta1" : "xtypes-1.3");
      dds_entity_t pub_domain, sub_domain;
      const dds_entity_t pub_pp = create_participant_config (DDS_DOMAINID_PUB, pub_1_4 ? XTYPES_1_4_BETA1_CONFIG : "", &pub_domain);
      const dds_entity_t sub_pp = create_participant_config (DDS_DOMAINID_SUB, sub_1_4 ? XTYPES_1_4_BETA1_CONFIG : "", &sub_domain);
      char topic_name[100];
      create_unique_topic_name ("ddsc_xtypes_assignability", topic_name, sizeof (topic_name));
      const dds_entity_t tp_wr = dds_create_topic (pub_pp, wr_desc, topic_name, NULL, NULL);
      CU_ASSERT_GT_FATAL (tp_wr, 0);
      const dds_entity_t tp_rd = dds_create_topic (sub_pp, rd_desc, topic_name, NULL, NULL);
      CU_ASSERT_GT_FATAL (tp_rd, 0);
      const dds_entity_t writer = dds_create_writer (pub_pp, tp_wr, qos, NULL);
      CU_ASSERT_GT_FATAL (writer, 0);
      const dds_entity_t reader = dds_create_reader (sub_pp, tp_rd, qos, NULL);
      CU_ASSERT_GT_FATAL (reader, 0);
      const bool rd_match = sub_1_4 ? match_1_4 : match_1_3;
      const bool wr_match = pub_1_4 ? match_1_4 : match_1_3;
      if (rd_match && wr_match)
      {
        check_match_or_incompatible (reader, writer, true);
        if (fn_init)
        {
          void *wr_sample = dds_alloc (wr_desc->m_size);
          fn_init (wr_sample);
          CU_ASSERT_EQ_FATAL (dds_write (writer, wr_sample), DDS_RETCODE_OK);
          CU_ASSERT_EQ_FATAL (dds_set_status_mask (reader, DDS_DATA_AVAILABLE_STATUS), DDS_RETCODE_OK);
          CU_ASSERT_FATAL (reader_wait_for_status (sub_pp, reader, DDS_SECS (5)));
          void *rd_sample = dds_alloc (rd_desc->m_size);
          dds_sample_info_t info;
          CU_ASSERT_EQ_FATAL (dds_take (reader, &rd_sample, &info, 1, 1), 1);
          CU_ASSERT_FATAL (info.valid_data);
          if (fn_check)
            fn_check (wr_sample, rd_sample);
          dds_sample_free (wr_sample, wr_desc, DDS_FREE_ALL);
          dds_sample_free (rd_sample, rd_desc, DDS_FREE_ALL);
        }
      }
      else if (!rd_match && !wr_match)
      {
        check_match_or_incompatible (reader, writer, false);
      }
      else
      {
        /* The side whose setting accepts the pair matches, the other does not */
        const dds_entity_t matching = rd_match ? reader : writer, refusing = rd_match ? writer : reader;
        CU_ASSERT (wait_for_status_count (matching, rd_match ? DDS_SUBSCRIPTION_MATCHED_STATUS : DDS_PUBLICATION_MATCHED_STATUS, 1, DDS_SECS (5)));
        CU_ASSERT (wait_for_incompatible (refusing, !rd_match, DDS_SECS (5)));
        CU_ASSERT (wait_for_status_count (refusing, rd_match ? DDS_PUBLICATION_MATCHED_STATUS : DDS_SUBSCRIPTION_MATCHED_STATUS, 0, 0));
      }
      dds_delete (sub_domain);
      dds_delete (pub_domain);
    }
  }
  dds_delete_qos (qos);
}

static void sample_init_union_rules_U12 (void *ptr)
{
  XSpaceUnionLabels_U12 *wr = ptr;
  *wr = (XSpaceUnionLabels_U12) { ._d = 2, ._u.weight = INT64_C (1234567890123) };
}

/* What the writer writes as weight, the reader reads as y */
static void sample_check_union_rules_U12_U11 (void *wrptr, void *rdptr)
{
  const XSpaceUnionLabels_U12 *wr = wrptr;
  const XSpaceUnionLabels_U11 *rd = rdptr;
  CU_ASSERT_EQ (rd->_d, 2);
  CU_ASSERT_EQ (rd->_u.y, wr->_u.weight);
}

/* Compatibility/AssignabilityRules selects the XTypes 1.3 rules for union
   members by default. Example 7.2.5.5.9.2: label 2 selects y/20 in the
   reader and weight/30 in the writer, which 1.3 accepts and 1.4 Beta 1 does
   not. */
CU_Test (ddsc_xtypes_assignability, union_assignability_rules_setting)
{
  check_assignability_rules_setting (&XSpaceUnionLabels_U11_desc, &XSpaceUnionLabels_U12_desc, NULL, true, false,
                                     sample_init_union_rules_U12, sample_check_union_rules_U12_U11);
}

/* The reader's half of the must-understand rule also follows the setting
   of the domain instance: a must-understand member of the reader that the
   writer lacks is refused with the XTypes 1.3 rules, the default, and gets
   its default value with the 1.4 Beta 1 rules. With different settings in
   the domain instances of the reader and the writer, only the side with the
   1.4 Beta 1 rules matches. */
CU_Test (ddsc_xtypes_assignability, must_understand_assignability_rules_setting)
{
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_type_consistency (qos, DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, true, true, false, false, true);
  check_assignability_rules_setting (&MutableInner_MustUnderstandY_desc, &MutableInner_ShortY_desc, qos, false, true,
                                     init_MutableInner_short, check_MutableInner_mu);
  check_assignability_rules_setting (&AppendableInner_MustUnderstandY_desc, &AppendableInner_ShortY_desc, qos, false, true,
                                     init_AppendableInner_short, check_AppendableInner_mu);
  dds_delete_qos (qos);
}

/* Counts the trace lines of failed assignability checks, by the
   interpretation of strong assignability they say was used */
struct assignability_trace {
  ddsrt_atomic_uint32_t strict, relaxed;
  /* decisions traced on discovering a participant, with any product
     version and with the expected one */
  ddsrt_atomic_uint32_t pp_strict, pp_relaxed, pp_any_version, pp_version;
  char version[32]; /* " product version a.b.c", set while no peer is created */
};

static void assignability_trace_sink (void *varg, const dds_log_data_t *msg)
{
  struct assignability_trace *arg = varg;
  if (strstr (msg->message, "assignability check failed (strict)"))
    ddsrt_atomic_inc32 (&arg->strict);
  else if (strstr (msg->message, "assignability check failed (relaxed)"))
    ddsrt_atomic_inc32 (&arg->relaxed);
  else if (strstr (msg->message, "new_proxy_participant("))
  {
    if (strstr (msg->message, " product version "))
      ddsrt_atomic_inc32 (&arg->pp_any_version);
    if (arg->version[0] && strstr (msg->message, arg->version))
      ddsrt_atomic_inc32 (&arg->pp_version);
    if (strstr (msg->message, ": strict strong assignability\n"))
      ddsrt_atomic_inc32 (&arg->pp_strict);
    else if (strstr (msg->message, ": relaxed strong assignability\n"))
      ddsrt_atomic_inc32 (&arg->pp_relaxed);
  }
}

/* A reader and a writer in one domain instance: the local option alone
   decides on the interpretation of strong assignability. The final member
   of the appendable struct uses an alias in one of the types, or
   another type. */
CU_Test (ddsc_xtypes_assignability, strong_assignability_local)
{
  /* The last pair differs in a member type, which the relaxed
     interpretation also rejects */
  const struct { const dds_topic_descriptor_t *rd, *wr; bool relaxed; } pairs[] = {
    { &MEAlias_AP1_desc, &MEAlias_AP2_desc, true }, { &MEAlias_AP2_desc, &MEAlias_AP1_desc, true },
    { &MEAlias_NS1_desc, &MEAlias_AP2_desc, false }
  };
  for (int strict = 0; strict <= 1; strict++)
  {
    /* The discovery trace says which interpretation a failed check used */
    struct assignability_trace trace;
    memset (&trace, 0, sizeof (trace));
    dds_set_trace_sink (assignability_trace_sink, &trace);
    dds_entity_t domain;
    const dds_entity_t pp = create_participant_config (DDS_DOMAINID_PUB,
      strict ? STRICT_ASSIGNABILITY_CONFIG "<Tracing><Category>discovery</Category><OutputFile>stderr</OutputFile></Tracing>"
             : "<Tracing><Category>discovery</Category><OutputFile>stderr</OutputFile></Tracing>", &domain);
    for (size_t i = 0; i < sizeof (pairs) / sizeof (pairs[0]); i++)
    {
      char topic_name[100];
      create_unique_topic_name ("ddsc_xtypes_assignability", topic_name, sizeof (topic_name));
      const dds_entity_t tp_rd = dds_create_topic (pp, pairs[i].rd, topic_name, NULL, NULL);
      CU_ASSERT_GT_FATAL (tp_rd, 0);
      const dds_entity_t tp_wr = dds_create_topic (pp, pairs[i].wr, topic_name, NULL, NULL);
      CU_ASSERT_GT_FATAL (tp_wr, 0);
      const dds_entity_t reader = dds_create_reader (pp, tp_rd, NULL, NULL);
      CU_ASSERT_GT_FATAL (reader, 0);
      const dds_entity_t writer = dds_create_writer (pp, tp_wr, NULL, NULL);
      CU_ASSERT_GT_FATAL (writer, 0);
      check_match_or_incompatible (reader, writer, pairs[i].relaxed && !strict);
    }
    CU_ASSERT_EQ (dds_delete (domain), DDS_RETCODE_OK);
    dds_set_trace_sink (NULL, NULL);
    CU_ASSERT_EQ (ddsrt_atomic_ld32 (&trace.strict) > 0, strict);
    CU_ASSERT_EQ (ddsrt_atomic_ld32 (&trace.relaxed) > 0, !strict);
  }
}

/* Two domain instances in one process communicate as remote peers. Each
   announces whether it uses the relaxed interpretation of strong
   assignability, and the two use it only if both do, so that they reach the
   same decision. */
CU_TheoryDataPoints (ddsc_xtypes_assignability, minimal_equivalence) = {
  CU_DataPoints (bool, false, false, true, true), /* publishing side strict */
  CU_DataPoints (bool, false, true, false, true)  /* subscribing side strict */
};

CU_Theory ((bool pub_strict, bool sub_strict), ddsc_xtypes_assignability, minimal_equivalence)
{
  /* A reader of the first type and a writer of the second, in both
     orders, with the reader ignoring member names or not. Most pairs match
     only if both sides are relaxed; the remote writer must then also
     follow the policy of the reader. */
  enum me_match { ME_NEVER, ME_RELAXED, ME_ALWAYS };
  const struct {
    const dds_topic_descriptor_t *a, *b;
    bool ignore_member_names;
    enum me_match match;
  } pairs[] = {
    /* nestedness and automatic member ids, in code generated with
       -f legacy-minimal-type-flags against code generated without; without
       that option on both sides, the minimal identifiers are equal */
    { &MEFlagsLegacy_ON1_desc, &MEFlags_ON2_desc, false, ME_RELAXED },
    { &MEFlagsLegacy_OH1_desc, &MEFlags_OH2_desc, false, ME_RELAXED },
    { &MEFlagsLegacy_OU1_desc, &MEFlags_OU2_desc, false, ME_RELAXED },
    { &MEFlagsLegacy_ON1_desc, &MEFlags_ON1_desc, false, ME_RELAXED },
    { &MEFlags_ON1_desc, &MEFlags_ON2_desc, false, ME_ALWAYS },
    { &MEFlags_OH1_desc, &MEFlags_OH2_desc, false, ME_ALWAYS },
    { &MEFlags_OU1_desc, &MEFlags_OU2_desc, false, ME_ALWAYS },
    { &MEAlias_AP1_desc, &MEAlias_AP2_desc, false, ME_RELAXED },
    /* recursion through an alias, and a two-type SCC with an alias */
    { &MEAlias_OT1_desc, &MEAlias_OT2_desc, false, ME_RELAXED },
    { &MEAlias_ORB_desc, &MEAlias_OWB_desc, false, ME_RELAXED },
    { &MELabels_S1_desc, &MELabels_S2_desc, false, ME_RELAXED },
    { &MEKeys_OK1_desc, &MEKeys_OK0_desc, false, ME_RELAXED },
    { &MENames_SeqA_desc, &MENames_SeqB_desc, true, ME_RELAXED },
    { &MENames_DirA_desc, &MENames_DirB_desc, true, ME_RELAXED },
    { &MENames_SeqA_desc, &MENames_SeqB_desc, false, ME_NEVER },
    /* the outermost alias is resolved in both interpretations */
    { &MEAlias_OAA1_desc, &MEAlias_OAA2_desc, false, ME_ALWAYS },
    /* other types, and two-type SCCs whose names sort in the other order */
    { &MELabels_S3_desc, &MELabels_S1_desc, false, ME_NEVER },
    { &MEAlias_NS1_desc, &MEAlias_AP2_desc, false, ME_NEVER },
    { &MEScc_OM_desc, &MEScc_ON_desc, false, ME_NEVER },
    /* a final union with labels declared out of order, built with sorted
       labels and with -f legacy-union-label-order, in a final struct, in a
       sequence and recursive */
    { &MELabelsSorted_S1_desc, &MELabels_S1_desc, false, ME_RELAXED },
    { &MELabelsSorted_Q1_desc, &MELabels_Q1_desc, false, ME_RELAXED },
    { &MELabelsSorted_SR1_desc, &MELabels_SR1_desc, false, ME_RELAXED },
    /* as the topic type, where the order does not matter */
    { &MELabelsSorted_U1_desc, &MELabels_U1_desc, false, ME_ALWAYS },
    /* sorting gives the identifiers of the union declared in sorted order */
    { &MELabelsSorted_S1_desc, &MELabels_S2_desc, false, ME_ALWAYS }
  };
  dds_qos_t *rd_qos = dds_create_qos ();
  dds_entity_t pub_domain, sub_domain;
  const dds_entity_t pub_pp = create_participant_strictness (DDS_DOMAINID_PUB, pub_strict, &pub_domain);
  const dds_entity_t sub_pp = create_participant_strictness (DDS_DOMAINID_SUB, sub_strict, &sub_domain);
  for (size_t i = 0; i < sizeof (pairs) / sizeof (pairs[0]); i++)
  {
    for (int dir = 0; dir < 2; dir++)
    {
      const dds_topic_descriptor_t *rd_desc = dir ? pairs[i].b : pairs[i].a;
      const dds_topic_descriptor_t *wr_desc = dir ? pairs[i].a : pairs[i].b;
      char topic_name[100];
      create_unique_topic_name ("ddsc_xtypes_assignability", topic_name, sizeof (topic_name));
      const dds_entity_t tp_rd = dds_create_topic (sub_pp, rd_desc, topic_name, NULL, NULL);
      CU_ASSERT_GT_FATAL (tp_rd, 0);
      const dds_entity_t tp_wr = dds_create_topic (pub_pp, wr_desc, topic_name, NULL, NULL);
      CU_ASSERT_GT_FATAL (tp_wr, 0);
      dds_qset_type_consistency (rd_qos, DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, true, true, pairs[i].ignore_member_names, false, false);
      const dds_entity_t reader = dds_create_reader (sub_pp, tp_rd, rd_qos, NULL);
      CU_ASSERT_GT_FATAL (reader, 0);
      const dds_entity_t writer = dds_create_writer (pub_pp, tp_wr, NULL, NULL);
      CU_ASSERT_GT_FATAL (writer, 0);
      tprintf ("%s reading %s%s, %s writing %s\n", sub_strict ? "strict" : "relaxed", rd_desc->m_typename,
               pairs[i].ignore_member_names ? " ignoring member names" : "", pub_strict ? "strict" : "relaxed", wr_desc->m_typename);
      check_match_or_incompatible (reader, writer, pairs[i].match == ME_ALWAYS || (pairs[i].match == ME_RELAXED && !pub_strict && !sub_strict));
      CU_ASSERT_EQ (dds_delete (writer), DDS_RETCODE_OK);
      CU_ASSERT_EQ (dds_delete (reader), DDS_RETCODE_OK);
    }
  }
  CU_ASSERT_EQ (dds_delete (sub_domain), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_delete (pub_domain), DDS_RETCODE_OK);
  dds_delete_qos (rd_qos);
}

enum proxy_match {
  PM_MATCH,        /* matched */
  PM_INCOMPATIBLE, /* incompatible QoS, not matched */
  PM_UNDECIDED     /* neither, because a type is needed first */
};

/* Waits for the outcome of matching READER with a proxy writer */
static void check_proxy_match_outcome (dds_entity_t reader, enum proxy_match expected)
{
  switch (expected)
  {
    case PM_MATCH:
      CU_ASSERT (wait_for_status_count (reader, DDS_SUBSCRIPTION_MATCHED_STATUS, 1, DDS_SECS (5)));
      break;
    case PM_INCOMPATIBLE:
      CU_ASSERT (wait_for_incompatible (reader, true, DDS_SECS (5)));
      CU_ASSERT (wait_for_status_count (reader, DDS_SUBSCRIPTION_MATCHED_STATUS, 0, 0));
      break;
    case PM_UNDECIDED:
      CU_ASSERT (!wait_for_status_count (reader, DDS_SUBSCRIPTION_MATCHED_STATUS, 1, DDS_MSECS (500)));
      CU_ASSERT (wait_for_status_count (reader, DDS_REQUESTED_INCOMPATIBLE_QOS_STATUS, 0, 0));
      break;
  }
}

/* Creates a reader of RD_DESC in PP and a proxy writer of WR_DESC from a
   peer described by PPINFO, and checks whether they match. If MINIMAL_UNKNOWN,
   the writer announces a minimal type that is unknown, so that only its
   complete type can be used. The writer's type is known because PP has a
   topic of it. */
static void check_proxy_writer_match (dds_entity_t pp, const dds_topic_descriptor_t *rd_desc, const dds_topic_descriptor_t *wr_desc, const struct test_proxy_pp_info *ppinfo, bool minimal_unknown, enum proxy_match expected)
{
  struct ddsi_domaingv *gv = get_domaingv (pp);
  char topic_name[100];
  create_unique_topic_name ("ddsc_xtypes_assignability", topic_name, sizeof (topic_name));
  const dds_entity_t tp_rd = dds_create_topic (pp, rd_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp_rd, 0);
  const dds_entity_t tp_wr = dds_create_topic (pp, wr_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp_wr, 0);
  const dds_entity_t reader = dds_create_reader (pp, tp_rd, NULL, NULL);
  CU_ASSERT_GT_FATAL (reader, 0);

  DDS_XTypes_TypeInformation *ti;
  typeinfo_deser (&ti, &wr_desc->type_information);
  if (minimal_unknown)
  {
    CU_ASSERT_EQ_FATAL (ti->minimal.typeid_with_size.type_id._d, DDS_XTypes_EK_MINIMAL);
    ti->minimal.typeid_with_size.type_id._u.equivalence_hash[0] ^= 0xff;
  }
  struct ddsi_guid pp_guid, wr_guid;
  gen_test_guid (gv, &pp_guid, DDSI_ENTITYID_PARTICIPANT);
  gen_test_guid (gv, &wr_guid, DDSI_ENTITYID_KIND_WRITER_NO_KEY);
  test_proxy_ep_create (gv, topic_name, ti, true, ppinfo, DDS_RETCODE_OK, &pp_guid, &wr_guid);
  check_proxy_match_outcome (reader, expected);
  test_proxy_ep_fini (gv, true, &pp_guid, &wr_guid);
  ddsi_typeinfo_fini ((ddsi_typeinfo_t *) ti);
  ddsrt_free (ti);
  CU_ASSERT_EQ (dds_delete (reader), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_delete (tp_wr), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_delete (tp_rd), DDS_RETCODE_OK);
}

/* The interpretation used with a peer follows from its vendor id, from the
   flags in its version info for Cyclone and from the product version for
   other vendors, and from Compatibility/StrictAssignability: with default,
   Cyclone peers are relaxed only if they say so, RTI Connext 7.0.0 and
   later are relaxed and everyone else strict; with false, every other
   vendor is relaxed; with true, every peer is strict. The discovery trace
   says which interpretation was used, with the product version. */
CU_Test (ddsc_xtypes_assignability, strong_assignability_by_peer)
{
  const uint32_t fl_0_10 = DDSI_ADLINK_FL_PTBES_FIXED_0 | DDSI_ADLINK_FL_DDSI2_PARTICIPANT_FLAG | DDSI_ADLINK_FL_SUPPORTS_STATUSINFOX;
  const uint32_t fl_relaxed = DDSI_CYCLONE_FL_DISCOVERY_TCE_DISALLOW | DDSI_CYCLONE_FL_RELAXED_ASSIGNABILITY;
  static const struct {
    const char *name;
    struct test_proxy_pp_info ppinfo;
    bool relaxed[3]; /* default, false, true */
  } cases[] = {
    { "Eclipse without version info", { DDSI_VENDORID_INIT (ECLIPSE), false, 0, false, { 0, 0, 0 } }, { false, false, false } },
    { "Eclipse without flags", { DDSI_VENDORID_INIT (ECLIPSE), true, 0, false, { 0, 0, 0 } }, { false, false, false } },
    { "Eclipse with other flags", { DDSI_VENDORID_INIT (ECLIPSE), true, fl_0_10, false, { 0, 0, 0 } }, { false, false, false } },
    { "Eclipse with the TCE flag", { DDSI_VENDORID_INIT (ECLIPSE), true, DDSI_CYCLONE_FL_DISCOVERY_TCE_DISALLOW, false, { 0, 0, 0 } }, { false, false, false } },
    { "Eclipse 11.1.0 with the TCE flag", { DDSI_VENDORID_INIT (ECLIPSE), true, DDSI_CYCLONE_FL_DISCOVERY_TCE_DISALLOW, true, { 11, 1, 0 } }, { false, false, false } },
    { "Eclipse relaxed", { DDSI_VENDORID_INIT (ECLIPSE), true, fl_relaxed, false, { 0, 0, 0 } }, { true, true, false } },
    { "Eclipse 11.1.0 relaxed", { DDSI_VENDORID_INIT (ECLIPSE), true, fl_relaxed, true, { 11, 1, 0 } }, { true, true, false } },
    { "RTI Connext 7.7.0", { DDSI_VENDORID_INIT (RTI), false, 0, true, { 7, 7, 0 } }, { true, true, false } },
    { "RTI Connext 7.0.0", { DDSI_VENDORID_INIT (RTI), false, 0, true, { 7, 0, 0 } }, { true, true, false } },
    { "RTI Connext 8.1.2", { DDSI_VENDORID_INIT (RTI), false, 0, true, { 8, 1, 2 } }, { true, true, false } },
    { "RTI Connext 6.255.255", { DDSI_VENDORID_INIT (RTI), false, 0, true, { 6, 255, 255 } }, { false, true, false } },
    { "RTI Connext 6.1.2", { DDSI_VENDORID_INIT (RTI), false, 0, true, { 6, 1, 2 } }, { false, true, false } },
    { "RTI Connext without version", { DDSI_VENDORID_INIT (RTI), false, 0, false, { 0, 0, 0 } }, { false, true, false } },
    { "RTI Connext Micro", { DDSI_VENDORID_INIT (RTI_MICRO), false, 0, true, { 7, 7, 0 } }, { false, true, false } },
    { "TwinOaks CoreDX", { DDSI_VENDORID_INIT (TWINOAKS), false, 0, false, { 0, 0, 0 } }, { false, true, false } },
    { "eProsima 3.2.1", { DDSI_VENDORID_INIT (EPROSIMA), false, 0, true, { 3, 2, 1 } }, { false, true, false } },
    { "eProsima without version info", { DDSI_VENDORID_INIT (EPROSIMA), false, 0, false, { 0, 0, 0 } }, { false, true, false } },
    { "ADLINK Lite with the relaxed bit", { DDSI_VENDORID_INIT (ADLINK_LITE), true, DDSI_CYCLONE_FL_RELAXED_ASSIGNABILITY, false, { 0, 0, 0 } }, { false, true, false } }
  };
  static const char *settings[] = { "default", "false", "true" };
  const dds_topic_descriptor_t *pairs[][2] = {
    { &MEAlias_AP1_desc, &MEAlias_AP2_desc }, { &MEFlags_ON2_desc, &MEFlagsLegacy_ON1_desc }
  };
  struct assignability_trace trace;
  memset (&trace, 0, sizeof (trace));
  dds_set_trace_sink (assignability_trace_sink, &trace);
  for (size_t k = 0; k < sizeof (settings) / sizeof (settings[0]); k++)
  {
    char *config = NULL;
    (void) ddsrt_asprintf (&config, "<Compatibility><StrictAssignability>%s</StrictAssignability></Compatibility>"
                           "<Tracing><Category>discovery</Category><OutputFile>stderr</OutputFile></Tracing>", settings[k]);
    dds_entity_t domain;
    const dds_entity_t pp = create_participant_config (DDS_DOMAINID_PUB, config, &domain);
    ddsrt_free (config);
    for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); i++)
    {
      ddsrt_atomic_st32 (&trace.strict, 0);
      ddsrt_atomic_st32 (&trace.relaxed, 0);
      ddsrt_atomic_st32 (&trace.pp_strict, 0);
      ddsrt_atomic_st32 (&trace.pp_relaxed, 0);
      ddsrt_atomic_st32 (&trace.pp_any_version, 0);
      ddsrt_atomic_st32 (&trace.pp_version, 0);
      const ddsi_version_t * const v = &cases[i].ppinfo.product_version;
      (void) snprintf (trace.version, sizeof (trace.version), " product version %u.%u.%u", v->major, v->minor, v->patch);
      const bool match = cases[i].relaxed[k];
      for (size_t j = 0; j < sizeof (pairs) / sizeof (pairs[0]); j++)
      {
        tprintf ("%s: %s reading %s\n", settings[k], cases[i].name, pairs[j][0]->m_typename);
        check_proxy_writer_match (pp, pairs[j][0], pairs[j][1], &cases[i].ppinfo, false, match ? PM_MATCH : PM_INCOMPATIBLE);
      }
      /* Equal types match regardless */
      check_proxy_writer_match (pp, &MEAlias_AP1_desc, &MEAlias_AP1_desc, &cases[i].ppinfo, false, PM_MATCH);
      /* A peer that is not relaxed makes the local side strict as well */
      CU_ASSERT_EQ (ddsrt_atomic_ld32 (&trace.strict) > 0, !match);
      CU_ASSERT_EQ (ddsrt_atomic_ld32 (&trace.relaxed), 0);
      /* The decision is traced for each proxy participant, with its product
         version if it has one */
      const uint32_t n_pp = (uint32_t) (sizeof (pairs) / sizeof (pairs[0])) + 1;
      CU_ASSERT_EQ (ddsrt_atomic_ld32 (&trace.pp_strict), match ? 0 : n_pp);
      CU_ASSERT_EQ (ddsrt_atomic_ld32 (&trace.pp_relaxed), match ? n_pp : 0);
      CU_ASSERT_EQ (ddsrt_atomic_ld32 (&trace.pp_any_version), cases[i].ppinfo.has_product_version ? n_pp : 0);
      CU_ASSERT_EQ (ddsrt_atomic_ld32 (&trace.pp_version), cases[i].ppinfo.has_product_version ? n_pp : 0);
    }
    CU_ASSERT_EQ (dds_delete (domain), DDS_RETCODE_OK);
  }
  dds_set_trace_sink (NULL, NULL);
}

/* A peer may provide only a complete type that the local node can use. The
   erased identifiers are the same as those derived from the minimal
   types, so the relaxed interpretation accepts the same pairs. The strict
   one compares the minimal identifiers the peer announced, and these differ
   from those derived from the complete type: it waits for the minimal type,
   which this peer does not provide. */
CU_Test (ddsc_xtypes_assignability, strong_complete_only_operand)
{
  const struct test_proxy_pp_info ppinfo = { DDSI_VENDORID_INIT (ECLIPSE), true, DDSI_CYCLONE_FL_DISCOVERY_TCE_DISALLOW | DDSI_CYCLONE_FL_RELAXED_ASSIGNABILITY };
  const struct { const dds_topic_descriptor_t *rd, *wr; bool relaxed; } pairs[] = {
    { &MEFlagsLegacy_ON1_desc, &MEFlags_ON2_desc, true },
    { &MEAlias_OT1_desc, &MEAlias_OT2_desc, true },
    { &MEAlias_OWB_desc, &MEAlias_OXB_desc, false },
    /* sorted against legacy union labels */
    { &MELabelsSorted_S1_desc, &MELabels_S1_desc, true }
  };
  for (int strict = 0; strict <= 1; strict++)
  {
    dds_entity_t domain;
    const dds_entity_t pp = create_participant_strictness (DDS_DOMAINID_PUB, strict, &domain);
    for (size_t i = 0; i < sizeof (pairs) / sizeof (pairs[0]); i++)
    {
      tprintf ("%s: %s reading complete %s\n", strict ? "strict" : "relaxed", pairs[i].rd->m_typename, pairs[i].wr->m_typename);
      check_proxy_writer_match (pp, pairs[i].rd, pairs[i].wr, &ppinfo, true, strict ? PM_UNDECIDED : pairs[i].relaxed ? PM_MATCH : PM_INCOMPATIBLE);
    }
    CU_ASSERT_EQ (dds_delete (domain), DDS_RETCODE_OK);
  }
}

/* A peer running older versions, or code generated with
   -f legacy-minimal-type-flags, announces the complete type of MEFlags::ON1
   that local code has, with a minimal type that has nestedness, which is
   that of MEFlagsLegacy::ON1, as minimal types have no names. The minimal
   identifier derived from the complete type has no nestedness, so it is
   that of the local reader. The strict interpretation must not decide on
   that, as the peer compares its own minimal identifier with the local one
   and finds them different: it waits for the peer's minimal type, and once
   that is known, it refuses the pair, as the peer does. The relaxed
   interpretation accepts it either way. */
CU_Test (ddsc_xtypes_assignability, strong_complete_only_legacy_flags_peer)
{
  const struct test_proxy_pp_info ppinfo = { DDSI_VENDORID_INIT (ECLIPSE), true, DDSI_CYCLONE_FL_DISCOVERY_TCE_DISALLOW | DDSI_CYCLONE_FL_RELAXED_ASSIGNABILITY };
  for (int strict = 0; strict <= 1; strict++)
  {
    dds_entity_t domain;
    const dds_entity_t pp = create_participant_strictness (DDS_DOMAINID_PUB, strict, &domain);
    struct ddsi_domaingv *gv = get_domaingv (pp);
    char topic_name[100];
    create_unique_topic_name ("ddsc_xtypes_assignability", topic_name, sizeof (topic_name));
    const dds_entity_t tp_rd = dds_create_topic (pp, &MEFlags_ON1_desc, topic_name, NULL, NULL);
    CU_ASSERT_GT_FATAL (tp_rd, 0);
    const dds_entity_t reader = dds_create_reader (pp, tp_rd, NULL, NULL);
    CU_ASSERT_GT_FATAL (reader, 0);

    DDS_XTypes_TypeInformation *ti, *ti_legacy;
    typeinfo_deser (&ti, &MEFlags_ON1_desc.type_information);
    typeinfo_deser (&ti_legacy, &MEFlagsLegacy_ON1_desc.type_information);
    DDS_XTypes_TypeIdentifierWithDependencies tmp = ti->minimal;
    ti->minimal = ti_legacy->minimal;
    ti_legacy->minimal = tmp;
    CU_ASSERT_NEQ_FATAL (ddsi_typeid_compare_impl (&ti->minimal.typeid_with_size.type_id, &ti_legacy->minimal.typeid_with_size.type_id), 0);

    struct ddsi_guid pp_guid, wr_guid;
    gen_test_guid (gv, &pp_guid, DDSI_ENTITYID_PARTICIPANT);
    gen_test_guid (gv, &wr_guid, DDSI_ENTITYID_KIND_WRITER_NO_KEY);
    tprintf ("%s: MEFlags::ON1 reading MEFlags::ON1 with legacy minimal type\n", strict ? "strict" : "relaxed");
    test_proxy_ep_create (gv, topic_name, ti, true, &ppinfo, DDS_RETCODE_OK, &pp_guid, &wr_guid);
    check_proxy_match_outcome (reader, strict ? PM_UNDECIDED : PM_MATCH);

    /* A topic of MEFlagsLegacy::ON1 provides the minimal type of the peer */
    const dds_entity_t tp_legacy = dds_create_topic (pp, &MEFlagsLegacy_ON1_desc, topic_name, NULL, NULL);
    CU_ASSERT_GT_FATAL (tp_legacy, 0);
    check_proxy_match_outcome (reader, strict ? PM_INCOMPATIBLE : PM_MATCH);

    test_proxy_ep_fini (gv, true, &pp_guid, &wr_guid);
    ddsi_typeinfo_fini ((ddsi_typeinfo_t *) ti);
    ddsrt_free (ti);
    ddsi_typeinfo_fini ((ddsi_typeinfo_t *) ti_legacy);
    ddsrt_free (ti_legacy);
    CU_ASSERT_EQ (dds_delete (domain), DDS_RETCODE_OK);
  }
}

/* DISALLOW_TYPE_COERCION requires equal minimal identifiers in either
   interpretation: the relaxed one only changes strong assignability */
CU_Test (ddsc_xtypes_assignability, disallow_exact)
{
  const struct { const dds_topic_descriptor_t *rd, *wr; bool match; } pairs[] = {
    /* nestedness with -f legacy-minimal-type-flags against the same type
       without it, or without nestedness */
    { &MEFlagsLegacy_ON1_desc, &MEFlags_ON1_desc, false },
    { &MEFlagsLegacy_ON1_desc, &MEFlags_ON2_desc, false },
    { &MEAlias_A1_desc, &MEAlias_A2_desc, false },
    { &MENames_PA_desc, &MENames_PB_desc, false },
    /* union labels in another order, in a final struct and in a sequence */
    { &MELabels_S1_desc, &MELabels_S2_desc, false },
    { &MELabels_Q1_desc, &MELabels_Q2_desc, false },
    /* sorted against legacy union labels, also as the topic type, and
       sorted against declared in sorted order */
    { &MELabelsSorted_S1_desc, &MELabels_S1_desc, false },
    { &MELabelsSorted_U1_desc, &MELabels_U1_desc, false },
    { &MELabelsSorted_S1_desc, &MELabels_S2_desc, true },
    { &MEFlags_ON1_desc, &MEFlags_ON1_desc, true },
    /* without the option, nestedness is not in the minimal identifiers */
    { &MEFlags_ON1_desc, &MEFlags_ON2_desc, true },
    { &MEFlags_OH1_desc, &MEFlags_OH2_desc, true },
    { &MEAlias_A1_desc, &MEAlias_A1_desc, true },
    { &MENames_PA_desc, &MENames_PA_desc, true }
  };
  dds_qos_t *qos = dds_create_qos ();
  for (int strict = 0; strict <= 1; strict++)
  {
    dds_entity_t domain;
    const dds_entity_t pp = create_participant_strictness (DDS_DOMAINID_PUB, strict, &domain);
    for (size_t i = 0; i < sizeof (pairs) / sizeof (pairs[0]); i++)
    {
      for (int ignore_names = 0; ignore_names <= 1; ignore_names++)
      {
        dds_qset_type_consistency (qos, DDS_TYPE_CONSISTENCY_DISALLOW_TYPE_COERCION, false, false, ignore_names, false, false);
        char topic_name[100];
        create_unique_topic_name ("ddsc_xtypes_assignability", topic_name, sizeof (topic_name));
        const dds_entity_t tp_rd = dds_create_topic (pp, pairs[i].rd, topic_name, NULL, NULL);
        CU_ASSERT_GT_FATAL (tp_rd, 0);
        const dds_entity_t tp_wr = dds_create_topic (pp, pairs[i].wr, topic_name, NULL, NULL);
        CU_ASSERT_GT_FATAL (tp_wr, 0);
        const dds_entity_t reader = dds_create_reader (pp, tp_rd, qos, NULL);
        CU_ASSERT_GT_FATAL (reader, 0);
        const dds_entity_t writer = dds_create_writer (pp, tp_wr, NULL, NULL);
        CU_ASSERT_GT_FATAL (writer, 0);
        check_match_or_incompatible (reader, writer, pairs[i].match);
      }
    }
    CU_ASSERT_EQ (dds_delete (domain), DDS_RETCODE_OK);
  }
  dds_delete_qos (qos);
}

/* TRIM on the member of an anonymous array, as in ArrayTrim::NA, made with
   the Dynamic Type API. With OLD_FORM, the member flags have TRIM, as code
   from older versions of idlc has; otherwise DISCARD, as idlc has now. Both
   have TRIM for the elements. */
static dds_dynamic_type_t array_trim_struct (const char *name, enum dds_dynamic_type_extensibility ext, bool nested, bool old_form, bool with_d)
{
  dds_dynamic_type_t str = dds_dynamic_type_create (g_participant1, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_STRING8, .name = "str", .bounds = (uint32_t[]) { 4 }, .num_bounds = 1 });
  dds_dynamic_type_t ary = dds_dynamic_type_create (g_participant1, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_ARRAY, .name = "ary", .element_type = DDS_DYNAMIC_TYPE_SPEC (str), .bounds = (uint32_t[]) { 2 }, .num_bounds = 1 });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_try_construct (&ary, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM), DDS_RETCODE_OK);
  dds_dynamic_type_t t = dds_dynamic_type_create (g_participant1, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&t, ext), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_nested (&t, nested), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_ID (ary, "a", 0)), DDS_RETCODE_OK);
  if (old_form)
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_try_construct (&t, 0, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM), DDS_RETCODE_OK);
  if (with_d)
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "d", 1)), DDS_RETCODE_OK);
  return t;
}

/* The topic descriptor of type ArrayTrim::NAME, in the form of older idlc if
   OLD_FORM, with the identifiers of the type made by idlc if not */
static dds_topic_descriptor_t *array_trim_descriptor (const char *name, bool old_form, const dds_topic_descriptor_t *idlc_desc)
{
  char fqname[64];
  (void) snprintf (fqname, sizeof (fqname), "ArrayTrim::%s", name);
  dds_dynamic_type_t t;
  if (strcmp (name, "T") == 0)
    t = array_trim_struct (fqname, DDS_DYNAMIC_TYPE_EXT_FINAL, false, old_form, true);
  else
  {
    const bool appendable = (strcmp (name, "OA") == 0);
    dds_dynamic_type_t inner = array_trim_struct (appendable ? "ArrayTrim::NA" : "ArrayTrim::NF",
      appendable ? DDS_DYNAMIC_TYPE_EXT_APPENDABLE : DDS_DYNAMIC_TYPE_EXT_FINAL, true, old_form, false);
    t = dds_dynamic_type_create (g_participant1, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = fqname });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&t, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_ID (inner, "n", 0)), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&t, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "d", 1)), DDS_RETCODE_OK);
  }
  CU_ASSERT_EQ_FATAL (t.ret, DDS_RETCODE_OK);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&t, &type_info), DDS_RETCODE_OK);
  const ddsi_typeinfo_t *dyn_ti = (const ddsi_typeinfo_t *) type_info;
  ddsi_typeinfo_t *idlc_ti = ddsi_typeinfo_deser (idlc_desc->type_information.data, idlc_desc->type_information.sz);
  CU_ASSERT_NEQ_FATAL (idlc_ti, NULL);
  const int cmp_minimal = ddsi_typeid_compare (ddsi_typeinfo_minimal_typeid (dyn_ti), ddsi_typeinfo_minimal_typeid (idlc_ti));
  const int cmp_complete = ddsi_typeid_compare (ddsi_typeinfo_complete_typeid (dyn_ti), ddsi_typeinfo_complete_typeid (idlc_ti));
  CU_ASSERT_EQ ((cmp_minimal != 0), old_form);
  CU_ASSERT_EQ ((cmp_complete != 0), old_form);
  ddsi_typeinfo_fini (idlc_ti);
  ddsrt_free (idlc_ti);
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant1, type_info, 0, &desc), DDS_RETCODE_OK);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&t);
  return desc;
}

static void sample_init_array_trim_T (void *ptr)
{
  ArrayTrim_T *s = ptr;
  ddsrt_strlcpy (s->a[0], "ab", sizeof (s->a[0]));
  ddsrt_strlcpy (s->a[1], "cdef", sizeof (s->a[1]));
  s->d = 3;
}

static void sample_check_array_trim_T (void *wr, void *rd)
{
  const ArrayTrim_T *w = wr, *r = rd;
  CU_ASSERT_STREQ (r->a[0], w->a[0]);
  CU_ASSERT_STREQ (r->a[1], w->a[1]);
  CU_ASSERT_EQ (r->d, w->d);
}

static void sample_init_array_trim_OA (void *ptr)
{
  ArrayTrim_OA *s = ptr;
  ddsrt_strlcpy (s->n.a[0], "ab", sizeof (s->n.a[0]));
  ddsrt_strlcpy (s->n.a[1], "cdef", sizeof (s->n.a[1]));
  s->d = 3;
}

static void sample_check_array_trim_OA (void *wr, void *rd)
{
  const ArrayTrim_OA *w = wr, *r = rd;
  CU_ASSERT_STREQ (r->n.a[0], w->n.a[0]);
  CU_ASSERT_STREQ (r->n.a[1], w->n.a[1]);
  CU_ASSERT_EQ (r->d, w->d);
}

/* idlc publishes TRIM on an anonymous array member on the elements only,
   where older versions also put it on the member, which XTypes 1.3 Table 11
   gives no meaning for an array. That changes the identifiers of the types,
   also in the relaxed interpretation of strong assignability. As the topic
   type and as an appendable nested type the old and the new form remain
   assignable in both directions, but not as a final nested type, where they
   must be equivalent, nor anywhere with DISALLOW_TYPE_COERCION. */
CU_Test (ddsc_xtypes_assignability, array_trim_old_form, .init = xtypes_assignability_init, .fini = xtypes_assignability_fini)
{
  const struct {
    const char *name;
    const dds_topic_descriptor_t *desc;
    bool assignable;
    sample_init init;
    sample_check check;
  } tests[] = {
    { "T", &ArrayTrim_T_desc, true, sample_init_array_trim_T, sample_check_array_trim_T },
    { "OF", &ArrayTrim_OF_desc, false, 0, 0 },
    { "OA", &ArrayTrim_OA_desc, true, sample_init_array_trim_OA, sample_check_array_trim_OA }
  };
  dds_qos_t *disallow = dds_create_qos ();
  dds_qset_type_consistency (disallow, DDS_TYPE_CONSISTENCY_DISALLOW_TYPE_COERCION, false, false, false, false, false);
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    dds_topic_descriptor_t *new_form = array_trim_descriptor (tests[i].name, false, tests[i].desc);
    dds_topic_descriptor_t *old_form = array_trim_descriptor (tests[i].name, true, tests[i].desc);
    tprintf ("%s: new form reading old form\n", tests[i].name);
    dds_delete (do_test (tests[i].desc, NULL, old_form, NULL, tests[i].assignable, tests[i].init, true, tests[i].check));
    tprintf ("%s: old form reading new form\n", tests[i].name);
    dds_delete (do_test (old_form, NULL, tests[i].desc, NULL, tests[i].assignable, tests[i].init, true, tests[i].check));
    /* the dynamic type of the new form is that of idlc */
    tprintf ("%s: dynamic new form reading idlc\n", tests[i].name);
    dds_delete (do_test (new_form, disallow, tests[i].desc, NULL, true, tests[i].init, true, tests[i].check));
    tprintf ("%s: disallow\n", tests[i].name);
    dds_delete (do_test (tests[i].desc, disallow, old_form, NULL, false, 0, false, 0));
    dds_delete_topic_descriptor (new_form);
    dds_delete_topic_descriptor (old_form);
  }
  dds_delete_qos (disallow);
}

/* Derived structs with key members of their own: topics of types that contain
   one need Compatibility/AllowDerivedKeys, matching does not depend on it */
static void derived_keys_init (bool pub_allow, bool sub_allow)
{
  static const char *allow = ",<Compatibility><AllowDerivedKeys>true</AllowDerivedKeys></Compatibility>";
  char *conf1 = ddsrt_expand_envvars (DDS_CONFIG, DDS_DOMAINID_PUB);
  char *conf2 = ddsrt_expand_envvars (DDS_CONFIG, DDS_DOMAINID_SUB);
  char *conf1a = NULL, *conf2a = NULL;
  (void) ddsrt_asprintf (&conf1a, "%s%s", conf1, pub_allow ? allow : "");
  (void) ddsrt_asprintf (&conf2a, "%s%s", conf2, sub_allow ? allow : "");
  g_domain1 = dds_create_domain (DDS_DOMAINID_PUB, conf1a);
  g_domain2 = dds_create_domain (DDS_DOMAINID_SUB, conf2a);
  CU_ASSERT_GT_FATAL (g_domain1, 0);
  CU_ASSERT_GT_FATAL (g_domain2, 0);
  ddsrt_free (conf1a);
  ddsrt_free (conf2a);
  dds_free (conf1);
  dds_free (conf2);
  g_participant1 = dds_create_participant (DDS_DOMAINID_PUB, NULL, NULL);
  CU_ASSERT_GT_FATAL (g_participant1, 0);
  g_participant2 = dds_create_participant (DDS_DOMAINID_SUB, NULL, NULL);
  CU_ASSERT_GT_FATAL (g_participant2, 0);
}

static void derived_keys_init_on (void) { derived_keys_init (true, true); }
static void derived_keys_init_reader_off (void) { derived_keys_init (true, false); }
static void derived_keys_init_writer_off (void) { derived_keys_init (false, true); }

#define DK_TB_INIT(x) do { (x).a = 1; (x).b = 2; } while (0)
#define DK_TD_INIT(x) do { DK_TB_INIT ((x).parent); (x).k = 3; (x).c = 4; } while (0)
#define DK_TF_INIT(x) do { DK_TB_INIT (x); (x).k = 3; (x).c = 4; } while (0)
#define DK_TB_CHECK(x) do { CU_ASSERT_EQ ((x).a, 1); CU_ASSERT_EQ ((x).b, 2); } while (0)
#define DK_TD_CHECK(x, kv, cv) do { DK_TB_CHECK ((x).parent); CU_ASSERT_EQ ((x).k, (kv)); CU_ASSERT_EQ ((x).c, (cv)); } while (0)
#define DK_TF_CHECK(x) do { DK_TB_CHECK (x); CU_ASSERT_EQ ((x).k, 3); CU_ASSERT_EQ ((x).c, 4); } while (0)

static void dk_init_TD (void *p) { DK_TD_INIT (*(DKM_TD *) p); }
static void dk_init_TF (void *p) { DK_TF_INIT (*(DKM_TF *) p); }
static void dk_check_TD_TF (void *w, void *r) { (void) w; DK_TF_CHECK (*(DKM_TF *) r); }
static void dk_check_TF_TD (void *w, void *r) { (void) w; DK_TD_CHECK (*(DKM_TD *) r, 3, 4); }
static void dk_init_OD (void *p) { DKM_OD *s = p; s->id = 9; DK_TD_INIT (s->o); }
static void dk_init_OF (void *p) { DKM_OF *s = p; s->id = 9; DK_TF_INIT (s->o); }
static void dk_check_OD_OF (void *w, void *r) { (void) w; DKM_OF *s = r; CU_ASSERT_EQ (s->id, 9); DK_TF_CHECK (s->o); }
static void dk_check_OF_OD (void *w, void *r) { (void) w; DKM_OD *s = r; CU_ASSERT_EQ (s->id, 9); DK_TD_CHECK (s->o, 3, 4); }
static void dk_init_ND (void *p) { DKM_ND *s = p; s->id = 9; DK_TD_INIT (s->n); }
static void dk_init_NB (void *p) { DKM_NB *s = p; s->id = 9; DK_TB_INIT (s->n); }
static void dk_check_ND_NB (void *w, void *r) { (void) w; DKM_NB *s = r; CU_ASSERT_EQ (s->id, 9); DK_TB_CHECK (s->n); }
static void dk_check_NB_ND (void *w, void *r) { (void) w; DKM_ND *s = r; CU_ASSERT_EQ (s->id, 9); DK_TD_CHECK (s->n, 0, 0); }
static void dk_init_OWD (void *p) { DKM_OWD *s = p; s->id = 9; s->w = 7; DK_TD_INIT (s->n); }
static void dk_init_OW (void *p) { DKM_OW *s = p; s->id = 9; s->w = 7; }
static void dk_check_OWD_OW (void *w, void *r) { (void) w; DKM_OW *s = r; CU_ASSERT_EQ (s->id, 9); CU_ASSERT_EQ (s->w, 7); }
static void dk_check_OW_OWD (void *w, void *r) { (void) w; DKM_OWD *s = r; CU_ASSERT_EQ (s->id, 9); CU_ASSERT_EQ (s->w, 7); CU_ASSERT_EQ (s->n.parent.a, 0); CU_ASSERT_EQ (s->n.parent.b, 0); CU_ASSERT_EQ (s->n.k, 0); CU_ASSERT_EQ (s->n.c, 0); }
static void dk_init_TD0 (void *p) { DKM_TD0 *s = p; DK_TB_INIT (s->parent); s->c = 4; }
static void dk_init_TKB (void *p) { DK_TB_INIT (*(DKM_TKB *) p); }
static void dk_check_TD0_TKB (void *w, void *r) { (void) w; DK_TB_CHECK (*(DKM_TKB *) r); }
static void dk_check_TKB_TD0 (void *w, void *r) { (void) w; DKM_TD0 *s = r; DK_TB_CHECK (s->parent); CU_ASSERT_EQ (s->c, 0); }
static void dk_init_OD0 (void *p) { DKM_OD0 *s = p; s->id = 9; DK_TB_INIT (s->o.parent); s->o.c = 4; }
static void dk_init_OKB (void *p) { DKM_OKB *s = p; s->id = 9; DK_TB_INIT (s->o); }
static void dk_check_OD0_OKB (void *w, void *r) { (void) w; DKM_OKB *s = r; CU_ASSERT_EQ (s->id, 9); DK_TB_CHECK (s->o); }
static void dk_check_OKB_OD0 (void *w, void *r) { (void) w; DKM_OD0 *s = r; CU_ASSERT_EQ (s->id, 9); DK_TB_CHECK (s->o.parent); CU_ASSERT_EQ (s->o.c, 0); }

struct dk_pair {
  const char *name;
  const dds_topic_descriptor_t *wr, *rd;
  bool assignable;
  sample_init init;
  sample_check check;
};

/* Waits until the entity has reported an incompatible QoS at least once,
   checking that it is the type consistency policy. A pair whose types are
   resolved in steps may be evaluated, and reported, more than once. */
static bool dk_wait_incompatible (dds_entity_t entity, bool is_reader)
{
  const dds_time_t tend = dds_time () + DDS_SECS (5);
  do {
    uint32_t count;
    uint32_t policy;
    if (is_reader)
    {
      dds_requested_incompatible_qos_status_t st;
      CU_ASSERT_EQ_FATAL (dds_get_requested_incompatible_qos_status (entity, &st), DDS_RETCODE_OK);
      count = st.total_count;
      policy = st.last_policy_id;
    }
    else
    {
      dds_offered_incompatible_qos_status_t st;
      CU_ASSERT_EQ_FATAL (dds_get_offered_incompatible_qos_status (entity, &st), DDS_RETCODE_OK);
      count = st.total_count;
      policy = st.last_policy_id;
    }
    if (count > 0)
    {
      CU_ASSERT_EQ (policy, DDS_TYPE_CONSISTENCY_ENFORCEMENT_QOS_POLICY_ID);
      return true;
    }
    dds_sleepfor (DDS_MSECS (10));
  } while (dds_time () < tend);
  return false;
}

/* A pair that does not match reports the type consistency policy as
   incompatible on both sides */
static void dk_check_incompatible (const dds_topic_descriptor_t *rd_desc, const dds_qos_t *add_rd_qos, const dds_topic_descriptor_t *wr_desc)
{
  char topic_name[100];
  create_unique_topic_name ("ddsc_xtypes_assignability", topic_name, sizeof (topic_name));
  const dds_entity_t topic_wr = dds_create_topic (g_participant1, wr_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_wr, 0);
  const dds_entity_t topic_rd = dds_create_topic (g_participant2, rd_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_rd, 0);
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (10));
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2 });
  const dds_entity_t writer = dds_create_writer (g_participant1, topic_wr, qos, NULL);
  CU_ASSERT_GT_FATAL (writer, 0);
  if (add_rd_qos)
    dds_merge_qos (qos, add_rd_qos);
  const dds_entity_t reader = dds_create_reader (g_participant2, topic_rd, qos, NULL);
  CU_ASSERT_GT_FATAL (reader, 0);
  dds_delete_qos (qos);
  CU_ASSERT (dk_wait_incompatible (reader, true));
  CU_ASSERT (dk_wait_incompatible (writer, false));
  CU_ASSERT (wait_for_status_count (reader, DDS_SUBSCRIPTION_MATCHED_STATUS, 0, 0));
  CU_ASSERT (wait_for_status_count (writer, DDS_PUBLICATION_MATCHED_STATUS, 0, 0));
  dds_delete (reader);
  dds_delete (writer);
}

static void dk_run_pairs (const struct dk_pair *pairs, size_t npairs, const dds_qos_t *rd_qos)
{
  for (size_t i = 0; i < npairs; i++)
  {
    tprintf ("%s: writer %s reader %s%s\n", pairs[i].name, pairs[i].wr->m_typename, pairs[i].rd->m_typename, rd_qos ? " (disallow)" : "");
    if (pairs[i].assignable)
      dds_delete (do_test (pairs[i].rd, rd_qos, pairs[i].wr, NULL, true, pairs[i].init, pairs[i].init != 0, pairs[i].check));
    else
      dk_check_incompatible (pairs[i].rd, rd_qos, pairs[i].wr);
  }
}

/* The setting on both sides: a derived struct with keys of its own matches
   its flattened equivalent, but not its base, as the topic type or in the
   key, with a keyed and a keyless base. Outside the key, the ordinary rules
   apply. A derived struct without keys of its own matches its keyed base. */
CU_Test (ddsc_xtypes_assignability, derived_keys, .init = derived_keys_init_on, .fini = xtypes_assignability_fini, .timeout = 30)
{
  static const struct dk_pair pairs[] = {
    { "self", &DKM_TD_desc, &DKM_TD_desc, true, dk_init_TD, dk_check_TF_TD },
    { "flattened", &DKM_TD_desc, &DKM_TF_desc, true, dk_init_TD, dk_check_TD_TF },
    { "flattened", &DKM_TF_desc, &DKM_TD_desc, true, dk_init_TF, dk_check_TF_TD },
    { "flattened nested", &DKM_OD_desc, &DKM_OF_desc, true, dk_init_OD, dk_check_OD_OF },
    { "flattened nested", &DKM_OF_desc, &DKM_OD_desc, true, dk_init_OF, dk_check_OF_OD },
    { "keyless base", &DKM_TD_desc, &DKM_TB_desc, false, 0, 0 },
    { "keyless base", &DKM_TB_desc, &DKM_TD_desc, false, 0, 0 },
    { "keyed base", &DKM_TDK_desc, &DKM_TKB_desc, false, 0, 0 },
    { "keyed base", &DKM_TKB_desc, &DKM_TDK_desc, false, 0, 0 },
    { "key member, keyless base", &DKM_OD_desc, &DKM_OB_desc, false, 0, 0 },
    { "key member, keyless base", &DKM_OB_desc, &DKM_OD_desc, false, 0, 0 },
    { "key member, keyed base", &DKM_ODK_desc, &DKM_OKB_desc, false, 0, 0 },
    { "key member, keyed base", &DKM_OKB_desc, &DKM_ODK_desc, false, 0, 0 },
    { "key sequence", &DKM_SD_desc, &DKM_SB_desc, false, 0, 0 },
    { "key sequence", &DKM_SB_desc, &DKM_SD_desc, false, 0, 0 },
    { "key union case", &DKM_CD_desc, &DKM_CB_desc, false, 0, 0 },
    { "key union case", &DKM_CB_desc, &DKM_CD_desc, false, 0, 0 },
    { "outside the key", &DKM_ND_desc, &DKM_NB_desc, true, dk_init_ND, dk_check_ND_NB },
    { "outside the key", &DKM_NB_desc, &DKM_ND_desc, true, dk_init_NB, dk_check_NB_ND },
    { "no own keys", &DKM_TD0_desc, &DKM_TKB_desc, true, dk_init_TD0, dk_check_TD0_TKB },
    { "no own keys", &DKM_TKB_desc, &DKM_TD0_desc, true, dk_init_TKB, dk_check_TKB_TD0 },
    { "no own keys, key member", &DKM_OD0_desc, &DKM_OKB_desc, true, dk_init_OD0, dk_check_OD0_OKB },
    { "no own keys, key member", &DKM_OKB_desc, &DKM_OD0_desc, true, dk_init_OKB, dk_check_OKB_OD0 }
  };
  dk_run_pairs (pairs, sizeof (pairs) / sizeof (pairs[0]), NULL);

  /* Not under DISALLOW_TYPE_COERCION, as for any other pair of different types */
  static const struct dk_pair disallowed[] = {
    { "flattened", &DKM_TD_desc, &DKM_TF_desc, false, 0, 0 },
    { "flattened", &DKM_TF_desc, &DKM_TD_desc, false, 0, 0 }
  };
  dds_qos_t *disallow = dds_create_qos ();
  dds_qset_type_consistency (disallow, DDS_TYPE_CONSISTENCY_DISALLOW_TYPE_COERCION, false, false, false, false, false);
  dk_run_pairs (disallowed, sizeof (disallowed) / sizeof (disallowed[0]), disallow);
  dds_delete_qos (disallow);
}

/* A node without the setting cannot create such a topic, but matches the
   same remote types as one with the setting, in both roles */
static const struct dk_pair dk_one_sided_pairs[] = {
  { "member outside the key", &DKM_OWD_desc, &DKM_OW_desc, true, dk_init_OWD, dk_check_OWD_OW },
  { "member outside the key", &DKM_OW_desc, &DKM_OWD_desc, true, dk_init_OW, dk_check_OW_OWD },
  { "flattened", &DKM_TD_desc, &DKM_TF_desc, true, dk_init_TD, dk_check_TD_TF },
  { "flattened", &DKM_TF_desc, &DKM_TD_desc, true, dk_init_TF, dk_check_TF_TD },
  { "nested base", &DKM_ND_desc, &DKM_NB_desc, true, dk_init_ND, dk_check_ND_NB },
  { "nested base", &DKM_NB_desc, &DKM_ND_desc, true, dk_init_NB, dk_check_NB_ND }
};

/* Many samples of DKM_OW or DKM_OWD through a reliable keep-all writer
   that can hold only a few: the writer blocks if the reader does not
   acknowledge them */
static void dk_write_many (const dds_topic_descriptor_t *wr_desc, const dds_topic_descriptor_t *rd_desc)
{
  const int32_t n = 3000;
  char topic_name[100];
  create_unique_topic_name ("ddsc_xtypes_assignability", topic_name, sizeof (topic_name));
  tprintf ("many samples: writer %s reader %s\n", wr_desc->m_typename, rd_desc->m_typename);
  const dds_entity_t topic_wr = dds_create_topic (g_participant1, wr_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_wr, 0);
  const dds_entity_t topic_rd = dds_create_topic (g_participant2, rd_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_rd, 0);
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (10));
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2 });
  const dds_entity_t reader = dds_create_reader (g_participant2, topic_rd, qos, NULL);
  CU_ASSERT_GT_FATAL (reader, 0);
  dds_qset_resource_limits (qos, 10, DDS_LENGTH_UNLIMITED, DDS_LENGTH_UNLIMITED);
  const dds_entity_t writer = dds_create_writer (g_participant1, topic_wr, qos, NULL);
  CU_ASSERT_GT_FATAL (writer, 0);
  dds_delete_qos (qos);
  sync_reader_writer (g_participant2, reader, g_participant1, writer);

  for (int32_t i = 0; i < n; i++)
  {
    DKM_OW s_ow = { .id = 9, .w = i };
    DKM_OWD s_owd = { .id = 9, .w = i };
    dds_return_t ret = dds_write (writer, (wr_desc == &DKM_OW_desc) ? (const void *) &s_ow : (const void *) &s_owd);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  }

  int32_t received = 0;
  const dds_time_t tend = dds_time () + DDS_SECS (10);
  void *rd_samples[100] = { NULL };
  dds_sample_info_t infos[100];
  while (received < n && dds_time () < tend)
  {
    const int32_t m = dds_take (reader, rd_samples, infos, 100, 100);
    CU_ASSERT_FATAL (m >= 0);
    for (int32_t j = 0; j < m; j++)
    {
      CU_ASSERT_FATAL (infos[j].valid_data);
      const int32_t w = (rd_desc == &DKM_OW_desc) ? ((const DKM_OW *) rd_samples[j])->w : ((const DKM_OWD *) rd_samples[j])->w;
      CU_ASSERT_EQ (w, received);
      received++;
    }
    if (m > 0)
      (void) dds_return_loan (reader, rd_samples, m);
    else
      dds_sleepfor (DDS_MSECS (10));
  }
  CU_ASSERT_EQ (received, n);
  dds_delete (reader);
  dds_delete (writer);
}

static void dk_run_one_sided (bool reader_off)
{
  const dds_entity_t pp_off = reader_off ? g_participant2 : g_participant1;
  char topic_name[100];
  create_unique_topic_name ("ddsc_xtypes_assignability", topic_name, sizeof (topic_name));
  CU_ASSERT_EQ (dds_create_topic (pp_off, &DKM_TD_desc, topic_name, NULL, NULL), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_create_topic (pp_off, &DKM_OWD_desc, topic_name, NULL, NULL), DDS_RETCODE_BAD_PARAMETER);
  for (size_t i = 0; i < sizeof (dk_one_sided_pairs) / sizeof (dk_one_sided_pairs[0]); i++)
  {
    /* only the pairs in which the node without the setting has no derived keys */
    const struct dk_pair *p = &dk_one_sided_pairs[i];
    const dds_topic_descriptor_t *off_desc = reader_off ? p->rd : p->wr;
    if (off_desc == &DKM_OW_desc || off_desc == &DKM_TF_desc || off_desc == &DKM_NB_desc)
      dk_run_pairs (p, 1, NULL);
  }
  if (reader_off)
    dk_write_many (&DKM_OWD_desc, &DKM_OW_desc);
  else
    dk_write_many (&DKM_OW_desc, &DKM_OWD_desc);
}

CU_Test (ddsc_xtypes_assignability, derived_keys_reader_off, .init = derived_keys_init_reader_off, .fini = xtypes_assignability_fini, .timeout = 30)
{
  dk_run_one_sided (true);
}

CU_Test (ddsc_xtypes_assignability, derived_keys_writer_off, .init = derived_keys_init_writer_off, .fini = xtypes_assignability_fini, .timeout = 30)
{
  dk_run_one_sided (false);
}


/* Collections of bitmasks and collections of the unsigned integer type of
   the same size: XTypes makes the element types assignable both ways, but
   XCDR2 frames the collections differently, so they are not assignable.
   Each pair is listed with the integer type first. */
#define BC(n) &XSpaceBmColl_ ## n ## _desc
static const struct { const dds_topic_descriptor_t *u, *b; } bmcoll_refused[] = {
  { BC(SeqU), BC(SeqB) },
  { BC(ArrU), BC(ArrB) },
  { BC(NestedSeqU), BC(NestedSeqB) },
  { BC(SeqArrU), BC(SeqArrB) },
  { BC(AliasElemU), BC(AliasElemB) },
  { BC(AliasSeqU), BC(AliasSeqB) },
  { BC(Seq8U), BC(Seq8B) },
  { BC(SeqI), BC(SeqE) },
  { BC(KeySeqU), BC(KeySeqB) },
  { BC(KeyArrU), BC(KeyArrB) },
  /* aliases on one side only */
  { BC(AliasElemU), BC(SeqB) },
  { BC(SeqU), BC(AliasSeqB) }
};

/* Whether reader type RD is assignable from writer type WR, which are the
   types of topics in the domain of GV, and why not */
static bool bmcoll_assignable (struct ddsi_domaingv *gv, const dds_topic_descriptor_t *rd, const dds_topic_descriptor_t *wr, enum ddsi_strong_assignability strong, struct ddsi_non_assignability_reason *reason)
{
  dds_typeinfo_t *rd_ti = ddsi_typeinfo_deser (rd->type_information.data, rd->type_information.sz);
  dds_typeinfo_t *wr_ti = ddsi_typeinfo_deser (wr->type_information.data, wr->type_information.sz);
  CU_ASSERT_FATAL (rd_ti != NULL && wr_ti != NULL);
  const dds_type_consistency_enforcement_qospolicy_t tce = {
    .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, .ignore_sequence_bounds = true, .ignore_string_bounds = true
  };
  ddsrt_mutex_lock (&gv->typelib_lock);
  const struct ddsi_type *rd_type = ddsi_type_lookup_locked (gv, ddsi_typeinfo_minimal_typeid (rd_ti));
  const struct ddsi_type *wr_type = ddsi_type_lookup_locked (gv, ddsi_typeinfo_minimal_typeid (wr_ti));
  CU_ASSERT_FATAL (rd_type != NULL && wr_type != NULL);
  const bool assignable = ddsi_xt_is_assignable_from (gv, &rd_type->xt, &wr_type->xt, &tce, strong, reason, DDSI_NONASSIGN_REASON_DETAIL_PATH);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  dds_free_typeinfo (wr_ti);
  dds_free_typeinfo (rd_ti);
  return assignable;
}

/* The assignability check refuses each pair in both directions with a
   reason of its own, with either set of rules and either interpretation
   of strong assignability, also in the topic key. A bitmask and an integer
   outside a collection, and equal collections, remain assignable. */
CU_Test (ddsc_xtypes_assignability, bitmask_collections_refused)
{
  const dds_topic_descriptor_t *controls[][2] = {
    { BC(MemberU), BC(MemberB) }, { BC(SeqU), BC(AliasElemU) }, { BC(SeqB), BC(AliasSeqB) }
  };
  for (int rules_1_4 = 0; rules_1_4 <= 1; rules_1_4++)
  {
    dds_entity_t domain;
    const dds_entity_t pp = create_participant_config (DDS_DOMAINID_PUB, rules_1_4 ? XTYPES_1_4_BETA1_CONFIG : "", &domain);
    struct ddsi_domaingv *gv = get_domaingv (pp);
    /* Topics make the types known in the type library */
    const dds_topic_descriptor_t *descs[2 * sizeof (bmcoll_refused) / sizeof (bmcoll_refused[0]) + 2 * sizeof (controls) / sizeof (controls[0])];
    size_t ndescs = 0;
    for (size_t i = 0; i < sizeof (bmcoll_refused) / sizeof (bmcoll_refused[0]); i++)
    {
      descs[ndescs++] = bmcoll_refused[i].u;
      descs[ndescs++] = bmcoll_refused[i].b;
    }
    for (size_t i = 0; i < sizeof (controls) / sizeof (controls[0]); i++)
    {
      descs[ndescs++] = controls[i][0];
      descs[ndescs++] = controls[i][1];
    }
    for (size_t i = 0; i < ndescs; i++)
    {
      char topic_name[100];
      create_unique_topic_name ("ddsc_xtypes_assignability", topic_name, sizeof (topic_name));
      CU_ASSERT_GT_FATAL (dds_create_topic (pp, descs[i], topic_name, NULL, NULL), 0);
    }
    for (int strict = 0; strict <= 1; strict++)
    {
      const enum ddsi_strong_assignability strong = strict ? DDSI_STRONG_ASSIGNABILITY_STRICT : DDSI_STRONG_ASSIGNABILITY_RELAXED;
      for (size_t i = 0; i < sizeof (bmcoll_refused) / sizeof (bmcoll_refused[0]); i++)
      {
        for (int dir = 0; dir <= 1; dir++)
        {
          const dds_topic_descriptor_t *rd = dir ? bmcoll_refused[i].b : bmcoll_refused[i].u;
          const dds_topic_descriptor_t *wr = dir ? bmcoll_refused[i].u : bmcoll_refused[i].b;
          tprintf ("%s, %s: %s reading %s\n", rules_1_4 ? "xtypes-1.4-beta1" : "xtypes-1.3", strict ? "strict" : "relaxed", rd->m_typename, wr->m_typename);
          struct ddsi_non_assignability_reason reason;
          CU_ASSERT (!bmcoll_assignable (gv, rd, wr, strong, &reason));
          CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_ELEMENT_FRAMING);
          CU_ASSERT (strstr (reason.path, "[]") != NULL);
          CU_ASSERT (strstr (reason.detail, "XCDR2 framing") != NULL);
        }
        /* Each type is assignable from itself */
        struct ddsi_non_assignability_reason reason;
        CU_ASSERT (bmcoll_assignable (gv, bmcoll_refused[i].b, bmcoll_refused[i].b, strong, &reason));
        CU_ASSERT (bmcoll_assignable (gv, bmcoll_refused[i].u, bmcoll_refused[i].u, strong, &reason));
      }
      for (size_t i = 0; i < sizeof (controls) / sizeof (controls[0]); i++)
      {
        struct ddsi_non_assignability_reason reason;
        CU_ASSERT (bmcoll_assignable (gv, controls[i][0], controls[i][1], strong, &reason));
        CU_ASSERT (bmcoll_assignable (gv, controls[i][1], controls[i][0], strong, &reason));
      }
    }
    CU_ASSERT_EQ (dds_delete (domain), DDS_RETCODE_OK);
  }
}

static void sample_init_bmcoll_member (void *ptr)
{
  XSpaceBmColl_MemberU *wr = ptr;
  *wr = (XSpaceBmColl_MemberU) { .c = XSpaceBmColl_F1 | XSpaceBmColl_F31, .after = 77 };
}

static void sample_check_bmcoll_member (void *wrptr, void *rdptr)
{
  const XSpaceBmColl_MemberU *wr = wrptr;
  const XSpaceBmColl_MemberB *rd = rdptr;
  CU_ASSERT_EQ (rd->c, wr->c);
  CU_ASSERT_EQ (rd->after, wr->after);
}

/* Readers and writers of such collections in two domain instances do not
   match, whichever rules either uses, while a bitmask member still matches
   an integer member and the data arrive */
CU_Test (ddsc_xtypes_assignability, bitmask_collections_no_match, .timeout = 60)
{
  const size_t pairs[] = { 0, 1, 2, 8 };
  for (size_t i = 0; i < sizeof (pairs) / sizeof (pairs[0]); i++)
  {
    check_assignability_rules_setting (bmcoll_refused[pairs[i]].u, bmcoll_refused[pairs[i]].b, NULL, false, false, 0, 0);
    check_assignability_rules_setting (bmcoll_refused[pairs[i]].b, bmcoll_refused[pairs[i]].u, NULL, false, false, 0, 0);
  }
  check_assignability_rules_setting (BC(MemberB), BC(MemberU), NULL, true, true, sample_init_bmcoll_member, sample_check_bmcoll_member);
}
#undef BC
