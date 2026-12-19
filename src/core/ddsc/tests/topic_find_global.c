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

#include "dds/dds.h"
#include "dds/ddsc/dds_public_dynamic_type.h"
#include "dds/ddsrt/process.h"
#include "dds/ddsrt/threads.h"
#include "dds/ddsrt/environ.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/hopscotch.h"
#include "dds/ddsi/ddsi_entity_index.h"
#include "dds/ddsi/ddsi_entity.h"
#include "dds/ddsi/ddsi_topic.h"
#include "ddsi__typelib.h"
#include "ddsi__whc.h"
#include "ddsi__xt_impl.h"
#include "dds__entity.h"

#include "test_common.h"

#define DDS_DOMAINID1 0
#define DDS_DOMAINID2 1
#define DDS_DOMAINID3 2

#define DDS_CONFIG_NO_PORT_GAIN "${CYCLONEDDS_URI}${CYCLONEDDS_URI:+,}<Discovery><ExternalDomainId>0</ExternalDomainId><EnableTopicDiscoveryEndpoints>true</EnableTopicDiscoveryEndpoints></Discovery>"

static dds_entity_t g_domain1 = 0;
static dds_entity_t g_participant1 = 0;
static dds_entity_t g_domain_remote1 = 0;
static dds_entity_t g_domain_remote2 = 0;

ddsrt_atomic_uint32_t g_stop;

#define MAX_NAME_SIZE (100)

static void topic_find_global_init (void)
{
  /* Domains for pub and sub use a different domain id, but the portgain setting
         * in configuration is 0, so that both domains will map to the same port number.
         * This allows to create two domains in a single test process. */
  char * conf = ddsrt_expand_envvars (DDS_CONFIG_NO_PORT_GAIN, DDS_DOMAINID1);
  g_domain1 = dds_create_domain (DDS_DOMAINID1, conf);
  CU_ASSERT_GT_FATAL (g_domain1, 0);
  dds_free (conf);
  conf = ddsrt_expand_envvars (DDS_CONFIG_NO_PORT_GAIN, DDS_DOMAINID2);
  g_domain_remote1 = dds_create_domain (DDS_DOMAINID2, conf);
  CU_ASSERT_GT_FATAL (g_domain_remote1, 0);
  dds_free (conf);
  conf = ddsrt_expand_envvars (DDS_CONFIG_NO_PORT_GAIN, DDS_DOMAINID3);
  g_domain_remote2 = dds_create_domain (DDS_DOMAINID3, conf);
  CU_ASSERT_GT_FATAL (g_domain_remote2, 0);
  dds_free (conf);

  g_participant1 = dds_create_participant (DDS_DOMAINID1, NULL, NULL);
  CU_ASSERT_GT_FATAL (g_participant1, 0);
}

static void topic_find_global_fini (void)
{
  dds_delete (g_domain1);
  dds_delete (g_domain_remote1);
  dds_delete (g_domain_remote2);
}

static void create_remote_topic (char * topic_name_remote)
{
  dds_entity_t participant_remote = dds_create_participant (DDS_DOMAINID2, NULL, NULL);
  CU_ASSERT_GT_FATAL (participant_remote, 0);

  create_unique_topic_name ("ddsc_topic_find_remote", topic_name_remote, MAX_NAME_SIZE);
  dds_entity_t topic_remote = dds_create_topic (participant_remote, &Space_Type1_desc, topic_name_remote, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_remote, 0);
}

static void wait_for_remote_topic (char * topic_name_remote)
{
  dds_entity_t topic_rd = dds_create_reader (g_participant1, DDS_BUILTIN_TOPIC_DCPSTOPIC, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_rd, 0);
  dds_time_t t_exp = dds_time () + DDS_SECS (10);
  bool seen = false;
  do
  {
    void *raw[1] = { 0 };
    dds_sample_info_t sample_info[1];
    dds_return_t n;
    while ((n = dds_take (topic_rd, raw, sample_info, 1, 1)) > 0)
    {
      if (sample_info[0].valid_data && !strcmp (((dds_builtintopic_topic_t *) raw[0])->topic_name, topic_name_remote))
        seen = true;
      dds_return_loan (topic_rd, raw, n);
    }
    dds_sleepfor (DDS_MSECS (10));
  }
  while (!seen && dds_time () < t_exp);
}

static dds_typeinfo_t *get_desc_typeinfo (const dds_topic_descriptor_t *desc)
{
  ddsi_typeinfo_t *type_info = ddsi_typeinfo_deser (desc->type_information.data, desc->type_information.sz);
  CU_ASSERT_NEQ_FATAL (type_info, NULL);
  return (dds_typeinfo_t *) type_info;
}

CU_TheoryDataPoints (ddsc_topic_find_global, definition_without_type_information) = {
  CU_DataPoints (bool, false, true)
};

CU_Theory ((bool has_complete_id), ddsc_topic_find_global, definition_without_type_information)
{
  const dds_entity_t domain = test_create_domain_from_env (0, "<Discovery><Tag>lookup_no_typeinfo_${CYCLONEDDS_PID}</Tag></Discovery>");
  CU_ASSERT_GT_FATAL (domain, 0);
  const dds_entity_t pp = dds_create_participant (0, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  struct ddsi_domaingv *gv = get_domaingv (pp);
  const dds_entity_t local = dds_create_topic (pp, &Space_Type1_desc, "known_type", NULL, NULL);
  CU_ASSERT_GT_FATAL (local, 0);
  ddsi_typeinfo_t *info;
  CU_ASSERT_EQ_FATAL (dds_get_typeinfo (local, &info), DDS_RETCODE_OK);
  const ddsi_typeid_t *id = ddsi_typeinfo_complete_typeid (info);
  char name[] = "no_type_information";

  /* Current discovery requires TypeInformation, so supply the definition
     directly. Leave a matching ID behind the unset QoS presence bit. */
  dds_qos_t qos = {
    .present = DDSI_QP_TOPIC_NAME | DDSI_QP_TYPE_NAME,
    .aliased = DDSI_QP_TOPIC_NAME | DDSI_QP_TYPE_NAME,
    .topic_name = name, .type_name = "Space::Type1", .type_information = info
  };
  struct ddsi_topic_definition definition = {
    .xqos = &qos, .type_pair = ddsi_type_pair_init (NULL, has_complete_id ? id : NULL), .refc = 1, .gv = gv
  };
  ddsrt_mutex_lock (&gv->topic_defs_lock);
  ddsrt_hh_add_absent (gv->topic_defs, &definition);
  ddsrt_mutex_unlock (&gv->topic_defs_lock);

  const dds_entity_t by_type = dds_find_topic (DDS_FIND_SCOPE_GLOBAL, pp, name, info, 0);
  const dds_entity_t by_name = dds_find_topic (DDS_FIND_SCOPE_GLOBAL, pp, name, NULL, 0);

  ddsrt_mutex_lock (&gv->topic_defs_lock);
  ddsrt_hh_remove_present (gv->topic_defs, &definition);
  ddsrt_mutex_unlock (&gv->topic_defs_lock);
  ddsi_type_pair_free (definition.type_pair);

  CU_ASSERT_EQ (by_type, 0);
  if (has_complete_id)
    CU_ASSERT_GT (by_name, 0);
  else
    CU_ASSERT_EQ (by_name, DDS_RETCODE_PRECONDITION_NOT_MET);
  dds_free_typeinfo (info);
  CU_ASSERT_EQ (dds_delete (domain), DDS_RETCODE_OK);
}

CU_Test(ddsc_topic_find_global, domain, .init = topic_find_global_init, .fini = topic_find_global_fini)
{
  char topic_name_remote[MAX_NAME_SIZE];
  create_remote_topic (topic_name_remote);
  wait_for_remote_topic (topic_name_remote);

  dds_typeinfo_t *type_info = get_desc_typeinfo (&Space_Type1_desc);
  dds_entity_t topic = dds_find_topic (DDS_FIND_SCOPE_GLOBAL, g_domain1, topic_name_remote, type_info, DDS_SECS (10));
  CU_ASSERT_EQ_FATAL (topic, DDS_RETCODE_BAD_PARAMETER);
  dds_free_typeinfo (type_info);
}

CU_Test(ddsc_topic_find_global, participant, .init = topic_find_global_init, .fini = topic_find_global_fini)
{
  char topic_name_remote[MAX_NAME_SIZE];
  create_remote_topic (topic_name_remote);
  wait_for_remote_topic (topic_name_remote);

  dds_typeinfo_t *type_info = get_desc_typeinfo (&Space_Type1_desc);
  /* Discovery supplied the type ID. Polling for the topic must leave the
     complete type unresolved until a caller permits a lookup request. */
  CU_ASSERT_EQ_FATAL (dds_find_topic (DDS_FIND_SCOPE_GLOBAL, g_participant1, topic_name_remote, type_info, 0), DDS_RETCODE_TIMEOUT);
  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  ddsrt_mutex_lock (&gv->typelib_lock);
  const struct ddsi_type *type = ddsi_type_lookup_locked (gv, ddsi_typeinfo_complete_typeid (type_info));
  CU_ASSERT_NEQ (type, NULL);
  if (type)
  {
    CU_ASSERT_EQ (type->state, DDSI_TYPE_UNRESOLVED);
    CU_ASSERT_EQ (type->request_seqno, 0);
  }
  ddsrt_mutex_unlock (&gv->typelib_lock);

  dds_entity_t topic = dds_find_topic (DDS_FIND_SCOPE_GLOBAL, g_participant1, topic_name_remote, type_info, DDS_SECS (10));
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_free_typeinfo (type_info);
}

enum topic_thread_state {
  INIT,
  DONE,
  STOPPED
};

struct create_topic_thread_arg
{
  bool remote;
  ddsrt_atomic_uint32_t state;
  uint32_t num_tp;
  dds_entity_t pp;
  char topic_name_prefix[MAX_NAME_SIZE];
  const dds_topic_descriptor_t *topic_desc;
};

static void set_topic_name (char *name, size_t size, const char *prefix, uint32_t index)
{
  snprintf (name, size, "%s_%u", prefix, index);
}

static uint32_t topics_thread (void *a)
{
  char topic_name[MAX_NAME_SIZE + 11];
  struct create_topic_thread_arg *arg = (struct create_topic_thread_arg *) a;
  dds_entity_t *topics = ddsrt_malloc (arg->num_tp * sizeof (*topics));

  /* create topics */
  tprintf ("%s topics thread: creating %u topics with prefix %s\n", arg->remote ? "remote" : "local", arg->num_tp, arg->topic_name_prefix);
  for (uint32_t t = 0; t < arg->num_tp; t++)
  {
    set_topic_name (topic_name, sizeof (topic_name), arg->topic_name_prefix, t);
    topics[t] = dds_create_topic (arg->pp, arg->topic_desc, topic_name, NULL, NULL);
    CU_ASSERT_GT_FATAL (topics[t], 0);
  }
  ddsrt_atomic_st32 (&arg->state, DONE);
  tprintf ("%s topics thread: finished creating topics with prefix %s\n", arg->remote ? "remote" : "local", arg->topic_name_prefix);

  /* wait for stop signal */
  while (!ddsrt_atomic_ld32 (&g_stop))
    dds_sleepfor (DDS_MSECS (10));

  /* delete topics */
  for (uint32_t t = 0; t < arg->num_tp; t++)
  {
    dds_return_t ret = dds_delete (topics[t]);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    dds_sleepfor (DDS_MSECS (1));
  }
  ddsrt_atomic_st32 (&arg->state, STOPPED);
  tprintf ("%s topics thread: deleted topics with prefix %s\n", arg->remote ? "remote" : "local", arg->topic_name_prefix);
  ddsrt_free (topics);
  return 0;
}

static dds_return_t topics_thread_state (struct create_topic_thread_arg *arg, uint32_t desired_state, dds_duration_t timeout)
{
  const dds_time_t abstimeout = dds_time () + timeout;
  while (dds_time () < abstimeout && ddsrt_atomic_ld32 (&arg->state) != desired_state)
    dds_sleepfor (DDS_MSECS (10));
  return ddsrt_atomic_ld32 (&arg->state) == desired_state ? DDS_RETCODE_OK : DDS_RETCODE_TIMEOUT;
}

CU_TheoryDataPoints (ddsc_topic_find_global, find_delete_topics) = {
    CU_DataPoints (uint32_t,     1,  5,  0,  5), /* number of local participants */
    CU_DataPoints (uint32_t,     1,  0,  5,  5), /* number of remote participants */
    CU_DataPoints (uint32_t,     1, 50, 50, 50), /* number of topics per participant */
};

CU_Theory ((uint32_t num_local_pp, uint32_t num_remote_pp, uint32_t num_tp), ddsc_topic_find_global, find_delete_topics, .init = topic_find_global_init, .fini = topic_find_global_fini, .timeout = 60)
{
  tprintf("ddsc_topic_find_global.find_delete_topics: %u/%u local/remote participants, %u topics\n", num_local_pp, num_remote_pp, num_tp);
  dds_return_t ret;
  dds_entity_t participant_remote = dds_create_participant (DDS_DOMAINID2, NULL, NULL);
  CU_ASSERT_GT_FATAL (participant_remote, 0);
  ddsrt_atomic_st32 (&g_stop, 0);
  char topic_name[MAX_NAME_SIZE + 10];

  /* Start threads that create topics on local and remote participant] */
  struct create_topic_thread_arg *create_args = ddsrt_malloc ((num_local_pp + num_remote_pp) * sizeof (*create_args));
  for (uint32_t n = 0; n < num_local_pp + num_remote_pp; n++)
  {
    bool remote = n >= num_local_pp;
    create_args[n].remote = remote;
    ddsrt_atomic_st32 (&create_args[n].state, INIT);
    create_args[n].num_tp = num_tp;
    create_args[n].pp = remote ? participant_remote : g_participant1;
    create_unique_topic_name ("ddsc_topic_find_global", create_args[n].topic_name_prefix, MAX_NAME_SIZE);
    create_args[n].topic_desc = (n % 3) ? (n % 3 == 1 ? &Space_Type2_desc : &Space_Type3_desc) : &Space_Type1_desc;

    ddsrt_thread_t thread_id;
    ddsrt_threadattr_t thread_attr;
    ddsrt_threadattr_init (&thread_attr);
    ret = ddsrt_thread_create (&thread_id, "create_topic", &thread_attr, topics_thread, &create_args[n]);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  }

  /* wait for all created topics to be found */
  tprintf ("find topics\n");
  for (uint32_t n = 0; n < num_local_pp + num_remote_pp; n++)
  {
    // wait for thread to finish creating topic
    ret = topics_thread_state (&create_args[n], DONE, DDS_MSECS (10000));
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

    dds_typeinfo_t *type_info = get_desc_typeinfo (create_args[n].topic_desc);
    for (uint32_t t = 0; t < create_args[n].num_tp; t++)
    {
      set_topic_name (topic_name, sizeof (topic_name), create_args[n].topic_name_prefix, t);
      dds_entity_t topic = dds_find_topic (DDS_FIND_SCOPE_GLOBAL, g_participant1, topic_name, (dds_typeinfo_t *) type_info, DDS_SECS (5));
      CU_ASSERT_GT_FATAL (topic, 0);
    }

    ddsi_typeinfo_fini (type_info);
    ddsrt_free (type_info);
  }

  /* Stop threads (which will delete their topics) and keep looking
     for these topics (we're not interested in the result) */
  ddsrt_atomic_st32 (&g_stop, 1);
  const dds_time_t abstimeout = dds_time () + DDS_MSECS (500);
  uint32_t t = 0;
  do
  {
    set_topic_name (topic_name, sizeof (topic_name), create_args->topic_name_prefix, t);
    (void) dds_find_topic (DDS_FIND_SCOPE_PARTICIPANT, g_participant1, topic_name, NULL, 0);
    (void) dds_find_topic (DDS_FIND_SCOPE_PARTICIPANT, g_participant1, topic_name, NULL, DDS_MSECS (1));
    (void) dds_find_topic (DDS_FIND_SCOPE_GLOBAL, g_participant1, topic_name, NULL, 0);
    (void) dds_find_topic (DDS_FIND_SCOPE_GLOBAL, g_participant1, topic_name, NULL, DDS_MSECS (1));
    dds_sleepfor (DDS_MSECS (1));
    if (++t == num_local_pp + num_remote_pp)
      t = 0;
  } while (dds_time () < abstimeout);

  /* Cleanup */
  for (uint32_t n = 0; n < num_local_pp + num_remote_pp; n++)
  {
    ret = topics_thread_state (&create_args[n], STOPPED, DDS_SECS (20));
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  }
  ddsrt_free (create_args);
}

CU_Test (ddsc_topic_find_global, same_name, .init = topic_find_global_init, .fini = topic_find_global_fini, .timeout = 30)
{
  dds_entity_t participant_remote1 = dds_create_participant (DDS_DOMAINID2, NULL, NULL);
  CU_ASSERT_GT_FATAL (participant_remote1, 0);
  dds_entity_t participant_remote2 = dds_create_participant (DDS_DOMAINID3, NULL, NULL);
  CU_ASSERT_GT_FATAL (participant_remote2, 0);

  /* create 2 topics with same name, different type */
  char topic_name[MAX_NAME_SIZE];
  create_unique_topic_name ("ddsc_topic_find_global_same_name", topic_name, MAX_NAME_SIZE);
  dds_entity_t topic_remote1 = dds_create_topic (participant_remote1, &Space_Type1_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_remote1, 0);
  dds_entity_t topic_remote2 = dds_create_topic (participant_remote2, &Space_Type2_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_remote2, 0);

  /* Wait for both topics to be discovered */
  dds_entity_t topic_rd = dds_create_reader (g_participant1, DDS_BUILTIN_TOPIC_DCPSTOPIC, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_rd, 0);
  dds_time_t t_exp = dds_time () + DDS_SECS (10);
  uint32_t seen = 0;
  do
  {
    void *raw[1] = { 0 };
    dds_sample_info_t sample_info[1];
    dds_return_t n;
    while ((n = dds_take (topic_rd, raw, sample_info, 1, 1)) > 0)
    {
      if (sample_info[0].valid_data && !strcmp (((dds_builtintopic_topic_t *) raw[0])->topic_name, topic_name))
        seen++;
      dds_return_loan (topic_rd, raw, n);
    }
    dds_sleepfor (DDS_MSECS (10));
  }
  while (seen < 2 && dds_time () < t_exp);

  ddsi_typeinfo_t *typeinfo1, *typeinfo2;
  dds_return_t ret;
  ret = dds_get_typeinfo (topic_remote1, &typeinfo1);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_get_typeinfo (topic_remote2, &typeinfo2);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  /* Neither definition has been created locally yet. A name-only lookup
     must use the type information from whichever remote definition it finds. */
  dds_entity_t any_topic = dds_find_topic (DDS_FIND_SCOPE_GLOBAL, g_participant1, topic_name, NULL, DDS_SECS (5));
  CU_ASSERT_GT_FATAL (any_topic, 0);
  ddsi_typeinfo_t *any_typeinfo;
  CU_ASSERT_EQ_FATAL (dds_get_typeinfo (any_topic, &any_typeinfo), DDS_RETCODE_OK);
  CU_ASSERT (ddsi_typeinfo_equal (any_typeinfo, typeinfo1, DDSI_TYPE_IGNORE_DEPS) ||
             ddsi_typeinfo_equal (any_typeinfo, typeinfo2, DDSI_TYPE_IGNORE_DEPS));
  dds_free_typeinfo (any_typeinfo);
  CU_ASSERT_EQ_FATAL (dds_delete (any_topic), DDS_RETCODE_OK);

  dds_entity_t topic1 = dds_find_topic (DDS_FIND_SCOPE_GLOBAL, g_participant1, topic_name, typeinfo1, DDS_SECS (5));
  CU_ASSERT_GT_FATAL (topic1, 0);
  dds_entity_t topic2 = dds_find_topic (DDS_FIND_SCOPE_GLOBAL, g_participant1, topic_name, typeinfo2, DDS_SECS (5));
  CU_ASSERT_GT_FATAL (topic2, 0);

  dds_free_typeinfo (typeinfo1);
  dds_free_typeinfo (typeinfo2);
}

/* Appendable struct "R" { int32 v; } in participant PP, followed by a member
   that is a final struct with external pairs of the previous level nested
   DEPTH levels deep, starting from an empty struct, if DEPTH > 0 */
static dds_dynamic_type_t unsupported_type_r (dds_entity_t pp, int depth)
{
  dds_dynamic_type_t r = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "R" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&r, DDS_DYNAMIC_TYPE_EXT_APPENDABLE), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&r, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "v")), DDS_RETCODE_OK);
  if (depth == 0)
    return r;
  dds_dynamic_type_t l = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "X0" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&l, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  for (int k = 1; k <= depth; k++)
  {
    char name[20];
    (void) snprintf (name, sizeof (name), "X%d", k);
    dds_dynamic_type_t n = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&n, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
    for (int i = 0; i < 2; i++)
    {
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&n, DDS_DYNAMIC_MEMBER (dds_dynamic_type_ref (&l), i ? "b" : "a")), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_external (&n, DDS_DYNAMIC_MEMBER_ID_AUTO, true), DDS_RETCODE_OK);
    }
    dds_dynamic_type_unref (&l);
    l = n;
  }
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&r, DDS_DYNAMIC_MEMBER (l, "m")), DDS_RETCODE_OK);
  return r;
}

static void wait_for_matched (dds_entity_t entity, uint32_t status)
{
  CU_ASSERT_EQ_FATAL (dds_set_status_mask (entity, status), DDS_RETCODE_OK);
  const dds_entity_t ws = dds_create_waitset (DDS_CYCLONEDDS_HANDLE);
  CU_ASSERT_GT_FATAL (ws, 0);
  CU_ASSERT_EQ_FATAL (dds_waitset_attach (ws, entity, 0), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_waitset_wait (ws, NULL, 0, DDS_SECS (10)), 1);
  CU_ASSERT_EQ (dds_delete (ws), DDS_RETCODE_OK);
}

/* A remote type for which no topic can be created locally, because a value
   needs too many external objects, is still a type: the type library
   resolves it and it matches local endpoints of a type that can read it,
   but finding the topic fails cleanly, as creating a descriptor for it does.
   In the remote domain, which has the same limits, the writer has the
   instructions of the type that it is assignable to, but the type
   information of the large one, as a peer of another implementation could.
   Its empty structs have nothing in the serialized form, and both types
   have the same serialized form. */
CU_Test (ddsc_topic_find_global, unsupported_type, .init = topic_find_global_init, .fini = topic_find_global_fini, .timeout = 60)
{
  const dds_entity_t participant_remote = dds_create_participant (DDS_DOMAINID2, NULL, NULL);
  CU_ASSERT_GT_FATAL (participant_remote, 0);
  struct ddsi_domaingv *gv_remote = get_domaingv (participant_remote);
  struct ddsi_domaingv *gv = get_domaingv (g_participant1);

  /* the large type, refused by the type builder */
  dds_dynamic_type_t large = unsupported_type_r (participant_remote, 16);
  dds_typeinfo_t *large_ti;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&large, &large_ti), DDS_RETCODE_OK);
  const ddsi_typeid_t *large_id = ddsi_typeinfo_complete_typeid (large_ti);
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participant_remote, large_ti, 0, &desc), DDS_RETCODE_UNSUPPORTED);
  unsigned char *large_tinfo, *large_tmap;
  uint32_t large_tinfo_sz, large_tmap_sz;
  {
    struct ddsi_type *t = ddsi_type_lookup (gv_remote, large_id);
    CU_ASSERT_NEQ_FATAL (t, NULL);
    CU_ASSERT_EQ_FATAL (ddsi_type_get_typeinfo_ser (gv_remote, t, &large_tinfo, &large_tinfo_sz), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (ddsi_type_get_typemap_ser (gv_remote, t, &large_tmap, &large_tmap_sz), DDS_RETCODE_OK);
  }

  /* the small type, of which the descriptor has the instructions for the
     writer */
  dds_dynamic_type_t small_remote = unsupported_type_r (participant_remote, 0);
  dds_typeinfo_t *small_ti;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&small_remote, &small_ti), DDS_RETCODE_OK);
  dds_topic_descriptor_t *small_desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participant_remote, small_ti, 0, &small_desc), DDS_RETCODE_OK);
  const dds_topic_descriptor_t writer_desc = {
    .m_size = small_desc->m_size, .m_align = small_desc->m_align, .m_flagset = small_desc->m_flagset,
    .m_nkeys = small_desc->m_nkeys, .m_typename = small_desc->m_typename, .m_keys = small_desc->m_keys,
    .m_nops = small_desc->m_nops, .m_ops = small_desc->m_ops, .m_meta = small_desc->m_meta,
    .type_information = { .data = large_tinfo, .sz = large_tinfo_sz },
    .type_mapping = { .data = large_tmap, .sz = large_tmap_sz },
    .restrict_data_representation = small_desc->restrict_data_representation
  };
  char topic_name[MAX_NAME_SIZE];
  create_unique_topic_name ("ddsc_topic_find_global_unsupported", topic_name, sizeof (topic_name));
  const dds_entity_t topic_remote = dds_create_topic (participant_remote, &writer_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_remote, 0);
  {
    dds_typeinfo_t *ti;
    CU_ASSERT_EQ_FATAL (dds_get_typeinfo (topic_remote, &ti), DDS_RETCODE_OK);
    CU_ASSERT (ddsi_typeid_compare (ddsi_typeinfo_complete_typeid (ti), large_id) == 0);
    dds_free_typeinfo (ti);
  }
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (1));
  const dds_entity_t writer = dds_create_writer (participant_remote, topic_remote, qos, NULL);
  CU_ASSERT_GT_FATAL (writer, 0);
  wait_for_remote_topic (topic_name);

  /* finding the topic resolves the type, which the type builder refuses */
  CU_ASSERT_EQ (dds_find_topic (DDS_FIND_SCOPE_GLOBAL, g_participant1, topic_name, NULL, DDS_SECS (10)), DDS_RETCODE_UNSUPPORTED);
  CU_ASSERT_EQ (dds_find_topic (DDS_FIND_SCOPE_GLOBAL, g_participant1, topic_name, large_ti, DDS_SECS (10)), DDS_RETCODE_UNSUPPORTED);
  {
    struct ddsi_type *t = ddsi_type_lookup (gv, large_id);
    CU_ASSERT_NEQ_FATAL (t, NULL);
    CU_ASSERT (ddsi_type_resolved (gv, t, DDSI_TYPE_INCLUDE_DEPS));
  }
  CU_ASSERT_EQ (dds_create_topic_descriptor (DDS_FIND_SCOPE_GLOBAL, g_participant1, large_ti, DDS_SECS (10), &desc), DDS_RETCODE_UNSUPPORTED);

  /* a reader of the small type matches the writer and reads its data */
  dds_dynamic_type_t small = unsupported_type_r (g_participant1, 0);
  dds_typeinfo_t *ti;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&small, &ti), DDS_RETCODE_OK);
  dds_topic_descriptor_t *reader_desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant1, ti, 0, &reader_desc), DDS_RETCODE_OK);
  const dds_entity_t topic = dds_create_topic (g_participant1, reader_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  const dds_entity_t reader = dds_create_reader (g_participant1, topic, qos, NULL);
  CU_ASSERT_GT_FATAL (reader, 0);
  wait_for_matched (reader, DDS_SUBSCRIPTION_MATCHED_STATUS);
  wait_for_matched (writer, DDS_PUBLICATION_MATCHED_STATUS);
  const int32_t sample = 1234;
  CU_ASSERT_EQ_FATAL (dds_write (writer, &sample), DDS_RETCODE_OK);
  wait_for_matched (reader, DDS_DATA_AVAILABLE_STATUS);
  void *raw = NULL;
  dds_sample_info_t si;
  CU_ASSERT_EQ_FATAL (dds_take (reader, &raw, &si, 1, 1), 1);
  CU_ASSERT (si.valid_data);
  CU_ASSERT_EQ (*(const int32_t *) raw, 1234);
  CU_ASSERT_EQ (dds_return_loan (reader, &raw, 1), DDS_RETCODE_OK);

  dds_delete_qos (qos);
  dds_delete_topic_descriptor (reader_desc);
  dds_free_typeinfo (ti);
  dds_dynamic_type_unref (&small);
  dds_delete_topic_descriptor (small_desc);
  dds_free_typeinfo (small_ti);
  dds_dynamic_type_unref (&small_remote);
  ddsrt_free (large_tinfo);
  ddsrt_free (large_tmap);
  dds_free_typeinfo (large_ti);
  dds_dynamic_type_unref (&large);
}
