// Copyright(c) 2006 to 2021 ZettaScale Technology and others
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
#include <stdlib.h>

#include "dds/ddsrt/bswap.h"
#include "dds/ddsrt/cdtors.h"
#include "dds/ddsrt/misc.h"
#include "dds/ddsrt/process.h"
#include "dds/ddsrt/threads.h"
#include "dds/ddsrt/environ.h"
#include "dds/ddsrt/atomics.h"
#include "dds/ddsrt/time.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/hopscotch.h"
#include "dds/ddsrt/string.h"
#include "dds/ddsi/ddsi_entity.h"
#include "dds/ddsi/ddsi_entity_index.h"
#include "dds/ddsi/ddsi_endpoint.h"
#include "dds/ddsi/ddsi_proxy_endpoint.h"
#include "dds/ddsi/ddsi_qosmatch.h"
#include "dds/ddsi/ddsi_xqos.h"
#include "dds/ddsi/ddsi_serdata.h"
#include "ddsi__typelib.h"
#include "ddsi__typewrap.h"
#include "ddsi__typelookup.h"
#include "ddsi__endpoint_match.h"
#include "ddsi__plist.h"
#include "ddsi__protocol.h"
#include "ddsi__vendor.h"
#include "ddsi__xt_impl.h"
#include "ddsi__addrset.h"
#include "ddsi__proxy_participant.h"
#include "ddsi__topic.h"
#include "dds/dds.h"
#include "dds/version.h"
#include "dds__domain.h"
#include "dds__entity.h"

#include "test_common.h"
#include "xtypes_common.h"
#include "config_env.h"
#include "XSpace.h"
#include "RecursiveVectors.h"
#include "legacy_scc_descriptors.h"
#include "recursive_vectors.h"

#define DDS_DOMAINID_PUB 0
#define DDS_DOMAINID_SUB 1
/* Run in isolation so we can check the type library state in the test */
#define DDS_CONFIG "${CYCLONEDDS_URI}${CYCLONEDDS_URI:+,}" \
  "<Discovery><ExternalDomainId>0</ExternalDomainId>" \
  "<Tag>ddsc_typelookup_${CYCLONEDDS_PID}</Tag></Discovery>"

static dds_entity_t g_domain1 = 0;
static dds_entity_t g_participant1 = 0;
static dds_entity_t g_publisher1 = 0;

static dds_entity_t g_domain2 = 0;
static dds_entity_t g_participant2 = 0;
static dds_entity_t g_subscriber2 = 0;

enum scc_reply_alloc_failure {
  SCC_REPLY_ALLOC_NONE,
  SCC_REPLY_ALLOC_RETAINED_REFS,
  SCC_REPLY_ALLOC_CACHE_ENTRY,
  SCC_REPLY_ALLOC_MINIMAL_SUFFIX
};

/* Match the private cache entry's allocation without exposing a production
   test hook. Only allocations after the import releases its slot references
   are eligible, leaving the reply handler as the component's sole owner. */
struct scc_reply_cache_entry_layout {
  struct DDS_XTypes_StronglyConnectedComponentId scc_id;
  dds_return_t ret;
  bool complete;
};

static ddsrt_thread_local struct {
  enum scc_reply_alloc_failure mode;
  struct ddsi_domaingv *gv;
  const struct DDS_XTypes_TypeIdentifier *scc_type_id;
  uint32_t skip_malloc_matches;
  bool failed;
} scc_reply_alloc_failure;

static ddsrt_thread_local const struct ddsi_type *fail_validation_for_type;

static void *scc_reply_test_malloc (size_t size)
{
  /* The validator collects the member IDs once the complete member array
     has been populated. Fail that allocation for this TypeObject only. */
  const struct ddsi_type *type = fail_validation_for_type;
  if (type != NULL && type->state == DDSI_TYPE_COMPLETING && type->xt._d == DDS_XTypes_TK_STRUCTURE &&
      type->xt._u.structure.members.length == 3 && type->xt._u.structure.members.seq != NULL &&
      type->xt._u.structure.members.seq[2].type != NULL && size == 3 * sizeof (DDS_XTypes_MemberId))
  {
    fail_validation_for_type = NULL;
    return NULL;
  }
  if (scc_reply_alloc_failure.mode == SCC_REPLY_ALLOC_CACHE_ENTRY &&
      size == sizeof (struct scc_reply_cache_entry_layout))
  {
    const struct ddsi_type *cache_type = ddsi_type_lookup_locked_impl (
        scc_reply_alloc_failure.gv, scc_reply_alloc_failure.scc_type_id);
    if (cache_type != NULL && cache_type->scc != NULL && cache_type->scc->active && cache_type->scc->refc == 1)
    {
      if (scc_reply_alloc_failure.skip_malloc_matches > 0)
        scc_reply_alloc_failure.skip_malloc_matches--;
      else
      {
        scc_reply_alloc_failure.mode = SCC_REPLY_ALLOC_NONE;
        scc_reply_alloc_failure.failed = true;
        return NULL;
      }
    }
  }
  return malloc (size);
}

static void *scc_reply_test_calloc (size_t count, size_t size)
{
  if (scc_reply_alloc_failure.mode == SCC_REPLY_ALLOC_RETAINED_REFS &&
      count == 2 && size == sizeof (struct ddsi_type *))
  {
    scc_reply_alloc_failure.mode = SCC_REPLY_ALLOC_NONE;
    scc_reply_alloc_failure.failed = true;
    return NULL;
  }
  return calloc (count, size);
}

static void *scc_reply_test_realloc (void *ptr, size_t size)
{
  if (scc_reply_alloc_failure.mode == SCC_REPLY_ALLOC_MINIMAL_SUFFIX &&
      size == 4 * sizeof (struct ddsi_type *))
  {
    const struct ddsi_type *type = ddsi_type_lookup_locked_impl (
        scc_reply_alloc_failure.gv, scc_reply_alloc_failure.scc_type_id);
    if (type != NULL && type->scc != NULL && ptr == type->scc->types &&
        !type->scc->active && type->scc->n_types == 3 &&
        type->state == DDSI_TYPE_PARTIAL_RESOLVED &&
        type->xt._d == DDS_XTypes_TK_STRUCTURE && type->xt._u.structure.members.length == 1)
    {
      const struct ddsi_type *seq = type->xt._u.structure.members.seq[0].type;
      /* Fail while installing the second slot, only after the first slot has
         installed its sequence dependency leading back into this component. */
      if (seq != NULL && seq->xt.kind == DDSI_TYPEID_KIND_PLAIN_COLLECTION_MINIMAL &&
          seq->xt._d == DDS_XTypes_TK_SEQUENCE && seq->scc == type->scc &&
          seq->xt._u.seq.c.element_type == type->scc->types[1])
      {
        scc_reply_alloc_failure.mode = SCC_REPLY_ALLOC_NONE;
        scc_reply_alloc_failure.failed = true;
        return NULL;
      }
    }
  }
  return realloc (ptr, size);
}

static void set_scc_reply_alloc_failure (
    enum scc_reply_alloc_failure mode,
    struct ddsi_domaingv *gv,
    const struct DDS_XTypes_TypeIdentifier *scc_type_id)
{
  scc_reply_alloc_failure.mode = mode;
  scc_reply_alloc_failure.gv = gv;
  scc_reply_alloc_failure.scc_type_id = scc_type_id;
  /* Creating the cache precedes its first entry. On platforms where their
     sizes coincide, let the mandatory hash-table allocation succeed. */
  scc_reply_alloc_failure.skip_malloc_matches =
    sizeof (struct ddsrt_hh) == sizeof (struct scc_reply_cache_entry_layout) ? 1 : 0;
  scc_reply_alloc_failure.failed = false;
}

static bool reset_scc_reply_alloc_failure (void)
{
  const bool failed = scc_reply_alloc_failure.failed;
  memset (&scc_reply_alloc_failure, 0, sizeof (scc_reply_alloc_failure));
  return failed;
}

static void typelookup_init (void)
{
  /* Domains for pub and sub use a different domain id, but the portgain setting
         * in configuration is 0, so that both domains will map to the same port number.
         * This allows to create two domains in a single test process. */
  char *conf1 = ddsrt_expand_envvars (DDS_CONFIG, DDS_DOMAINID_PUB);
  char *conf2 = ddsrt_expand_envvars (DDS_CONFIG, DDS_DOMAINID_SUB);
  g_domain1 = dds_create_domain (DDS_DOMAINID_PUB, conf1);
  g_domain2 = dds_create_domain (DDS_DOMAINID_SUB, conf2);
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

static void typelookup_fini (void)
{
  dds_delete (g_subscriber2);
  dds_delete (g_publisher1);
  dds_delete (g_participant2);
  dds_delete (g_participant1);
  dds_delete (g_domain2);
  dds_delete (g_domain1);
}

static void typelookup_alloc_failure_init (void)
{
  /* Install the process-wide allocator before starting domain threads; only
     the calling thread's failure state changes while those threads run. */
  ddsrt_set_allocator ((ddsrt_allocation_ops_t) {
    .malloc = scc_reply_test_malloc,
    .calloc = scc_reply_test_calloc,
    .realloc = scc_reply_test_realloc
  });
  typelookup_init ();
}

static void typelookup_alloc_failure_fini (void)
{
  fail_validation_for_type = NULL;
  (void) reset_scc_reply_alloc_failure ();
  typelookup_fini ();
  ddsrt_set_allocator ((ddsrt_allocation_ops_t) { 0 });
}

static void get_type (dds_entity_t entity, ddsi_typeid_t **type_id, char **type_name, ddsi_typeid_kind_t kind)
{
  struct dds_entity *e;
  CU_ASSERT_EQ_FATAL (dds_entity_pin (entity, &e), 0);
  ddsi_thread_state_awake (ddsi_lookup_thread_state (), &e->m_domain->gv);
  struct ddsi_entity_common *ec = ddsi_entidx_lookup_guid_untyped (e->m_domain->gv.entity_index, &e->m_guid);
  CU_ASSERT_NEQ_FATAL (ec, NULL);
  if (ec->kind == DDSI_EK_PROXY_READER || ec->kind == DDSI_EK_PROXY_WRITER)
  {
    struct ddsi_generic_proxy_endpoint *gpe = (struct ddsi_generic_proxy_endpoint *)ec;
    CU_ASSERT_NEQ_FATAL (gpe, NULL);
    CU_ASSERT_NEQ_FATAL (gpe->c.type_pair, NULL);
    if (kind == DDSI_TYPEID_KIND_COMPLETE)
    {
      CU_ASSERT_NEQ_FATAL (gpe->c.type_pair->complete, NULL);
      *type_id = ddsi_typeid_dup (ddsi_type_pair_complete_id (gpe->c.type_pair));
    }
    else
    {
      CU_ASSERT_NEQ_FATAL (gpe->c.type_pair->minimal, NULL);
      *type_id = ddsi_typeid_dup (ddsi_type_pair_minimal_id (gpe->c.type_pair));
    }
    *type_name = ddsrt_strdup (gpe->c.xqos->type_name);
  }
  else if (ec->kind == DDSI_EK_READER)
  {
    struct ddsi_reader *rd = (struct ddsi_reader *) ec;
    CU_ASSERT_NEQ_FATAL (rd->c.type_pair, NULL);
    if (kind == DDSI_TYPEID_KIND_COMPLETE)
    {
      CU_ASSERT_NEQ_FATAL (rd->c.type_pair->complete, NULL);
      *type_id = ddsi_typeid_dup (ddsi_type_pair_complete_id (rd->c.type_pair));
    }
    else
    {
      CU_ASSERT_NEQ_FATAL (rd->c.type_pair->minimal, NULL);
      *type_id = ddsi_typeid_dup (ddsi_type_pair_minimal_id (rd->c.type_pair));
    }
    *type_name = ddsrt_strdup (rd->xqos->type_name);
  }
  else if (ec->kind == DDSI_EK_WRITER)
  {
    struct ddsi_writer *wr = (struct ddsi_writer *) ec;
    CU_ASSERT_NEQ_FATAL (wr->c.type_pair, NULL);
    if (kind == DDSI_TYPEID_KIND_COMPLETE)
    {
      CU_ASSERT_NEQ_FATAL (wr->c.type_pair->complete, NULL);
      *type_id = ddsi_typeid_dup (ddsi_type_pair_complete_id (wr->c.type_pair));
    }
    else
    {
      CU_ASSERT_NEQ_FATAL (wr->c.type_pair->minimal, NULL);
      *type_id = ddsi_typeid_dup (ddsi_type_pair_minimal_id (wr->c.type_pair));
    }
    *type_name = ddsrt_strdup (wr->xqos->type_name);
  }
  else
    abort ();
  ddsi_thread_state_asleep (ddsi_lookup_thread_state ());
  dds_entity_unpin (e);
}

static void print_ep (const dds_guid_t *key)
{
  tprintf ("endpoint ");
  for (size_t j = 0; j < sizeof (key->v); j++)
    printf ("%s%02x", (j == 0 || j % 4) ? "" : ":", key->v[j]);
}

typedef struct endpoint_info {
  dds_typeinfo_t *type_info;
  char *topic_name;
  char *type_name;
} endpoint_info_t;

static endpoint_info_t * find_typeid_match (dds_entity_t participant, dds_entity_t topic, ddsi_typeid_t *type_id, const char * match_topic, ddsi_typeid_kind_t kind)
{
  endpoint_info_t *result = NULL;
  dds_time_t t_start = dds_time ();
  dds_duration_t timeout = DDS_SECS (5);
  dds_entity_t reader = dds_create_reader (participant, topic, NULL, NULL);
  CU_ASSERT_GT_FATAL (reader, 0);
  do
  {
    void *ptrs[100] = { 0 };
    dds_sample_info_t info[sizeof (ptrs) / sizeof (ptrs[0])];
    int n = dds_take (reader, ptrs, info, sizeof (ptrs) / sizeof (ptrs[0]), sizeof (ptrs) / sizeof (ptrs[0]));
    for (int i = 0; i < n && result == NULL; i++)
    {
      if (info[i].valid_data)
      {
        dds_builtintopic_endpoint_t *data = ptrs[i];
        const dds_typeinfo_t *t;
        dds_return_t ret = dds_builtintopic_get_endpoint_type_info (data, &t);
        CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
        if (t != NULL)
        {
          struct ddsi_typeid_str tidstr;
          ddsi_typeid_t *tid = ddsi_typeinfo_typeid (t, kind);
          print_ep (&data->key);
          printf (" type: %s", ddsi_make_typeid_str (&tidstr, tid));
          if (!ddsi_typeid_compare (tid, type_id) && !strcmp (data->topic_name, match_topic))
          {
            printf(" match");
            // copy data from sample to our own struct
            result = ddsrt_malloc (sizeof (*result));
            result->type_info = ddsi_typeinfo_dup (t);
            result->topic_name = ddsrt_strdup (data->topic_name);
            result->type_name = ddsrt_strdup (data->type_name);
          }
          ddsi_typeid_fini (tid);
          ddsrt_free (tid);
          printf("\n");
          fflush (stdout);
        }
        else
        {
          print_ep (&data->key);
          printf (" no type\n");
          fflush (stdout);
        }
      }
    }
    if (n > 0)
    {
      dds_return_t ret = dds_return_loan (reader, ptrs, n);
      CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    }
    else
      dds_sleepfor (DDS_MSECS (20));
  }
  while (result == NULL && dds_time () - t_start <= timeout);
  return result;
}

static void endpoint_info_free (endpoint_info_t *ep_info) ddsrt_nonnull_all;

static void endpoint_info_free (endpoint_info_t *ep_info)
{
  ddsi_typeinfo_fini (ep_info->type_info);
  ddsrt_free (ep_info->type_info);
  ddsrt_free (ep_info->topic_name);
  ddsrt_free (ep_info->type_name);
  ddsrt_free (ep_info);
}

static bool reader_wait_for_data (dds_entity_t pp, dds_entity_t rd, dds_duration_t dur)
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

CU_Test(ddsc_typelookup, get_typeobj, .init = typelookup_init, .fini = typelookup_fini)
{
  char topic_name_wr[100], topic_name_rd[100];
  dds_return_t ret;

  create_unique_topic_name ("ddsc_typelookup", topic_name_wr, sizeof (topic_name_wr));
  dds_entity_t topic_wr = dds_create_topic (g_participant1, &XSpace_XType3a_desc, topic_name_wr, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_wr, 0);
  create_unique_topic_name ("ddsc_typelookup", topic_name_rd, sizeof (topic_name_rd));
  dds_entity_t topic_rd = dds_create_topic (g_participant1, &Space_Type3_desc, topic_name_rd, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_rd, 0);

  /* Topic in domain 2 with topic same name, different (incompatible) type */
  dds_entity_t topic_rd2 = dds_create_topic (g_participant2, &Space_Type1_desc, topic_name_wr, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic_rd2, 0);

  /* create a writer and reader on domain 1 */
  dds_qos_t *qos = dds_create_qos ();
  CU_ASSERT_NEQ_FATAL (qos, NULL);
  dds_entity_t writer = dds_create_writer (g_participant1, topic_wr, qos, NULL);
  CU_ASSERT_GT_FATAL (writer, 0);
  dds_entity_t reader = dds_create_reader (g_participant1, topic_rd, qos, NULL);
  CU_ASSERT_GT_FATAL (reader, 0);
  /* create reader on domain 2 (used to force typelookup) */
  dds_entity_t reader2 = dds_create_reader (g_participant2, topic_rd2, qos, NULL);
  CU_ASSERT_GT_FATAL (reader2, 0);
  dds_delete_qos (qos);
  ddsi_typeid_t *wr_type_id, *rd_type_id;
  char *wr_type_name, *rd_type_name;
  get_type (writer, &wr_type_id, &wr_type_name, false);
  get_type (reader, &rd_type_id, &rd_type_name, false);

  /* check that reader and writer (with correct type id) are discovered in domain 2 */
  endpoint_info_t *writer_ep = find_typeid_match (g_participant2, DDS_BUILTIN_TOPIC_DCPSPUBLICATION, wr_type_id, topic_name_wr, DDSI_TYPEID_KIND_MINIMAL);
  endpoint_info_t *reader_ep = find_typeid_match (g_participant2, DDS_BUILTIN_TOPIC_DCPSSUBSCRIPTION, rd_type_id, topic_name_rd, DDSI_TYPEID_KIND_MINIMAL);
  CU_ASSERT_NEQ_FATAL (writer_ep, NULL);
  CU_ASSERT_NEQ_FATAL (reader_ep, NULL);
  endpoint_info_free (writer_ep);
  endpoint_info_free (reader_ep);

  /* check that type object can be resolved in domain 2 */
  dds_typeobj_t *to_wr = NULL, *to_rd = NULL;
  dds_get_typeobj (g_participant2, wr_type_id, DDS_SECS (3), &to_wr);
  dds_get_typeobj (g_participant2, rd_type_id, DDS_SECS (3), &to_rd);
  CU_ASSERT_NEQ_FATAL (to_wr, NULL);
  CU_ASSERT_NEQ_FATAL (to_rd, NULL);
  ret = dds_free_typeobj (to_wr);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_free_typeobj (to_rd);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  dds_free (wr_type_name);
  dds_free (rd_type_name);
  ddsi_typeid_fini (wr_type_id);
  dds_free (wr_type_id);
  ddsi_typeid_fini (rd_type_id);
  dds_free (rd_type_id);
}


CU_Test(ddsc_typelookup, get_typeobj_partially_resolved, .init = typelookup_init, .fini = typelookup_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  ddsi_typemap_t *map = ddsi_typemap_deser (XSpace_dep_test_desc.type_mapping.data, XSpace_dep_test_desc.type_mapping.sz);
  CU_ASSERT_NEQ_FATAL (map, NULL);
  const DDS_XTypes_TypeIdentifierTypeObjectPair *parent = &map->x.identifier_object_pair_minimal._buffer[0];
  const ddsi_typeid_t id = { .x = parent->type_identifier };
  struct ddsi_type *type;
  dds_typeobj_t *obj = NULL;
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &type, &id), DDS_RETCODE_OK);
  ddsrt_mutex_unlock (&gv->typelib_lock);

  CU_ASSERT_EQ_FATAL (dds_get_typeobj (g_participant1, &id, -1, &obj), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ_FATAL (dds_get_typeobj (g_participant1, &id, 0, &obj), DDS_RETCODE_TIMEOUT);
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ (type->state, DDSI_TYPE_UNRESOLVED);
  CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (gv, type, &parent->type_object), DDS_RETCODE_OK);
  CU_ASSERT_EQ (type->state, DDSI_TYPE_PARTIAL_RESOLVED);
  ddsrt_mutex_unlock (&gv->typelib_lock);

  dds_return_t ret = dds_get_typeobj (g_participant1, &id, 0, &obj);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (obj, NULL);
  ddsi_typeid_t copied_id;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&obj->x, &copied_id), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_typeid_compare (&copied_id, &id), 0);

  dds_free_typeobj (obj);
  ddsi_type_unref (gv, type);
  ddsi_typemap_fini (map);
  ddsrt_free (map);
}

struct typeobj_copy_lock_check {
  ddsrt_mutex_t *lock;
  uint32_t n_checks;
  uint32_t n_unlocked;
  dds_return_t ret;
};

static ddsrt_thread_local struct typeobj_copy_lock_check *typeobj_copy_check;

static uint32_t typeobj_copy_trylock (void *arg)
{
  ddsrt_mutex_t * const lock = arg;
  if (!ddsrt_mutex_trylock (lock))
    return 0;
  ddsrt_mutex_unlock (lock);
  return 1;
}

static void typeobj_copy_check_lock (void)
{
  struct typeobj_copy_lock_check * const check = typeobj_copy_check;
  if (check == NULL)
    return;

  /* Thread creation also allocates. Only observe allocations in the copy,
     and wait for the helper to finish before allowing the copy to proceed. */
  typeobj_copy_check = NULL;
  ddsrt_threadattr_t attr;
  ddsrt_threadattr_init (&attr);
  ddsrt_thread_t thread;
  dds_return_t ret = ddsrt_thread_create (&thread, "typeobj_lock", &attr, typeobj_copy_trylock, check->lock);
  if (ret == DDS_RETCODE_OK)
  {
    uint32_t unlocked;
    ret = ddsrt_thread_join (thread, &unlocked);
    if (ret != DDS_RETCODE_OK)
      abort (); /* The helper may still be accessing the mutex. */
    check->n_checks++;
    check->n_unlocked += unlocked;
  }
  else
    check->ret = ret;
  typeobj_copy_check = check;
}

static void *typeobj_copy_malloc (size_t size)
{
  typeobj_copy_check_lock ();
  return malloc (size);
}

static void *typeobj_copy_calloc (size_t count, size_t size)
{
  typeobj_copy_check_lock ();
  return calloc (count, size);
}

static void *typeobj_copy_realloc (void *ptr, size_t size)
{
  typeobj_copy_check_lock ();
  return realloc (ptr, size);
}

CU_Test(ddsc_typelookup, get_typeobj_copy_locked)
{
  /* This library is never published to domain threads. During each copy
     allocation only the copying thread and its helper can access the mutex,
     so contention cannot be caused by an unrelated lock holder. */
  struct ddsi_domaingv gv = { 0 };
  ddsrt_mutex_init (&gv.typelib_lock);
  ddsrt_cond_etime_init (&gv.typelib_resolved_cond);
  ddsrt_avl_init (ddsi_get_typelib_treedef (), &gv.typelib);
  ddsrt_avl_init (ddsi_get_typedeps_treedef (), &gv.typedeps);
  ddsrt_avl_init (ddsi_get_typedeps_reverse_treedef (), &gv.typedeps_reverse);

  ddsi_typemap_t *map = ddsi_typemap_deser (XSpace_dep_test_desc.type_mapping.data, XSpace_dep_test_desc.type_mapping.sz);
  CU_ASSERT_NEQ_FATAL (map, NULL);
  const DDS_XTypes_TypeIdentifierTypeObjectPair *parent = &map->x.identifier_object_pair_minimal._buffer[0];
  const ddsi_typeid_t id = { .x = parent->type_identifier };
  struct ddsi_type *type;
  ddsrt_mutex_lock (&gv.typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (&gv, &type, &id), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (&gv, type, &parent->type_object), DDS_RETCODE_OK);
  CU_ASSERT_EQ (type->state, DDSI_TYPE_PARTIAL_RESOLVED);
  ddsrt_mutex_unlock (&gv.typelib_lock);

  for (uint32_t locked = 0; locked < 2; locked++)
  {
    struct typeobj_copy_lock_check check = { .lock = &gv.typelib_lock };
    ddsrt_set_allocator ((ddsrt_allocation_ops_t) {
      .malloc = typeobj_copy_malloc,
      .calloc = typeobj_copy_calloc,
      .realloc = typeobj_copy_realloc
    });
    typeobj_copy_check = &check;
    ddsi_typeobj_t *obj = NULL;
    dds_return_t ret = DDS_RETCODE_OK;
    if (locked)
      ret = ddsi_wait_for_typeobj (&gv, &id, (ddsrt_etime_t) { 0 }, &obj);
    else
    {
      /* Negative control: deliberately copy without locking. No other thread
         touches the type, and the helper must acquire the mutex every time. */
      obj = ddsi_type_get_typeobj (&gv, type);
    }
    typeobj_copy_check = NULL;
    ddsrt_set_allocator ((ddsrt_allocation_ops_t) { 0 });

    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    CU_ASSERT_NEQ_FATAL (obj, NULL);
    CU_ASSERT_EQ (check.ret, DDS_RETCODE_OK);
    /* Observe the nested allocations as well as the TypeObject allocation. */
    CU_ASSERT_GT (check.n_checks, 1);
    CU_ASSERT_EQ (check.n_unlocked, locked ? 0 : check.n_checks);
    ddsi_typeid_t copied_id;
    CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&obj->x, &copied_id), DDS_RETCODE_OK);
    CU_ASSERT_EQ (ddsi_typeid_compare (&copied_id, &id), 0);
    dds_free_typeobj (obj);
  }

  ddsi_type_unref (&gv, type);
  CU_ASSERT (ddsrt_avl_is_empty (&gv.typelib));
  CU_ASSERT (ddsrt_avl_is_empty (&gv.typedeps));
  CU_ASSERT (ddsrt_avl_is_empty (&gv.typedeps_reverse));
  ddsi_typemap_fini (map);
  ddsrt_free (map);
  ddsrt_cond_etime_destroy (&gv.typelib_resolved_cond);
  ddsrt_mutex_destroy (&gv.typelib_lock);
}

CU_Test(ddsc_typelookup, api_resolve, .init = typelookup_init, .fini = typelookup_fini)
{
  char name[100];
  dds_return_t ret;
  Space_Type1 sample = {0, 0, 0};
  dds_sample_info_t info;
  void * samples[1];
  Space_Type1 rd_sample;
  samples[0] = &rd_sample;

  create_unique_topic_name ("ddsc_typelookup", name, sizeof name);
  dds_entity_t topic = dds_create_topic (g_participant1, &Space_Type3_desc, name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);

  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (10));
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  CU_ASSERT_NEQ_FATAL (qos, NULL);

  /* create a writer and reader on domain 1 */
  dds_entity_t writer = dds_create_writer (g_participant1, topic, qos, NULL);
  CU_ASSERT_GT_FATAL (writer, 0);
  ddsi_typeid_t *type_id;
  char *type_name;
  get_type (writer, &type_id, &type_name, true);

  /* wait for DCPSPublication to be received */
  endpoint_info_t *writer_ep = find_typeid_match (g_participant2, DDS_BUILTIN_TOPIC_DCPSPUBLICATION, type_id, name, DDSI_TYPEID_KIND_COMPLETE);
  CU_ASSERT_NEQ_FATAL (writer_ep, NULL);

  /* check if type can be resolved */
  dds_topic_descriptor_t *desc;
  ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_GLOBAL, g_participant2, writer_ep->type_info, DDS_SECS (15), &desc);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  /* create a topic in domain 2 with this sertype and create a reader */
  dds_entity_t pp2_topic = dds_create_topic (g_participant2, desc, writer_ep->topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp2_topic, 0);
  dds_entity_t reader = dds_create_reader (g_participant2, pp2_topic, qos, NULL);
  CU_ASSERT_GT_FATAL (reader, 0);
  sync_reader_writer (g_participant2, reader, g_participant1, writer);
  dds_delete_topic_descriptor (desc);

  /* write and take a sample */
  ret = dds_set_status_mask (reader, DDS_DATA_AVAILABLE_STATUS);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_write (writer, &sample);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  reader_wait_for_data (g_participant2, reader, DDS_SECS (2));
  ret = dds_take (reader, samples, &info, 1, 1);
  CU_ASSERT_EQ_FATAL (ret, 1);

  dds_delete_qos (qos);
  endpoint_info_free (writer_ep);
  dds_free (type_id);
  dds_free (type_name);
}

// the definition of `ddsi_typeid_t` is well hidden, but we need it if we want to
// have a static assertion that an intentional but weird memset doesn't go out of
// bounds
#include "ddsi__xt_impl.h"

CU_Test(ddsc_typelookup, api_resolve_invalid, .init = typelookup_init, .fini = typelookup_fini)
{
  char name[100];
  dds_return_t ret;

  create_unique_topic_name ("ddsc_typelookup", name, sizeof name);
  dds_entity_t topic = dds_create_topic (g_participant1, &Space_Type1_desc, name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);

  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (10));
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  CU_ASSERT_NEQ_FATAL (qos, NULL);

  dds_entity_t writer = dds_create_writer (g_participant1, topic, qos, NULL);
  CU_ASSERT_GT_FATAL (writer, 0);
  ddsi_typeid_t *type_id;
  char *type_name;
  get_type (writer, &type_id, &type_name, true);

  /* wait for DCPSPublication to be received */
  endpoint_info_t *writer_ep = find_typeid_match (g_participant2, DDS_BUILTIN_TOPIC_DCPSPUBLICATION, type_id, name, DDSI_TYPEID_KIND_COMPLETE);
  CU_ASSERT_NEQ_FATAL (writer_ep, NULL);

  /* confirm that invalid type id cannot be resolved */
  struct dds_entity *e;
  DDSRT_STATIC_ASSERT (sizeof (*type_id) >= 8);
  // coverity[suspicious_sizeof]
  memset (type_id, 0xff, 8);
  CU_ASSERT_EQ_FATAL (dds_entity_pin (g_participant2, &e), 0);
  struct ddsi_type *type;
  const ddsrt_etime_t deadline = ddsrt_etime_add_duration (ddsrt_time_elapsed (), DDS_SECS (3));
  ret = ddsi_wait_for_type_resolved (&e->m_domain->gv, type_id, deadline, &type, DDSI_TYPE_INCLUDE_DEPS, DDSI_TYPE_SEND_REQUEST);
  dds_entity_unpin (e);
  CU_ASSERT_NEQ_FATAL (ret, DDS_RETCODE_OK);

  dds_delete_qos (qos);
  endpoint_info_free (writer_ep);
  ddsi_typeid_fini (type_id);
  dds_free (type_id);
  dds_free (type_name);
}

struct recursive_scc_dynamic_type {
  dds_dynamic_type_t da;
  dds_dynamic_type_t db;
  dds_typeinfo_t *type_info;
};

static void create_recursive_scc_dynamic_type (dds_entity_t participant, struct recursive_scc_dynamic_type *type)
{
  memset (type, 0, sizeof (*type));
  type->da = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "TypeLookupSccA" });
  CU_ASSERT_EQ_FATAL (type->da.ret, DDS_RETCODE_OK);
  type->db = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "TypeLookupSccB" });
  CU_ASSERT_EQ_FATAL (type->db.ret, DDS_RETCODE_OK);

  dds_dynamic_type_t dseq_a = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_SEQUENCE,
    .name = "TypeLookupSccASeq",
    .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&type->da))
  });
  CU_ASSERT_EQ_FATAL (dseq_a.ret, DDS_RETCODE_OK);
  dds_dynamic_type_t dseq_b = dds_dynamic_type_create (participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_SEQUENCE,
    .name = "TypeLookupSccBSeq",
    .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&type->db))
  });
  CU_ASSERT_EQ_FATAL (dseq_b.ret, DDS_RETCODE_OK);

  dds_return_t ret = dds_dynamic_type_add_member (&type->da, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "a_value"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&type->da, DDS_DYNAMIC_MEMBER (dseq_b, "bs"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&type->db, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "b_value"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = dds_dynamic_type_add_member (&type->db, DDS_DYNAMIC_MEMBER (dseq_a, "as"));
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  ret = dds_dynamic_type_register (&type->da, &type->type_info);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
}

CU_Test(ddsc_typelookup, resolve_recursive_scc, .init = typelookup_init, .fini = typelookup_fini)
{
  dds_return_t ret;
  struct recursive_scc_dynamic_type dtype;
  create_recursive_scc_dynamic_type (g_participant1, &dtype);
  ddsi_typeid_t *type_id = ddsi_typeid_dup (ddsi_typeinfo_complete_typeid ((ddsi_typeinfo_t *) dtype.type_info));
  CU_ASSERT_EQ_FATAL (type_id->x._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  CU_ASSERT_EQ_FATAL (type_id->x._u.sc_component_id.scc_length, 2);
  struct ddsi_domaingv *local_gv = get_domaingv (g_participant1);
  ddsrt_mutex_lock (&local_gv->typelib_lock);
  const struct ddsi_type *local_type = ddsi_type_lookup_locked (local_gv, type_id);
  const enum ddsi_type_state local_state = local_type ? local_type->state : DDSI_TYPE_INVALID;
  const bool local_resolved = local_type && ddsi_type_resolved_locked (local_gv, local_type, DDSI_TYPE_INCLUDE_DEPS);
  ddsrt_mutex_unlock (&local_gv->typelib_lock);
  CU_ASSERT_NEQ_FATAL (local_type, NULL);
  CU_ASSERT_EQ_FATAL (local_state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_FATAL (local_resolved);

  dds_topic_descriptor_t *desc;
  ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant1, dtype.type_info, 0, &desc);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  char topic_name[100];
  create_unique_topic_name ("ddsc_typelookup", topic_name, sizeof (topic_name));
  dds_entity_t topic = dds_create_topic (g_participant1, desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_entity_t writer = dds_create_writer (g_participant1, topic, NULL, NULL);
  CU_ASSERT_GT_FATAL (writer, 0);

  endpoint_info_t *writer_ep = find_typeid_match (g_participant2, DDS_BUILTIN_TOPIC_DCPSPUBLICATION, type_id, topic_name, DDSI_TYPEID_KIND_COMPLETE);
  CU_ASSERT_NEQ_FATAL (writer_ep, NULL);

  dds_topic_descriptor_t *remote_desc;
  ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_GLOBAL, g_participant2, writer_ep->type_info, DDS_SECS (15), &remote_desc);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  dds_entity_t remote_topic = dds_create_topic (g_participant2, remote_desc, writer_ep->topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (remote_topic, 0);

  struct ddsi_domaingv *gv = get_domaingv (g_participant2);
  ddsrt_mutex_lock (&gv->typelib_lock);
  const struct ddsi_type *remote_type = ddsi_type_lookup_locked (gv, type_id);
  const enum ddsi_type_state remote_state = remote_type ? remote_type->state : DDSI_TYPE_INVALID;
  const bool remote_has_scc = remote_type && remote_type->scc != NULL;
  const uint32_t n_wire_types = remote_has_scc ? remote_type->scc->n_wire_types : 0;
  const bool wire_slots_filled = n_wire_types >= 2 && remote_type->scc->types[0] != NULL && remote_type->scc->types[1] != NULL;
  ddsrt_mutex_unlock (&gv->typelib_lock);
  CU_ASSERT_NEQ_FATAL (remote_type, NULL);
  CU_ASSERT_EQ_FATAL (remote_state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_FATAL (remote_has_scc);
  CU_ASSERT_EQ_FATAL (n_wire_types, 2);
  CU_ASSERT_FATAL (wire_slots_filled);

  dds_delete_topic_descriptor (remote_desc);
  endpoint_info_free (writer_ep);
  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (dtype.type_info);
  dds_dynamic_type_unref (&dtype.da);
  dds_dynamic_type_unref (&dtype.db);
  ddsi_typeid_fini (type_id);
  dds_free (type_id);
}

static void init_scc_ref_typeid (struct DDS_XTypes_TypeIdentifier *type_id, int32_t scc_length, int32_t scc_index, const DDS_XTypes_EquivalenceHash *hash)
{
  memset (type_id, 0, sizeof (*type_id));
  type_id->_d = DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT;
  type_id->_u.sc_component_id.sc_component_id._d = DDS_XTypes_EK_COMPLETE;
  if (hash != NULL)
    memcpy (type_id->_u.sc_component_id.sc_component_id._u.hash, *hash, sizeof (*hash));
  type_id->_u.sc_component_id.scc_length = scc_length;
  type_id->_u.sc_component_id.scc_index = scc_index;
}

static void init_scc_struct_typeobject (
    struct DDS_XTypes_TypeObject *typeobj,
    struct DDS_XTypes_CompleteStructMember *member,
    const char *type_name,
    const char *member_name,
    const struct DDS_XTypes_TypeIdentifier *member_typeid)
{
  memset (member, 0, sizeof (*member));
  member->common.member_id = 1;
  member->common.member_flags = DDS_XTypes_TRY_CONSTRUCT1;
  member->common.member_type_id = *member_typeid;
  ddsrt_strlcpy (member->detail.name, member_name, sizeof (member->detail.name));

  *typeobj = (struct DDS_XTypes_TypeObject) {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_STRUCTURE,
      ._u.struct_type = {
        .struct_flags = DDS_XTypes_IS_FINAL,
        .member_seq = {
          ._maximum = 1,
          ._length = 1,
          ._buffer = member,
          ._release = false
        }
      }
    }
  };
  ddsrt_strlcpy (typeobj->_u.complete._u.struct_type.header.detail.type_name, type_name,
      sizeof (typeobj->_u.complete._u.struct_type.header.detail.type_name));
}

static void init_scc_union_typeobject (
    struct DDS_XTypes_TypeObject *typeobj,
    struct DDS_XTypes_CompleteUnionMember *member,
    int32_t *label,
    const char *type_name,
    const char *member_name,
    const struct DDS_XTypes_TypeIdentifier *member_typeid)
{
  memset (member, 0, sizeof (*member));
  *label = 0;
  member->common.member_id = 1;
  member->common.member_flags = DDS_XTypes_TRY_CONSTRUCT1;
  member->common.type_id = *member_typeid;
  member->common.label_seq._maximum = 1;
  member->common.label_seq._length = 1;
  member->common.label_seq._buffer = label;
  member->common.label_seq._release = false;
  ddsrt_strlcpy (member->detail.name, member_name, sizeof (member->detail.name));

  *typeobj = (struct DDS_XTypes_TypeObject) {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_UNION,
      ._u.union_type = {
        .union_flags = DDS_XTypes_IS_FINAL,
        .discriminator = {
          .common = {
            .member_flags = DDS_XTypes_TRY_CONSTRUCT1,
            .type_id = { ._d = DDS_XTypes_TK_INT32 }
          }
        },
        .member_seq = {
          ._maximum = 1,
          ._length = 1,
          ._buffer = member,
          ._release = false
        }
      }
    }
  };
  ddsrt_strlcpy (typeobj->_u.complete._u.union_type.header.detail.type_name, type_name,
      sizeof (typeobj->_u.complete._u.union_type.header.detail.type_name));
}

static void init_scc_reply_pairs (
    DDS_XTypes_TypeIdentifierTypeObjectPair *pairs,
    struct DDS_XTypes_TypeObject *typeobjs,
    struct DDS_XTypes_CompleteStructMember *members,
    struct DDS_XTypes_TypeIdentifier *element_typeids,
    uint32_t ntypes,
    const uint32_t *member_scc_indices)
{
  static const char *type_names[] = { "TypeLookupReplySccA", "TypeLookupReplySccB", "TypeLookupReplySccC" };
  CU_ASSERT_LEQ_FATAL (ntypes, sizeof (type_names) / sizeof (type_names[0]));

  for (uint32_t n = 0; n < ntypes; n++)
  {
    struct DDS_XTypes_TypeIdentifier member_typeid = { ._d = DDS_XTypes_TK_INT32 };
    if (member_scc_indices[n] != 0)
    {
      init_scc_ref_typeid (&element_typeids[n], (int32_t) ntypes, (int32_t) member_scc_indices[n], NULL);
      member_typeid = (struct DDS_XTypes_TypeIdentifier) {
        ._d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL,
        ._u.seq_sdefn = {
          .header = {
            .equiv_kind = DDS_XTypes_EK_COMPLETE,
            .element_flags = DDS_XTypes_TRY_CONSTRUCT1
          },
          .bound = 0,
          .element_identifier = &element_typeids[n]
        }
      };
    }
    init_scc_struct_typeobject (&typeobjs[n], &members[n], type_names[n], "next", &member_typeid);
  }

  DDS_XTypes_EquivalenceHash hash;
  dds_return_t ret = ddsi_typeobj_get_scc_hash (hash, typeobjs, ntypes);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  for (uint32_t n = 0; n < ntypes; n++)
  {
    init_scc_ref_typeid (&pairs[n].type_identifier, (int32_t) ntypes, (int32_t) n + 1, &hash);
    if (member_scc_indices[n] != 0)
      memcpy (element_typeids[n]._u.sc_component_id.sc_component_id._u.hash, hash, sizeof (hash));
    pairs[n].type_object = typeobjs[n];
  }
}

static void init_scc_union_sequence_self_reply_pair (
    DDS_XTypes_TypeIdentifierTypeObjectPair *pair,
    struct DDS_XTypes_TypeObject *typeobj,
    struct DDS_XTypes_CompleteUnionMember *member,
    struct DDS_XTypes_TypeIdentifier *element_typeid,
    int32_t *label)
{
  init_scc_ref_typeid (element_typeid, 1, 1, NULL);
  struct DDS_XTypes_TypeIdentifier member_typeid = {
    ._d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL,
    ._u.seq_sdefn = {
      .header = {
        .equiv_kind = DDS_XTypes_EK_COMPLETE,
        .element_flags = DDS_XTypes_TRY_CONSTRUCT1
      },
      .bound = 0,
      .element_identifier = element_typeid
    }
  };
  init_scc_union_typeobject (typeobj, member, label, "TypeLookupReplySccUnion", "next", &member_typeid);

  DDS_XTypes_EquivalenceHash hash;
  dds_return_t ret = ddsi_typeobj_get_scc_hash (hash, typeobj, 1);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  init_scc_ref_typeid (&pair->type_identifier, 1, 1, &hash);
  memcpy (element_typeid->_u.sc_component_id.sc_component_id._u.hash, hash, sizeof (hash));
  pair->type_object = *typeobj;
}

static void init_scc_union_sequence_self_with_external_dep_reply_pair (
    DDS_XTypes_TypeIdentifierTypeObjectPair *pair,
    struct DDS_XTypes_TypeObject *typeobj,
    struct DDS_XTypes_CompleteUnionMember *members,
    int32_t *labels,
    struct DDS_XTypes_TypeIdentifier *element_typeid)
{
  init_scc_ref_typeid (element_typeid, 1, 1, NULL);
  struct DDS_XTypes_TypeIdentifier self_sequence_typeid = {
    ._d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL,
    ._u.seq_sdefn = {
      .header = {
        .equiv_kind = DDS_XTypes_EK_COMPLETE,
        .element_flags = DDS_XTypes_TRY_CONSTRUCT1
      },
      .bound = 0,
      .element_identifier = element_typeid
    }
  };
  struct DDS_XTypes_TypeIdentifier external_typeid = {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.equivalence_hash = { 0x55 }
  };

  memset (members, 0, 2 * sizeof (*members));
  labels[0] = 0;
  labels[1] = 1;
  members[0].common.member_id = 1;
  members[0].common.member_flags = DDS_XTypes_TRY_CONSTRUCT1;
  members[0].common.type_id = external_typeid;
  members[0].common.label_seq._maximum = 1;
  members[0].common.label_seq._length = 1;
  members[0].common.label_seq._buffer = &labels[0];
  ddsrt_strlcpy (members[0].detail.name, "plain", sizeof (members[0].detail.name));
  members[1].common.member_id = 2;
  members[1].common.member_flags = DDS_XTypes_TRY_CONSTRUCT1;
  members[1].common.type_id = self_sequence_typeid;
  members[1].common.label_seq._maximum = 1;
  members[1].common.label_seq._length = 1;
  members[1].common.label_seq._buffer = &labels[1];
  ddsrt_strlcpy (members[1].detail.name, "next", sizeof (members[1].detail.name));

  *typeobj = (struct DDS_XTypes_TypeObject) {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_UNION,
      ._u.union_type = {
        .union_flags = DDS_XTypes_IS_FINAL,
        .discriminator = {
          .common = {
            .member_flags = DDS_XTypes_TRY_CONSTRUCT1,
            .type_id = { ._d = DDS_XTypes_TK_INT32 }
          }
        },
        .member_seq = {
          ._maximum = 2,
          ._length = 2,
          ._buffer = members,
          ._release = false
        }
      }
    }
  };
  ddsrt_strlcpy (typeobj->_u.complete._u.union_type.header.detail.type_name, "TypeLookupReplySccUnionWithDep",
      sizeof (typeobj->_u.complete._u.union_type.header.detail.type_name));

  DDS_XTypes_EquivalenceHash hash;
  dds_return_t ret = ddsi_typeobj_get_scc_hash (hash, typeobj, 1);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  init_scc_ref_typeid (&pair->type_identifier, 1, 1, &hash);
  memcpy (element_typeid->_u.sc_component_id.sc_component_id._u.hash, hash, sizeof (hash));
  pair->type_object = *typeobj;
}

static void set_scc_typeid_hash (struct DDS_XTypes_TypeIdentifier *type_id, const DDS_XTypes_EquivalenceHash hash)
{
  switch (type_id->_d)
  {
    case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL:
      set_scc_typeid_hash (type_id->_u.seq_sdefn.element_identifier, hash);
      break;
    case DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT:
      memcpy (type_id->_u.sc_component_id.sc_component_id._u.hash, hash, sizeof (type_id->_u.sc_component_id.sc_component_id._u.hash));
      break;
    default:
      break;
  }
}

static void refresh_scc_reply_hash (
    DDS_XTypes_TypeIdentifierTypeObjectPair *pairs,
    struct DDS_XTypes_TypeObject *typeobjs,
    uint32_t ntypes)
{
  const DDS_XTypes_EquivalenceHash zero_hash = { 0 };
  for (uint32_t n = 0; n < ntypes; n++)
    set_scc_typeid_hash (&typeobjs[n]._u.complete._u.struct_type.member_seq._buffer[0].common.member_type_id, zero_hash);

  DDS_XTypes_EquivalenceHash hash;
  dds_return_t ret = ddsi_typeobj_get_scc_hash (hash, typeobjs, ntypes);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  for (uint32_t n = 0; n < ntypes; n++)
  {
    memcpy (pairs[n].type_identifier._u.sc_component_id.sc_component_id._u.hash, hash, sizeof (hash));
    set_scc_typeid_hash (&pairs[n].type_object._u.complete._u.struct_type.member_seq._buffer[0].common.member_type_id, hash);
  }
}

static void corrupt_scc_typeid_hash (struct DDS_XTypes_TypeIdentifier *type_id)
{
  switch (type_id->_d)
  {
    case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL:
      corrupt_scc_typeid_hash (type_id->_u.seq_sdefn.element_identifier);
      break;
    case DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT:
      type_id->_u.sc_component_id.sc_component_id._u.hash[0] ^= 0x80;
      break;
    default:
      break;
  }
}

static void corrupt_scc_reply_hash (DDS_XTypes_TypeIdentifierTypeObjectPair *pairs, uint32_t ntypes)
{
  for (uint32_t n = 0; n < ntypes; n++)
  {
    pairs[n].type_identifier._u.sc_component_id.sc_component_id._u.hash[0] ^= 0x80;
    corrupt_scc_typeid_hash (&pairs[n].type_object._u.complete._u.struct_type.member_seq._buffer[0].common.member_type_id);
  }
}

static void ref_scc_reply_types (
    struct ddsi_domaingv *gv,
    struct ddsi_type **types,
    const DDS_XTypes_TypeIdentifierTypeObjectPair *pairs,
    uint32_t ntypes)
{
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (uint32_t n = 0; n < ntypes; n++)
  {
    ddsi_typeid_t typeid = { .x = pairs[n].type_identifier };
    dds_return_t ret = ddsi_type_ref_id_locked (gv, &types[n], &typeid);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    CU_ASSERT_NEQ_FATAL (types[n], NULL);
  }
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

static void unref_scc_reply_types (struct ddsi_domaingv *gv, struct ddsi_type **types, uint32_t ntypes)
{
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (uint32_t n = 0; n < ntypes; n++)
    ddsi_type_unref_locked (gv, types[n]);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

static void assert_scc_reply_types_resolved (struct ddsi_domaingv *gv, struct ddsi_type **types, uint32_t ntypes, bool expected)
{
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (uint32_t n = 0; n < ntypes; n++)
    CU_ASSERT_EQ (ddsi_type_resolved_locked (gv, types[n], DDSI_TYPE_IGNORE_DEPS), expected);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

static void assert_scc_reply_type_deps_resolved (struct ddsi_domaingv *gv, struct ddsi_type *type, bool expected)
{
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ (ddsi_type_resolved_locked (gv, type, DDSI_TYPE_INCLUDE_DEPS), expected);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

static void import_scc_reply_direct (
    struct ddsi_domaingv *gv,
    DDS_XTypes_TypeIdentifierTypeObjectPair *pairs,
    uint32_t npairs,
    dds_return_t expected_ret,
    bool expected_complete)
{
  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair pairseq = {
    ._maximum = npairs,
    ._length = npairs,
    ._buffer = pairs,
    ._release = false
  };
  bool complete = false;
  ddsrt_mutex_lock (&gv->typelib_lock);
  dds_return_t ret = ddsi_type_add_scc_typeobjs_locked (gv, &pairseq, &pairs[0].type_identifier, true, &complete);
  CU_ASSERT_EQ (ret, expected_ret);
  CU_ASSERT_EQ (complete, expected_complete);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

static void add_type_lookup_reply (
    struct ddsi_domaingv *gv,
    DDS_XTypes_TypeIdentifierTypeObjectPair *pairs,
    uint32_t npairs)
{
  struct ddsi_generic_proxy_endpoint **gpe_match_upd = NULL;
  uint32_t n_match_upd = 0;
  DDS_Builtin_TypeLookup_Reply reply = {
    .header = { .remoteEx = DDS_RPC_REMOTE_EX_OK, .relatedRequestId = { .sequence_number = { .low = 1, .high = 0 }, .writer_guid = { .guidPrefix = { 0 }, .entityId = { .entityKind = DDSI_EK_WRITER, .entityKey = { 0 } } } } },
    .return_data = { ._d = DDS_Builtin_TypeLookup_getTypes_HashId, ._u = { .getType = { ._d = DDS_RETCODE_OK, ._u = { .result =
      { .types = { ._length = npairs, ._maximum = npairs, ._release = false, ._buffer = pairs } } } } } }
  };
  ddsi_tl_add_types (gv, &reply, &gpe_match_upd, &n_match_upd);
  CU_ASSERT_EQ (n_match_upd, 0);
  ddsrt_free (gpe_match_upd);
}

CU_Test(ddsc_typelookup, retry_after_typeobject_import_allocation_failure,
    .init = typelookup_alloc_failure_init, .fini = typelookup_alloc_failure_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  ddsi_typemap_t *map = ddsi_typemap_deser (XSpace_XType1_desc.type_mapping.data, XSpace_XType1_desc.type_mapping.sz);
  CU_ASSERT_NEQ_FATAL (map, NULL);
  DDS_XTypes_TypeIdentifierTypeObjectPair *pair = &map->x.identifier_object_pair_minimal._buffer[0];
  const ddsi_typeid_t id = { .x = pair->type_identifier };
  struct ddsi_type *type;
  ddsrt_mutex_lock (&gv->typelib_lock);
  dds_return_t ret = ddsi_type_ref_id_locked (gv, &type, &id);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  CU_ASSERT_FATAL (ddsi_tl_request_type (gv, &id, NULL, DDSI_TYPE_IGNORE_DEPS));
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ (type->state, DDSI_TYPE_REQUESTED);
  const uint64_t first_request = type->request_seqno;
  ddsrt_mutex_unlock (&gv->typelib_lock);

  fail_validation_for_type = type;
  add_type_lookup_reply (gv, pair, 1);
  CU_ASSERT_EQ (fail_validation_for_type, NULL);
  fail_validation_for_type = NULL;
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ (type->state, DDSI_TYPE_UNRESOLVED);
  ddsrt_mutex_unlock (&gv->typelib_lock);

  /* The peer has no definition. A new lookup must send another request
     before it times out, and a subsequent valid reply must satisfy it. */
  dds_typeobj_t *obj = NULL;
  CU_ASSERT_EQ (dds_get_typeobj (g_participant1, &id, DDS_MSECS (20), &obj), DDS_RETCODE_TIMEOUT);
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ (type->state, DDSI_TYPE_REQUESTED);
  CU_ASSERT_EQ (type->request_seqno, first_request + 1);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  add_type_lookup_reply (gv, pair, 1);
  CU_ASSERT_EQ (dds_get_typeobj (g_participant1, &id, 0, &obj), DDS_RETCODE_OK);
  CU_ASSERT_NEQ (obj, NULL);

  dds_free_typeobj (obj);
  ddsi_type_unref (gv, type);
  ddsi_typemap_fini (map);
  ddsrt_free (map);
}

static void handle_scc_type_lookup_request (struct ddsi_domaingv *gv, struct DDS_XTypes_TypeIdentifier *ids, uint32_t nids)
{
  DDS_Builtin_TypeLookup_Request request = {
    .header.requestId.sequence_number.low = 1,
    .data = {
      ._d = DDS_Builtin_TypeLookup_getTypes_HashId,
      ._u.getTypes.type_ids = { ._length = nids, ._maximum = nids, ._buffer = ids }
    }
  };
  struct ddsi_serdata *serdata;
  CU_ASSERT_EQ_FATAL (ddsi_serdata_from_sample_err (&serdata, gv->tl_svc_request_type, SDK_DATA, &request), DDS_RETCODE_OK);

  struct dds_entity *participant;
  CU_ASSERT_EQ_FATAL (dds_entity_pin (g_participant1, &participant), DDS_RETCODE_OK);
  ddsi_guid_t guid = participant->m_guid;
  guid.entityid = ddsi_to_entityid (DDSI_ENTITYID_TL_SVC_BUILTIN_REPLY_WRITER);
  ddsi_thread_state_awake (ddsi_lookup_thread_state (), gv);
  struct ddsi_writer *writer = ddsi_entidx_lookup_writer_guid (gv->entity_index, &guid);
  CU_ASSERT_NEQ_FATAL (writer, NULL);
  ddsrt_mutex_lock (&writer->e.lock);
  const ddsi_seqno_t seq = writer->seq;
  ddsrt_mutex_unlock (&writer->e.lock);
  ddsi_tl_handle_request (gv, serdata);
  ddsrt_mutex_lock (&writer->e.lock);
  CU_ASSERT_EQ (writer->seq, seq + 1);
  ddsrt_mutex_unlock (&writer->e.lock);
  ddsi_thread_state_asleep (ddsi_lookup_thread_state ());
  dds_entity_unpin (participant);
  ddsi_serdata_unref (serdata);
}

CU_Test(ddsc_typelookup, scc_request_after_minimal_generation_rollback,
    .init = typelookup_alloc_failure_init, .fini = typelookup_alloc_failure_fini)
{
  const uint32_t edges[] = { 2, 1 };
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[2] = { 0 };
  struct DDS_XTypes_TypeObject typeobjs[2];
  struct DDS_XTypes_CompleteStructMember members[2];
  struct DDS_XTypes_TypeIdentifier element_typeids[2];
  struct ddsi_type *types[2];
  init_scc_reply_pairs (pairs, typeobjs, members, element_typeids, 2, edges);
  /* Keep the slots distinct when names are removed for minimal generation. */
  members[1].common.member_id = 2;
  refresh_scc_reply_hash (pairs, typeobjs, 2);

  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  ref_scc_reply_types (gv, types, pairs, 2);
  import_scc_reply_direct (gv, pairs, 2, DDS_RETCODE_OK, true);
  struct DDS_XTypes_TypeIdentifier ids[4], sequence_ids[2];
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (uint32_t n = 0; n < 2; n++)
  {
    ddsi_xt_get_typeid_impl (&types[n]->xt, &ids[n], DDSI_TYPEID_KIND_MINIMAL);
    CU_ASSERT_EQ_FATAL (ids[n]._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
    CU_ASSERT_EQ_FATAL (ids[n]._u.sc_component_id.scc_length, 2);
    ddsi_xt_get_typeid_impl (&types[n]->xt._u.structure.members.seq[0].type->xt,
        &sequence_ids[n], DDSI_TYPEID_KIND_MINIMAL);
    ids[n + 2] = pairs[n].type_identifier;
  }
  struct DDS_XTypes_TypeIdentifier first_minimal_id = ids[0];
  first_minimal_id._u.sc_component_id.scc_index = 1;
  CU_ASSERT_EQ (types[0]->scc->refc, 2);
  CU_ASSERT_EQ (types[0]->scc->n_types, 4);
  CU_ASSERT_EQ (types[0]->scc->generated_minimal_ref, NULL);
  ddsrt_mutex_unlock (&gv->typelib_lock);

  for (uint32_t attempt = 0; attempt < 2; attempt++)
  {
    struct ddsi_typeinfo info;
    struct ddsi_type *minimal = NULL;
    ddsrt_mutex_lock (&gv->typelib_lock);
    set_scc_reply_alloc_failure (SCC_REPLY_ALLOC_MINIMAL_SUFFIX, gv, &first_minimal_id);
    const dds_return_t ret = ddsi_type_get_typeinfo_locked (gv, types[0], &info, &minimal);
    CU_ASSERT (reset_scc_reply_alloc_failure ());
    CU_ASSERT_EQ (ret, DDS_RETCODE_OUT_OF_RESOURCES);
    CU_ASSERT_EQ (minimal, NULL);
    ddsi_typeinfo_fini (&info);
    ddsrt_mutex_unlock (&gv->typelib_lock);

    /* The request handler only serves existing types. Exercise it with both
       the rolled-back minimal IDs and the still-resolved complete component. */
    handle_scc_type_lookup_request (gv, ids, 4);
    ddsrt_mutex_lock (&gv->typelib_lock);
    CU_ASSERT_EQ (types[0]->scc->generated_minimal_ref, NULL);
    CU_ASSERT (types[0]->scc->active);
    CU_ASSERT_EQ (types[0]->scc->refc, 2);
    CU_ASSERT_EQ (types[0]->scc->n_types, 4);
    for (uint32_t n = 0; n < 2; n++)
    {
      CU_ASSERT_EQ (ddsi_type_lookup_locked_impl (gv, &ids[n]), NULL);
      CU_ASSERT_EQ (ddsi_type_lookup_locked_impl (gv, &sequence_ids[n]), NULL);
      CU_ASSERT (ddsi_type_resolved_locked (gv, types[n], DDSI_TYPE_INCLUDE_DEPS));
    }
    ddsrt_mutex_unlock (&gv->typelib_lock);
  }

  struct ddsi_typeinfo info;
  /* Give the dynamic type its own reference to the imported complete type.
     Registration must preserve its output if building the minimal type fails. */
  dds_dynamic_type_t dynamic_type = { .x = { types[0], NULL } };
  ddsi_type_ref (gv, NULL, types[0]);
  dds_typeinfo_t *registered_info = &info;
  set_scc_reply_alloc_failure (SCC_REPLY_ALLOC_MINIMAL_SUFFIX, gv, &first_minimal_id);
  const dds_return_t register_ret = dds_dynamic_type_register (&dynamic_type, &registered_info);
  CU_ASSERT (reset_scc_reply_alloc_failure ());
  CU_ASSERT_EQ (register_ret, DDS_RETCODE_OUT_OF_RESOURCES);
  CU_ASSERT_EQ (registered_info, &info);
  dds_dynamic_type_unref (&dynamic_type);

  /* A successful retry owns only its returned references and the cache. */
  struct ddsi_type *minimal;
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_get_typeinfo_locked (gv, types[0], &info, &minimal), DDS_RETCODE_OK);
  CU_ASSERT_EQ (types[0]->scc->refc, 3);
  CU_ASSERT_EQ (minimal->scc->refc, 2);
  CU_ASSERT_EQ (minimal->scc->n_types, 4);
  ddsi_typeinfo_fini (&info);
  ddsi_type_unref_locked (gv, minimal);
  ddsi_type_unref_locked (gv, types[0]);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  handle_scc_type_lookup_request (gv, ids, 4);
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ (types[0]->scc->refc, 2);
  CU_ASSERT_EQ (types[0]->scc->generated_minimal_ref->scc->refc, 1);
  for (uint32_t n = 0; n < 2; n++)
    ddsi_type_unref_locked (gv, types[n]);
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps_reverse));
  ddsrt_mutex_unlock (&gv->typelib_lock);
  for (uint32_t n = 0; n < 2; n++)
  {
    ddsi_typeid_fini_impl (&ids[n]);
    ddsi_typeid_fini_impl (&sequence_ids[n]);
  }
}

CU_Test(ddsc_typelookup, scc_incomplete_reply_can_retry, .init = typelookup_init, .fini = typelookup_fini)
{
  const uint32_t edges[] = { 2, 3, 1 };
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[3] = { 0 };
  struct DDS_XTypes_TypeObject typeobjs[3];
  struct DDS_XTypes_CompleteStructMember members[3];
  struct DDS_XTypes_TypeIdentifier element_typeids[3];
  struct ddsi_type *types[3] = { NULL };
  init_scc_reply_pairs (pairs, typeobjs, members, element_typeids, 3, edges);

  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  ref_scc_reply_types (gv, types, pairs, 3);
  add_type_lookup_reply (gv, pairs, 2);
  assert_scc_reply_types_resolved (gv, types, 3, false);

  add_type_lookup_reply (gv, pairs, 3);
  assert_scc_reply_types_resolved (gv, types, 3, true);
  unref_scc_reply_types (gv, types, 3);
}

CU_Test(ddsc_typelookup, scc_duplicate_import_is_idempotent, .init = typelookup_init, .fini = typelookup_fini)
{
  const uint32_t edges[] = { 2, 1 };
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[2] = { 0 };
  struct DDS_XTypes_TypeObject typeobjs[2];
  struct DDS_XTypes_CompleteStructMember members[2];
  struct DDS_XTypes_TypeIdentifier element_typeids[2];
  struct ddsi_type *types[2] = { NULL };
  init_scc_reply_pairs (pairs, typeobjs, members, element_typeids, 2, edges);

  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  ref_scc_reply_types (gv, types, pairs, 2);
  import_scc_reply_direct (gv, pairs, 2, DDS_RETCODE_OK, true);
  assert_scc_reply_types_resolved (gv, types, 2, true);
  import_scc_reply_direct (gv, pairs, 2, DDS_RETCODE_OK, true);
  assert_scc_reply_types_resolved (gv, types, 2, true);
  unref_scc_reply_types (gv, types, 2);
}

static void create_unreferenced_scc_reply_types (
    struct ddsi_domaingv *gv,
    const DDS_XTypes_TypeIdentifierTypeObjectPair *pairs)
{
  struct ddsi_type *types[2] = { NULL };
  for (uint32_t n = 0; n < 2; n++)
  {
    struct DDS_XTypes_TypeIdentifierWithSize dep = { .type_id = pairs[1 - n].type_identifier };
    struct ddsi_typeinfo type_info = { 0 };
    type_info.x.complete.typeid_with_size.type_id = pairs[n].type_identifier;
    type_info.x.complete.dependent_typeid_count = 1;
    type_info.x.complete.dependent_typeids._maximum = 1;
    type_info.x.complete.dependent_typeids._length = 1;
    type_info.x.complete.dependent_typeids._buffer = &dep;
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_proxy (gv, &types[n], &type_info, DDSI_TYPEID_KIND_COMPLETE, NULL), DDS_RETCODE_OK);
  }

  /* Both proxy endpoints disappear while the TypeObjects are still pending.
     Their reciprocal TypeInformation dependencies retain the unresolved SCC. */
  unref_scc_reply_types (gv, types, 2);
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (uint32_t n = 0; n < 2; n++)
  {
    struct ddsi_type *type = ddsi_type_lookup_locked_impl (gv, &pairs[n].type_identifier);
    CU_ASSERT_NEQ_FATAL (type, NULL);
    CU_ASSERT_EQ (type->refc, 1);
    CU_ASSERT_EQ (type->state, DDSI_TYPE_UNRESOLVED);
    CU_ASSERT (!type->scc->active);
  }
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_Test(ddsc_typelookup, scc_reply_after_proxy_refs_released, .init = typelookup_init, .fini = typelookup_fini)
{
  const uint32_t edges[] = { 2, 1 };
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[2] = { 0 };
  struct DDS_XTypes_TypeObject typeobjs[2];
  struct DDS_XTypes_CompleteStructMember members[2];
  struct DDS_XTypes_TypeIdentifier element_typeids[2];
  init_scc_reply_pairs (pairs, typeobjs, members, element_typeids, 2, edges);

  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  create_unreferenced_scc_reply_types (gv, pairs);

  /* Completing the SCC discards its internal ownership. The reply handler must
     retain its borrowed type through matching, then free the unused component. */
  add_type_lookup_reply (gv, pairs, 2);
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps_reverse));
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

static void test_scc_reply_with_later_parent (bool interleaved, enum scc_reply_alloc_failure failure)
{
  const uint32_t edges[] = { 2, 1 };
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[2] = { 0 };
  struct DDS_XTypes_TypeObject typeobjs[2];
  struct DDS_XTypes_CompleteStructMember members[2];
  struct DDS_XTypes_TypeIdentifier element_typeids[2];
  init_scc_reply_pairs (pairs, typeobjs, members, element_typeids, 2, edges);

  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  create_unreferenced_scc_reply_types (gv, pairs);

  struct DDS_XTypes_TypeObject parent_typeobj;
  struct DDS_XTypes_CompleteStructMember parent_member;
  init_scc_struct_typeobject (&parent_typeobj, &parent_member, "TypeLookupReplyParent", "child", &pairs[1].type_identifier);
  ddsi_typeid_t parent_typeid;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&parent_typeobj, &parent_typeid), DDS_RETCODE_OK);
  /* An unknown dependency list is valid TypeInformation. The parent acquires
     its SCC reference only when its TypeObject is processed. */
  struct ddsi_typeinfo parent_typeinfo = { 0 };
  parent_typeinfo.x.complete.typeid_with_size.type_id = parent_typeid.x;
  parent_typeinfo.x.complete.dependent_typeid_count = -1;
  struct ddsi_type *parent_type;
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_proxy (gv, &parent_type, &parent_typeinfo, DDSI_TYPEID_KIND_COMPLETE, NULL), DDS_RETCODE_OK);

  DDS_XTypes_TypeIdentifierTypeObjectPair reply_pairs[3];
  reply_pairs[0] = pairs[0];
  reply_pairs[interleaved ? 2 : 1] = pairs[1];
  reply_pairs[interleaved ? 1 : 2] = (DDS_XTypes_TypeIdentifierTypeObjectPair) {
    .type_identifier = parent_typeid.x,
    .type_object = parent_typeobj
  };

  if (failure == SCC_REPLY_ALLOC_RETAINED_REFS)
  {
    const ddsi_typeid_t child_id = { .x = pairs[0].type_identifier };
    CU_ASSERT_FATAL (ddsi_tl_request_type (gv, &child_id, NULL, DDSI_TYPE_IGNORE_DEPS));
    CU_ASSERT_FATAL (ddsi_tl_request_type (gv, &parent_typeid, NULL, DDSI_TYPE_IGNORE_DEPS));
  }
  if (failure != SCC_REPLY_ALLOC_NONE)
    set_scc_reply_alloc_failure (failure, gv, &pairs[0].type_identifier);
  add_type_lookup_reply (gv, reply_pairs, 3);
  if (failure != SCC_REPLY_ALLOC_NONE)
    CU_ASSERT (reset_scc_reply_alloc_failure ());

  if (failure == SCC_REPLY_ALLOC_RETAINED_REFS)
  {
    /* Reserving the reply's references fails before any TypeObject is
       installed or any reference count changes. The same reply can retry. */
    ddsrt_mutex_lock (&gv->typelib_lock);
    CU_ASSERT_EQ (parent_type->state, DDSI_TYPE_UNRESOLVED);
    CU_ASSERT_EQ (parent_type->refc, 1);
    CU_ASSERT_EQ (parent_type->xt._d, DDS_XTypes_TK_NONE);
    for (uint32_t n = 0; n < 2; n++)
    {
      struct ddsi_type *type = ddsi_type_lookup_locked_impl (gv, &pairs[n].type_identifier);
      CU_ASSERT_NEQ_FATAL (type, NULL);
      CU_ASSERT_EQ (type->state, DDSI_TYPE_UNRESOLVED);
      CU_ASSERT_EQ (type->refc, 1);
      CU_ASSERT_EQ (type->xt._d, DDS_XTypes_TK_NONE);
      CU_ASSERT (!type->scc->active);
    }
    ddsrt_mutex_unlock (&gv->typelib_lock);
    add_type_lookup_reply (gv, reply_pairs, 3);
  }

  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT (ddsi_type_resolved_locked (gv, parent_type, DDSI_TYPE_INCLUDE_DEPS));
  struct ddsi_type *child_type = ddsi_type_lookup_locked_impl (gv, &pairs[1].type_identifier);
  CU_ASSERT_NEQ_FATAL (child_type, NULL);
  CU_ASSERT (child_type->scc->active);
  CU_ASSERT_EQ (child_type->scc->refc, 1);
  ddsi_type_unref_locked (gv, parent_type);
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typelib));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps));
  CU_ASSERT (ddsrt_avl_is_empty (&gv->typedeps_reverse));
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_TheoryDataPoints (ddsc_typelookup, scc_reply_parent_order) = {
  CU_DataPoints (bool, false, true)
};

CU_Theory ((bool interleaved), ddsc_typelookup, scc_reply_parent_order, .init = typelookup_init, .fini = typelookup_fini)
{
  test_scc_reply_with_later_parent (interleaved, SCC_REPLY_ALLOC_NONE);
}

CU_TheoryDataPoints (ddsc_typelookup, scc_reply_parent_allocation_failure) = {
  CU_DataPoints (bool, false, true),
  CU_DataPoints (bool, false, true)
};

CU_Theory ((bool interleaved, bool fail_cache), ddsc_typelookup, scc_reply_parent_allocation_failure,
    .init = typelookup_alloc_failure_init, .fini = typelookup_alloc_failure_fini)
{
  test_scc_reply_with_later_parent (interleaved,
      fail_cache ? SCC_REPLY_ALLOC_CACHE_ENTRY : SCC_REPLY_ALLOC_RETAINED_REFS);
}

CU_Test(ddsc_typelookup, scc_union_sequence_self_ref_unref, .init = typelookup_init, .fini = typelookup_fini)
{
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[1] = { 0 };
  struct DDS_XTypes_TypeObject typeobjs[1];
  struct DDS_XTypes_CompleteUnionMember members[1];
  struct DDS_XTypes_TypeIdentifier element_typeids[1];
  int32_t labels[1];
  struct ddsi_type *types[1] = { NULL };
  init_scc_union_sequence_self_reply_pair (pairs, typeobjs, members, element_typeids, labels);

  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  ref_scc_reply_types (gv, types, pairs, 1);
  import_scc_reply_direct (gv, pairs, 1, DDS_RETCODE_OK, true);
  assert_scc_reply_types_resolved (gv, types, 1, true);
  assert_scc_reply_type_deps_resolved (gv, types[0], true);
  unref_scc_reply_types (gv, types, 1);
}

CU_Test(ddsc_typelookup, scc_union_sequence_self_external_dep_unref, .init = typelookup_init, .fini = typelookup_fini)
{
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[1] = { 0 };
  struct DDS_XTypes_TypeObject typeobjs[1];
  struct DDS_XTypes_CompleteUnionMember members[2];
  struct DDS_XTypes_TypeIdentifier element_typeids[1];
  int32_t labels[2];
  struct ddsi_type *types[1] = { NULL };
  init_scc_union_sequence_self_with_external_dep_reply_pair (pairs, typeobjs, members, labels, element_typeids);

  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  ref_scc_reply_types (gv, types, pairs, 1);
  import_scc_reply_direct (gv, pairs, 1, DDS_RETCODE_OK, true);
  assert_scc_reply_types_resolved (gv, types, 1, true);
  assert_scc_reply_type_deps_resolved (gv, types[0], false);
  unref_scc_reply_types (gv, types, 1);
}

CU_Test(ddsc_typelookup, scc_import_disabled, .init = typelookup_init, .fini = typelookup_fini)
{
  const uint32_t edges[] = { 2, 1 };
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[2] = { 0 };
  struct DDS_XTypes_TypeObject typeobjs[2];
  struct DDS_XTypes_CompleteStructMember members[2];
  struct DDS_XTypes_TypeIdentifier element_typeids[2];
  init_scc_reply_pairs (pairs, typeobjs, members, element_typeids, 2, edges);

  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  const int allow_recursive_types = gv->config.allow_recursive_types;
  gv->config.allow_recursive_types = false;
  import_scc_reply_direct (gv, pairs, 2, DDS_RETCODE_UNSUPPORTED, false);
  gv->config.allow_recursive_types = allow_recursive_types;
}

CU_TheoryDataPoints (ddsc_typelookup, scc_external_base_install_order) = {
  CU_DataPoints (bool, false, true),
  CU_DataPoints (bool, false, true)
};

CU_Theory ((bool duplicate_member_id, bool base_first), ddsc_typelookup, scc_external_base_install_order,
    .init = typelookup_init, .fini = typelookup_fini)
{
  const uint32_t edges[] = { 2, 1 };
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[2] = { 0 };
  struct DDS_XTypes_TypeObject typeobjs[2], base_obj;
  struct DDS_XTypes_CompleteStructMember members[2], base_member;
  struct DDS_XTypes_TypeIdentifier element_typeids[2];
  init_scc_reply_pairs (pairs, typeobjs, members, element_typeids, 2, edges);

  const struct DDS_XTypes_TypeIdentifier integer = { ._d = DDS_XTypes_TK_INT32 };
  init_scc_struct_typeobject (&base_obj, &base_member, "ExternalBase", "value", &integer);
  base_member.common.member_id = duplicate_member_id ? members[0].common.member_id : 2;
  ddsi_typeid_t base_id;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&base_obj, &base_id), DDS_RETCODE_OK);
  typeobjs[0]._u.complete._u.struct_type.header.base_type = base_id.x;
  pairs[0].type_object = typeobjs[0];
  refresh_scc_reply_hash (pairs, typeobjs, 2);

  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  struct ddsi_type *types[2], *base;
  ref_scc_reply_types (gv, types, pairs, 2);
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &base, &base_id), DDS_RETCODE_OK);
  if (base_first)
  {
    CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, base, &base_obj), DDS_RETCODE_OK);
    CU_ASSERT_EQ (base->state, DDSI_TYPE_RESOLVED);
    CU_ASSERT_EQ (types[0]->state, DDSI_TYPE_UNRESOLVED);
    CU_ASSERT_EQ (types[1]->state, DDSI_TYPE_UNRESOLVED);
  }
  ddsrt_mutex_unlock (&gv->typelib_lock);

  import_scc_reply_direct (gv, pairs, 2, (duplicate_member_id && base_first) ? DDS_RETCODE_BAD_PARAMETER : DDS_RETCODE_OK, true);
  ddsrt_mutex_lock (&gv->typelib_lock);
  if (!base_first)
  {
    CU_ASSERT_EQ (types[0]->state, DDSI_TYPE_PARTIAL_RESOLVED);
    CU_ASSERT_EQ (types[1]->state, DDSI_TYPE_PARTIAL_RESOLVED);
    CU_ASSERT_EQ (base->state, DDSI_TYPE_UNRESOLVED);
    CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, base, &base_obj), DDS_RETCODE_OK);
  }
  CU_ASSERT_EQ (base->state, DDSI_TYPE_RESOLVED);
  const enum ddsi_type_state expected = duplicate_member_id ? DDSI_TYPE_INVALID : DDSI_TYPE_RESOLVED;
  CU_ASSERT_EQ (types[0]->state, expected);
  CU_ASSERT_EQ (types[1]->state, expected);
  ddsi_type_unref_locked (gv, base);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  unref_scc_reply_types (gv, types, 2);
}

CU_Test(ddsc_typelookup, scc_failed_import_rolls_back_slots, .init = typelookup_init, .fini = typelookup_fini)
{
  const uint32_t edges[] = { 2, 1 };
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[2] = { 0 };
  struct DDS_XTypes_TypeObject typeobjs[2];
  struct DDS_XTypes_CompleteStructMember members[2];
  struct DDS_XTypes_TypeIdentifier element_typeids[2];
  struct ddsi_type *types[2] = { NULL };
  init_scc_reply_pairs (pairs, typeobjs, members, element_typeids, 2, edges);

  ddsi_typeid_t invalid_base_typeid = { .x = { ._d = DDS_XTypes_EK_COMPLETE, ._u.equivalence_hash = { 0x55 } } };
  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  struct ddsi_type *invalid_base_type = NULL;
  ddsrt_mutex_lock (&gv->typelib_lock);
  dds_return_t ret = ddsi_type_ref_id_locked (gv, &invalid_base_type, &invalid_base_typeid);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  invalid_base_type->state = DDSI_TYPE_INVALID;
  ddsrt_mutex_unlock (&gv->typelib_lock);

  typeobjs[1]._u.complete._u.struct_type.header.base_type = invalid_base_typeid.x;
  pairs[1].type_object = typeobjs[1];
  refresh_scc_reply_hash (pairs, typeobjs, 2);

  ref_scc_reply_types (gv, types, pairs, 2);
  /* The parent uses the first slot. Its dependency must survive rollback of
     the component's own edges when importing the second slot fails. */
  struct DDS_XTypes_TypeObject parent_obj;
  struct DDS_XTypes_CompleteStructMember parent_member;
  init_scc_struct_typeobject (&parent_obj, &parent_member, "SccParent", "child", &pairs[0].type_identifier);
  ddsi_typeid_t parent_id;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&parent_obj, &parent_id), DDS_RETCODE_OK);
  struct ddsi_type *parent;
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &parent, &parent_id), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (gv, parent, &parent_obj), DDS_RETCODE_OK);
  CU_ASSERT_EQ (parent->state, DDSI_TYPE_PARTIAL_RESOLVED);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  import_scc_reply_direct (gv, pairs, 2, DDS_RETCODE_BAD_PARAMETER, true);

  ddsrt_mutex_lock (&gv->typelib_lock);
  for (uint32_t n = 0; n < 2; n++)
  {
    CU_ASSERT_EQ (types[n]->state, DDSI_TYPE_INVALID);
    CU_ASSERT_EQ (types[n]->xt._d, DDS_XTypes_TK_NONE);
  }
  CU_ASSERT_EQ (parent->state, DDSI_TYPE_INVALID);
  ddsi_type_unref_locked (gv, parent);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  unref_scc_reply_types (gv, types, 2);
  ddsrt_mutex_lock (&gv->typelib_lock);
  ddsi_type_unref_locked (gv, invalid_base_type);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_Test(ddsc_typelookup, scc_rejects_hash_mismatch, .init = typelookup_init, .fini = typelookup_fini)
{
  const uint32_t edges[] = { 2, 1 };
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[2] = { 0 };
  struct DDS_XTypes_TypeObject typeobjs[2];
  struct DDS_XTypes_CompleteStructMember members[2];
  struct DDS_XTypes_TypeIdentifier element_typeids[2];
  struct ddsi_type *types[2] = { NULL };
  init_scc_reply_pairs (pairs, typeobjs, members, element_typeids, 2, edges);
  corrupt_scc_reply_hash (pairs, 2);

  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  ref_scc_reply_types (gv, types, pairs, 2);
  add_type_lookup_reply (gv, pairs, 2);
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (size_t n = 0; n < 2; n++)
    CU_ASSERT_EQ (types[n]->state, DDSI_TYPE_UNRESOLVED);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  unref_scc_reply_types (gv, types, 2);
}

CU_Test(ddsc_typelookup, scc_rejects_not_strongly_connected, .init = typelookup_init, .fini = typelookup_fini)
{
  const uint32_t edges[] = { 2, 0 };
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[2] = { 0 };
  struct DDS_XTypes_TypeObject typeobjs[2];
  struct DDS_XTypes_CompleteStructMember members[2];
  struct DDS_XTypes_TypeIdentifier element_typeids[2];
  struct ddsi_type *types[2] = { NULL };
  init_scc_reply_pairs (pairs, typeobjs, members, element_typeids, 2, edges);

  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  ref_scc_reply_types (gv, types, pairs, 2);
  add_type_lookup_reply (gv, pairs, 2);
  assert_scc_reply_types_resolved (gv, types, 2, false);
  unref_scc_reply_types (gv, types, 2);
}

static void count_scc_hash_mismatch_accepted (void *arg, const dds_log_data_t *data)
{
  if (strstr (data->message, "do not reproduce its hash") != NULL)
    ddsrt_atomic_inc32 ((ddsrt_atomic_uint32_t *) arg);
}

static void check_scc_hash_mismatch_allowed (const uint32_t *edges, bool corrupt, bool exp_resolved)
{
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[2] = { 0 };
  struct DDS_XTypes_TypeObject typeobjs[2];
  struct DDS_XTypes_CompleteStructMember members[2];
  struct DDS_XTypes_TypeIdentifier element_typeids[2];
  struct ddsi_type *types[2] = { NULL };
  init_scc_reply_pairs (pairs, typeobjs, members, element_typeids, 2, edges);
  if (corrupt)
    corrupt_scc_reply_hash (pairs, 2);

  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  const int allow_mismatching_typeid = gv->config.allow_mismatching_typeid;
  gv->config.allow_mismatching_typeid = true;
  ddsrt_atomic_uint32_t nwarnings = DDSRT_ATOMIC_UINT32_INIT (0);
  dds_set_log_sink (count_scc_hash_mismatch_accepted, &nwarnings);
  ref_scc_reply_types (gv, types, pairs, 2);
  add_type_lookup_reply (gv, pairs, 2);
  dds_set_log_sink (NULL, NULL);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&nwarnings), (corrupt && exp_resolved) ? 1 : 0);
  // If accepted, the component goes by the hash it was received with
  assert_scc_reply_types_resolved (gv, types, 2, exp_resolved);
  assert_scc_reply_type_deps_resolved (gv, types[0], exp_resolved);
  unref_scc_reply_types (gv, types, 2);
  gv->config.allow_mismatching_typeid = allow_mismatching_typeid;
}

CU_Test(ddsc_typelookup, scc_hash_mismatch_allowed, .init = typelookup_init, .fini = typelookup_fini)
{
  const uint32_t edges[] = { 2, 1 };
  check_scc_hash_mismatch_allowed (edges, true, true);
  check_scc_hash_mismatch_allowed (edges, false, true);
}

CU_Test(ddsc_typelookup, scc_not_strongly_connected_rejected_even_if_mismatch_allowed, .init = typelookup_init, .fini = typelookup_fini)
{
  const uint32_t edges[] = { 2, 0 };
  check_scc_hash_mismatch_allowed (edges, true, false);
  check_scc_hash_mismatch_allowed (edges, false, false);
}

static uint32_t add_proxy_type_lookup_reply (struct ddsi_domaingv *gv, DDS_XTypes_TypeIdentifierTypeObjectPair *pairs, uint32_t npairs)
{
  DDS_Builtin_TypeLookup_Reply reply = {
    .header.remoteEx = DDS_RPC_REMOTE_EX_OK,
    .return_data = { ._d = DDS_Builtin_TypeLookup_getTypes_HashId, ._u.getType = {
      ._d = DDS_RETCODE_OK, ._u.result.types = { ._length = npairs, ._maximum = npairs, ._buffer = pairs } } }
  };
  struct ddsi_generic_proxy_endpoint **matches = NULL;
  uint32_t n_matches = 0;
  struct ddsi_thread_state *thrst = ddsi_lookup_thread_state ();
  ddsi_thread_state_awake (thrst, gv);
  ddsi_tl_add_types (gv, &reply, &matches, &n_matches);
  for (uint32_t i = 0; i < n_matches; i++)
    ddsi_update_proxy_endpoint_matching (gv, matches[i]);
  ddsrt_free (matches);
  ddsi_thread_state_asleep (thrst);
  return n_matches;
}

enum resolve_dep_source {
  RESOLVE_DEP_REPLY,
  RESOLVE_DEP_DYNAMIC,
  RESOLVE_DEP_STATIC,
  RESOLVE_DEP_DESCRIPTOR
};

static void resolve_dep_type (enum resolve_dep_source source, bool complete)
{
  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  char topic_name[100];
  create_unique_topic_name ("ddsc_typelookup", topic_name, sizeof (topic_name));

  // local writer
  dds_entity_t topic = dds_create_topic (g_participant1, &XSpace_dep_test_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_entity_t wr = dds_create_writer (g_participant1, topic, NULL, NULL);
  CU_ASSERT_GT_FATAL (wr, 0);

  DDS_XTypes_TypeInformation *ti;
  typeinfo_deser (&ti, &XSpace_dep_test_peer_desc.type_information);
  struct ddsi_guid pp_guid, rd_guid;
  gen_test_guid (gv, &pp_guid, DDSI_ENTITYID_PARTICIPANT);
  gen_test_guid (gv, &rd_guid, DDSI_ENTITYID_KIND_READER_NO_KEY);
  test_proxy_rd_create (gv, topic_name, ti, DDS_RETCODE_OK, &pp_guid, &rd_guid);
  CU_ASSERT_EQ (dds_get_matched_subscriptions (wr, NULL, 0), 0);

  DDS_XTypes_TypeMapping *tmap;
  typemap_deser (&tmap, &XSpace_dep_test_peer_desc.type_mapping);
  DDS_XTypes_TypeIdentifierTypeObjectPair *pairs = complete ? tmap->identifier_object_pair_complete._buffer : tmap->identifier_object_pair_minimal._buffer;
  CU_ASSERT_EQ (add_proxy_type_lookup_reply (gv, &pairs[0], 1), 1);
  ddsrt_mutex_lock (&gv->typelib_lock);
  struct ddsi_type *proxy_type = ddsi_type_lookup_locked_impl (gv, &pairs[0].type_identifier);
  enum ddsi_type_state proxy_state = proxy_type ? proxy_type->state : DDSI_TYPE_INVALID;
  bool proxy_type_resolved = proxy_type && ddsi_type_resolved_locked (gv, proxy_type, DDSI_TYPE_IGNORE_DEPS);
  bool proxy_deps_resolved = proxy_type && ddsi_type_resolved_locked (gv, proxy_type, DDSI_TYPE_INCLUDE_DEPS);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  CU_ASSERT_NEQ_FATAL (proxy_type, NULL);
  CU_ASSERT_EQ_FATAL (proxy_state, DDSI_TYPE_PARTIAL_RESOLVED);
  CU_ASSERT_FATAL (proxy_type_resolved);
  CU_ASSERT_FATAL (!proxy_deps_resolved);
  CU_ASSERT_EQ (dds_get_matched_subscriptions (wr, NULL, 0), 0);

  if (source == RESOLVE_DEP_DYNAMIC)
  {
    /* Register just the missing child. The proxy uses its previously
       discovered parent, in the one representation installed above. */
    dds_dynamic_type_t child = dds_dynamic_type_create (g_participant1, (dds_dynamic_type_descriptor_t) {
      .kind = DDS_DYNAMIC_STRUCTURE, .name = "XSpace::dep_test_peer_nested" });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_nested (&child, true), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&child, DDS_DYNAMIC_TYPE_EXT_APPENDABLE), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&child, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_INT32, "n1")), DDS_RETCODE_OK);
    dds_typeinfo_t *child_info;
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&child, &child_info), DDS_RETCODE_OK);
    const ddsi_typeid_t *id = complete ? ddsi_typeinfo_complete_typeid (child_info) : ddsi_typeinfo_minimal_typeid (child_info);
    CU_ASSERT_EQ (ddsi_typeid_compare_impl (&id->x, &pairs[1].type_identifier), 0);
    dds_free_typeinfo (child_info);
    dds_dynamic_type_unref (&child);
  }
  else if (source == RESOLVE_DEP_STATIC)
  {
    /* The new topic has a different root. Its type map supplies the
       missing child of the proxy reader's already-discovered type. */
    dds_entity_t carrier = dds_create_topic (g_participant1, &XSpace_dep_test_carrier_desc, "UnrelatedStaticTopic", NULL, NULL);
    CU_ASSERT_GT_FATAL (carrier, 0);
  }
  else if (source == RESOLVE_DEP_DESCRIPTOR)
  {
    /* Learn only the complete graph of a different root. Creating its
       descriptor generates the minimal child that the proxy reader needs. */
    const dds_topic_descriptor_t *carrier = &XSpace_dep_test_carrier_desc;
    ddsi_typeinfo_t *info = ddsi_typeinfo_deser (carrier->type_information.data, carrier->type_information.sz);
    ddsi_typemap_t *map = ddsi_typemap_deser (carrier->type_mapping.data, carrier->type_mapping.sz);
    CU_ASSERT_NEQ_FATAL (info, NULL);
    CU_ASSERT_NEQ_FATAL (map, NULL);
    struct ddsi_type *carrier_type;
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_proxy (gv, &carrier_type, info, DDSI_TYPEID_KIND_COMPLETE, NULL), DDS_RETCODE_OK);
    (void) add_proxy_type_lookup_reply (gv, map->x.identifier_object_pair_complete._buffer, map->x.identifier_object_pair_complete._length);
    CU_ASSERT_FATAL (ddsi_type_resolved (gv, carrier_type, DDSI_TYPE_INCLUDE_DEPS));
    CU_ASSERT_FATAL (!ddsi_type_resolved (gv, proxy_type, DDSI_TYPE_INCLUDE_DEPS));
    CU_ASSERT_EQ (dds_get_matched_subscriptions (wr, NULL, 0), 0);

    dds_topic_descriptor_t *desc;
    CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant1, info, 0, &desc), DDS_RETCODE_OK);
    dds_delete_topic_descriptor (desc);
    ddsi_type_unref (gv, carrier_type);
    ddsi_typemap_fini (map);
    ddsrt_free (map);
    ddsi_typeinfo_free (info);
  }
  else
    CU_ASSERT_EQ (add_proxy_type_lookup_reply (gv, &pairs[1], 1), 1);

  CU_ASSERT (ddsi_type_resolved (gv, proxy_type, DDSI_TYPE_INCLUDE_DEPS));
  CU_ASSERT_EQ (dds_get_matched_subscriptions (wr, NULL, 0), 1);

  // clean up
  test_proxy_rd_fini (gv, &pp_guid, &rd_guid);
  ddsi_typeinfo_fini ((ddsi_typeinfo_t *) ti);
  ddsrt_free (ti);
  ddsi_typemap_fini ((ddsi_typemap_t *) tmap);
  ddsrt_free (tmap);
}

CU_Test (ddsc_typelookup, resolve_dep_type, .init = typelookup_init, .fini = typelookup_fini)
{
  resolve_dep_type (RESOLVE_DEP_REPLY, false);
}

CU_Test (ddsc_typelookup, resolve_dep_type_dynamic_minimal, .init = typelookup_init, .fini = typelookup_fini)
{
  resolve_dep_type (RESOLVE_DEP_DYNAMIC, false);
}

CU_Test (ddsc_typelookup, resolve_dep_type_dynamic_complete, .init = typelookup_init, .fini = typelookup_fini)
{
  resolve_dep_type (RESOLVE_DEP_DYNAMIC, true);
}

CU_Test (ddsc_typelookup, resolve_dep_type_static_minimal, .init = typelookup_init, .fini = typelookup_fini)
{
  resolve_dep_type (RESOLVE_DEP_STATIC, false);
}

CU_Test (ddsc_typelookup, resolve_dep_type_static_complete, .init = typelookup_init, .fini = typelookup_fini)
{
  resolve_dep_type (RESOLVE_DEP_STATIC, true);
}

CU_Test (ddsc_typelookup, resolve_dep_type_descriptor_minimal, .init = typelookup_init, .fini = typelookup_fini)
{
  resolve_dep_type (RESOLVE_DEP_DESCRIPTOR, false);
}

/* Deserialize type information the way discovery does it, so that it is
   validated like that of a remote endpoint. */
static dds_return_t discover_typeinfo (struct ddsi_domaingv *gv, DDS_XTypes_TypeInformation *ti, ddsi_plist_t *plist)
{
  struct dds_type_meta_ser ser;
  typeinfo_ser (&ser, ti);
  const uint32_t parlen = (ser.sz + 3) & ~3u;
  CU_ASSERT_LT_FATAL (parlen, UINT16_MAX);
  const ddsi_parameter_t header = { .parameterid = ddsrt_toLE2u (DDSI_PID_TYPE_INFORMATION), .length = ddsrt_toLE2u ((uint16_t) parlen) };
  const ddsi_parameter_t sentinel = { .parameterid = ddsrt_toLE2u (DDSI_PID_SENTINEL), .length = 0 };
  const size_t bufsz = sizeof (header) + parlen + sizeof (sentinel);
  unsigned char *buf = ddsrt_calloc (1, bufsz);
  memcpy (buf, &header, sizeof (header));
  memcpy (buf + sizeof (header), ser.data, ser.sz);
  memcpy (buf + sizeof (header) + parlen, &sentinel, sizeof (sentinel));
  ddsrt_free ((void *) ser.data);

  const ddsi_plist_src_t src = {
    .protocol_version = { 2, 5 },
    .vendorid = DDSI_VENDORID (EPROSIMA),
    .encoding = DDSI_RTPS_PL_CDR_LE,
    .buf = buf,
    .bufsz = bufsz,
    .strict = false
  };
  const dds_return_t ret = ddsi_plist_init_frommsg (plist, NULL, ~(uint64_t)0, ~(uint64_t)0, &src, gv, DDSI_PLIST_CONTEXT_ENDPOINT);
  ddsrt_free (buf);
  return ret;
}

enum typeinfo_deps_change {
  TYPEINFO_DEPS_UNKNOWN_COUNT,
  TYPEINFO_DEPS_UNKNOWN_COUNT_NO_LIST,
  TYPEINFO_DEPS_UNKNOWN_COUNT_WRONG_KIND,
  TYPEINFO_DEPS_UNKNOWN_COUNT_ZERO_SIZE,
  TYPEINFO_DEPS_PARTIAL_LIST,
  TYPEINFO_DEPS_COUNT_TOO_SMALL,
  TYPEINFO_DEPS_COUNT_MINUS_TWO,
  TYPEINFO_DEPS_COUNT_MINUS_TWO_NO_LIST
};

static void change_typeinfo_deps (struct DDS_XTypes_TypeIdentifierWithDependencies *t, const struct DDS_XTypes_TypeIdentifierWithDependencies *other_kind, enum typeinfo_deps_change change)
{
  CU_ASSERT_EQ_FATAL (t->dependent_typeids._length, 1);
  switch (change)
  {
    case TYPEINFO_DEPS_UNKNOWN_COUNT:
      t->dependent_typeid_count = -1;
      break;
    case TYPEINFO_DEPS_UNKNOWN_COUNT_NO_LIST:
      t->dependent_typeid_count = -1;
      t->dependent_typeids._length = 0;
      break;
    case TYPEINFO_DEPS_UNKNOWN_COUNT_WRONG_KIND:
      t->dependent_typeid_count = -1;
      t->dependent_typeids._buffer[0] = other_kind->typeid_with_size;
      break;
    case TYPEINFO_DEPS_UNKNOWN_COUNT_ZERO_SIZE:
      t->dependent_typeid_count = -1;
      t->dependent_typeids._buffer[0].typeobject_serialized_size = 0;
      break;
    case TYPEINFO_DEPS_PARTIAL_LIST:
      t->dependent_typeid_count = 5;
      break;
    case TYPEINFO_DEPS_COUNT_TOO_SMALL:
      t->dependent_typeid_count = 0;
      break;
    case TYPEINFO_DEPS_COUNT_MINUS_TWO:
      t->dependent_typeid_count = -2;
      break;
    case TYPEINFO_DEPS_COUNT_MINUS_TWO_NO_LIST:
      t->dependent_typeid_count = -2;
      t->dependent_typeids._length = 0;
      break;
  }
}

static void check_typeinfo_deps (enum typeinfo_deps_change change, dds_return_t expected)
{
  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  for (int half = 0; half < 2; half++)
  {
    DDS_XTypes_TypeInformation *ti;
    typeinfo_deser (&ti, &XSpace_dep_test_peer_desc.type_information);
    if (half == 0)
      change_typeinfo_deps (&ti->minimal, &ti->complete, change);
    else
      change_typeinfo_deps (&ti->complete, &ti->minimal, change);
    ddsi_plist_t plist;
    const dds_return_t ret = discover_typeinfo (gv, ti, &plist);
    CU_ASSERT_EQ (ret, expected);
    if (ret == DDS_RETCODE_OK)
      ddsi_plist_fini (&plist);
    ddsi_typeinfo_fini ((ddsi_typeinfo_t *) ti);
    ddsrt_free (ti);
  }
}

CU_Test (ddsc_typelookup, typeinfo_unknown_count_with_list, .init = typelookup_init, .fini = typelookup_fini)
{
  check_typeinfo_deps (TYPEINFO_DEPS_UNKNOWN_COUNT, DDS_RETCODE_OK);

  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  char topic_name[100];
  create_unique_topic_name ("ddsc_typelookup", topic_name, sizeof (topic_name));
  dds_entity_t topic = dds_create_topic (g_participant1, &XSpace_dep_test_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_entity_t wr = dds_create_writer (g_participant1, topic, NULL, NULL);
  CU_ASSERT_GT_FATAL (wr, 0);

  DDS_XTypes_TypeInformation *ti;
  typeinfo_deser (&ti, &XSpace_dep_test_peer_desc.type_information);
  change_typeinfo_deps (&ti->minimal, &ti->complete, TYPEINFO_DEPS_UNKNOWN_COUNT);
  change_typeinfo_deps (&ti->complete, &ti->minimal, TYPEINFO_DEPS_UNKNOWN_COUNT);
  ddsi_plist_t plist;
  CU_ASSERT_EQ_FATAL (discover_typeinfo (gv, ti, &plist), DDS_RETCODE_OK);
  CU_ASSERT_FATAL ((plist.qos.present & DDSI_QP_TYPE_INFORMATION) != 0);

  // The listed dependencies are used to look up the types
  struct ddsi_guid pp_guid, rd_guid;
  gen_test_guid (gv, &pp_guid, DDSI_ENTITYID_PARTICIPANT);
  gen_test_guid (gv, &rd_guid, DDSI_ENTITYID_KIND_READER_NO_KEY);
  test_proxy_rd_create (gv, topic_name, (DDS_XTypes_TypeInformation *) plist.qos.type_information, DDS_RETCODE_OK, &pp_guid, &rd_guid);
  ddsi_plist_fini (&plist);
  CU_ASSERT_EQ (dds_get_matched_subscriptions (wr, NULL, 0), 0);
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_NEQ (ddsi_type_lookup_locked_impl (gv, &ti->minimal.dependent_typeids._buffer[0].type_id), NULL);
  ddsrt_mutex_unlock (&gv->typelib_lock);

  DDS_XTypes_TypeMapping *tmap;
  typemap_deser (&tmap, &XSpace_dep_test_peer_desc.type_mapping);
  CU_ASSERT_GT (add_proxy_type_lookup_reply (gv, tmap->identifier_object_pair_minimal._buffer, tmap->identifier_object_pair_minimal._length), 0);
  CU_ASSERT_EQ (dds_get_matched_subscriptions (wr, NULL, 0), 1);

  test_proxy_rd_fini (gv, &pp_guid, &rd_guid);
  ddsi_typeinfo_fini ((ddsi_typeinfo_t *) ti);
  ddsrt_free (ti);
  ddsi_typemap_fini ((ddsi_typemap_t *) tmap);
  ddsrt_free (tmap);
}

CU_Test (ddsc_typelookup, typeinfo_unknown_count_wrong_kind_rejected, .init = typelookup_init, .fini = typelookup_fini)
{
  check_typeinfo_deps (TYPEINFO_DEPS_UNKNOWN_COUNT_WRONG_KIND, DDS_RETCODE_BAD_PARAMETER);
}

CU_Test (ddsc_typelookup, typeinfo_unknown_count_zero_size_rejected, .init = typelookup_init, .fini = typelookup_fini)
{
  check_typeinfo_deps (TYPEINFO_DEPS_UNKNOWN_COUNT_ZERO_SIZE, DDS_RETCODE_BAD_PARAMETER);
}

CU_Test (ddsc_typelookup, typeinfo_count_minus_two_rejected, .init = typelookup_init, .fini = typelookup_fini)
{
  check_typeinfo_deps (TYPEINFO_DEPS_COUNT_MINUS_TWO, DDS_RETCODE_BAD_PARAMETER);
  check_typeinfo_deps (TYPEINFO_DEPS_COUNT_MINUS_TWO_NO_LIST, DDS_RETCODE_BAD_PARAMETER);
}

CU_Test (ddsc_typelookup, typeinfo_count_and_list_length, .init = typelookup_init, .fini = typelookup_fini)
{
  check_typeinfo_deps (TYPEINFO_DEPS_UNKNOWN_COUNT_NO_LIST, DDS_RETCODE_OK);
  check_typeinfo_deps (TYPEINFO_DEPS_PARTIAL_LIST, DDS_RETCODE_OK);
  check_typeinfo_deps (TYPEINFO_DEPS_COUNT_TOO_SMALL, DDS_RETCODE_BAD_PARAMETER);
}

/* An SCCIdentifier (scc_index 0) stands for its component (XTypes 1.3
   7.3.4.9.3): it can be a dependency, but it is not a type. */
static void set_scc_identifier (struct DDS_XTypes_TypeIdentifier *type_id)
{
  CU_ASSERT_EQ_FATAL (type_id->_d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  type_id->_u.sc_component_id.scc_index = 0;
}

/* Replace the dependencies in one half of the type information by the
   SCCIdentifier of the component of its root, as other implementations
   announce it. */
static void typeinfo_use_scc_identifier_dep (struct DDS_XTypes_TypeIdentifierWithDependencies *t)
{
  CU_ASSERT_GEQ_FATAL (t->dependent_typeids._length, 1);
  for (uint32_t n = 0; n < t->dependent_typeids._length; n++)
    ddsi_typeid_fini_impl (&t->dependent_typeids._buffer[n].type_id);
  t->dependent_typeids._length = 1;
  t->dependent_typeid_count = 1;
  t->dependent_typeids._buffer[0].type_id = t->typeid_with_size.type_id;
  set_scc_identifier (&t->dependent_typeids._buffer[0].type_id);
}

static DDS_XTypes_TypeInformation *recursive_typeinfo_with_scc_identifier (const struct recursive_scc_dynamic_type *dtype, bool root_too)
{
  DDS_XTypes_TypeInformation *ti = (DDS_XTypes_TypeInformation *) ddsi_typeinfo_dup ((const ddsi_typeinfo_t *) dtype->type_info);
  CU_ASSERT_NEQ_FATAL (ti, NULL);
  typeinfo_use_scc_identifier_dep (&ti->minimal);
  typeinfo_use_scc_identifier_dep (&ti->complete);
  if (root_too)
  {
    set_scc_identifier (&ti->minimal.typeid_with_size.type_id);
    set_scc_identifier (&ti->complete.typeid_with_size.type_id);
  }
  return ti;
}

static dds_entity_t create_recursive_scc_writer (const struct recursive_scc_dynamic_type *dtype, char *topic_name, size_t topic_name_size)
{
  dds_topic_descriptor_t *desc;
  dds_return_t ret = dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, g_participant1, dtype->type_info, 0, &desc);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  create_unique_topic_name ("ddsc_typelookup", topic_name, topic_name_size);
  dds_entity_t topic = dds_create_topic (g_participant1, desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_delete_topic_descriptor (desc);
  /* The injected proxy readers accept XCDR2 only */
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2 });
  dds_entity_t wr = dds_create_writer (g_participant1, topic, qos, NULL);
  CU_ASSERT_GT_FATAL (wr, 0);
  dds_delete_qos (qos);
  return wr;
}

static void free_recursive_scc_dynamic_type (struct recursive_scc_dynamic_type *dtype)
{
  dds_free_typeinfo (dtype->type_info);
  dds_dynamic_type_unref (&dtype->da);
  dds_dynamic_type_unref (&dtype->db);
}

CU_Test (ddsc_typelookup, typeinfo_scc_identifier_dependency, .init = typelookup_init, .fini = typelookup_fini)
{
  struct recursive_scc_dynamic_type dtype;
  create_recursive_scc_dynamic_type (g_participant1, &dtype);
  DDS_XTypes_TypeInformation *ti = recursive_typeinfo_with_scc_identifier (&dtype, false);

  /* The SCCIdentifier gives placeholders for all members of the component
     in a domain that doesn't know the type yet */
  struct ddsi_domaingv *gv2 = get_domaingv (g_participant2);
  for (int kind = 0; kind < 2; kind++)
  {
    const struct DDS_XTypes_TypeIdentifierWithDependencies *half = kind ? &ti->complete : &ti->minimal;
    struct ddsi_type *type;
    dds_return_t ret = ddsi_type_ref_proxy (gv2, &type, (const ddsi_typeinfo_t *) ti, kind ? DDSI_TYPEID_KIND_COMPLETE : DDSI_TYPEID_KIND_MINIMAL, NULL);
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    ddsrt_mutex_lock (&gv2->typelib_lock);
    for (int32_t i = 0; i <= 2; i++)
    {
      struct DDS_XTypes_TypeIdentifier member_id = half->dependent_typeids._buffer[0].type_id;
      member_id._u.sc_component_id.scc_index = i;
      if (i == 0)
        CU_ASSERT_EQ (ddsi_type_lookup_locked_impl (gv2, &member_id), NULL);
      else
        CU_ASSERT_NEQ (ddsi_type_lookup_locked_impl (gv2, &member_id), NULL);
    }
    ddsi_type_unref_locked (gv2, type);
    ddsrt_mutex_unlock (&gv2->typelib_lock);
  }

  /* A remote reader that announces it is created and matches */
  char topic_name[100];
  dds_entity_t wr = create_recursive_scc_writer (&dtype, topic_name, sizeof (topic_name));
  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  struct ddsi_guid pp_guid, rd_guid;
  gen_test_guid (gv, &pp_guid, DDSI_ENTITYID_PARTICIPANT);
  gen_test_guid (gv, &rd_guid, DDSI_ENTITYID_KIND_READER_NO_KEY);
  test_proxy_rd_create (gv, topic_name, ti, DDS_RETCODE_OK, &pp_guid, &rd_guid);
  CU_ASSERT_EQ (dds_get_matched_subscriptions (wr, NULL, 0), 1);
  test_proxy_rd_fini (gv, &pp_guid, &rd_guid);

  ddsi_typeinfo_free ((ddsi_typeinfo_t *) ti);
  free_recursive_scc_dynamic_type (&dtype);
}

static void count_scc_identifier_root (void *arg, const dds_log_data_t *data)
{
  if (strstr (data->message, "is an SCCIdentifier (scc_index 0)") != NULL)
    ddsrt_atomic_inc32 ((ddsrt_atomic_uint32_t *) arg);
}

/* Whether the built-in topic of ENDPOINTS has an endpoint with GUID */
static bool builtin_topic_has_endpoint (dds_entity_t participant, dds_entity_t endpoints, const ddsi_guid_t *guid)
{
  ddsi_guid_t nguid = ddsi_hton_guid (*guid);
  dds_guid_t key;
  memcpy (&key, &nguid, sizeof (key));
  const dds_entity_t rd = dds_create_reader (participant, endpoints, NULL, NULL);
  CU_ASSERT_GT_FATAL (rd, 0);
  bool found = false;
  const dds_time_t tend = dds_time () + DDS_SECS (5);
  while (!found && dds_time () < tend)
  {
    void *raw = NULL;
    dds_sample_info_t info;
    int32_t n;
    while (!found && (n = dds_take (rd, &raw, &info, 1, 1)) == 1)
    {
      const dds_builtintopic_endpoint_t *ep = raw;
      if (info.valid_data && memcmp (&ep->key, &key, sizeof (key)) == 0)
        found = true;
      dds_return_loan (rd, &raw, n);
    }
    if (!found)
      dds_sleepfor (DDS_MSECS (10));
  }
  dds_delete (rd);
  return found;
}

static const struct ddsi_type_pair *proxy_endpoint_type_pair_locked (struct ddsi_domaingv *gv, bool writer, const ddsi_guid_t *guid)
{
  const struct ddsi_proxy_endpoint_common *c;
  if (writer)
  {
    const struct ddsi_proxy_writer *pwr = ddsi_entidx_lookup_proxy_writer_guid (gv->entity_index, guid);
    CU_ASSERT_NEQ_FATAL (pwr, NULL);
    c = &pwr->c;
  }
  else
  {
    const struct ddsi_proxy_reader *prd = ddsi_entidx_lookup_proxy_reader_guid (gv->entity_index, guid);
    CU_ASSERT_NEQ_FATAL (prd, NULL);
    c = &prd->c;
  }
  return c->type_pair;
}

/* The type information doesn't identify a type: also with equal type names,
   matching fails on the type consistency policy */
static void check_failed_type_pair_does_not_match (struct ddsi_domaingv *gv, const struct ddsi_type_pair *failed)
{
  dds_qos_t rdqos, wrqos;
  ddsi_xqos_init_empty (&rdqos);
  ddsi_xqos_init_empty (&wrqos);
  ddsi_xqos_mergein_missing (&rdqos, &ddsi_default_qos_reader, ~(uint64_t)0);
  ddsi_xqos_mergein_missing (&wrqos, &ddsi_default_qos_writer, ~(uint64_t)0);
  dds_qos_t *qs[] = { &rdqos, &wrqos };
  for (size_t n = 0; n < 2; n++)
  {
    qs[n]->present |= DDSI_QP_TOPIC_NAME | DDSI_QP_TYPE_NAME;
    qs[n]->topic_name = ddsrt_strdup ("T");
    qs[n]->type_name = ddsrt_strdup ("dummy");
  }
  dds_qset_data_representation (&rdqos, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2 });
  dds_qset_data_representation (&wrqos, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2 });
  const struct ddsi_type_pair none = { .minimal = NULL, .complete = NULL, .failure = DDSI_TYPE_PAIR_OK };
  for (int writer = 0; writer < 2; writer++)
  {
    dds_qos_policy_id_t reason = DDS_INVALID_QOS_POLICY_ID;
    bool rd_lookup = false, wr_lookup = false;
    CU_ASSERT (!ddsi_qos_match_p (gv, &rdqos, &wrqos, &reason, writer ? &none : failed, writer ? failed : &none,
                                  DDSI_STRONG_ASSIGNABILITY_RELAXED, &rd_lookup, &wr_lookup));
    CU_ASSERT_EQ (reason, DDS_TYPE_CONSISTENCY_ENFORCEMENT_QOS_POLICY_ID);
    CU_ASSERT (!rd_lookup && !wr_lookup);
  }
  /* Without type information on both sides, the type names decide */
  dds_qos_policy_id_t reason = DDS_INVALID_QOS_POLICY_ID;
  CU_ASSERT (ddsi_qos_match_p (gv, &rdqos, &wrqos, &reason, &none, &none, DDSI_STRONG_ASSIGNABILITY_RELAXED, NULL, NULL));
  ddsi_xqos_fini (&rdqos);
  ddsi_xqos_fini (&wrqos);
}

#ifdef DDS_HAS_TOPIC_DISCOVERY
/* A remote topic with type information TI is refused: there is neither a
   proxy topic nor a topic definition for it */
static void check_proxy_topic_refused (struct ddsi_domaingv *gv, const char *topic_name, DDS_XTypes_TypeInformation *ti)
{
  ddsi_plist_t plist;
  ddsi_plist_init_empty (&plist);
  plist.qos.present |= DDSI_QP_TOPIC_NAME | DDSI_QP_TYPE_NAME | DDSI_QP_TYPE_INFORMATION;
  plist.qos.topic_name = ddsrt_strdup (topic_name);
  plist.qos.type_name = ddsrt_strdup ("dummy");
  plist.qos.type_information = ddsi_typeinfo_dup ((struct ddsi_typeinfo *) ti);
  ddsi_xqos_mergein_missing (&plist.qos, &ddsi_default_qos_topic, ~(uint64_t)0);

  struct ddsi_guid pp_guid, tp_guid;
  gen_test_guid (gv, &pp_guid, DDSI_ENTITYID_PARTICIPANT);
  gen_test_guid (gv, &tp_guid, DDSI_ENTITYID_KIND_CYCLONE_TOPIC_USER);
  struct ddsi_thread_state * const thrst = ddsi_lookup_thread_state ();
  ddsi_thread_state_awake (thrst, gv);
  struct ddsi_addrset *as = ddsi_new_addrset ();
  ddsi_add_locator_to_addrset (gv, as, &gv->loc_default_uc, gv->xmit_conns_data);
  ddsi_ref_addrset (as); // new_proxy_participant does not add a ref
  struct ddsi_proxy_participant *proxypp;
  CU_ASSERT_NEQ_FATAL (ddsi_new_proxy_participant (&proxypp, gv, &pp_guid, 0, as, as, &plist, DDS_INFINITY, DDSI_VENDORID_ECLIPSE, ddsrt_time_wallclock (), 1), 0);
  const ddsi_typeid_t *tid_minimal = ddsi_typeinfo_minimal_typeid (plist.qos.type_information);
  const ddsi_typeid_t *tid_complete = ddsi_typeinfo_complete_typeid (plist.qos.type_information);
  CU_ASSERT_EQ (ddsi_new_proxy_topic (proxypp, 1, &tp_guid, tid_minimal, tid_complete, &plist.qos, ddsrt_time_wallclock ()), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (ddsi_lookup_proxy_topic (proxypp, &tp_guid), NULL);
  ddsi_typeid_t *matched_type_id = NULL;
  dds_qos_t *tpqos = ddsi_lookup_topic_definition_qos (gv, topic_name, tid_complete, &matched_type_id);
  CU_ASSERT_EQ (tpqos, NULL);
  CU_ASSERT_EQ (matched_type_id, NULL);
  ddsi_delete_proxy_participant_by_guid (gv, &pp_guid, ddsrt_time_wallclock (), false);
  ddsi_thread_state_asleep (thrst);
  ddsi_plist_fini (&plist);
}
#endif

CU_Test (ddsc_typelookup, scc_identifier_root_refused, .init = typelookup_init, .fini = typelookup_fini)
{
  struct recursive_scc_dynamic_type dtype;
  create_recursive_scc_dynamic_type (g_participant1, &dtype);
  DDS_XTypes_TypeInformation *ti = recursive_typeinfo_with_scc_identifier (&dtype, true);
  char topic_name[100];
  dds_entity_t wr = create_recursive_scc_writer (&dtype, topic_name, sizeof (topic_name));
  dds_entity_t topic = dds_get_topic (wr);
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_qos_t *rdqos = dds_create_qos ();
  dds_qset_data_representation (rdqos, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2 });
  dds_entity_t rd = dds_create_reader (g_participant1, topic, rdqos, NULL);
  CU_ASSERT_GT_FATAL (rd, 0);
  dds_delete_qos (rdqos);
  struct ddsi_domaingv *gv = get_domaingv (g_participant1);

  ddsrt_atomic_uint32_t nwarnings = DDSRT_ATOMIC_UINT32_INIT (0);
  dds_set_log_sink (count_scc_identifier_root, &nwarnings);

  /* Local type information with such a root is refused */
  DDS_XTypes_TypeMapping *tmap;
  {
    unsigned char *data;
    uint32_t sz;
    struct ddsi_type *type = ddsi_type_lookup (gv, ddsi_typeinfo_complete_typeid ((const ddsi_typeinfo_t *) dtype.type_info));
    CU_ASSERT_NEQ_FATAL (type, NULL);
    CU_ASSERT_EQ_FATAL (ddsi_type_get_typemap_ser (gv, type, &data, &sz), DDS_RETCODE_OK);
    typemap_deser (&tmap, &(struct dds_type_meta_ser) { .data = data, .sz = sz });
    ddsrt_free (data);
  }
  struct ddsi_type *minimal, *complete;
  CU_ASSERT_EQ (ddsi_type_add (get_domaingv (g_participant2), &minimal, &complete, (const ddsi_typeinfo_t *) ti, (const ddsi_typemap_t *) tmap), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&nwarnings), 1);

  /* A remote reader or writer announcing it exists, is visible in the
     built-in topics and doesn't match, with the type consistency policy as
     the incompatible policy, at both ends */
  const struct test_proxy_pp_info ppinfo = { .vendor = DDSI_VENDORID_ECLIPSE, .has_version_info = false };
  for (int writer = 0; writer < 2; writer++)
  {
    struct ddsi_guid pp_guid, ep_guid;
    gen_test_guid (gv, &pp_guid, DDSI_ENTITYID_PARTICIPANT);
    gen_test_guid (gv, &ep_guid, writer ? DDSI_ENTITYID_KIND_WRITER_NO_KEY : DDSI_ENTITYID_KIND_READER_NO_KEY);
    test_proxy_ep_create (gv, topic_name, ti, writer, &ppinfo, DDS_RETCODE_OK, &pp_guid, &ep_guid);
    CU_ASSERT_EQ (ddsrt_atomic_ld32 (&nwarnings), 2 + (uint32_t) writer);

    ddsi_thread_state_awake (ddsi_lookup_thread_state (), gv);
    const struct ddsi_type_pair *type_pair = proxy_endpoint_type_pair_locked (gv, writer, &ep_guid);
    CU_ASSERT_FATAL (type_pair != NULL);
    CU_ASSERT_EQ (type_pair->failure, DDSI_TYPE_PAIR_ROOT_SCC_IDENTIFIER);
    CU_ASSERT (type_pair->minimal == NULL && type_pair->complete == NULL);
    check_failed_type_pair_does_not_match (gv, type_pair);
    ddsi_thread_state_asleep (ddsi_lookup_thread_state ());

    CU_ASSERT (builtin_topic_has_endpoint (g_participant1, writer ? DDS_BUILTIN_TOPIC_DCPSPUBLICATION : DDS_BUILTIN_TOPIC_DCPSSUBSCRIPTION, &ep_guid));
    if (writer)
    {
      dds_requested_incompatible_qos_status_t st;
      CU_ASSERT_EQ_FATAL (dds_get_requested_incompatible_qos_status (rd, &st), DDS_RETCODE_OK);
      CU_ASSERT_EQ (st.total_count, 1);
      CU_ASSERT_EQ (st.last_policy_id, DDS_TYPE_CONSISTENCY_ENFORCEMENT_QOS_POLICY_ID);
      CU_ASSERT_EQ (dds_get_matched_publications (rd, NULL, 0), 1); // the local writer
    }
    else
    {
      dds_offered_incompatible_qos_status_t st;
      CU_ASSERT_EQ_FATAL (dds_get_offered_incompatible_qos_status (wr, &st), DDS_RETCODE_OK);
      CU_ASSERT_EQ (st.total_count, 1);
      CU_ASSERT_EQ (st.last_policy_id, DDS_TYPE_CONSISTENCY_ENFORCEMENT_QOS_POLICY_ID);
      CU_ASSERT_EQ (dds_get_matched_subscriptions (wr, NULL, 0), 1); // the local reader
    }
    test_proxy_ep_fini (gv, writer, &pp_guid, &ep_guid);
  }

#ifdef DDS_HAS_TOPIC_DISCOVERY
  /* A remote topic announcing it is ignored, with the warning */
  check_proxy_topic_refused (gv, topic_name, ti);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&nwarnings), 4);
#endif
  dds_set_log_sink (NULL, NULL);

  /* A single TypeObject can't represent a component */
  dds_typeobj_t *obj = NULL;
  CU_ASSERT_EQ (dds_get_typeobj (g_participant1, (const dds_typeid_t *) &ti->complete.typeid_with_size.type_id, 0, &obj), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (obj, NULL);

  ddsi_typemap_fini ((ddsi_typemap_t *) tmap);
  ddsrt_free (tmap);
  ddsi_typeinfo_free ((ddsi_typeinfo_t *) ti);
  free_recursive_scc_dynamic_type (&dtype);
}

/* A reply or TypeMap that also keys the component by its SCCIdentifier:
   that pair is skipped, the members are imported from their own pairs */
static void init_scc_pairs_with_identifier (DDS_XTypes_TypeIdentifierTypeObjectPair *pairs3, const DDS_XTypes_TypeIdentifierTypeObjectPair *pairs2)
{
  pairs3[0] = pairs2[0];
  set_scc_identifier (&pairs3[0].type_identifier);
  pairs3[1] = pairs2[0];
  pairs3[2] = pairs2[1];
}

CU_Test (ddsc_typelookup, scc_collect_skips_identifier_pair, .init = typelookup_init, .fini = typelookup_fini)
{
  const uint32_t edges[] = { 2, 1 };
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[2] = { 0 }, pairs3[3];
  struct DDS_XTypes_TypeObject typeobjs[2];
  struct DDS_XTypes_CompleteStructMember members[2];
  struct DDS_XTypes_TypeIdentifier element_typeids[2];
  struct ddsi_type *types[2] = { NULL };
  init_scc_reply_pairs (pairs, typeobjs, members, element_typeids, 2, edges);
  init_scc_pairs_with_identifier (pairs3, pairs);

  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  ref_scc_reply_types (gv, types, pairs, 2);
  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair pairseq = { ._maximum = 3, ._length = 3, ._buffer = pairs3, ._release = false };
  bool complete = false;
  ddsrt_mutex_lock (&gv->typelib_lock);
  dds_return_t ret = ddsi_type_add_scc_typeobjs_locked (gv, &pairseq, &pairs3[1].type_identifier, true, &complete);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  CU_ASSERT (complete);
  CU_ASSERT_EQ (ddsi_type_lookup_locked_impl (gv, &pairs3[0].type_identifier), NULL);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  assert_scc_reply_types_resolved (gv, types, 2, true);
  unref_scc_reply_types (gv, types, 2);
}

CU_Test (ddsc_typelookup, reply_with_identifier_key_resolves, .init = typelookup_init, .fini = typelookup_fini)
{
  const uint32_t edges[] = { 2, 1 };
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[2] = { 0 }, pairs3[3];
  struct DDS_XTypes_TypeObject typeobjs[2];
  struct DDS_XTypes_CompleteStructMember members[2];
  struct DDS_XTypes_TypeIdentifier element_typeids[2];
  struct ddsi_type *types[2] = { NULL };
  init_scc_reply_pairs (pairs, typeobjs, members, element_typeids, 2, edges);
  init_scc_pairs_with_identifier (pairs3, pairs);

  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  ref_scc_reply_types (gv, types, pairs, 2);
  add_type_lookup_reply (gv, pairs3, 3);
  assert_scc_reply_types_resolved (gv, types, 2, true);
  assert_scc_reply_type_deps_resolved (gv, types[0], true);
  unref_scc_reply_types (gv, types, 2);

  /* Pairs keyed only by the SCCIdentifier can't be placed: nothing is
     imported */
  ref_scc_reply_types (gv, types, pairs, 2);
  add_type_lookup_reply (gv, pairs3, 1);
  assert_scc_reply_types_resolved (gv, types, 2, false);
  unref_scc_reply_types (gv, types, 2);
}

CU_Test (ddsc_typelookup, typemap_with_identifier_key_resolves, .init = typelookup_init, .fini = typelookup_fini)
{
  struct recursive_scc_dynamic_type dtype;
  create_recursive_scc_dynamic_type (g_participant1, &dtype);
  struct ddsi_domaingv *gv1 = get_domaingv (g_participant1);
  const ddsi_typeinfo_t *ti = (const ddsi_typeinfo_t *) dtype.type_info;
  struct ddsi_type *type = ddsi_type_lookup (gv1, ddsi_typeinfo_complete_typeid (ti));
  CU_ASSERT_NEQ_FATAL (type, NULL);
  unsigned char *data;
  uint32_t sz;
  CU_ASSERT_EQ_FATAL (ddsi_type_get_typemap_ser (gv1, type, &data, &sz), DDS_RETCODE_OK);
  DDS_XTypes_TypeMapping *tmap;
  typemap_deser (&tmap, &(struct dds_type_meta_ser) { .data = data, .sz = sz });
  ddsrt_free (data);

  /* Add a pair keyed by the SCCIdentifier to both halves */
  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *halves[] = { &tmap->identifier_object_pair_minimal, &tmap->identifier_object_pair_complete };
  for (size_t h = 0; h < 2; h++)
  {
    dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *seq = halves[h];
    uint32_t i;
    for (i = 0; i < seq->_length; i++)
      if (seq->_buffer[i].type_identifier._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
        break;
    CU_ASSERT_LT_FATAL (i, seq->_length);
    seq->_buffer = ddsrt_realloc (seq->_buffer, (seq->_length + 1) * sizeof (*seq->_buffer));
    seq->_buffer[seq->_length].type_identifier = seq->_buffer[i].type_identifier;
    set_scc_identifier (&seq->_buffer[seq->_length].type_identifier);
    /* What it holds doesn't matter, an empty struct needs no memory */
    struct DDS_XTypes_TypeObject *obj = &seq->_buffer[seq->_length].type_object;
    memset (obj, 0, sizeof (*obj));
    obj->_d = seq->_buffer[i].type_object._d;
    if (obj->_d == DDS_XTypes_EK_MINIMAL)
      obj->_u.minimal._d = DDS_XTypes_TK_STRUCTURE;
    else
      obj->_u.complete._d = DDS_XTypes_TK_STRUCTURE;
    seq->_length++;
    seq->_maximum = seq->_length;
  }

  struct ddsi_domaingv *gv2 = get_domaingv (g_participant2);
  struct ddsi_type *minimal, *complete;
  CU_ASSERT_EQ_FATAL (ddsi_type_add (gv2, &minimal, &complete, ti, (const ddsi_typemap_t *) tmap), DDS_RETCODE_OK);
  CU_ASSERT (ddsi_type_resolved (gv2, minimal, DDSI_TYPE_INCLUDE_DEPS));
  CU_ASSERT (ddsi_type_resolved (gv2, complete, DDSI_TYPE_INCLUDE_DEPS));
  ddsi_type_unref (gv2, minimal);
  ddsi_type_unref (gv2, complete);
  ddsi_typemap_fini ((ddsi_typemap_t *) tmap);
  ddsrt_free (tmap);
  free_recursive_scc_dynamic_type (&dtype);
}

static void check_reply_pairs_scc (const struct DDS_XTypes_TypeIdentifierTypeObjectPairSeq *types, uint32_t first, const struct DDS_XTypes_TypeIdentifier *scc_id)
{
  for (uint32_t n = 0; n < 2; n++)
  {
    const struct DDS_XTypes_TypeIdentifier *id = &types->_buffer[first + n].type_identifier;
    CU_ASSERT_EQ_FATAL (id->_d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
    CU_ASSERT (ddsi_type_scc_id_same_component_impl (&id->_u.sc_component_id, &scc_id->_u.sc_component_id));
    CU_ASSERT_EQ (id->_u.sc_component_id.scc_index, (int32_t) n + 1);
  }
}

CU_Test (ddsc_typelookup, serve_scc_identifier_request, .init = typelookup_init, .fini = typelookup_fini)
{
  struct recursive_scc_dynamic_type dtype;
  create_recursive_scc_dynamic_type (g_participant1, &dtype);
  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  char topic_name[100];
  create_unique_topic_name ("ddsc_typelookup", topic_name, sizeof (topic_name));
  dds_entity_t topic = dds_create_topic (g_participant1, &XSpace_XType1_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  ddsi_typeinfo_t *other = ddsi_typeinfo_deser (XSpace_XType1_desc.type_information.data, XSpace_XType1_desc.type_information.sz);
  CU_ASSERT_NEQ_FATAL (other, NULL);

  const struct DDS_XTypes_TypeIdentifier *root = &ddsi_typeinfo_complete_typeid ((const ddsi_typeinfo_t *) dtype.type_info)->x;
  struct DDS_XTypes_TypeIdentifier ids[3] = { *root, *root, ddsi_typeinfo_complete_typeid (other)->x };
  set_scc_identifier (&ids[0]);
  ids[1]._u.sc_component_id.scc_index = 3; // not a member
  for (int force_unresolved = 0; force_unresolved < 2; force_unresolved++)
  {
    struct ddsi_type *member2 = NULL;
    enum ddsi_type_state saved_state = DDSI_TYPE_RESOLVED;
    if (force_unresolved)
    {
      ddsrt_mutex_lock (&gv->typelib_lock);
      const struct ddsi_type *type = ddsi_type_lookup_locked_impl (gv, root);
      CU_ASSERT_FATAL (type != NULL && type->scc != NULL && type->scc->n_wire_types == 2);
      member2 = type->scc->types[1];
      saved_state = member2->state;
      member2->state = DDSI_TYPE_UNRESOLVED;
      ddsrt_mutex_unlock (&gv->typelib_lock);
    }
    for (int member_request = 0; member_request < 2; member_request++)
    {
      /* An SCCIdentifier or a member id, an invalid one, another type */
      struct DDS_XTypes_TypeIdentifier req_ids[3] = { ids[0], ids[1], ids[2] };
      if (member_request)
        req_ids[0] = *root;
      const dds_sequence_DDS_XTypes_TypeIdentifier req = { ._maximum = 3, ._length = 3, ._buffer = req_ids, ._release = false };
      struct DDS_XTypes_TypeIdentifierTypeObjectPairSeq types;
      CU_ASSERT_EQ_FATAL (ddsi_tl_build_getTypes_reply (gv, &req, &types), DDS_RETCODE_OK);
      if (force_unresolved)
      {
        CU_ASSERT_EQ_FATAL (types._length, 1);
      }
      else
      {
        CU_ASSERT_EQ_FATAL (types._length, 3);
        check_reply_pairs_scc (&types, 0, root);
      }
      CU_ASSERT_EQ (ddsi_typeid_compare_impl (&types._buffer[types._length - 1].type_identifier, &ids[2]), 0);

      if (!force_unresolved && !member_request)
      {
        /* The reply resolves the type in another domain */
        struct ddsi_domaingv *gv2 = get_domaingv (g_participant2);
        struct ddsi_type *remote;
        const ddsi_typeid_t remote_id = { .x = *root };
        ddsrt_mutex_lock (&gv2->typelib_lock);
        CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv2, &remote, &remote_id), DDS_RETCODE_OK);
        ddsrt_mutex_unlock (&gv2->typelib_lock);
        add_type_lookup_reply (gv2, types._buffer, types._length);
        CU_ASSERT (ddsi_type_resolved (gv2, remote, DDSI_TYPE_IGNORE_DEPS));
        ddsi_type_unref (gv2, remote);
      }
      ddsi_tl_getTypes_reply_fini (&types);
    }
    if (force_unresolved)
    {
      ddsrt_mutex_lock (&gv->typelib_lock);
      member2->state = saved_state;
      ddsrt_mutex_unlock (&gv->typelib_lock);
    }
  }

  ddsi_typeinfo_free (other);
  free_recursive_scc_dynamic_type (&dtype);
}

struct legacy_scc_log {
  const char *hash;       /* hash of the recursive type in the warning */
  const char *topic_name; /* topic and type in dds_create_topic's warning */
  const char *type_name;
  ddsrt_atomic_uint32_t regenerate;
  ddsrt_atomic_uint32_t topic;
  ddsrt_atomic_uint32_t accepted;
};

static void count_legacy_scc_warnings (void *arg, const dds_log_data_t *data)
{
  struct legacy_scc_log *log = arg;
  if (strstr (data->message, "must be regenerated") != NULL && strstr (data->message, log->hash) != NULL)
    ddsrt_atomic_inc32 (&log->regenerate);
  if (strstr (data->message, "dds_create_topic") != NULL && strstr (data->message, log->topic_name) != NULL &&
      strstr (data->message, log->type_name) != NULL)
    ddsrt_atomic_inc32 (&log->topic);
  if (strstr (data->message, "AllowMismatchingTypeId") != NULL && strstr (data->message, log->hash) != NULL)
    ddsrt_atomic_inc32 (&log->accepted);
}

static const struct legacy_scc_case {
  const dds_topic_descriptor_t *desc;
  const char *hash; /* of the recursive type, as 11.1.0 generated it */
} legacy_scc_cases[] = {
  { &legacy_M_TreeNode_desc, "08cfbd1b60b8e93d5e65473c2974" },
  { &legacy_M_A_desc, "5d70f3f12963e3a0ee5ffb568d4d" },
  { &legacy_M2_Holder_desc, "08cfbd1b60b8e93d5e65473c2974" } /* M::TreeNode */
};

/* Code generated by 11.1.0 for a recursive type, or a type containing one,
   has hashes without the DHEADER of the TypeObject sequence. Creating a topic
   for it fails, with warnings that say why and for which topic. */
CU_Test (ddsc_typelookup, scc_legacy_generated_topic_rejected, .init = typelookup_init, .fini = typelookup_fini)
{
  for (size_t c = 0; c < sizeof (legacy_scc_cases) / sizeof (legacy_scc_cases[0]); c++)
  {
    char topic_name[100];
    create_unique_topic_name ("ddsc_typelookup", topic_name, sizeof (topic_name));
    struct legacy_scc_log log = {
      .hash = legacy_scc_cases[c].hash, .topic_name = topic_name, .type_name = legacy_scc_cases[c].desc->m_typename,
      .regenerate = DDSRT_ATOMIC_UINT32_INIT (0), .topic = DDSRT_ATOMIC_UINT32_INIT (0), .accepted = DDSRT_ATOMIC_UINT32_INIT (0)
    };
    dds_set_log_sink (count_legacy_scc_warnings, &log);
    dds_entity_t topic = dds_create_topic (g_participant1, legacy_scc_cases[c].desc, topic_name, NULL, NULL);
    dds_set_log_sink (NULL, NULL);
    CU_ASSERT_EQ (topic, DDS_RETCODE_BAD_PARAMETER);
    CU_ASSERT_EQ (ddsrt_atomic_ld32 (&log.regenerate), 1);
    CU_ASSERT_EQ (ddsrt_atomic_ld32 (&log.topic), 1);
    CU_ASSERT_EQ (ddsrt_atomic_ld32 (&log.accepted), 0);
  }

  /* The same types generated now are fine */
  const dds_topic_descriptor_t *current[] = { &M_TreeNode_desc, &M_A_desc, &M2_Holder_desc };
  for (size_t c = 0; c < sizeof (current) / sizeof (current[0]); c++)
  {
    char topic_name[100];
    create_unique_topic_name ("ddsc_typelookup", topic_name, sizeof (topic_name));
    dds_entity_t topic = dds_create_topic (g_participant1, current[c], topic_name, NULL, NULL);
    CU_ASSERT_GT (topic, 0);
  }
}

/* AllowMismatchingTypeId also covers the hashes of these components: the
   topic can then be created, with a warning, and it uses the old ids */
CU_Test (ddsc_typelookup, scc_legacy_generated_topic_allowed, .init = typelookup_init, .fini = typelookup_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  const int allow_mismatching_typeid = gv->config.allow_mismatching_typeid;
  gv->config.allow_mismatching_typeid = true;
  for (size_t c = 0; c < sizeof (legacy_scc_cases) / sizeof (legacy_scc_cases[0]); c++)
  {
    char topic_name[100];
    create_unique_topic_name ("ddsc_typelookup", topic_name, sizeof (topic_name));
    struct legacy_scc_log log = {
      .hash = legacy_scc_cases[c].hash, .topic_name = topic_name, .type_name = legacy_scc_cases[c].desc->m_typename,
      .regenerate = DDSRT_ATOMIC_UINT32_INIT (0), .topic = DDSRT_ATOMIC_UINT32_INIT (0), .accepted = DDSRT_ATOMIC_UINT32_INIT (0)
    };
    dds_set_log_sink (count_legacy_scc_warnings, &log);
    dds_entity_t topic = dds_create_topic (g_participant1, legacy_scc_cases[c].desc, topic_name, NULL, NULL);
    dds_set_log_sink (NULL, NULL);
    CU_ASSERT_GT_FATAL (topic, 0);
    CU_ASSERT_EQ (ddsrt_atomic_ld32 (&log.regenerate), 0);
    CU_ASSERT_EQ (ddsrt_atomic_ld32 (&log.topic), 0);
    /* Holder shares the component with the first case, which was imported
       already */
    CU_ASSERT_EQ (ddsrt_atomic_ld32 (&log.accepted), (legacy_scc_cases[c].desc == &legacy_M2_Holder_desc) ? 0 : 1);

    if (legacy_scc_cases[c].desc == &legacy_M_TreeNode_desc)
    {
      dds_typeinfo_t *type_info;
      CU_ASSERT_EQ_FATAL (dds_get_typeinfo (topic, &type_info), DDS_RETCODE_OK);
      const ddsi_typeid_t *tid = ddsi_typeinfo_minimal_typeid (type_info);
      CU_ASSERT_EQ_FATAL (tid->x._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
      CU_ASSERT_EQ (memcmp (tid->x._u.sc_component_id.sc_component_id._u.hash, recursive_vector_treenode_legacy_minimal, 14), 0);
      dds_free_typeinfo (type_info);
    }
  }
  gv->config.allow_mismatching_typeid = allow_mismatching_typeid;
}

/* A TypeLookup reply with the TypeObjects of a component with the old hash
   leaves the type unresolved. It doesn't come from local code, so there is
   nothing to regenerate. */
CU_Test (ddsc_typelookup, scc_reply_legacy_hash_rejected, .init = typelookup_init, .fini = typelookup_fini)
{
  ddsi_typemap_t *type_map = ddsi_typemap_deser (legacy_M_TreeNode_desc.type_mapping.data, legacy_M_TreeNode_desc.type_mapping.sz);
  CU_ASSERT_NEQ_FATAL (type_map, NULL);
  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *seqs[] = {
    &type_map->x.identifier_object_pair_minimal, &type_map->x.identifier_object_pair_complete
  };
  for (size_t k = 0; k < sizeof (seqs) / sizeof (seqs[0]); k++)
  {
    CU_ASSERT_EQ_FATAL (seqs[k]->_length, 1);
    CU_ASSERT_EQ_FATAL (seqs[k]->_buffer[0].type_identifier._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
    struct ddsi_type *type = NULL;
    ref_scc_reply_types (gv, &type, seqs[k]->_buffer, 1);
    struct legacy_scc_log log = {
      .hash = (k == 0) ? "08cfbd1b60b8e93d5e65473c2974" : "2526e6bea032de272f7a338d1593", .topic_name = "", .type_name = "",
      .regenerate = DDSRT_ATOMIC_UINT32_INIT (0), .topic = DDSRT_ATOMIC_UINT32_INIT (0), .accepted = DDSRT_ATOMIC_UINT32_INIT (0)
    };
    dds_set_log_sink (count_legacy_scc_warnings, &log);
    add_type_lookup_reply (gv, seqs[k]->_buffer, seqs[k]->_length);
    dds_set_log_sink (NULL, NULL);
    assert_scc_reply_types_resolved (gv, &type, 1, false);
    CU_ASSERT_EQ (ddsrt_atomic_ld32 (&log.regenerate), 0);
    CU_ASSERT_EQ (ddsrt_atomic_ld32 (&log.accepted), 0);
    unref_scc_reply_types (gv, &type, 1);
  }
  ddsi_typemap_fini (type_map);
  ddsrt_free (type_map);
}

/* Checks the type ids in a getTypes request for the type of DESC, as a proxy
   endpoint that announces its type information would make it */
static void check_request_ids (const dds_topic_descriptor_t *desc, enum ddsi_type_include_deps deps, const struct DDS_XTypes_TypeIdentifier *expected, uint32_t nexpected)
{
  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  ddsi_typeinfo_t *ti = ddsi_typeinfo_deser (desc->type_information.data, desc->type_information.sz);
  CU_ASSERT_NEQ_FATAL (ti, NULL);
  struct ddsi_guid wr_guid, pp_guid;
  gen_test_guid (gv, &wr_guid, DDSI_ENTITYID_TL_SVC_BUILTIN_REQUEST_WRITER);
  gen_test_guid (gv, &pp_guid, DDSI_ENTITYID_PARTICIPANT);
  struct ddsi_type *type;
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_proxy (gv, &type, ti, DDSI_TYPEID_KIND_MINIMAL, NULL), DDS_RETCODE_OK);

  /* The form doesn't depend on the participant addressed, if any */
  const ddsi_guid_t *targets[] = { NULL, &pp_guid };
  for (size_t t = 0; t < sizeof (targets) / sizeof (targets[0]); t++)
  {
    DDS_Builtin_TypeLookup_Request request;
    ddsrt_mutex_lock (&gv->typelib_lock);
    const dds_return_t n = ddsi_tl_build_getTypes_request (gv, &request, &wr_guid, targets[t], type, deps);
    ddsrt_mutex_unlock (&gv->typelib_lock);
    CU_ASSERT_EQ (n, (int32_t) nexpected);
    CU_ASSERT_EQ_FATAL (request.data._u.getTypes.type_ids._length, nexpected);
    for (uint32_t i = 0; i < nexpected; i++)
    {
      /* the order of the dependencies is not defined */
      bool found = false;
      for (uint32_t j = 0; j < nexpected && !found; j++)
        found = ddsi_typeid_compare_impl (&request.data._u.getTypes.type_ids._buffer[j], &expected[i]) == 0;
      CU_ASSERT (found);
    }
    ddsrt_free (request.data._u.getTypes.type_ids._buffer);
  }
  ddsi_type_unref (gv, type);
  ddsi_typeinfo_free (ti);
}

static struct DDS_XTypes_TypeIdentifier scc_identifier_of (const struct DDS_XTypes_TypeIdentifier *member)
{
  struct DDS_XTypes_TypeIdentifier id = *member;
  CU_ASSERT_EQ_FATAL (id._d, DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT);
  id._u.sc_component_id.scc_index = 0;
  return id;
}

/* A getTypes request lists the SCCIdentifier of a strongly connected
   component, once, instead of its members (XTypes 1.3 7.6.3.3.4.2) */
CU_Test (ddsc_typelookup, request_uses_scc_identifier, .init = typelookup_init, .fini = typelookup_fini)
{
  /* M::A depends on M::B, which is in the same component */
  ddsi_typeinfo_t *ti_a = ddsi_typeinfo_deser (M_A_desc.type_information.data, M_A_desc.type_information.sz);
  CU_ASSERT_NEQ_FATAL (ti_a, NULL);
  const struct DDS_XTypes_TypeIdentifier a0 = scc_identifier_of (&ddsi_typeinfo_minimal_typeid (ti_a)->x);
  CU_ASSERT_EQ_FATAL (a0._u.sc_component_id.scc_length, 2);
  check_request_ids (&M_A_desc, DDSI_TYPE_INCLUDE_DEPS, &a0, 1);
  check_request_ids (&M_A_desc, DDSI_TYPE_IGNORE_DEPS, &a0, 1);
  ddsi_typeinfo_free (ti_a);

  /* A type with a recursive type as a dependency: the type itself and the
     component of the dependency */
  ddsi_typeinfo_t *ti_tree = ddsi_typeinfo_deser (M_TreeNode_desc.type_information.data, M_TreeNode_desc.type_information.sz);
  ddsi_typeinfo_t *ti_holder = ddsi_typeinfo_deser (M2_Holder_desc.type_information.data, M2_Holder_desc.type_information.sz);
  CU_ASSERT_NEQ_FATAL (ti_tree, NULL);
  CU_ASSERT_NEQ_FATAL (ti_holder, NULL);
  const struct DDS_XTypes_TypeIdentifier holder[] = {
    ddsi_typeinfo_minimal_typeid (ti_holder)->x,
    scc_identifier_of (&ddsi_typeinfo_minimal_typeid (ti_tree)->x)
  };
  check_request_ids (&M2_Holder_desc, DDSI_TYPE_INCLUDE_DEPS, holder, 2);
  check_request_ids (&M2_Holder_desc, DDSI_TYPE_IGNORE_DEPS, holder, 1);
  check_request_ids (&M_TreeNode_desc, DDSI_TYPE_INCLUDE_DEPS, &holder[1], 1);
  ddsi_typeinfo_free (ti_tree);
  ddsi_typeinfo_free (ti_holder);
}

static void legacy_peer_reader (const dds_topic_descriptor_t *peer_desc, dds_return_t exp_matched)
{
  struct ddsi_domaingv *gv = get_domaingv (g_participant1);
  char topic_name[100];
  create_unique_topic_name ("ddsc_typelookup", topic_name, sizeof (topic_name));
  dds_entity_t topic = dds_create_topic (g_participant1, &M_TreeNode_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR2 });
  dds_entity_t wr = dds_create_writer (g_participant1, topic, qos, NULL);
  dds_delete_qos (qos);
  CU_ASSERT_GT_FATAL (wr, 0);

  DDS_XTypes_TypeInformation *ti;
  typeinfo_deser (&ti, &peer_desc->type_information);
  struct ddsi_guid pp_guid, rd_guid;
  gen_test_guid (gv, &pp_guid, DDSI_ENTITYID_PARTICIPANT);
  gen_test_guid (gv, &rd_guid, DDSI_ENTITYID_KIND_READER_NO_KEY);
  test_proxy_rd_create (gv, topic_name, ti, DDS_RETCODE_OK, &pp_guid, &rd_guid);
  /* With the current identifiers, the type is known already */
  CU_ASSERT_EQ (dds_get_matched_subscriptions (wr, NULL, 0), exp_matched);

  /* The peer's reply to the request for the type */
  DDS_XTypes_TypeMapping *tmap;
  typemap_deser (&tmap, &peer_desc->type_mapping);
  (void) add_proxy_type_lookup_reply (gv, tmap->identifier_object_pair_minimal._buffer, tmap->identifier_object_pair_minimal._length);
  (void) add_proxy_type_lookup_reply (gv, tmap->identifier_object_pair_complete._buffer, tmap->identifier_object_pair_complete._length);
  ddsi_typeid_t root = { .x = ti->minimal.typeid_with_size.type_id };
  struct ddsi_type *type = ddsi_type_lookup (gv, &root);
  CU_ASSERT_NEQ_FATAL (type, NULL);
  CU_ASSERT_EQ (ddsi_type_resolved (gv, type, DDSI_TYPE_IGNORE_DEPS), exp_matched > 0);
  CU_ASSERT_EQ (dds_get_matched_subscriptions (wr, NULL, 0), exp_matched);

  test_proxy_rd_fini (gv, &pp_guid, &rd_guid);
  ddsi_typeinfo_fini ((ddsi_typeinfo_t *) ti);
  ddsrt_free (ti);
  ddsi_typemap_fini ((ddsi_typemap_t *) tmap);
  ddsrt_free (tmap);
  dds_delete (wr);
  dds_delete (topic);
}

/* A reader of a recursive type in a participant using Cyclone DDS 11.1.0
   doesn't match a writer of the same type here: their identifiers differ,
   and the TypeObjects with the old identifiers don't verify */
CU_Test (ddsc_typelookup, legacy_peer_recursive_type_no_match, .init = typelookup_init, .fini = typelookup_fini)
{
  legacy_peer_reader (&legacy_M_TreeNode_desc, 0);
  /* The same with a peer with the current identifiers does match */
  legacy_peer_reader (&M_TreeNode_desc, 1);
}
