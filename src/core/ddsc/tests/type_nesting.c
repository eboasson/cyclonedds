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

#include "CUnit/Theory.h"
#include "dds/dds.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/threads.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "dds/ddsi/ddsi_typelib.h"
#include "ddsi__typelib.h"
#include "ddsi__typewrap.h"
#include "ddsi__xt_impl.h"
#include "test_util.h"
#include "TypeNesting.h"

/* The nesting depth limit (DDS_MAX_TYPE_NESTING_DEPTH) for each entry point
   of types: the Dynamic Type API, local type objects (as in a topic
   descriptor), type objects from a peer in either order and idlc (the
   generated TypeNesting_Top). The libidl tests cover idlc further. */

#define DDS_CONFIG "<Discovery><Tag>ddsc_type_nesting_${CYCLONEDDS_PID}</Tag></Discovery>"
#define MAX_DEPTH ((uint32_t) DDS_MAX_TYPE_NESTING_DEPTH)

enum { NDOMAINS = 4 };
static dds_entity_t domains[NDOMAINS], participants[NDOMAINS];

static void type_nesting_init (void)
{
  for (dds_domainid_t d = 0; d < NDOMAINS; d++)
  {
    char *config = test_config_from_env (DDS_CONFIG, d);
    domains[d] = dds_create_domain (d, config);
    ddsrt_free (config);
    CU_ASSERT_GEQ_FATAL (domains[d], 0);
    participants[d] = dds_create_participant (d, NULL, NULL);
    CU_ASSERT_GEQ_FATAL (participants[d], 0);
  }
}

static void type_nesting_fini (void)
{
  for (int d = 0; d < NDOMAINS; d++)
    CU_ASSERT_EQ (dds_delete (domains[d]), DDS_RETCODE_OK);
}

/* Two domains that are peers of each other */
#define DDS_CONFIG_PEERS "<Discovery><ExternalDomainId>0</ExternalDomainId><EnableTopicDiscoveryEndpoints>true</EnableTopicDiscoveryEndpoints><Tag>ddsc_type_nesting_peers_${CYCLONEDDS_PID}</Tag></Discovery>"

static void type_nesting_peers_init (void)
{
  for (dds_domainid_t d = 0; d < 2; d++)
  {
    char *config = test_config_from_env (DDS_CONFIG_PEERS, d);
    domains[d] = dds_create_domain (d, config);
    ddsrt_free (config);
    CU_ASSERT_GEQ_FATAL (domains[d], 0);
    participants[d] = dds_create_participant (d, NULL, NULL);
    CU_ASSERT_GEQ_FATAL (participants[d], 0);
  }
}

static void type_nesting_peers_fini (void)
{
  for (int d = 0; d < 2; d++)
    CU_ASSERT_EQ (dds_delete (domains[d]), DDS_RETCODE_OK);
}

enum nesting_kind {
  NK_MEMBER,     /* struct with a member of the previous type */
  NK_INHERIT,    /* struct deriving from the previous one */
  NK_UNION_CASE, /* union with a case of the previous type */
  NK_UNION_DISC, /* union with a discriminator, an alias of an alias ... of a long */
  NK_ALIAS,      /* alias of the previous type */
  NK_SEQUENCE,   /* struct with a sequence of the previous type, 2 levels */
  NK_ARRAY,      /* struct with an array of the previous type, 2 levels */
  NK_RECURSIVE,  /* a ring of structs, each with a sequence of the next */
  NK_PLAIN_SEQUENCE, /* struct with a sequence of a sequence ... of a long */
  NK_PLAIN_ARRAY     /* struct with an array of an array ... of a long */
};

static dds_dynamic_type_t dyn_create (dds_dynamic_type_descriptor_t descriptor)
{
  dds_dynamic_type_t type = dds_dynamic_type_create (participants[0], descriptor);
  CU_ASSERT_EQ_FATAL (type.ret, DDS_RETCODE_OK);
  return type;
}

static dds_dynamic_type_t dyn_struct (void)
{
  return dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "S" });
}

static dds_dynamic_type_t dyn_struct_with (dds_dynamic_type_t member)
{
  dds_dynamic_type_t type = dyn_struct ();
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&type, DDS_DYNAMIC_MEMBER (member, "m")), DDS_RETCODE_OK);
  return type;
}

static dds_dynamic_type_t dyn_leaf (void)
{
  dds_dynamic_type_t type = dyn_struct ();
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&type, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "m")), DDS_RETCODE_OK);
  return type;
}

static dds_dynamic_type_t dyn_sequence (dds_dynamic_type_t element)
{
  return dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_SEQUENCE, .name = "Q", .element_type = DDS_DYNAMIC_TYPE_SPEC (element) });
}

/* A type that nests exactly DEPTH types deep, built with the Dynamic Type
   API, that is not yet registered */
static dds_dynamic_type_t dyn_chain (enum nesting_kind kind, uint32_t depth)
{
  dds_dynamic_type_t type;
  switch (kind)
  {
    case NK_UNION_DISC: {
      type = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ALIAS, .name = "A", .base_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) });
      for (uint32_t d = 2; d < depth; d++)
        type = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ALIAS, .name = "A", .base_type = DDS_DYNAMIC_TYPE_SPEC (type) });
      dds_dynamic_type_t u = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_UNION, .name = "U", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC (type) });
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "u", 1, ((int32_t[]) { 1 }))), DDS_RETCODE_OK);
      return u;
    }
    case NK_RECURSIVE: {
      /* a ring of k structs and their sequences is one component of 2k
         types, a member of a primitive type makes it 2k deep, a member of a
         struct type 2k + 1. The structs have different names, so that they
         are different types. */
      const uint32_t k = depth / 2;
      dds_dynamic_type_t *ring = ddsrt_malloc (k * sizeof (*ring));
      for (uint32_t i = 0; i < k; i++)
      {
        char name[20];
        (void) snprintf (name, sizeof (name), "R%"PRIu32, i);
        ring[i] = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
      }
      for (uint32_t i = 0; i < k; i++)
      {
        dds_dynamic_type_t seq = dyn_sequence (dds_dynamic_type_ref (&ring[(i + 1) % k]));
        CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&ring[i], DDS_DYNAMIC_MEMBER (seq, "n")), DDS_RETCODE_OK);
        if (depth % 2)
          CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&ring[i], DDS_DYNAMIC_MEMBER (dyn_leaf (), "x")), DDS_RETCODE_OK);
        else
          CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&ring[i], DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "x")), DDS_RETCODE_OK);
      }
      type = ring[0];
      for (uint32_t i = 1; i < k; i++)
        dds_dynamic_type_unref (&ring[i]);
      ddsrt_free (ring);
      return type;
    }
    case NK_PLAIN_SEQUENCE: case NK_PLAIN_ARRAY: {
      /* nested collections of a primitive type have plain type identifiers,
         nested in that of the member of the struct */
      CU_ASSERT_FATAL (depth >= 2);
      dds_dynamic_type_spec_t spec = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_UINT32);
      for (uint32_t d = 1; ; d++)
      {
        if (kind == NK_PLAIN_SEQUENCE)
          type = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_SEQUENCE, .name = "Q", .element_type = spec });
        else
          type = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ARRAY, .name = "R", .element_type = spec, .num_bounds = 1, .bounds = (uint32_t[]) { 1 } });
        if (d + 1 == depth)
          return dyn_struct_with (type);
        spec = DDS_DYNAMIC_TYPE_SPEC (type);
      }
    }
    default:
      break;
  }

  const uint32_t step = (kind == NK_SEQUENCE || kind == NK_ARRAY) ? 2 : 1;
  uint32_t d = 1;
  type = dyn_leaf ();
  if ((depth - d) % step != 0)
  {
    type = dyn_struct_with (type);
    d++;
  }
  for (; d < depth; d += step)
  {
    switch (kind)
    {
      case NK_MEMBER:
        type = dyn_struct_with (type);
        break;
      case NK_INHERIT: {
        type = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "D", .base_type = DDS_DYNAMIC_TYPE_SPEC (type) });
        char name[20];
        (void) snprintf (name, sizeof (name), "m%"PRIu32, d);
        CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&type, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, name)), DDS_RETCODE_OK);
        break;
      }
      case NK_UNION_CASE: {
        dds_dynamic_type_t u = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_UNION, .name = "U", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) });
        CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER (type, "u", 1, ((int32_t[]) { 1 }))), DDS_RETCODE_OK);
        type = u;
        break;
      }
      case NK_ALIAS:
        type = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ALIAS, .name = "A", .base_type = DDS_DYNAMIC_TYPE_SPEC (type) });
        break;
      case NK_SEQUENCE:
        type = dyn_struct_with (dyn_sequence (type));
        break;
      case NK_ARRAY:
        /* a bound of 1 keeps the samples small enough for a topic */
        type = dyn_struct_with (dyn_create ((dds_dynamic_type_descriptor_t) {
          .kind = DDS_DYNAMIC_ARRAY, .name = "R", .element_type = DDS_DYNAMIC_TYPE_SPEC (type), .num_bounds = 1, .bounds = (uint32_t[]) { 1 } }));
        break;
      case NK_UNION_DISC: case NK_RECURSIVE: case NK_PLAIN_SEQUENCE: case NK_PLAIN_ARRAY:
        CU_FAIL_FATAL ("unreachable");
        break;
    }
  }
  return type;
}

static struct ddsi_type *lookup_complete (struct ddsi_domaingv *gv, const dds_typeinfo_t *type_info)
{
  return ddsi_type_lookup (gv, ddsi_typeinfo_complete_typeid ((const ddsi_typeinfo_t *) type_info));
}

/* The type objects of a struct with a single member of type TOP, which
   nests one deeper than TOP */
static void wrapper_typeobjs (struct ddsi_domaingv *gv, struct ddsi_type *top,
    struct DDS_XTypes_TypeIdentifierTypeObjectPair *pair_m, struct DDS_XTypes_TypeIdentifierTypeObjectPair *pair_c)
{
  struct xt_struct_member member = { .id = 0, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = top, .detail = { .name = "m" } };
  ddsi_xt_get_namehash (member.detail.name_hash, member.detail.name);
  struct ddsi_type wrapper = {
    .gv = gv, .refc = 1, .state = DDSI_TYPE_CONSTRUCTING,
    .xt = { ._d = DDS_XTypes_TK_STRUCTURE, .kind = DDSI_TYPEID_KIND_COMPLETE, ._u.structure = {
      .flags = DDS_XTypes_IS_FINAL, .members = { .length = 1, .seq = &member }, .detail = { .type_name = "Wrapper" }
    } }
  };
  ddsi_typeid_t id;
  ddsrt_mutex_lock (&gv->typelib_lock);
  ddsi_xt_get_typeobject_kind_impl (&wrapper.xt, &pair_m->type_object, DDSI_TYPEID_KIND_MINIMAL);
  ddsi_xt_get_typeobject_kind_impl (&wrapper.xt, &pair_c->type_object, DDSI_TYPEID_KIND_COMPLETE);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&pair_m->type_object, &id), DDS_RETCODE_OK);
  pair_m->type_identifier = id.x;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&pair_c->type_object, &id), DDS_RETCODE_OK);
  pair_c->type_identifier = id.x;
}

/* Makes the type in TI a dependency of the new top-level type TOP_ID */
static void wrap_typeinfo (struct DDS_XTypes_TypeIdentifierWithDependencies *ti, const struct DDS_XTypes_TypeIdentifier *top_id)
{
  dds_sequence_DDS_XTypes_TypeIdentifierWithSize *deps = &ti->dependent_typeids;
  deps->_buffer = ddsrt_realloc (deps->_buffer, (deps->_length + 1) * sizeof (*deps->_buffer));
  deps->_buffer[deps->_length++] = ti->typeid_with_size;
  deps->_maximum = deps->_length;
  deps->_release = true;
  ti->dependent_typeid_count++;
  ddsi_typeid_copy_impl (&ti->typeid_with_size.type_id, top_id);
}

static void append_pair (dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *seq, const struct DDS_XTypes_TypeIdentifierTypeObjectPair *pair)
{
  /* the wrapper is the top-level type, the first in the map */
  seq->_buffer = ddsrt_realloc (seq->_buffer, (seq->_length + 1) * sizeof (*seq->_buffer));
  memmove (&seq->_buffer[1], &seq->_buffer[0], seq->_length * sizeof (*seq->_buffer));
  seq->_buffer[0] = *pair;
  seq->_length++;
  seq->_maximum = seq->_length;
  seq->_release = true;
}

/* The type information and type map of the type TYPE_INFO describes, in
   domain 0, or if WRAP of a struct containing it */
static void get_type_meta (const dds_typeinfo_t *type_info, bool wrap, ddsi_typeinfo_t **ti, ddsi_typemap_t **tm)
{
  struct ddsi_domaingv *gv = get_domaingv (participants[0]);
  struct ddsi_type *top = lookup_complete (gv, type_info);
  CU_ASSERT_NEQ_FATAL (top, NULL);
  unsigned char *data;
  uint32_t sz;
  CU_ASSERT_EQ_FATAL (ddsi_type_get_typeinfo_ser (gv, top, &data, &sz), DDS_RETCODE_OK);
  *ti = ddsi_typeinfo_deser (data, sz);
  ddsrt_free (data);
  CU_ASSERT_EQ_FATAL (ddsi_type_get_typemap_ser (gv, top, &data, &sz), DDS_RETCODE_OK);
  *tm = ddsi_typemap_deser (data, sz);
  ddsrt_free (data);
  CU_ASSERT_FATAL (*ti != NULL && *tm != NULL);
  if (wrap)
  {
    struct DDS_XTypes_TypeIdentifierTypeObjectPair pair_m, pair_c;
    wrapper_typeobjs (gv, top, &pair_m, &pair_c);
    wrap_typeinfo (&(*ti)->x.minimal, &pair_m.type_identifier);
    wrap_typeinfo (&(*ti)->x.complete, &pair_c.type_identifier);
    append_pair (&(*tm)->x.identifier_object_pair_minimal, &pair_m);
    append_pair (&(*tm)->x.identifier_object_pair_complete, &pair_c);
  }
}

static void free_type_meta (ddsi_typeinfo_t *ti, ddsi_typemap_t *tm)
{
  ddsi_typeinfo_free (ti);
  ddsi_typemap_fini (tm);
  ddsrt_free (tm);
}

/* Adds the type in TI and TM to domain D as a local type, as when creating a
   topic, and checks the outcome */
static void check_local (int d, const ddsi_typeinfo_t *ti, const ddsi_typemap_t *tm, uint32_t depth)
{
  struct ddsi_domaingv *gv = get_domaingv (participants[d]);
  struct ddsi_type *type_m = NULL, *type_c = NULL;
  const dds_return_t ret = ddsi_type_add (gv, &type_m, &type_c, ti, tm);
  if (depth <= MAX_DEPTH)
  {
    CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
    CU_ASSERT_EQ (type_c->state, DDSI_TYPE_RESOLVED);
    CU_ASSERT_EQ (type_c->nesting_depth, depth);
    ddsi_type_unref (gv, type_m);
    ddsi_type_unref (gv, type_c);
  }
  else
  {
    CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
    CU_ASSERT_EQ (ddsi_type_lookup (gv, ddsi_typeinfo_complete_typeid (ti)), NULL);
  }
}

enum arrival_order {
  AO_INNER_FIRST, /* the most deeply nested first, the top-level type last */
  AO_OUTER_FIRST, /* the reverse */
  AO_LEAF_LAST,   /* as inner first, but with the most deeply nested last */
  AO_RANDOM
};

/* Adds the complete type objects in TM one by one to domain D, as when they
   arrive from a peer, in order AO, and checks the outcome. If WRAPPED, the
   top-level type is the wrapper, followed by the type that was the top-level
   type. */
static void check_remote (int d, const ddsi_typemap_t *tm, bool wrapped, enum arrival_order ao, uint32_t depth)
{
  struct ddsi_domaingv *gv = get_domaingv (participants[d]);
  const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *pairs = &tm->x.identifier_object_pair_complete;
  const uint32_t n = pairs->_length;
  struct ddsi_type **types = ddsrt_malloc (n * sizeof (*types));
  /* The map has the top-level type first, then its dependencies, each after
     those it depends on. A recursive type arrives as a whole. */
  const uint32_t ntop = wrapped ? 2 : 1;
  uint32_t *order = ddsrt_malloc (n * sizeof (*order));
  for (uint32_t k = 0; k < n; k++)
  {
    const uint32_t i = (k < n - ntop) ? ntop + k : n - 1 - k;
    switch (ao)
    {
      case AO_INNER_FIRST: case AO_RANDOM: order[k] = i; break;
      case AO_OUTER_FIRST: order[n - 1 - k] = i; break;
      case AO_LEAF_LAST: order[(k + n - 1) % n] = i; break;
    }
  }
  if (ao == AO_RANDOM)
  {
    /* the same order every time */
    uint32_t r = 1;
    for (uint32_t k = n - 1; k > 0; k--)
    {
      r = r * 1103515245u + 12345u;
      const uint32_t j = (r >> 8) % (k + 1), tmp = order[k];
      order[k] = order[j];
      order[j] = tmp;
    }
  }
  bool *arrived = ddsrt_malloc (n * sizeof (*arrived));
  for (uint32_t i = 0; i < n; i++)
    arrived[i] = false;
  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair scc = { 0 };
  scc._buffer = ddsrt_malloc (n * sizeof (*scc._buffer));
  for (uint32_t i = 0; i < n; i++)
    if (pairs->_buffer[i].type_identifier._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
      scc._buffer[scc._length++] = pairs->_buffer[i];
  scc._maximum = scc._length;

  ddsrt_mutex_lock (&gv->typelib_lock);
  for (uint32_t i = 0; i < n; i++)
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[i], &(ddsi_typeid_t) { .x = pairs->_buffer[i].type_identifier }), DDS_RETCODE_OK);
  bool scc_added = false;
  for (uint32_t k = 0; k < n; k++)
  {
    const uint32_t i = order[k];
    const struct DDS_XTypes_TypeIdentifierTypeObjectPair *pair = &pairs->_buffer[i];
    dds_return_t ret;
    if (pair->type_identifier._d != DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
      ret = ddsi_type_add_typeobj (gv, types[i], &pair->type_object);
    else if (scc_added)
      continue;
    else
    {
      bool complete;
      ret = ddsi_type_add_scc_typeobjs_locked (gv, &scc, &pair->type_identifier, true, &complete);
      scc_added = true;
      for (uint32_t j = 0; j < n; j++)
        if (pairs->_buffer[j].type_identifier._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
          arrived[j] = true;
    }
    arrived[i] = true;
    /* the top-level type is refused on arrival if it is the last */
    bool last = true;
    for (uint32_t j = 0; j < n; j++)
      last = last && arrived[j];
    const bool refused = last && i == 0 && depth > MAX_DEPTH;
    CU_ASSERT_EQ (ret, refused ? DDS_RETCODE_BAD_PARAMETER : DDS_RETCODE_OK);
  }
  for (uint32_t i = 0; i < n; i++)
  {
    if (i > 0 || depth <= MAX_DEPTH)
      CU_ASSERT_EQ (types[i]->state, DDSI_TYPE_RESOLVED);
    else
      CU_ASSERT_EQ (types[i]->state, DDSI_TYPE_INVALID);
  }
  if (depth <= MAX_DEPTH)
    CU_ASSERT_EQ (types[0]->nesting_depth, depth);
  for (uint32_t i = 0; i < n; i++)
    ddsi_type_unref_locked (gv, types[i]);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  ddsrt_free (scc._buffer);
  ddsrt_free (arrived);
  ddsrt_free (order);
  ddsrt_free (types);
}

CU_TheoryDataPoints (ddsc_type_nesting, entry_points) = {
  CU_DataPoints (enum nesting_kind, NK_MEMBER, NK_INHERIT, NK_UNION_CASE, NK_UNION_DISC, NK_ALIAS, NK_SEQUENCE, NK_ARRAY, NK_RECURSIVE, NK_PLAIN_SEQUENCE, NK_PLAIN_ARRAY)
};
CU_Theory ((enum nesting_kind kind), ddsc_type_nesting, entry_points, .init = type_nesting_init, .fini = type_nesting_fini, .timeout = 120)
{
  struct ddsi_domaingv *gv = get_domaingv (participants[0]);
  dds_typeinfo_t *type_info = NULL;

  /* one too many is refused on registration */
  dds_dynamic_type_t type = dyn_chain (kind, MAX_DEPTH + 1);
  CU_ASSERT_EQ (dds_dynamic_type_register (&type, &type_info), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (type_info, NULL);
  dds_dynamic_type_unref (&type);

  /* as deep as possible is fine */
  type = dyn_chain (kind, MAX_DEPTH);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&type, &type_info), DDS_RETCODE_OK);
  struct ddsi_type *top = lookup_complete (gv, type_info);
  CU_ASSERT_NEQ_FATAL (top, NULL);
  CU_ASSERT_EQ (top->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (top->nesting_depth, MAX_DEPTH);

  /* and can be used for a topic, if it is not an alias */
  if (kind != NK_ALIAS)
  {
    dds_topic_descriptor_t *desc;
    CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participants[0], type_info, 0, &desc), DDS_RETCODE_OK);
    char topic_name[100];
    create_unique_topic_name ("ddsc_type_nesting", topic_name, sizeof (topic_name));
    const dds_entity_t topic = dds_create_topic (participants[0], desc, topic_name, NULL, NULL);
    CU_ASSERT_GT (topic, 0);
    CU_ASSERT_EQ (dds_delete (topic), DDS_RETCODE_OK);
    dds_delete_topic_descriptor (desc);
  }

  ddsi_typeinfo_t *ti, *wrapped_ti;
  ddsi_typemap_t *tm, *wrapped_tm;
  get_type_meta (type_info, false, &ti, &tm);
  get_type_meta (type_info, true, &wrapped_ti, &wrapped_tm);

  /* in domain 1 the wrapped type refers to a type that was resolved before,
     in domain 2 not */
  check_local (1, ti, tm, MAX_DEPTH);
  check_local (1, wrapped_ti, wrapped_tm, MAX_DEPTH + 1);
  check_local (2, wrapped_ti, wrapped_tm, MAX_DEPTH + 1);
  for (enum arrival_order ao = AO_INNER_FIRST; ao <= AO_RANDOM; ao++)
  {
    check_remote (3, tm, false, ao, MAX_DEPTH);
    check_remote (3, wrapped_tm, true, ao, MAX_DEPTH + 1);
  }

  free_type_meta (wrapped_ti, wrapped_tm);
  free_type_meta (ti, tm);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&type);
}

/* Makes the zero-initialized sample DATA of the type with instructions OPS,
   as the type builder generates them for the types of dyn_chain, nest as
   deep as the type does: every sequence gets an element and every union the
   first case, a sequence of the recursive types only while LEVELS allows,
   counting each element as a level */
static void fill_nesting (char *data, const uint32_t *ops, uint32_t *levels)
{
  while (*ops != DDS_OP_RTS)
  {
    const uint32_t insn = *ops;
    switch (DDS_OP (insn))
    {
      case DDS_OP_JSR:
        fill_nesting (data, ops + DDS_OP_JUMP (insn), levels);
        ops++;
        break;
      case DDS_OP_ADR:
        switch (DDS_OP_TYPE (insn))
        {
          case DDS_OP_VAL_4BY:
            ops += 2;
            break;
          case DDS_OP_VAL_EXT:
            CU_ASSERT_FATAL (!(insn & DDS_OP_FLAG_EXT));
            fill_nesting (data + ops[1], ops + DDS_OP_ADR_JSR (ops[2]), levels);
            ops += 3;
            break;
          case DDS_OP_VAL_SEQ: {
            dds_sequence_t *seq = (dds_sequence_t *) (data + ops[1]);
            const bool aggregate = DDS_OP_SUBTYPE (insn) != DDS_OP_VAL_4BY;
            const uint32_t elem_size = aggregate ? ops[2] : 4;
            if (!aggregate || *levels > 0)
            {
              seq->_buffer = ddsrt_calloc (1, elem_size);
              seq->_length = seq->_maximum = 1;
              seq->_release = true;
              if (aggregate)
              {
                (*levels)--;
                fill_nesting ((char *) seq->_buffer, ops + DDS_OP_ADR_JSR (ops[3]), levels);
              }
            }
            ops += aggregate ? DDS_OP_ADR_JMP (ops[3]) : 2;
            break;
          }
          case DDS_OP_VAL_ARR:
            CU_ASSERT_EQ_FATAL (ops[2], 1);
            if (DDS_OP_SUBTYPE (insn) == DDS_OP_VAL_4BY)
              ops += 3;
            else
            {
              fill_nesting (data + ops[1], ops + DDS_OP_ADR_JSR (ops[3]), levels);
              ops += DDS_OP_ADR_JMP (ops[3]);
            }
            break;
          case DDS_OP_VAL_UNI: {
            const uint32_t *jeq = ops + DDS_OP_ADR_JSR (ops[3]);
            CU_ASSERT_FATAL (ops[2] >= 1 && DDS_OP (jeq[0]) == DDS_OP_JEQ4);
            *(int32_t *) (data + ops[1]) = (int32_t) jeq[1];
            if (DDS_JEQ_TYPE (jeq[0]) != DDS_OP_VAL_4BY)
              fill_nesting (data + jeq[2], jeq + DDS_OP_ADR_JSR (jeq[0]), levels);
            ops += DDS_OP_ADR_JMP (ops[3]);
            break;
          }
          default:
            CU_FAIL_FATAL ("unexpected instruction");
        }
        break;
      default:
        CU_FAIL_FATAL ("unexpected instruction");
    }
  }
}

static void wait_for_status (dds_entity_t entity, uint32_t status)
{
  CU_ASSERT_EQ_FATAL (dds_set_status_mask (entity, status), DDS_RETCODE_OK);
  const dds_entity_t ws = dds_create_waitset (DDS_CYCLONEDDS_HANDLE);
  CU_ASSERT_GT_FATAL (ws, 0);
  CU_ASSERT_EQ_FATAL (dds_waitset_attach (ws, entity, 0), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_waitset_wait (ws, NULL, 0, DDS_SECS (10)), 1);
  CU_ASSERT_EQ (dds_delete (ws), DDS_RETCODE_OK);
}

/* A type as deep as possible also works between peers, where Cyclone's own
   threads, with their default stack size, handle looking up the type,
   validating the type objects and the samples */
CU_TheoryDataPoints (ddsc_type_nesting, peers) = {
  CU_DataPoints (enum nesting_kind, NK_MEMBER, NK_INHERIT, NK_UNION_CASE, NK_UNION_DISC, NK_SEQUENCE, NK_ARRAY, NK_RECURSIVE, NK_PLAIN_SEQUENCE, NK_PLAIN_ARRAY)
};
CU_Theory ((enum nesting_kind kind), ddsc_type_nesting, peers, .init = type_nesting_peers_init, .fini = type_nesting_peers_fini, .timeout = 60)
{
  dds_dynamic_type_t type = dyn_chain (kind, MAX_DEPTH);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&type, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participants[0], type_info, 0, &desc), DDS_RETCODE_OK);
  char topic_name[100];
  create_unique_topic_name ("ddsc_type_nesting_peers", topic_name, sizeof (topic_name));
  const dds_entity_t wr_topic = dds_create_topic (participants[0], desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (wr_topic, 0);
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);
  const dds_entity_t wr = dds_create_writer (participants[0], wr_topic, qos, NULL);
  CU_ASSERT_GT_FATAL (wr, 0);

  /* the type objects come from the peer */
  const dds_entity_t rd_topic = dds_find_topic (DDS_FIND_SCOPE_GLOBAL, participants[1], topic_name, NULL, DDS_SECS (10));
  CU_ASSERT_GT_FATAL (rd_topic, 0);
  struct ddsi_type *rd_type = lookup_complete (get_domaingv (participants[1]), type_info);
  CU_ASSERT_NEQ_FATAL (rd_type, NULL);
  CU_ASSERT_EQ (rd_type->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (rd_type->nesting_depth, MAX_DEPTH);
  const dds_entity_t rd = dds_create_reader (participants[1], rd_topic, qos, NULL);
  CU_ASSERT_GT_FATAL (rd, 0);
  dds_delete_qos (qos);
  sync_reader_writer (participants[1], rd, participants[0], wr);

  /* as is a sample that nests as deep as the type, and for the recursive
     type as deep as its samples may: the top-level struct and 101 nested
     ones */
  void *sample = ddsrt_calloc (1, desc->m_size);
  uint32_t levels = MAX_DEPTH + 1;
  fill_nesting (sample, desc->m_ops, &levels);
  if (kind == NK_RECURSIVE)
    CU_ASSERT_EQ (levels, 0);
  CU_ASSERT_EQ_FATAL (dds_write (wr, sample), DDS_RETCODE_OK);
  dds_sample_free (sample, desc, DDS_FREE_ALL);
  wait_for_status (rd, DDS_DATA_AVAILABLE_STATUS);
  void *ptrs[1] = { NULL };
  dds_sample_info_t si;
  CU_ASSERT_EQ (dds_take (rd, ptrs, &si, 1, 1), 1);
  CU_ASSERT (si.valid_data);
  CU_ASSERT_EQ (dds_return_loan (rd, ptrs, 1), DDS_RETCODE_OK);

  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&type);
}

static uint32_t register_thread (void *varg)
{
  dds_dynamic_type_t *type = varg;
  dds_typeinfo_t *type_info = NULL;
  const dds_return_t ret = dds_dynamic_type_register (type, &type_info);
  dds_dynamic_type_unref (type);
  return (uint32_t) ret;
}

/* Registration refuses a type that nests far too deep without following it
   recursively, and freeing it does not either, so a small stack suffices */
CU_TheoryDataPoints (ddsc_type_nesting, dynamic_long_chain) = {
  CU_DataPoints (enum nesting_kind, NK_MEMBER, NK_INHERIT, NK_SEQUENCE, NK_RECURSIVE)
};
CU_Theory ((enum nesting_kind kind), ddsc_type_nesting, dynamic_long_chain, .init = type_nesting_init, .fini = type_nesting_fini, .timeout = 120)
{
  dds_dynamic_type_t type = dyn_chain (kind, 20000);
  ddsrt_threadattr_t tattr;
  ddsrt_threadattr_init (&tattr);
  tattr.stackSize = 256 * 1024;
  ddsrt_thread_t tid;
  uint32_t ret;
  CU_ASSERT_EQ_FATAL (ddsrt_thread_create (&tid, "register", &tattr, register_thread, &type), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsrt_thread_join (tid, &ret), DDS_RETCODE_OK);
  CU_ASSERT_EQ ((dds_return_t) ret, DDS_RETCODE_BAD_PARAMETER);
}

/* Maps, which only peers can provide, count like the other collections */
CU_Test (ddsc_type_nesting, map, .init = type_nesting_init, .fini = type_nesting_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (participants[0]);
  struct ddsi_type integer = { .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE, ._d = DDS_XTypes_TK_INT32 } };
  const uint32_t count = MAX_DEPTH + 1;
  struct ddsi_type *maps = ddsrt_calloc (count, sizeof (*maps));
  for (uint32_t i = 0; i < count; i++)
  {
    maps[i].state = DDSI_TYPE_PARTIAL_RESOLVED;
    maps[i].xt.kind = DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE;
    maps[i].xt._d = DDS_XTypes_TK_MAP;
    maps[i].xt._u.map.key_type = &integer;
    maps[i].xt._u.map.key_flags = DDS_XTypes_TRY_CONSTRUCT1;
    maps[i].xt._u.map.c.element_flags = DDS_XTypes_TRY_CONSTRUCT1;
    maps[i].xt._u.map.c.element_type = (i + 1 < count) ? &maps[i + 1] : &integer;
  }
  /* Validated innermost first, recording the depth as the type library does */
  uint32_t depth = 0;
  for (uint32_t i = count; i > 1; i--)
  {
    CU_ASSERT_EQ_FATAL (ddsi_xt_validate_for_resolution (gv, &maps[i - 1], &depth), DDS_RETCODE_OK);
    maps[i - 1].nesting_depth = depth;
  }
  CU_ASSERT_EQ (depth, MAX_DEPTH);
  CU_ASSERT_EQ (ddsi_xt_validate_for_resolution (gv, &maps[0], &depth), DDS_RETCODE_BAD_PARAMETER);
  ddsrt_free (maps);
}

/* idlc agrees with the type library on the nesting depth, and a type as deep
   as possible works */
CU_Test (ddsc_type_nesting, idlc, .init = type_nesting_init, .fini = type_nesting_fini)
{
  char topic_name[100];
  create_unique_topic_name ("ddsc_type_nesting", topic_name, sizeof (topic_name));
  dds_entity_t topic = dds_create_topic (participants[0], &TypeNesting_Top_desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_get_typeinfo (topic, &type_info), DDS_RETCODE_OK);
  struct ddsi_type *top = lookup_complete (get_domaingv (participants[0]), type_info);
  CU_ASSERT_NEQ_FATAL (top, NULL);
  CU_ASSERT_EQ (top->nesting_depth, MAX_DEPTH);
  dds_free_typeinfo (type_info);

  dds_entity_t writer = dds_create_writer (participants[0], topic, NULL, NULL);
  CU_ASSERT_GT_FATAL (writer, 0);
  dds_entity_t reader = dds_create_reader (participants[0], topic, NULL, NULL);
  CU_ASSERT_GT_FATAL (reader, 0);
  TypeNesting_Top sample;
  memset (&sample, 0, sizeof (sample));
  CU_ASSERT_EQ_FATAL (dds_write (writer, &sample), DDS_RETCODE_OK);
  void *ptrs[1] = { NULL };
  dds_sample_info_t si;
  CU_ASSERT_EQ (dds_take (reader, ptrs, &si, 1, 1), 1);
  CU_ASSERT_EQ (dds_return_loan (reader, ptrs, 1), DDS_RETCODE_OK);
}
