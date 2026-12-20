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
#include "dds/cdr/dds_cdrstream.h"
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
#define MAX_SAMPLE_DEPTH ((uint32_t) DDS_MAX_SAMPLE_NESTING_DEPTH)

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
  NK_PLAIN_ARRAY,    /* struct with an array of an array ... of a long */
  NK_MUTABLE_MEMBER, /* mutable struct with a member of the previous type */
  NK_APPENDABLE_INHERIT, /* appendable struct deriving from the previous one */
  NK_MUTABLE_INHERIT, /* mutable struct deriving from the previous one */
  NK_OPTIONAL,       /* struct with an optional member of the previous type */
  NK_EXTERNAL,       /* struct with an external member of the previous type */
  NK_UNION_BSTRING   /* as NK_UNION_CASE, the first with a bounded string */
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

/* Adds member NAME with member id ID of type MEMBER to TYPE, optional
   and/or external */
static void dyn_add_member (dds_dynamic_type_t *type, dds_dynamic_type_t member, const char *name, uint32_t id, bool optional, bool external)
{
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (type, DDS_DYNAMIC_MEMBER_ID (member, name, id)), DDS_RETCODE_OK);
  if (optional)
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_optional (type, id, true), DDS_RETCODE_OK);
  if (external)
    CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_external (type, id, true), DDS_RETCODE_OK);
}

/* A struct of extensibility EXT with member m of type MEMBER, which is
   optional and/or external */
static dds_dynamic_type_t dyn_struct_ext_with (enum dds_dynamic_type_extensibility ext, dds_dynamic_type_t member, bool optional, bool external)
{
  dds_dynamic_type_t type = dyn_struct ();
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&type, ext), DDS_RETCODE_OK);
  dyn_add_member (&type, member, "m", 0, optional, external);
  return type;
}

/* The innermost type of dyn_chain for KIND, which nests 1 deep */
static dds_dynamic_type_t dyn_chain_leaf (enum nesting_kind kind)
{
  switch (kind)
  {
    case NK_APPENDABLE_INHERIT: case NK_MUTABLE_INHERIT: {
      /* a derived type has the extensibility of its base */
      dds_dynamic_type_t type = dyn_struct ();
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&type, (kind == NK_MUTABLE_INHERIT) ? DDS_DYNAMIC_TYPE_EXT_MUTABLE : DDS_DYNAMIC_TYPE_EXT_APPENDABLE), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&type, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "m")), DDS_RETCODE_OK);
      return type;
    }
    case NK_UNION_BSTRING: {
      /* the case of a bounded string is a nested value, but not a nested
         type for the nesting depth of types */
      dds_dynamic_type_t type = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_UNION, .name = "U", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) });
      dds_dynamic_type_t str = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRING8, .name = "B", .bounds = (uint32_t[]) { 8 }, .num_bounds = 1 });
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&type, DDS_DYNAMIC_UNION_MEMBER (str, "u", 1, ((int32_t[]) { 1 }))), DDS_RETCODE_OK);
      return type;
    }
    default:
      return dyn_leaf ();
  }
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
  type = dyn_chain_leaf (kind);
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
      case NK_MUTABLE_MEMBER:
        type = dyn_struct_ext_with (DDS_DYNAMIC_TYPE_EXT_MUTABLE, type, false, false);
        break;
      case NK_OPTIONAL:
        type = dyn_struct_ext_with (DDS_DYNAMIC_TYPE_EXT_FINAL, type, true, false);
        break;
      case NK_EXTERNAL:
        type = dyn_struct_ext_with (DDS_DYNAMIC_TYPE_EXT_FINAL, type, false, true);
        break;
      case NK_INHERIT: case NK_APPENDABLE_INHERIT: case NK_MUTABLE_INHERIT: {
        type = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "D", .base_type = DDS_DYNAMIC_TYPE_SPEC (type) });
        char name[20];
        (void) snprintf (name, sizeof (name), "m%"PRIu32, d);
        CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&type, DDS_DYNAMIC_MEMBER_PRIM (DDS_DYNAMIC_UINT32, name)), DDS_RETCODE_OK);
        break;
      }
      case NK_UNION_CASE: case NK_UNION_BSTRING: {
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
   as the type builder generates them for the types of dyn_chain and the
   other types of these tests, nest as deep as the type does: every sequence
   gets an element, every optional member a value and every union the first
   case, a sequence of structs, unions or collections and an optional member
   only while LEVELS allows, except that an optional long remains absent, counting each element and optional member as a
   level. DEPTH is the nesting depth of DATA, counted as
   for DDS_MAX_SAMPLE_NESTING_DEPTH, and *MAX_DEPTH is raised to the deepest
   value in it. */
static void fill_nesting1 (char *data, const uint32_t *ops, uint32_t *levels, uint32_t depth, uint32_t *max_depth)
{
  if (depth > *max_depth)
    *max_depth = depth;
  while (*ops != DDS_OP_RTS)
  {
    const uint32_t insn = *ops;
    switch (DDS_OP (insn))
    {
      case DDS_OP_JSR:
        fill_nesting1 (data, ops + DDS_OP_JUMP (insn), levels, depth + 1, max_depth);
        ops++;
        break;
      case DDS_OP_DLC:
        ops++;
        break;
      case DDS_OP_PLC:
        for (ops++; DDS_OP (*ops) == DDS_OP_PLM; ops += 2)
        {
          const uint32_t *plm_ops = ops + DDS_OP_ADR_PLM (*ops);
          const bool nested = (DDS_PLM_FLAGS (*ops) & DDS_OP_FLAG_BASE) || DDS_OP (plm_ops[0]) == DDS_OP_DLC || DDS_OP (plm_ops[0]) == DDS_OP_PLC;
          fill_nesting1 (data, plm_ops, levels, depth + (nested ? 1 : 0), max_depth);
        }
        break;
      case DDS_OP_ADR: {
        char *addr = data + ops[1];
        if ((insn & DDS_OP_FLAG_OPT) && DDS_OP_TYPE (insn) == DDS_OP_VAL_4BY)
        {
          /* an optional long remains absent */
          ops += 2;
          break;
        }
        if (insn & (DDS_OP_FLAG_EXT | DDS_OP_FLAG_OPT))
        {
          /* an external or optional member of a struct type, its size
             follows the offset of its type */
          CU_ASSERT_EQ_FATAL (DDS_OP_TYPE (insn), DDS_OP_VAL_EXT);
          if ((insn & DDS_OP_FLAG_OPT) && *levels == 0)
          {
            ops += DDS_OP_ADR_JMP (ops[2]) ? DDS_OP_ADR_JMP (ops[2]) : 4;
            break;
          }
          if (insn & DDS_OP_FLAG_OPT)
            (*levels)--;
          *(void **) addr = ddsrt_calloc (1, ops[3]);
          addr = *(char **) addr;
        }
        switch (DDS_OP_TYPE (insn))
        {
          case DDS_OP_VAL_4BY:
            ops += 2;
            break;
          case DDS_OP_VAL_BST:
            ops += 3;
            break;
          case DDS_OP_VAL_EXT: {
            const uint32_t jmp = DDS_OP_ADR_JMP (ops[2]);
            fill_nesting1 (addr, ops + DDS_OP_ADR_JSR (ops[2]), levels, depth + 1, max_depth);
            ops += jmp ? jmp : 3;
            break;
          }
          case DDS_OP_VAL_SEQ: {
            dds_sequence_t *seq = (dds_sequence_t *) addr;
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
                fill_nesting1 ((char *) seq->_buffer, ops + DDS_OP_ADR_JSR (ops[3]), levels, depth + 1, max_depth);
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
              fill_nesting1 (addr, ops + DDS_OP_ADR_JSR (ops[3]), levels, depth + 1, max_depth);
              ops += DDS_OP_ADR_JMP (ops[3]);
            }
            break;
          case DDS_OP_VAL_UNI: {
            const uint32_t *jeq = ops + DDS_OP_ADR_JSR (ops[3]);
            CU_ASSERT_FATAL (ops[2] >= 1 && DDS_OP (jeq[0]) == DDS_OP_JEQ4);
            *(int32_t *) addr = (int32_t) jeq[1];
            if (DDS_JEQ_TYPE (jeq[0]) != DDS_OP_VAL_4BY)
              fill_nesting1 (data + jeq[2], jeq + DDS_OP_ADR_JSR (jeq[0]), levels, depth + 1, max_depth);
            ops += DDS_OP_ADR_JMP (ops[3]);
            break;
          }
          default:
            CU_FAIL_FATAL ("unexpected instruction");
        }
        break;
      }
      default:
        CU_FAIL_FATAL ("unexpected instruction");
    }
  }
}

/* See fill_nesting1, returns the nesting depth of the sample */
static uint32_t fill_nesting (char *data, const uint32_t *ops, uint32_t *levels)
{
  uint32_t max_depth = 0;
  fill_nesting1 (data, ops, levels, 0, &max_depth);
  return max_depth;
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
     type as deep as its samples may: the top-level struct and 200 nested
     ones */
  void *sample = ddsrt_calloc (1, desc->m_size);
  uint32_t levels = MAX_SAMPLE_DEPTH;
  const uint32_t depth = fill_nesting (sample, desc->m_ops, &levels);
  if (kind == NK_RECURSIVE)
  {
    CU_ASSERT_EQ (levels, 0);
    CU_ASSERT_EQ (depth, MAX_SAMPLE_DEPTH);
  }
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

struct deep_sample_thread_arg {
  dds_entity_t wr, rd;
  const dds_topic_descriptor_t *desc;
  dds_return_t write_ret;
  int32_t n_taken;
  uint32_t depth_taken;
};

/* Writes a sample that nests as deep as allowed, takes it and frees it */
static uint32_t deep_sample_thread (void *varg)
{
  struct deep_sample_thread_arg * const arg = varg;
  void *sample = ddsrt_calloc (1, arg->desc->m_size);
  uint32_t left = MAX_SAMPLE_DEPTH;
  (void) fill_nesting (sample, arg->desc->m_ops, &left);
  arg->write_ret = dds_write (arg->wr, sample);
  dds_sample_free (sample, arg->desc, DDS_FREE_ALL);
  void *ptrs[1] = { NULL };
  dds_sample_info_t si;
  arg->n_taken = dds_take (arg->rd, ptrs, &si, 1, 1);
  if (arg->n_taken == 1)
  {
    const dds_sequence_t *seq = ptrs[0];
    for (arg->depth_taken = 0; seq->_length == 1; arg->depth_taken++)
      seq = (const dds_sequence_t *) seq->_buffer;
    (void) dds_return_loan (arg->rd, ptrs, 1);
  }
  return 0;
}

/* Writing, reading and freeing a sample recurse through it on the thread of
   the application, and the documentation of DDS_MAX_SAMPLE_NESTING_DEPTH
   says that the minimum stack size of Cyclone's own threads suffices for
   that, also for the type of which the reading uses the most stack per
   level: K { @try_construct(USE_DEFAULT) sequence<K> n;
   @try_construct(DISCARD) string<3> t; }, mutable. A thread with an eighth
   of that stack overflows it. */
CU_Test (ddsc_type_nesting, deep_sample_stack, .init = type_nesting_init, .fini = type_nesting_fini, .timeout = 60)
{
  const uint32_t stack_size = ddsrt_thread_min_stack_size ();
  if (stack_size == 0)
    return;
  dds_dynamic_type_t type = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "K" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&type, DDS_DYNAMIC_TYPE_EXT_MUTABLE), DDS_RETCODE_OK);
  dds_dynamic_type_t seq = dyn_sequence (dds_dynamic_type_ref (&type));
  dds_dynamic_type_t str = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRING8, .name = "B", .bounds = (uint32_t[]) { 3 }, .num_bounds = 1 });
  dyn_add_member (&type, seq, "n", 0, false, false);
  dyn_add_member (&type, str, "t", 1, false, false);
  CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_try_construct (&type, 0, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_USE_DEFAULT), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_try_construct (&type, 1, DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_DISCARD), DDS_RETCODE_OK);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&type, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participants[0], type_info, 0, &desc), DDS_RETCODE_OK);
  char topic_name[100];
  create_unique_topic_name ("ddsc_type_nesting_stack", topic_name, sizeof (topic_name));
  const dds_entity_t topic = dds_create_topic (participants[0], desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  struct deep_sample_thread_arg arg = { .desc = desc, .write_ret = DDS_RETCODE_ERROR, .n_taken = -1 };
  arg.rd = dds_create_reader (participants[0], topic, qos, NULL);
  CU_ASSERT_GT_FATAL (arg.rd, 0);
  arg.wr = dds_create_writer (participants[0], topic, qos, NULL);
  CU_ASSERT_GT_FATAL (arg.wr, 0);
  dds_delete_qos (qos);

  ddsrt_threadattr_t tattr;
  ddsrt_threadattr_init (&tattr);
  tattr.stackSize = stack_size;
  ddsrt_thread_t tid;
  CU_ASSERT_EQ_FATAL (ddsrt_thread_create (&tid, "deep", &tattr, deep_sample_thread, &arg), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsrt_thread_join (tid, NULL), DDS_RETCODE_OK);
  CU_ASSERT_EQ (arg.write_ret, DDS_RETCODE_OK);
  CU_ASSERT_EQ (arg.n_taken, 1);
  CU_ASSERT_EQ (arg.depth_taken, MAX_SAMPLE_DEPTH);

  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&type);
}

/* The nesting depth of a sample of the type of write_nested_sample */
static uint32_t nested_sample_depth (const void *sample)
{
  uint32_t depth = 0;
  const dds_sequence_t *seq = sample;
  while (seq->_length > 0)
  {
    CU_ASSERT_EQ_FATAL (seq->_length, 1);
    depth++;
    seq = (const dds_sequence_t *) seq->_buffer;
  }
  return depth;
}

/* Writing a sample refuses one that nests deeper than readers accept, rather
   than sending it, through every operation that writes the sample, also
   from a loan, while the deepest that readers accept arrives. The samples
   of K { sequence<K> n; @key uint32 id; } with N levels nest N deep. */
CU_Test (ddsc_type_nesting, write_nested_sample, .init = type_nesting_peers_init, .fini = type_nesting_peers_fini, .timeout = 60)
{
  dds_dynamic_type_t type = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "K" });
  dds_dynamic_type_t seq = dyn_sequence (dds_dynamic_type_ref (&type));
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&type, DDS_DYNAMIC_MEMBER_ID (seq, "n", 0)), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&type, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_UINT32, "id", 1)), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&type, 1, true), DDS_RETCODE_OK);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&type, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participants[0], type_info, 0, &desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (desc->m_size, sizeof (dds_sequence_t) + 8);
  char topic_name[100];
  create_unique_topic_name ("ddsc_type_nesting_write", topic_name, sizeof (topic_name));
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  const dds_entity_t wr_topic = dds_create_topic (participants[0], desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (wr_topic, 0);
  const dds_entity_t wr = dds_create_writer (participants[0], wr_topic, qos, NULL);
  CU_ASSERT_GT_FATAL (wr, 0);
  const dds_entity_t rd_topic = dds_create_topic (participants[1], desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (rd_topic, 0);
  const dds_entity_t rd = dds_create_reader (participants[1], rd_topic, qos, NULL);
  CU_ASSERT_GT_FATAL (rd, 0);
  dds_delete_qos (qos);
  sync_reader_writer (participants[1], rd, participants[0], wr);

  enum op { OP_WRITE, OP_WRITE_TS, OP_WRITEDISPOSE, OP_WRITEDISPOSE_TS, OP_LOAN };
  static const char *opnames[] = { "write", "write_ts", "writedispose", "writedispose_ts", "loan" };
  const struct { enum op op; uint32_t levels; } tests[] = {
    { OP_WRITE, MAX_SAMPLE_DEPTH - 1 }, { OP_WRITE, MAX_SAMPLE_DEPTH }, { OP_WRITE, MAX_SAMPLE_DEPTH + 1 },
    { OP_WRITE_TS, MAX_SAMPLE_DEPTH }, { OP_WRITE_TS, MAX_SAMPLE_DEPTH + 1 },
    { OP_WRITEDISPOSE, MAX_SAMPLE_DEPTH }, { OP_WRITEDISPOSE, MAX_SAMPLE_DEPTH + 1 },
    { OP_WRITEDISPOSE_TS, MAX_SAMPLE_DEPTH }, { OP_WRITEDISPOSE_TS, MAX_SAMPLE_DEPTH + 1 },
    { OP_LOAN, MAX_SAMPLE_DEPTH }, { OP_LOAN, MAX_SAMPLE_DEPTH + 1 }, { OP_WRITE, 2 * MAX_SAMPLE_DEPTH }
  };
  uint32_t n_sent = 0;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    const uint32_t levels = tests[i].levels;
    const bool valid = levels <= MAX_SAMPLE_DEPTH;
    tprintf ("%s %"PRIu32" levels\n", opnames[tests[i].op], levels);
    void *sample;
    if (tests[i].op == OP_LOAN)
      CU_ASSERT_EQ_FATAL (dds_request_loan (wr, &sample), DDS_RETCODE_OK);
    else
      sample = ddsrt_calloc (1, desc->m_size);
    uint32_t left = levels;
    CU_ASSERT_EQ_FATAL (fill_nesting (sample, desc->m_ops, &left), levels);
    CU_ASSERT_EQ_FATAL (left, 0);
    uint32_t * const id = (uint32_t *) ((char *) sample + sizeof (dds_sequence_t));
    *id = (uint32_t) i;
    dds_return_t ret = DDS_RETCODE_ERROR;
    switch (tests[i].op)
    {
      case OP_WRITE: ret = dds_write (wr, sample); break;
      case OP_WRITE_TS: ret = dds_write_ts (wr, sample, dds_time ()); break;
      case OP_WRITEDISPOSE: ret = dds_writedispose (wr, sample); break;
      case OP_WRITEDISPOSE_TS: ret = dds_writedispose_ts (wr, sample, dds_time ()); break;
      case OP_LOAN: ret = dds_write (wr, sample); break;
    }
    CU_ASSERT_EQ (ret, valid ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
    if (valid)
      n_sent++;
    /* writing takes over the loan also if it fails */
    if (tests[i].op != OP_LOAN)
      dds_sample_free (sample, desc, DDS_FREE_ALL);
  }

  /* the samples that were written arrive, as deep as they were */
  uint32_t n_received = 0;
  const dds_time_t tend = dds_time () + DDS_SECS (10);
  while (n_received < n_sent && dds_time () < tend)
  {
    void *ptrs[1] = { NULL };
    dds_sample_info_t si;
    const int32_t n = dds_take (rd, ptrs, &si, 1, 1);
    CU_ASSERT_GEQ_FATAL (n, 0);
    if (n == 0)
    {
      dds_sleepfor (DDS_MSECS (10));
      continue;
    }
    if (si.valid_data)
    {
      const uint32_t i = *(const uint32_t *) ((const char *) ptrs[0] + sizeof (dds_sequence_t));
      CU_ASSERT_LT_FATAL (i, sizeof (tests) / sizeof (tests[0]));
      CU_ASSERT_LEQ (tests[i].levels, MAX_SAMPLE_DEPTH);
      CU_ASSERT_EQ (nested_sample_depth (ptrs[0]), tests[i].levels);
      n_received++;
    }
    CU_ASSERT_EQ (dds_return_loan (rd, ptrs, 1), DDS_RETCODE_OK);
  }
  CU_ASSERT_EQ (n_received, n_sent);

  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&type);
}

/* A sample of the type of write_nested_key of which the key nests
   2 LEVELS + 1 deep: S { @key U u; }, U { case 1: @external S s; case 2:
   uint32 y; }, counting the member u and the case s of each level, and the
   member u of the innermost S */
struct nested_key { int32_t d; struct nested_key *s; };

static struct nested_key *make_nested_key (uint32_t levels)
{
  struct nested_key *top = ddsrt_calloc (1, sizeof (*top)), *k = top;
  for (uint32_t i = 0; i < levels; i++)
  {
    k->d = 1;
    k->s = ddsrt_calloc (1, sizeof (*k->s));
    k = k->s;
  }
  k->d = 2;
  return top;
}

static uint32_t nested_key_levels (const struct nested_key *k)
{
  uint32_t levels = 0;
  for (; k->d == 1; k = k->s)
    levels++;
  CU_ASSERT_EQ (k->d, 2);
  return levels;
}

/* Writing a key also refuses one that nests deeper than readers accept: a
   union in the key may lead back to the type with the key. With 99 levels
   the key nests 199 deep, with 100 levels 201. */
CU_Test (ddsc_type_nesting, write_nested_key, .init = type_nesting_peers_init, .fini = type_nesting_peers_fini, .timeout = 60)
{
  dds_dynamic_type_t s = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "S" });
  dds_dynamic_type_t u = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_UNION, .name = "U", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER_ID (dds_dynamic_type_ref (&s), "s", 1, 1, ((int32_t[]) { 1 }))), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_external (&u, 1, true), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER_ID_PRIM (DDS_DYNAMIC_UINT32, "y", 2, 1, ((int32_t[]) { 2 }))), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&s, DDS_DYNAMIC_MEMBER_ID (u, "u", 0)), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&s, 0, true), DDS_RETCODE_OK);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&s, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participants[0], type_info, 0, &desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (desc->m_size, sizeof (struct nested_key));
  char topic_name[100];
  create_unique_topic_name ("ddsc_type_nesting_write_key", topic_name, sizeof (topic_name));
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  dds_qset_writer_data_lifecycle (qos, false);
  const dds_entity_t wr_topic = dds_create_topic (participants[0], desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (wr_topic, 0);
  const dds_entity_t wr = dds_create_writer (participants[0], wr_topic, qos, NULL);
  CU_ASSERT_GT_FATAL (wr, 0);
  const dds_entity_t rd_topic = dds_create_topic (participants[1], desc, topic_name, NULL, NULL);
  CU_ASSERT_GT_FATAL (rd_topic, 0);
  const dds_entity_t rd = dds_create_reader (participants[1], rd_topic, qos, NULL);
  CU_ASSERT_GT_FATAL (rd, 0);
  dds_delete_qos (qos);
  sync_reader_writer (participants[1], rd, participants[0], wr);

  enum op { OP_REGISTER, OP_WRITE, OP_DISPOSE, OP_DISPOSE_TS, OP_UNREGISTER, OP_UNREGISTER_TS };
  static const char *opnames[] = { "register_instance", "write", "dispose", "dispose_ts", "unregister_instance", "unregister_instance_ts" };
  const uint32_t max_levels = (MAX_SAMPLE_DEPTH - 1) / 2;
  for (int op = OP_REGISTER; op <= OP_UNREGISTER_TS; op++)
  {
    for (uint32_t levels = max_levels; levels <= max_levels + 1; levels++)
    {
      tprintf ("%s %"PRIu32" levels\n", opnames[op], levels);
      struct nested_key *k = make_nested_key (levels);
      dds_return_t ret = DDS_RETCODE_ERROR;
      dds_instance_handle_t ih = 0;
      switch ((enum op) op)
      {
        case OP_REGISTER: ret = dds_register_instance (wr, &ih, k); break;
        case OP_WRITE: ret = dds_write (wr, k); break;
        case OP_DISPOSE: ret = dds_dispose (wr, k); break;
        case OP_DISPOSE_TS: ret = dds_dispose_ts (wr, k, dds_time ()); break;
        case OP_UNREGISTER: ret = dds_unregister_instance (wr, k); break;
        case OP_UNREGISTER_TS: ret = dds_unregister_instance_ts (wr, k, dds_time ()); break;
      }
      CU_ASSERT_EQ (ret, (levels <= max_levels) ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
      dds_sample_free (k, desc, DDS_FREE_ALL);
    }
  }

  /* the sample that was written arrives with its key, and so does the
     dispose that followed it */
  bool data_seen = false, disposed = false;
  const dds_time_t tend = dds_time () + DDS_SECS (10);
  while (!(data_seen && disposed) && dds_time () < tend)
  {
    void *ptrs[1] = { NULL };
    dds_sample_info_t si;
    const int32_t n = dds_take (rd, ptrs, &si, 1, 1);
    CU_ASSERT_GEQ_FATAL (n, 0);
    if (n == 0)
    {
      dds_sleepfor (DDS_MSECS (10));
      continue;
    }
    if (si.valid_data)
    {
      CU_ASSERT_EQ (nested_key_levels (ptrs[0]), max_levels);
      data_seen = true;
    }
    if (si.instance_state == DDS_IST_NOT_ALIVE_DISPOSED)
      disposed = true;
    CU_ASSERT_EQ (dds_return_loan (rd, ptrs, 1), DDS_RETCODE_OK);
  }
  CU_ASSERT (data_seen);
  CU_ASSERT (disposed);

  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&s);
}

/* The samples of a type that is not recursive stay far within the limit on
   the nesting of samples, also the deepest one of a type as deep as types
   may nest, of each kind of nesting: they nest at most as deep as the type,
   except that a union case of a bounded string adds one step, but no type
   (see DDS_MAX_SAMPLE_NESTING_DEPTH). The top-level type counts for the
   nesting depth of the type, but not for that of the sample. */
CU_TheoryDataPoints (ddsc_type_nesting, deepest_sample) = {
  CU_DataPoints (enum nesting_kind, NK_MEMBER, NK_INHERIT, NK_UNION_CASE, NK_UNION_DISC, NK_SEQUENCE, NK_ARRAY, NK_PLAIN_SEQUENCE, NK_PLAIN_ARRAY,
                 NK_MUTABLE_MEMBER, NK_APPENDABLE_INHERIT, NK_MUTABLE_INHERIT, NK_OPTIONAL, NK_EXTERNAL, NK_UNION_BSTRING)
};
CU_Theory ((enum nesting_kind kind), ddsc_type_nesting, deepest_sample, .init = type_nesting_init, .fini = type_nesting_fini, .timeout = 60)
{
  dds_dynamic_type_t type = dyn_chain (kind, MAX_DEPTH);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&type, &type_info), DDS_RETCODE_OK);
  struct ddsi_type *top = lookup_complete (get_domaingv (participants[0]), type_info);
  CU_ASSERT_NEQ_FATAL (top, NULL);
  CU_ASSERT_EQ (top->nesting_depth, MAX_DEPTH);
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participants[0], type_info, 0, &desc), DDS_RETCODE_OK);
  struct dds_cdrstream_desc cdrdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&cdrdesc, desc), DDS_RETCODE_OK);

  void *sample = ddsrt_calloc (1, desc->m_size);
  uint32_t levels = UINT32_MAX;
  const uint32_t depth = fill_nesting (sample, desc->m_ops, &levels);
  tprintf ("sample nests %"PRIu32" deep\n", depth);
  uint32_t expected_depth;
  switch (kind)
  {
    case NK_UNION_DISC: /* the discriminators are not nested values */
      expected_depth = 0;
      break;
    case NK_SEQUENCE: case NK_ARRAY: /* a collection and a struct per step */
      expected_depth = MAX_DEPTH / 2;
      break;
    case NK_PLAIN_SEQUENCE: case NK_PLAIN_ARRAY: /* the longs are not */
      expected_depth = MAX_DEPTH - 2;
      break;
    case NK_UNION_BSTRING:
      expected_depth = MAX_DEPTH;
      break;
    default:
      expected_depth = MAX_DEPTH - 1;
      break;
  }
  CU_ASSERT_EQ (depth, expected_depth);
  CU_ASSERT_LEQ (depth, MAX_DEPTH);
  dds_ostreamLE_t os;
  dds_ostreamLE_init (&os, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  CU_ASSERT_FATAL (dds_stream_write_sampleLE (&os, &dds_cdrstream_default_allocator, sample, &cdrdesc));
  uint32_t actual_size;
  CU_ASSERT_EQ (dds_stream_normalize (os.x.m_buffer, os.x.m_index, DDSRT_ENDIAN != DDSRT_LITTLE_ENDIAN, DDSI_RTPS_CDR_ENC_VERSION_2, &cdrdesc, false, &actual_size), DDS_STREAM_NORMALIZE_SUCCESS);
  dds_ostreamLE_fini (&os, &dds_cdrstream_default_allocator);
  dds_sample_free (sample, desc, DDS_FREE_ALL);

  dds_cdrstream_desc_fini (&cdrdesc, &dds_cdrstream_default_allocator);
  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
  dds_dynamic_type_unref (&type);
}

/* Whether a sample of the type of DESC and CDRDESC that nests LEVELS
   collection elements or optional members deep, with every member filled
   in at each level, passes normalization, in XCDR1 and XCDR2. Sets *DEPTH
   to the nesting depth of the sample. Writing the sample and computing its
   size count the nesting the same way: they refuse exactly the samples that
   normalization refuses, so the CDR for normalizing is written without a
   limit. */
static bool normalize_nested_sample (const dds_topic_descriptor_t *desc, const struct dds_cdrstream_desc *cdrdesc, uint32_t levels, uint32_t *depth)
{
  void *sample = ddsrt_calloc (1, desc->m_size);
  uint32_t left = levels;
  *depth = fill_nesting (sample, desc->m_ops, &left);
  CU_ASSERT_EQ_FATAL (left, 0);
  tprintf ("%"PRIu32" levels nest %"PRIu32" deep\n", levels, *depth);
  bool valid[2];
  for (int v = 0; v < 2; v++)
  {
    const enum dds_cdr_enc_version xcdrv = v ? DDSI_RTPS_CDR_ENC_VERSION_2 : DDSI_RTPS_CDR_ENC_VERSION_1;
    dds_ostreamLE_t os;
    dds_ostreamLE_init (&os, &dds_cdrstream_default_allocator, 0, xcdrv);
    CU_ASSERT_NEQ_FATAL (dds_stream_write_with_midLE (&os, &dds_cdrstream_default_allocator, &cdrdesc->member_ids, sample, cdrdesc->ops.ops), NULL);
    uint32_t actual_size;
    valid[v] = (dds_stream_normalize (os.x.m_buffer, os.x.m_index, DDSRT_ENDIAN != DDSRT_LITTLE_ENDIAN, xcdrv, cdrdesc, false, &actual_size) == DDS_STREAM_NORMALIZE_SUCCESS);
    const size_t size = os.x.m_index;
    dds_ostreamLE_fini (&os, &dds_cdrstream_default_allocator);

    dds_ostreamLE_init (&os, &dds_cdrstream_default_allocator, 0, xcdrv);
    CU_ASSERT_EQ (dds_stream_write_sampleLE (&os, &dds_cdrstream_default_allocator, sample, cdrdesc), valid[v]);
    dds_ostreamLE_fini (&os, &dds_cdrstream_default_allocator);
    dds_ostreamBE_t osbe;
    dds_ostreamBE_init (&osbe, &dds_cdrstream_default_allocator, 0, xcdrv);
    CU_ASSERT_EQ (dds_stream_write_sampleBE (&osbe, &dds_cdrstream_default_allocator, sample, cdrdesc), valid[v]);
    dds_ostreamBE_fini (&osbe, &dds_cdrstream_default_allocator);
    CU_ASSERT_EQ (dds_stream_getsize_sample (sample, cdrdesc, xcdrv), valid[v] ? size : SIZE_MAX);
  }
  /* XCDR1 data are invalid for a type that XCDR1 cannot encode, such as one
     with an appendable struct in a sequence */
  const bool xcdr1 = (dds_stream_supported_data_representations (cdrdesc->ops.ops) & DDS_DATA_REPRESENTATION_FLAG_XCDR1) != 0;
  CU_ASSERT_EQ (valid[0], xcdr1 && valid[1]);
  dds_sample_free (sample, desc, DDS_FREE_ALL);
  return valid[1];
}

/* Registers TYPE and checks that samples of it that nest MAX_LEVELS
   collection elements or optional members deep pass normalization, and
   that those that nest deeper do not. A sample of N levels nests
   STEP * N + EXTRA deep. */
static void check_recursive_sample_levels (dds_dynamic_type_t *type, uint32_t step, uint32_t extra)
{
  const uint32_t max_levels = (MAX_SAMPLE_DEPTH - extra) / step;
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (type, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *desc;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participants[0], type_info, 0, &desc), DDS_RETCODE_OK);
  struct dds_cdrstream_desc cdrdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&cdrdesc, desc), DDS_RETCODE_OK);
  const struct { uint32_t levels; bool valid; } tests[] = {
    { max_levels / 2, true }, { max_levels, true }, { max_levels + 1, false }, { 2 * max_levels, false }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("%"PRIu32" levels\n", tests[i].levels);
    uint32_t depth;
    CU_ASSERT_EQ (normalize_nested_sample (desc, &cdrdesc, tests[i].levels, &depth), tests[i].valid);
    CU_ASSERT_EQ (depth, step * tests[i].levels + extra);
  }
  dds_cdrstream_desc_fini (&cdrdesc, &dds_cdrstream_default_allocator);
  dds_delete_topic_descriptor (desc);
  dds_free_typeinfo (type_info);
}

/* Samples of every type may nest DDS_MAX_SAMPLE_NESTING_DEPTH deep, in a
   ring of types just as in a type that contains itself, although only one
   step in each round of the ring goes back to an earlier type. In a ring of
   50 structs, each with a sequence of the next, each level of the recursion
   is one nested value, the element of the sequence, and so 200 levels are
   possible, nesting exactly 200 deep, and 201 levels are not. */
CU_Test (ddsc_type_nesting, recursive_sample, .init = type_nesting_init, .fini = type_nesting_fini)
{
  dds_dynamic_type_t type = dyn_chain (NK_RECURSIVE, MAX_DEPTH);
  check_recursive_sample_levels (&type, 1, 0);
  dds_dynamic_type_unref (&type);
}

/* Where each level of a recursion is two nested values, samples may have
   half as many levels: 100 levels, nesting 200 deep, but not 101. That is
   the case for an element of a sequence of a type that derives from the
   type with the sequence, whatever the extensibility, and for a union with
   a case of a struct with an optional member of the union. */
CU_Test (ddsc_type_nesting, recursive_sample_two_steps, .init = type_nesting_init, .fini = type_nesting_fini)
{
  const enum dds_dynamic_type_extensibility exts[] = { DDS_DYNAMIC_TYPE_EXT_FINAL, DDS_DYNAMIC_TYPE_EXT_APPENDABLE, DDS_DYNAMIC_TYPE_EXT_MUTABLE };
  for (size_t i = 0; i < sizeof (exts) / sizeof (exts[0]); i++)
  {
    tprintf ("B { sequence<D> s; }, D : B { uint32 x; }, extensibility %d\n", (int) exts[i]);
    dds_dynamic_type_t b = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "B" });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&b, exts[i]), DDS_RETCODE_OK);
    dds_dynamic_type_t d = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "D", .base_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&b)) });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&d, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_UINT32, "x", 1)), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&b, DDS_DYNAMIC_MEMBER_ID (dyn_sequence (d), "s", 0)), DDS_RETCODE_OK);
    check_recursive_sample_levels (&b, 2, 0);
    dds_dynamic_type_unref (&b);
  }

  tprintf ("S { @optional U u; }, U { case 1: S s; case 2: uint32 y; }\n");
  dds_dynamic_type_t s = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "S" });
  dds_dynamic_type_t u = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_UNION, .name = "U", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER (dds_dynamic_type_ref (&s), "s", 1, ((int32_t[]) { 1 }))), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&u, DDS_DYNAMIC_UNION_MEMBER_PRIM (DDS_DYNAMIC_UINT32, "y", 1, ((int32_t[]) { 2 }))), DDS_RETCODE_OK);
  dyn_add_member (&s, u, "u", 0, true, false);
  check_recursive_sample_levels (&s, 2, 0);
  dds_dynamic_type_unref (&s);
}

/* Other shapes of recursion: R { sequence<R[1]> n; } nests two values per
   level, the element of the sequence and that of the array, and R {
   @optional @external R r; } one, also when R is mutable, where the member
   is a nested value by itself */
CU_Test (ddsc_type_nesting, recursive_sample_more_shapes, .init = type_nesting_init, .fini = type_nesting_fini)
{
  tprintf ("R { sequence<R[1]> n; }\n");
  dds_dynamic_type_t r = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "R" });
  dds_dynamic_type_t arr = dyn_create ((dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_ARRAY, .name = "A", .element_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&r)), .num_bounds = 1, .bounds = (uint32_t[]) { 1 } });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&r, DDS_DYNAMIC_MEMBER_ID (dyn_sequence (arr), "n", 0)), DDS_RETCODE_OK);
  check_recursive_sample_levels (&r, 2, 0);
  dds_dynamic_type_unref (&r);

  const enum dds_dynamic_type_extensibility exts[] = { DDS_DYNAMIC_TYPE_EXT_FINAL, DDS_DYNAMIC_TYPE_EXT_APPENDABLE, DDS_DYNAMIC_TYPE_EXT_MUTABLE };
  for (size_t i = 0; i < sizeof (exts) / sizeof (exts[0]); i++)
  {
    tprintf ("R { @optional @external R r; }, extensibility %d\n", (int) exts[i]);
    r = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "R" });
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&r, exts[i]), DDS_RETCODE_OK);
    dyn_add_member (&r, dds_dynamic_type_ref (&r), "r", 0, true, true);
    check_recursive_sample_levels (&r, 1, 0);
    dds_dynamic_type_unref (&r);
  }
}

/* The base of a mutable type is a nested value even if none of its members
   is present: in samples of D : B { sequence<D> s; }, B { @optional uint32
   o; }, without any o, the base of the innermost D is one deeper than it,
   so that 199 levels are accepted, but not 200. That is the depth of the
   data that the serializer also sees. */
CU_Test (ddsc_type_nesting, recursive_sample_empty_base, .init = type_nesting_init, .fini = type_nesting_fini)
{
  dds_dynamic_type_t b = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "B" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&b, DDS_DYNAMIC_TYPE_EXT_MUTABLE), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&b, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_UINT32, "o", 0)), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_optional (&b, 0, true), DDS_RETCODE_OK);
  dds_dynamic_type_t d = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "D", .base_type = DDS_DYNAMIC_TYPE_SPEC (b) });
  dds_dynamic_type_t seq = dyn_sequence (dds_dynamic_type_ref (&d));
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&d, DDS_DYNAMIC_MEMBER_ID (seq, "s", 1)), DDS_RETCODE_OK);
  check_recursive_sample_levels (&d, 1, 1);
  dds_dynamic_type_unref (&d);
}

/* What a member of a recursive type adds to the nesting counts as much as
   the recursion: R { sequence<R> n; P x; }, with P a chain of structs that
   nests D deep, allows 200 - D levels of R, each with its P */
CU_Test (ddsc_type_nesting, recursive_sample_deep_member, .init = type_nesting_init, .fini = type_nesting_fini)
{
  const uint32_t depths[] = { 1, MAX_DEPTH / 2, MAX_DEPTH - 2 };
  for (size_t i = 0; i < sizeof (depths) / sizeof (depths[0]); i++)
  {
    tprintf ("member nesting %"PRIu32"\n", depths[i]);
    dds_dynamic_type_t type = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "R" });
    dds_dynamic_type_t seq = dyn_sequence (dds_dynamic_type_ref (&type));
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&type, DDS_DYNAMIC_MEMBER (seq, "n")), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&type, DDS_DYNAMIC_MEMBER (dyn_chain (NK_MEMBER, depths[i]), "x")), DDS_RETCODE_OK);
    check_recursive_sample_levels (&type, 1, depths[i]);
    dds_dynamic_type_unref (&type);
  }
}

#define LADDER_RUNGS 10

/* Appends the XCDR2 serialization of a value of ladder type A_J (see
   ladder_type), of which the optional member b is absent and, for A_1,
   SELF levels of the optional member self are present */
static void ladder_sample_a (unsigned char *buf, size_t *pos, size_t size, uint32_t j, uint32_t self)
{
  CU_ASSERT_FATAL (*pos + 8 <= size);
  buf[(*pos)++] = 0; /* b */
  if (j < LADDER_RUNGS)
    ladder_sample_a (buf, pos, size, j + 1, 0); /* c, a B_{j+1}, of which a is an A_{j+1} */
  else
  {
    while (*pos % 4)
      buf[(*pos)++] = 0;
    memset (buf + *pos, 0, 4); /* leaf */
    *pos += 4;
  }
  if (j == 1)
  {
    buf[(*pos)++] = (self > 0);
    if (self > 0)
      ladder_sample_a (buf, pos, size, 1, self - 1);
  }
}

/* A ladder: B_j { @external A_j a; }, A_j { @optional B_j b; @external
   B_{j+1} c; } (long leaf instead of c in the last), with also @optional A_1
   self in A_1, and T with members of A_1 ... A_n, or in REVERSE order. The
   longest chain of nested types that visits no type twice is T, A_1, B_2,
   A_2, ... A_n */
static dds_dynamic_type_t ladder_type (bool reverse)
{
  dds_dynamic_type_t a[LADDER_RUNGS + 1], b[LADDER_RUNGS + 1];
  for (uint32_t j = 1; j <= LADDER_RUNGS; j++)
  {
    char name[16];
    (void) snprintf (name, sizeof (name), "A%"PRIu32, j);
    a[j] = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
    (void) snprintf (name, sizeof (name), "B%"PRIu32, j);
    b[j] = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
  }
  for (uint32_t j = 1; j <= LADDER_RUNGS; j++)
  {
    dyn_add_member (&b[j], dds_dynamic_type_ref (&a[j]), "a", 0, false, true);
    dyn_add_member (&a[j], dds_dynamic_type_ref (&b[j]), "b", 0, true, false);
    if (j < LADDER_RUNGS)
      dyn_add_member (&a[j], dds_dynamic_type_ref (&b[j + 1]), "c", 1, false, true);
    else
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&a[j], DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "leaf", 1)), DDS_RETCODE_OK);
    if (j == 1)
      dyn_add_member (&a[j], dds_dynamic_type_ref (&a[j]), "self", 2, true, false);
  }
  dds_dynamic_type_t t = dyn_create ((dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "T" });
  for (uint32_t i = 1; i <= LADDER_RUNGS; i++)
  {
    const uint32_t j = reverse ? LADDER_RUNGS + 1 - i : i;
    char name[16];
    (void) snprintf (name, sizeof (name), "m%"PRIu32, j);
    dyn_add_member (&t, dds_dynamic_type_ref (&a[j]), name, i - 1, false, false);
  }
  for (uint32_t j = 1; j <= LADDER_RUNGS; j++)
  {
    dds_dynamic_type_unref (&a[j]);
    dds_dynamic_type_unref (&b[j]);
  }
  return t;
}

/* The limit on the nesting of samples does not depend on the order of the
   members: in a ladder (see ladder_type) the type of each member of T is
   also reached through the one before. In either order, a sample with SELF
   levels of A_1 self nests 1 + SELF + 2 (n - 1) deep, and so may have
   200 - (2n - 1) levels of it. */
CU_Test (ddsc_type_nesting, recursive_sample_member_order, .init = type_nesting_init, .fini = type_nesting_fini)
{
  const uint32_t chain = 2 * LADDER_RUNGS - 1;
  for (int reverse = 0; reverse <= 1; reverse++)
  {
    tprintf ("reverse %d\n", reverse);
    dds_dynamic_type_t type = ladder_type (reverse);
    dds_typeinfo_t *type_info;
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&type, &type_info), DDS_RETCODE_OK);
    dds_topic_descriptor_t *desc;
    CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participants[0], type_info, 0, &desc), DDS_RETCODE_OK);
    struct dds_cdrstream_desc cdrdesc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&cdrdesc, desc), DDS_RETCODE_OK);
    const uint32_t levels[] = { MAX_SAMPLE_DEPTH - chain, MAX_SAMPLE_DEPTH - chain + 1 };
    for (size_t i = 0; i < sizeof (levels) / sizeof (levels[0]); i++)
    {
      const size_t size = (levels[i] + 1) * (4 * LADDER_RUNGS + 8) + 64;
      unsigned char *buf = ddsrt_malloc (size);
      size_t pos = 0;
      for (uint32_t k = 1; k <= LADDER_RUNGS; k++)
      {
        const uint32_t j = reverse ? LADDER_RUNGS + 1 - k : k;
        ladder_sample_a (buf, &pos, size, j, (j == 1) ? levels[i] : 0);
      }
      uint32_t actual_size;
      const enum dds_stream_normalize_result res =
        dds_stream_normalize (buf, (uint32_t) pos, DDSRT_ENDIAN != DDSRT_LITTLE_ENDIAN, DDSI_RTPS_CDR_ENC_VERSION_2, &cdrdesc, false, &actual_size);
      tprintf ("%"PRIu32" levels: %d\n", levels[i], (int) res);
      CU_ASSERT_EQ (res, (i == 0) ? DDS_STREAM_NORMALIZE_SUCCESS : DDS_STREAM_NORMALIZE_ERROR);
      ddsrt_free (buf);
    }
    dds_cdrstream_desc_fini (&cdrdesc, &dds_cdrstream_default_allocator);
    dds_delete_topic_descriptor (desc);
    dds_free_typeinfo (type_info);
    dds_dynamic_type_unref (&type);
  }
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
