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
#include <stdlib.h>

#include "CUnit/Theory.h"
#include "dds/dds.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/string.h"
#include "dds/ddsrt/avl.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "ddsi__typelib.h"
#include "ddsi__typewrap.h"
#include "ddsi__xt_impl.h"
#include "test_util.h"
#include "typewrap_common.h"

/* The validity of the cycles in a type: every cycle must have a struct or
   union, and something that a value need not contain (a sequence, a map, an
   @optional or @external member), else it is not an aggregate or a value
   contains itself. Types are described by small graphs, which are checked
   directly, as type objects from a peer arriving in all orders and as
   dynamic types, against an oracle that looks at all cycles. */

enum gkind { G_STRUCT, G_UNION, G_ARRAY, G_ALIAS, G_SEQ, G_MAP };

#define MAX_TYPES 6
#define MAX_MEMBERS 3
#define INT32 (-1)

struct gtype {
  enum gkind kind;
  int base;                    /* struct: index of the base type, or -1 */
  int n;                       /* number of members, 1 if not an aggregate */
  int target[MAX_MEMBERS];     /* member, element or aliased type, or INT32 */
  uint16_t flags[MAX_MEMBERS]; /* DDS_XTypes_IS_OPTIONAL or DDS_XTypes_IS_EXTERNAL */
};

struct graph {
  int n;
  struct gtype t[MAX_TYPES];
};

static bool g_is_aggregate (enum gkind k)
{
  return k == G_STRUCT || k == G_UNION;
}

static bool g_is_hash (enum gkind k)
{
  return k == G_STRUCT || k == G_UNION || k == G_ALIAS;
}

/* The types that T contains, and whether a value of it contains one directly */
static int g_deps (const struct graph *g, int t, int *dep, bool *contained)
{
  const struct gtype *x = &g->t[t];
  int k = 0;
  if (x->kind == G_STRUCT && x->base >= 0)
  {
    dep[k] = x->base;
    contained[k++] = true;
  }
  for (int m = 0; m < x->n; m++)
  {
    if (x->target[m] == INT32)
      continue;
    dep[k] = x->target[m];
    contained[k++] = x->kind != G_SEQ && x->kind != G_MAP && !(x->flags[m] & (DDS_XTypes_IS_OPTIONAL | DDS_XTypes_IS_EXTERNAL));
  }
  return k;
}

static void g_reachable (const struct graph *g, int root, bool reach[MAX_TYPES])
{
  int stack[MAX_TYPES], sp = 0;
  memset (reach, 0, MAX_TYPES * sizeof (*reach));
  reach[root] = true;
  stack[sp++] = root;
  while (sp > 0)
  {
    int dep[MAX_MEMBERS + 1];
    bool contained[MAX_MEMBERS + 1];
    const int k = g_deps (g, stack[--sp], dep, contained);
    for (int e = 0; e < k; e++)
      if (!reach[dep[e]])
      {
        reach[dep[e]] = true;
        stack[sp++] = dep[e];
      }
  }
}

enum cycle_kind { ANY_CYCLE, CONTAINED_CYCLE, NOT_AGGREGATE_CYCLE, PLAIN_COLLECTION_CYCLE };

/* Whether a type reachable from ROOT is on a cycle of kind KIND, by the
   transitive closure of the edges such a cycle can follow */
static bool g_has_cycle (const struct graph *g, int root, enum cycle_kind kind)
{
  bool reach[MAX_TYPES], r[MAX_TYPES][MAX_TYPES];
  memset (r, 0, sizeof (r));
  g_reachable (g, root, reach);
  for (int i = 0; i < g->n; i++)
  {
    int dep[MAX_MEMBERS + 1];
    bool contained[MAX_MEMBERS + 1];
    const int k = g_deps (g, i, dep, contained);
    for (int e = 0; e < k; e++)
    {
      const enum gkind a = g->t[i].kind, b = g->t[dep[e]].kind;
      switch (kind)
      {
        case ANY_CYCLE: r[i][dep[e]] = true; break;
        case CONTAINED_CYCLE: r[i][dep[e]] |= contained[e]; break;
        case NOT_AGGREGATE_CYCLE: r[i][dep[e]] |= !g_is_aggregate (a) && !g_is_aggregate (b); break;
        case PLAIN_COLLECTION_CYCLE: r[i][dep[e]] |= !g_is_hash (a) && !g_is_hash (b); break;
      }
    }
  }
  for (int k = 0; k < g->n; k++)
    for (int i = 0; i < g->n; i++)
      for (int j = 0; j < g->n; j++)
        r[i][j] |= r[i][k] && r[k][j];
  for (int i = 0; i < g->n; i++)
    if (reach[i] && r[i][i])
      return true;
  return false;
}

static bool oracle_valid (const struct graph *g, int root, bool allow_recursive_types)
{
  if (!allow_recursive_types)
    return !g_has_cycle (g, root, ANY_CYCLE);
  return !g_has_cycle (g, root, CONTAINED_CYCLE) && !g_has_cycle (g, root, NOT_AGGREGATE_CYCLE);
}

static void print_graph (const struct graph *g)
{
  static const char *names[] = { "struct", "union", "array", "alias", "sequence", "map" };
  for (int i = 0; i < g->n; i++)
  {
    const struct gtype *x = &g->t[i];
    printf ("  T%d %s", i, names[x->kind]);
    if (x->base >= 0)
      printf (" : T%d", x->base);
    printf (" {");
    for (int m = 0; m < x->n; m++)
    {
      printf (" %s%s", (x->flags[m] & DDS_XTypes_IS_OPTIONAL) ? "@optional " : "", (x->flags[m] & DDS_XTypes_IS_EXTERNAL) ? "@external " : "");
      if (x->target[m] == INT32)
        printf ("long");
      else
        printf ("T%d", x->target[m]);
    }
    printf (" }\n");
  }
}

/* The graph as types for a direct validation, see recursive_type_validation */
struct raw_types {
  struct ddsi_type t[MAX_TYPES];
  struct ddsi_type int32;
  struct xt_struct_member struct_members[MAX_TYPES][MAX_MEMBERS];
  struct xt_union_member union_members[MAX_TYPES][MAX_MEMBERS];
  int32_t labels[MAX_TYPES][MAX_MEMBERS];
  DDS_XTypes_LBound bound[MAX_TYPES];
};

static void init_raw_types (struct raw_types *rt, const struct graph *g, uint32_t salt)
{
  memset (rt, 0, sizeof (*rt));
  rt->int32 = (struct ddsi_type) { .refc = 1, .xt = { ._d = DDS_XTypes_TK_INT32, .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE, .id.x._d = DDS_XTypes_TK_INT32 } };
  for (int i = 0; i < g->n; i++)
  {
    struct ddsi_type *t = &rt->t[i];
    const struct gtype *x = &g->t[i];
    struct ddsi_type *target[MAX_MEMBERS];
    for (int m = 0; m < x->n; m++)
      target[m] = (x->target[m] == INT32) ? &rt->int32 : &rt->t[x->target[m]];
    char name[DDS_XTypes_TYPE_NAME_MAX_LENGTH];
    (void) snprintf (name, sizeof (name), "T%"PRIu32"_%d", salt, i);
    t->refc = 1;
    if (g_is_hash (x->kind))
    {
      t->xt.kind = DDSI_TYPEID_KIND_COMPLETE;
      init_test_hash_id (&t->xt.id, (uint8_t) (i + 1));
    }
    else
    {
      t->xt.kind = DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE;
      t->xt.id.x._d = DDS_XTypes_TK_NONE;
    }
    switch (x->kind)
    {
      case G_STRUCT:
        t->xt._d = DDS_XTypes_TK_STRUCTURE;
        t->xt._u.structure.flags = DDS_XTypes_IS_FINAL;
        t->xt._u.structure.base_type = (x->base >= 0) ? &rt->t[x->base] : NULL;
        for (int m = 0; m < x->n; m++)
        {
          struct xt_struct_member *sm = &rt->struct_members[i][m];
          sm->id = (DDS_XTypes_MemberId) (10 * i + m + 1);
          sm->flags = DDS_XTypes_TRY_CONSTRUCT1 | x->flags[m];
          sm->type = target[m];
          (void) snprintf (sm->detail.name, sizeof (sm->detail.name), "m%d_%d", i, m);
          ddsi_xt_get_namehash (sm->detail.name_hash, sm->detail.name);
        }
        t->xt._u.structure.members = (struct xt_struct_member_seq) { .length = (uint32_t) x->n, .seq = rt->struct_members[i] };
        (void) ddsrt_strlcpy (t->xt._u.structure.detail.type_name, name, sizeof (t->xt._u.structure.detail.type_name));
        break;
      case G_UNION:
        t->xt._d = DDS_XTypes_TK_UNION;
        t->xt._u.union_type.flags = DDS_XTypes_IS_FINAL;
        t->xt._u.union_type.disc_type = &rt->int32;
        t->xt._u.union_type.disc_flags = DDS_XTypes_TRY_CONSTRUCT1;
        for (int m = 0; m < x->n; m++)
        {
          struct xt_union_member *um = &rt->union_members[i][m];
          um->id = (DDS_XTypes_MemberId) (m + 1);
          um->flags = DDS_XTypes_TRY_CONSTRUCT1 | x->flags[m];
          um->type = target[m];
          rt->labels[i][m] = m + 1;
          um->label_seq = (struct DDS_XTypes_UnionCaseLabelSeq) { ._maximum = 1, ._length = 1, ._buffer = &rt->labels[i][m] };
          (void) snprintf (um->detail.name, sizeof (um->detail.name), "u%d_%d", i, m);
          ddsi_xt_get_namehash (um->detail.name_hash, um->detail.name);
        }
        t->xt._u.union_type.members = (struct xt_union_member_seq) { .length = (uint32_t) x->n, .seq = rt->union_members[i] };
        (void) ddsrt_strlcpy (t->xt._u.union_type.detail.type_name, name, sizeof (t->xt._u.union_type.detail.type_name));
        break;
      case G_ALIAS:
        t->xt._d = DDS_XTypes_TK_ALIAS;
        t->xt._u.alias.related_type = target[0];
        (void) ddsrt_strlcpy (t->xt._u.alias.detail.type_name, name, sizeof (t->xt._u.alias.detail.type_name));
        break;
      case G_ARRAY:
        t->xt._d = DDS_XTypes_TK_ARRAY;
        t->xt._u.array.c.ek = DDS_XTypes_EK_COMPLETE;
        t->xt._u.array.c.element_type = target[0];
        t->xt._u.array.c.element_flags = DDS_XTypes_TRY_CONSTRUCT1 | x->flags[0];
        rt->bound[i] = 3;
        t->xt._u.array.bounds = (struct DDS_XTypes_LBoundSeq) { ._maximum = 1, ._length = 1, ._buffer = &rt->bound[i] };
        break;
      case G_SEQ:
        t->xt._d = DDS_XTypes_TK_SEQUENCE;
        t->xt._u.seq.c.ek = DDS_XTypes_EK_COMPLETE;
        t->xt._u.seq.c.element_type = target[0];
        t->xt._u.seq.c.element_flags = DDS_XTypes_TRY_CONSTRUCT1;
        break;
      case G_MAP:
        t->xt._d = DDS_XTypes_TK_MAP;
        t->xt._u.map.c.ek = DDS_XTypes_EK_COMPLETE;
        t->xt._u.map.c.element_type = target[0];
        t->xt._u.map.c.element_flags = DDS_XTypes_TRY_CONSTRUCT1;
        t->xt._u.map.key_type = &rt->int32;
        t->xt._u.map.key_flags = DDS_XTypes_TRY_CONSTRUCT1;
        break;
    }
  }
}

/* Validates each type of the graph directly, returns the number of mismatches */
static int check_direct (const struct graph *g, bool allow_recursive_types)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct raw_types *rt = ddsrt_malloc (sizeof (*rt));
  init_raw_types (rt, g, 0);
  gv->config.allow_recursive_types = allow_recursive_types;
  int mismatches = 0;
  for (int root = 0; root < g->n; root++)
  {
    const dds_return_t ret = ddsi_xt_validate (gv, &rt->t[root]);
    const dds_return_t exp = oracle_valid (g, root, allow_recursive_types) ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER;
    if (ret != exp)
    {
      printf ("direct validation of T%d with recursive types %s: %d, expected %d\n", root, allow_recursive_types ? "allowed" : "disabled", ret, exp);
      print_graph (g);
      mismatches++;
    }
  }
  ddsrt_free (rt);
  return mismatches;
}

/* The type objects of the hash types of a graph, a recursive type in one */
struct import_item {
  int n;
  DDS_XTypes_TypeIdentifierTypeObjectPair pairs[MAX_TYPES];
};

struct import {
  int n_items, n_ids;
  struct import_item items[MAX_TYPES];
  ddsi_typeid_t ids[MAX_TYPES];
};

static void init_import (struct import *im, const struct raw_types *rt, const struct graph *g, const bool reach[MAX_TYPES])
{
  memset (im, 0, sizeof (*im));
  for (int i = 0; i < g->n; i++)
  {
    if (!reach[i] || !g_is_hash (g->t[i].kind))
      continue;
    DDS_XTypes_TypeIdentifierTypeObjectPair p;
    memset (&p, 0, sizeof (p));
    ddsi_xt_get_typeid_impl (&rt->t[i].xt, &p.type_identifier, DDSI_TYPEID_KIND_COMPLETE);
    ddsi_xt_get_typeobject_kind_impl (&rt->t[i].xt, &p.type_object, DDSI_TYPEID_KIND_COMPLETE);
    ddsi_typeid_copy_impl (&im->ids[im->n_ids++].x, &p.type_identifier);
    int k = 0;
    if (p.type_identifier._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
    {
      while (k < im->n_items && !(im->items[k].pairs[0].type_identifier._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT &&
             ddsi_type_scc_id_same_component_impl (&im->items[k].pairs[0].type_identifier._u.sc_component_id, &p.type_identifier._u.sc_component_id)))
        k++;
    }
    else
    {
      k = im->n_items;
    }
    if (k == im->n_items)
      im->n_items++;
    im->items[k].pairs[im->items[k].n++] = p;
  }
}

static void fini_import (struct import *im)
{
  for (int i = 0; i < im->n_ids; i++)
    ddsi_typeid_fini (&im->ids[i]);
  for (int k = 0; k < im->n_items; k++)
    for (int i = 0; i < im->items[k].n; i++)
    {
      ddsi_typeid_fini_impl (&im->items[k].pairs[i].type_identifier);
      ddsi_typeobj_fini_impl (&im->items[k].pairs[i].type_object);
    }
}

static size_t typelib_size (struct ddsi_domaingv *gv)
{
  size_t n = 0;
  ddsrt_avl_iter_t it;
  for (struct ddsi_type *t = ddsrt_avl_iter_first (&ddsi_typelib_treedef, &gv->typelib, &it); t; t = ddsrt_avl_iter_next (&it))
    n++;
  return n;
}

/* Adds the type objects to the type library in the order ORDER, while holding
   references to all, and returns whether the type ROOT_ID is resolved, or
   that it is invalid in *INVALID. Releases them all again. */
static bool import_in_order (const struct import *im, const int *order, const ddsi_typeid_t *root_id, bool *invalid)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *held[MAX_TYPES] = { NULL };
  ddsrt_mutex_lock (&gv->typelib_lock);
  const size_t size = typelib_size (gv);
  for (int i = 0; i < im->n_ids; i++)
    (void) ddsi_type_ref_id_locked (gv, &held[i], &im->ids[i]);
  for (int k = 0; k < im->n_items; k++)
  {
    const struct import_item *item = &im->items[order[k]];
    if (item->pairs[0].type_identifier._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
    {
      const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair seq = {
        ._maximum = (uint32_t) item->n, ._length = (uint32_t) item->n, ._buffer = (DDS_XTypes_TypeIdentifierTypeObjectPair *) item->pairs
      };
      bool complete;
      (void) ddsi_type_add_scc_typeobjs_locked (gv, &seq, &item->pairs[0].type_identifier, true, &complete);
    }
    else
    {
      struct ddsi_type *t = ddsi_type_lookup_locked_impl (gv, &item->pairs[0].type_identifier);
      if (t != NULL)
        (void) ddsi_type_add_typeobj (gv, t, &item->pairs[0].type_object);
    }
  }
  const struct ddsi_type *root = ddsi_type_lookup_locked (gv, root_id);
  const bool resolved = (root != NULL && root->state == DDSI_TYPE_RESOLVED);
  *invalid = (root != NULL && root->state == DDSI_TYPE_INVALID);
  for (int i = 0; i < im->n_ids; i++)
    if (held[i] != NULL)
      ddsi_type_unref_locked (gv, held[i]);
  CU_ASSERT_EQ (typelib_size (gv), size);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  return resolved;
}

static bool next_permutation (int *a, int n)
{
  int i = n - 2;
  while (i >= 0 && a[i] >= a[i + 1])
    i--;
  if (i < 0)
    return false;
  int j = n - 1;
  while (a[j] <= a[i])
    j--;
  int t = a[i]; a[i] = a[j]; a[j] = t;
  for (int l = i + 1, r = n - 1; l < r; l++, r--)
  {
    t = a[l]; a[l] = a[r]; a[r] = t;
  }
  return true;
}

/* Imports each hash type of the graph as type objects, with the recursive
   types and other types arriving in every order, returns the number of
   mismatches */
static int check_import (const struct graph *g, bool allow_recursive_types, uint32_t salt)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct raw_types *rt = ddsrt_malloc (sizeof (*rt));
  init_raw_types (rt, g, salt);
  gv->config.allow_recursive_types = allow_recursive_types;
  int mismatches = 0;
  for (int root = 0; root < g->n; root++)
  {
    /* A cycle of plain collections has no type identifier */
    if (!g_is_hash (g->t[root].kind) || g_has_cycle (g, root, PLAIN_COLLECTION_CYCLE))
      continue;
    bool reach[MAX_TYPES];
    g_reachable (g, root, reach);
    struct import *im = ddsrt_malloc (sizeof (*im));
    init_import (im, rt, g, reach);
    ddsi_typeid_t root_id;
    ddsi_xt_get_typeid_impl (&rt->t[root].xt, &root_id.x, DDSI_TYPEID_KIND_COMPLETE);
    const bool exp = oracle_valid (g, root, allow_recursive_types);
    int order[MAX_TYPES];
    for (int k = 0; k < im->n_items; k++)
      order[k] = k;
    do {
      bool invalid;
      const bool resolved = import_in_order (im, order, &root_id, &invalid);
      /* With recursive types disabled, a recursive type does not even get
         into the type library */
      if (resolved != exp || (!resolved && allow_recursive_types && !invalid))
      {
        printf ("importing T%d with recursive types %s: resolved %d invalid %d, expected %d; order", root, allow_recursive_types ? "allowed" : "disabled", resolved, invalid, exp);
        for (int k = 0; k < im->n_items; k++)
          printf (" %d", order[k]);
        printf ("\n");
        print_graph (g);
        mismatches++;
      }
    } while (next_permutation (order, im->n_items));
    ddsi_typeid_fini (&root_id);
    fini_import (im);
    ddsrt_free (im);
  }
  ddsrt_free (rt);
  return mismatches;
}

/* Creates the graph with the dynamic type API and registers each struct or
   union, returns the number of mismatches. The API has no maps and needs the
   base type and the element type of a collection when creating a type, so
   it skips graphs it cannot represent. */
static int check_dynamic (const struct graph *g, bool allow_recursive_types, uint32_t salt)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  int order[MAX_TYPES], n_order = 0;
  bool created[MAX_TYPES] = { false };
  for (int i = 0; i < g->n; i++)
  {
    if (g->t[i].kind == G_MAP || g->t[i].base >= 0 || (g->t[i].kind == G_ARRAY && g->t[i].flags[0]))
      return 0;
    if (g_is_aggregate (g->t[i].kind))
    {
      order[n_order++] = i;
      created[i] = true;
    }
  }
  for (bool progress = true; progress; )
  {
    progress = false;
    for (int i = 0; i < g->n; i++)
      if (!created[i] && (g->t[i].target[0] == INT32 || created[g->t[i].target[0]]))
      {
        order[n_order++] = i;
        created[i] = progress = true;
      }
  }
  if (n_order < g->n)
    return 0;

  gv->config.allow_recursive_types = allow_recursive_types;
  int mismatches = 0;
  for (int root = 0; root < g->n; root++)
  {
    if (!g_is_aggregate (g->t[root].kind))
      continue;
    dds_dynamic_type_t dt[MAX_TYPES];
    memset (dt, 0, sizeof (dt));
    for (int k = 0; k < n_order; k++)
    {
      const int i = order[k];
      const struct gtype *x = &g->t[i];
      char name[DDS_XTypes_TYPE_NAME_MAX_LENGTH];
      (void) snprintf (name, sizeof (name), "D%"PRIu32"_%d", salt, i);
      static const uint32_t bound = 3;
      dds_dynamic_type_descriptor_t desc = { .name = name };
      if (!g_is_aggregate (x->kind))
      {
        const dds_dynamic_type_spec_t ts = (x->target[0] == INT32) ? DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) : DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&dt[x->target[0]]));
        if (x->kind == G_ALIAS)
          desc.base_type = ts;
        else
          desc.element_type = ts;
      }
      switch (x->kind)
      {
        case G_STRUCT: desc.kind = DDS_DYNAMIC_STRUCTURE; break;
        case G_UNION: desc.kind = DDS_DYNAMIC_UNION; desc.discriminator_type = DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32); break;
        case G_ALIAS: desc.kind = DDS_DYNAMIC_ALIAS; break;
        case G_SEQ: desc.kind = DDS_DYNAMIC_SEQUENCE; break;
        case G_ARRAY: desc.kind = DDS_DYNAMIC_ARRAY; desc.num_bounds = 1; desc.bounds = &bound; break;
        case G_MAP: abort ();
      }
      dt[i] = dds_dynamic_type_create (typewrap_participant, desc);
      CU_ASSERT_EQ_FATAL (dt[i].ret, DDS_RETCODE_OK);
    }
    for (int i = 0; i < g->n; i++)
    {
      const struct gtype *x = &g->t[i];
      if (!g_is_aggregate (x->kind))
        continue;
      for (int m = 0; m < x->n; m++)
      {
        char mname[16];
        (void) snprintf (mname, sizeof (mname), "m%d", m);
        const dds_dynamic_type_spec_t ts = (x->target[m] == INT32) ? DDS_DYNAMIC_TYPE_SPEC_PRIM (DDS_DYNAMIC_INT32) : DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&dt[x->target[m]]));
        int32_t label = m + 1;
        const uint32_t id = (uint32_t) m + 1;
        if (x->kind == G_STRUCT)
          CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dt[i], DDS_DYNAMIC_MEMBER_ (ts, mname, id, DDS_DYNAMIC_MEMBER_INDEX_END)), DDS_RETCODE_OK);
        else
          CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&dt[i], DDS_DYNAMIC_UNION_MEMBER_ (ts, mname, id, DDS_DYNAMIC_MEMBER_INDEX_END, 1, &label, false)), DDS_RETCODE_OK);
        if (x->flags[m] & DDS_XTypes_IS_OPTIONAL)
          CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_optional (&dt[i], id, true), DDS_RETCODE_OK);
        if (x->flags[m] & DDS_XTypes_IS_EXTERNAL)
          CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_external (&dt[i], id, true), DDS_RETCODE_OK);
      }
    }
    dds_typeinfo_t *type_info = NULL;
    const dds_return_t ret = dds_dynamic_type_register (&dt[root], &type_info);
    const dds_return_t exp = oracle_valid (g, root, allow_recursive_types) ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER;
    if (ret != exp)
    {
      printf ("registering dynamic type T%d with recursive types %s: %d, expected %d\n", root, allow_recursive_types ? "allowed" : "disabled", ret, exp);
      print_graph (g);
      mismatches++;
    }
    if (type_info != NULL)
      dds_free_typeinfo (type_info);
    for (int i = 0; i < g->n; i++)
      (void) dds_dynamic_type_unref (&dt[i]);
  }
  return mismatches;
}

static int check_graph (const struct graph *g, uint32_t salt)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const bool saved = gv->config.allow_recursive_types;
  int mismatches = 0;
  for (int allow = 0; allow < 2; allow++)
  {
    mismatches += check_direct (g, allow);
    mismatches += check_import (g, allow, salt);
    mismatches += check_dynamic (g, allow, salt);
  }
  gv->config.allow_recursive_types = saved;
  return mismatches;
}

/* struct A { sequence<C> s; }; struct B { A a; C c[3]; };
   struct C { sequence<B> s; B b; }: C contains three of itself through B,
   which the validation does not see on the path by which it first enters
   these types, as that has the sequences. With OPTIONAL, C.b is optional
   and there is no such cycle. The sequences and the array are T3
   (sequence<C>), T4 (C[3]) and T5 (sequence<B>). */
static void init_contains_itself_off_path (struct graph *g, bool optional)
{
  memset (g, 0, sizeof (*g));
  g->n = 6;
  g->t[0] = (struct gtype) { .kind = G_STRUCT, .base = -1, .n = 1, .target = { 3 } };
  g->t[1] = (struct gtype) { .kind = G_STRUCT, .base = -1, .n = 2, .target = { 0, 4 } };
  g->t[2] = (struct gtype) { .kind = G_STRUCT, .base = -1, .n = 2, .target = { 5, 1 }, .flags = { 0, optional ? DDS_XTypes_IS_OPTIONAL : 0 } };
  g->t[3] = (struct gtype) { .kind = G_SEQ, .base = -1, .n = 1, .target = { 2 } };
  g->t[4] = (struct gtype) { .kind = G_ARRAY, .base = -1, .n = 1, .target = { 2 } };
  g->t[5] = (struct gtype) { .kind = G_SEQ, .base = -1, .n = 1, .target = { 1 } };
}

CU_TheoryDataPoints (ddsc_typewrap, contains_itself_off_path) = {
  CU_DataPoints (bool, false, true)
};

/* Refused in every way it can arrive, and accepted when the member that
   closes the cycle is optional */
CU_Theory ((bool optional), ddsc_typewrap, contains_itself_off_path, .init = typewrap_init, .fini = typewrap_fini)
{
  struct graph g;
  init_contains_itself_off_path (&g, optional);
  for (int root = 0; root < 3; root++)
    CU_ASSERT_EQ (oracle_valid (&g, root, true), optional);
  CU_ASSERT_EQ (check_graph (&g, optional ? 1 : 0), 0);
}

/* struct S { @optional T t; }; struct T { T t; }: the optional member
   leads to T, but is not on the cycle through T */
CU_Test (ddsc_typewrap, contains_itself_after_optional, .init = typewrap_init, .fini = typewrap_fini)
{
  const struct graph g = {
    .n = 2, .t = {
      { .kind = G_STRUCT, .base = -1, .n = 1, .target = { 1 }, .flags = { DDS_XTypes_IS_OPTIONAL } },
      { .kind = G_STRUCT, .base = -1, .n = 1, .target = { 1 } }
    }
  };
  CU_ASSERT (!oracle_valid (&g, 0, true));
  CU_ASSERT_EQ (check_graph (&g, 0), 0);
}

static uint64_t prng_state;

static uint32_t prng (uint32_t n)
{
  prng_state = prng_state * 6364136223846793005ull + 1442695040888963407ull;
  return (uint32_t) ((prng_state >> 33) % n);
}

static void random_graph (struct graph *g, int max_types)
{
  memset (g, 0, sizeof (*g));
  g->n = 1 + (int) prng ((uint32_t) max_types);
  for (int i = 0; i < g->n; i++)
  {
    struct gtype *x = &g->t[i];
    const uint32_t r = prng (100);
    x->kind = r < 35 ? G_STRUCT : r < 50 ? G_UNION : r < 62 ? G_ARRAY : r < 74 ? G_ALIAS : r < 92 ? G_SEQ : G_MAP;
    x->base = -1;
    x->n = g_is_aggregate (x->kind) ? 1 + (int) prng (MAX_MEMBERS) : 1;
    for (int m = 0; m < x->n; m++)
    {
      x->target[m] = (prng (6) == 0) ? INT32 : (int) prng ((uint32_t) g->n);
      const uint32_t f = prng (10);
      if (x->kind == G_STRUCT)
        x->flags[m] = (f == 0) ? DDS_XTypes_IS_OPTIONAL : (f == 1) ? DDS_XTypes_IS_EXTERNAL : 0;
      else if (x->kind == G_UNION || x->kind == G_ARRAY)
        x->flags[m] = (f == 0) ? DDS_XTypes_IS_EXTERNAL : 0;
    }
  }
  for (int i = 0; i < g->n; i++)
  {
    const int b = (int) prng ((uint32_t) g->n);
    if (g->t[i].kind == G_STRUCT && prng (8) == 0 && g->t[b].kind == G_STRUCT)
      g->t[i].base = b;
  }
}

/* Random graphs of up to 5 types, which have all sorts of cycles through
   structs, unions, arrays, aliases, sequences, maps and optional and
   external members, with the types arriving in all orders */
CU_Test (ddsc_typewrap, cycles_oracle, .init = typewrap_init, .fini = typewrap_fini, .timeout = 60)
{
  prng_state = 1;
  int mismatches = 0;
  for (uint32_t i = 0; i < 1500 && mismatches < 5; i++)
  {
    struct graph g;
    random_graph (&g, 5);
    mismatches += check_graph (&g, i + 2);
  }
  CU_ASSERT_EQ (mismatches, 0);
}
