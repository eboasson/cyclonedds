// Copyright(c) 2023 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include "dds/dds.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/md5.h"
#include "dds/ddsrt/mh3.h"
#include "dds/ddsrt/hopscotch.h"
#include "dds/ddsrt/string.h"
#include "dds/ddsi/ddsi_entity.h"
#include "dds/ddsi/ddsi_typelib.h"
#include "dds/ddsi/ddsi_dynamic_type.h"
#include "dds/ddsi/ddsi_proxy_endpoint.h"
#include "ddsi__entity.h"
#include "ddsi__xt_impl.h"
#include "ddsi__typewrap.h"
#include "ddsi__dynamic_type.h"
#include "ddsi__thread.h"

static dds_return_t dynamic_type_mark_completing_locked (struct ddsi_type **type);

/* Completion can canonicalize a newly constructed object to an existing type.
   Keep those old shells alive until the walk succeeds, then drop the owned
   XTypes graph they no longer need while preserving the forwarding record. */
struct dynamic_type_replaced_node {
  struct ddsi_type *type;
  struct dynamic_type_replaced_node *next;
};

struct dynamic_type_finalize_state {
  struct ddsrt_hh *visited;
  struct dynamic_type_replaced_node *replaced;
  struct ddsi_type **finish; /* identified types in post-order */
  uint32_t n_finish, max_finish;
  bool validation_deferred;
};

static dds_return_t dynamic_type_finalize_locked (struct ddsi_type **type, struct dynamic_type_finalize_state *state);

static void dynamic_type_inherit_extensibility_locked (struct ddsi_type *type)
{
  /* A derived struct has the extensibility of its base if it is not specified
     (XTypes 1.3 7.2.2.4.5). If the base contains the derived type, the base may
     still be waiting for its own, so look for the nearest one specified. */
  const uint16_t mask = DDS_XTypes_IS_FINAL | DDS_XTypes_IS_APPENDABLE | DDS_XTypes_IS_MUTABLE;
  uint16_t *flags = &type->xt._u.structure.flags;
  for (const struct ddsi_type *base = type->xt._u.structure.base_type; (*flags & mask) == 0 && base != NULL; )
  {
    if (base->state == DDSI_TYPE_REPLACED)
      base = base->replacement;
    else if (base->xt._d == DDS_XTypes_TK_ALIAS)
      base = base->xt._u.alias.related_type;
    else if (base->xt._d == DDS_XTypes_TK_STRUCTURE)
    {
      *flags |= base->xt._u.structure.flags & mask;
      base = base->xt._u.structure.base_type;
    }
    else
      break; /* not a struct: validation rejects it */
  }
}

/* Completion is split in two walks.  The mark pass performs local finalization
   such as enum defaults and inherited extensibility before any TypeIdentifier is
   hashed.  The finalize pass can then assign IDs and register dependencies while
   safely cutting recursion with the COMPLETING state. */
static dds_return_t dynamic_type_mark_deps_completing_locked (struct ddsi_type *type)
{
  dds_return_t ret = DDS_RETCODE_OK;
  switch (type->xt._d)
  {
    case DDS_XTypes_TK_ALIAS:
      ret = dynamic_type_mark_completing_locked (&type->xt._u.alias.related_type);
      break;
    case DDS_XTypes_TK_SEQUENCE:
      ret = dynamic_type_mark_completing_locked (&type->xt._u.seq.c.element_type);
      break;
    case DDS_XTypes_TK_ARRAY:
      ret = dynamic_type_mark_completing_locked (&type->xt._u.array.c.element_type);
      break;
    case DDS_XTypes_TK_MAP:
      if ((ret = dynamic_type_mark_completing_locked (&type->xt._u.map.key_type)) == DDS_RETCODE_OK)
        ret = dynamic_type_mark_completing_locked (&type->xt._u.map.c.element_type);
      break;
    case DDS_XTypes_TK_STRUCTURE:
      if (type->xt._u.structure.base_type && (ret = dynamic_type_mark_completing_locked (&type->xt._u.structure.base_type)) != DDS_RETCODE_OK)
        break;
      dynamic_type_inherit_extensibility_locked (type);
      for (uint32_t m = 0; m < type->xt._u.structure.members.length && ret == DDS_RETCODE_OK; m++)
        ret = dynamic_type_mark_completing_locked (&type->xt._u.structure.members.seq[m].type);
      break;
    case DDS_XTypes_TK_UNION:
      if ((ret = dynamic_type_mark_completing_locked (&type->xt._u.union_type.disc_type)) != DDS_RETCODE_OK)
        break;
      for (uint32_t m = 0; m < type->xt._u.union_type.members.length && ret == DDS_RETCODE_OK; m++)
        ret = dynamic_type_mark_completing_locked (&type->xt._u.union_type.members.seq[m].type);
      break;
    default:
      break;
  }
  return ret;
}

static dds_return_t dynamic_type_finalize_deps_locked (struct ddsi_type *type, struct dynamic_type_finalize_state *state)
{
  dds_return_t ret = DDS_RETCODE_OK;
  switch (type->xt._d)
  {
    case DDS_XTypes_TK_ALIAS:
      ret = dynamic_type_finalize_locked (&type->xt._u.alias.related_type, state);
      break;
    case DDS_XTypes_TK_SEQUENCE:
      ret = dynamic_type_finalize_locked (&type->xt._u.seq.c.element_type, state);
      break;
    case DDS_XTypes_TK_ARRAY:
      ret = dynamic_type_finalize_locked (&type->xt._u.array.c.element_type, state);
      break;
    case DDS_XTypes_TK_MAP:
      if ((ret = dynamic_type_finalize_locked (&type->xt._u.map.key_type, state)) == DDS_RETCODE_OK)
        ret = dynamic_type_finalize_locked (&type->xt._u.map.c.element_type, state);
      break;
    case DDS_XTypes_TK_STRUCTURE:
      if (type->xt._u.structure.base_type && (ret = dynamic_type_finalize_locked (&type->xt._u.structure.base_type, state)) != DDS_RETCODE_OK)
        break;
      for (uint32_t m = 0; m < type->xt._u.structure.members.length && ret == DDS_RETCODE_OK; m++)
        ret = dynamic_type_finalize_locked (&type->xt._u.structure.members.seq[m].type, state);
      break;
    case DDS_XTypes_TK_UNION:
      if ((ret = dynamic_type_finalize_locked (&type->xt._u.union_type.disc_type, state)) != DDS_RETCODE_OK)
        break;
      for (uint32_t m = 0; m < type->xt._u.union_type.members.length && ret == DDS_RETCODE_OK; m++)
        ret = dynamic_type_finalize_locked (&type->xt._u.union_type.members.seq[m].type, state);
      break;
    default:
      break;
  }
  return ret;
}

/* The dependency of TYPE with index IDX, for walking the constructed graph:
   the base type of a struct comes first, the discriminator of a union, the
   key of a map. NULL when TYPE has no dependency with that index, also when a
   struct has no base. Sets *MORE to whether there may be one with a higher
   index. */
static struct ddsi_type *dynamic_type_dep (const struct ddsi_type *type, uint32_t idx, bool *more)
{
  *more = false;
  switch (type->xt._d)
  {
    case DDS_XTypes_TK_ALIAS:
      return (idx == 0) ? type->xt._u.alias.related_type : NULL;
    case DDS_XTypes_TK_SEQUENCE:
      return (idx == 0) ? type->xt._u.seq.c.element_type : NULL;
    case DDS_XTypes_TK_ARRAY:
      return (idx == 0) ? type->xt._u.array.c.element_type : NULL;
    case DDS_XTypes_TK_MAP:
      *more = (idx == 0);
      return (idx == 0) ? type->xt._u.map.key_type : (idx == 1) ? type->xt._u.map.c.element_type : NULL;
    case DDS_XTypes_TK_STRUCTURE:
      *more = (idx < type->xt._u.structure.members.length);
      return (idx == 0) ? type->xt._u.structure.base_type : (idx <= type->xt._u.structure.members.length) ? type->xt._u.structure.members.seq[idx - 1].type : NULL;
    case DDS_XTypes_TK_UNION:
      *more = (idx < type->xt._u.union_type.members.length);
      return (idx == 0) ? type->xt._u.union_type.disc_type : (idx <= type->xt._u.union_type.members.length) ? type->xt._u.union_type.members.seq[idx - 1].type : NULL;
    default:
      return NULL;
  }
}

static bool dynamic_type_abortable (const struct ddsi_type *type)
{
  return type != NULL && ddsi_typeid_is_none (&type->xt.id) &&
    (type->state == DDSI_TYPE_CONSTRUCTING || type->state == DDSI_TYPE_COMPLETING || type->state == DDSI_TYPE_INVALID);
}

/* Invalidates the unidentified types reachable from TYPE, without recursion,
   as an application can construct a graph of any depth. */
static void dynamic_type_abort_unidentified_graph_locked (struct ddsi_type *type)
{
  struct ddsi_domaingv *gv = type->gv;
  struct ddsrt_hh *visited = ddsi_type_visit_new ();
  struct ddsi_type **todo = NULL;
  uint32_t n = 0, max = 0;
  bool oom = false;
  if (dynamic_type_abortable (type))
  {
    (void) ddsi_type_visit_seen (visited, type);
    if ((todo = ddsrt_malloc_s (sizeof (*todo))) == NULL)
      oom = true;
    else
    {
      todo[n++] = type;
      max = 1;
    }
  }
  /* First collect all and hold a reference to each, so that none disappears
     when finalizing the payload of another drops its construction refs */
  for (uint32_t i = 0; !oom && i < n; i++)
  {
    ddsi_type_ref_locked (gv, NULL, todo[i]);
    bool more = true;
    for (uint32_t d = 0; more; d++)
    {
      struct ddsi_type *dep = dynamic_type_dep (todo[i], d, &more);
      if (!dynamic_type_abortable (dep) || ddsi_type_visit_seen (visited, dep))
        continue;
      if (n == max)
      {
        struct ddsi_type **ntodo = ddsrt_realloc_s (todo, 2 * max * sizeof (*todo));
        if (ntodo == NULL)
        {
          oom = true;
          break;
        }
        todo = ntodo;
        max *= 2;
      }
      todo[n++] = dep;
    }
    if (oom)
    {
      /* Leaves the types not yet collected as they are, still owned by those
         that were */
      n = i + 1;
    }
  }
  /* Unidentified construction nodes have no dependency table entries or SCC
     refcount consolidation. Finalize their owned XTypes payloads directly so
     their construction refs are dropped; the outer ddsi_type shells remain
     alive until their normal refs are released by the public dynamic type
     handles. */
  for (uint32_t i = 0; i < n; i++)
  {
    todo[i]->state = DDSI_TYPE_INVALID;
    ddsi_xt_type_fini_owned (gv, todo[i], &todo[i]->xt, false);
  }
  for (uint32_t i = 0; i < n; i++)
    ddsi_type_unref_locked (gv, todo[i]);
  ddsrt_free (todo);
  ddsi_type_visit_free (visited);
}

/* Checking the nesting depth of a constructed graph (DDS_MAX_TYPE_NESTING_DEPTH)
   with Tarjan's algorithm for finding the strongly connected components, the
   recursive types, as all types in one count as nested in each other. It
   keeps the path of the search on the heap, so that it needs little stack
   space even in builds where frames are large. */
struct dynamic_type_depth_node {
  const struct ddsi_type *type;
  uint32_t index, lowlink;
  uint32_t depth; /* through types outside its component, until done */
  bool on_stack;
};

struct dynamic_type_depth_frame {
  struct dynamic_type_depth_node *node;
  uint32_t next_dep;
  bool more;
};

struct dynamic_type_depth_state {
  struct ddsrt_hh *nodes;
  struct dynamic_type_depth_node **stack; /* Tarjan's stack */
  uint32_t n_stack, max_stack;
  struct dynamic_type_depth_frame path[DDS_MAX_TYPE_NESTING_DEPTH + 1];
  uint32_t n_path;
  uint32_t index;
};

static uint32_t dynamic_type_depth_node_hash (const void *vnode)
{
  const struct dynamic_type_depth_node *node = vnode;
  const uintptr_t x = (uintptr_t) node->type;
  return ddsrt_mh3 (&x, sizeof (x), 0);
}

static bool dynamic_type_depth_node_equal (const void *va, const void *vb)
{
  const struct dynamic_type_depth_node *a = va, *b = vb;
  return a->type == b->type;
}

static void dynamic_type_depth_node_free (void *vnode, void *varg)
{
  (void) varg;
  ddsrt_free (vnode);
}

static const struct ddsi_type *dynamic_type_depth_follow (const struct ddsi_type *type)
{
  while (type != NULL && type->state == DDSI_TYPE_REPLACED)
    type = type->replacement;
  return type;
}

static dds_return_t dynamic_type_depth_enter (struct dynamic_type_depth_state *st, const struct ddsi_type *type)
{
  /* The types on the path of the search are a chain of nested types, all
     different, so the first nests deeper than this */
  if (st->n_path > DDS_MAX_TYPE_NESTING_DEPTH)
    return DDS_RETCODE_BAD_PARAMETER;
  struct dynamic_type_depth_node *node;
  if ((node = ddsrt_malloc_s (sizeof (*node))) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  *node = (struct dynamic_type_depth_node) { .type = type, .index = st->index, .lowlink = st->index, .depth = 0, .on_stack = true };
  st->index++;
  ddsrt_hh_add_absent (st->nodes, node);
  if (st->n_stack == st->max_stack)
  {
    const uint32_t max_stack = st->max_stack ? 2 * st->max_stack : 16;
    struct dynamic_type_depth_node **stack = ddsrt_realloc_s (st->stack, max_stack * sizeof (*stack));
    if (stack == NULL)
      return DDS_RETCODE_OUT_OF_RESOURCES;
    st->stack = stack;
    st->max_stack = max_stack;
  }
  st->stack[st->n_stack++] = node;
  st->path[st->n_path++] = (struct dynamic_type_depth_frame) { .node = node, .next_dep = 0, .more = true };
  return DDS_RETCODE_OK;
}

static void dynamic_type_depth_add_dep (struct dynamic_type_depth_node *node, uint32_t dep_depth)
{
  if (dep_depth >= node->depth)
    node->depth = dep_depth + 1;
}

/* Done with the dependencies of NODE, the last on the path */
static dds_return_t dynamic_type_depth_leave (struct dynamic_type_depth_state *st)
{
  struct dynamic_type_depth_node *node = st->path[--st->n_path].node;
  if (node->lowlink == node->index)
  {
    uint32_t first = st->n_stack;
    uint32_t depth = 0;
    do {
      first--;
      if (st->stack[first]->depth > depth)
        depth = st->stack[first]->depth;
    } while (st->stack[first] != node);
    depth += st->n_stack - first - 1;
    for (uint32_t i = first; i < st->n_stack; i++)
    {
      st->stack[i]->depth = depth;
      st->stack[i]->on_stack = false;
    }
    st->n_stack = first;
    if (depth > DDS_MAX_TYPE_NESTING_DEPTH)
      return DDS_RETCODE_BAD_PARAMETER;
  }
  if (st->n_path > 0)
  {
    struct dynamic_type_depth_node *parent = st->path[st->n_path - 1].node;
    if (node->lowlink < parent->lowlink)
      parent->lowlink = node->lowlink;
    /* One still on the stack is in the same component */
    if (!node->on_stack)
      dynamic_type_depth_add_dep (parent, node->depth);
  }
  return DDS_RETCODE_OK;
}

static dds_return_t dynamic_type_depth_search (struct dynamic_type_depth_state *st, const struct ddsi_type *root)
{
  dds_return_t ret;
  if ((ret = dynamic_type_depth_enter (st, root)) != DDS_RETCODE_OK)
    return ret;
  while (st->n_path > 0)
  {
    struct dynamic_type_depth_frame *frame = &st->path[st->n_path - 1];
    if (!frame->more)
    {
      if ((ret = dynamic_type_depth_leave (st)) != DDS_RETCODE_OK)
        return ret;
      continue;
    }
    const struct ddsi_type *dep = dynamic_type_depth_follow (dynamic_type_dep (frame->node->type, frame->next_dep++, &frame->more));
    if (dep == NULL)
      continue;
    if (dep->state != DDSI_TYPE_CONSTRUCTING)
    {
      /* A registered type, or another type in the library. Registration
         validates the latter. */
      dynamic_type_depth_add_dep (frame->node, (dep->state == DDSI_TYPE_RESOLVED) ? dep->nesting_depth : 0);
      continue;
    }
    const struct dynamic_type_depth_node templ = { .type = dep };
    const struct dynamic_type_depth_node *dep_node = ddsrt_hh_lookup (st->nodes, &templ);
    if (dep_node == NULL)
    {
      if ((ret = dynamic_type_depth_enter (st, dep)) != DDS_RETCODE_OK)
        return ret;
    }
    else if (dep_node->on_stack)
    {
      if (dep_node->index < frame->node->lowlink)
        frame->node->lowlink = dep_node->index;
    }
    else
    {
      dynamic_type_depth_add_dep (frame->node, dep_node->depth);
    }
  }
  return DDS_RETCODE_OK;
}

/* Checks that the constructed graph of TYPE does not nest deeper than
   DDS_MAX_TYPE_NESTING_DEPTH, before anything follows it recursively */
static dds_return_t dynamic_type_check_depth_locked (const struct ddsi_type *type)
{
  struct dynamic_type_depth_state *st;
  if ((st = ddsrt_calloc_s (1, sizeof (*st))) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  if ((st->nodes = ddsrt_hh_new (1, dynamic_type_depth_node_hash, dynamic_type_depth_node_equal)) == NULL)
  {
    ddsrt_free (st);
    return DDS_RETCODE_OUT_OF_RESOURCES;
  }
  const dds_return_t ret = dynamic_type_depth_search (st, type);
  ddsrt_hh_enum (st->nodes, dynamic_type_depth_node_free, NULL);
  ddsrt_hh_free (st->nodes);
  ddsrt_free (st->stack);
  ddsrt_free (st);
  if (ret == DDS_RETCODE_BAD_PARAMETER)
  {
    struct ddsi_domaingv * const gv = type->gv;
    GVTRACE ("dynamic type nests deeper than %d types\n", DDS_MAX_TYPE_NESTING_DEPTH);
  }
  return ret;
}

dds_return_t ddsi_dynamic_type_abort (struct ddsi_type *type)
{
  struct ddsi_domaingv *gv = type->gv;
  ddsrt_mutex_lock (&gv->typelib_lock);
  dds_return_t ret = DDS_RETCODE_PRECONDITION_NOT_MET;
  if (ddsi_typeid_is_none (&type->xt.id) &&
      (type->state == DDSI_TYPE_CONSTRUCTING || type->state == DDSI_TYPE_COMPLETING || type->state == DDSI_TYPE_INVALID))
  {
    dynamic_type_abort_unidentified_graph_locked (type);
    ret = DDS_RETCODE_OK;
  }
  ddsrt_mutex_unlock (&gv->typelib_lock);
  return ret;
}

/* Releasing a reference to a type under construction, of which the
   dependencies hold construction references. A recursive type makes them
   form a cycle, as in a struct containing a sequence of itself, so that
   their reference counts never drop to 0 once the application has released
   its handles. Registering a graph turns the references within each
   strongly connected component into a single one for the component, but an
   application may also release a graph without registering it.

   Types that may become unreachable by releasing references are the
   unidentified ones reachable from the types released: they are not in the
   type library, only construction references and handles refer to them,
   and only those released change. Subtracting from the reference count of
   each the references held by the others, and those being released, leaves
   the references from outside: handles, and types that are not part of it.
   Those with any are reachable, as is everything reachable from them; what
   remains is not and is torn down as dds_dynamic_type_abort does.

   Only cycles need this, the reference counts take care of the others.
   Types without dependencies under construction, and those known to reach
   no cycle, are therefore left out, so that building a type from the bottom
   up while releasing the handles to its parts takes linear time. Types are
   known to reach no cycle when the graph searched has none, until a member
   is added that may close one (see dynamic_type_note_member_locked).

   A search costs time linear in the size of the graph, counting the types
   and their dependencies, also those it does not follow, also when it finds
   that everything remains reachable, as when releasing one by one the
   handles to the types of a large cycle. The released references are
   therefore kept until a search costs no more than a constant number of
   steps per release and per member added since the previous one, and it
   then handles all of them. Only a release searches: adding a member
   only adds to the budget. A search that finds the graph too large gives
   up, and the next one waits until the budget is twice as large. Types
   then remain until later releases, or until the domain is deleted, but
   the time taken stays linear in the number of operations. Meanwhile the
   types released, also of small graphs, wait as well, and so do the
   references they hold, also to types in the type library. For graphs
   that are small compared to the work done in building them, which is the
   usual case, and if no search gave up since, the search happens on
   releasing the reference.

   If memory runs out, it falls back to only releasing the references. */
#define DYNAMIC_TYPE_UNREF_BUDGET_STEP 8u

struct dynamic_type_unref_node {
  struct ddsi_type *type;
  uint32_t ext;     /* references from outside the graph */
  uint32_t indeg;   /* references from inside the graph, while sorting */
  bool reachable;
};

enum dynamic_type_unref_graph_result {
  DTUG_OK,
  DTUG_TOO_LARGE,
  DTUG_NO_MEMORY
};

static bool dynamic_type_has_abortable_dep (const struct ddsi_type *type)
{
  bool more = true;
  for (uint32_t d = 0; more; d++)
    if (dynamic_type_abortable (dynamic_type_dep (type, d, &more)))
      return true;
  return false;
}

/* Whether TYPE is known to reach no cycle */
static bool dynamic_type_known_acyclic (const struct ddsi_type *type)
{
  return type->acyclic_epoch == type->gv->typelib_acyclic_epoch;
}

/* Whether DEP is part of the graph searched, adding the dependencies of
   DEP it looked at to *STEPS */
static bool dynamic_type_unref_follow (const struct ddsi_type *dep, uint64_t *steps)
{
  if (!dynamic_type_abortable (dep) || dynamic_type_known_acyclic (dep))
    return false;
  bool more = true;
  for (uint32_t d = 0; more; d++)
  {
    (*steps)++;
    if (dynamic_type_abortable (dynamic_type_dep (dep, d, &more)))
      return true;
  }
  return false;
}

static int dynamic_type_unref_node_cmp (const void *va, const void *vb)
{
  const struct dynamic_type_unref_node *a = va, *b = vb;
  return (a->type > b->type) - (a->type < b->type);
}

static struct dynamic_type_unref_node *dynamic_type_unref_node_find (struct dynamic_type_unref_node *nodes, uint32_t n, const struct ddsi_type *type)
{
  const struct dynamic_type_unref_node templ = { .type = (struct ddsi_type *) type };
  return bsearch (&templ, nodes, n, sizeof (*nodes), dynamic_type_unref_node_cmp);
}

/* The graph searched from the N_START types in START, sorted by address,
   unless finding it takes more than LIMIT steps or memory runs out; *N_STEPS
   is set to the number of steps it took. A step is looking at a type or at
   a dependency of one, also one that is not followed, as the search and
   the passes over the graph after it take time linear in that number. */
static enum dynamic_type_unref_graph_result dynamic_type_unref_graph_locked (struct ddsi_type * const *start, uint32_t n_start, uint64_t limit, struct dynamic_type_unref_node **nodes, uint32_t *n_nodes, uint64_t *n_steps)
{
  struct ddsrt_hh *visited = ddsi_type_visit_new ();
  struct dynamic_type_unref_node *ns = ddsrt_malloc_s (n_start * sizeof (*ns));
  uint32_t n = 0, max = n_start;
  uint64_t steps = 0;
  enum dynamic_type_unref_graph_result res = (visited != NULL && ns != NULL) ? DTUG_OK : DTUG_NO_MEMORY;
  for (uint32_t i = 0; res == DTUG_OK && i < n_start; i++)
  {
    steps++;
    if (ddsi_type_visit_seen (visited, start[i]))
      continue;
    ns[n++] = (struct dynamic_type_unref_node) { .type = start[i], .ext = start[i]->refc };
  }
  for (uint32_t i = 0; res == DTUG_OK && i < n; i++)
  {
    bool more = true;
    for (uint32_t d = 0; more; d++)
    {
      struct ddsi_type *dep = dynamic_type_dep (ns[i].type, d, &more);
      /* Whether a type is followed does not change during the search, so
         it is looked at only the first time */
      if (++steps > limit)
      {
        res = DTUG_TOO_LARGE;
        break;
      }
      if (dep == NULL || ddsi_type_visit_seen (visited, dep) || !dynamic_type_unref_follow (dep, &steps))
        continue;
      if (n == max)
      {
        struct dynamic_type_unref_node *nns = ddsrt_realloc_s (ns, 2 * max * sizeof (*ns));
        if (nns == NULL)
        {
          res = DTUG_NO_MEMORY;
          break;
        }
        ns = nns;
        max *= 2;
      }
      ns[n++] = (struct dynamic_type_unref_node) { .type = dep, .ext = dep->refc };
    }
  }
  if (visited)
    ddsi_type_visit_free (visited);
  *n_steps = steps;
  if (res != DTUG_OK)
  {
    ddsrt_free (ns);
    return res;
  }
  qsort (ns, n, sizeof (*ns), dynamic_type_unref_node_cmp);
  for (uint32_t i = 0; i < n; i++)
  {
    bool more = true;
    for (uint32_t d = 0; more; d++)
    {
      const struct ddsi_type *dep = dynamic_type_dep (ns[i].type, d, &more);
      struct dynamic_type_unref_node *dn;
      if (dep != NULL && (dn = dynamic_type_unref_node_find (ns, n, dep)) != NULL)
      {
        assert (dn->ext > 0);
        dn->ext--;
        dn->indeg++;
      }
    }
  }
  *nodes = ns;
  *n_nodes = n;
  return DTUG_OK;
}

/* Whether the graph has no cycle, by removing the types no other type in it
   refers to until none is left */
static bool dynamic_type_unref_graph_acyclic (struct dynamic_type_unref_node *ns, uint32_t n, uint32_t *stack)
{
  uint32_t n_stack = 0, n_done = 0;
  for (uint32_t i = 0; i < n; i++)
    if (ns[i].indeg == 0)
      stack[n_stack++] = i;
  while (n_stack > 0)
  {
    const struct ddsi_type *t = ns[stack[--n_stack]].type;
    n_done++;
    bool more = true;
    for (uint32_t d = 0; more; d++)
    {
      const struct ddsi_type *dep = dynamic_type_dep (t, d, &more);
      struct dynamic_type_unref_node *dn;
      if (dep != NULL && (dn = dynamic_type_unref_node_find (ns, n, dep)) != NULL && --dn->indeg == 0)
        stack[n_stack++] = (uint32_t) (dn - ns);
    }
  }
  return n_done == n;
}

/* Marks the types in the graph reachable from those with references from
   outside */
static void dynamic_type_unref_graph_mark (struct dynamic_type_unref_node *ns, uint32_t n, uint32_t *stack)
{
  uint32_t n_stack = 0;
  for (uint32_t i = 0; i < n; i++)
  {
    if (ns[i].ext > 0)
    {
      ns[i].reachable = true;
      stack[n_stack++] = i;
    }
  }
  while (n_stack > 0)
  {
    const struct ddsi_type *t = ns[stack[--n_stack]].type;
    bool more = true;
    for (uint32_t d = 0; more; d++)
    {
      const struct ddsi_type *dep = dynamic_type_dep (t, d, &more);
      struct dynamic_type_unref_node *dn;
      if (dep != NULL && (dn = dynamic_type_unref_node_find (ns, n, dep)) != NULL && !dn->reachable)
      {
        dn->reachable = true;
        stack[n_stack++] = (uint32_t) (dn - ns);
      }
    }
  }
}

static void dynamic_type_unref_drop_pending_locked (struct ddsi_domaingv *gv)
{
  for (uint32_t i = 0; i < gv->typelib_unref_n_pending; i++)
    ddsi_type_unref_locked (gv, gv->typelib_unref_pending[i]);
  gv->typelib_unref_n_pending = 0;
}

/* Releases the pending references, freeing the types that become
   unreachable, if the graph has at most LIMIT types */
static void dynamic_type_unref_search_locked (struct ddsi_domaingv *gv, uint64_t limit)
{
  /* Types registered since have the reference counts of the type library */
  uint32_t n_pending = 0;
  for (uint32_t i = 0; i < gv->typelib_unref_n_pending; i++)
  {
    struct ddsi_type *t = gv->typelib_unref_pending[i];
    if (dynamic_type_abortable (t))
      gv->typelib_unref_pending[n_pending++] = t;
    else
      ddsi_type_unref_locked (gv, t);
  }
  gv->typelib_unref_n_pending = n_pending;
  if (n_pending == 0)
    return;

  struct dynamic_type_unref_node *ns = NULL;
  uint32_t n, *stack = NULL;
  uint64_t n_steps;
  const enum dynamic_type_unref_graph_result res = dynamic_type_unref_graph_locked (gv->typelib_unref_pending, n_pending, limit, &ns, &n, &n_steps);
  gv->typelib_unref_budget -= (n_steps < gv->typelib_unref_budget) ? n_steps : gv->typelib_unref_budget;
  if (res == DTUG_TOO_LARGE)
  {
    gv->typelib_unref_budget_needed = 2 * limit;
    return;
  }
  gv->typelib_unref_budget_needed = 0;
  if (res == DTUG_NO_MEMORY || (stack = ddsrt_malloc_s (n * sizeof (*stack))) == NULL)
  {
    ddsrt_free (ns);
    dynamic_type_unref_drop_pending_locked (gv);
    return;
  }

  for (uint32_t i = 0; i < n_pending; i++)
  {
    struct dynamic_type_unref_node * const dn = dynamic_type_unref_node_find (ns, n, gv->typelib_unref_pending[i]);
    assert (dn->ext > 0);
    dn->ext--;
  }
  if (dynamic_type_unref_graph_acyclic (ns, n, stack))
  {
    /* Then nothing becomes unreachable that the reference counts don't
       handle */
    for (uint32_t i = 0; i < n; i++)
    {
      ns[i].type->acyclic_epoch = gv->typelib_acyclic_epoch;
      ns[i].reachable = true;
    }
  }
  else
  {
    dynamic_type_unref_graph_mark (ns, n, stack);
  }
  ddsrt_free (stack);

  /* Hold a reference to each unreachable type, so that none disappears while
     dropping the construction references of the others, including those to
     the reachable ones */
  for (uint32_t i = 0; i < n; i++)
    if (!ns[i].reachable)
      ddsi_type_ref_locked (gv, NULL, ns[i].type);
  dynamic_type_unref_drop_pending_locked (gv);
  for (uint32_t i = 0; i < n; i++)
  {
    if (!ns[i].reachable)
    {
      ns[i].type->state = DDSI_TYPE_INVALID;
      ddsi_xt_type_fini_owned (gv, ns[i].type, &ns[i].type->xt, false);
    }
  }
  for (uint32_t i = 0; i < n; i++)
    if (!ns[i].reachable)
      ddsi_type_unref_locked (gv, ns[i].type);
  ddsrt_free (ns);
}

static void dynamic_type_unref_locked (struct ddsi_type *type)
{
  struct ddsi_domaingv *gv = type->gv;
  if (!dynamic_type_abortable (type) || dynamic_type_known_acyclic (type) || !dynamic_type_has_abortable_dep (type))
  {
    ddsi_type_unref_locked (gv, type);
    return;
  }
  if (gv->typelib_unref_n_pending == gv->typelib_unref_max_pending)
  {
    const uint32_t max = gv->typelib_unref_max_pending ? 2 * gv->typelib_unref_max_pending : 8;
    struct ddsi_type **pending = ddsrt_realloc_s (gv->typelib_unref_pending, max * sizeof (*pending));
    if (pending == NULL)
    {
      ddsi_type_unref_locked (gv, type);
      return;
    }
    gv->typelib_unref_pending = pending;
    gv->typelib_unref_max_pending = max;
  }
  gv->typelib_unref_pending[gv->typelib_unref_n_pending++] = type;
  gv->typelib_unref_budget += DYNAMIC_TYPE_UNREF_BUDGET_STEP;
  if (gv->typelib_unref_budget >= gv->typelib_unref_budget_needed)
    dynamic_type_unref_search_locked (gv, gv->typelib_unref_budget);
}

dds_return_t ddsi_dynamic_type_unref (struct ddsi_type *type)
{
  struct ddsi_domaingv *gv = type->gv;
  ddsrt_mutex_lock (&gv->typelib_lock);
  dynamic_type_unref_locked (type);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  return DDS_RETCODE_OK;
}

void ddsi_dynamic_type_unref_fini (struct ddsi_domaingv *gv)
{
  ddsrt_mutex_lock (&gv->typelib_lock);
  dynamic_type_unref_search_locked (gv, UINT64_MAX);
  assert (gv->typelib_unref_n_pending == 0);
  ddsrt_free (gv->typelib_unref_pending);
  gv->typelib_unref_pending = NULL;
  gv->typelib_unref_max_pending = 0;
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

/* Called after adding MEMBER to TYPE, which is under construction. It may
   close a cycle if MEMBER is a type under construction that reaches TYPE.
   There is then a reference to TYPE from another type besides that of the
   handle used for adding it, and MEMBER must have dependencies, which may
   be TYPE itself. Without those, no type reaching no cycle can reach one
   now, except TYPE. */
static void dynamic_type_note_member_locked (struct ddsi_type *type, const struct ddsi_type *member)
{
  struct ddsi_domaingv *gv = type->gv;
  type->acyclic_epoch = 0;
  gv->typelib_unref_budget += DYNAMIC_TYPE_UNREF_BUDGET_STEP;
  if (type->refc > 1 && dynamic_type_abortable (member) && dynamic_type_has_abortable_dep (member))
  {
    if (++gv->typelib_acyclic_epoch == 0)
      gv->typelib_acyclic_epoch = 1;
  }
}

static dds_return_t dynamic_type_register_dep (struct ddsi_type *type, struct ddsi_type **dep_type)
{
  /* Dynamic construction hands dependency references to the containing type
     before the type identifiers and explicit dependency edges exist.  Register
     the edge, then drop the extra reference acquired by the dependency table so
     the field keeps owning the same reference it already had.  If the graph is
     recursive, SCC activation later converts those same-SCC field references
     into a single component refcount. */
  dds_return_t ret = ddsi_type_register_dep (type->gv, &type->xt.id, dep_type, &(*dep_type)->xt.id.x);
  if (ret == DDS_RETCODE_OK)
    ddsi_type_unref_locked (type->gv, *dep_type);
  return ret;
}

static dds_return_t dynamic_type_ref_deps (struct ddsi_type *type)
{
  dds_return_t ret = DDS_RETCODE_OK;
  switch (type->xt._d)
  {
    case DDS_XTypes_TK_ALIAS:
      if ((ret = dynamic_type_register_dep (type, &type->xt._u.alias.related_type)) != DDS_RETCODE_OK)
        goto err;
      break;
    case DDS_XTypes_TK_SEQUENCE:
      if ((ret = dynamic_type_register_dep (type, &type->xt._u.seq.c.element_type)) != DDS_RETCODE_OK)
        goto err;
      break;
    case DDS_XTypes_TK_ARRAY:
      if ((ret = dynamic_type_register_dep (type, &type->xt._u.array.c.element_type)) != DDS_RETCODE_OK)
        goto err;
      break;
    case DDS_XTypes_TK_MAP:
      if ((ret = dynamic_type_register_dep (type, &type->xt._u.map.c.element_type)) != DDS_RETCODE_OK)
        goto err;
      if ((ret = dynamic_type_register_dep (type, &type->xt._u.map.key_type)) != DDS_RETCODE_OK)
        goto err;
      break;
    case DDS_XTypes_TK_STRUCTURE:
      if (type->xt._u.structure.base_type)
      {
        if ((ret = dynamic_type_register_dep (type, &type->xt._u.structure.base_type)) != DDS_RETCODE_OK)
          goto err;
      }
      for (uint32_t m = 0; m < type->xt._u.structure.members.length; m++)
      {
        if ((ret = dynamic_type_register_dep (type, &type->xt._u.structure.members.seq[m].type)) != DDS_RETCODE_OK)
          goto err;
      }
      break;
    case DDS_XTypes_TK_UNION:
      if ((ret = dynamic_type_register_dep (type, &type->xt._u.union_type.disc_type)) != DDS_RETCODE_OK)
        goto err;
      for (uint32_t m = 0; m < type->xt._u.union_type.members.length; m++)
      {
        if ((ret = dynamic_type_register_dep (type, &type->xt._u.union_type.members.seq[m].type)) != DDS_RETCODE_OK)
          goto err;
      }
      break;
    default:
      // other types don't have dependencies
      break;
  }
err:
  return ret;
}

static int dynamic_type_enum_literal_cmp (const void *va, const void *vb)
{
  const struct xt_enum_literal *a = va, *b = vb;
  return (a->value > b->value) - (a->value < b->value);
}

static int dynamic_type_bitflag_cmp (const void *va, const void *vb)
{
  const struct xt_bitflag *a = va, *b = vb;
  return (a->position > b->position) - (a->position < b->position);
}

static dds_return_t dynamic_type_complete_type_specific (struct ddsi_type *type)
{
  switch (type->xt._d)
  {
    case DDS_XTypes_TK_ENUM: {
      if (type->xt._u.enum_type.literals.length == 0)
        return DDS_RETCODE_BAD_PARAMETER;
      /* Without an explicit default, the first literal added is the default,
         like the first enumerator declared in IDL */
      bool has_default = false;
      for (uint32_t l = 0; !has_default && l < type->xt._u.enum_type.literals.length; l++)
        has_default = type->xt._u.enum_type.literals.seq[l].flags & DDS_XTypes_IS_DEFAULT;
      if (!has_default)
        type->xt._u.enum_type.literals.seq[0].flags |= DDS_XTypes_IS_DEFAULT;
      /* The literals of an enum type are ordered by increasing value (XTypes 1.3
         7.3.4.5), independent of the order in which they were added. The values
         are unique, so the instability of qsort doesn't matter, and the default
         flag stays with its literal. */
      qsort (type->xt._u.enum_type.literals.seq, type->xt._u.enum_type.literals.length,
          sizeof (*type->xt._u.enum_type.literals.seq), dynamic_type_enum_literal_cmp);
      break;
    }
    case DDS_XTypes_TK_BITMASK:
      /* Likewise, the flags of a bitmask type are ordered by increasing position */
      if (type->xt._u.bitmask.bitflags.length > 1)
        qsort (type->xt._u.bitmask.bitflags.seq, type->xt._u.bitmask.bitflags.length,
            sizeof (*type->xt._u.bitmask.bitflags.seq), dynamic_type_bitflag_cmp);
      break;
    default:
      // no specific type completion required
      break;
  }
  return DDS_RETCODE_OK;
}

static dds_return_t dynamic_type_mark_completing_locked (struct ddsi_type **type)
{
  dds_return_t ret = DDS_RETCODE_OK;
  struct ddsi_domaingv *gv = (*type)->gv;
  ddsi_type_canonicalize_locked (gv, type);

  if ((*type)->state == DDSI_TYPE_INVALID)
    return DDS_RETCODE_BAD_PARAMETER;
  if ((*type)->state == DDSI_TYPE_COMPLETING)
    return ret;

  if ((*type)->state != DDSI_TYPE_CONSTRUCTING)
  {
    assert (ddsi_type_resolved_locked (gv, *type, DDSI_TYPE_IGNORE_DEPS));
    return ret;
  }

  /* Specific finalization for types */
  if ((ret = dynamic_type_complete_type_specific (*type)) != DDS_RETCODE_OK)
  {
    (*type)->state = DDSI_TYPE_INVALID;
    return ret;
  }

  (*type)->state = DDSI_TYPE_COMPLETING;
  if ((ret = dynamic_type_mark_deps_completing_locked (*type)) != DDS_RETCODE_OK)
    (*type)->state = DDSI_TYPE_INVALID;
  return ret;
}

static dds_return_t dynamic_type_track_replaced_locked (struct ddsi_domaingv *gv, struct dynamic_type_replaced_node **replaced, struct ddsi_type *type)
{
  struct dynamic_type_replaced_node *node = ddsrt_malloc (sizeof (*node));
  if (node == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  ddsi_type_ref_locked (gv, &node->type, type);
  node->next = *replaced;
  *replaced = node;
  return DDS_RETCODE_OK;
}

static void dynamic_type_free_replaced_locked (struct ddsi_domaingv *gv, struct dynamic_type_replaced_node *replaced, bool prune)
{
  while (replaced != NULL)
  {
    struct dynamic_type_replaced_node *node = replaced;
    replaced = node->next;
    if (prune && node->type->state == DDSI_TYPE_REPLACED)
      ddsi_xt_type_fini_owned (gv, node->type, &node->type->xt, false);
    ddsi_type_unref_locked (gv, node->type);
    ddsrt_free (node);
  }
}

static void dynamic_type_replace_locked (struct ddsi_type **type, struct ddsi_type *ref_type)
{
  struct ddsi_domaingv *gv = (*type)->gv;
  struct ddsi_type *old_type = *type;

  ddsi_type_ref_locked (gv, type, ref_type);
  ddsi_type_replace_locked (gv, old_type, ref_type);
  ddsi_type_unref_locked (gv, old_type);
}

static dds_return_t dynamic_type_append_finish (struct dynamic_type_finalize_state *state, struct ddsi_type *type)
{
  if (state->n_finish == state->max_finish)
  {
    const uint32_t max_finish = state->max_finish ? 2 * state->max_finish : 8;
    struct ddsi_type **finish = ddsrt_realloc_s (state->finish, max_finish * sizeof (*finish));
    if (finish == NULL)
      return DDS_RETCODE_OUT_OF_RESOURCES;
    state->finish = finish;
    state->max_finish = max_finish;
  }
  state->finish[state->n_finish++] = type;
  return DDS_RETCODE_OK;
}

/* Registers the dependencies of the types identified while finalizing a
   graph, then installs their definitions, both in the depth-first post-order
   in which they were identified.

   A collection or alias on a cycle joins the SCC when a dependency edge is
   registered that completes a chain of edges from it to a member of the SCC.
   The SCC accepts no further types once all types it has have a definition.
   So all edges must be registered before any definition is installed, and
   the edges of the members of SCCs come last, because every chain through
   collections and aliases ends at a member. Finishing each type as soon as
   its dependencies are finalized fails when a member is reached through a
   collection that is still being finalized further up the stack, as in
   struct Top { sequence<sequence<Node>> e; } with struct Node { long a;
   sequence<sequence<Node>> kids; }, where the inner sequence of Top is only
   finished after Node. */
static dds_return_t dynamic_type_finish_locked (struct ddsi_domaingv *gv, struct dynamic_type_finalize_state *state)
{
  dds_return_t ret = DDS_RETCODE_OK;
  for (int pass = 0; pass < 2; pass++)
  {
    for (uint32_t n = 0; n < state->n_finish; n++)
    {
      struct ddsi_type *type = state->finish[n];
      const bool scc_member = type->xt.id.x._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT;
      if (scc_member != (pass == 1))
        continue;
      assert (type->state == DDSI_TYPE_COMPLETING || type->state == DDSI_TYPE_INVALID);
      dds_return_t rc;
      if (type->state == DDSI_TYPE_COMPLETING && (rc = dynamic_type_ref_deps (type)) != DDS_RETCODE_OK)
      {
        /* Types depending on it then fail to register their dependency */
        type->state = DDSI_TYPE_INVALID;
        if (ret == DDS_RETCODE_OK)
          ret = rc;
      }
    }
  }
  for (uint32_t n = 0; n < state->n_finish; n++)
  {
    struct ddsi_type *type = state->finish[n];
    if (type->state != DDSI_TYPE_COMPLETING)
      continue;
    type->state = DDSI_TYPE_PARTIAL_RESOLVED;
    /* Registration checks the constructed graph before hashing and the
       state update validates its canonical definition before publishing.
       A scratch allocation failure leaves a complete definition available
       for retry. Finish installing its parents and their dependency edges. */
    dds_return_t rc = ddsi_type_update_state_locked (gv, type);
    if (rc == DDS_RETCODE_OUT_OF_RESOURCES)
      state->validation_deferred = true;
    else if (rc != DDS_RETCODE_OK && ret == DDS_RETCODE_OK)
      ret = rc;
  }
  return ret;
}

/* The allowed data representations are not in the type object, so the type
   that replaces a construction record gets them from it, and from then on
   they are fixed while the type is in the type library.
   dynamic_type_check_data_representation_locked has made sure they agree
   if they were fixed already. */
static void dynamic_type_fix_data_representation (struct ddsi_type *canonical, const struct ddsi_type *constructed)
{
  assert (!canonical->data_representation_fixed || constructed->data_representation == canonical->data_representation);
  canonical->data_representation = constructed->data_representation;
  canonical->data_representation_fixed = true;
}

static dds_return_t dynamic_type_finalize_locked (struct ddsi_type **type, struct dynamic_type_finalize_state *state)
{
  dds_return_t ret = DDS_RETCODE_OK;
  struct ddsi_domaingv *gv = (*type)->gv;
  ddsi_type_canonicalize_locked (gv, type);

  if ((*type)->state == DDSI_TYPE_INVALID)
    return DDS_RETCODE_BAD_PARAMETER;
  if ((*type)->state != DDSI_TYPE_COMPLETING)
  {
    assert (ddsi_type_resolved_locked (gv, *type, DDSI_TYPE_IGNORE_DEPS));
    return ret;
  }

  if (ddsi_type_visit_seen (state->visited, *type))
    return ret;

  struct DDS_XTypes_TypeIdentifier ti;
  ddsi_xt_get_typeid_impl (&(*type)->xt, &ti, (*type)->xt.kind);

  struct ddsi_type *ref_type = ddsi_type_lookup_locked_impl (gv, &ti);
  if (ref_type == NULL)
    (*type)->data_representation_fixed = true;
  else if (ref_type->state != DDSI_TYPE_INVALID)
    dynamic_type_fix_data_representation (ref_type, *type);
  if (ref_type && ddsi_type_resolved_locked (gv, ref_type, DDSI_TYPE_IGNORE_DEPS))
  {
    /* A known definition can still depend on a missing TypeObject. Install
       the dependencies supplied by the new graph before discarding it. */
    if (ref_type->state == DDSI_TYPE_PARTIAL_RESOLVED &&
        (ret = dynamic_type_finalize_deps_locked (*type, state)) != DDS_RETCODE_OK)
      goto err_typeid;
    /* The constructed type exists in the type library and is resolved, so replace the type
       pointer with the existing type. Other dynamic type handles can still reference
       the constructed object, so it remains as a forwarding record until those refs
       are released or canonicalized. */
    if ((ret = dynamic_type_track_replaced_locked (gv, &state->replaced, *type)) != DDS_RETCODE_OK)
      goto err_typeid;
    dynamic_type_replace_locked (type, ref_type);
  }
  else if (ref_type && ref_type->state == DDSI_TYPE_INVALID)
  {
    (*type)->state = DDSI_TYPE_INVALID;
    ret = DDS_RETCODE_BAD_PARAMETER;
  }
  else
  {
    if (ref_type != NULL)
    {
      /* The constructed type exists in the type library, but is not (fully) resolved. */
      if ((ret = dynamic_type_track_replaced_locked (gv, &state->replaced, *type)) != DDS_RETCODE_OK)
        goto err_typeid;
      if (ddsi_xt_missing_definition (&ref_type->xt))
      {
        ddsi_typeid_fini (&ref_type->xt.id);
        ddsi_xt_copy (gv, &ref_type->xt, &(*type)->xt);
        /* ddsi_xt_copy also copies the construction record's current id,
           which may not yet be the canonical id computed above. */
        ddsi_typeid_fini (&ref_type->xt.id);
        ddsi_typeid_copy_impl (&ref_type->xt.id.x, &ti);
        ref_type->xt.kind = ddsi_typeid_kind (&ref_type->xt.id);
      }
      dynamic_type_replace_locked (type, ref_type);
      if (ddsi_type_visit_seen (state->visited, *type))
      {
        /* Another construction record with the same identifier was reached
           through a recursive dependency, e.g. the sequence<Node> in Node for
           the one in a struct containing Node. The call that is finalizing
           the type that replaced it is further up the stack. */
        assert ((*type)->state == DDSI_TYPE_COMPLETING);
        goto err_typeid;
      }
    }

    if (ref_type == NULL)
    {
      ddsi_typeid_copy_impl (&(*type)->xt.id.x, &ti);
      (*type)->xt.kind = ddsi_typeid_kind (&(*type)->xt.id);
    }
    assert ((*type)->xt.kind != DDSI_TYPEID_KIND_INVALID); // internally generated, so must be valid

    if ((*type)->xt.id.x._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT && (*type)->scc == NULL)
      ret = ddsi_type_scc_attach_locked (gv, *type, &(*type)->xt.id.x._u.sc_component_id);
    if (ret == DDS_RETCODE_OK)
    {
      (*type)->state = DDSI_TYPE_COMPLETING;
      if (ref_type == NULL)
        ddsrt_avl_insert (&ddsi_typelib_treedef, &gv->typelib, *type);

      if ((ret = dynamic_type_finalize_deps_locked (*type, state)) != DDS_RETCODE_OK)
      {
        assert (ref_type == NULL); // if a valid type with same ID exists, the constructed type can't be invalid
        (*type)->state = DDSI_TYPE_INVALID;
      }
      else if ((ret = dynamic_type_append_finish (state, *type)) != DDS_RETCODE_OK)
      {
        (*type)->state = DDSI_TYPE_INVALID;
      }
    }
    else
    {
      assert (ref_type == NULL); // if a valid type with same ID exists, the constructed type can't be invalid
      (*type)->state = DDSI_TYPE_INVALID;
    }
  }
err_typeid:
  ddsi_typeid_fini_impl (&ti);
  return ret;
}

struct dynamic_type_data_repr_state {
  struct ddsrt_hh *visited;
  struct dynamic_type_data_repr_entry {
    struct DDS_XTypes_TypeIdentifier ti;
    uint32_t allowed;
  } *seen;
  uint32_t n, max;
};

static dds_return_t dynamic_type_check_data_representation1 (struct dynamic_type_data_repr_state *st, const struct ddsi_type *type);

static dds_return_t dynamic_type_check_data_representation_deps (struct dynamic_type_data_repr_state *st, const struct ddsi_type *type)
{
  dds_return_t ret = DDS_RETCODE_OK;
  switch (type->xt._d)
  {
    case DDS_XTypes_TK_ALIAS:
      return dynamic_type_check_data_representation1 (st, type->xt._u.alias.related_type);
    case DDS_XTypes_TK_SEQUENCE:
      return dynamic_type_check_data_representation1 (st, type->xt._u.seq.c.element_type);
    case DDS_XTypes_TK_ARRAY:
      return dynamic_type_check_data_representation1 (st, type->xt._u.array.c.element_type);
    case DDS_XTypes_TK_MAP:
      if ((ret = dynamic_type_check_data_representation1 (st, type->xt._u.map.key_type)) == DDS_RETCODE_OK)
        ret = dynamic_type_check_data_representation1 (st, type->xt._u.map.c.element_type);
      return ret;
    case DDS_XTypes_TK_STRUCTURE:
      if (type->xt._u.structure.base_type)
        ret = dynamic_type_check_data_representation1 (st, type->xt._u.structure.base_type);
      for (uint32_t m = 0; m < type->xt._u.structure.members.length && ret == DDS_RETCODE_OK; m++)
        ret = dynamic_type_check_data_representation1 (st, type->xt._u.structure.members.seq[m].type);
      return ret;
    case DDS_XTypes_TK_UNION:
      ret = dynamic_type_check_data_representation1 (st, type->xt._u.union_type.disc_type);
      for (uint32_t m = 0; m < type->xt._u.union_type.members.length && ret == DDS_RETCODE_OK; m++)
        ret = dynamic_type_check_data_representation1 (st, type->xt._u.union_type.members.seq[m].type);
      return ret;
    default:
      return ret;
  }
}

static bool dynamic_type_has_data_representation (const struct ddsi_type *type)
{
  switch (type->xt._d)
  {
    case DDS_XTypes_TK_STRUCTURE: case DDS_XTypes_TK_UNION:
    case DDS_XTypes_TK_ENUM: case DDS_XTypes_TK_BITMASK:
      return true;
    default:
      return false;
  }
}

static dds_return_t dynamic_type_check_data_representation1 (struct dynamic_type_data_repr_state *st, const struct ddsi_type *type)
{
  while (type->state == DDSI_TYPE_REPLACED)
    type = type->replacement;
  if (type->state != DDSI_TYPE_COMPLETING || ddsi_type_visit_seen (st->visited, type))
    return DDS_RETCODE_OK;
  if (dynamic_type_has_data_representation (type))
  {
    /* Not having a set conflicts with having one, as the descriptors built
       for a type identifier must not depend on which registration came
       last */
    struct DDS_XTypes_TypeIdentifier ti;
    ddsi_xt_get_typeid_impl (&type->xt, &ti, type->xt.kind);
    const struct ddsi_type *ref = ddsi_type_lookup_locked_impl (type->gv, &ti);
    bool conflict = (ref != NULL && ref->state != DDSI_TYPE_INVALID && ref->data_representation_fixed &&
                     ref->data_representation != type->data_representation);
    uint32_t i;
    for (i = 0; i < st->n && !conflict; i++)
    {
      if (ddsi_typeid_compare_impl (&st->seen[i].ti, &ti) == 0)
      {
        conflict = (st->seen[i].allowed != type->data_representation);
        break;
      }
    }
    if (conflict || i < st->n)
    {
      ddsi_typeid_fini_impl (&ti);
      if (conflict)
      {
        struct ddsi_domaingv * const gv = type->gv;
        GVTRACE ("dynamic type has other allowed data representations than a type with the same type identifier\n");
        return DDS_RETCODE_PRECONDITION_NOT_MET;
      }
    }
    else
    {
      if (st->n == st->max)
      {
        const uint32_t max = st->max ? 2 * st->max : 4;
        struct dynamic_type_data_repr_entry *seen = ddsrt_realloc_s (st->seen, max * sizeof (*seen));
        if (seen == NULL)
        {
          ddsi_typeid_fini_impl (&ti);
          return DDS_RETCODE_OUT_OF_RESOURCES;
        }
        st->seen = seen;
        st->max = max;
      }
      st->seen[st->n].ti = ti;
      st->seen[st->n].allowed = type->data_representation;
      st->n++;
    }
  }
  return dynamic_type_check_data_representation_deps (st, type);
}

/* The allowed data representations are not in the type object, but one type
   identifier has one set (or none) while it is in the type library: check
   that the types being completed agree with each other and with the known
   types with the same identifiers of which the set is fixed, before anything
   is identified. */
static dds_return_t dynamic_type_check_data_representation_locked (const struct ddsi_type *type)
{
  struct dynamic_type_data_repr_state st = { .visited = ddsi_type_visit_new () };
  if (st.visited == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  const dds_return_t ret = dynamic_type_check_data_representation1 (&st, type);
  for (uint32_t i = 0; i < st.n; i++)
    ddsi_typeid_fini_impl (&st.seen[i].ti);
  ddsrt_free (st.seen);
  ddsi_type_visit_free (st.visited);
  return ret;
}

static dds_return_t dynamic_type_complete_locked (struct ddsi_type **type)
{
  dds_return_t ret = DDS_RETCODE_OK;
  struct ddsi_domaingv *gv = (*type)->gv;
  ddsi_type_canonicalize_locked (gv, type);

  if ((*type)->state == DDSI_TYPE_INVALID)
    return DDS_RETCODE_BAD_PARAMETER;
  if ((*type)->state != DDSI_TYPE_CONSTRUCTING)
  {
    if ((*type)->state != DDSI_TYPE_COMPLETING)
      assert (ddsi_type_resolved_locked (gv, *type, DDSI_TYPE_IGNORE_DEPS));
    return ret;
  }

  /* Validate the completed definitions before assigning identifiers or creating
     dependency records. A rejected recursive graph can then be dismantled
     using construction references, without leaving an inactive SCC behind. */
  if ((ret = dynamic_type_check_depth_locked (*type)) != DDS_RETCODE_OK ||
      (ret = dynamic_type_mark_completing_locked (type)) != DDS_RETCODE_OK ||
      (ret = ddsi_xt_validate (gv, *type)) != DDS_RETCODE_OK ||
      (ret = dynamic_type_check_data_representation_locked (*type)) != DDS_RETCODE_OK)
  {
    /* A validation scratch allocation can also fail here. Aborting then
       invalidates even unidentified children held by another public handle;
       retrying after such a failure requires rebuilding those types. */
    dynamic_type_abort_unidentified_graph_locked (*type);
    return ret;
  }

  struct dynamic_type_finalize_state state = { .visited = ddsi_type_visit_new () };
  ret = dynamic_type_finalize_locked (type, &state);
  ddsi_type_visit_free (state.visited);
  /* Also after a failure: types finalized before it remain valid */
  dds_return_t ret_finish = dynamic_type_finish_locked (gv, &state);
  if (ret == DDS_RETCODE_OK)
    ret = ret_finish;
  ddsrt_free (state.finish);
  dynamic_type_free_replaced_locked (gv, state.replaced, ret == DDS_RETCODE_OK);
  if (ret == DDS_RETCODE_OK && state.validation_deferred && (*type)->state != DDSI_TYPE_RESOLVED)
    ret = DDS_RETCODE_OUT_OF_RESOURCES;
  return ret;
}

static void dynamic_type_init (struct ddsi_domaingv *gv, struct ddsi_type *type, DDS_XTypes_TypeKind data_type, ddsi_typeid_kind_t kind)
{
  assert (type);
  type->gv = gv;
  type->refc = 1;
  type->state = DDSI_TYPE_CONSTRUCTING;
  type->xt._d = data_type;
  type->xt.kind = kind;
}

bool ddsi_dynamic_type_is_constructing (const struct ddsi_type *type)
{
  assert (type);
  return (type->state == DDSI_TYPE_CONSTRUCTING);
}

dds_return_t ddsi_dynamic_type_create_struct (struct ddsi_domaingv *gv, struct ddsi_type **type, const char *type_name, struct ddsi_type **base_type)
{
  dds_return_t ret = DDS_RETCODE_OK;
  if ((*type = ddsrt_calloc_s (1, sizeof (**type))) == NULL)
  {
    ret = DDS_RETCODE_OUT_OF_RESOURCES;
    goto err;
  }
  dynamic_type_init (gv, *type, DDS_XTypes_TK_STRUCTURE, DDSI_TYPEID_KIND_COMPLETE);
  if (*base_type)
  {
    /* No extensibility yet: completion takes that of the base, unless the
       application sets it. That of the base can still change until then. */
    (*type)->xt._u.structure.base_type = *base_type;
    (*type)->xt._u.structure.flags = 0;
  }
  else
    (*type)->xt._u.structure.flags = DDS_XTypes_IS_FINAL;
  (void) ddsrt_strlcpy ((*type)->xt._u.structure.detail.type_name, type_name, sizeof ((*type)->xt._u.structure.detail.type_name));
err:
  return ret;
}

dds_return_t ddsi_dynamic_type_create_union (struct ddsi_domaingv *gv, struct ddsi_type **type, const char *type_name, struct ddsi_type **discriminant_type)
{
  if ((*type = ddsrt_calloc_s (1, sizeof (**type))) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  dynamic_type_init (gv, *type, DDS_XTypes_TK_UNION, DDSI_TYPEID_KIND_COMPLETE);
  (*type)->xt._u.union_type.flags = DDS_XTypes_IS_FINAL;
  (*type)->xt._u.union_type.disc_type = *discriminant_type;
  (*type)->xt._u.union_type.disc_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD | DDS_XTypes_IS_MUST_UNDERSTAND;
  (void) ddsrt_strlcpy ((*type)->xt._u.union_type.detail.type_name, type_name, sizeof ((*type)->xt._u.union_type.detail.type_name));
  return DDS_RETCODE_OK;
}

dds_return_t ddsi_dynamic_type_create_sequence (struct ddsi_domaingv *gv, struct ddsi_type **type, const char *type_name, struct ddsi_type **element_type, uint32_t bound)
{
  if ((*type = ddsrt_calloc_s (1, sizeof (**type))) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  dynamic_type_init (gv, *type, DDS_XTypes_TK_SEQUENCE, DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE);
  (*type)->xt._u.seq.bound = bound;
  (*type)->xt._u.seq.c.element_type = *element_type;
  (*type)->xt._u.seq.c.element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD; // default; callers can override before registration
  (void) ddsrt_strlcpy ((*type)->xt._u.seq.c.detail.type_name, type_name, sizeof ((*type)->xt._u.seq.c.detail.type_name));
  return DDS_RETCODE_OK;
}

dds_return_t ddsi_dynamic_type_create_array (struct ddsi_domaingv *gv, struct ddsi_type **type, const char *type_name, struct ddsi_type **element_type, uint32_t num_bounds, const uint32_t *bounds)
{
  if ((*type = ddsrt_calloc_s (1, sizeof (**type))) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  dynamic_type_init (gv, *type, DDS_XTypes_TK_ARRAY, DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE);
  (*type)->xt._u.array.bounds._maximum = (*type)->xt._u.array.bounds._length = num_bounds;
  if (((*type)->xt._u.array.bounds._buffer = ddsrt_malloc_s (num_bounds * sizeof (*(*type)->xt._u.array.bounds._buffer))) == NULL)
  {
    ddsrt_free (*type);
    *type = NULL;
    return DDS_RETCODE_OUT_OF_RESOURCES;
  }
  memcpy ((*type)->xt._u.array.bounds._buffer, bounds, num_bounds * sizeof (*(*type)->xt._u.array.bounds._buffer));
  (*type)->xt._u.array.c.element_type = *element_type;
  (*type)->xt._u.array.c.element_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD; // default try-construct for array elements
  (void) ddsrt_strlcpy ((*type)->xt._u.array.c.detail.type_name, type_name, sizeof ((*type)->xt._u.array.c.detail.type_name));
  return DDS_RETCODE_OK;
}

dds_return_t ddsi_dynamic_type_create_enum (struct ddsi_domaingv *gv, struct ddsi_type **type, const char *type_name)
{
  if ((*type = ddsrt_calloc_s (1, sizeof (**type))) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  dynamic_type_init (gv, *type, DDS_XTypes_TK_ENUM, DDSI_TYPEID_KIND_COMPLETE);
  (*type)->xt._u.enum_type.flags = DDS_XTypes_IS_FINAL;
  (*type)->xt._u.enum_type.bit_bound = 32;
  (void) ddsrt_strlcpy ((*type)->xt._u.enum_type.detail.type_name, type_name, sizeof ((*type)->xt._u.enum_type.detail.type_name));
  return DDS_RETCODE_OK;
}

dds_return_t ddsi_dynamic_type_create_bitmask (struct ddsi_domaingv *gv, struct ddsi_type **type, const char *type_name)
{
  if ((*type = ddsrt_calloc_s (1, sizeof (**type))) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  dynamic_type_init (gv, *type, DDS_XTypes_TK_BITMASK, DDSI_TYPEID_KIND_COMPLETE);
  (*type)->xt._u.bitmask.flags = DDS_XTypes_IS_FINAL;
  (*type)->xt._u.bitmask.bit_bound = 32;
  (void) ddsrt_strlcpy ((*type)->xt._u.bitmask.detail.type_name, type_name, sizeof ((*type)->xt._u.bitmask.detail.type_name));
  return DDS_RETCODE_OK;
}

dds_return_t ddsi_dynamic_type_create_alias (struct ddsi_domaingv *gv, struct ddsi_type **type, const char *type_name, struct ddsi_type **aliased_type)
{
  if ((*type = ddsrt_calloc_s (1, sizeof (**type))) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  dynamic_type_init (gv, *type, DDS_XTypes_TK_ALIAS, DDSI_TYPEID_KIND_COMPLETE);
  (*type)->xt._u.alias.related_type = *aliased_type;
  (void) ddsrt_strlcpy ((*type)->xt._u.alias.detail.type_name, type_name, sizeof ((*type)->xt._u.alias.detail.type_name));
  return DDS_RETCODE_OK;
}

dds_return_t ddsi_dynamic_type_create_string8 (struct ddsi_domaingv *gv, struct ddsi_type **type, uint32_t bound)
{
  if ((*type = ddsrt_calloc_s (1, sizeof (**type))) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  dynamic_type_init (gv, *type, DDS_XTypes_TK_STRING8, DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE);
  (*type)->xt._u.str8.bound = bound;
  return DDS_RETCODE_OK;
}

dds_return_t ddsi_dynamic_type_create_string16 (struct ddsi_domaingv *gv, struct ddsi_type **type, uint32_t bound)
{
  if ((*type = ddsrt_calloc_s (1, sizeof (**type))) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  dynamic_type_init (gv, *type, DDS_XTypes_TK_STRING16, DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE);
  (*type)->xt._u.str16.bound = bound;
  return DDS_RETCODE_OK;
}

dds_return_t ddsi_dynamic_type_create_primitive (struct ddsi_domaingv *gv, struct ddsi_type **type, dds_dynamic_type_kind_t kind)
{
  uint8_t data_type = DDS_XTypes_TK_NONE;
  switch (kind)
  {
    case DDS_DYNAMIC_BOOLEAN: data_type = DDS_XTypes_TK_BOOLEAN; break;
    case DDS_DYNAMIC_BYTE: data_type = DDS_XTypes_TK_BYTE; break;
    case DDS_DYNAMIC_INT16: data_type = DDS_XTypes_TK_INT16; break;
    case DDS_DYNAMIC_INT32: data_type = DDS_XTypes_TK_INT32; break;
    case DDS_DYNAMIC_INT64: data_type = DDS_XTypes_TK_INT64; break;
    case DDS_DYNAMIC_UINT16: data_type = DDS_XTypes_TK_UINT16; break;
    case DDS_DYNAMIC_UINT32: data_type = DDS_XTypes_TK_UINT32; break;
    case DDS_DYNAMIC_UINT64: data_type = DDS_XTypes_TK_UINT64; break;
    case DDS_DYNAMIC_FLOAT32: data_type = DDS_XTypes_TK_FLOAT32; break;
    case DDS_DYNAMIC_FLOAT64: data_type = DDS_XTypes_TK_FLOAT64; break;
    case DDS_DYNAMIC_FLOAT128: data_type = DDS_XTypes_TK_FLOAT128; break;
    case DDS_DYNAMIC_INT8: data_type = DDS_XTypes_TK_INT8; break;
    case DDS_DYNAMIC_UINT8: data_type = DDS_XTypes_TK_UINT8; break;
    case DDS_DYNAMIC_CHAR8: data_type = DDS_XTypes_TK_CHAR8; break;
    case DDS_DYNAMIC_CHAR16: data_type = DDS_XTypes_TK_CHAR16; break;
    default:
      return DDS_RETCODE_BAD_PARAMETER;
  }

  if ((*type = ddsrt_calloc_s (1, sizeof (**type))) == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  dynamic_type_init (gv, *type, data_type, DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE);
  return DDS_RETCODE_OK;
}

static dds_return_t set_type_flags (struct ddsi_type *type, uint16_t flag, uint16_t mask)
{
  assert (type->state == DDSI_TYPE_CONSTRUCTING);
  dds_return_t ret = DDS_RETCODE_OK;
  switch (type->xt._d)
  {
    case DDS_XTypes_TK_ENUM:
      if (type->xt._u.enum_type.literals.length > 0)
        ret = DDS_RETCODE_PRECONDITION_NOT_MET;
      else
        type->xt._u.enum_type.flags = (type->xt._u.enum_type.flags & (uint16_t) ~mask) | flag;
      break;
    case DDS_XTypes_TK_BITMASK:
      if (type->xt._u.bitmask.bitflags.length > 0)
        ret = DDS_RETCODE_PRECONDITION_NOT_MET;
      else
        type->xt._u.bitmask.flags = (type->xt._u.bitmask.flags & (uint16_t) ~mask) | flag;
      break;
    case DDS_XTypes_TK_STRUCTURE:
      if (type->xt._u.structure.members.length > 0)
        ret = DDS_RETCODE_PRECONDITION_NOT_MET;
      else
        type->xt._u.structure.flags = (type->xt._u.structure.flags & (uint16_t) ~mask) | flag;
      break;
    case DDS_XTypes_TK_UNION:
      if (type->xt._u.union_type.members.length > 0)
        ret = DDS_RETCODE_PRECONDITION_NOT_MET;
      else
        type->xt._u.union_type.flags = (type->xt._u.union_type.flags & (uint16_t) ~mask) | flag;
      break;
    default:
      abort ();
  }
  return ret;
}

dds_return_t ddsi_dynamic_type_set_extensibility (struct ddsi_type *type, enum dds_dynamic_type_extensibility extensibility)
{
  assert (type->xt._d == DDS_XTypes_TK_STRUCTURE
      || type->xt._d == DDS_XTypes_TK_UNION
      || type->xt._d == DDS_XTypes_TK_ENUM
      || type->xt._d == DDS_XTypes_TK_BITMASK);
  uint16_t flag = 0;
  if (extensibility == DDS_DYNAMIC_TYPE_EXT_FINAL)
    flag = DDS_XTypes_IS_FINAL;
  else if (extensibility == DDS_DYNAMIC_TYPE_EXT_APPENDABLE)
    flag = DDS_XTypes_IS_APPENDABLE;
  else if (extensibility == DDS_DYNAMIC_TYPE_EXT_MUTABLE)
    flag = DDS_XTypes_IS_MUTABLE;
  else
    abort ();
  return set_type_flags (type, flag, DDS_XTypes_IS_FINAL | DDS_XTypes_IS_APPENDABLE | DDS_XTypes_IS_MUTABLE);
}

dds_return_t ddsi_dynamic_type_set_nested (struct ddsi_type *type, bool is_nested)
{
  assert (type->xt._d == DDS_XTypes_TK_STRUCTURE || type->xt._d == DDS_XTypes_TK_UNION);
  uint16_t flag = is_nested ? DDS_XTypes_IS_NESTED : 0u;
  return set_type_flags (type, flag, DDS_XTypes_IS_NESTED);
}

dds_return_t ddsi_dynamic_type_set_data_representation (struct ddsi_type *type, uint32_t allowed)
{
  assert (type->xt._d == DDS_XTypes_TK_STRUCTURE || type->xt._d == DDS_XTypes_TK_UNION ||
          type->xt._d == DDS_XTypes_TK_ENUM || type->xt._d == DDS_XTypes_TK_BITMASK);
  assert (type->state == DDSI_TYPE_CONSTRUCTING);
  if (allowed == 0)
    return DDS_RETCODE_BAD_PARAMETER;
  type->data_representation = allowed;
  return DDS_RETCODE_OK;
}

dds_return_t ddsi_dynamic_type_set_autoid (struct ddsi_type *type, enum dds_dynamic_type_autoid value)
{
  assert (type->xt._d == DDS_XTypes_TK_STRUCTURE || type->xt._d == DDS_XTypes_TK_UNION);
  assert (value == DDS_DYNAMIC_TYPE_AUTOID_HASH || value == DDS_DYNAMIC_TYPE_AUTOID_SEQUENTIAL);
  uint16_t flag = value == DDS_DYNAMIC_TYPE_AUTOID_HASH ? DDS_XTypes_IS_AUTOID_HASH : 0u;
  return set_type_flags (type, flag, DDS_XTypes_IS_AUTOID_HASH);
}

dds_return_t ddsi_dynamic_type_set_bitbound (struct ddsi_type *type, uint16_t bit_bound)
{
  assert (type->xt._d == DDS_XTypes_TK_ENUM || type->xt._d == DDS_XTypes_TK_BITMASK);
  assert (type->state == DDSI_TYPE_CONSTRUCTING);
  dds_return_t ret = DDS_RETCODE_OK;
  switch (type->xt._d)
  {
    case DDS_XTypes_TK_ENUM:
      if (type->xt._u.enum_type.literals.length > 0)
        ret = DDS_RETCODE_PRECONDITION_NOT_MET;
      else
      {
        assert (bit_bound > 0 && bit_bound <= 32);
        type->xt._u.enum_type.bit_bound = bit_bound;
      }
      break;
    case DDS_XTypes_TK_BITMASK:
      if (type->xt._u.bitmask.bitflags.length > 0)
        ret = DDS_RETCODE_PRECONDITION_NOT_MET;
      else
      {
        assert (bit_bound > 0 && bit_bound <= 64);
        type->xt._u.bitmask.bit_bound = bit_bound;
      }
      break;
    default:
      abort ();
  }
  return ret;
}

uint32_t ddsi_dynamic_type_member_hashid (const char *name)
{
  uint32_t id;
  ddsrt_md5_state_t md5st;
  ddsrt_md5_byte_t digest[16];

  ddsrt_md5_init (&md5st);
  ddsrt_md5_append (&md5st, (ddsrt_md5_byte_t *) name, (unsigned int) strlen(name));
  ddsrt_md5_finish (&md5st, digest);
  id = digest[0] | ((uint32_t) digest[1] << 8) | ((uint32_t) digest[2] << 16) | ((uint32_t) digest[3] << 24);
  return id & DDSI_DYNAMIC_TYPE_MEMBERID_MASK;
}

static uint32_t next_struct_member_id (const struct ddsi_type *type, uint32_t index, bool declaration_order)
{
  uint32_t next = 0;
  while (type)
  {
    if (type->state == DDSI_TYPE_REPLACED)
      type = type->replacement;
    else if (type->xt._d == DDS_XTypes_TK_ALIAS)
      type = type->xt._u.alias.related_type;
    else if (type->xt._d == DDS_XTypes_TK_STRUCTURE)
    {
      const struct xt_struct_member_seq *members = &type->xt._u.structure.members;
      if (declaration_order)
      {
        if (index > members->length)
          index = members->length;
        if (index > 0)
        {
          const uint32_t prev = members->seq[index - 1].id;
          return prev < DDSI_DYNAMIC_TYPE_MEMBERID_MASK ? prev + 1 : DDS_DYNAMIC_MEMBER_ID_INVALID;
        }
        index = DDS_DYNAMIC_MEMBER_INDEX_END;
      }
      else
      {
        for (uint32_t n = 0; n < members->length; n++)
          if (members->seq[n].id >= next)
            next = members->seq[n].id + 1;
      }
      type = type->xt._u.structure.base_type;
    }
    else
      return DDS_DYNAMIC_MEMBER_ID_INVALID;
  }
  return next;
}

/* Whether a member of struct TYPE or of one of its base types has name NAME;
   the caller holds the type library lock */
static bool struct_member_name_in_use (const struct ddsi_type *type, const char *name)
{
  while (type)
  {
    if (type->state == DDSI_TYPE_REPLACED)
      type = type->replacement;
    else if (type->xt._d == DDS_XTypes_TK_ALIAS)
      type = type->xt._u.alias.related_type;
    else if (type->xt._d == DDS_XTypes_TK_STRUCTURE)
    {
      const struct xt_struct_member_seq *members = &type->xt._u.structure.members;
      for (uint32_t n = 0; n < members->length; n++)
        if (strcmp (members->seq[n].detail.name, name) == 0)
          return true;
      type = type->xt._u.structure.base_type;
    }
    else
      return false;
  }
  return false;
}

dds_return_t ddsi_dynamic_type_add_struct_member (struct ddsi_type *type, struct ddsi_type **member_type, struct ddsi_dynamic_type_struct_member_param params)
{
  assert (type->state == DDSI_TYPE_CONSTRUCTING);
  assert (type->xt._d == DDS_XTypes_TK_STRUCTURE);
  if (type->xt._u.structure.members.length == UINT32_MAX)
    return DDS_RETCODE_BAD_PARAMETER;

  uint32_t member_id = params.id;
  if (member_id == DDS_DYNAMIC_MEMBER_ID_AUTO || member_id == DDS_DYNAMIC_MEMBER_ID_SEQUENTIAL)
  {
    if (type->xt._u.structure.flags & DDS_XTypes_IS_AUTOID_HASH)
      member_id = ddsi_dynamic_type_member_hashid (params.name);
    else
    {
      /* Registration of another dynamic type can canonicalize a shared base. */
      ddsrt_mutex_lock (&type->gv->typelib_lock);
      member_id = next_struct_member_id (type, params.index, params.id == DDS_DYNAMIC_MEMBER_ID_SEQUENTIAL);
      ddsrt_mutex_unlock (&type->gv->typelib_lock);
    }
  }
  /* The four most significant bits are reserved for the EMHEADER. */
  if (member_id & ~DDSI_DYNAMIC_TYPE_MEMBERID_MASK)
    return DDS_RETCODE_BAD_PARAMETER;

  for (uint32_t n = 0; n < type->xt._u.structure.members.length; n++)
    if (type->xt._u.structure.members.seq[n].id == member_id)
      return DDS_RETCODE_BAD_PARAMETER;

  /* Member names are unique in the struct and its base types (XTypes 1.3
     7.2.2.4.5), compared as stored in the type */
  DDS_XTypes_MemberName name;
  (void) ddsrt_strlcpy (name, params.name, sizeof (name));
  ddsrt_mutex_lock (&type->gv->typelib_lock);
  const bool name_in_use = struct_member_name_in_use (type, name);
  ddsrt_mutex_unlock (&type->gv->typelib_lock);
  if (name_in_use)
    return DDS_RETCODE_BAD_PARAMETER;

  /* Releasing a handle to another type can walk the members of this one,
     holding typelib_lock: the member array changes only while holding it */
  ddsrt_mutex_lock (&type->gv->typelib_lock);
  struct xt_struct_member *tmp = ddsrt_realloc (type->xt._u.structure.members.seq,
      (type->xt._u.structure.members.length + 1) * sizeof (*type->xt._u.structure.members.seq));
  if (tmp == NULL)
  {
    ddsrt_mutex_unlock (&type->gv->typelib_lock);
    return DDS_RETCODE_OUT_OF_RESOURCES;
  }
  type->xt._u.structure.members.length++;
  type->xt._u.structure.members.seq = tmp;

  /* Set max index and move current members if required */
  uint32_t member_index = params.index;
  if (member_index > type->xt._u.structure.members.length - 1)
    member_index = type->xt._u.structure.members.length - 1;
  if (member_index < type->xt._u.structure.members.length - 1)
  {
    memmove (&type->xt._u.structure.members.seq[member_index + 1], &type->xt._u.structure.members.seq[member_index],
        (type->xt._u.structure.members.length - 1 - member_index) * sizeof (*type->xt._u.structure.members.seq));
  }

  struct xt_struct_member *m = &type->xt._u.structure.members.seq[member_index];
  memset (m, 0, sizeof (*m));
  m->type = *member_type;
  m->id = member_id;
  m->flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD;
  if (params.is_key)
    m->flags |= DDS_XTypes_IS_KEY;
  (void) ddsrt_strlcpy (m->detail.name, params.name, sizeof (m->detail.name));
  ddsi_xt_get_namehash (m->detail.name_hash, m->detail.name);
  dynamic_type_note_member_locked (type, m->type);
  ddsrt_mutex_unlock (&type->gv->typelib_lock);
  return DDS_RETCODE_OK;
}

static int dynamic_type_union_label_cmp (const void *va, const void *vb)
{
  const int32_t a = *((const int32_t *) va);
  const int32_t b = *((const int32_t *) vb);
  return (a > b) - (a < b);
}

static dds_return_t dynamic_type_init_union_labels (struct DDS_XTypes_UnionCaseLabelSeq *dst, uint32_t n_labels, const int32_t *labels)
{
  memset (dst, 0, sizeof (*dst));
  if (n_labels == 0)
    return DDS_RETCODE_OK;

  assert (labels != NULL);
  assert (sizeof (*dst->_buffer) == sizeof (*labels));
  dst->_buffer = ddsrt_malloc (n_labels * sizeof (*dst->_buffer));
  if (dst->_buffer == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  dst->_maximum = dst->_length = n_labels;
  dst->_release = true;
  memcpy (dst->_buffer, labels, n_labels * sizeof (*dst->_buffer));
  qsort (dst->_buffer, n_labels, sizeof (*dst->_buffer), dynamic_type_union_label_cmp);
  return DDS_RETCODE_OK;
}

dds_return_t ddsi_dynamic_type_add_union_member (struct ddsi_type *type, struct ddsi_type **member_type, struct ddsi_dynamic_type_union_member_param params)
{
  assert (type->state == DDSI_TYPE_CONSTRUCTING);
  assert (type->gv == (*member_type)->gv);
  assert (type->xt._d == DDS_XTypes_TK_UNION);
  dds_return_t ret;

  // check member id or set to max+1
  uint32_t member_id = 1;
  if (params.id == DDS_DYNAMIC_MEMBER_ID_INVALID)
  {
    if (type->xt._u.union_type.flags & DDS_XTypes_IS_AUTOID_HASH)
      member_id = ddsi_dynamic_type_member_hashid (params.name);
    else
    {
      for (uint32_t n = 0; n < type->xt._u.union_type.members.length; n++)
        if (type->xt._u.union_type.members.seq[n].id >= member_id)
          member_id = type->xt._u.union_type.members.seq[n].id + 1;
    }
  }
  else
    member_id = params.id;
  // The 4 most significant bits in the member id are reserved (used in EMHEADER)
  if (member_id & ~DDSI_DYNAMIC_TYPE_MEMBERID_MASK)
    return DDS_RETCODE_BAD_PARAMETER;
  if ((type->xt._u.union_type.flags & DDS_XTypes_IS_MUTABLE) && member_id == 0)
    return DDS_RETCODE_BAD_PARAMETER;
  if (params.n_labels > 0 && params.labels == NULL)
    return DDS_RETCODE_BAD_PARAMETER;
  for (uint32_t lp = 0; lp < params.n_labels; lp++)
  {
    for (uint32_t lq = lp + 1; lq < params.n_labels; lq++)
    {
      if (params.labels[lp] == params.labels[lq])
        return DDS_RETCODE_BAD_PARAMETER;
    }
  }

  // The name of the discriminator is reserved for it (XTypes 1.3 7.2.2.4.4.3)
  DDS_XTypes_MemberName name;
  (void) ddsrt_strlcpy (name, params.name, sizeof (name));
  if (strcmp (name, "discriminator") == 0)
    return DDS_RETCODE_BAD_PARAMETER;

  // Detect duplicate labels, duplicate member ids and names and multiple default members
  for (uint32_t n = 0; n < type->xt._u.union_type.members.length; n++)
  {
    if (type->xt._u.union_type.members.seq[n].id == member_id)
      return DDS_RETCODE_BAD_PARAMETER;
    if (strcmp (type->xt._u.union_type.members.seq[n].detail.name, name) == 0)
      return DDS_RETCODE_BAD_PARAMETER;
    if (params.is_default && (type->xt._u.union_type.members.seq[n].flags & DDS_XTypes_IS_DEFAULT))
      return DDS_RETCODE_BAD_PARAMETER;
    for (uint32_t lp = 0; lp < params.n_labels; lp++)
    {
      for (uint32_t lm = 0; lm < type->xt._u.union_type.members.seq[n].label_seq._length; lm++)
      {
        if (type->xt._u.union_type.members.seq[n].label_seq._buffer[lm] == params.labels[lp])
          return DDS_RETCODE_BAD_PARAMETER;
      }
    }
  }

  struct DDS_XTypes_UnionCaseLabelSeq label_seq;
  if ((ret = dynamic_type_init_union_labels (&label_seq, params.n_labels, params.labels)) != DDS_RETCODE_OK)
    return ret;

  /* Releasing a handle to another type can walk the members of this one,
     holding typelib_lock: the member array changes only while holding it */
  ddsrt_mutex_lock (&type->gv->typelib_lock);
  const uint32_t length = type->xt._u.union_type.members.length;
  struct xt_union_member *tmp = ddsrt_realloc (type->xt._u.union_type.members.seq,
      (length + 1) * sizeof (*type->xt._u.union_type.members.seq));
  if (tmp == NULL)
  {
    ddsrt_mutex_unlock (&type->gv->typelib_lock);
    ddsrt_free (label_seq._buffer);
    return DDS_RETCODE_OUT_OF_RESOURCES;
  }
  type->xt._u.union_type.members.seq = tmp;
  type->xt._u.union_type.members.length = length + 1;

  /* Set max index and move current members if required */
  uint32_t member_index = params.index;
  if (member_index > length)
    member_index = length;
  if (member_index < length)
  {
    memmove (&type->xt._u.union_type.members.seq[member_index + 1], &type->xt._u.union_type.members.seq[member_index],
        (length - member_index) * sizeof (*type->xt._u.union_type.members.seq));
  }

  struct xt_union_member *m = &type->xt._u.union_type.members.seq[member_index];
  memset (m, 0, sizeof (*m));
  m->type = *member_type;
  m->id = member_id;
  (void) ddsrt_strlcpy (m->detail.name, name, sizeof (m->detail.name));
  ddsi_xt_get_namehash (m->detail.name_hash, m->detail.name);
  m->flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD;
  if (params.is_default)
    m->flags |= DDS_XTypes_IS_DEFAULT;
  m->label_seq = label_seq;
  dynamic_type_note_member_locked (type, m->type);
  ddsrt_mutex_unlock (&type->gv->typelib_lock);
  return DDS_RETCODE_OK;
}

static int32_t dynamic_type_enum_value_min (uint16_t bit_bound)
{
  return (bit_bound >= 32) ? INT32_MIN : -(int32_t) (UINT32_C (1) << (bit_bound - 1));
}

static int32_t dynamic_type_enum_value_max (uint16_t bit_bound)
{
  return (bit_bound >= 32) ? INT32_MAX : (int32_t) ((UINT32_C (1) << (bit_bound - 1)) - 1);
}

dds_return_t ddsi_dynamic_type_add_enum_literal (struct ddsi_type *type, struct ddsi_dynamic_type_enum_literal_param params)
{
  assert (type->state == DDSI_TYPE_CONSTRUCTING);
  assert (type->xt._d == DDS_XTypes_TK_ENUM);

  /* Dynamic enum literals are semantic signed Int32 values. Range checks use
     @bit_bound; cdrstream image conversion happens later in typebuilder. */
  assert (type->xt._u.enum_type.bit_bound <= 32);
  const int32_t min_literal_value = dynamic_type_enum_value_min (type->xt._u.enum_type.bit_bound);
  const int32_t max_literal_value = dynamic_type_enum_value_max (type->xt._u.enum_type.bit_bound);

  if (type->xt._u.enum_type.literals.length == UINT32_MAX)
    return DDS_RETCODE_BAD_PARAMETER;

  int32_t literal_value = 0;
  if (params.is_auto_value)
  {
    if (type->xt._u.enum_type.literals.length > 0)
    {
      int32_t max_value = type->xt._u.enum_type.literals.seq[0].value;
      for (uint32_t n = 1; n < type->xt._u.enum_type.literals.length; n++)
      {
        if (type->xt._u.enum_type.literals.seq[n].value > max_value)
          max_value = type->xt._u.enum_type.literals.seq[n].value;
      }
      if (max_value == max_literal_value)
        return DDS_RETCODE_BAD_PARAMETER;
      literal_value = max_value + 1;
    }
  }
  else
  {
    if (params.value < min_literal_value || params.value > max_literal_value)
      return DDS_RETCODE_BAD_PARAMETER;
    for (uint32_t n = 0; n < type->xt._u.enum_type.literals.length; n++)
      if (type->xt._u.enum_type.literals.seq[n].value == params.value)
        return DDS_RETCODE_BAD_PARAMETER;
    literal_value = params.value;
  }

  for (uint32_t n = 0; n < type->xt._u.enum_type.literals.length; n++)
  {
    if (params.is_default && (type->xt._u.enum_type.literals.seq[n].flags & DDS_XTypes_IS_DEFAULT))
      return DDS_RETCODE_BAD_PARAMETER;
    if (!strcmp (type->xt._u.enum_type.literals.seq[n].detail.name, params.name))
      return DDS_RETCODE_BAD_PARAMETER;
  }

  struct xt_enum_literal *tmp = ddsrt_realloc (type->xt._u.enum_type.literals.seq,
      (type->xt._u.enum_type.literals.length + 1) * sizeof (*type->xt._u.enum_type.literals.seq));
  if (tmp == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  type->xt._u.enum_type.literals.length++;
  type->xt._u.enum_type.literals.seq = tmp;

  struct xt_enum_literal *l = &type->xt._u.enum_type.literals.seq[type->xt._u.enum_type.literals.length - 1];
  memset (l, 0, sizeof (*l));
  l->value = literal_value;
  if (params.is_default)
    l->flags |= DDS_XTypes_IS_DEFAULT;
  (void) ddsrt_strlcpy (l->detail.name, params.name, sizeof (l->detail.name));
  ddsi_xt_get_namehash (l->detail.name_hash, l->detail.name);

  return DDS_RETCODE_OK;
}

dds_return_t ddsi_dynamic_type_add_bitmask_field (struct ddsi_type *type, struct ddsi_dynamic_type_bitmask_field_param params)
{
  assert (type->state == DDSI_TYPE_CONSTRUCTING);
  assert (type->xt._d == DDS_XTypes_TK_BITMASK);
  if (type->xt._u.bitmask.bitflags.length == type->xt._u.bitmask.bit_bound)
    return DDS_RETCODE_BAD_PARAMETER;

  uint16_t position = 0;
  if (params.is_auto_position)
  {
    for (uint32_t n = 0; n < type->xt._u.bitmask.bitflags.length; n++)
    {
      if (type->xt._u.bitmask.bitflags.seq[n].position >= position)
      {
        if (type->xt._u.bitmask.bitflags.seq[n].position == type->xt._u.bitmask.bit_bound - 1)
          return DDS_RETCODE_BAD_PARAMETER;
        position = (uint16_t) (type->xt._u.bitmask.bitflags.seq[n].position + 1);
      }
    }
  }
  else
  {
    if (params.position >= type->xt._u.bitmask.bit_bound)
      return DDS_RETCODE_BAD_PARAMETER;
    for (uint32_t n = 0; n < type->xt._u.bitmask.bitflags.length; n++)
      if (type->xt._u.bitmask.bitflags.seq[n].position == params.position)
        return DDS_RETCODE_BAD_PARAMETER;
    position = params.position;
  }

  struct xt_bitflag *tmp = ddsrt_realloc (type->xt._u.bitmask.bitflags.seq,
      (type->xt._u.bitmask.bitflags.length + 1) * sizeof (*type->xt._u.bitmask.bitflags.seq));
  if (tmp == NULL)
    return DDS_RETCODE_OUT_OF_RESOURCES;
  type->xt._u.bitmask.bitflags.length++;
  type->xt._u.bitmask.bitflags.seq = tmp;

  struct xt_bitflag *f = &type->xt._u.bitmask.bitflags.seq[type->xt._u.bitmask.bitflags.length - 1];
  memset (f, 0, sizeof (*f));
  f->position = position;
  (void) ddsrt_strlcpy (f->detail.name, params.name, sizeof (f->detail.name));
  ddsi_xt_get_namehash (f->detail.name_hash, f->detail.name);

  return DDS_RETCODE_OK;
}

static dds_return_t find_struct_member (struct ddsi_type *type, uint32_t member_id, uint32_t *member_index)
{
  if (member_id == DDS_DYNAMIC_MEMBER_ID_AUTO)
  {
    if (type->xt._u.structure.members.length == 0)
      return DDS_RETCODE_BAD_PARAMETER;
    *member_index = type->xt._u.structure.members.length - 1;
    return DDS_RETCODE_OK;
  }
  else
  {
    for (uint32_t n = 0; n < type->xt._u.structure.members.length; n++)
    {
      if (type->xt._u.structure.members.seq[n].id == member_id)
      {
        *member_index = n;
        return DDS_RETCODE_OK;
      }
    }
    return DDS_RETCODE_BAD_PARAMETER;
  }
}

enum dynamic_union_member_selection {
  DYNAMIC_UNION_MEMBER_CASE,
  DYNAMIC_UNION_MEMBER_DISCRIMINATOR
};

static dds_return_t find_union_member (struct ddsi_type *type, uint32_t member_id, enum dynamic_union_member_selection *selection, uint32_t *member_index)
{
  if (member_id == DDS_DYNAMIC_MEMBER_ID_DISCRIMINATOR)
  {
    *selection = DYNAMIC_UNION_MEMBER_DISCRIMINATOR;
    return DDS_RETCODE_OK;
  }
  else if (member_id == DDS_DYNAMIC_MEMBER_ID_AUTO)
  {
    if (type->xt._u.union_type.members.length == 0)
      return DDS_RETCODE_BAD_PARAMETER;
    *selection = DYNAMIC_UNION_MEMBER_CASE;
    *member_index = type->xt._u.union_type.members.length - 1;
    return DDS_RETCODE_OK;
  }
  else
  {
    for (uint32_t n = 0; n < type->xt._u.union_type.members.length; n++)
    {
      if (type->xt._u.union_type.members.seq[n].id == member_id)
      {
        *selection = DYNAMIC_UNION_MEMBER_CASE;
        *member_index = n;
        return DDS_RETCODE_OK;
      }
    }
    if (member_id == 0)
    {
      *selection = DYNAMIC_UNION_MEMBER_DISCRIMINATOR;
      return DDS_RETCODE_OK;
    }
    return DDS_RETCODE_BAD_PARAMETER;
  }
}

static dds_return_t set_struct_member_flag (struct ddsi_type *type, uint32_t member_id, bool set, uint16_t flag)
{
  assert (type->state == DDSI_TYPE_CONSTRUCTING);
  assert (type->xt._d == DDS_XTypes_TK_STRUCTURE);
  dds_return_t ret;
  uint32_t member_index = 0;
  if ((ret = find_struct_member (type, member_id, &member_index)) == DDS_RETCODE_OK)
  {
    if (set)
      type->xt._u.structure.members.seq[member_index].flags |= flag;
    else
      type->xt._u.structure.members.seq[member_index].flags &= (uint16_t) ~flag;
  }
  return ret;
}

static dds_return_t set_union_member_flag (struct ddsi_type *type, uint32_t member_id, bool set, uint16_t flag, bool allow_case, bool allow_disc)
{
  assert (type->state == DDSI_TYPE_CONSTRUCTING);
  assert (type->xt._d == DDS_XTypes_TK_UNION);
  dds_return_t ret;
  enum dynamic_union_member_selection selection;
  uint32_t member_index;
  if ((ret = find_union_member (type, member_id, &selection, &member_index)) == DDS_RETCODE_OK)
  {
    if ((selection == DYNAMIC_UNION_MEMBER_CASE && !allow_case) ||
        (selection == DYNAMIC_UNION_MEMBER_DISCRIMINATOR && !allow_disc))
      return DDS_RETCODE_BAD_PARAMETER;
    DDS_XTypes_MemberFlag * const flags = (selection == DYNAMIC_UNION_MEMBER_DISCRIMINATOR) ? &type->xt._u.union_type.disc_flags : &type->xt._u.union_type.members.seq[member_index].flags;
    if (set)
      *flags |= flag;
    else
      *flags &= (uint16_t) ~flag;
  }
  return ret;
}

dds_return_t ddsi_dynamic_type_member_set_key (struct ddsi_type *type, uint32_t member_id, bool is_key)
{
  return set_struct_member_flag (type, member_id, is_key, DDS_XTypes_IS_KEY);
}

dds_return_t ddsi_dynamic_type_member_set_optional (struct ddsi_type *type, uint32_t member_id, bool is_optional)
{
  return set_struct_member_flag (type, member_id, is_optional, DDS_XTypes_IS_OPTIONAL);
}

dds_return_t ddsi_dynamic_struct_member_set_external (struct ddsi_type *type, uint32_t member_id, bool is_external)
{
  return set_struct_member_flag (type, member_id, is_external, DDS_XTypes_IS_EXTERNAL);
}

dds_return_t ddsi_dynamic_union_member_set_external (struct ddsi_type *type, uint32_t member_id, bool is_external)
{
  return set_union_member_flag (type, member_id, is_external, DDS_XTypes_IS_EXTERNAL, true, false);
}

dds_return_t ddsi_dynamic_union_member_set_key (struct ddsi_type *type, uint32_t member_id, bool is_key)
{
  return set_union_member_flag (type, member_id, is_key, DDS_XTypes_IS_KEY, false, true);
}

dds_return_t ddsi_dynamic_type_member_set_must_understand (struct ddsi_type *type, uint32_t member_id, bool is_must_understand)
{
  return set_struct_member_flag (type, member_id, is_must_understand, DDS_XTypes_IS_MUST_UNDERSTAND);
}

/* Without a name or with the empty string, the member id is the hash of
   the member name (XTypes 1.3 7.3.1.2.1.1) */
static uint32_t dynamic_type_member_hashid_for (const char *hash_member_name, const char *member_name)
{
  return ddsi_dynamic_type_member_hashid ((hash_member_name && *hash_member_name) ? hash_member_name : member_name);
}

/* Records the @hashid annotation in the complete type object, as idlc does:
   with the name it was given, the empty string if none */
static void dynamic_type_member_set_hashid_annotation (struct xt_member_detail *detail, const char *hash_member_name)
{
  if (detail->annotations.ann_builtin == NULL)
    detail->annotations.ann_builtin = ddsrt_calloc (1, sizeof (*detail->annotations.ann_builtin));
  ddsrt_free (detail->annotations.ann_builtin->hash_id);
  detail->annotations.ann_builtin->hash_id = ddsrt_strdup (hash_member_name ? hash_member_name : "");
}

dds_return_t ddsi_dynamic_type_member_set_hashid (struct ddsi_type *type, uint32_t member_id, const char *hash_member_name)
{
  assert (type->state == DDSI_TYPE_CONSTRUCTING);
  assert (type->xt._d == DDS_XTypes_TK_STRUCTURE || type->xt._d == DDS_XTypes_TK_UNION);
  dds_return_t ret;
  uint32_t member_index;
  if (type->xt._d == DDS_XTypes_TK_STRUCTURE)
  {
    if (!(type->xt._u.structure.flags & DDS_XTypes_IS_AUTOID_HASH))
      return DDS_RETCODE_PRECONDITION_NOT_MET;
    if ((ret = find_struct_member (type, member_id, &member_index)) == DDS_RETCODE_OK)
    {
      struct xt_struct_member_seq *members = &type->xt._u.structure.members;
      const uint32_t id = dynamic_type_member_hashid_for (hash_member_name, members->seq[member_index].detail.name);
      /* the member may already have this id, with automatic hashed ids */
      for (uint32_t n = 0; n < members->length; n++)
        if (n != member_index && members->seq[n].id == id)
          return DDS_RETCODE_BAD_PARAMETER;
      members->seq[member_index].id = id;
      dynamic_type_member_set_hashid_annotation (&members->seq[member_index].detail, hash_member_name);
    }
  }
  else
  {
    if (!(type->xt._u.union_type.flags & DDS_XTypes_IS_AUTOID_HASH))
      return DDS_RETCODE_PRECONDITION_NOT_MET;
    enum dynamic_union_member_selection selection;
    if ((ret = find_union_member (type, member_id, &selection, &member_index)) == DDS_RETCODE_OK)
    {
      if (selection != DYNAMIC_UNION_MEMBER_CASE)
        return DDS_RETCODE_BAD_PARAMETER;
      struct xt_union_member_seq *members = &type->xt._u.union_type.members;
      const uint32_t id = dynamic_type_member_hashid_for (hash_member_name, members->seq[member_index].detail.name);
      if ((type->xt._u.union_type.flags & DDS_XTypes_IS_MUTABLE) && id == 0)
        return DDS_RETCODE_BAD_PARAMETER;
      for (uint32_t n = 0; n < members->length; n++)
        if (n != member_index && members->seq[n].id == id)
          return DDS_RETCODE_BAD_PARAMETER;
      members->seq[member_index].id = id;
      dynamic_type_member_set_hashid_annotation (&members->seq[member_index].detail, hash_member_name);
    }
  }
  return ret;
}

/* Sets the try-construct bits in FLAGS of a value of type T. TRIM is refused
   where it has no meaning (see ddsi_xt_tc_valid_for). Rejecting it here
   rather than at registration makes the error point at the call that caused
   it. */
static dds_return_t set_try_construct (uint16_t * const flags, const struct ddsi_type *t, enum ddsi_xt_tc_role role, enum dds_dynamic_type_try_construct try_construct)
{
  const uint16_t tc_mask = (uint16_t)(DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_TRY_CONSTRUCT2);
  uint16_t tc_set;
  switch (try_construct)
  {
    case DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_DISCARD:
      tc_set = DDS_XTypes_TRY_CONSTRUCT_DISCARD;
      break;
    case DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_USE_DEFAULT:
      tc_set = DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT;
      break;
    case DDS_DYNAMIC_MEMBER_TRY_CONSTRUCT_TRIM:
      tc_set = DDS_XTypes_TRY_CONSTRUCT_TRIM;
      break;
    default:
      return DDS_RETCODE_BAD_PARAMETER;
  }
  if (!ddsi_xt_tc_valid_for (t ? &t->xt : NULL, tc_set, role))
    return DDS_RETCODE_BAD_PARAMETER;
  *flags = (uint16_t) ((*flags & ~tc_mask) | tc_set);
  return DDS_RETCODE_OK;
}

dds_return_t ddsi_dynamic_type_member_set_try_construct (struct ddsi_type *type, uint32_t member_id, enum dds_dynamic_type_try_construct try_construct)
{
  assert (type->state == DDSI_TYPE_CONSTRUCTING);
  assert (type->xt._d == DDS_XTypes_TK_STRUCTURE || type->xt._d == DDS_XTypes_TK_UNION);
  dds_return_t ret;
  uint32_t member_index;
  if (type->xt._d == DDS_XTypes_TK_STRUCTURE)
  {
    if ((ret = find_struct_member (type, member_id, &member_index)) != DDS_RETCODE_OK)
      return ret;
    struct xt_struct_member * const m = &type->xt._u.structure.members.seq[member_index];
    return set_try_construct (&m->flags, m->type, DDSI_XT_TC_MEMBER, try_construct);
  }
  else
  {
    enum dynamic_union_member_selection selection;
    if ((ret = find_union_member (type, member_id, &selection, &member_index)) != DDS_RETCODE_OK)
      return ret;
    if (selection == DYNAMIC_UNION_MEMBER_DISCRIMINATOR)
      return set_try_construct (&type->xt._u.union_type.disc_flags, type->xt._u.union_type.disc_type, DDSI_XT_TC_DISCRIMINATOR, try_construct);
    struct xt_union_member * const m = &type->xt._u.union_type.members.seq[member_index];
    return set_try_construct (&m->flags, m->type, DDSI_XT_TC_MEMBER, try_construct);
  }
}

dds_return_t ddsi_dynamic_type_set_try_construct (struct ddsi_type *type, enum dds_dynamic_type_try_construct try_construct)
{
  assert (type->state == DDSI_TYPE_CONSTRUCTING);
  assert (type->xt._d == DDS_XTypes_TK_SEQUENCE || type->xt._d == DDS_XTypes_TK_ARRAY);
  struct xt_collection_common * const c = (type->xt._d == DDS_XTypes_TK_SEQUENCE) ? &type->xt._u.seq.c : &type->xt._u.array.c;
  return set_try_construct (&c->element_flags, c->element_type, DDSI_XT_TC_ELEMENT, try_construct);
}

/* A previously installed graph can still be awaiting validation. Registration
   publishes TypeInformation only after both representations have resolved. */
static dds_return_t dynamic_type_require_resolved_locked (struct ddsi_domaingv *gv, struct ddsi_type *type,
    struct ddsi_type_match_updates *matches)
{
  if (type->state == DDSI_TYPE_PARTIAL_RESOLVED)
  {
    dds_return_t ret = ddsi_type_retry_validation_locked (gv, type, &matches->endpoints, &matches->count);
    if (ret != DDS_RETCODE_OK)
      return ret;
  }
  return type->state == DDSI_TYPE_RESOLVED ? DDS_RETCODE_OK : DDS_RETCODE_PRECONDITION_NOT_MET;
}

dds_return_t ddsi_dynamic_type_register (struct ddsi_type **type_c, struct ddsi_type **type_m, ddsi_typeinfo_t **type_info)
{
  dds_return_t ret;
  struct ddsi_domaingv *gv = (*type_c)->gv;
  struct ddsi_type_match_updates matches = { 0 };
  struct ddsi_thread_state *thrst = ddsi_lookup_thread_state ();
  ddsi_thread_state_awake (thrst, gv);
  ddsrt_mutex_lock (&gv->typelib_lock);
  /* Both completion and minimal TypeObject generation can resolve existing
     proxy types, including a different parent that shares a dependency. */
  assert (gv->typelib_match_updates == NULL);
  gv->typelib_match_updates = &matches;
  if ((ret = dynamic_type_complete_locked (type_c)) != DDS_RETCODE_OK ||
      (ret = dynamic_type_require_resolved_locked (gv, *type_c, &matches)) != DDS_RETCODE_OK)
    goto err;
  ddsi_typeinfo_t *result = ddsrt_malloc (sizeof (*result));
  if (result == NULL)
  {
    ret = DDS_RETCODE_OUT_OF_RESOURCES;
    goto err;
  }
  struct ddsi_type *minimal;
  if ((ret = ddsi_type_get_typeinfo_locked (gv, *type_c, result, &minimal)) != DDS_RETCODE_OK)
  {
    ddsrt_free (result);
    goto err;
  }

  /* The handle already owns its complete reference. Transfer the generated
     minimal reference only once the entire registration has succeeded. */
  ddsi_type_unref_locked (gv, *type_c);
  if ((ret = dynamic_type_require_resolved_locked (gv, minimal, &matches)) == DDS_RETCODE_OK)
  {
    ddsi_type_unref_locked (gv, *type_m);
    *type_m = minimal;
    *type_info = result;
  }
  else
  {
    ddsi_type_unref_locked (gv, minimal);
    ddsi_typeinfo_free (result);
  }

err:
  gv->typelib_match_updates = NULL;
  ddsrt_mutex_unlock (&gv->typelib_lock);
  ddsi_type_rematch_endpoints (gv, &matches);
  ddsi_thread_state_asleep (thrst);
  return ret;
}

struct ddsi_type *ddsi_dynamic_type_dup (const struct ddsi_type *src)
{
  struct ddsi_domaingv * const gv = src->gv;
  /* the copy references the dependencies of SRC, which releasing a handle
     to another type can free once unreachable */
  ddsrt_mutex_lock (&gv->typelib_lock);
  /* Registering a type through another handle can have replaced the one
     this handle holds by the type in the library. A registered type is
     resolved, but an aborted one is invalid, and one that registering a
     recursive group of types left half-way has another state still: there
     is nothing to copy then. */
  src = dynamic_type_depth_follow (src);
  if (src->state != DDSI_TYPE_CONSTRUCTING && src->state != DDSI_TYPE_RESOLVED)
  {
    ddsrt_mutex_unlock (&gv->typelib_lock);
    return NULL;
  }
  struct ddsi_type *dst = ddsrt_calloc (1, sizeof (*dst));
  dynamic_type_init (src->gv, dst, src->xt._d, src->xt.kind);
  ddsi_xt_copy (src->gv, &dst->xt, &src->xt);
  if (src->state == DDSI_TYPE_RESOLVED)
  {
    /* A copy of a registered type is under construction, and so it has no
       type identifier until it is registered */
    ddsi_typeid_fini (&dst->xt.id);
    dst->xt.id.x._d = DDS_XTypes_TK_NONE;
  }
  ddsrt_mutex_unlock (&gv->typelib_lock);
  /* the allowed data representations are not in the type object */
  dst->data_representation = src->data_representation;
  return dst;
}
