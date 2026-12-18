// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <assert.h>
#include <stdint.h>
#include <string.h>

#include "idl/heap.h"
#include "idl/tree.h"
#include "dds/ddsc/dds_opcodes.h"
#include "nesting.h"

/* Cyclone DDS refuses types that nest deeper than DDS_MAX_TYPE_NESTING_DEPTH,
   and so does idlc, so that it never generates a type that cannot be used.

   The depth is that of the graph of types in the type objects that idlc
   generates: a struct contains its base type and the types of its members, a
   union its discriminator and the types of its cases, a sequence its element
   type and an alias (a typedef declarator) the type it names. A declarator
   with array sizes is an anonymous array type, with all dimensions in one.
   Forward declarations stand for the definition. Other types have no
   dependencies. All types of a recursive type count as nested in each other,
   once, which Tarjan's algorithm for strongly connected components gives. */

/* A type in the graph: a struct, union, sequence or alias is the node itself
   with tag 0, the array of a declarator with array sizes is the declarator
   with tag 1 */
struct nesting_key {
  const void *node;
  int tag;
};

struct nesting_node {
  struct nesting_key key;
  uint32_t index, lowlink;
  uint32_t depth; /* through types outside its component, until done */
  bool on_stack;
};

struct nesting_state {
  idl_pstate_t *pstate;
  /* open addressing on the node pointer, capacity a power of 2 */
  struct nesting_node **table;
  size_t size, count;
  struct nesting_node **stack;
  size_t n_stack, max_stack;
  /* the path of the search */
  struct nesting_key path[DDS_MAX_TYPE_NESTING_DEPTH + 2];
  uint32_t index;
};

static size_t nesting_hash(const struct nesting_key *key, size_t size)
{
  uint64_t x = (uint64_t)(uintptr_t)key->node ^ (uint64_t)key->tag;
  x *= UINT64_C(0x9e3779b97f4a7c15);
  return (size_t)(x >> 32) & (size - 1);
}

static struct nesting_node *nesting_lookup(const struct nesting_state *st, const struct nesting_key *key)
{
  if (st->size == 0)
    return NULL;
  for (size_t i = nesting_hash(key, st->size); st->table[i] != NULL; i = (i + 1) & (st->size - 1))
    if (st->table[i]->key.node == key->node && st->table[i]->key.tag == key->tag)
      return st->table[i];
  return NULL;
}

static idl_retcode_t nesting_add(struct nesting_state *st, struct nesting_node *node)
{
  if (2 * (st->count + 1) > st->size) {
    const size_t size = st->size ? 2 * st->size : 64;
    struct nesting_node **table = idl_calloc(size, sizeof(*table));
    if (table == NULL)
      return IDL_RETCODE_NO_MEMORY;
    for (size_t i = 0; i < st->size; i++) {
      if (st->table[i] == NULL)
        continue;
      size_t j = nesting_hash(&st->table[i]->key, size);
      while (table[j] != NULL)
        j = (j + 1) & (size - 1);
      table[j] = st->table[i];
    }
    idl_free(st->table);
    st->table = table;
    st->size = size;
  }
  size_t i = nesting_hash(&node->key, st->size);
  while (st->table[i] != NULL)
    i = (i + 1) & (st->size - 1);
  st->table[i] = node;
  st->count++;
  return IDL_RETCODE_OK;
}

/* The type in the graph for TYPE_SPEC, or for one without dependencies, a
   key with a null pointer */
static struct nesting_key nesting_type(const void *type_spec)
{
  while (type_spec != NULL && idl_is_forward(type_spec))
    type_spec = ((const idl_forward_t *)type_spec)->type_spec;
  if (type_spec != NULL && (idl_is_struct(type_spec) || idl_is_union(type_spec) || idl_is_sequence(type_spec) || idl_is_alias(type_spec)))
    return (struct nesting_key){ .node = type_spec, .tag = 0 };
  return (struct nesting_key){ .node = NULL, .tag = 0 };
}

/* The type in the graph for a member, case or alias declarator */
static struct nesting_key nesting_declarator_type(const idl_declarator_t *declarator)
{
  if (idl_is_array(declarator))
    return (struct nesting_key){ .node = declarator, .tag = 1 };
  return nesting_type(idl_type_spec(declarator));
}

struct nesting_deps {
  struct nesting_key *keys;
  size_t count, size;
};

static idl_retcode_t nesting_deps_add(struct nesting_deps *deps, struct nesting_key key)
{
  if (deps->count == deps->size) {
    const size_t size = deps->size ? 2 * deps->size : 8;
    struct nesting_key *keys = idl_realloc(deps->keys, size * sizeof(*keys));
    if (keys == NULL)
      return IDL_RETCODE_NO_MEMORY;
    deps->keys = keys;
    deps->size = size;
  }
  deps->keys[deps->count++] = key;
  return IDL_RETCODE_OK;
}

static idl_retcode_t nesting_get_deps(const struct nesting_key *key, struct nesting_deps *deps)
{
  idl_retcode_t ret = IDL_RETCODE_OK;
  const void *node = key->node;
  if (key->tag == 1) {
    /* the array of a declarator, the element type is that of the declaration */
    ret = nesting_deps_add(deps, nesting_type(idl_type_spec(node)));
  } else if (idl_is_struct(node)) {
    const idl_struct_t *s = node;
    const idl_member_t *member;
    const idl_declarator_t *declarator;
    if (s->inherit_spec)
      ret = nesting_deps_add(deps, nesting_type(s->inherit_spec->base));
    IDL_FOREACH(member, s->members) {
      IDL_FOREACH(declarator, member->declarators) {
        if (ret == IDL_RETCODE_OK)
          ret = nesting_deps_add(deps, nesting_declarator_type(declarator));
      }
    }
  } else if (idl_is_union(node)) {
    const idl_union_t *u = node;
    const idl_case_t *c;
    ret = nesting_deps_add(deps, nesting_type(u->switch_type_spec->type_spec));
    IDL_FOREACH(c, u->cases) {
      if (ret == IDL_RETCODE_OK)
        ret = nesting_deps_add(deps, nesting_declarator_type(c->declarator));
    }
  } else if (idl_is_sequence(node)) {
    ret = nesting_deps_add(deps, nesting_type(((const idl_sequence_t *)node)->type_spec));
  } else {
    assert(idl_is_alias(node));
    ret = nesting_deps_add(deps, nesting_declarator_type(node));
  }
  return ret;
}

static void nesting_report(const struct nesting_state *st, const struct nesting_key *key)
{
  const void *node = key->node;
  if (key->tag == 0 && (idl_is_struct(node) || idl_is_union(node) || idl_is_alias(node)))
    idl_error(st->pstate, idl_location(node),
      "Type '%s' nests deeper than %d types, directly or indirectly", idl_identifier(node), DDS_MAX_TYPE_NESTING_DEPTH);
  else
    idl_error(st->pstate, idl_location(node),
      "Type nests deeper than %d types, directly or indirectly", DDS_MAX_TYPE_NESTING_DEPTH);
}

static idl_retcode_t nesting_visit(struct nesting_state *st, const struct nesting_key *key, uint32_t level)
{
  idl_retcode_t ret;
  st->path[level] = *key;
  if (level > DDS_MAX_TYPE_NESTING_DEPTH) {
    /* the types on the path of the search are a chain of nested types, all
       different, so the type at its start nests too deep */
    nesting_report(st, &st->path[level - DDS_MAX_TYPE_NESTING_DEPTH - 1]);
    return IDL_RETCODE_SEMANTIC_ERROR;
  }

  struct nesting_node *node;
  if ((node = idl_malloc(sizeof(*node))) == NULL)
    return IDL_RETCODE_NO_MEMORY;
  *node = (struct nesting_node){ .key = *key, .index = st->index, .lowlink = st->index, .depth = 0, .on_stack = true };
  st->index++;
  if ((ret = nesting_add(st, node)) != IDL_RETCODE_OK) {
    idl_free(node);
    return ret;
  }
  if (st->n_stack == st->max_stack) {
    const size_t max_stack = st->max_stack ? 2 * st->max_stack : 16;
    struct nesting_node **stack = idl_realloc(st->stack, max_stack * sizeof(*stack));
    if (stack == NULL)
      return IDL_RETCODE_NO_MEMORY;
    st->stack = stack;
    st->max_stack = max_stack;
  }
  st->stack[st->n_stack++] = node;

  struct nesting_deps deps = { NULL, 0, 0 };
  if ((ret = nesting_get_deps(key, &deps)) != IDL_RETCODE_OK)
    goto err;
  for (size_t i = 0; i < deps.count; i++) {
    if (deps.keys[i].node == NULL) {
      /* a type without dependencies */
      if (node->depth == 0)
        node->depth = 1;
      continue;
    }
    struct nesting_node *dep = nesting_lookup(st, &deps.keys[i]);
    if (dep == NULL) {
      if ((ret = nesting_visit(st, &deps.keys[i], level + 1)) != IDL_RETCODE_OK)
        goto err;
      dep = nesting_lookup(st, &deps.keys[i]);
      if (dep->lowlink < node->lowlink)
        node->lowlink = dep->lowlink;
    } else if (dep->on_stack && dep->index < node->lowlink) {
      node->lowlink = dep->index;
    }
    /* one still on the stack is in the same component */
    if (!dep->on_stack && dep->depth >= node->depth)
      node->depth = dep->depth + 1;
  }

  if (node->lowlink == node->index) {
    size_t first = st->n_stack;
    uint32_t depth = 0;
    do {
      first--;
      if (st->stack[first]->depth > depth)
        depth = st->stack[first]->depth;
    } while (st->stack[first] != node);
    depth += (uint32_t)(st->n_stack - first - 1);
    for (size_t i = first; i < st->n_stack; i++) {
      st->stack[i]->depth = depth;
      st->stack[i]->on_stack = false;
    }
    st->n_stack = first;
    if (depth > DDS_MAX_TYPE_NESTING_DEPTH) {
      nesting_report(st, key);
      ret = IDL_RETCODE_SEMANTIC_ERROR;
    }
  }
err:
  idl_free(deps.keys);
  return ret;
}

static idl_retcode_t nesting_check(struct nesting_state *st, const void *type_spec)
{
  const struct nesting_key key = nesting_type(type_spec);
  if (key.node == NULL || nesting_lookup(st, &key) != NULL)
    return IDL_RETCODE_OK;
  return nesting_visit(st, &key, 0);
}

static idl_retcode_t nesting_check_definitions(struct nesting_state *st, const void *list)
{
  idl_retcode_t ret = IDL_RETCODE_OK;
  for (const void *node = list; node && ret == IDL_RETCODE_OK; node = idl_next(node)) {
    if (idl_is_module(node)) {
      ret = nesting_check_definitions(st, ((const idl_module_t *)node)->definitions);
    } else if (idl_is_typedef(node)) {
      const idl_declarator_t *declarator;
      IDL_FOREACH(declarator, ((const idl_typedef_t *)node)->declarators) {
        if (ret == IDL_RETCODE_OK)
          ret = nesting_check(st, declarator);
      }
    } else if (idl_is_struct(node) || idl_is_union(node)) {
      ret = nesting_check(st, node);
    }
  }
  return ret;
}

idl_retcode_t idl_validate_nesting_depth(idl_pstate_t *pstate)
{
  struct nesting_state *st;
  if ((st = idl_calloc(1, sizeof(*st))) == NULL)
    return IDL_RETCODE_NO_MEMORY;
  st->pstate = pstate;
  const idl_retcode_t ret = nesting_check_definitions(st, pstate->root);
  for (size_t i = 0; i < st->size; i++)
    idl_free(st->table[i]);
  idl_free(st->table);
  idl_free(st->stack);
  idl_free(st);
  return ret;
}
