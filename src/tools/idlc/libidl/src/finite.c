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
#include <stdlib.h>
#include <string.h>

#include "idl/heap.h"
#include "idl/tree.h"
#include "finite.h"

/* A type that refers to itself through members that are external but not
   optional, which XTypes allows (7.2.2.4.9), has values that contain
   themselves without end unless a member or case breaks the chain. A
   non-optional external member must always be present (7.3.1.2.1.4), so
   only an optional member, a sequence, which can be empty, or a union case
   that need not be selected do so.

   Cyclone DDS refuses a type that has no finite value at all, and drops
   the samples that need the default value of a type of which the default
   value is infinite: an appendable struct missing its tail, a member
   missing from mutable data, or a value replaced by its default as
   @try_construct(USE_DEFAULT) asks. Both follow from the least fixpoint of:

   - a struct is finite if its base and all its non-optional members are;
   - a union is finite if some discriminator value selects no case or a
     finite case;
   - a member or case is finite if its type is, arrays included, and a
     sequence, string and every other type is finite.

   The default value is that of the members, and for a union that of the
   case that the default discriminator value selects: 0, FALSE or the
   default literal of an enum. */

struct finite_type {
  const void *node;
  bool finite;
  bool default_finite;
};

struct finite_state {
  idl_pstate_t *pstate;
  struct finite_type *types;
  size_t count, size;
};

static int finite_type_cmp(const void *va, const void *vb)
{
  const struct finite_type *a = va, *b = vb;
  return ((uintptr_t)a->node > (uintptr_t)b->node) - ((uintptr_t)a->node < (uintptr_t)b->node);
}

static idl_retcode_t finite_collect(struct finite_state *st, const idl_definition_t *definitions)
{
  const idl_node_t *node;
  IDL_FOREACH(node, definitions) {
    if (idl_is_module(node)) {
      idl_retcode_t ret;
      if ((ret = finite_collect(st, ((const idl_module_t *)node)->definitions)) != IDL_RETCODE_OK)
        return ret;
    } else if (idl_is_struct(node) || idl_is_union(node)) {
      if (st->count == st->size) {
        const size_t size = st->size ? 2 * st->size : 32;
        struct finite_type *types = idl_realloc(st->types, size * sizeof(*types));
        if (types == NULL)
          return IDL_RETCODE_NO_MEMORY;
        st->types = types;
        st->size = size;
      }
      st->types[st->count++] = (struct finite_type){ .node = node, .finite = false, .default_finite = false };
    }
  }
  return IDL_RETCODE_OK;
}

static struct finite_type *finite_lookup(const struct finite_state *st, const void *node)
{
  const struct finite_type key = { .node = node };
  return bsearch(&key, st->types, st->count, sizeof(*st->types), finite_type_cmp);
}

/* The struct or union that TYPE_SPEC stands for, through typedefs, arrays
   and forward declarations, or NULL if it is another type */
static const void *finite_aggregate(const void *type_spec)
{
  if (type_spec == NULL)
    return NULL;
  type_spec = idl_strip(type_spec, IDL_STRIP_ALIASES | IDL_STRIP_ALIASES_ARRAY | IDL_STRIP_FORWARD);
  if (type_spec != NULL && (idl_is_struct(type_spec) || idl_is_union(type_spec)))
    return type_spec;
  return NULL;
}

/* Whether a value of TYPE_SPEC, or its default value if DEFAULT_VALUE, is
   finite as far as known */
static bool finite_type_spec(const struct finite_state *st, const void *type_spec, bool default_value)
{
  const void *aggregate = finite_aggregate(type_spec);
  const struct finite_type *t;
  if (aggregate == NULL || (t = finite_lookup(st, aggregate)) == NULL)
    return true;
  return default_value ? t->default_finite : t->finite;
}

/* The first member of the struct NODE that is not optional and that has no
   finite value, or no finite default value if DEFAULT_VALUE, or NULL if
   all are finite; the base type is checked first and gives NODE itself */
static const void *finite_struct_culprit(const struct finite_state *st, const idl_struct_t *node, bool default_value)
{
  const idl_member_t *member;
  if (node->inherit_spec && !finite_type_spec(st, node->inherit_spec->base, default_value))
    return node;
  IDL_FOREACH(member, node->members) {
    if (!member->optional.value && !finite_type_spec(st, member->type_spec, default_value))
      return member;
  }
  return NULL;
}

/* The case that the default discriminator value of the union NODE selects,
   or NULL if it selects none */
static const idl_case_t *default_case(const idl_union_t *node)
{
  const void *switch_type = idl_strip(node->switch_type_spec->type_spec, IDL_STRIP_ALIASES | IDL_STRIP_FORWARD);
  int64_t value = 0;
  const idl_case_t *_case, *explicit_default = NULL;
  if (idl_is_enum(switch_type))
    value = ((const idl_enum_t *)switch_type)->default_enumerator->value.value;
  IDL_FOREACH(_case, node->cases) {
    const idl_case_label_t *label;
    IDL_FOREACH(label, _case->labels) {
      if (idl_is_default_case_label(label)) {
        if (!idl_is_implicit_default_case_label(label))
          explicit_default = _case;
      } else if (idl_case_label_intvalue(label) == value) {
        return _case;
      }
    }
  }
  return explicit_default;
}

static bool finite_union(const struct finite_state *st, const idl_union_t *node)
{
  const idl_case_t *_case;
  bool explicit_default = false;
  IDL_FOREACH(_case, node->cases) {
    if (finite_type_spec(st, _case->type_spec, false))
      return true;
    if (idl_is_default_case(_case) && !idl_is_implicit_default_case(_case))
      explicit_default = true;
  }
  /* some value has no label and no case */
  return node->unused_labels > 0 && !explicit_default;
}

static bool finite_union_default(const struct finite_state *st, const idl_union_t *node)
{
  const idl_case_t *_case = default_case(node);
  return _case == NULL || finite_type_spec(st, _case->type_spec, true);
}

static bool finite_node(const struct finite_state *st, const void *node, bool default_value)
{
  if (idl_is_struct(node))
    return finite_struct_culprit(st, node, default_value) == NULL;
  assert(idl_is_union(node));
  return default_value ? finite_union_default(st, node) : finite_union(st, node);
}

/* Iterates until nothing changes, which ends as every pass that changes
   something makes one more type finite */
static void finite_fixpoint(struct finite_state *st, bool default_value)
{
  bool changed;
  do {
    changed = false;
    for (size_t i = 0; i < st->count; i++) {
      bool *finite = default_value ? &st->types[i].default_finite : &st->types[i].finite;
      if (!*finite && finite_node(st, st->types[i].node, default_value)) {
        *finite = true;
        changed = true;
      }
    }
  } while (changed);
}

/* Generators emit code only for the types in the file given to idlc, not
   for those in the files it includes, and so a warning is only of use for
   the former */
static bool in_main_source(const idl_pstate_t *pstate, const void *node)
{
  const idl_source_t *source = idl_location(node)->first.source;
  if (pstate->sources == NULL || source == NULL)
    return true;
  return strcmp(source->path->name, pstate->sources->path->name) == 0;
}

static const char *finite_type_name(const void *type_spec)
{
  const void *aggregate = finite_aggregate(type_spec);
  return idl_identifier(aggregate ? aggregate : type_spec);
}

static void finite_warn(const struct finite_state *st, const struct finite_type *t)
{
  idl_pstate_t *pstate = st->pstate;
  const void *node = t->node;
  if (!t->finite) {
    if (idl_is_struct(node)) {
      const void *culprit = finite_struct_culprit(st, node, false);
      if (culprit == node) {
        idl_warning(pstate, IDL_WARN_INFINITE_TYPE, idl_location(node),
          "'%s' has no finite value and cannot be used: its base type '%s' has none",
          idl_identifier(node), finite_type_name(((const idl_struct_t *)node)->inherit_spec->base));
      } else {
        const idl_member_t *member = culprit;
        const bool self = (finite_aggregate(member->type_spec) == node);
        idl_warning(pstate, IDL_WARN_INFINITE_TYPE, idl_location(member),
          "'%s' has no finite value and cannot be used: member '%s' needs a value of '%s', which has none%s",
          idl_identifier(node), idl_identifier(member->declarators), finite_type_name(member->type_spec),
          self ? "; an @optional member or a sequence ends the recursion" : "");
      }
    } else {
      idl_warning(pstate, IDL_WARN_INFINITE_TYPE, idl_location(node),
        "'%s' has no finite value and cannot be used: every discriminator value selects a case that "
        "needs a value of a type that has none",
        idl_identifier(node));
    }
  } else if (!t->default_finite) {
    if (idl_is_struct(node)) {
      const void *culprit = finite_struct_culprit(st, node, true);
      if (culprit == node) {
        idl_warning(pstate, IDL_WARN_INFINITE_DEFAULT, idl_location(node),
          "the default value of '%s' is infinite, as that of its base type '%s' is, "
          "so samples that need it are dropped",
          idl_identifier(node), finite_type_name(((const idl_struct_t *)node)->inherit_spec->base));
      } else {
        const idl_member_t *member = culprit;
        idl_warning(pstate, IDL_WARN_INFINITE_DEFAULT, idl_location(member),
          "the default value of '%s' is infinite, as member '%s' needs the default value of '%s', "
          "which is infinite, so samples that need it are dropped",
          idl_identifier(node), idl_identifier(member->declarators), finite_type_name(member->type_spec));
      }
    } else {
      const idl_case_t *_case = default_case(node);
      assert(_case != NULL);
      idl_warning(pstate, IDL_WARN_INFINITE_DEFAULT, idl_location(_case),
        "the default value of '%s' is infinite, as the default discriminator value selects case '%s', "
        "which needs the default value of '%s', so samples that need it are dropped",
        idl_identifier(node), idl_identifier(_case->declarator), finite_type_name(_case->type_spec));
    }
  }
}

idl_retcode_t idl_warn_infinite_types(idl_pstate_t *pstate)
{
  struct finite_state st = { .pstate = pstate, .types = NULL, .count = 0, .size = 0 };
  idl_retcode_t ret;
  if ((ret = finite_collect(&st, pstate->root)) == IDL_RETCODE_OK && st.count > 0) {
    qsort(st.types, st.count, sizeof(*st.types), finite_type_cmp);
    finite_fixpoint(&st, false);
    finite_fixpoint(&st, true);
    for (size_t i = 0; i < st.count; i++) {
      if (in_main_source(pstate, st.types[i].node))
        finite_warn(&st, &st.types[i]);
    }
  }
  idl_free(st.types);
  return ret;
}
