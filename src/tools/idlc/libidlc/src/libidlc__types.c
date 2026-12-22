// Copyright(c) 2021 to 2022 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <assert.h>
#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

#include "idl/print.h"
#include "idl/stream.h"
#include "idl/string.h"
#include "idl/processor.h"

#include "libidlc__descriptor.h"
#include "libidlc__generator.h"
#include "libidlc__types.h"

static const char *
get_type_prefix(const idl_type_spec_t *type_spec)
{
  /* Prefixing a struct or union type with 'struct' is only required in case
     it refers to a forward declared type, but in a direct recursive types, the
     type is used for the member instead of the forward declarator. So therefore,
     a struct or union type is also prefixed. */
  if (idl_is_forward(type_spec) || idl_is_struct(type_spec) || idl_is_union(type_spec))
    return "struct ";
  return "";
}

static idl_retcode_t
emit_implicit_sequence(
  const idl_pstate_t *pstate,
  bool revisit,
  const idl_path_t *path,
  const void *node,
  void *user_data)
{
  struct generator *gen = user_data;
  char *name, *type, *macro, dims[32] = "";
  const char *fmt, *star = "", *lpar = "", *rpar = "";
  const idl_type_spec_t *type_spec = idl_type_spec(node);

  (void)pstate;
  (void)path;
  if (revisit) {
    assert(idl_is_sequence(node));
  } else if (idl_is_sequence(node)) {
    if (idl_is_sequence(type_spec))
      return IDL_VISIT_REVISIT | IDL_VISIT_TYPE_SPEC;
  } else {
    assert(idl_is_member(node) || idl_is_case(node));
    if (!idl_is_sequence(type_spec))
      return IDL_VISIT_DONT_RECURSE;
    return IDL_VISIT_TYPE_SPEC;
  }

  /* strings are special */
  if (idl_is_xstring(type_spec) && idl_is_bounded(type_spec)) {
    lpar = "(";
    rpar = ")";
    if (idl_is_bounded(type_spec))
      idl_snprintf(dims, sizeof(dims), "[%"PRIu32"]", idl_bound(type_spec)+1);
  } else if (idl_is_xstring(type_spec)) {
    star = "*";
  }

  const char *type_prefix = get_type_prefix(type_spec);

  // https://www.omg.org/spec/C/1.0/PDF section 1.11
  if (IDL_PRINTA(&name, print_type, node) < 0)
    return IDL_RETCODE_NO_MEMORY;
  if (IDL_PRINTA(&type, print_type, type_spec) < 0)
    return IDL_RETCODE_NO_MEMORY;
  if (IDL_PRINTA(&macro, print_type, node) < 0)
    return IDL_RETCODE_NO_MEMORY;
  for (char *ptr=macro; *ptr; ptr++)
    if (idl_islower((unsigned char)*ptr))
      *ptr = (char)idl_toupper((unsigned char)*ptr);
  fmt = "#ifndef %1$s_DEFINED\n"
        "#define %1$s_DEFINED\n"
        "typedef struct %2$s\n{\n"
        "  uint32_t _maximum;\n"
        "  uint32_t _length;\n"
        "  %3$s%4$s %5$s%6$s*_buffer%7$s%8$s;\n"
        "  bool _release;\n"
        "} %2$s;\n\n"
        "#define %2$s__alloc() \\\n"
        "((%2$s*) dds_alloc (sizeof (%2$s)));\n\n"
        "#define %2$s_allocbuf(l) \\\n";
  if (idl_fprintf(gen->header.handle, fmt, macro, name, type_prefix, type, star, lpar, rpar, dims) < 0)
    return IDL_RETCODE_NO_MEMORY;
  /* the elements of a sequence of empty structs have no storage, but the
     buffer of a non-empty sequence must not be a null pointer, so allocate a
     byte, as reading such a sequence does */
  fmt = idl_is_empty(type_spec) ? "((%1$s%2$s *) dds_alloc (1))\n"
                                : "((%1$s%2$s %3$s%4$s*%5$s%6$s) dds_alloc ((l) * sizeof (%1$s%2$s%3$s%6$s)))\n";
  if (idl_fprintf(gen->header.handle, fmt, type_prefix, type, star, lpar, rpar, dims) < 0)
    return IDL_RETCODE_NO_MEMORY;
  if (idl_fprintf(gen->header.handle, "#endif /* %1$s_DEFINED */\n\n", macro) < 0)
    return IDL_RETCODE_NO_MEMORY;

  return IDL_VISIT_DONT_RECURSE;
}

static idl_retcode_t
generate_implicit_sequences(
  const idl_pstate_t *pstate,
  bool revisit,
  const idl_path_t *path,
  const void *node,
  void *user_data)
{
  idl_retcode_t ret;
  idl_visitor_t visitor;

  (void)pstate;
  (void)revisit;
  (void)path;
  memset(&visitor, 0, sizeof(visitor));
  visitor.visit = IDL_MEMBER | IDL_CASE | IDL_SEQUENCE;
  visitor.accept[IDL_ACCEPT] = &emit_implicit_sequence;
  assert(idl_is_member(node) || idl_is_case(node) || idl_is_sequence(node));
  if ((ret = idl_visit(pstate, node, &visitor, user_data)) < 0)
    return ret;
  return IDL_RETCODE_OK;
}

/* C has no empty unions, so the union of the cases is left out if none of
   them has storage, as for inline empty structs */
static bool union_has_storage(const idl_union_t *_union)
{
  for (const idl_case_t *c = _union->cases; c; c = idl_next(c))
    if (idl_is_external(&c->node) || !idl_is_empty(c->type_spec))
      return true;
  return false;
}

/* members with multiple declarators result in multiple members */
static idl_retcode_t
emit_field(
  const idl_pstate_t *pstate,
  bool revisit,
  const idl_path_t *path,
  const void *node,
  void *user_data)
{
  struct generator *gen = user_data;
  char *type;
  const char *fmt, *indent, *name, *str_ptr = "", *ptr_open = "", *ptr_close = "";
  const void *root;
  idl_literal_t *literal;
  idl_type_spec_t *type_spec;
  bool indirect_empty_array = false;

  (void)pstate;
  (void)revisit;
  (void)path;
  root = idl_parent(node);
  /* a case is inside the union of the cases, if there is one */
  indent = (idl_is_case(root) && union_has_storage(idl_parent(root))) ? "    " : "  ";
  name = idl_identifier(node);
  type_spec = idl_type_spec(node);
  if (IDL_PRINTA(&type, print_type, type_spec) < 0)
    return IDL_RETCODE_NO_MEMORY;

  if (idl_is_xstring(type_spec) && !idl_is_bounded(type_spec))
    str_ptr = "* ";

  if (idl_is_external(root) || idl_is_optional(root)) {
    idl_type_spec_t *actual_type = idl_strip(type_spec, IDL_STRIP_ALIASES|IDL_STRIP_FORWARD);
    /* A pointer to an array needs a complete element type in C, and the
       struct or union that contains the member is not complete yet. Such a
       type cannot be used from C anyway: if the member is not optional,
       constructing a value never ends. */
    if (idl_is_array(node) && actual_type == idl_parent(root)) {
      idl_error(pstate, idl_location(node), "Array '%s' has incomplete element type '%s'", name, idl_identifier(actual_type));
      return IDL_RETCODE_SEMANTIC_ERROR;
    }
    if (idl_is_array(node) && idl_is_empty(type_spec)) {
      /* C has no arrays of an empty struct, which is an incomplete type. The
         array has no storage, but a pointer to the empty struct still refers
         to an allocated object when the member is present. */
      ptr_open = "* ";
      indirect_empty_array = true;
    } else if (idl_is_array(node) || (idl_is_xstring(actual_type) && idl_is_bounded(actual_type))) {
      /* for arrays and bounded strings, add paratheses so that it won't be an
         array of pointers but a pointer to the array, e.g. long (*member_name)[5] */
      ptr_open = "(* ";
      ptr_close = ")";
    } else if (!idl_is_xstring(actual_type)) {
      /* unbounded strings are already a pointer, don't add an extra * for external */
      ptr_open = "* ";
    }
  }

  const char *type_prefix = get_type_prefix(type_spec);

  fmt = "%s";
  if (idl_fprintf(gen->header.handle, fmt, indent) < 0)
    return IDL_RETCODE_NO_MEMORY;

  /* A pointer can represent an external or optional empty struct, also an
     array of them. An inline one has no storage, so only a comment. */
  bool empty = idl_is_empty(type_spec) && !idl_is_external(root) && !idl_is_optional(root);
  if (empty)
    if (fputs("/* ", gen->header.handle) < 0)
      return IDL_RETCODE_NO_MEMORY;

  fmt = "%s%s %s%s%s%s";
  if (idl_fprintf(gen->header.handle, fmt, type_prefix, type, str_ptr, ptr_open, name, ptr_close) < 0)
    return IDL_RETCODE_NO_MEMORY;

  /* array dims, only as a comment for a pointer to an empty struct */
  if (indirect_empty_array && fputs(" /* ", gen->header.handle) < 0)
    return IDL_RETCODE_NO_MEMORY;
  fmt = "[%" PRIu32 "]";
  literal = ((const idl_declarator_t *)node)->const_expr;
  for (; literal; literal = idl_next(literal)) {
    assert(idl_type(literal) == IDL_ULONG);
    if (idl_fprintf(gen->header.handle, fmt, literal->value.uint32) < 0)
      return IDL_RETCODE_NO_MEMORY;
  }
  if (indirect_empty_array && fputs(" */", gen->header.handle) < 0)
    return IDL_RETCODE_NO_MEMORY;

  /* bounded string dims */
  if (idl_is_xstring(type_spec) && idl_is_bounded(type_spec)) {
    fmt = "[%"PRIu32"]";
    if (idl_fprintf(gen->header.handle, fmt, idl_bound(type_spec) + 1) < 0)
      return IDL_RETCODE_NO_MEMORY;
  }

  /* close member with ; or end empty-comment */
  fmt = empty ? " */ /* no members */\n" : ";\n";
  if (fputs(fmt, gen->header.handle) < 0)
    return IDL_RETCODE_NO_MEMORY;

  return IDL_RETCODE_OK;
}

static idl_retcode_t
emit_struct(
  const idl_pstate_t *pstate,
  bool revisit,
  const idl_path_t *path,
  const void *node,
  void *user_data)
{
  idl_retcode_t ret = IDL_RETCODE_NO_MEMORY;
  struct generator *gen = user_data;
  char *name = NULL;
  const char *fmt;
  if (IDL_PRINTA(&name, print_type, node) < 0)
    return IDL_RETCODE_NO_MEMORY;

  /* An empty struct has no C storage, so it is an opaque type and an inline
     member of it is left out. A pointer to it can represent a present
     external or optional member, or a sample, and must refer to an
     allocated object. */
  const bool empty = idl_is_empty(node);
  const bool topic = idl_is_topic(node, (pstate->config.flags & IDL_FLAG_KEYLIST) != 0);
  if (empty) {
    fmt = "typedef struct %1$s %1$s;\n\n";
    if (idl_fprintf(gen->header.handle, fmt, name) < 0)
      return IDL_RETCODE_NO_MEMORY;
    if (!topic) {
      fmt = "#define %1$s__alloc() \\\n"
            "((%1$s*) dds_alloc (1))\n\n";
      if (idl_fprintf(gen->header.handle, fmt, name) < 0)
        return IDL_RETCODE_NO_MEMORY;
    }
  }

  if (revisit || empty) {
    if (!empty && idl_fprintf(gen->header.handle, "} %1$s;\n\n", name) < 0)
      return IDL_RETCODE_NO_MEMORY;
    if (topic) {
      if (gen->config.export_macro && idl_fprintf(gen->header.handle, "%1$s ", gen->config.export_macro) < 0)
        return IDL_RETCODE_NO_MEMORY;
      fmt = "extern const dds_topic_descriptor_t %1$s_desc;\n"
            "\n"
            "#define %1$s__alloc() \\\n";
      if (idl_fprintf(gen->header.handle, fmt, name) < 0)
        return IDL_RETCODE_NO_MEMORY;
      fmt = empty ? "((%1$s*) dds_alloc (1))\n" : "((%1$s*) dds_alloc (sizeof (%1$s)));\n";
      if (idl_fprintf(gen->header.handle, fmt, name) < 0)
        return IDL_RETCODE_NO_MEMORY;
      fmt = "\n"
            "#define %1$s_free(d,o) \\\n"
            "dds_sample_free ((d), &%1$s_desc, (o))\n"
            "\n";
      if (idl_fprintf(gen->header.handle, fmt, name) < 0)
        return IDL_RETCODE_NO_MEMORY;
      if (gen->config.generate_cdrstream_desc)
      {
        if (gen->config.export_macro && idl_fprintf(gen->header.handle, "%1$s ", gen->config.export_macro) < 0)
          return IDL_RETCODE_NO_MEMORY;
        fmt = "extern const struct dds_cdrstream_desc %1$s_cdrstream_desc;\n\n";
        if (idl_fprintf(gen->header.handle, fmt, name) < 0)
          return IDL_RETCODE_NO_MEMORY;
      }
      if ((ret = generate_descriptor(pstate, gen, node)))
        return ret;
    }
    if (empty)
      return IDL_VISIT_DONT_RECURSE;
  } else {
    const idl_struct_t *_struct = (const idl_struct_t *)node;
    const idl_member_t *members = _struct->members;
    /* ensure typedefs for unnamed sequences exist beforehand */
    if (members && (ret = generate_implicit_sequences(pstate, revisit, path, members, user_data)))
      return ret;
    fmt = "typedef struct %1$s\n"
          "{\n";
    if (idl_fprintf(gen->header.handle, fmt, name) < 0)
      return IDL_RETCODE_NO_MEMORY;
    if (_struct->inherit_spec) {
      char *type;
      idl_struct_t *base_struct = (idl_struct_t*)_struct->inherit_spec->base;
      if (IDL_PRINTA(&type, print_type, base_struct) < 0)
        return IDL_RETCODE_NO_MEMORY;
      const char *type_prefix = get_type_prefix(base_struct);
      /* like a member, an empty base has no storage */
      fmt = idl_is_empty(base_struct) ? "  /* %s%s %s */ /* no members */\n" : "  %s%s %s;\n";
      if (idl_fprintf(gen->header.handle, fmt, type_prefix, type, STRUCT_BASE_MEMBER_NAME) < 0)
        return IDL_RETCODE_NO_MEMORY;
    }
    return IDL_VISIT_REVISIT;
  }

  return IDL_RETCODE_OK;
}

static idl_retcode_t
emit_union(
  const idl_pstate_t *pstate,
  bool revisit,
  const idl_path_t *path,
  const void *node,
  void *user_data)
{
  idl_retcode_t ret = IDL_RETCODE_NO_MEMORY;
  struct generator *gen = user_data;
  char *name, *type;
  const char *fmt;
  const idl_switch_type_spec_t *switch_type_spec;

  (void)pstate;
  (void)path;
  assert(idl_is_union(node));
  if (IDL_PRINTA(&name, print_type, node) < 0)
    return IDL_RETCODE_NO_MEMORY;
  switch_type_spec = ((const idl_union_t *)node)->switch_type_spec;
  assert(idl_is_switch_type_spec(switch_type_spec));
  if (IDL_PRINTA(&type, print_type, switch_type_spec->type_spec) < 0)
    return IDL_RETCODE_NO_MEMORY;

  const bool has_storage = union_has_storage(node);

  if (revisit) {
    fmt = has_storage ? "  } _u;\n"
                        "} %1$s;\n"
                        "\n"
                      : "} %1$s;\n"
                        "\n";
    if (idl_fprintf(gen->header.handle, fmt, name) < 0)
      return IDL_RETCODE_NO_MEMORY;
    if (idl_is_topic(node, (pstate->config.flags & IDL_FLAG_KEYLIST) != 0)) {
      if (gen->config.export_macro && idl_fprintf(gen->header.handle, "%1$s ", gen->config.export_macro) < 0)
        return IDL_RETCODE_NO_MEMORY;
      fmt = "extern const dds_topic_descriptor_t %1$s_desc;\n"
            "\n"
            "#define %1$s__alloc() \\\n"
            "((%1$s*) dds_alloc (sizeof (%1$s)));\n"
            "\n"
            "#define %1$s_free(d,o) \\\n"
            "dds_sample_free ((d), &%1$s_desc, (o))\n"
            "\n";
      if (idl_fprintf(gen->header.handle, fmt, name) < 0)
        return IDL_RETCODE_NO_MEMORY;
      if (gen->config.generate_cdrstream_desc)
      {
        if (gen->config.export_macro && idl_fprintf(gen->header.handle, "%1$s ", gen->config.export_macro) < 0)
          return IDL_RETCODE_NO_MEMORY;
        fmt = "extern const struct dds_cdrstream_desc %1$s_cdrstream_desc;\n\n";
        if (idl_fprintf(gen->header.handle, fmt, name) < 0)
          return IDL_RETCODE_NO_MEMORY;
      }
      if ((ret = generate_descriptor(pstate, gen, node)))
        return ret;
    }
  } else {
    const idl_case_t *cases = ((const idl_union_t *)node)->cases;
    /* ensure typedefs for unnamed sequences exist beforehand */
    if ((ret = generate_implicit_sequences(pstate, revisit, path, cases, user_data)))
      return ret;
    fmt = has_storage ? "typedef struct %1$s\n"
                        "{\n"
                        "  %2$s _d;\n"
                        "  union\n"
                        "  {\n"
                      : "typedef struct %1$s\n"
                        "{\n"
                        "  %2$s _d;\n";
    if (idl_fprintf(gen->header.handle, fmt, name, type) < 0)
      return IDL_RETCODE_NO_MEMORY;
    return IDL_VISIT_REVISIT;
  }

  return IDL_RETCODE_OK;
}

static idl_retcode_t
emit_forward(
  const idl_pstate_t *pstate,
  bool revisit,
  const idl_path_t *path,
  const void *node,
  void *user_data)
{
  char *name;
  const char *fmt;
  struct generator *gen = user_data;

  (void)pstate;
  (void)revisit;
  (void)path;
  assert(idl_is_forward(node));
  if (IDL_PRINTA(&name, print_type, node) < 0)
    return IDL_RETCODE_NO_MEMORY;

  fmt = "struct %1$s;\n";
  if (idl_fprintf(gen->header.handle, fmt, name) < 0)
    return IDL_RETCODE_NO_MEMORY;
  return IDL_RETCODE_OK;
}

static idl_retcode_t
emit_sequence_typedef(
  const idl_pstate_t *pstate,
  bool revisit,
  const idl_path_t *path,
  const void *node,
  void *user_data)
{
  idl_retcode_t ret;
  struct generator *gen = user_data;
  char *type, *name, dims[32] = "";
  const char *fmt, *spc = " ", *star = "", *lpar = "", *rpar = "";
  const idl_declarator_t *declarator;
  const idl_literal_t *literal;
  const idl_type_spec_t *type_spec;

  type_spec = idl_type_spec(node);
  assert(idl_is_sequence(type_spec));
  type_spec = idl_type_spec(type_spec);
  /* ensure typedefs for implicit sequences exist beforehand */
  if (idl_is_sequence(type_spec) &&
      (ret = generate_implicit_sequences(pstate, revisit, path, type_spec, user_data)))
    return ret;

  /* strings are special */
  if (idl_is_xstring(type_spec) && idl_is_bounded(type_spec)) {
    lpar = "(";
    rpar = ")";
    if (idl_is_bounded(type_spec))
      idl_snprintf(dims, sizeof(dims), "[%"PRIu32"]", idl_bound(type_spec)+1);
  } else if (idl_is_xstring(type_spec)) {
    star = "*";
  }

  const char *type_prefix = get_type_prefix(type_spec);

  if (IDL_PRINTA(&type, print_type, type_spec) < 0)
    return IDL_RETCODE_NO_MEMORY;
  declarator = ((const idl_typedef_t *)node)->declarators;
  for (; declarator; declarator = idl_next(declarator)) {
    if (IDL_PRINTA(&name, print_type, declarator) < 0)
      return IDL_RETCODE_NO_MEMORY;
    fmt = "typedef struct %1$s\n{\n"
          "  uint32_t _maximum;\n"
          "  uint32_t _length;\n"
          "  %2$s%3$s %4$s%5$s*_buffer%6$s%7$s;\n"
          "  bool _release;\n"
          "} %1$s";
    if (idl_fprintf(gen->header.handle, fmt, name, type_prefix, type, star, lpar, rpar, dims) < 0)
      return IDL_RETCODE_NO_MEMORY;
    literal = declarator->const_expr;
    for (; literal; literal = idl_next(literal)) {
      fmt = "%s[%" PRIu32 "]";
      if (idl_fprintf(gen->header.handle, fmt, spc, literal->value.uint32) < 0)
        return IDL_RETCODE_NO_MEMORY;
    }
    fmt = ";\n\n"
          "#define %1$s__alloc() \\\n"
          "((%1$s*) dds_alloc (sizeof (%1$s)));\n\n"
          "#define %1$s_allocbuf(l) \\\n";
    if (idl_fprintf(gen->header.handle, fmt, name) < 0)
      return IDL_RETCODE_NO_MEMORY;
    /* as for an implicit sequence, a byte for a buffer of empty structs */
    fmt = idl_is_empty(type_spec) ? "((%1$s%2$s *) dds_alloc (1))\n"
                                  : "((%1$s%2$s %3$s%4$s*%5$s%6$s) dds_alloc ((l) * sizeof (%1$s%2$s%3$s%6$s)))\n";
    if (idl_fprintf(gen->header.handle, fmt, type_prefix, type, star, lpar, rpar, dims) < 0)
      return IDL_RETCODE_NO_MEMORY;
  }

  return IDL_VISIT_DONT_RECURSE;
}

static idl_retcode_t
emit_typedef(
  const idl_pstate_t *pstate,
  bool revisit,
  const idl_path_t *path,
  const void *node,
  void *user_data)
{
  struct generator *gen = user_data;
  const char *fmt, *star = "";
  char *name = NULL, *type = NULL;
  const idl_declarator_t *declarator;
  const idl_literal_t *literal;
  const idl_type_spec_t *type_spec;

  type_spec = idl_type_spec(node);
  /* typedef of sequence requires a little magic */
  if (idl_is_sequence(type_spec))
    return emit_sequence_typedef(pstate, revisit, path, node, user_data);

  bool is_bounded_string = false;
  if ( idl_is_xstring(type_spec) ) {
    if ( idl_is_bounded(type_spec) ) {
      is_bounded_string = true;
    } else {
      star = "*";
    }
  }

  const char *type_prefix = get_type_prefix(type_spec);

  if (IDL_PRINTA(&type, print_type, type_spec) < 0)
    return IDL_RETCODE_NO_MEMORY;
  declarator = ((const idl_typedef_t *)node)->declarators;
  for (; declarator; declarator = idl_next(declarator)) {
    if (IDL_PRINTA(&name, print_type, declarator) < 0)
      return IDL_RETCODE_NO_MEMORY;
    fmt = "typedef %1$s%2$s %3$s%4$s";
    if (idl_fprintf(gen->header.handle, fmt, type_prefix, type, star, name) < 0)
      return IDL_RETCODE_NO_MEMORY;
    /* C has no arrays of an empty struct, which is an incomplete type. An
       array of them has no storage either, so it is the same opaque type. */
    const bool empty = idl_is_empty(declarator);
    literal = declarator->const_expr;
    if (empty && literal && fputs(" /* ", gen->header.handle) < 0)
      return IDL_RETCODE_NO_MEMORY;
    for (; literal; literal = idl_next(literal)) {
      fmt = "[%" PRIu32 "]";
      if (idl_fprintf(gen->header.handle, fmt, literal->value.uint32) < 0)
        return IDL_RETCODE_NO_MEMORY;
    }
    if (empty && declarator->const_expr && fputs(" */", gen->header.handle) < 0)
      return IDL_RETCODE_NO_MEMORY;
    if ( is_bounded_string ) {
      // The string bound must come after the array dimensions.
      idl_fprintf(gen->header.handle, "[%" PRIu32 "]", idl_bound(type_spec)+1);
    }
    const void *base_type = idl_strip(declarator, IDL_STRIP_ALIASES | IDL_STRIP_FORWARD);
    if (idl_fprintf(gen->header.handle, ";\n\n#define %s__alloc() \\\n", name) < 0)
      return IDL_RETCODE_NO_MEMORY;
    fmt = empty ? "((%1$s*) dds_alloc (1))\n\n" :
                  "((%1$s*) dds_alloc (sizeof (%1$s)));\n\n";
    if (idl_fprintf(gen->header.handle, fmt, name) < 0)
      return IDL_RETCODE_NO_MEMORY;

    if (base_type && idl_is_topic(base_type, (pstate->config.flags & IDL_FLAG_KEYLIST) != 0)) {
      char *base_name;
      if (IDL_PRINTA(&base_name, print_type, base_type) < 0)
        return IDL_RETCODE_NO_MEMORY;
      fmt = "#define %1$s_free(d,o) \\\n"
            "%2$s_free ((d), (o))\n\n";
      if (idl_fprintf(gen->header.handle, fmt, name, base_name) < 0)
        return IDL_RETCODE_NO_MEMORY;
    }
  }

  return IDL_VISIT_DONT_RECURSE;
}

static idl_retcode_t
emit_enum(
  const idl_pstate_t *pstate,
  bool revisit,
  const idl_path_t *path,
  const void *node,
  void *user_data)
{
  struct generator *gen = user_data;
  char *name = NULL, *type = NULL;
  const char *fmt, *sep = "";
  const idl_enumerator_t *enumerator;
  int64_t skip = 0;
  int32_t value = 0;

  (void)pstate;
  (void)revisit;
  (void)path;
  if (IDL_PRINTA(&type, print_type, node) < 0)
    return IDL_RETCODE_NO_MEMORY;
  if (idl_fprintf(gen->header.handle, "typedef enum %s\n{\n", type) < 0)
    return IDL_RETCODE_NO_MEMORY;

  enumerator = ((const idl_enum_t *)node)->enumerators;
  for (; enumerator; enumerator = idl_next(enumerator)) {
    if (IDL_PRINTA(&name, print_type, enumerator) < 0)
      return IDL_RETCODE_NO_MEMORY;
    value = enumerator->value.value;
    if (value == skip)
      fmt = "%s  %s";
    else
      fmt = "%s  %s = %" PRId32;
    if (idl_fprintf(gen->header.handle, fmt, sep, name, value) < 0)
      return IDL_RETCODE_NO_MEMORY;
    sep = ",\n";
    skip = (int64_t) value + 1;
  }

  fmt = "\n} %1$s;\n\n"
        "#define %1$s__alloc() \\\n"
        "((%1$s*) dds_alloc (sizeof (%1$s)));\n\n";
  if (idl_fprintf(gen->header.handle, fmt, type) < 0)
    return IDL_RETCODE_NO_MEMORY;

  return IDL_VISIT_DONT_RECURSE;
}

static idl_retcode_t
emit_bitmask(
  const idl_pstate_t *pstate,
  bool revisit,
  const idl_path_t *path,
  const void *node,
  void *user_data)
{
  struct generator *gen = user_data;
  char *name = NULL, *type = NULL;
  const char *fmt, *base_type_str, *suffix = "";
  const idl_bitmask_t *bitmask = (const idl_bitmask_t *)node;
  const idl_bit_value_t *bit_value;

  (void)pstate;
  (void)revisit;
  (void)path;
  if (IDL_PRINTA(&type, print_type, node) < 0)
    return IDL_RETCODE_NO_MEMORY;
  uint16_t bit_bound = bitmask->bit_bound.value;
  if (bit_bound <= 8)
    base_type_str = "uint8_t";
  else if (bit_bound <= 16)
    base_type_str = "uint16_t";
  else if (bit_bound <= 32) {
    base_type_str = "uint32_t";
    suffix = "lu";
  } else {
    suffix = "llu";
    base_type_str = "uint64_t";
  }
  if (idl_fprintf(gen->header.handle, "typedef %s %s;\n", base_type_str, type) < 0)
    return IDL_RETCODE_NO_MEMORY;

  bit_value = bitmask->bit_values;
  for (; bit_value; bit_value = idl_next(bit_value)) {
    if (IDL_PRINTA(&name, print_type, bit_value) < 0)
      return IDL_RETCODE_NO_MEMORY;
    fmt = "#define %s (1%s << %u)\n";
    if (idl_fprintf(gen->header.handle, fmt, name, suffix, bit_value->position.value) < 0)
      return IDL_RETCODE_NO_MEMORY;
  }

  return IDL_VISIT_DONT_RECURSE;
}

/* Prints the character C as it goes in a C character or string literal, in
   which it follows the character PREV. Printable ASCII is printed as is,
   apart from the quotes, the backslash and a question mark following a
   question mark, which would make a trigraph. Common control characters use
   their simple escape sequences, and everything else is an octal escape
   sequence, which, unlike a hexadecimal one, ends after three digits and so
   cannot swallow a digit that follows it. */
static int
print_escaped_char(FILE *fp, unsigned char c, unsigned char prev)
{
  static const char controls[] = "\a\b\t\n\v\f\r", names[] = "abtnvfr";
  const char *control = (c != 0) ? strchr(controls, c) : NULL;
  if (c == '\\' || c == '\'' || c == '"' || (c == '?' && prev == '?'))
    return idl_fprintf(fp, "\\%c", c);
  else if (control)
    return idl_fprintf(fp, "\\%c", names[control - controls]);
  else if (c >= 0x20 && c < 0x7f)
    return idl_fprintf(fp, "%c", c);
  else
    return idl_fprintf(fp, "\\%03o", c);
}

/* Prints the characters CHRS, of which there are LEN, as the contents of a C
   character or string literal */
static int
print_escaped_chars(FILE *fp, const char *chrs, size_t len)
{
  for (size_t i = 0; i < len; i++) {
    const unsigned char prev = (i > 0) ? (unsigned char)chrs[i - 1] : 0;
    if (print_escaped_char(fp, (unsigned char)chrs[i], prev) < 0)
      return -1;
  }
  return 0;
}

/* Prints the UTF-8 string STR as the contents of a C wide string literal.
   Printable ASCII is printed as in a string literal, characters from U+00A0
   as universal character names, which C does not allow below that, and the
   others as octal escape sequences, which give the code point. wchar_t is
   UTF-32 or, on Windows, UTF-16, where the compiler turns a universal
   character name beyond U+FFFF into a surrogate pair, as the serializer
   does. */
static int
print_escaped_wide_chars(FILE *fp, const char *str)
{
  const unsigned char *s = (const unsigned char *)str;
  size_t i = 0;
  while (s[i]) {
    uint32_t v;
    size_t n;
    int cnt;
    /* the scanner only allows valid UTF-8 in a wide string literal */
    if (s[i] < 0x80) {
      n = 1; v = s[i];
    } else if ((s[i] & 0xe0) == 0xc0) {
      n = 2; v = s[i] & 0x1f;
    } else if ((s[i] & 0xf0) == 0xe0) {
      n = 3; v = s[i] & 0x0f;
    } else {
      assert((s[i] & 0xf8) == 0xf0);
      n = 4; v = s[i] & 0x07;
    }
    for (size_t j = 1; j < n; j++) {
      assert((s[i + j] & 0xc0) == 0x80);
      v = (v << 6) | (s[i + j] & 0x3f);
    }
    if (v < 0x80)
      cnt = print_escaped_char(fp, s[i], (i > 0) ? s[i - 1] : 0);
    else if (v < 0xa0)
      cnt = idl_fprintf(fp, "\\%03" PRIo32, v);
    else if (v <= 0xffff)
      cnt = idl_fprintf(fp, "\\u%04" PRIx32, v);
    else
      cnt = idl_fprintf(fp, "\\U%08" PRIx32, v);
    if (cnt < 0)
      return -1;
    i += n;
  }
  return 0;
}

/* A long double constant is a long double literal in C, as C has no
   constant expressions of type dds_float128_t, the type of a long double
   member: the shortest decimal that reads back as the same long double in
   idlc, which holds it in the long double of the platform it runs on, so
   the precision of the value, and the text, depend on that platform.
   The value must be finite, see emit_const. */
static int
print_long_double(FILE *fp, const idl_literal_t *literal)
{
  const long double value = literal->value.ldbl;
  char buf[64];
  assert(isfinite(value));
  for (int prec = 1; ; prec++) {
    if (idl_snprintf(buf, sizeof(buf), "%.*Lg", prec, value) < 0)
      return -1;
    if (prec >= 40 || idl_strtold(buf, NULL) == value)
      break;
  }
  /* digits alone with an L suffix would be a long integer */
  const char *suffix = strpbrk(buf, ".eE") ? "L" : ".0L";
  return idl_fprintf(fp, "%s%s", buf, suffix);
}

static int
print_literal(
  struct generator *gen,
  const idl_literal_t *literal)
{
  idl_type_t type;
  FILE *fp = gen->header.handle;

  switch ((type = idl_type(literal))) {
    case IDL_CHAR:
      if (idl_fprintf(fp, "'") < 0 || print_escaped_chars(fp, &literal->value.chr, 1) < 0)
        return -1;
      return idl_fprintf(fp, "'");
    case IDL_WCHAR:
      return idl_fprintf(fp, "L'\\x%04" PRIx16 "'", literal->value.uint16);
    case IDL_BOOL:
      return idl_fprintf(fp, "%s", literal->value.bln ? "true" : "false");
    case IDL_INT8:
      return idl_fprintf(fp, "%" PRId8, literal->value.int8);
    case IDL_OCTET:
    case IDL_UINT8:
      return idl_fprintf(fp, "%" PRIu8, literal->value.uint8);
    case IDL_SHORT:
    case IDL_INT16:
      return idl_fprintf(fp, "%" PRId16, literal->value.int16);
    case IDL_USHORT:
    case IDL_UINT16:
      return idl_fprintf(fp, "%" PRIu16, literal->value.uint16);
    case IDL_LONG:
    case IDL_INT32:
      return idl_fprintf(fp, "%" PRId32, literal->value.int32);
    case IDL_ULONG:
    case IDL_UINT32:
      return idl_fprintf(fp, "%" PRIu32, literal->value.uint32);
    case IDL_LLONG:
    case IDL_INT64:
      return idl_fprintf(fp, "%" PRId64, literal->value.int64);
    case IDL_ULLONG:
    case IDL_UINT64:
      return idl_fprintf(fp, "%" PRIu64, literal->value.uint64);
    case IDL_FLOAT:
      return idl_fprintf(fp, "%.6f", literal->value.flt);
    case IDL_DOUBLE:
      return idl_fprintf(fp, "%f", literal->value.dbl);
    case IDL_LDOUBLE:
      return print_long_double(fp, literal);
    case IDL_STRING:
      if (idl_fprintf(fp, "\"") < 0 || print_escaped_chars(fp, literal->value.str, strlen(literal->value.str)) < 0)
        return -1;
      return idl_fprintf(fp, "\"");
    case IDL_WSTRING:
      if (idl_fprintf(fp, "L\"") < 0 || print_escaped_wide_chars(fp, literal->value.str) < 0)
        return -1;
      return idl_fprintf(fp, "\"");
    default: {
      char *name;
      assert(type == IDL_ENUM);
      if (IDL_PRINTA(&name, print_type, literal) < 0)
        return -1;
      return idl_fprintf(fp, "%s", name);
    }
  }
}

static idl_retcode_t
emit_const(
  const idl_pstate_t *pstate,
  bool revisit,
  const idl_path_t *path,
  const void *node,
  void *user_data)
{
  struct generator *gen = user_data;
  char *type;
  const char *lparen = "", *rparen = "";
  const idl_literal_t *literal = ((const idl_const_t *)node)->const_expr;

  (void)revisit;
  (void)path;
  /* C has no literal for an infinity or a NaN. Evaluating a constant
     expression already refuses them, this keeps them out of the C code
     should one get here anyway. */
  if (idl_type(literal) == IDL_LDOUBLE && !isfinite(literal->value.ldbl)) {
    idl_error(pstate, idl_location(literal), "long double constant is not a finite number");
    return IDL_RETCODE_SEMANTIC_ERROR;
  }
  if (IDL_PRINTA(&type, print_type, node) < 0)
    return IDL_RETCODE_NO_MEMORY;
  switch (idl_type(literal)) {
    case IDL_CHAR:
    case IDL_STRING:
    case IDL_WSTRING:
      lparen = "(";
      rparen = ")";
      break;
    default:
      break;
  }
  if (idl_fprintf(gen->header.handle, "#define %s %s", type, lparen) < 0)
    return IDL_RETCODE_NO_MEMORY;
  if (print_literal(gen, literal) < 0)
    return IDL_RETCODE_NO_MEMORY;
  if (idl_fprintf(gen->header.handle, "%s\n", rparen) < 0)
    return IDL_RETCODE_NO_MEMORY;
  return IDL_RETCODE_OK;
}

idl_retcode_t generate_types(const idl_pstate_t *pstate, struct generator *generator)
{
  idl_retcode_t ret;
  idl_visitor_t visitor;

  memset(&visitor, 0, sizeof(visitor));
  visitor.visit = IDL_CONST | IDL_TYPEDEF | IDL_STRUCT | IDL_UNION | IDL_ENUM | IDL_BITMASK | IDL_DECLARATOR | IDL_FORWARD;
  visitor.accept[IDL_ACCEPT_CONST] = &emit_const;
  visitor.accept[IDL_ACCEPT_TYPEDEF] = &emit_typedef;
  visitor.accept[IDL_ACCEPT_STRUCT] = &emit_struct;
  visitor.accept[IDL_ACCEPT_UNION] = &emit_union;
  visitor.accept[IDL_ACCEPT_ENUM] = &emit_enum;
  visitor.accept[IDL_ACCEPT_BITMASK] = &emit_bitmask;
  visitor.accept[IDL_ACCEPT_DECLARATOR] = &emit_field;
  visitor.accept[IDL_ACCEPT_FORWARD] = &emit_forward;
  visitor.sources = (const char *[]){ pstate->sources->path->name, NULL };
  if ((ret = idl_visit(pstate, pstate->root, &visitor, generator)))
    return ret;
  return IDL_RETCODE_OK;
}
