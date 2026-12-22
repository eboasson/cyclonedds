// Copyright(c) 2020 to 2021 ZettaScale Technology and others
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
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>

#include "idl/string.h"
#include "idl/processor.h"

#include "CUnit/Theory.h"

/* a union must have at least one case */
CU_Test(idl_union, no_case)
{
  idl_retcode_t ret;
  idl_pstate_t *pstate = NULL;

  const char str[] = "union u switch(char) { };";
  ret = idl_create_pstate(0u, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (pstate, NULL);
  ret = idl_parse_string(pstate, str);
  CU_ASSERT_EQ (ret, IDL_RETCODE_SYNTAX_ERROR);
  idl_delete_pstate(pstate);
}

CU_Test(idl_union, name_clash)
{
  idl_retcode_t ret;
  idl_pstate_t *pstate = NULL;

  const char str[] = "union u switch (long) { case 1: char c; };\n"
                     "union u switch (long) { case 1: char c; };";
  ret = idl_create_pstate(0u, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (pstate, NULL);
  ret = idl_parse_string(pstate, str);
  CU_ASSERT_EQ (ret, IDL_RETCODE_SEMANTIC_ERROR);
  idl_delete_pstate(pstate);
}

/* the name of the discriminator is reserved for it (XTypes 1.3 7.2.2.4.4.3),
   names are case-sensitive in a type object */
CU_Test(idl_union, reserved_discriminator_name)
{
  static const struct { const char *str; idl_retcode_t ret; } tests[] = {
    { "union u switch(long) { case 1: long discriminator; };", IDL_RETCODE_SEMANTIC_ERROR },
    { "union u switch(long) { case 1: long a; default: long discriminator; };", IDL_RETCODE_SEMANTIC_ERROR },
    { "union u switch(long) { case 1: long Discriminator; };", IDL_RETCODE_OK }
  };
  for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
    idl_pstate_t *pstate = NULL;
    idl_retcode_t ret = idl_create_pstate(0u, NULL, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    CU_ASSERT_NEQ_FATAL (pstate, NULL);
    ret = idl_parse_string(pstate, tests[i].str);
    CU_ASSERT_EQ (ret, tests[i].ret);
    idl_delete_pstate(pstate);
  }
}

CU_Test(idl_union, single_case)
{
  idl_retcode_t ret;
  idl_pstate_t *pstate = NULL;
  idl_union_t *u;
  idl_case_t *c;

  const char str[] = "union u switch(long) { case 1: char c; };";
  ret = idl_create_pstate(0u, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (pstate, NULL);
  ret = idl_parse_string(pstate, str);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  u = (idl_union_t *)pstate->root;
  CU_ASSERT_NEQ_FATAL (u, NULL);
  CU_ASSERT_FATAL (idl_is_union(u));
  CU_ASSERT_EQ_FATAL (idl_type(u->switch_type_spec->type_spec), IDL_LONG);
  c = (idl_case_t *)u->cases;
  CU_ASSERT_FATAL (idl_is_case(c));
  CU_ASSERT_EQ (idl_parent(c), u);
  CU_ASSERT_FATAL (idl_is_case_label(c->labels));
  CU_ASSERT_EQ (idl_type(c->type_spec), IDL_CHAR);
  CU_ASSERT_FATAL (idl_is_declarator(c->declarator));
  CU_ASSERT_STREQ (idl_identifier(c->declarator), "c");
  c = idl_next(c);
  CU_ASSERT_EQ (c, NULL);
  idl_delete_pstate(pstate);
}

CU_Test(idl_union, single_default_case)
{
  idl_retcode_t ret;
  idl_pstate_t *pstate = NULL;
  idl_union_t *u;
  idl_case_t *c;

  const char str[] = "union u switch(char) { default: char c; };";
  ret = idl_create_pstate(0u, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (pstate, NULL);
  ret = idl_parse_string(pstate, str);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  u = (idl_union_t *)pstate->root;
  CU_ASSERT_NEQ_FATAL (u, NULL);
  CU_ASSERT_FATAL (idl_is_union(u));
  CU_ASSERT_EQ_FATAL (idl_type(u->switch_type_spec->type_spec), IDL_CHAR);
  c = (idl_case_t *)u->cases;
  CU_ASSERT_FATAL (idl_is_case(c));
  CU_ASSERT_EQ (idl_parent(c), u);
  CU_ASSERT_FATAL (idl_is_default_case(c));
  CU_ASSERT_EQ (idl_type(c->type_spec), IDL_CHAR);
  CU_ASSERT_FATAL (idl_is_declarator(c->declarator));
  CU_ASSERT_STREQ (idl_identifier(c->declarator), "c");
  c = idl_next(c);
  CU_ASSERT_EQ (c, NULL);
  idl_delete_pstate(pstate);
}

// x. union with same declarators
// x. forward declared union
//   x.x. forward declared union before definition
//   x.x. forward declared union after definition
//   x.x. forward declared union with no definition at all
// x. forward declared struct
//   x.x. see union
// x. constant expressions
// x. identifier that collides with a keyword
// x. union with default
// x. union with two default branches
// x. union with multile labels for branch
// x. union with enumeration A and an enumerator from enumeration B

CU_Test(idl_union, enumerator_switch_type)
{
  idl_retcode_t ret;
  idl_pstate_t *pstate = NULL;
  idl_enum_t *e;
  idl_enumerator_t *el;
  idl_union_t *u;
  idl_case_t *c;
  const char *str;

  str = "enum Color { Red, Yellow, Blue };\n"
        "union u switch(Color) { case Red: char c; default: long l; };";

  ret = idl_create_pstate(0u, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  CU_ASSERT_NEQ (pstate, NULL);
  ret = idl_parse_string(pstate, str);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  e = (idl_enum_t *)pstate->root;
  CU_ASSERT_NEQ_FATAL (e, NULL);
  CU_ASSERT_FATAL (idl_is_enum(e));
  el = e->enumerators;
  CU_ASSERT_FATAL (idl_is_enumerator(el));
  CU_ASSERT_STREQ (idl_identifier(el), "Red");
  el = idl_next(el);
  CU_ASSERT_FATAL (idl_is_enumerator(el));
  CU_ASSERT_STREQ (idl_identifier(el), "Yellow");
  el = idl_next(el);
  CU_ASSERT_FATAL (idl_is_enumerator(el));
  CU_ASSERT_STREQ (idl_identifier(el), "Blue");
  u = (idl_union_t *)idl_next(e);
  CU_ASSERT_FATAL (idl_is_union(u));
  c = u->cases;
  CU_ASSERT_FATAL (idl_is_case(c));
  CU_ASSERT_EQ ((uintptr_t)c->labels->const_expr, (uintptr_t)e->enumerators);
  idl_delete_pstate(pstate);
}

/* the type for the union discriminator must be an integer, char, boolean,
   enumeration, or a reference to one of these */
#define M(name, definitions) "module " name " { " definitions " };"
#define S(name) "struct " name " { char c; };"
#define T(type, name) "typedef " type " " name ";"
#define U(type) "union u switch (" type ") { default: char c; };"

CU_Test(idl_union, typedef_switch_types)
{
  idl_retcode_t ret;
  idl_pstate_t *pstate = NULL;
  idl_module_t *m;
  idl_typedef_t *t;
  idl_union_t *u;
  const char *str;

  ret = idl_create_pstate(0u, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (pstate, NULL);
  str = T("char", "baz") U("baz");
  ret = idl_parse_string(pstate, str);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  t = (idl_typedef_t *)pstate->root;
  CU_ASSERT_FATAL (idl_is_typedef(t));
  u = idl_next(t);
  CU_ASSERT_FATAL (idl_is_union(u));
  CU_ASSERT_EQ (t->declarators, u->switch_type_spec->type_spec);
  idl_delete_pstate(pstate);

  ret = idl_create_pstate(0u, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  // Coverity thinks pstate is possibly a freed pointer
  // coverity[use_after_free:FALSE]
  CU_ASSERT_NEQ_FATAL (pstate, NULL);
  str = M("foo", T("char", "baz") U("baz"));
  ret = idl_parse_string(pstate, str);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  m = (idl_module_t *)pstate->root;
  CU_ASSERT (idl_is_module(m));
  t = (idl_typedef_t *)m->definitions;
  CU_ASSERT (idl_is_typedef(t));
  u = idl_next(t);
  CU_ASSERT (idl_is_union(u));
  CU_ASSERT_EQ (t->declarators, u->switch_type_spec->type_spec);
  idl_delete_pstate(pstate);

  ret = idl_create_pstate(0u, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (pstate, NULL);
  str = M("foo", T("char", "baz")) M("bar", U("foo::baz"));
  ret = idl_parse_string(pstate, str);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  m = (idl_module_t *)pstate->root;
  CU_ASSERT (idl_is_module(m));
  t = (idl_typedef_t *)m->definitions;
  CU_ASSERT (idl_is_typedef(t));
  m = idl_next(m);
  CU_ASSERT (idl_is_module(m));
  u = (idl_union_t *)m->definitions;
  CU_ASSERT (idl_is_union(u));
  CU_ASSERT_EQ (t->declarators, u->switch_type_spec->type_spec);
  idl_delete_pstate(pstate);
}

CU_TheoryDataPoints(idl_union, bad_switch_types) = {
  CU_DataPoints(const char *,
    S("baz") U("baz"),
    U("baz"),
    M("foo", T("float", "baz")) M("bar", U("foo::baz"))),
  CU_DataPoints(idl_retcode_t,
    IDL_RETCODE_SEMANTIC_ERROR,
    IDL_RETCODE_SEMANTIC_ERROR,
    IDL_RETCODE_SEMANTIC_ERROR)
};

CU_Theory((const char *str, idl_retcode_t expret), idl_union, bad_switch_types)
{
  idl_retcode_t ret;
  idl_pstate_t *pstate = NULL;

  ret = idl_create_pstate(0u, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  CU_ASSERT_NEQ (pstate, NULL);
  ret = idl_parse_string(pstate, str);
  CU_ASSERT_EQ (ret, expret);
  idl_delete_pstate(pstate);
}

static idl_retcode_t parse_string(const char *str, idl_pstate_t **pstatep)
{
  idl_retcode_t ret;
  idl_pstate_t *pstate = NULL;

  if ((ret = idl_create_pstate(IDL_FLAG_EXTENDED_DATA_TYPES | IDL_FLAG_ANNOTATIONS, NULL, &pstate)))
    return ret;
  if ((ret = idl_parse_string(pstate, str)))
    idl_delete_pstate(pstate);
  else
    *pstatep = pstate;
  return ret;
}

CU_Test(idl_union, default_discriminator_bool)
{
  idl_retcode_t ret;
  idl_pstate_t *pstate;
  char buf[256];
  const char *fmt = "union u switch(boolean) { %s };";

  static const struct {
    const char *cases;
    idl_retcode_t result;
    enum { FIRST_DISCRIMINANT, DEFAULT_CASE, IMPLICIT_DEFAULT_CASE } condition;
    bool discriminant;
  } tests[] = {
    { "case FALSE: char x;",
      IDL_RETCODE_OK, IMPLICIT_DEFAULT_CASE, true },
    { "case FALSE: char x; default: char y;",
      IDL_RETCODE_OK, DEFAULT_CASE, true },
    { "case TRUE:  char x;",
      IDL_RETCODE_OK, IMPLICIT_DEFAULT_CASE, false },
    { "case TRUE:  char x; default: char y;",
      IDL_RETCODE_OK, DEFAULT_CASE, false },
    { "case FALSE: char x; case TRUE:  char y;",
      IDL_RETCODE_OK, FIRST_DISCRIMINANT, false },
    { "case TRUE:  char x; case FALSE: char y;",
      IDL_RETCODE_OK, FIRST_DISCRIMINANT, true },
    { "case FALSE: char x; case TRUE:  char y; default: char z;",
      IDL_RETCODE_SEMANTIC_ERROR, DEFAULT_CASE, false },
    { "case FALSE: char x; case TRUE: default: char y;",
      IDL_RETCODE_SEMANTIC_ERROR, DEFAULT_CASE, false }
  };

  for (size_t i=0, n=sizeof(tests)/sizeof(tests[0]); i < n; i++) {

    pstate = NULL;
    idl_snprintf(buf, sizeof(buf), fmt, tests[i].cases);
    ret = parse_string(buf, &pstate);
    CU_ASSERT_EQ (ret, tests[i].result);
    if (ret == IDL_RETCODE_OK) {
      const idl_case_t *c;
      const idl_case_label_t *cl;
      const idl_literal_t *l;
      const idl_union_t *u;

      CU_ASSERT_NEQ_FATAL (pstate, NULL);
      u = (const idl_union_t *)pstate->root;
      CU_ASSERT_FATAL (idl_is_union(u));
      c = u->cases;
      CU_ASSERT_FATAL (idl_is_case(c));
      cl = c->labels;
      CU_ASSERT_FATAL (idl_is_case_label(cl));
      CU_ASSERT_FATAL (idl_is_literal(cl->const_expr));
      l = cl->const_expr;
      CU_ASSERT_EQ_FATAL (idl_type(l), IDL_BOOL);
      if (tests[i].condition == DEFAULT_CASE) {
        static const idl_mask_t mask = IDL_DEFAULT_CASE_LABEL;
        CU_ASSERT_EQ (l->value.bln, !tests[i].discriminant);
        CU_ASSERT_NEQ (u->unused_labels, 0);
        CU_ASSERT_EQ (idl_mask(u->default_case), mask);
        CU_ASSERT_EQ (idl_parent(u->default_case), idl_next(c));
      } else if (tests[i].condition == IMPLICIT_DEFAULT_CASE) {
        static const idl_mask_t mask = IDL_IMPLICIT_DEFAULT_CASE_LABEL;
        CU_ASSERT_EQ (l->value.bln, !tests[i].discriminant);
        CU_ASSERT_NEQ (u->unused_labels, 0);
        CU_ASSERT_EQ (idl_mask(u->default_case), mask);
        CU_ASSERT_EQ (idl_parent(u->default_case), (void *) u);
      } else {
        static const idl_mask_t mask = IDL_CASE_LABEL;
        CU_ASSERT_EQ (l->value.bln, tests[i].discriminant);
        CU_ASSERT_EQ (u->unused_labels, 0);
        CU_ASSERT_EQ (idl_mask(u->default_case), mask);
        CU_ASSERT_EQ (idl_parent(u->default_case), (void *) c);
      }
      l = u->default_case ? u->default_case->const_expr : NULL;
      CU_ASSERT_NEQ_FATAL (l, NULL);
      CU_ASSERT_EQ_FATAL (idl_type(l), IDL_BOOL);
      CU_ASSERT_EQ (l->value.bln, tests[i].discriminant);
    }
    idl_delete_pstate(pstate);
  }
}

CU_Test(idl_union, default_discriminator_signed_int)
{
#define IMPLICIT \
  "union u switch(int8) { case %"PRId8": int8 i1; };"
#define EXPLICIT \
  "union u switch(int8) { case %"PRId8": int8 i1; default: int8 i2; };"

  idl_retcode_t ret;
  idl_pstate_t *pstate = NULL;
  char buf[256];

  static struct {
    int8_t label;
    int8_t discriminant;
    bool branch;
    const char *format;
  } tests[] = {
    { -1, 0, false, IMPLICIT },
    {  0, 1, false, IMPLICIT },
    {  1, 0, false, IMPLICIT },
    { -1, 0, true,  EXPLICIT },
    {  0, 1, true,  EXPLICIT },
    {  1, 0, true,  EXPLICIT }
  };

  for (size_t i=0, n=sizeof(tests)/sizeof(tests[0]); i < n; i++) {
    const idl_case_t *c;
    const idl_case_label_t *cl;
    const idl_literal_t *l;
    const idl_union_t *u;

    pstate = NULL;
    idl_snprintf(buf, sizeof(buf), tests[i].format, tests[i].label);
    ret = parse_string(buf, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    CU_ASSERT_NEQ_FATAL (pstate, NULL);
    u = (const idl_union_t *)pstate->root;
    CU_ASSERT_FATAL (idl_is_union(u));
    c = u->cases;
    CU_ASSERT_FATAL (idl_is_case(c));
    cl = c->labels;
    CU_ASSERT_FATAL (idl_is_case_label(cl));
    CU_ASSERT_FATAL (idl_is_literal(cl->const_expr));
    l = cl->const_expr;
    CU_ASSERT_EQ_FATAL (idl_type(l), IDL_INT8);
    CU_ASSERT_EQ (l->value.int8, tests[i].label);
    if (tests[i].branch) {
      CU_ASSERT_EQ (idl_mask(u->default_case), IDL_DEFAULT_CASE_LABEL);
      CU_ASSERT_EQ (idl_parent(u->default_case), idl_next(c));
    } else {
      CU_ASSERT_EQ (idl_mask(u->default_case), IDL_IMPLICIT_DEFAULT_CASE_LABEL);
      CU_ASSERT_EQ (idl_parent(u->default_case), (void *) u);
    }
    CU_ASSERT_FATAL (idl_is_literal(u->default_case->const_expr));
    l = u->default_case->const_expr;
    CU_ASSERT_EQ_FATAL (idl_type(l), IDL_INT8);
    CU_ASSERT_EQ (l->value.int8, tests[i].discriminant);
    idl_delete_pstate(pstate);
  }

#undef EXPLICIT
#undef IMPLICIT
}

CU_Test(idl_union, default_discriminator_unsigned_int)
{
#define IMPLICIT \
  "union u switch(uint8) { case %" PRIu8 ": uint8 i1; };"
#define EXPLICIT \
  "union u switch(uint8) { case %" PRIu8 ": uint8 i1; default: uint8 i2; };"

  idl_retcode_t ret;
  idl_pstate_t *pstate;
  char buf[256];

  static const struct {
    uint8_t label;
    uint8_t discriminant;
    bool branch;
    const char *format;
  } tests[] = {
    {  0, 1, false, IMPLICIT },
    {  1, 0, false, IMPLICIT },
    {  0, 1, true,  EXPLICIT },
    {  1, 0, true,  EXPLICIT }
  };

  for (size_t i=0, n=sizeof(tests)/sizeof(tests[0]); i < n; i++) {
    const idl_case_t *c;
    const idl_case_label_t *cl;
    const idl_literal_t *l;
    const idl_union_t *u;

    pstate = NULL;
    idl_snprintf(buf, sizeof(buf), tests[i].format, tests[i].label);
    ret = parse_string(buf, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    CU_ASSERT_NEQ_FATAL (pstate, NULL);
    u = (const idl_union_t *)pstate->root;
    CU_ASSERT_FATAL (idl_is_union(u));
    c = u->cases;
    CU_ASSERT_FATAL (idl_is_case(c));
    cl = c->labels;
    CU_ASSERT_FATAL (idl_is_case_label(cl));
    CU_ASSERT_FATAL (idl_is_literal(cl->const_expr));
    l = cl->const_expr;
    CU_ASSERT_EQ_FATAL (idl_type(l), IDL_UINT8);
    CU_ASSERT_EQ (l->value.uint8, tests[i].label);
    if (tests[i].branch) {
      CU_ASSERT (u->default_case && u->default_case->const_expr);
      CU_ASSERT_EQ (idl_mask(u->default_case), IDL_DEFAULT_CASE_LABEL);
      CU_ASSERT_EQ (idl_parent(u->default_case), idl_next(c));
    } else {
      CU_ASSERT_EQ (idl_mask(u->default_case), IDL_IMPLICIT_DEFAULT_CASE_LABEL);
      CU_ASSERT (u->default_case && u->default_case->const_expr);
      CU_ASSERT_EQ (idl_parent(u->default_case), (void *) u);
    }
    CU_ASSERT_NEQ_FATAL (u->default_case->const_expr, NULL);
    CU_ASSERT_FATAL (idl_is_literal(u->default_case->const_expr));
    l = u->default_case->const_expr;
    CU_ASSERT_EQ_FATAL (idl_type(l), IDL_UINT8);
    CU_ASSERT_EQ (l->value.uint8, tests[i].discriminant);
    idl_delete_pstate(pstate);
  }

#undef EXPLICIT
#undef IMPLICIT
}

CU_Test(idl_union, default_discriminator_8bit_domain)
{
  static const struct {
    const char *type;
    int min, max, omit;
    bool has_default;
    idl_retcode_t result;
  } tests[] = {
    { "uint8", 0, 255, 255, true, IDL_RETCODE_OK },
    { "uint8", 0, 255, -1, true, IDL_RETCODE_SEMANTIC_ERROR },
    { "uint8", 0, 255, -1, false, IDL_RETCODE_OK },
    { "int8", -128, 127, -5, true, IDL_RETCODE_OK }
  };
  for (size_t i = 0; i < sizeof(tests)/sizeof(tests[0]); i++) {
    char idl[4096];
    size_t len = (size_t)idl_snprintf(idl, sizeof(idl), "union u switch(%s) { ", tests[i].type);
    for (int n = tests[i].min; n <= tests[i].max; n++) {
      if (n != tests[i].omit)
        len += (size_t)idl_snprintf(idl + len, sizeof(idl) - len, "case %d: ", n);
    }
    idl_snprintf(idl + len, sizeof(idl) - len, "char x; %s };", tests[i].has_default ? "default: char y;" : "");
    idl_pstate_t *pstate = NULL;
    const idl_retcode_t ret = parse_string(idl, &pstate);
    CU_ASSERT_EQ (ret, tests[i].result);
    if (ret == IDL_RETCODE_OK) {
      const idl_union_t *u = (const idl_union_t *)pstate->root;
      if (tests[i].has_default) {
        const idl_literal_t *label = u->default_case->const_expr;
        CU_ASSERT_EQ (u->unused_labels, 1);
        CU_ASSERT_EQ ((idl_type(label) == IDL_INT8) ? label->value.int8 : label->value.uint8, tests[i].omit);
      } else {
        CU_ASSERT_EQ (u->unused_labels, 0);
        CU_ASSERT_EQ (u->default_case, u->cases->labels);
      }
      idl_delete_pstate(pstate);
    }
  }
}

CU_Test(idl_union, default_discriminator_large_domains)
{
  static const struct {
    const char *idl;
    uint64_t unused;
  } tests[] = {
    { "union u switch(uint64) { default: char x; };", UINT64_MAX },
    { "union u switch(uint64) { case 0: char x; default: char y; };", UINT64_MAX },
    { "union u switch(uint64) { case 0: case 1: char x; };", UINT64_MAX - 1 },
    /* the surrogates are not valid wide characters */
    { "union u switch(wchar) { default: char x; };", UINT64_C(65536) - 2048 }
  };
  for (size_t i = 0; i < sizeof(tests)/sizeof(tests[0]); i++) {
    idl_pstate_t *pstate = NULL;
    const idl_retcode_t ret = parse_string(tests[i].idl, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    CU_ASSERT_NEQ_FATAL (pstate, NULL);
    const idl_union_t *u = (const idl_union_t *)pstate->root;
    CU_ASSERT_EQ (u->unused_labels, tests[i].unused);
    idl_delete_pstate(pstate);
  }
}

CU_Test(idl_union, default_discriminator_enum)
{
  idl_retcode_t ret;
  idl_pstate_t *pstate = NULL;
  const idl_case_t *c;
  const idl_case_label_t *cl;
  const idl_enum_t *e1;
  const idl_enumerator_t *e1x;
  const idl_union_t *u1;
  const char *idl;

  idl = "enum e1 { e11, e12 };\n"
        "union u1 switch(e1) { case e12: char c; };";
  pstate = NULL;
  ret = parse_string(idl, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (pstate, NULL);
  e1 = (const idl_enum_t *)pstate->root;
  CU_ASSERT_FATAL (idl_is_enum(e1));
  e1x = e1->enumerators;
  CU_ASSERT_FATAL (idl_is_enumerator(e1x));
  u1 = idl_next(e1);
  CU_ASSERT_FATAL (idl_is_union(u1));
  CU_ASSERT_EQ_FATAL (idl_mask(u1->default_case), IDL_IMPLICIT_DEFAULT_CASE_LABEL);
  CU_ASSERT (u1->default_case && u1->default_case->const_expr == e1x);
  idl_delete_pstate(pstate);

  idl = "enum e1 { e11, e12 };\n"
        "union u1 switch(e1) { case e11: char c; };";
  pstate = NULL;
  ret = parse_string(idl, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (pstate, NULL);
  e1 = (const idl_enum_t *)pstate->root;
  CU_ASSERT_FATAL (idl_is_enum(e1));
  e1x = idl_next(e1->enumerators);
  CU_ASSERT_FATAL (idl_is_enumerator(e1x));
  u1 = idl_next(e1);
  CU_ASSERT_FATAL (idl_is_union(u1));
  CU_ASSERT_EQ_FATAL (idl_mask(u1->default_case), IDL_IMPLICIT_DEFAULT_CASE_LABEL);
  CU_ASSERT (u1->default_case && u1->default_case->const_expr == e1x);
  idl_delete_pstate(pstate);

  idl = "enum e1 { e11, e12 };\n"
        "union u1 switch(e1) { case e12: char c; default: long l; };";
  pstate = NULL;
  ret = parse_string(idl, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (pstate, NULL);
  e1 = (const idl_enum_t *)pstate->root;
  CU_ASSERT_FATAL (idl_is_enum(e1));
  e1x = e1->enumerators;
  CU_ASSERT_FATAL (idl_is_enumerator(e1x));
  u1 = idl_next(e1);
  CU_ASSERT_FATAL (idl_is_union(u1));
  c = idl_next(u1->cases);
  CU_ASSERT_FATAL (idl_is_case(c));
  cl = c->labels;
  CU_ASSERT_FATAL (idl_is_case_label(cl));
  CU_ASSERT_NEQ (cl->const_expr, NULL);
  CU_ASSERT_EQ_FATAL (idl_mask(u1->default_case), IDL_DEFAULT_CASE_LABEL);
  CU_ASSERT (u1->default_case && u1->default_case->const_expr == e1x);
  idl_delete_pstate(pstate);

  idl = "enum e1 { e11, e12 };\n"
        "union u1 switch(e1) { case e12: char c; case e11: long l; };";
  pstate = NULL;
  ret = parse_string(idl, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (pstate, NULL);
  e1 = (const idl_enum_t *)pstate->root;
  CU_ASSERT_FATAL (idl_is_enum(e1));
  e1x = idl_next(e1->enumerators);
  CU_ASSERT_FATAL (idl_is_enumerator(e1x));
  u1 = idl_next(e1);
  CU_ASSERT_FATAL (idl_is_union(u1));
  c = u1->cases;
  CU_ASSERT_FATAL (idl_is_case(c));
  cl = c->labels;
  CU_ASSERT_FATAL (idl_is_case_label(cl));
  CU_ASSERT_EQ (cl->const_expr, (void *) e1x);
  CU_ASSERT_EQ (idl_mask(u1->default_case), IDL_CASE_LABEL);
  CU_ASSERT_EQ (u1->default_case, (void *) cl);
  idl_delete_pstate(pstate);

  idl = "enum e1 { e11, e12 };\n"
        "union u1 switch(e1) { case e11: char c; case e12: long l; default: double d; };";
  pstate = NULL;
  ret = parse_string(idl, &pstate);
  CU_ASSERT_EQ (ret, IDL_RETCODE_SEMANTIC_ERROR);
  CU_ASSERT_EQ (pstate, NULL);
  idl_delete_pstate(pstate);
}

CU_Test(idl_union, default_discriminator_bitmask)
{
  idl_retcode_t ret;
  idl_pstate_t *pstate = NULL;
  const idl_bitmask_t *bm;
  const idl_union_t *u;
  const idl_literal_t *literal;
  const char *idl;

  idl = "bitmask bm { B0, B1 };\n"
        "union u switch(bm) { case B0: char c; default: long l; };";
  ret = parse_string(idl, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (pstate, NULL);
  bm = (const idl_bitmask_t *)pstate->root;
  CU_ASSERT_FATAL (idl_is_bitmask(bm));
  u = idl_next(bm);
  CU_ASSERT_FATAL (idl_is_union(u));
  CU_ASSERT_EQ_FATAL (idl_mask(u->default_case), IDL_DEFAULT_CASE_LABEL);
  CU_ASSERT_FATAL (u->default_case && u->default_case->const_expr);
  literal = u->default_case->const_expr;
  CU_ASSERT_FATAL (idl_is_literal(literal));
  CU_ASSERT_EQ_FATAL (idl_type(literal), IDL_BITMASK);
  CU_ASSERT_EQ (literal->value.uint64, 0u);
  idl_delete_pstate(pstate);

  idl = "bitmask bm { B0, B1 };\n"
        "union u switch(bm) { case 0: char z; case B0: char c; };";
  pstate = NULL;
  ret = parse_string(idl, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (pstate, NULL);
  bm = (const idl_bitmask_t *)pstate->root;
  CU_ASSERT_FATAL (idl_is_bitmask(bm));
  u = idl_next(bm);
  CU_ASSERT_FATAL (idl_is_union(u));
  CU_ASSERT_EQ_FATAL (idl_mask(u->default_case), IDL_IMPLICIT_DEFAULT_CASE_LABEL);
  CU_ASSERT_FATAL (u->default_case && u->default_case->const_expr);
  literal = u->default_case->const_expr;
  CU_ASSERT_FATAL (idl_is_literal(literal));
  CU_ASSERT_EQ_FATAL (idl_type(literal), IDL_BITMASK);
  CU_ASSERT_EQ (literal->value.uint64, 2u);
  idl_delete_pstate(pstate);
}

CU_Test(idl_union, default_discriminator_sparse_domains)
{
  static const struct {
    const char *type;
    const char *cases;
    idl_retcode_t result;
    int expected;
  } tests[] = {
    { "bitmask d { @position(2) A, @position(5) B };", "case 0: case A: char x; default: char y;", IDL_RETCODE_OK, 32 },
    { "bitmask d { @position(2) A, @position(5) B };", "case 0: case A: case B: case A|B: char x; default: char y;", IDL_RETCODE_SEMANTIC_ERROR, 0 },
    { "bitmask d { @position(2) A, @position(5) B };", "case 2: char x; default: char y;", IDL_RETCODE_SEMANTIC_ERROR, 0 },
    { "enum d { @value(5) A, @value(1) B, @value(3) C };", "case A: case B: char x; default: char y;", IDL_RETCODE_OK, 3 }
  };
  for (size_t i = 0; i < sizeof(tests)/sizeof(tests[0]); i++) {
    char idl[256];
    idl_snprintf(idl, sizeof(idl), "%s union u switch(d) { %s };", tests[i].type, tests[i].cases);
    idl_pstate_t *pstate = NULL;
    const idl_retcode_t ret = parse_string(idl, &pstate);
    CU_ASSERT_EQ (ret, tests[i].result);
    if (ret == IDL_RETCODE_OK) {
      const idl_union_t *u = idl_next(pstate->root);
      const void *label = u->default_case->const_expr;
      if (idl_is_enumerator(label))
        CU_ASSERT_EQ (((const idl_enumerator_t *)label)->value.value, tests[i].expected);
      else
        CU_ASSERT_EQ (((const idl_literal_t *)label)->value.uint64, (uint64_t)tests[i].expected);
      idl_delete_pstate(pstate);
    }
  }
}

CU_Test(idl_union, two_unions_one_enum)
{
  idl_retcode_t ret;
  idl_pstate_t *pstate = NULL;

  const char str[] = "enum aap { noot, mies };\n"
                     "union wim switch (aap) { case mies: double zus; };\n"
                     "union jet switch (aap) { case noot: double zus; };";

  ret = idl_create_pstate(0u, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  CU_ASSERT_NEQ_FATAL (pstate, NULL);
  ret = idl_parse_string(pstate, str);
  CU_ASSERT_EQ (ret, IDL_RETCODE_OK);
  idl_delete_pstate(pstate);
}

/* Type information lists the labels of a case sorted by the int32 that a
   type object holds for them (XTypes 1.3 Annex B), where earlier versions
   kept the declared order, so idlc warns once for each case in which the
   two differ */
static uint32_t union_label_order_warnings;

static bool count_union_label_order_warning(idl_warning_t warning)
{
  if (warning == IDL_WARN_UNION_LABEL_ORDER)
    union_label_order_warnings++;
  return false;
}

CU_Test(idl_union, label_order_warning)
{
  static const struct { const char *str; bool legacy; uint32_t warnings; } tests[] = {
    /* once, also if two topic types use the union */
    { "union u switch(long) { case 3: case 1: long a; case 2: short b; };\n"
      "struct s1 { u x; };\n"
      "struct s2 { u y; };", false, 1 },
    { "union u switch(long) { case 3: case 1: long a; case 2: short b; };", true, 0 },
    { "union u switch(long) { case 1: case 3: long a; case 2: short b; };", false, 0 },
    /* once for each case */
    { "union u switch(long) { case 3: case 1: long a; case 5: case 4: case 6: short b; };", false, 2 },
    /* enumerators by value */
    { "enum e { A, B, C };\n"
      "union u switch(e) { case B: case A: long a; case C: short b; };", false, 1 },
    { "enum e { @value(2) A, @value(1) B };\n"
      "union u switch(e) { case A: case B: long a; };", false, 1 },
    { "enum e { @value(2) A, @value(1) B };\n"
      "union u switch(e) { case B: case A: long a; };", false, 0 },
    /* the label of a uint32 is its bit pattern, so 0x80000000 comes first */
    { "union u switch(unsigned long) { case 1: case 0x80000000: long a; };", false, 1 },
    { "union u switch(unsigned long) { case 0x80000000: case 1: long a; };", false, 0 },
    /* an explicit default label is not in the type information */
    { "union u switch(long) { case 2: default: case 1: long a; case 3: short b; };", false, 1 },
    { "union u switch(long) { case 1: default: long a; case 2: short b; };", false, 0 },
    { "union u switch(long) { case 1: case 2: default: long a; case 0: short b; };", false, 0 },
    /* labels in separate cases are not reordered */
    { "union u switch(long) { case 2: long a; case 1: short b; };", false, 0 },
    /* code units of wide characters */
    { "union u switch(wchar) { case L'b': case L'a': long a; };", false, 1 },
    { "union u switch(wchar) { case L'\\uffff': case 'a': long a; };", false, 1 },
    { "union u switch(wchar) { case L'b': case L'a': long a; };", true, 0 }
  };
  for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
    idl_pstate_t *pstate = NULL;
    idl_retcode_t ret = idl_create_pstate(IDL_FLAG_ANNOTATIONS | IDL_FLAG_EXTENDED_DATA_TYPES, NULL, &pstate);
    CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
    CU_ASSERT_NEQ_FATAL (pstate, NULL);
    pstate->config.legacy_union_label_order = tests[i].legacy;
    pstate->track_warning = &count_union_label_order_warning;
    union_label_order_warnings = 0;
    ret = idl_parse_string(pstate, tests[i].str);
    CU_ASSERT_EQ (ret, IDL_RETCODE_OK);
    printf ("%s: %"PRIu32" warnings\n", tests[i].str, union_label_order_warnings);
    CU_ASSERT_EQ (union_label_order_warnings, tests[i].warnings);
    idl_delete_pstate(pstate);
  }
}

/* A wide character label is a wide character literal, or a character
   literal, which is ISO 8859-1 and so the same code point, or a constant of
   either. The value is a UTF-16 code unit, which cannot be a surrogate. */
CU_Test(idl_union, wide_character_labels)
{
  static const struct {
    const char *idl;
    idl_retcode_t result;
    int64_t values[3];
  } tests[] = {
    { "union u switch(wchar) { case L'a': case 'b': case L'\\x41': long a; };", IDL_RETCODE_OK, { 0x61, 0x62, 0x41 } },
    { "union u switch(wchar) { case L'\\u20ac': case L'\\uffff': case L'\\0': long a; };", IDL_RETCODE_OK, { 0x20ac, 0xffff, 0 } },
    { "union u switch(wchar) { case L'\xc3\xa9': case '\xe9': long a; };", IDL_RETCODE_SEMANTIC_ERROR, { 0 } },
    { "union u switch(wchar) { case L'\xe2\x82\xac': case L'\\377': case L'\\n': long a; };", IDL_RETCODE_OK, { 0x20ac, 0xff, 0x0a } },
    { "typedef wchar w; const w c = L'\\ud7ff'; union u switch(w) { case c: case L'\\ue000': long a; };", IDL_RETCODE_OK, { 0xd7ff, 0xe000 } },
    { "union u switch(wchar) { case L'\\u20ac': case L'\\u20AC': long a; };", IDL_RETCODE_SEMANTIC_ERROR, { 0 } },
    /* not a wide character literal */
    { "union u switch(wchar) { case 1: long a; };", IDL_RETCODE_ILLEGAL_EXPRESSION, { 0 } },
    { "union u switch(wchar) { case L'a' + 1: long a; };", IDL_RETCODE_ILLEGAL_EXPRESSION, { 0 } },
    { "union u switch(wchar) { case \"a\": long a; };", IDL_RETCODE_ILLEGAL_EXPRESSION, { 0 } },
    { "union u switch(char) { case L'a': long a; };", IDL_RETCODE_ILLEGAL_EXPRESSION, { 0 } },
    /* not a single valid code unit */
    { "union u switch(wchar) { case L'\\ud800': long a; };", IDL_RETCODE_SYNTAX_ERROR, { 0 } },
    { "union u switch(wchar) { case L'\\udfff': long a; };", IDL_RETCODE_SYNTAX_ERROR, { 0 } },
    { "union u switch(wchar) { case L'\\xd800': long a; };", IDL_RETCODE_SYNTAX_ERROR, { 0 } },
    { "union u switch(wchar) { case L'ab': long a; };", IDL_RETCODE_SYNTAX_ERROR, { 0 } },
    { "union u switch(wchar) { case L'': long a; };", IDL_RETCODE_SYNTAX_ERROR, { 0 } },
    { "union u switch(wchar) { case L'\\u': long a; };", IDL_RETCODE_SYNTAX_ERROR, { 0 } },
    { "union u switch(wchar) { case L'\\q': long a; };", IDL_RETCODE_SYNTAX_ERROR, { 0 } },
    { "union u switch(wchar) { case L'\xf0\x9f\x98\x80': long a; };", IDL_RETCODE_SYNTAX_ERROR, { 0 } },
    { "union u switch(wchar) { case L'\xc0\x80': long a; };", IDL_RETCODE_SYNTAX_ERROR, { 0 } },
    { "union u switch(wchar) { case L'\xff': long a; };", IDL_RETCODE_SYNTAX_ERROR, { 0 } },
    { "union u switch(wchar) { case L'a: long a; };", IDL_RETCODE_SYNTAX_ERROR, { 0 } }
  };
  for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
    idl_pstate_t *pstate = NULL;
    printf("%s\n", tests[i].idl);
    const idl_retcode_t ret = parse_string(tests[i].idl, &pstate);
    CU_ASSERT_EQ (ret, tests[i].result);
    if (ret != IDL_RETCODE_OK)
      continue;
    const idl_union_t *u = (const idl_union_t *)pstate->root;
    while (!idl_is_union(u))
      u = idl_next(u);
    size_t n = 0;
    for (const idl_case_label_t *cl = u->cases->labels; cl; cl = idl_next(cl), n++) {
      CU_ASSERT_FATAL (n < sizeof(tests[i].values) / sizeof(tests[i].values[0]));
      CU_ASSERT_EQ (idl_case_label_intvalue(cl), tests[i].values[n]);
      int32_t label;
      CU_ASSERT (idl_case_label_typeobject_value(u->switch_type_spec->type_spec, cl, &label));
      CU_ASSERT_EQ (label, (int32_t)tests[i].values[n]);
    }
    idl_delete_pstate(pstate);
  }
}

/* An error in a union with a bitmask discriminator leaves the labels that
   name bit values unevaluated, which must not be mistaken for a corrupt
   tree when they are deleted */
CU_Test(idl_union, bitmask_switch_errors)
{
  static const struct { const char *idl; idl_retcode_t result; } tests[] = {
    /* an annotation error on a case */
    { "@bit_bound(8) bitmask bm { F0, F1 };\n"
      "union u switch (bm) { case F0: long a; case F1: @optional long b; };", IDL_RETCODE_SEMANTIC_ERROR },
    /* a bit position the bit bound does not allow */
    { "@bit_bound(32) bitmask bm { @position(31) F31, F0 };\n"
      "union u switch (bm) { case F31: long a; };", IDL_RETCODE_OUT_OF_RANGE },
    { "@bit_bound(8) bitmask bm { F0, F1 };\n"
      "union u switch (bm) { case F0: long a; case F1: long b; };", IDL_RETCODE_OK }
  };
  for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
    idl_pstate_t *pstate = NULL;
    printf("%s\n", tests[i].idl);
    const idl_retcode_t ret = parse_string(tests[i].idl, &pstate);
    CU_ASSERT_EQ (ret, tests[i].result);
    if (ret == IDL_RETCODE_OK)
      idl_delete_pstate(pstate);
  }
}
