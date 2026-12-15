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

#include "idl/processor.h"

#include "CUnit/Test.h"

struct trace {
  char buf[1024];
  size_t pos;
  idl_retcode_t array_signal;
};

static void trace_append (struct trace *trace, const char *prefix, const char *name)
{
  int n = snprintf (trace->buf + trace->pos, sizeof (trace->buf) - trace->pos, "%s%s%s", trace->pos ? " " : "", prefix, name);
  CU_ASSERT_FATAL (n > 0 && (size_t) n < sizeof (trace->buf) - trace->pos);
  trace->pos += (size_t) n;
}

/* Records the declarators, structs and base types that the visitor reaches,
   a revisit with a leading '/', and asks for the element of every array */
static idl_retcode_t trace_node (const idl_pstate_t *pstate, bool revisit, const idl_path_t *path, const void *node, void *user_data)
{
  struct trace *trace = user_data;
  (void) pstate;
  (void) path;
  const char *name;
  if (idl_is_declarator (node) || idl_is_struct (node))
    name = idl_identifier (node);
  else if (idl_is_base_type (node))
    name = "long";
  else
    name = "?";
  trace_append (trace, revisit ? "/" : "", name);
  if (revisit)
    return IDL_RETCODE_OK;
  if (idl_is_declarator (node) && (idl_is_array (node) || idl_is_array (idl_strip (idl_type_spec (node), IDL_STRIP_ALIASES | IDL_STRIP_FORWARD))))
    return trace->array_signal | IDL_VISIT_REVISIT;
  return IDL_RETCODE_OK;
}

static void visit_struct (const char *idl, idl_retcode_t array_signal, const char *expected)
{
  idl_pstate_t *pstate = NULL;
  idl_retcode_t ret = idl_create_pstate (IDL_FLAG_ANNOTATIONS, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  ret = idl_parse_string (pstate, idl);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);

  /* the struct to visit is the last declaration */
  const idl_node_t *node = pstate->root;
  while (idl_next (node))
    node = idl_next (node);
  CU_ASSERT_FATAL (idl_is_struct (node));

  idl_visitor_t visitor;
  memset (&visitor, 0, sizeof (visitor));
  visitor.visit = IDL_DECLARATOR | IDL_STRUCT | IDL_BASE_TYPE;
  visitor.accept[IDL_ACCEPT] = &trace_node;
  struct trace trace = { .pos = 0, .array_signal = array_signal };
  ret = idl_visit (pstate, node, &visitor, &trace);
  CU_ASSERT_EQ (ret, IDL_RETCODE_OK);
  CU_ASSERT_STREQ (trace.buf, expected);
  idl_delete_pstate (pstate);
}

static const char arrays_idl[] =
  "typedef long l;\n"
  "typedef long i2[2];\n"
  "typedef i2 i2b;\n"
  "typedef i2 i2x3[3];\n"
  "typedef l la[2];\n"
  "@final struct e { long w; };\n"
  "typedef e e2[2];\n"
  "@final struct s {\n"
  "  i2 a[3];\n"
  "  i2b b[4];\n"
  "  i2x3 c;\n"
  "  long d[3][2];\n"
  "  la e[2];\n"
  "  l f[2];\n"
  "  e2 g;\n"
  "};\n";

/* An array of a typedef'd array is an array of arrays: the element of each
   level is visited, and is the declarator of the typedef'd array of the
   next level if there is one. Aliases of other types are stripped, and a
   multi-dimensional array is one array. */
CU_Test (idl_visit, array_element)
{
  visit_struct (arrays_idl, IDL_VISIT_ARRAY_ELEMENT,
    "s"
    " a i2 long /i2 /a"
    " b i2 long /i2 /b"
    " c i2 long /i2 /c"
    " d long /d"
    " e la long /la /e"
    " f long /f"
    " g e w /g");
}

/* Visiting the unaliased type specifier instead goes straight to the
   innermost element */
CU_Test (idl_visit, unalias_type_spec)
{
  visit_struct (arrays_idl, IDL_VISIT_TYPE_SPEC | IDL_VISIT_UNALIAS_TYPE_SPEC,
    "s"
    " a long /a"
    " b long /b"
    " c long /c"
    " d long /d"
    " e long /e"
    " f long /f"
    " g e w /g");
}
