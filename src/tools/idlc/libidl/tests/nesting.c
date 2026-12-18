// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "idl/processor.h"
#include "dds/ddsc/dds_opcodes.h"

#include "CUnit/Theory.h"

struct buf {
  char *str;
  size_t len, size;
};

static void append(struct buf *b, const char *fmt, ...)
{
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(NULL, 0, fmt, ap);
  va_end(ap);
  CU_ASSERT_FATAL(n >= 0);
  if (b->len + (size_t)n + 1 > b->size) {
    b->size = 2 * (b->len + (size_t)n + 1);
    b->str = realloc(b->str, b->size);
    CU_ASSERT_NEQ_FATAL(b->str, NULL);
  }
  va_start(ap, fmt);
  (void)vsnprintf(b->str + b->len, b->size - b->len, fmt, ap);
  va_end(ap);
  b->len += (size_t)n;
}

enum nesting_kind {
  NK_MEMBER,        /* struct with a member of the previous type */
  NK_INHERIT,       /* struct deriving from the previous one */
  NK_INHERIT_ALIAS, /* struct deriving from the previous one through a typedef */
  NK_UNION_CASE,    /* union with a case of the previous type */
  NK_UNION_DISC,    /* union with a discriminator, an alias of an alias ... of long */
  NK_ALIAS,         /* typedef of the previous type */
  NK_SEQUENCE,      /* struct with a sequence of the previous type, 2 levels */
  NK_ARRAY,         /* struct with an array of the previous type, 2 levels */
  NK_ALIAS_ARRAY,   /* typedef of an array of the previous type, 2 levels */
  NK_RECURSIVE      /* a ring of structs, each containing a sequence of the next */
};

/* IDL of which the last type nests exactly DEPTH types deep, see
   DDS_MAX_TYPE_NESTING_DEPTH */
static char *nesting_idl(enum nesting_kind kind, int depth)
{
  struct buf b = { NULL, 0, 0 };
  int i;
  switch (kind) {
    case NK_UNION_DISC:
      append(&b, "typedef long a1;\n");
      for (i = 2; i < depth; i++)
        append(&b, "typedef a%d a%d;\n", i - 1, i);
      append(&b, "union top switch (a%d) { case 1: long m; };\n", depth - 1);
      return b.str;
    case NK_RECURSIVE: {
      /* a ring of k structs and their sequences is one component of 2k
         types, a long member makes it 2k deep, a member of a struct type
         2k + 1 */
      const int k = depth / 2;
      append(&b, "struct leaf { long m; };\n");
      for (i = 0; i < k; i++)
        append(&b, "struct r%d;\n", i);
      for (i = 0; i < k; i++)
        append(&b, "struct r%d { sequence<r%d> n; %s x; };\n", i, (i + 1) % k, (depth % 2) ? "leaf" : "long");
      return b.str;
    }
    default:
      break;
  }
  const int step = (kind == NK_SEQUENCE || kind == NK_ARRAY || kind == NK_ALIAS_ARRAY) ? 2 : 1;
  int d = 1; /* depth of t<i> */
  i = 0;
  append(&b, "struct t0 { long m; };\n");
  if ((depth - d) % step != 0) {
    append(&b, "struct t1 { t0 m; };\n");
    d++;
    i++;
  }
  for (; d < depth; d += step, i++) {
    switch (kind) {
      case NK_MEMBER: append(&b, "struct t%d { t%d m; };\n", i + 1, i); break;
      case NK_INHERIT: append(&b, "struct t%d : t%d { long m%d; };\n", i + 1, i, i + 1); break;
      case NK_INHERIT_ALIAS: append(&b, "typedef t%d a%d; struct t%d : a%d { long m%d; };\n", i, i, i + 1, i, i + 1); break;
      case NK_UNION_CASE: append(&b, "union t%d switch (long) { case 1: t%d m; };\n", i + 1, i); break;
      case NK_ALIAS: append(&b, "typedef t%d t%d;\n", i, i + 1); break;
      case NK_SEQUENCE: append(&b, "struct t%d { sequence<t%d> m; };\n", i + 1, i); break;
      case NK_ARRAY: append(&b, "struct t%d { t%d m[2]; };\n", i + 1, i); break;
      case NK_ALIAS_ARRAY: append(&b, "typedef t%d t%d[2];\n", i, i + 1); break;
      case NK_UNION_DISC: case NK_RECURSIVE: CU_FAIL_FATAL("unreachable"); break;
    }
  }
  return b.str;
}

static idl_retcode_t parse(const char *str)
{
  idl_pstate_t *pstate = NULL;
  idl_retcode_t ret;
  if ((ret = idl_create_pstate(IDL_FLAG_ANNOTATIONS, NULL, &pstate)) != IDL_RETCODE_OK)
    return ret;
  ret = idl_parse_string(pstate, str);
  idl_delete_pstate(pstate);
  return ret;
}

CU_TheoryDataPoints(idl_nesting, depth) = {
  CU_DataPoints(enum nesting_kind,
    NK_MEMBER, NK_INHERIT, NK_INHERIT_ALIAS, NK_UNION_CASE, NK_UNION_DISC,
    NK_ALIAS, NK_SEQUENCE, NK_ARRAY, NK_ALIAS_ARRAY, NK_RECURSIVE)
};

CU_Theory((enum nesting_kind kind), idl_nesting, depth)
{
  for (int depth = DDS_MAX_TYPE_NESTING_DEPTH - 1; depth <= DDS_MAX_TYPE_NESTING_DEPTH + 1; depth++) {
    char *str = nesting_idl(kind, depth);
    const idl_retcode_t ret = parse(str);
    CU_ASSERT_EQ(ret, (depth <= DDS_MAX_TYPE_NESTING_DEPTH) ? IDL_RETCODE_OK : IDL_RETCODE_SEMANTIC_ERROR);
    free(str);
  }
}

/* A long chain is refused without following it all the way down */
CU_Test(idl_nesting, long_chain)
{
  struct buf b = { NULL, 0, 0 };
  append(&b, "struct s0 { long m; };\n");
  for (int i = 1; i < 400; i++)
    append(&b, "struct s%d { s%d m; };\n", i, i - 1);
  CU_ASSERT_EQ(parse(b.str), IDL_RETCODE_SEMANTIC_ERROR);
  free(b.str);
}

/* Recursive types are fine, also through a typedef of a sequence */
CU_Test(idl_nesting, recursive)
{
  CU_ASSERT_EQ(parse("struct r; struct r { sequence<r> a; long b; }; typedef r top;"), IDL_RETCODE_OK);
  CU_ASSERT_EQ(parse("struct r; typedef sequence<r> rs; struct r { rs a; sequence<r> b; };"), IDL_RETCODE_OK);
}
