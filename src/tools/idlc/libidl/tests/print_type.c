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
#include <stdlib.h>
#include <string.h>

#include "idl/processor.h"
#include "idl/print.h"

#include "CUnit/Test.h"

/* Parses STR, of which the last definition must be a struct, and checks the
   names that print_type gives the types of its members against EXPECTED */
static void check_member_type_names(const char *str, const char **expected)
{
  idl_pstate_t *pstate = NULL;
  idl_retcode_t ret = idl_create_pstate(0u, NULL, &pstate);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  ret = idl_parse_string(pstate, str);
  CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
  const idl_node_t *last = pstate->root;
  while (idl_next(last))
    last = idl_next(last);
  const idl_struct_t *s = (const idl_struct_t *)last;
  CU_ASSERT_FATAL (idl_is_struct(s));
  const idl_member_t *m = s->members;
  for (size_t i = 0; expected[i]; i++, m = idl_next(m)) {
    CU_ASSERT_NEQ_FATAL (m, NULL);
    char *name = NULL;
    CU_ASSERT_FATAL (IDL_PRINT(&name, print_type, m->type_spec) >= 0);
    CU_ASSERT_STREQ (name, expected[i]);
    free(name);
  }
  CU_ASSERT_EQ (m, NULL);
  idl_delete_pstate(pstate);
}

CU_Test(idl_print_type, nested_sequences)
{
  static const char str[] =
    "struct T { long x; };\n"
    "typedef sequence<T> TS;\n"
    "struct S {\n"
    "  sequence<long> a;\n"
    "  sequence<sequence<string<5>, 3> > b;\n"
    "  sequence<sequence<sequence<T>, 2> > c;\n"
    "  sequence<sequence<TS> > d;\n"
    "  sequence<sequence<sequence<wstring> > > e;\n"
    "};\n";
  static const char *expected[] = {
    "dds_sequence_long",
    "dds_sequence_sequence_dds_sequence_string5",
    "dds_sequence_sequence_sequence_dds_sequence_sequence_dds_sequence_T",
    "dds_sequence_sequence_dds_sequence_TS",
    "dds_sequence_sequence_sequence_dds_sequence_sequence_dds_sequence_wstring",
    NULL
  };
  check_member_type_names(str, expected);
}

/* The name of an anonymous sequence includes that of the sequence that is
   its element, which printing must not compute again at every level */
CU_Test(idl_print_type, deeply_nested_sequences, .timeout = 30)
{
  enum { depth = 40 };
  char str[1024], *name = malloc(16384), *tmp = malloc(16384);
  CU_ASSERT_NEQ_FATAL (name, NULL);
  CU_ASSERT_NEQ_FATAL (tmp, NULL);
  size_t pos = (size_t)snprintf(str, sizeof(str), "struct S { ");
  for (int i = 0; i < depth; i++)
    pos += (size_t)snprintf(str + pos, sizeof(str) - pos, "sequence<");
  pos += (size_t)snprintf(str + pos, sizeof(str) - pos, "long");
  for (int i = 0; i < depth; i++)
    pos += (size_t)snprintf(str + pos, sizeof(str) - pos, "> ");
  (void)snprintf(str + pos, sizeof(str) - pos, "m; };");
  /* sequence<...<long>...> at depth d is "dds_sequence_", d - 1 times
     "sequence_", and the name of the one at depth d - 1 */
  (void)snprintf(name, 16384, "dds_sequence_long");
  for (int d = 2; d <= depth; d++) {
    pos = (size_t)snprintf(tmp, 16384, "dds_sequence_");
    for (int i = 1; i < d; i++)
      pos += (size_t)snprintf(tmp + pos, 16384 - pos, "sequence_");
    (void)snprintf(tmp + pos, 16384 - pos, "%s", name);
    char *swap = name; name = tmp; tmp = swap;
  }
  const char *expected[] = { name, NULL };
  check_member_type_names(str, expected);
  free(name);
  free(tmp);
}
