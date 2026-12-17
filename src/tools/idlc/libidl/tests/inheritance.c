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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "idl/processor.h"
#include "dds/ddsc/dds_opcodes.h"

#include "CUnit/Test.h"

static idl_retcode_t
parse_string(uint32_t flags, const char *str, idl_pstate_t **pstatep)
{
  idl_pstate_t *pstate = NULL;
  idl_retcode_t ret;

  if ((ret = idl_create_pstate(flags, NULL, &pstate)) != IDL_RETCODE_OK)
    return ret;
  ret = idl_parse_string(pstate, str);
  if (ret != IDL_RETCODE_OK)
    idl_delete_pstate(pstate);
  else
    *pstatep = pstate;
  return ret;
}

typedef struct inherit_spec_test {
  const char *str;
  idl_retcode_t parse_ret;
  idl_extensibility_t base_ext;
  idl_extensibility_t inh_ext;
} inherit_spec_test_t;

static void
test_inheritance(inherit_spec_test_t test) {
  idl_pstate_t *pstate = NULL;
  idl_retcode_t ret = parse_string(IDL_FLAG_ANNOTATIONS, test.str, &pstate);
  CU_ASSERT_EQ (test.parse_ret, ret);
  if (test.parse_ret != IDL_RETCODE_OK) {
    CU_ASSERT_EQ (pstate, NULL);
  } else if (ret == IDL_RETCODE_OK) {
    CU_ASSERT_NEQ_FATAL (pstate, NULL);

    idl_struct_t *base = (idl_struct_t*)pstate->root;
    idl_struct_t *derived = (idl_struct_t*)idl_next(base);

    CU_ASSERT_FATAL (idl_is_struct(base) && idl_is_struct(derived));

    CU_ASSERT_STREQ (idl_identifier(base), "base");
    CU_ASSERT_EQ (base->extensibility.value, test.base_ext);

    CU_ASSERT_STREQ (idl_identifier(derived), "derived");
    CU_ASSERT_EQ (derived->extensibility.value, test.inh_ext);

    CU_ASSERT (derived->inherit_spec && derived->inherit_spec->base == base);

    idl_delete_pstate(pstate);
  }
}

CU_Test(idl_inheritance, extensibility)
{
  static const inherit_spec_test_t tests[] = {
    {"struct base { char c; };\n"
     "struct derived : base { char d; };",                             IDL_RETCODE_OK,             IDL_FINAL, IDL_FINAL}, //base sanity check
    {"@extensibility(MUTABLE) struct base { char c; };\n"
     "struct derived : base { char d; };",                             IDL_RETCODE_OK,             IDL_MUTABLE, IDL_MUTABLE}, //implicit extensibility sanity check
    {"@extensibility(MUTABLE) struct base { char c; };\n"
     "@extensibility(MUTABLE) struct derived : base { char d; };",     IDL_RETCODE_OK,             IDL_MUTABLE, IDL_MUTABLE}, //explicit extensibility sanity check
    {"struct base { char c; };\n"
     "@extensibility(APPENDABLE) struct derived : base { char d; };",  IDL_RETCODE_SEMANTIC_ERROR, IDL_FINAL, IDL_FINAL}, //extensibility clash (implicit)
    {"@extensibility(FINAL) struct base { char c; };\n"
     "@extensibility(MUTABLE) struct derived : base { char d; };",     IDL_RETCODE_SEMANTIC_ERROR, IDL_FINAL, IDL_FINAL} //extensibility clash (explicit)
  };

  for (size_t i = 0; i < sizeof(tests)/sizeof(tests[0]); i++) {
    test_inheritance(tests[i]);
  }
}

CU_Test(idl_inheritance, members)
{
  static const inherit_spec_test_t tests[] = {
    {"struct base { @key char c; char d; };\n"
     "struct derived : base { char e, f; };",       IDL_RETCODE_OK,             IDL_FINAL, IDL_FINAL}, //base sanity check
    {"struct base { char c, d; };\n"
     "struct derived : base { string d, e; };",     IDL_RETCODE_SEMANTIC_ERROR, IDL_FINAL, IDL_FINAL}, //member name clash
    {"struct base { @key char c, d; };\n"
     "struct derived : base { @key char e, f; };",  IDL_RETCODE_SEMANTIC_ERROR, IDL_FINAL, IDL_FINAL}, //extending key values needs -f derived-keys
    {"struct base { char x; };\n"
     "struct derived : base { char y; };\n"
     "struct c : derived { char z; };",             IDL_RETCODE_OK,             IDL_FINAL, IDL_FINAL}, //three levels sanity check
    {"struct base { char x; };\n"
     "struct derived : base { char y; };\n"
     "struct c : derived { char x; };",             IDL_RETCODE_SEMANTIC_ERROR, IDL_FINAL, IDL_FINAL}, //member name clash with a grandparent
    {"struct base { char x; };\n"
     "struct derived : base { char X; };",          IDL_RETCODE_SEMANTIC_ERROR, IDL_FINAL, IDL_FINAL}, //identifiers collide regardless of case
    {"struct base { char x; };\n"
     "struct derived : base { char y; };\n"
     "struct c : derived { char X; };",             IDL_RETCODE_SEMANTIC_ERROR, IDL_FINAL, IDL_FINAL} //also with a grandparent
  };

  for (size_t i = 0; i < sizeof(tests)/sizeof(tests[0]); i++) {
    test_inheritance(tests[i]);
  }
}

/* Key members declared in a derived struct, through @key or #pragma keylist,
   need -f derived-keys; key members of the base named for the derived
   struct do not */
static const char *find_key_members(const idl_pstate_t *pstate, char *buf, size_t size)
{
  size_t pos = 0;
  buf[0] = '\0';
  for (const idl_node_t *n = pstate->root; n; n = idl_next(n)) {
    if (!idl_is_struct(n))
      continue;
    const idl_member_t *m;
    const idl_declarator_t *d;
    IDL_FOREACH(m, ((const idl_struct_t *)n)->members) {
      if (!m->key.value)
        continue;
      IDL_FOREACH(d, m->declarators) {
        int cnt = snprintf(buf + pos, size - pos, "%s%s.%s", pos ? " " : "", idl_identifier(n), idl_identifier(d));
        assert(cnt > 0 && (size_t)cnt < size - pos);
        pos += (size_t)cnt;
      }
    }
  }
  return buf;
}

CU_Test(idl_inheritance, derived_keys)
{
  static const struct {
    const char *str;
    uint32_t flags;
    bool refused; /* without -f derived-keys */
    const char *keys;
  } tests[] = {
    { "struct base { char c; };\n"
      "struct derived : base { @key char e, f; };",
      IDL_FLAG_ANNOTATIONS, true, "derived.e derived.f" },
    { "struct base { @key char c, d; };\n"
      "struct derived : base { @key char e, f; };",
      IDL_FLAG_ANNOTATIONS, true, "base.c base.d derived.e derived.f" },
    { "struct base { char x; };\n"
      "struct derived : base { char y; };\n"
      "struct c : derived { @key char z; };",
      IDL_FLAG_ANNOTATIONS, true, "c.z" },
    { "struct base { char x; };\n"
      "struct derived : base { @key char y; };\n"
      "struct c : derived { char z; };",
      IDL_FLAG_ANNOTATIONS, true, "derived.y" },
    { "struct base { char c; };\n"
      "struct derived : base { char e; char f; };\n"
      "#pragma keylist derived f\n",
      0, true, "derived.f" },
    { "struct base { char c; };\n"
      "struct derived : base { char e; char f; };\n"
      "#pragma keylist derived c f\n",
      0, true, "base.c derived.f" },
    { "struct base { char c; };\n"
      "struct derived : base { char e; char f; };\n"
      "struct outer { derived o; };\n"
      "#pragma keylist outer o.e\n",
      0, true, "derived.e outer.o" },
    { "struct base { char c; };\n"
      "struct derived : base { char e; char f; };\n"
      "#pragma keylist derived c\n",
      0, false, "base.c" },
    /* #pragma keylist sets the key flag of a member, so naming one of the
       declarators of a member makes all of them keys, and each is refused */
    { "struct base { char c; };\n"
      "struct derived : base { char e, f; };\n"
      "#pragma keylist derived e\n",
      0, true, "derived.e derived.f" },
    { "struct base { @key char c; };\n"
      "struct derived : base { char e; };",
      IDL_FLAG_ANNOTATIONS, false, "base.c" }
  };

  for (size_t i = 0; i < sizeof(tests)/sizeof(tests[0]); i++) {
    for (int derived_keys = 0; derived_keys <= 1; derived_keys++) {
      idl_pstate_t *pstate = NULL;
      idl_retcode_t ret;
      ret = idl_create_pstate(tests[i].flags, NULL, &pstate);
      CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
      if (derived_keys)
        pstate->config.flags |= IDL_FLAG_DERIVED_KEYS;
      ret = idl_parse_string(pstate, tests[i].str);
      printf("%s\n-f derived-keys: %s, ret %d\n", tests[i].str, derived_keys ? "yes" : "no", (int)ret);
      if (tests[i].refused && !derived_keys) {
        CU_ASSERT_EQ (ret, IDL_RETCODE_SEMANTIC_ERROR);
      } else {
        char buf[200];
        CU_ASSERT_EQ_FATAL (ret, IDL_RETCODE_OK);
        CU_ASSERT_STREQ (find_key_members(pstate, buf, sizeof(buf)), tests[i].keys);
      }
      idl_delete_pstate(pstate);
    }
  }
}

CU_Test(idl_inheritance, empty_structs)
{
  static struct {
    const char *str;
    uint32_t ids;
  } tests[] = {
    { "struct s1 { }; struct s2 : s1 { char c1; }; struct sx : s2 { char c2; };", 2 },
    { "struct s1 { char c1; }; struct s2 : s1 { }; struct s3 : s2 { }; struct sx : s3 { char c2; };", 2 },
    { "struct s1 { }; struct s2 : s1 { char c1; }; struct s3 : s2 { }; struct sx : s3 { char c2; };", 2 },
    { "struct s1 { char c1; }; struct s2 : s1 { char c2; }; struct sx : s2 { };", 2 },
    { "struct sx { };", 0 },
    { "struct s1 { }; struct s2 : s1 { }; struct sx : s2 { };", 0 }
  };

  for (size_t i=0, n=sizeof(tests)/sizeof(tests[0]); i < n; i++) {
    uint32_t fields = 0, ids = tests[i].ids;
    idl_retcode_t ret;
    idl_pstate_t *pstate = NULL;
    ret = idl_create_pstate(0, NULL, &pstate);
    CU_ASSERT_EQ (ret, IDL_RETCODE_OK);
    CU_ASSERT_NEQ_FATAL (pstate, NULL);
    ret = idl_parse_string(pstate, tests[i].str);
    CU_ASSERT_EQ (ret, IDL_RETCODE_OK);
    CU_ASSERT_NEQ_FATAL (pstate->root, NULL);
    const idl_struct_t *s = (idl_struct_t *)pstate->root;
    // search for struct by name
    while (s && !(idl_is_struct(s) && strcmp(idl_identifier(s), "sx") == 0))
      s = idl_next(s);
    // recurse down
    CU_ASSERT_NEQ (s, NULL);
    while (s) {
      for (const idl_member_t *m = s->members; m; m = idl_next(m)) {
        for (const idl_declarator_t *d = m->declarators; d; d = idl_next(d)) {
          if (ids) {
            ids--;
            CU_ASSERT_EQ (d->id.value, ids);
          }
          fields++;
        }
      }
      s = s->inherit_spec ? s->inherit_spec->base : NULL;
    }
    CU_ASSERT_EQ (ids, 0);
    CU_ASSERT_EQ (fields, tests[i].ids);
    idl_delete_pstate(pstate);
  }
}

/* Writes a chain of NBASES + 1 structs, each deriving from the previous,
   through a typedef if VIA_TYPEDEF */
static char *inheritance_chain(int nbases, bool via_typedef)
{
  const size_t size = (size_t)(nbases + 1) * 80;
  char *str = malloc(size);
  size_t pos = 0;
  if (str == NULL)
    return NULL;
  pos += (size_t)snprintf(str + pos, size - pos, "struct s0 { long m0; };\n");
  for (int i = 1; i <= nbases; i++) {
    if (via_typedef)
      pos += (size_t)snprintf(str + pos, size - pos, "typedef s%d t%d; struct s%d : t%d { long m%d; };\n", i - 1, i - 1, i, i - 1, i);
    else
      pos += (size_t)snprintf(str + pos, size - pos, "struct s%d : s%d { long m%d; };\n", i, i - 1, i);
  }
  return str;
}

/* Cyclone DDS limits the number of base types of a struct */
CU_Test(idl_inheritance, depth)
{
  for (int via_typedef = 0; via_typedef <= 1; via_typedef++) {
    for (int nbases = DDS_MAX_INHERITANCE_DEPTH - 1; nbases <= DDS_MAX_INHERITANCE_DEPTH + 1; nbases++) {
      char *str = inheritance_chain(nbases, via_typedef);
      CU_ASSERT_NEQ_FATAL (str, NULL);
      idl_pstate_t *pstate = NULL;
      idl_retcode_t ret = parse_string(IDL_FLAG_ANNOTATIONS, str, &pstate);
      printf("%d base types%s: %d\n", nbases, via_typedef ? " through typedefs" : "", (int)ret);
      CU_ASSERT_EQ (ret, (nbases <= DDS_MAX_INHERITANCE_DEPTH) ? IDL_RETCODE_OK : IDL_RETCODE_SEMANTIC_ERROR);
      if (ret == IDL_RETCODE_OK)
        idl_delete_pstate(pstate);
      free(str);
    }
  }
}
