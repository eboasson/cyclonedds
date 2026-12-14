// Copyright(c) 2026 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <string.h>

#include "CUnit/Theory.h"
#include "dds/dds.h"
#include "dds/ddsrt/string.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "ddsi__typewrap.h"
#include "ddsi__xt_impl.h"
#include "test_util.h"
#include "typewrap_common.h"

/* Union rules in the assignability check, on unions built directly from a
   description of their cases */

enum case_type { CT_LONG, CT_SHORT, CT_FLOAT, CT_INT64, CT_STRING, CT_STRING10, CT_STRING20, CT_NTYPES };

#define MAX_CASES 4
#define MAX_LABELS 4

struct case_spec {
  const char *name;
  uint32_t id;
  bool is_default;
  uint32_t n_labels;
  int32_t labels[MAX_LABELS];
  enum case_type type;
};

struct union_spec {
  uint32_t n_cases;
  struct case_spec cases[MAX_CASES];
};

/* Case NAME with member id ID, type T and one or two labels, or as the
   default member, with or without a label of its own */
#define C1(name, id, l, t) { name, id, false, 1, { l }, t }
#define C2(name, id, l, ll, t) { name, id, false, 2, { l, ll }, t }
#define CD(name, id, t) { name, id, true, 0, { 0 }, t }
#define CD1(name, id, l, t) { name, id, true, 1, { l }, t }

struct test_union {
  struct ddsi_type type;
  struct xt_union_member members[MAX_CASES];
  int32_t labels[MAX_CASES][MAX_LABELS];
};

static struct ddsi_type case_types[CT_NTYPES];

static void init_case_types (void)
{
  static const DDS_XTypes_TypeKind kinds[CT_NTYPES] = {
    [CT_LONG] = DDS_XTypes_TK_INT32, [CT_SHORT] = DDS_XTypes_TK_INT16, [CT_FLOAT] = DDS_XTypes_TK_FLOAT32,
    [CT_INT64] = DDS_XTypes_TK_INT64, [CT_STRING] = DDS_XTypes_TK_STRING8, [CT_STRING10] = DDS_XTypes_TK_STRING8,
    [CT_STRING20] = DDS_XTypes_TK_STRING8
  };
  static const uint8_t bounds[CT_NTYPES] = { [CT_STRING10] = 10, [CT_STRING20] = 20 };
  for (int i = 0; i < CT_NTYPES; i++)
  {
    case_types[i] = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE, ._d = kinds[i] } };
    if (kinds[i] == DDS_XTypes_TK_STRING8)
    {
      case_types[i].xt._u.str8.bound = bounds[i];
      case_types[i].xt.id.x = (struct DDS_XTypes_TypeIdentifier) { ._d = DDS_XTypes_TI_STRING8_SMALL, ._u.string_sdefn.bound = bounds[i] };
    }
    else
    {
      case_types[i].xt.id.x._d = kinds[i];
    }
  }
}

static void unions_init (void)
{
  typewrap_init ();
  init_case_types ();
}

/* Builds a union with extensibility EXT and discriminator type DISC from
   SPEC. ID distinguishes the (fake) complete type identifiers. */
static void build_union (struct test_union *u, const struct union_spec *spec, DDS_XTypes_UnionTypeFlag ext, struct ddsi_type *disc, uint8_t id)
{
  CU_ASSERT_FATAL (spec->n_cases <= MAX_CASES);
  for (uint32_t i = 0; i < spec->n_cases; i++)
  {
    const struct case_spec *c = &spec->cases[i];
    CU_ASSERT_FATAL (c->n_labels <= MAX_LABELS);
    memcpy (u->labels[i], c->labels, sizeof (u->labels[i]));
    u->members[i] = (struct xt_union_member) {
      .id = c->id, .flags = (DDS_XTypes_UnionMemberFlag) (DDS_XTypes_TRY_CONSTRUCT1 | (c->is_default ? DDS_XTypes_IS_DEFAULT : 0)),
      .type = &case_types[c->type],
      .label_seq = { ._length = c->n_labels, ._maximum = c->n_labels, ._buffer = c->n_labels ? u->labels[i] : NULL }
    };
    ddsrt_strlcpy (u->members[i].detail.name, c->name, sizeof (u->members[i].detail.name));
    ddsi_xt_get_namehash (u->members[i].detail.name_hash, c->name);
  }
  u->type = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_UNION,
    ._u.union_type = { .flags = ext, .disc_type = disc, .disc_flags = DDS_XTypes_TRY_CONSTRUCT1,
      .members = { .length = spec->n_cases, .seq = u->members } } } };
  init_test_hash_id (&u->type.xt.id, id);
}

static bool union_assignable (struct ddsi_domaingv *gv, struct test_union *rd, struct test_union *wr, const dds_type_consistency_enforcement_qospolicy_t *tce, struct ddsi_non_assignability_reason *reason)
{
  memset (reason, 0, sizeof (*reason));
  return ddsi_xt_is_assignable_from (gv, &rd->type.xt, &wr->type.xt, tce, reason, DDSI_NONASSIGN_REASON_DETAIL_PATH);
}

/* Checks the result both ways, with EXPECTED the expected reason code
   (DDSI_NONASSIGN_ASSIGNABLE if assignable) */
static void check_union_pair (struct ddsi_domaingv *gv, struct test_union *a, struct test_union *b, const dds_type_consistency_enforcement_qospolicy_t *tce, enum ddsi_non_assignability_code expected)
{
  struct ddsi_non_assignability_reason reason;
  for (int dir = 0; dir < 2; dir++)
  {
    const bool ok = union_assignable (gv, dir ? b : a, dir ? a : b, tce, &reason);
    if (ok != (expected == DDSI_NONASSIGN_ASSIGNABLE) || (!ok && reason.code != expected))
      printf ("direction %d: expected %d, got %s (%d) %s %s\n", dir, (int) expected, ok ? "assignable" : "not assignable", (int) reason.code, reason.path, reason.detail);
    CU_ASSERT_EQ (ok, expected == DDSI_NONASSIGN_ASSIGNABLE);
    if (!ok)
      CU_ASSERT_EQ (reason.code, expected);
  }
}

/* The order of the labels of a case does not matter. Cyclone DDS 11.1 and
   older send them in the order of declaration, Annex B orders them by
   value. */
CU_Test (ddsc_typewrap, union_unsorted_labels, .init = unions_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type disc = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE, ._d = DDS_XTypes_TK_INT32, .id.x._d = DDS_XTypes_TK_INT32 } };
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  dds_type_consistency_enforcement_qospolicy_t tce_ignore_names = tce;
  tce_ignore_names.ignore_member_names = true;

  /* The same final union, with the labels of a case in another order */
  const struct union_spec unsorted = { 2, { C2 ("a", 1, 3, 1, CT_LONG), C1 ("b", 2, 2, CT_SHORT) } };
  const struct union_spec sorted = { 2, { C2 ("a", 1, 1, 3, CT_LONG), C1 ("b", 2, 2, CT_SHORT) } };
  struct test_union u_unsorted, u_sorted;
  build_union (&u_unsorted, &unsorted, DDS_XTypes_IS_FINAL, &disc, 1);
  build_union (&u_sorted, &sorted, DDS_XTypes_IS_FINAL, &disc, 2);
  check_union_pair (gv, &u_unsorted, &u_sorted, &tce, DDSI_NONASSIGN_ASSIGNABLE);

  /* Label 1 selects a long in one and a float in the other, which a lookup
     that relies on the order of the labels misses. */
  const struct union_spec misread = { 2, { C1 ("b", 2, 2, CT_SHORT), C1 ("c", 3, 1, CT_FLOAT) } };
  struct test_union r, w;
  build_union (&r, &unsorted, DDS_XTypes_IS_APPENDABLE, &disc, 3);
  build_union (&w, &misread, DDS_XTypes_IS_APPENDABLE, &disc, 4);
  check_union_pair (gv, &r, &w, &tce_ignore_names, DDSI_NONASSIGN_INCOMPATIBLE_TYPE);

  /* In the topic key, each writer label must select a reader case */
  struct test_union k[2];
  struct ddsi_type top[2];
  struct xt_struct_member key[2];
  for (int i = 0; i < 2; i++)
  {
    build_union (&k[i], i ? &sorted : &unsorted, DDS_XTypes_IS_APPENDABLE, &disc, (uint8_t) (5 + i));
    key[i] = (struct xt_struct_member) { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_KEY, .type = &k[i].type };
    ddsrt_strlcpy (key[i].detail.name, "k", sizeof (key[i].detail.name));
    ddsi_xt_get_namehash (key[i].detail.name_hash, key[i].detail.name);
    init_assignability_struct (&top[i], (uint8_t) (7 + i), DDS_XTypes_IS_FINAL, 1, &key[i]);
  }
  struct ddsi_non_assignability_reason reason;
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &top[0].xt, &top[1].xt, &tce, &reason, 0));
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &top[1].xt, &top[0].xt, &tce, &reason, 0));

  /* Validation accepts unsorted labels, but not duplicates */
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &u_unsorted.type), DDS_RETCODE_OK);
  u_unsorted.labels[0][1] = 3;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &u_unsorted.type), DDS_RETCODE_BAD_PARAMETER);
}

/* Final unions match if their explicit labels of non-default members are
   the same, and both or neither have a default member. Which member a
   label selects is left to the rules for members. Explicit labels of a
   default member do not count, also not when looking for a label that
   other unions have in common. */
CU_Test (ddsc_typewrap, final_union_label_sets, .init = unions_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type disc = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE, ._d = DDS_XTypes_TK_INT32, .id.x._d = DDS_XTypes_TK_INT32 } };
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  dds_type_consistency_enforcement_qospolicy_t tce_ignore_names = tce;
  tce_ignore_names.ignore_member_names = true;
  static const struct {
    const char *descr;
    DDS_XTypes_UnionTypeFlag ext;
    struct union_spec a, b;
    enum ddsi_non_assignability_code expected, expected_ignore_names;
  } cases[] = {
    { "a split case", DDS_XTypes_IS_FINAL,
      { 1, { C2 ("a", 1, 1, 2, CT_LONG) } },
      { 2, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_LONG) } },
      DDSI_NONASSIGN_UNKNOWN, DDSI_NONASSIGN_ASSIGNABLE },
    { "member ids 0 and 1 against 1 and 2", DDS_XTypes_IS_FINAL,
      { 2, { C1 ("a", 0, 1, CT_LONG), C1 ("b", 1, 2, CT_INT64) } },
      { 2, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_INT64) } },
      DDSI_NONASSIGN_MEMBER_ID_DIFFERS, DDSI_NONASSIGN_ASSIGNABLE },
    { "labels 1, 2 against 1, 3", DDS_XTypes_IS_FINAL,
      { 2, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_LONG) } },
      { 2, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 3, CT_LONG) } },
      DDSI_NONASSIGN_MISSING_CASE, DDSI_NONASSIGN_MISSING_CASE },
    { "a default member in one", DDS_XTypes_IS_FINAL,
      { 2, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_LONG) } },
      { 2, { C1 ("a", 1, 1, CT_LONG), CD1 ("b", 2, 2, CT_LONG) } },
      DDSI_NONASSIGN_MISSING_CASE, DDSI_NONASSIGN_MISSING_CASE },
    { "the same labels, and a default member in one", DDS_XTypes_IS_FINAL,
      { 2, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_LONG) } },
      { 3, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_LONG), CD ("c", 3, CT_LONG) } },
      DDSI_NONASSIGN_MISSING_CASE, DDSI_NONASSIGN_MISSING_CASE },
    { "a redundant label on the default member", DDS_XTypes_IS_FINAL,
      { 2, { CD1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_LONG) } },
      { 2, { CD ("a", 1, CT_LONG), C1 ("b", 2, 2, CT_LONG) } },
      DDSI_NONASSIGN_ASSIGNABLE, DDSI_NONASSIGN_ASSIGNABLE },
    { "only label 7 shared, on both default members", DDS_XTypes_IS_APPENDABLE,
      { 2, { CD1 ("a", 1, 7, CT_LONG), C1 ("b", 2, 8, CT_LONG) } },
      { 2, { CD1 ("a", 1, 7, CT_LONG), C1 ("c", 3, 9, CT_LONG) } },
      DDSI_NONASSIGN_NO_OVERLAP, DDSI_NONASSIGN_NO_OVERLAP },
    { "only label 7 shared, on one default member", DDS_XTypes_IS_APPENDABLE,
      { 2, { C1 ("a", 1, 7, CT_LONG), C1 ("b", 2, 8, CT_LONG) } },
      { 1, { CD1 ("a", 1, 7, CT_LONG) } },
      DDSI_NONASSIGN_NO_OVERLAP, DDSI_NONASSIGN_NO_OVERLAP },
    { "label 8 shared as well", DDS_XTypes_IS_APPENDABLE,
      { 2, { C1 ("a", 1, 7, CT_LONG), C1 ("b", 2, 8, CT_LONG) } },
      { 2, { CD1 ("a", 1, 7, CT_LONG), C1 ("b", 2, 8, CT_LONG) } },
      DDSI_NONASSIGN_ASSIGNABLE, DDSI_NONASSIGN_ASSIGNABLE }
  };
  for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); i++)
  {
    tprintf ("final_union_label_sets: %s\n", cases[i].descr);
    struct test_union a, b;
    build_union (&a, &cases[i].a, cases[i].ext, &disc, 1);
    build_union (&b, &cases[i].b, cases[i].ext, &disc, 2);
    /* Which member a label selects is the subject of the member rules */
    if (cases[i].expected != DDSI_NONASSIGN_UNKNOWN)
      check_union_pair (gv, &a, &b, &tce, cases[i].expected);
    check_union_pair (gv, &a, &b, &tce_ignore_names, cases[i].expected_ignore_names);
  }
}

/* A final union with only a default member has no label in common with
   another, but it needs none. */
CU_Test (ddsc_typewrap, final_default_only_union, .init = unions_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type disc = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE, ._d = DDS_XTypes_TK_INT32, .id.x._d = DDS_XTypes_TK_INT32 } };
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  dds_type_consistency_enforcement_qospolicy_t tce_ignore_bounds = tce;
  tce_ignore_bounds.ignore_string_bounds = true;
  const struct union_spec s10 = { 1, { CD ("x", 1, CT_STRING10) } };
  const struct union_spec s20 = { 1, { CD ("x", 1, CT_STRING20) } };
  const struct union_spec l = { 1, { CD ("x", 1, CT_LONG) } };
  const struct union_spec s = { 1, { CD ("x", 1, CT_STRING) } };
  const struct union_spec s10_extra = { 2, { CD ("x", 1, CT_STRING10), C1 ("y", 2, 1, CT_LONG) } };
  struct ddsi_non_assignability_reason reason;
  struct test_union u10, u20;

  const DDS_XTypes_UnionTypeFlag ext[] = { DDS_XTypes_IS_FINAL, DDS_XTypes_IS_APPENDABLE, DDS_XTypes_IS_MUTABLE };
  for (size_t i = 0; i < sizeof (ext) / sizeof (ext[0]); i++)
  {
    build_union (&u10, &s10, ext[i], &disc, 1);
    build_union (&u20, &s20, ext[i], &disc, 2);
    check_union_pair (gv, &u10, &u20, &tce_ignore_bounds, ext[i] == DDS_XTypes_IS_FINAL ? DDSI_NONASSIGN_ASSIGNABLE : DDSI_NONASSIGN_NO_OVERLAP);
  }

  build_union (&u10, &s10, DDS_XTypes_IS_FINAL, &disc, 1);
  build_union (&u20, &s20, DDS_XTypes_IS_FINAL, &disc, 2);
  CU_ASSERT (!union_assignable (gv, &u10, &u20, &tce, &reason));
  CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_BOUND);
  CU_ASSERT (union_assignable (gv, &u20, &u10, &tce, &reason));

  struct test_union ul, us, ux;
  build_union (&ul, &l, DDS_XTypes_IS_FINAL, &disc, 3);
  build_union (&us, &s, DDS_XTypes_IS_FINAL, &disc, 4);
  check_union_pair (gv, &ul, &us, &tce, DDSI_NONASSIGN_INCOMPATIBLE_TYPE);
  build_union (&ux, &s10_extra, DDS_XTypes_IS_FINAL, &disc, 5);
  check_union_pair (gv, &u10, &ux, &tce_ignore_bounds, DDSI_NONASSIGN_MISSING_CASE);
}
