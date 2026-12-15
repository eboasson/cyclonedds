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

/* CT_SELF is the union itself, for checks that recurse into it */
enum case_type { CT_LONG, CT_SHORT, CT_FLOAT, CT_INT64, CT_STRING, CT_STRING10, CT_STRING20, CT_NTYPES, CT_SELF = CT_NTYPES };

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
      .type = (c->type == CT_SELF) ? &u->type : &case_types[c->type],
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
  return ddsi_xt_is_assignable_from (gv, &rd->type.xt, &wr->type.xt, tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, reason, DDSI_NONASSIGN_REASON_DETAIL_PATH);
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
     that relies on the order of the labels misses. It also selects members
     with different names, which the XTypes 1.4 Beta 1 rules refuse first,
     unless member names are ignored. */
  const struct union_spec misread = { 2, { C1 ("b", 2, 2, CT_SHORT), C1 ("c", 3, 1, CT_FLOAT) } };
  struct test_union r, w;
  build_union (&r, &unsorted, DDS_XTypes_IS_APPENDABLE, &disc, 3);
  build_union (&w, &misread, DDS_XTypes_IS_APPENDABLE, &disc, 4);
  check_union_pair (gv, &r, &w, &tce, DDSI_NONASSIGN_INCOMPATIBLE_TYPE);
  check_union_pair (gv, &r, &w, &tce_ignore_names, DDSI_NONASSIGN_INCOMPATIBLE_TYPE);
  gv->config.assignability_rules = DDSI_ASSIGNABILITY_RULES_XTYPES_1_4_BETA1;
  check_union_pair (gv, &r, &w, &tce, DDSI_NONASSIGN_CASE_MEMBER_DIFFERS);
  check_union_pair (gv, &r, &w, &tce_ignore_names, DDSI_NONASSIGN_INCOMPATIBLE_TYPE);
  gv->config.assignability_rules = DDSI_ASSIGNABILITY_RULES_XTYPES_1_3;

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
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &top[0].xt, &top[1].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &top[1].xt, &top[0].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));

  /* Validation accepts unsorted labels, but not duplicates */
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &u_unsorted.type), DDS_RETCODE_OK);
  u_unsorted.labels[0][1] = 3;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &u_unsorted.type), DDS_RETCODE_BAD_PARAMETER);
}

/* Final unions match if their explicit labels of non-default members are
   the same, and both or neither have a default member. Which member a
   label selects is up to the rules for members: with the XTypes 1.4 Beta 1
   rules, a split case passes only if member names are ignored, with the
   1.3 rules, it passes, as the names and ids of the members agree.
   Explicit labels of a default member do not count, also not when looking
   for a label that other unions have in common. Ignoring member names, the
   two versions agree on these cases. */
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
    enum ddsi_non_assignability_code expected, expected_ignore_names, expected_1_3;
  } cases[] = {
    { "a split case", DDS_XTypes_IS_FINAL,
      { 1, { C2 ("a", 1, 1, 2, CT_LONG) } },
      { 2, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_LONG) } },
      DDSI_NONASSIGN_CASE_MEMBER_DIFFERS, DDSI_NONASSIGN_ASSIGNABLE, DDSI_NONASSIGN_ASSIGNABLE },
    { "member ids 0 and 1 against 1 and 2", DDS_XTypes_IS_FINAL,
      { 2, { C1 ("a", 0, 1, CT_LONG), C1 ("b", 1, 2, CT_INT64) } },
      { 2, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_INT64) } },
      DDSI_NONASSIGN_MEMBER_ID_DIFFERS, DDSI_NONASSIGN_ASSIGNABLE, DDSI_NONASSIGN_MEMBER_ID_DIFFERS },
    { "labels 1, 2 against 1, 3", DDS_XTypes_IS_FINAL,
      { 2, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_LONG) } },
      { 2, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 3, CT_LONG) } },
      DDSI_NONASSIGN_MISSING_CASE, DDSI_NONASSIGN_MISSING_CASE, DDSI_NONASSIGN_MISSING_CASE },
    { "a default member in one", DDS_XTypes_IS_FINAL,
      { 2, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_LONG) } },
      { 2, { C1 ("a", 1, 1, CT_LONG), CD1 ("b", 2, 2, CT_LONG) } },
      DDSI_NONASSIGN_MISSING_CASE, DDSI_NONASSIGN_MISSING_CASE, DDSI_NONASSIGN_MISSING_CASE },
    { "the same labels, and a default member in one", DDS_XTypes_IS_FINAL,
      { 2, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_LONG) } },
      { 3, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_LONG), CD ("c", 3, CT_LONG) } },
      DDSI_NONASSIGN_MISSING_CASE, DDSI_NONASSIGN_MISSING_CASE, DDSI_NONASSIGN_MISSING_CASE },
    { "a redundant label on the default member", DDS_XTypes_IS_FINAL,
      { 2, { CD1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_LONG) } },
      { 2, { CD ("a", 1, CT_LONG), C1 ("b", 2, 2, CT_LONG) } },
      DDSI_NONASSIGN_ASSIGNABLE, DDSI_NONASSIGN_ASSIGNABLE, DDSI_NONASSIGN_ASSIGNABLE },
    { "only label 7 shared, on both default members", DDS_XTypes_IS_APPENDABLE,
      { 2, { CD1 ("a", 1, 7, CT_LONG), C1 ("b", 2, 8, CT_LONG) } },
      { 2, { CD1 ("a", 1, 7, CT_LONG), C1 ("c", 3, 9, CT_LONG) } },
      DDSI_NONASSIGN_NO_OVERLAP, DDSI_NONASSIGN_NO_OVERLAP, DDSI_NONASSIGN_NO_OVERLAP },
    { "only label 7 shared, on one default member", DDS_XTypes_IS_APPENDABLE,
      { 2, { C1 ("a", 1, 7, CT_LONG), C1 ("b", 2, 8, CT_LONG) } },
      { 1, { CD1 ("a", 1, 7, CT_LONG) } },
      DDSI_NONASSIGN_NO_OVERLAP, DDSI_NONASSIGN_NO_OVERLAP, DDSI_NONASSIGN_NO_OVERLAP },
    { "label 8 shared as well", DDS_XTypes_IS_APPENDABLE,
      { 2, { C1 ("a", 1, 7, CT_LONG), C1 ("b", 2, 8, CT_LONG) } },
      { 2, { CD1 ("a", 1, 7, CT_LONG), C1 ("b", 2, 8, CT_LONG) } },
      DDSI_NONASSIGN_ASSIGNABLE, DDSI_NONASSIGN_ASSIGNABLE, DDSI_NONASSIGN_ASSIGNABLE }
  };
  for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); i++)
  {
    tprintf ("final_union_label_sets: %s\n", cases[i].descr);
    struct test_union a, b;
    build_union (&a, &cases[i].a, cases[i].ext, &disc, 1);
    build_union (&b, &cases[i].b, cases[i].ext, &disc, 2);
    gv->config.assignability_rules = DDSI_ASSIGNABILITY_RULES_XTYPES_1_4_BETA1;
    check_union_pair (gv, &a, &b, &tce, cases[i].expected);
    check_union_pair (gv, &a, &b, &tce_ignore_names, cases[i].expected_ignore_names);
    gv->config.assignability_rules = DDSI_ASSIGNABILITY_RULES_XTYPES_1_3;
    check_union_pair (gv, &a, &b, &tce, cases[i].expected_1_3);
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

enum test_disc { TD_LONG, TD_BOOL, TD_ENUM };

#define XOK DDSI_NONASSIGN_ASSIGNABLE
#define XNH DDSI_NONASSIGN_NAME_HASH_DIFFERS
#define XMI DDSI_NONASSIGN_MEMBER_ID_DIFFERS
#define XCM DDSI_NONASSIGN_CASE_MEMBER_DIFFERS
#define XIT DDSI_NONASSIGN_INCOMPATIBLE_TYPE
#define XNA DDSI_NONASSIGN_UNKNOWN

/* Expected results for final, appendable and mutable unions, XNA where the
   pair is not tried for that extensibility, with the XTypes 1.4 Beta 1 rules
   and with the XTypes 1.3 rules, each with and without ignore_member_names */
struct correspondence_case {
  const char *descr;
  enum test_disc disc;
  struct union_spec a, b;
  enum ddsi_non_assignability_code expected[3], expected_ignore_names[3];
  enum ddsi_non_assignability_code expected_1_3[3], expected_1_3_ignore_names[3];
};

/* XTypes 1.4 Beta 1 rules for the members of unions: names and ids of
   members with the same name, ids of members that a label selects, types
   of members with the same id (if not equal to the member index, that is
   position + 1). The ids 1, 2, ... of a union without @id equal the
   index, the ids 0, 1, ... of -f legacy-union-member-ids do not, but
   after an explicit @id they continue from it and may. With the 1.3
   rules, the default, members with the same name must have the same id
   and vice versa, and there is nothing else. */
static const struct correspondence_case correspondence_cases[] = {
  { "example 7.2.5.5.9.1: cases reordered, automatic ids", TD_LONG,
    { 2, { C1 ("x", 1, 1, CT_LONG), C1 ("y", 2, 2, CT_INT64) } },
    { 2, { C1 ("y", 1, 2, CT_INT64), C1 ("x", 2, 1, CT_LONG) } },
    { XOK, XOK, XNH }, { XOK, XOK, XOK },
    { XNH, XNH, XNH }, { XOK, XOK, XOK } },
  { "example 7.2.5.5.9.1: cases reordered, hashed ids", TD_LONG,
    { 2, { C1 ("x", 100, 1, CT_LONG), C1 ("y", 200, 2, CT_INT64) } },
    { 2, { C1 ("y", 200, 2, CT_INT64), C1 ("x", 100, 1, CT_LONG) } },
    { XOK, XOK, XOK }, { XOK, XOK, XOK },
    { XOK, XOK, XOK }, { XOK, XOK, XOK } },
  { "example 7.2.5.5.9.2: y/20 against weight/30", TD_LONG,
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("y", 20, 2, CT_INT64) } },
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("weight", 30, 2, CT_INT64) } },
    { XCM, XCM, XCM }, { XCM, XCM, XCM },
    { XOK, XOK, XOK }, { XOK, XOK, XOK } },
  { "example 7.2.5.5.9.2: y/20 against y/30", TD_LONG,
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("y", 20, 2, CT_INT64) } },
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("y", 30, 2, CT_INT64) } },
    { XMI, XMI, XMI }, { XCM, XCM, XCM },
    { XMI, XMI, XMI }, { XOK, XOK, XOK } },
  { "renamed, same id: y/20 against w/20", TD_LONG,
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("y", 20, 2, CT_INT64) } },
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("w", 20, 2, CT_INT64) } },
    { XCM, XCM, XNH }, { XOK, XOK, XOK },
    { XNH, XNH, XNH }, { XOK, XOK, XOK } },
  { "a case inserted in the middle, automatic ids", TD_LONG,
    { 2, { C1 ("x", 1, 1, CT_LONG), C1 ("y", 2, 2, CT_INT64) } },
    { 3, { C1 ("x", 1, 1, CT_LONG), C1 ("z", 2, 3, CT_LONG), C1 ("y", 3, 2, CT_INT64) } },
    { XNA, XOK, XNH }, { XNA, XOK, XOK },
    { XNA, XNH, XNH }, { XNA, XOK, XOK } },
  { "the last case replaced, automatic ids", TD_LONG,
    { 2, { C1 ("x", 1, 1, CT_LONG), C1 ("y", 2, 2, CT_LONG) } },
    { 2, { C1 ("x", 1, 1, CT_LONG), C1 ("z", 2, 3, CT_STRING) } },
    { XNA, XOK, XNH }, { XNA, XOK, XOK },
    { XNA, XNH, XNH }, { XNA, XOK, XOK } },
  { "the last case replaced, both id 20, same type", TD_LONG,
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("y", 20, 2, CT_LONG) } },
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("z", 20, 3, CT_LONG) } },
    { XNA, XOK, XNH }, { XNA, XOK, XOK },
    { XNA, XNH, XNH }, { XNA, XOK, XOK } },
  { "the last case replaced, both id 20, other type", TD_LONG,
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("y", 20, 2, CT_LONG) } },
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("z", 20, 3, CT_STRING) } },
    { XNA, XIT, XNH }, { XNA, XIT, XIT },
    { XNA, XNH, XNH }, { XNA, XOK, XOK } },
  { "y/20 moved to another label with another type", TD_LONG,
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("y", 20, 2, CT_LONG) } },
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("y", 20, 3, CT_STRING) } },
    { XNA, XIT, XIT }, { XNA, XIT, XIT },
    { XNA, XOK, XOK }, { XNA, XOK, XOK } },
  { "labels swapped, same ids and types", TD_LONG,
    { 2, { C1 ("x", 1, 1, CT_LONG), C1 ("y", 2, 2, CT_LONG) } },
    { 2, { C1 ("x", 1, 2, CT_LONG), C1 ("y", 2, 1, CT_LONG) } },
    { XCM, XCM, XCM }, { XOK, XOK, XOK },
    { XOK, XOK, XOK }, { XOK, XOK, XOK } },
  { "a two-label case split", TD_LONG,
    { 1, { C2 ("a", 1, 1, 2, CT_LONG) } },
    { 2, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_LONG) } },
    { XCM, XCM, XCM }, { XOK, XOK, XOK },
    { XOK, XOK, XOK }, { XOK, XOK, XOK } },
  { "a two-label case split, explicit ids", TD_LONG,
    { 1, { C2 ("a", 10, 1, 2, CT_LONG) } },
    { 2, { C1 ("a", 10, 1, CT_LONG), C1 ("b", 20, 2, CT_LONG) } },
    { XCM, XCM, XCM }, { XCM, XCM, XCM },
    { XOK, XOK, XOK }, { XOK, XOK, XOK } },
  { "x/1 against x/10: same name needs both ids to be the index, same label one", TD_LONG,
    { 1, { C1 ("x", 1, 1, CT_LONG) } },
    { 1, { C1 ("x", 10, 1, CT_LONG) } },
    { XMI, XMI, XMI }, { XOK, XOK, XOK },
    { XMI, XMI, XMI }, { XOK, XOK, XOK } },
  { "automatic ids against explicit ones, same names", TD_LONG,
    { 2, { C1 ("x", 1, 1, CT_LONG), C1 ("y", 2, 2, CT_LONG) } },
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("y", 20, 2, CT_LONG) } },
    { XMI, XMI, XMI }, { XOK, XOK, XOK },
    { XMI, XMI, XMI }, { XOK, XOK, XOK } },
  { "x/10 against y/20 under label 1", TD_LONG,
    { 1, { C1 ("x", 10, 1, CT_LONG) } },
    { 1, { C1 ("y", 20, 1, CT_LONG) } },
    { XCM, XCM, XCM }, { XCM, XCM, XCM },
    { XOK, XOK, XOK }, { XOK, XOK, XOK } },
  { "example 7.2.5.5.9.3: U1 against U21", TD_LONG,
    { 3, { C1 ("x", 10, 1, CT_LONG), C1 ("y", 20, 2, CT_INT64), CD ("extra", 21, CT_STRING) } },
    { 3, { C1 ("x", 10, 1, CT_LONG), C1 ("y", 20, 2, CT_INT64), CD ("z", 21, CT_INT64) } },
    { XIT, XIT, XNH }, { XIT, XIT, XIT },
    { XNH, XNH, XNH }, { XIT, XIT, XIT } },
  { "example 7.2.5.5.9.3: U1 against U22", TD_LONG,
    { 3, { C1 ("x", 10, 1, CT_LONG), C1 ("y", 20, 2, CT_INT64), CD ("extra", 21, CT_STRING) } },
    { 3, { C1 ("x", 10, 1, CT_LONG), C1 ("y", 20, 2, CT_INT64), C1 ("z", 50, 3, CT_INT64) } },
    { XNA, XIT, XIT }, { XNA, XIT, XIT },
    { XNA, XIT, XIT }, { XNA, XIT, XIT } },
  { "example 7.2.5.5.9.3: U1 against U23", TD_LONG,
    { 3, { C1 ("x", 10, 1, CT_LONG), C1 ("y", 20, 2, CT_INT64), CD ("extra", 21, CT_STRING) } },
    { 2, { C1 ("x", 10, 1, CT_LONG), CD ("z", 50, CT_STRING) } },
    { XNA, XIT, XIT }, { XNA, XIT, XIT },
    { XNA, XIT, XIT }, { XNA, XIT, XIT } },
  { "same id, one of them the index, other types", TD_LONG,
    { 2, { C1 ("x", 1, 1, CT_LONG), C1 ("y", 2, 2, CT_LONG) } },
    { 3, { C1 ("x", 1, 1, CT_LONG), C1 ("w", 5, 6, CT_LONG), C1 ("z", 2, 3, CT_STRING) } },
    { XNA, XOK, XNH }, { XNA, XOK, XOK },
    { XNA, XNH, XNH }, { XNA, XOK, XOK } },
  { "a label selects a default member, same non-index id, same type", TD_LONG,
    { 2, { C1 ("x", 10, 1, CT_LONG), CD ("y", 20, CT_LONG) } },
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("z", 20, 2, CT_LONG) } },
    { XNA, XOK, XNH }, { XNA, XOK, XOK },
    { XNA, XNH, XNH }, { XNA, XOK, XOK } },
  { "a label selects a default member, same non-index id, other type", TD_LONG,
    { 2, { C1 ("x", 10, 1, CT_LONG), CD ("y", 20, CT_STRING) } },
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("z", 20, 4, CT_LONG) } },
    { XNA, XIT, XNH }, { XNA, XIT, XIT },
    { XNA, XNH, XNH }, { XNA, XIT, XIT } },
  { "same non-index id on a default member and a case, same type", TD_LONG,
    { 3, { C1 ("x", 10, 1, CT_LONG), C1 ("z", 2, 4, CT_LONG), CD ("y", 20, CT_LONG) } },
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("z", 20, 4, CT_LONG) } },
    { XNA, XMI, XMI }, { XNA, XOK, XOK },
    { XNA, XMI, XMI }, { XNA, XOK, XOK } },
  { "same non-index id on a default member and a case, other type", TD_LONG,
    { 3, { C1 ("x", 10, 1, CT_LONG), C1 ("z", 2, 4, CT_LONG), CD ("y", 20, CT_STRING) } },
    { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("z", 20, 4, CT_LONG) } },
    { XNA, XMI, XMI }, { XNA, XIT, XIT },
    { XNA, XMI, XMI }, { XNA, XOK, XOK } },
  { "label 7 on a default member selects a member with another name", TD_LONG,
    { 2, { C1 ("a", 1, 7, CT_LONG), C1 ("c", 2, 8, CT_LONG) } },
    { 2, { CD1 ("d", 5, 7, CT_LONG), C1 ("c", 2, 8, CT_LONG) } },
    { XNA, XOK, XOK }, { XNA, XOK, XOK },
    { XNA, XOK, XOK }, { XNA, XOK, XOK } },
  { "the same without label 7", TD_LONG,
    { 2, { C1 ("a", 1, 7, CT_LONG), C1 ("c", 2, 8, CT_LONG) } },
    { 2, { CD ("d", 5, CT_LONG), C1 ("c", 2, 8, CT_LONG) } },
    { XNA, XOK, XOK }, { XNA, XOK, XOK },
    { XNA, XOK, XOK }, { XNA, XOK, XOK } },
  { "0-based ids against 1-based, same order", TD_LONG,
    { 2, { C1 ("a", 0, 1, CT_LONG), C1 ("b", 1, 2, CT_INT64) } },
    { 2, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_INT64) } },
    { XMI, XMI, XNA }, { XOK, XOK, XNA },
    { XMI, XMI, XNA }, { XOK, XOK, XNA } },
  { "0-based ids on both sides, same order", TD_LONG,
    { 2, { C1 ("a", 0, 1, CT_LONG), C1 ("b", 1, 2, CT_INT64) } },
    { 2, { C1 ("a", 0, 1, CT_LONG), C1 ("b", 1, 2, CT_INT64) } },
    { XOK, XOK, XNA }, { XOK, XOK, XNA },
    { XOK, XOK, XNA }, { XOK, XOK, XNA } },
  { "0-based ids on both sides, reordered", TD_LONG,
    { 2, { C1 ("x", 0, 1, CT_LONG), C1 ("y", 1, 2, CT_INT64) } },
    { 2, { C1 ("y", 0, 2, CT_INT64), C1 ("x", 1, 1, CT_LONG) } },
    { XMI, XMI, XNA }, { XCM, XCM, XNA },
    { XNH, XNH, XNA }, { XOK, XOK, XNA } },
  { "0-based ids against 1-based, reordered", TD_LONG,
    { 2, { C1 ("x", 0, 1, CT_LONG), C1 ("y", 1, 2, CT_INT64) } },
    { 2, { C1 ("y", 1, 2, CT_INT64), C1 ("x", 2, 1, CT_LONG) } },
    { XMI, XMI, XNA }, { XOK, XOK, XNA },
    { XMI, XMI, XNA }, { XOK, XOK, XNA } },
  { "0-based ids on both sides, a case inserted in the middle", TD_LONG,
    { 2, { C1 ("x", 0, 1, CT_LONG), C1 ("y", 1, 2, CT_INT64) } },
    { 3, { C1 ("x", 0, 1, CT_LONG), C1 ("z", 1, 3, CT_LONG), C1 ("y", 2, 2, CT_INT64) } },
    { XNA, XMI, XNA }, { XNA, XCM, XNA },
    { XNA, XNH, XNA }, { XNA, XOK, XNA } },
  { "0-based ids on both sides, the last case replaced", TD_LONG,
    { 2, { C1 ("x", 0, 1, CT_LONG), C1 ("y", 1, 2, CT_LONG) } },
    { 2, { C1 ("x", 0, 1, CT_LONG), C1 ("z", 1, 3, CT_STRING) } },
    { XNA, XIT, XNA }, { XNA, XIT, XNA },
    { XNA, XNH, XNA }, { XNA, XOK, XNA } },
  { "a 0-based id equal to the index of another member", TD_LONG,
    { 2, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_LONG) } },
    { 2, { C1 ("a", 0, 1, CT_LONG), C1 ("b", 1, 2, CT_LONG) } },
    { XMI, XMI, XNA }, { XOK, XOK, XNA },
    { XMI, XMI, XNA }, { XOK, XOK, XNA } },
  { "0-based ids continued after @id(2) against 1-based, same order", TD_LONG,
    { 3, { C1 ("a", 0, 1, CT_LONG), C1 ("b", 2, 2, CT_INT64), C1 ("c", 3, 3, CT_SHORT) } },
    { 3, { C1 ("a", 1, 1, CT_LONG), C1 ("b", 2, 2, CT_INT64), C1 ("c", 3, 3, CT_SHORT) } },
    { XMI, XMI, XNA }, { XOK, XOK, XNA },
    { XMI, XMI, XNA }, { XOK, XOK, XNA } },
  { "0-based ids continued after @id(2) against 1-based, reordered", TD_LONG,
    { 3, { C1 ("a", 0, 1, CT_LONG), C1 ("b", 2, 2, CT_INT64), C1 ("c", 3, 3, CT_SHORT) } },
    { 3, { C1 ("b", 1, 2, CT_INT64), C1 ("a", 2, 1, CT_LONG), C1 ("c", 3, 3, CT_SHORT) } },
    { XMI, XMI, XNA }, { XOK, XOK, XNA },
    { XMI, XMI, XNA }, { XOK, XOK, XNA } },
  { "boolean discriminator, labels swapped", TD_BOOL,
    { 2, { C1 ("x", 1, 1, CT_LONG), C1 ("y", 2, 0, CT_LONG) } },
    { 2, { C1 ("x", 1, 0, CT_LONG), C1 ("y", 2, 1, CT_LONG) } },
    { XCM, XCM, XCM }, { XOK, XOK, XOK },
    { XOK, XOK, XOK }, { XOK, XOK, XOK } },
  { "boolean discriminator, cases reordered", TD_BOOL,
    { 2, { C1 ("x", 1, 1, CT_LONG), C1 ("y", 2, 0, CT_LONG) } },
    { 2, { C1 ("y", 1, 0, CT_LONG), C1 ("x", 2, 1, CT_LONG) } },
    { XOK, XOK, XNH }, { XOK, XOK, XOK },
    { XNH, XNH, XNH }, { XOK, XOK, XOK } },
  { "enum discriminator, labels swapped", TD_ENUM,
    { 2, { C1 ("x", 1, 0, CT_LONG), C1 ("y", 2, 5, CT_LONG) } },
    { 2, { C1 ("x", 1, 5, CT_LONG), C1 ("y", 2, 0, CT_LONG) } },
    { XCM, XCM, XCM }, { XOK, XOK, XOK },
    { XOK, XOK, XOK }, { XOK, XOK, XOK } },
  { "enum discriminator, explicit ids differ for a label", TD_ENUM,
    { 2, { C1 ("x", 10, 0, CT_LONG), C1 ("y", 20, 5, CT_LONG) } },
    { 2, { C1 ("x", 10, 0, CT_LONG), C1 ("y", 30, 5, CT_LONG) } },
    { XMI, XMI, XMI }, { XCM, XCM, XCM },
    { XMI, XMI, XMI }, { XOK, XOK, XOK } },
  { "recursive union, the members with the same non-index id are the union itself", TD_LONG,
    { 2, { C1 ("s", 10, 1, CT_SELF), C1 ("x", 20, 2, CT_LONG) } },
    { 2, { C1 ("s", 10, 3, CT_SELF), C1 ("x", 20, 2, CT_LONG) } },
    { XNA, XOK, XOK }, { XNA, XOK, XOK },
    { XNA, XOK, XOK }, { XNA, XOK, XOK } }
};

CU_TheoryDataPoints (ddsc_typewrap, union_member_correspondence) = {
  CU_DataPoints (const struct correspondence_case *,
    &correspondence_cases[0], &correspondence_cases[1], &correspondence_cases[2], &correspondence_cases[3],
    &correspondence_cases[4], &correspondence_cases[5], &correspondence_cases[6], &correspondence_cases[7],
    &correspondence_cases[8], &correspondence_cases[9], &correspondence_cases[10], &correspondence_cases[11],
    &correspondence_cases[12], &correspondence_cases[13], &correspondence_cases[14], &correspondence_cases[15],
    &correspondence_cases[16], &correspondence_cases[17], &correspondence_cases[18], &correspondence_cases[19],
    &correspondence_cases[20], &correspondence_cases[21], &correspondence_cases[22], &correspondence_cases[23],
    &correspondence_cases[24], &correspondence_cases[25], &correspondence_cases[26], &correspondence_cases[27],
    &correspondence_cases[28], &correspondence_cases[29], &correspondence_cases[30], &correspondence_cases[31],
    &correspondence_cases[32], &correspondence_cases[33], &correspondence_cases[34], &correspondence_cases[35],
    &correspondence_cases[36], &correspondence_cases[37], &correspondence_cases[38], &correspondence_cases[39])
};

CU_Theory ((const struct correspondence_case *tc), ddsc_typewrap, union_member_correspondence, .init = unions_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  /* The 1.3 rules are the default */
  CU_ASSERT_EQ_FATAL (gv->config.assignability_rules, DDSI_ASSIGNABILITY_RULES_XTYPES_1_3);
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  dds_type_consistency_enforcement_qospolicy_t tce_ignore_names = tce;
  tce_ignore_names.ignore_member_names = true;
  struct ddsi_type disc;
  struct xt_enum_literal literals[3] = { { .value = 0 }, { .value = 5 }, { .value = 9 } };
  switch (tc->disc)
  {
    case TD_LONG:
      disc = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE, ._d = DDS_XTypes_TK_INT32, .id.x._d = DDS_XTypes_TK_INT32 } };
      break;
    case TD_BOOL:
      disc = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE, ._d = DDS_XTypes_TK_BOOLEAN, .id.x._d = DDS_XTypes_TK_BOOLEAN } };
      break;
    case TD_ENUM:
      for (uint32_t n = 0; n < 3; n++)
      {
        const char *names[] = { "A", "B", "C" };
        ddsrt_strlcpy (literals[n].detail.name, names[n], sizeof (literals[n].detail.name));
        ddsi_xt_get_namehash (literals[n].detail.name_hash, names[n]);
      }
      disc = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_ENUM,
        ._u.enum_type = { .flags = DDS_XTypes_IS_FINAL, .bit_bound = 32, .literals = { .length = 3, .seq = literals } } } };
      init_test_hash_id (&disc.xt.id, 3);
      break;
  }
  const DDS_XTypes_UnionTypeFlag ext[3] = { DDS_XTypes_IS_FINAL, DDS_XTypes_IS_APPENDABLE, DDS_XTypes_IS_MUTABLE };
  tprintf ("union_member_correspondence: %s\n", tc->descr);
  for (int i = 0; i < 3; i++)
  {
    if (tc->expected[i] == XNA)
      continue;
    tprintf ("  extensibility %s\n", (i == 0) ? "final" : (i == 1) ? "appendable" : "mutable");
    struct test_union a, b;
    build_union (&a, &tc->a, ext[i], &disc, 1);
    build_union (&b, &tc->b, ext[i], &disc, 2);
    gv->config.assignability_rules = DDSI_ASSIGNABILITY_RULES_XTYPES_1_4_BETA1;
    check_union_pair (gv, &a, &b, &tce, tc->expected[i]);
    check_union_pair (gv, &a, &b, &tce_ignore_names, tc->expected_ignore_names[i]);
    gv->config.assignability_rules = DDSI_ASSIGNABILITY_RULES_XTYPES_1_3;
    check_union_pair (gv, &a, &b, &tce, tc->expected_1_3[i]);
    check_union_pair (gv, &a, &b, &tce_ignore_names, tc->expected_1_3_ignore_names[i]);
  }
}

#undef XOK
#undef XNH
#undef XMI
#undef XCM
#undef XIT
#undef XNA

/* The reason names the label and both members, with the XTypes 1.4 Beta 1
   rules: the 1.3 rules accept these unions */
CU_Test (ddsc_typewrap, union_case_member_differs_reason, .init = unions_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  gv->config.assignability_rules = DDSI_ASSIGNABILITY_RULES_XTYPES_1_4_BETA1;
  struct ddsi_type disc = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE, ._d = DDS_XTypes_TK_INT32, .id.x._d = DDS_XTypes_TK_INT32 } };
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  const struct union_spec u11 = { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("y", 20, 2, CT_INT64) } };
  const struct union_spec u12 = { 2, { C1 ("x", 10, 1, CT_LONG), C1 ("weight", 30, 2, CT_INT64) } };
  struct test_union r, w;
  build_union (&r, &u11, DDS_XTypes_IS_APPENDABLE, &disc, 1);
  build_union (&w, &u12, DDS_XTypes_IS_APPENDABLE, &disc, 2);
  struct ddsi_non_assignability_reason reason;
  CU_ASSERT_FATAL (!union_assignable (gv, &r, &w, &tce, &reason));
  CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_CASE_MEMBER_DIFFERS);
  printf ("%s: %s\n", reason.path, reason.detail);
  CU_ASSERT_NEQ (strstr (reason.detail, "label 2 "), NULL);
  CU_ASSERT_NEQ (strstr (reason.detail, "y[id=20]"), NULL);
  CU_ASSERT_NEQ (strstr (reason.detail, "weight[id=30]"), NULL);
}

/* Checks the result with reader RD and writer WR, with EXPECTED as in
   check_union_pair */
static void check_union_rw (struct ddsi_domaingv *gv, struct test_union *rd, struct test_union *wr, const dds_type_consistency_enforcement_qospolicy_t *tce, enum ddsi_non_assignability_code expected)
{
  struct ddsi_non_assignability_reason reason;
  const bool ok = union_assignable (gv, rd, wr, tce, &reason);
  if (ok != (expected == DDSI_NONASSIGN_ASSIGNABLE) || (!ok && reason.code != expected))
    printf ("expected %d, got %s (%d) %s %s\n", (int) expected, ok ? "assignable" : "not assignable", (int) reason.code, reason.path, reason.detail);
  CU_ASSERT_EQ (ok, expected == DDSI_NONASSIGN_ASSIGNABLE);
  if (!ok)
    CU_ASSERT_EQ (reason.code, expected);
}

/* An appendable enum with literals A, B, ... with values 0, 1, ... */
static void init_enum_disc (struct ddsi_type *t, struct xt_enum_literal *literals, uint32_t n, uint8_t id)
{
  static const char *names[] = { "A", "B", "C", "D" };
  assert (n <= sizeof (names) / sizeof (names[0]));
  for (uint32_t i = 0; i < n; i++)
  {
    literals[i] = (struct xt_enum_literal) { .value = (int32_t) i };
    ddsrt_strlcpy (literals[i].detail.name, names[i], sizeof (literals[i].detail.name));
    ddsi_xt_get_namehash (literals[i].detail.name_hash, names[i]);
  }
  *t = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_ENUM,
    ._u.enum_type = { .flags = DDS_XTypes_IS_APPENDABLE, .bit_bound = 32, .literals = { .length = n, .seq = literals } } } };
  init_test_hash_id (&t->xt.id, id);
}

/* A bitmask of 8 bits with flags at positions 0, 1, ... */
static void init_bitmask_disc (struct ddsi_type *t, struct xt_bitflag *flags, uint32_t n, uint8_t id)
{
  static const char *names[] = { "F0", "F1", "F2", "F3" };
  assert (n <= sizeof (names) / sizeof (names[0]));
  for (uint32_t i = 0; i < n; i++)
  {
    flags[i] = (struct xt_bitflag) { .position = (uint16_t) i };
    ddsrt_strlcpy (flags[i].detail.name, names[i], sizeof (flags[i].detail.name));
    ddsi_xt_get_namehash (flags[i].detail.name_hash, names[i]);
  }
  *t = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_BITMASK,
    ._u.bitmask = { .flags = DDS_XTypes_IS_FINAL, .bit_bound = 8, .bitflags = { .length = n, .seq = flags } } } };
  init_test_hash_id (&t->xt.id, id);
}

static void set_disc_try_construct (struct test_union *u, uint16_t tc)
{
  u->type.xt._u.union_type.disc_flags = (DDS_XTypes_UnionDiscriminatorFlag) tc;
}

/* A writer label that the reader's discriminator cannot hold selects no
   reader member if the reader discards such a sample, so the type of the
   writer member does not matter. With USE_DEFAULT, the reader's
   discriminator gets its default value instead, and the member that
   selects must be assignable. TRIM is invalid on a discriminator; if it
   gets here anyway, it is read as DISCARD, as the type builder does.
   Members with different names have different ids, so that the rules for
   names and ids of XTypes 1.3 and 1.4 Beta 1 accept them alike. */
CU_Test (ddsc_typewrap, union_writer_label_discarded, .init = unions_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  for (int rules = 0; rules < 2; rules++)
  {
    gv->config.assignability_rules = rules ? DDSI_ASSIGNABILITY_RULES_XTYPES_1_4_BETA1 : DDSI_ASSIGNABILITY_RULES_XTYPES_1_3;
    const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
    struct xt_enum_literal lit2[2], lit3[3];
    struct ddsi_type e2, e3;
    init_enum_disc (&e2, lit2, 2, 1);
    init_enum_disc (&e3, lit3, 3, 2);
    struct test_union r, w;

    /* Writer label C (2) selects string d at the reader if the reader's enum
       has it, and nothing if the reader drops the sample */
    const struct union_spec rd = { 2, { C1 ("a", 1, 0, CT_LONG), CD ("d", 3, CT_STRING) } };
    const struct union_spec wr = { 2, { C1 ("a", 1, 0, CT_LONG), C1 ("c", 2, 2, CT_LONG) } };
    build_union (&w, &wr, DDS_XTypes_IS_APPENDABLE, &e3, 4);
    build_union (&r, &rd, DDS_XTypes_IS_APPENDABLE, &e3, 3);
    check_union_rw (gv, &r, &w, &tce, DDSI_NONASSIGN_INCOMPATIBLE_TYPE);
    build_union (&r, &rd, DDS_XTypes_IS_APPENDABLE, &e2, 3);
    check_union_rw (gv, &r, &w, &tce, DDSI_NONASSIGN_ASSIGNABLE);
    set_disc_try_construct (&r, DDS_XTypes_TRY_CONSTRUCT_TRIM);
    check_union_rw (gv, &r, &w, &tce, DDSI_NONASSIGN_ASSIGNABLE);
    /* With USE_DEFAULT, C becomes A, which selects long a */
    set_disc_try_construct (&r, DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT);
    check_union_rw (gv, &r, &w, &tce, DDSI_NONASSIGN_ASSIGNABLE);

    /* With USE_DEFAULT, C becomes A, which selects string a */
    const struct union_spec rd_ud = { 2, { C1 ("a", 1, 0, CT_STRING), C1 ("b", 2, 1, CT_LONG) } };
    const struct union_spec wr_ud = { 2, { C1 ("b", 2, 1, CT_LONG), C1 ("c", 3, 2, CT_LONG) } };
    build_union (&r, &rd_ud, DDS_XTypes_IS_APPENDABLE, &e2, 5);
    build_union (&w, &wr_ud, DDS_XTypes_IS_APPENDABLE, &e3, 6);
    check_union_rw (gv, &r, &w, &tce, DDSI_NONASSIGN_ASSIGNABLE);
    set_disc_try_construct (&r, DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT);
    check_union_rw (gv, &r, &w, &tce, DDSI_NONASSIGN_INCOMPATIBLE_TYPE);

    /* The same with a bitmask: writer label 4 has a bit the reader lacks */
    struct xt_bitflag flags2[2], flags3[3];
    struct ddsi_type bm2, bm3;
    init_bitmask_disc (&bm2, flags2, 2, 7);
    init_bitmask_disc (&bm3, flags3, 3, 8);
    const struct union_spec rd_bm = { 2, { C1 ("a", 1, 1, CT_LONG), CD ("d", 3, CT_STRING) } };
    const struct union_spec wr_bm = { 2, { C1 ("a", 1, 1, CT_LONG), C1 ("c", 2, 4, CT_LONG) } };
    build_union (&w, &wr_bm, DDS_XTypes_IS_APPENDABLE, &bm3, 10);
    build_union (&r, &rd_bm, DDS_XTypes_IS_APPENDABLE, &bm3, 9);
    check_union_rw (gv, &r, &w, &tce, DDSI_NONASSIGN_INCOMPATIBLE_TYPE);
    build_union (&r, &rd_bm, DDS_XTypes_IS_APPENDABLE, &bm2, 9);
    check_union_rw (gv, &r, &w, &tce, DDSI_NONASSIGN_ASSIGNABLE);
    /* With USE_DEFAULT, 4 becomes 0, which selects string d */
    set_disc_try_construct (&r, DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT);
    check_union_rw (gv, &r, &w, &tce, DDSI_NONASSIGN_INCOMPATIBLE_TYPE);
  }
}

/* A reader whose discriminator has USE_DEFAULT replaces writer value C,
   which its enum does not have, by its default value A. If the writer has
   no member for C but the reader has one for A, the reader's member is
   omitted (b); if the writer has one but the reader has none, the writer's
   member is truncated (c). Appendable and mutable unions are delimited, so
   the reader handles both. A final union is not delimited, and the label
   sets would have to be the same. */
CU_Test (ddsc_typewrap, union_use_default_omitted_cases, .init = unions_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  struct xt_enum_literal lit2[2], lit3[3];
  struct ddsi_type e2, e3;
  init_enum_disc (&e2, lit2, 2, 1);
  init_enum_disc (&e3, lit3, 3, 2);
  const struct union_spec rd_b = { 2, { C1 ("a", 1, 0, CT_LONG), C1 ("b", 2, 1, CT_LONG) } };
  const struct union_spec wr_b = { 2, { C1 ("a", 1, 0, CT_LONG), C1 ("b", 2, 1, CT_LONG) } };
  const struct union_spec rd_c = { 1, { C1 ("b", 1, 1, CT_LONG) } };
  const struct union_spec wr_c = { 2, { C1 ("b", 1, 1, CT_LONG), CD ("d", 2, CT_LONG) } };
  static const struct {
    DDS_XTypes_UnionTypeFlag ext;
    enum ddsi_non_assignability_code b, c;
  } cases[] = {
    { DDS_XTypes_IS_FINAL, DDSI_NONASSIGN_MISSING_CASE, DDSI_NONASSIGN_MISSING_CASE },
    { DDS_XTypes_IS_APPENDABLE, DDSI_NONASSIGN_ASSIGNABLE, DDSI_NONASSIGN_ASSIGNABLE },
    { DDS_XTypes_IS_MUTABLE, DDSI_NONASSIGN_ASSIGNABLE, DDSI_NONASSIGN_ASSIGNABLE }
  };
  for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); i++)
  {
    struct test_union r, w;
    build_union (&r, &rd_b, cases[i].ext, &e2, 3);
    build_union (&w, &wr_b, cases[i].ext, &e3, 4);
    /* A reader that drops samples with C needs no member for it */
    check_union_rw (gv, &r, &w, &tce, DDSI_NONASSIGN_ASSIGNABLE);
    set_disc_try_construct (&r, DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT);
    check_union_rw (gv, &r, &w, &tce, cases[i].b);
    build_union (&r, &rd_c, cases[i].ext, &e2, 5);
    build_union (&w, &wr_c, cases[i].ext, &e3, 6);
    set_disc_try_construct (&r, DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT);
    check_union_rw (gv, &r, &w, &tce, cases[i].c);
  }
}

/* The labels of a uint32 discriminator are the bit pattern of the value, so
   label INT32_MIN stands for 2^31. Labels of one case may be in any order. */
CU_Test (ddsc_typewrap, union_uint32_labels, .init = unions_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type disc = { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE, ._d = DDS_XTypes_TK_UINT32, .id.x._d = DDS_XTypes_TK_UINT32 } };
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  const struct union_spec ascending = { 2, { C2 ("a", 1, 1, INT32_MIN, CT_LONG), C1 ("b", 2, 2, CT_SHORT) } };
  const struct union_spec descending = { 2, { C2 ("a", 1, INT32_MIN, 1, CT_LONG), C1 ("b", 2, 2, CT_SHORT) } };
  const struct union_spec other = { 2, { C2 ("a", 1, 1, -1, CT_LONG), C1 ("b", 2, 2, CT_SHORT) } };
  struct test_union u1, u2, u3;
  build_union (&u1, &ascending, DDS_XTypes_IS_FINAL, &disc, 1);
  build_union (&u2, &descending, DDS_XTypes_IS_FINAL, &disc, 2);
  build_union (&u3, &other, DDS_XTypes_IS_FINAL, &disc, 3);
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &u1.type), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &u2.type), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &u3.type), DDS_RETCODE_OK);
  check_union_pair (gv, &u1, &u2, &tce, DDSI_NONASSIGN_ASSIGNABLE);
  check_union_pair (gv, &u1, &u3, &tce, DDSI_NONASSIGN_MISSING_CASE);

  /* The same value twice */
  u1.labels[0][0] = INT32_MIN;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &u1.type), DDS_RETCODE_BAD_PARAMETER);
}

/* A union for the prevent_type_widening checks: member a (id 1) with the
   N labels in LABELS, and if WITH_DEFAULT, default member d (id 2) */
struct widening_union {
  struct ddsi_type type;
  struct xt_union_member members[2];
};

static void build_widening_union (struct widening_union *u, struct ddsi_type *disc, int32_t *labels, uint32_t n, bool with_default, uint8_t id)
{
  static const char *names[] = { "a", "d" };
  for (uint32_t i = 0; i < 2; i++)
  {
    u->members[i] = (struct xt_union_member) {
      .id = i + 1, .flags = (DDS_XTypes_UnionMemberFlag) (DDS_XTypes_TRY_CONSTRUCT1 | (i == 1 ? DDS_XTypes_IS_DEFAULT : 0)),
      .type = &case_types[CT_LONG],
      .label_seq = { ._length = (i == 0) ? n : 0, ._maximum = (i == 0) ? n : 0, ._buffer = (i == 0) ? labels : NULL }
    };
    ddsrt_strlcpy (u->members[i].detail.name, names[i], sizeof (u->members[i].detail.name));
    ddsi_xt_get_namehash (u->members[i].detail.name_hash, names[i]);
  }
  u->type = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_UNION,
    ._u.union_type = { .flags = DDS_XTypes_IS_APPENDABLE, .disc_type = disc, .disc_flags = DDS_XTypes_TRY_CONSTRUCT1,
      .members = { .length = with_default ? 2 : 1, .seq = u->members } } } };
  init_test_hash_id (&u->type.xt.id, id);
}

static void set_primitive_disc (struct ddsi_type *disc, DDS_XTypes_TypeKind kind)
{
  *disc = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE, ._d = kind, .id.x._d = kind } };
}

/* A bitmask of BIT_BOUND bits with flags at the N positions in POSITIONS */
static void set_bitmask_disc (struct ddsi_type *disc, struct xt_bitflag *flags, const uint16_t *positions, uint32_t n, DDS_XTypes_BitBound bit_bound, uint8_t id)
{
  static const char *names[] = { "F0", "F1" };
  assert (n <= sizeof (names) / sizeof (names[0]));
  for (uint32_t i = 0; i < n; i++)
  {
    flags[i] = (struct xt_bitflag) { .position = positions[i] };
    ddsrt_strlcpy (flags[i].detail.name, names[i], sizeof (flags[i].detail.name));
    ddsi_xt_get_namehash (flags[i].detail.name_hash, names[i]);
  }
  *disc = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_BITMASK,
    ._u.bitmask = { .flags = DDS_XTypes_IS_FINAL, .bit_bound = bit_bound, .bitflags = { .length = n, .seq = flags } } } };
  init_test_hash_id (&disc->xt.id, id);
}

/* Checks that RD is not assignable from WR because of type widening, with
   WITNESS the discriminator value in the detail, or none if NULL */
static void check_widening (struct ddsi_domaingv *gv, struct widening_union *rd, struct widening_union *wr, const dds_type_consistency_enforcement_qospolicy_t *tce, const char *witness)
{
  struct ddsi_non_assignability_reason reason;
  memset (&reason, 0, sizeof (reason));
  const bool ok = ddsi_xt_is_assignable_from (gv, &rd->type.xt, &wr->type.xt, tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, DDSI_NONASSIGN_REASON_DETAIL_PATH);
  if (ok || reason.code != DDSI_NONASSIGN_WIDENING)
    printf ("expected type widening, got %s (%d) %s %s\n", ok ? "assignable" : "not assignable", (int) reason.code, reason.path, reason.detail);
  CU_ASSERT_FATAL (!ok);
  CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_WIDENING);
  CU_ASSERT_NEQ (strstr (reason.detail, "reader member would take a default the writer did not send"), NULL);
  if (witness)
  {
    char expected[64];
    (void) snprintf (expected, sizeof (expected), "(discriminator value %s)", witness);
    if (strstr (reason.detail, expected) == NULL)
      printf ("expected %s in: %s\n", expected, reason.detail);
    CU_ASSERT_NEQ (strstr (reason.detail, expected), NULL);
  }
  else
  {
    CU_ASSERT_EQ (strstr (reason.detail, "(discriminator value"), NULL);
  }
}

static bool widening_assignable (struct ddsi_domaingv *gv, struct widening_union *rd, struct widening_union *wr, const dds_type_consistency_enforcement_qospolicy_t *tce)
{
  struct ddsi_non_assignability_reason reason;
  const bool ok = ddsi_xt_is_assignable_from (gv, &rd->type.xt, &wr->type.xt, tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, DDSI_NONASSIGN_REASON_DETAIL_PATH);
  if (!ok)
    printf ("not assignable (%d) %s %s\n", (int) reason.code, reason.path, reason.detail);
  return ok;
}

/* With prevent_type_widening, a discriminator value that is valid in both
   types and that selects a reader member but no writer member is widening.
   The writer may send it, and the reader would give its member the default
   value. A writer with a default member always selects a member. The check
   covers the whole range of each kind of discriminator, including the 64-bit
   ones, where the search for the smallest such value must not overflow. Run
   it with UBSAN_OPTIONS=halt_on_error=1. */
CU_Test (ddsc_typewrap, union_prevent_widening_domains, .init = unions_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, .prevent_type_widening = true };
  struct ddsi_type disc, wdisc;
  struct widening_union r, w;
  int32_t all[256], rlabels[2] = { 0, 0 };
  for (uint32_t i = 0; i < 256; i++)
    all[i] = INT8_MIN + (int32_t) i;

  /* int8: the writer covers the domain, so every value selects a writer
     member; without -128 or 127 it does not */
  set_primitive_disc (&disc, DDS_XTypes_TK_INT8);
  build_widening_union (&r, &disc, rlabels, 1, true, 1);
  build_widening_union (&w, &disc, all, 256, false, 2);
  CU_ASSERT (widening_assignable (gv, &r, &w, &tce));
  build_widening_union (&w, &disc, all + 1, 255, false, 2);
  check_widening (gv, &r, &w, &tce, "-128");
  {
    struct ddsi_non_assignability_reason reason;
    CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &r.type.xt, &w.type.xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, DDSI_NONASSIGN_REASON_DETAIL_PATH));
    CU_ASSERT_NEQ (strstr (reason.detail, "reader member d[id=2]"), NULL);
    CU_ASSERT_NEQ (strstr (reason.detail, "writer member <missing>"), NULL);
  }
  build_widening_union (&w, &disc, all, 255, false, 2);
  check_widening (gv, &r, &w, &tce, "127");
  tce.prevent_type_widening = false;
  CU_ASSERT (widening_assignable (gv, &r, &w, &tce));
  tce.prevent_type_widening = true;

  /* int64 and uint64: the smallest value without a writer label is the
     lower end of the range */
  set_primitive_disc (&disc, DDS_XTypes_TK_INT64);
  check_widening (gv, &r, &w, &tce, "-9223372036854775808");
  int32_t u8[256];
  for (uint32_t i = 0; i < 256; i++)
    u8[i] = (int32_t) i;
  set_primitive_disc (&disc, DDS_XTypes_TK_UINT64);
  build_widening_union (&w, &disc, u8, 256, false, 2);
  check_widening (gv, &r, &w, &tce, "256");
  u8[127] = 255; /* 0..254 without 127 */
  build_widening_union (&w, &disc, u8, 255, false, 2);
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &w.type), DDS_RETCODE_OK);
  check_widening (gv, &r, &w, &tce, "127");
  u8[127] = -1;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &w.type), DDS_RETCODE_BAD_PARAMETER);
  u8[127] = 127;

  /* uint32: label -1 is 2^32-1, also in the detail */
  int32_t wl[3] = { 0, 1, 4 };
  set_primitive_disc (&disc, DDS_XTypes_TK_UINT32);
  rlabels[0] = 1; rlabels[1] = -1;
  build_widening_union (&r, &disc, rlabels, 2, false, 1);
  build_widening_union (&w, &disc, wl, 2, false, 2);
  check_widening (gv, &r, &w, &tce, "4294967295");

  /* Without a common label, the pair is rejected for that reason, with or
     without the flag */
  set_primitive_disc (&disc, DDS_XTypes_TK_INT32);
  rlabels[0] = 5;
  build_widening_union (&r, &disc, rlabels, 1, false, 1);
  build_widening_union (&w, &disc, wl, 3, false, 2);
  {
    struct ddsi_non_assignability_reason reason;
    for (int ptw = 0; ptw <= 1; ptw++)
    {
      tce.prevent_type_widening = ptw;
      CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &r.type.xt, &w.type.xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
      CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_NO_OVERLAP);
    }
  }

  /* A bitmask with flags at 0 and 2 has values 0, 1, 4 and 5 */
  struct xt_bitflag flags[2];
  set_bitmask_disc (&disc, flags, (const uint16_t[]) { 0, 2 }, 2, 8, 3);
  int32_t bl[4] = { 0, 1, 4, 5 };
  rlabels[0] = 1;
  build_widening_union (&r, &disc, rlabels, 1, true, 1);
  build_widening_union (&w, &disc, bl, 4, false, 2);
  CU_ASSERT (widening_assignable (gv, &r, &w, &tce));
  build_widening_union (&w, &disc, bl, 3, false, 2);
  check_widening (gv, &r, &w, &tce, "5");
  /* A reader without a default member and a label the writer lacks, and
     one with only labels the writer has */
  rlabels[1] = 5;
  build_widening_union (&r, &disc, rlabels, 2, false, 1);
  check_widening (gv, &r, &w, &tce, "5");
  rlabels[1] = 4;
  CU_ASSERT (widening_assignable (gv, &r, &w, &tce));

  /* A uint8 writer and the same bitmask at the reader: the values the
     reader cannot hold follow its try_construct setting */
  set_primitive_disc (&wdisc, DDS_XTypes_TK_UINT8);
  build_widening_union (&r, &disc, rlabels, 1, true, 1);
  build_widening_union (&w, &wdisc, bl, 3, false, 2);
  check_widening (gv, &r, &w, &tce, "5");
  build_widening_union (&w, &wdisc, bl, 4, false, 2);
  CU_ASSERT (widening_assignable (gv, &r, &w, &tce));

  /* A bitmask of 64 bits with flags at 0 and 63: value 2^63 has no label,
     and is not reported as a value, which would not fit */
  set_bitmask_disc (&disc, flags, (const uint16_t[]) { 0, 63 }, 2, 64, 4);
  build_widening_union (&r, &disc, rlabels, 1, true, 1);
  build_widening_union (&w, &disc, bl, 2, false, 2);
  check_widening (gv, &r, &w, &tce, NULL);

  /* An enum: the writer lacks C */
  struct xt_enum_literal lit3[3];
  init_enum_disc (&disc, lit3, 3, 5);
  rlabels[0] = 0;
  build_widening_union (&r, &disc, rlabels, 1, true, 1);
  build_widening_union (&w, &disc, bl, 2, false, 2);
  check_widening (gv, &r, &w, &tce, "2");
  int32_t el[3] = { 0, 1, 2 };
  build_widening_union (&w, &disc, el, 3, false, 2);
  CU_ASSERT (widening_assignable (gv, &r, &w, &tce));

  /* A writer with a default member always selects a member */
  set_primitive_disc (&disc, DDS_XTypes_TK_INT64);
  rlabels[0] = 1; rlabels[1] = 2;
  build_widening_union (&r, &disc, rlabels, 2, true, 1);
  build_widening_union (&w, &disc, rlabels, 1, true, 2);
  CU_ASSERT (widening_assignable (gv, &r, &w, &tce));
}
