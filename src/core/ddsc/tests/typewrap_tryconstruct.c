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

/* A received type with TRIM on a member that cannot be trimmed (XTypes 1.3
   Table 11) stays valid, so that deployed peers keep matching. Such a
   setting does not affect assignability either: a reader with TRIM on a
   long and on a bitmask member matches a writer that has DISCARD there, and
   the other way around. */
CU_Test (ddsc_typewrap, member_trim_assignable, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  struct ddsi_type int32_type = { .refc = 1, .xt = { ._d = DDS_XTypes_TK_INT32 } };
  struct xt_bitflag bitflag = { .position = 0, .detail.name = "F" };
  struct ddsi_type bitmask_type = {
    .refc = 1,
    .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_BITMASK, ._u.bitmask = {
      .flags = DDS_XTypes_IS_FINAL, .bit_bound = 8, .bitflags = { .length = 1, .seq = &bitflag }
    } }
  };
  init_test_hash_id (&bitmask_type.xt.id, 1);

  static const DDS_XTypes_StructMemberFlag tc[] = { DDS_XTypes_TRY_CONSTRUCT_TRIM, DDS_XTypes_TRY_CONSTRUCT_DISCARD };
  struct xt_struct_member members[2][2];
  struct ddsi_type s[2];
  for (uint8_t i = 0; i < 2; i++)
  {
    members[i][0] = (struct xt_struct_member) { .id = 1, .flags = tc[i], .type = &int32_type };
    members[i][1] = (struct xt_struct_member) { .id = 2, .flags = tc[i], .type = &bitmask_type };
    static const char *names[] = { "l", "b" };
    for (size_t j = 0; j < 2; j++)
    {
      ddsrt_strlcpy (members[i][j].detail.name, names[j], sizeof (members[i][j].detail.name));
      ddsi_xt_get_namehash (members[i][j].detail.name_hash, members[i][j].detail.name);
    }
    init_assignability_struct (&s[i], (uint8_t) (2 + i), DDS_XTypes_IS_APPENDABLE, 2, members[i]);
    CU_ASSERT_EQ_FATAL (ddsi_xt_validate (gv, &s[i]), DDS_RETCODE_OK);
  }

  struct ddsi_non_assignability_reason reason;
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &s[0].xt, &s[1].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &s[1].xt, &s[0].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
}
