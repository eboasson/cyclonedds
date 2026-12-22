/*
 * Copyright(c) 2026 ZettaScale Technology and others
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v. 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
 * v. 1.0 which is available at
 * http://www.eclipse.org/org/documents/edl-v10.php.
 *
 * SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause
 */

#include <stdio.h>
#include <string.h>

#include "CUnit/Test.h"
#include "dyntypelib.h"

#define EXT_MASK (DDS_XTypes_IS_FINAL | DDS_XTypes_IS_APPENDABLE | DDS_XTypes_IS_MUTABLE)

static uint16_t type_ext (struct dyntypelib *dtl, const char *module, const char *name)
{
  char scoped[100];
  (void) snprintf (scoped, sizeof (scoped), "::%s::%s", module, name);
  const struct dyntype *t = dtl_lookup_typename (dtl, scoped);
  CU_ASSERT_NEQ_FATAL (t, NULL);
  const DDS_XTypes_CompleteTypeObject *to = &t->typeobj->_u.complete;
  switch (to->_d)
  {
    case DDS_XTypes_TK_STRUCTURE: return to->_u.struct_type.struct_flags & EXT_MASK;
    case DDS_XTypes_TK_UNION: return to->_u.union_type.union_flags & EXT_MASK;
    case DDS_XTypes_TK_ENUM: return to->_u.enumerated_type.enum_flags & EXT_MASK;
    case DDS_XTypes_TK_BITMASK: return to->_u.bitmask_type.bitmask_flags & EXT_MASK;
    default: CU_FAIL_FATAL ("unexpected type kind"); return 0;
  }
}

static void load (struct dyntypelib *dtl, const char *module)
{
  char var[64];
  (void) snprintf (var, sizeof (var), "MODULE=%s", module);
  const char *vars[] = { var, NULL };
  struct dyntypelib_error err;
  CU_ASSERT_EQ_FATAL (dtl_add_xml_type_library_with_vars (dtl, DYNTYPELIB_TEST_DATA_DIR "/default_ext.xml", vars, &err), DDS_RETCODE_OK);
}

/* Types without an extensibility are final, as in idlc. The default applies
   to structs without a base and to unions; enums and bitmasks are appendable
   with an appendable default and final otherwise, as they cannot be mutable;
   a derived struct has the extensibility of its base. */
CU_Test (dyntypelib, default_extensibility)
{
  dds_entity_t participant = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (participant, 0);
  struct dyntypelib *dtl = dtl_new (participant);
  static const struct {
    const char *module;
    bool set;
    enum dds_dynamic_type_extensibility ext;
    uint16_t aggr, enum_bitmask;
  } tests[] = {
    { "Unset", false, DDS_DYNAMIC_TYPE_EXT_FINAL, DDS_XTypes_IS_FINAL, DDS_XTypes_IS_FINAL },
    { "Final", true, DDS_DYNAMIC_TYPE_EXT_FINAL, DDS_XTypes_IS_FINAL, DDS_XTypes_IS_FINAL },
    { "Appendable", true, DDS_DYNAMIC_TYPE_EXT_APPENDABLE, DDS_XTypes_IS_APPENDABLE, DDS_XTypes_IS_APPENDABLE },
    { "Mutable", true, DDS_DYNAMIC_TYPE_EXT_MUTABLE, DDS_XTypes_IS_MUTABLE, DDS_XTypes_IS_FINAL }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    if (tests[i].set)
      CU_ASSERT_EQ_FATAL (dtl_set_default_extensibility (dtl, tests[i].ext), DDS_RETCODE_OK);
    load (dtl, tests[i].module);
    CU_ASSERT_EQ (type_ext (dtl, tests[i].module, "S"), tests[i].aggr);
    CU_ASSERT_EQ (type_ext (dtl, tests[i].module, "U"), tests[i].aggr);
    CU_ASSERT_EQ (type_ext (dtl, tests[i].module, "E"), tests[i].enum_bitmask);
    CU_ASSERT_EQ (type_ext (dtl, tests[i].module, "B"), tests[i].enum_bitmask);
    CU_ASSERT_EQ (type_ext (dtl, tests[i].module, "Base"), DDS_XTypes_IS_MUTABLE);
    CU_ASSERT_EQ (type_ext (dtl, tests[i].module, "Derived"), DDS_XTypes_IS_MUTABLE);
    CU_ASSERT_EQ (type_ext (dtl, tests[i].module, "DerivedS"), tests[i].aggr);
  }

  /* The default applies to libraries added after setting it, not to those
     already loaded; an invalid value is refused and changes nothing */
  CU_ASSERT_EQ (type_ext (dtl, "Final", "S"), DDS_XTypes_IS_FINAL);
  CU_ASSERT_EQ (type_ext (dtl, "Appendable", "S"), DDS_XTypes_IS_APPENDABLE);
  CU_ASSERT_EQ (dtl_set_default_extensibility (dtl, (enum dds_dynamic_type_extensibility) (DDS_DYNAMIC_TYPE_EXT_MUTABLE + 1)), DDS_RETCODE_BAD_PARAMETER);
  load (dtl, "AfterInvalid");
  CU_ASSERT_EQ (type_ext (dtl, "AfterInvalid", "S"), DDS_XTypes_IS_MUTABLE);

  dtl_free (dtl);
  CU_ASSERT_EQ (dds_delete (participant), DDS_RETCODE_OK);
}
