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

#include "CUnit/Theory.h"
#include "dds/dds.h"
#include "dds/ddsrt/atomics.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/string.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "ddsi__typelib.h"
#include "ddsi__typewrap.h"
#include "ddsi__xt_impl.h"
#include "test_util.h"
#include "typewrap_common.h"

struct enum_literal {
  const char *name;
  int32_t value;
  uint16_t flags;
};

struct bitflag {
  const char *name;
  uint16_t position;
};

struct struct_member {
  const char *name;
  uint32_t id;
};

struct union_member {
  const char *name;
  uint32_t id;
  int32_t label;
};

static void check_typeobject (
    const struct DDS_XTypes_TypeObject *typeobj,
    dds_return_t expected_ret)
{
  ddsi_typeid_t typeid;
  dds_return_t ret = ddsi_typeobj_get_hash_id (typeobj, &typeid);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *type = NULL;
  ddsrt_mutex_lock (&gv->typelib_lock);
  ret = ddsi_type_ref_id_locked (gv, &type, &typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  if (ret == DDS_RETCODE_OK)
  {
    ret = ddsi_type_add_typeobj (gv, type, typeobj);
    CU_ASSERT_EQ (ret, expected_ret);
    ddsi_type_unref_locked (gv, type);
  }
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

static void check_enum_typeobject (
    const char *name,
    uint16_t bit_bound,
    const struct enum_literal *literals,
    uint32_t n_literals,
    dds_return_t expected_ret)
{
  struct DDS_XTypes_CompleteEnumeratedLiteral literal_buf[5] = {0};
  CU_ASSERT_LEQ_FATAL (n_literals, sizeof (literal_buf) / sizeof (literal_buf[0]));
  for (uint32_t n = 0; n < n_literals; n++)
  {
    literal_buf[n].common.value = literals[n].value;
    literal_buf[n].common.flags = literals[n].flags;
    ddsrt_strlcpy (literal_buf[n].detail.name, literals[n].name, sizeof (literal_buf[n].detail.name));
  }

  struct DDS_XTypes_TypeObject typeobj = {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_ENUM,
      ._u.enumerated_type = {
        .enum_flags = DDS_XTypes_IS_FINAL,
        .header = { .common = { .bit_bound = bit_bound } },
        .literal_seq = {
          ._maximum = n_literals,
          ._length = n_literals,
          ._buffer = literal_buf,
          ._release = false
        }
      }
    }
  };
  ddsrt_strlcpy (typeobj._u.complete._u.enumerated_type.header.detail.type_name, name,
      sizeof (typeobj._u.complete._u.enumerated_type.header.detail.type_name));

  check_typeobject (&typeobj, expected_ret);
}

static void check_bitmask_typeobject (
    const char *name,
    uint16_t bit_bound,
    const struct bitflag *bitflags,
    uint32_t n_bitflags,
    dds_return_t expected_ret)
{
  struct DDS_XTypes_CompleteBitflag bitflag_buf[5] = {0};
  CU_ASSERT_LEQ_FATAL (n_bitflags, sizeof (bitflag_buf) / sizeof (bitflag_buf[0]));
  for (uint32_t n = 0; n < n_bitflags; n++)
  {
    bitflag_buf[n].common.position = bitflags[n].position;
    ddsrt_strlcpy (bitflag_buf[n].detail.name, bitflags[n].name, sizeof (bitflag_buf[n].detail.name));
  }

  struct DDS_XTypes_TypeObject typeobj = {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_BITMASK,
      ._u.bitmask_type = {
        .bitmask_flags = DDS_XTypes_IS_FINAL,
        .header = { .common = { .bit_bound = bit_bound } },
        .flag_seq = {
          ._maximum = n_bitflags,
          ._length = n_bitflags,
          ._buffer = bitflag_buf,
          ._release = false
        }
      }
    }
  };
  ddsrt_strlcpy (typeobj._u.complete._u.bitmask_type.header.detail.type_name, name,
      sizeof (typeobj._u.complete._u.bitmask_type.header.detail.type_name));

  check_typeobject (&typeobj, expected_ret);
}

static void check_enum_typeobject_minimal (
    uint16_t bit_bound,
    const struct enum_literal *literals,
    uint32_t n_literals,
    dds_return_t expected_ret)
{
  struct DDS_XTypes_MinimalEnumeratedLiteral literal_buf[5] = {0};
  CU_ASSERT_LEQ_FATAL (n_literals, sizeof (literal_buf) / sizeof (literal_buf[0]));
  for (uint32_t n = 0; n < n_literals; n++)
  {
    literal_buf[n].common.value = literals[n].value;
    literal_buf[n].common.flags = literals[n].flags;
    ddsi_xt_get_namehash (literal_buf[n].detail.name_hash, literals[n].name);
  }

  struct DDS_XTypes_TypeObject typeobj = {
    ._d = DDS_XTypes_EK_MINIMAL,
    ._u.minimal = {
      ._d = DDS_XTypes_TK_ENUM,
      ._u.enumerated_type = {
        .enum_flags = DDS_XTypes_IS_FINAL,
        .header = { .common = { .bit_bound = bit_bound } },
        .literal_seq = {
          ._maximum = n_literals,
          ._length = n_literals,
          ._buffer = literal_buf,
          ._release = false
        }
      }
    }
  };
  check_typeobject (&typeobj, expected_ret);
}

static void check_bitmask_typeobject_minimal (
    uint16_t bit_bound,
    const struct bitflag *bitflags,
    uint32_t n_bitflags,
    dds_return_t expected_ret)
{
  struct DDS_XTypes_MinimalBitflag bitflag_buf[5] = {0};
  CU_ASSERT_LEQ_FATAL (n_bitflags, sizeof (bitflag_buf) / sizeof (bitflag_buf[0]));
  for (uint32_t n = 0; n < n_bitflags; n++)
  {
    bitflag_buf[n].common.position = bitflags[n].position;
    ddsi_xt_get_namehash (bitflag_buf[n].detail.name_hash, bitflags[n].name);
  }

  struct DDS_XTypes_TypeObject typeobj = {
    ._d = DDS_XTypes_EK_MINIMAL,
    ._u.minimal = {
      ._d = DDS_XTypes_TK_BITMASK,
      ._u.bitmask_type = {
        .bitmask_flags = DDS_XTypes_IS_FINAL,
        .header = { .common = { .bit_bound = bit_bound } },
        .flag_seq = {
          ._maximum = n_bitflags,
          ._length = n_bitflags,
          ._buffer = bitflag_buf,
          ._release = false
        }
      }
    }
  };
  check_typeobject (&typeobj, expected_ret);
}

static void check_struct_typeobject (
    const char *name,
    const struct struct_member *members,
    uint32_t n_members,
    dds_return_t expected_ret)
{
  struct DDS_XTypes_CompleteStructMember member_buf[5] = {0};
  CU_ASSERT_LEQ_FATAL (n_members, sizeof (member_buf) / sizeof (member_buf[0]));
  for (uint32_t n = 0; n < n_members; n++)
  {
    member_buf[n].common.member_id = members[n].id;
    member_buf[n].common.member_flags = DDS_XTypes_TRY_CONSTRUCT1;
    member_buf[n].common.member_type_id._d = DDS_XTypes_TK_INT32;
    ddsrt_strlcpy (member_buf[n].detail.name, members[n].name, sizeof (member_buf[n].detail.name));
  }

  struct DDS_XTypes_TypeObject typeobj = {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_STRUCTURE,
      ._u.struct_type = {
        .struct_flags = DDS_XTypes_IS_FINAL,
        .member_seq = {
          ._maximum = n_members,
          ._length = n_members,
          ._buffer = member_buf,
          ._release = false
        }
      }
    }
  };
  ddsrt_strlcpy (typeobj._u.complete._u.struct_type.header.detail.type_name, name,
      sizeof (typeobj._u.complete._u.struct_type.header.detail.type_name));

  check_typeobject (&typeobj, expected_ret);
}

static void check_union_typeobject (
    const char *name,
    uint8_t discriminator_type,
    const struct union_member *members,
    uint32_t n_members,
    uint16_t union_flags,
    dds_return_t expected_ret)
{
  int32_t label_buf[5] = {0};
  struct DDS_XTypes_CompleteUnionMember member_buf[5] = {0};
  CU_ASSERT_LEQ_FATAL (n_members, sizeof (member_buf) / sizeof (member_buf[0]));
  for (uint32_t n = 0; n < n_members; n++)
  {
    label_buf[n] = members[n].label;
    member_buf[n].common.member_id = members[n].id;
    member_buf[n].common.member_flags = DDS_XTypes_TRY_CONSTRUCT1;
    member_buf[n].common.type_id._d = DDS_XTypes_TK_INT32;
    member_buf[n].common.label_seq._maximum = 1;
    member_buf[n].common.label_seq._length = 1;
    member_buf[n].common.label_seq._buffer = &label_buf[n];
    member_buf[n].common.label_seq._release = false;
    ddsrt_strlcpy (member_buf[n].detail.name, members[n].name, sizeof (member_buf[n].detail.name));
  }

  struct DDS_XTypes_TypeObject typeobj = {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_UNION,
      ._u.union_type = {
        .union_flags = union_flags,
        .discriminator = {
          .common = {
            .member_flags = DDS_XTypes_TRY_CONSTRUCT1,
            .type_id = { ._d = discriminator_type }
          }
        },
        .member_seq = {
          ._maximum = n_members,
          ._length = n_members,
          ._buffer = member_buf,
          ._release = false
        }
      }
    }
  };
  ddsrt_strlcpy (typeobj._u.complete._u.union_type.header.detail.type_name, name,
      sizeof (typeobj._u.complete._u.union_type.header.detail.type_name));

  check_typeobject (&typeobj, expected_ret);
}

static void check_final_union_typeobject (
    const char *name,
    uint8_t discriminator_type,
    const struct union_member *members,
    uint32_t n_members,
    dds_return_t expected_ret)
{
  check_union_typeobject (name, discriminator_type, members, n_members,
      DDS_XTypes_IS_FINAL, expected_ret);
}

static void check_union_discriminator_typeobject (
    const char *name,
    const struct DDS_XTypes_TypeIdentifier *discriminator_type,
    const struct union_member *members,
    uint32_t n_members,
    dds_return_t expected_ret)
{
  int32_t label_buf[5] = {0};
  struct DDS_XTypes_CompleteUnionMember member_buf[5] = {0};
  CU_ASSERT_LEQ_FATAL (n_members, sizeof (member_buf) / sizeof (member_buf[0]));
  for (uint32_t n = 0; n < n_members; n++)
  {
    label_buf[n] = members[n].label;
    member_buf[n].common.member_id = members[n].id;
    member_buf[n].common.member_flags = DDS_XTypes_TRY_CONSTRUCT1;
    member_buf[n].common.type_id._d = DDS_XTypes_TK_INT32;
    member_buf[n].common.label_seq._maximum = 1;
    member_buf[n].common.label_seq._length = 1;
    member_buf[n].common.label_seq._buffer = &label_buf[n];
    member_buf[n].common.label_seq._release = false;
    ddsrt_strlcpy (member_buf[n].detail.name, members[n].name, sizeof (member_buf[n].detail.name));
  }

  struct DDS_XTypes_TypeObject typeobj = {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_UNION,
      ._u.union_type = {
        .union_flags = DDS_XTypes_IS_FINAL,
        .discriminator = {
          .common = {
            .member_flags = DDS_XTypes_TRY_CONSTRUCT1,
            .type_id = *discriminator_type
          }
        },
        .member_seq = {
          ._maximum = n_members,
          ._length = n_members,
          ._buffer = member_buf,
          ._release = false
        }
      }
    }
  };
  ddsrt_strlcpy (typeobj._u.complete._u.union_type.header.detail.type_name, name,
      sizeof (typeobj._u.complete._u.union_type.header.detail.type_name));

  check_typeobject (&typeobj, expected_ret);
}

static void check_union_enum_typeobject (
    const char *name,
    const char *enum_name,
    uint16_t bit_bound,
    const struct enum_literal *literals,
    uint32_t n_literals,
    const struct union_member *members,
    uint32_t n_members,
    dds_return_t expected_ret)
{
  struct DDS_XTypes_CompleteEnumeratedLiteral literal_buf[5] = {0};
  CU_ASSERT_LEQ_FATAL (n_literals, sizeof (literal_buf) / sizeof (literal_buf[0]));
  for (uint32_t n = 0; n < n_literals; n++)
  {
    literal_buf[n].common.value = literals[n].value;
    literal_buf[n].common.flags = literals[n].flags;
    ddsrt_strlcpy (literal_buf[n].detail.name, literals[n].name, sizeof (literal_buf[n].detail.name));
  }

  struct DDS_XTypes_TypeObject enum_typeobj = {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_ENUM,
      ._u.enumerated_type = {
        .enum_flags = DDS_XTypes_IS_FINAL,
        .header = { .common = { .bit_bound = bit_bound } },
        .literal_seq = {
          ._maximum = n_literals,
          ._length = n_literals,
          ._buffer = literal_buf,
          ._release = false
        }
      }
    }
  };
  ddsrt_strlcpy (enum_typeobj._u.complete._u.enumerated_type.header.detail.type_name, enum_name,
      sizeof (enum_typeobj._u.complete._u.enumerated_type.header.detail.type_name));

  ddsi_typeid_t enum_typeid;
  dds_return_t ret = ddsi_typeobj_get_hash_id (&enum_typeobj, &enum_typeid);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  int32_t label_buf[5] = {0};
  struct DDS_XTypes_CompleteUnionMember member_buf[5] = {0};
  CU_ASSERT_LEQ_FATAL (n_members, sizeof (member_buf) / sizeof (member_buf[0]));
  for (uint32_t n = 0; n < n_members; n++)
  {
    label_buf[n] = members[n].label;
    member_buf[n].common.member_id = members[n].id;
    member_buf[n].common.member_flags = DDS_XTypes_TRY_CONSTRUCT1;
    member_buf[n].common.type_id._d = DDS_XTypes_TK_INT32;
    member_buf[n].common.label_seq._maximum = 1;
    member_buf[n].common.label_seq._length = 1;
    member_buf[n].common.label_seq._buffer = &label_buf[n];
    member_buf[n].common.label_seq._release = false;
    ddsrt_strlcpy (member_buf[n].detail.name, members[n].name, sizeof (member_buf[n].detail.name));
  }

  struct DDS_XTypes_TypeObject typeobj = {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_UNION,
      ._u.union_type = {
        .union_flags = DDS_XTypes_IS_FINAL,
        .discriminator = {
          .common = {
            .member_flags = DDS_XTypes_TRY_CONSTRUCT1,
            .type_id = enum_typeid.x
          }
        },
        .member_seq = {
          ._maximum = n_members,
          ._length = n_members,
          ._buffer = member_buf,
          ._release = false
        }
      }
    }
  };
  ddsrt_strlcpy (typeobj._u.complete._u.union_type.header.detail.type_name, name,
      sizeof (typeobj._u.complete._u.union_type.header.detail.type_name));

  ddsi_typeid_t typeid;
  ret = ddsi_typeobj_get_hash_id (&typeobj, &typeid);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *enum_type = NULL, *type = NULL;
  ddsrt_mutex_lock (&gv->typelib_lock);
  ret = ddsi_type_ref_id_locked (gv, &enum_type, &enum_typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  if (ret == DDS_RETCODE_OK)
  {
    ret = ddsi_type_add_typeobj (gv, enum_type, &enum_typeobj);
    CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  }

  ret = ddsi_type_ref_id_locked (gv, &type, &typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  if (ret == DDS_RETCODE_OK)
  {
    ret = ddsi_type_add_typeobj (gv, type, &typeobj);
    CU_ASSERT_EQ (ret, expected_ret);
  }
  ddsi_type_unref_locked (gv, type);
  ddsi_type_unref_locked (gv, enum_type);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

static void check_union_bitmask_typeobject (
    const char *name,
    const char *bitmask_name,
    uint16_t bit_bound,
    const struct bitflag *bitflags,
    uint32_t n_bitflags,
    const struct union_member *members,
    uint32_t n_members,
    dds_return_t expected_ret)
{
  struct DDS_XTypes_CompleteBitflag bitflag_buf[5] = {0};
  CU_ASSERT_LEQ_FATAL (n_bitflags, sizeof (bitflag_buf) / sizeof (bitflag_buf[0]));
  for (uint32_t n = 0; n < n_bitflags; n++)
  {
    bitflag_buf[n].common.position = bitflags[n].position;
    ddsrt_strlcpy (bitflag_buf[n].detail.name, bitflags[n].name, sizeof (bitflag_buf[n].detail.name));
  }

  struct DDS_XTypes_TypeObject bitmask_typeobj = {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_BITMASK,
      ._u.bitmask_type = {
        .bitmask_flags = DDS_XTypes_IS_FINAL,
        .header = { .common = { .bit_bound = bit_bound } },
        .flag_seq = {
          ._maximum = n_bitflags,
          ._length = n_bitflags,
          ._buffer = bitflag_buf,
          ._release = false
        }
      }
    }
  };
  ddsrt_strlcpy (bitmask_typeobj._u.complete._u.bitmask_type.header.detail.type_name, bitmask_name,
      sizeof (bitmask_typeobj._u.complete._u.bitmask_type.header.detail.type_name));

  ddsi_typeid_t bitmask_typeid;
  dds_return_t ret = ddsi_typeobj_get_hash_id (&bitmask_typeobj, &bitmask_typeid);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  int32_t label_buf[5] = {0};
  struct DDS_XTypes_CompleteUnionMember member_buf[5] = {0};
  CU_ASSERT_LEQ_FATAL (n_members, sizeof (member_buf) / sizeof (member_buf[0]));
  for (uint32_t n = 0; n < n_members; n++)
  {
    label_buf[n] = members[n].label;
    member_buf[n].common.member_id = members[n].id;
    member_buf[n].common.member_flags = DDS_XTypes_TRY_CONSTRUCT1;
    member_buf[n].common.type_id._d = DDS_XTypes_TK_INT32;
    member_buf[n].common.label_seq._maximum = 1;
    member_buf[n].common.label_seq._length = 1;
    member_buf[n].common.label_seq._buffer = &label_buf[n];
    member_buf[n].common.label_seq._release = false;
    ddsrt_strlcpy (member_buf[n].detail.name, members[n].name, sizeof (member_buf[n].detail.name));
  }

  struct DDS_XTypes_TypeObject typeobj = {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_UNION,
      ._u.union_type = {
        .union_flags = DDS_XTypes_IS_FINAL,
        .discriminator = {
          .common = {
            .member_flags = DDS_XTypes_TRY_CONSTRUCT1,
            .type_id = bitmask_typeid.x
          }
        },
        .member_seq = {
          ._maximum = n_members,
          ._length = n_members,
          ._buffer = member_buf,
          ._release = false
        }
      }
    }
  };
  ddsrt_strlcpy (typeobj._u.complete._u.union_type.header.detail.type_name, name,
      sizeof (typeobj._u.complete._u.union_type.header.detail.type_name));

  ddsi_typeid_t typeid;
  ret = ddsi_typeobj_get_hash_id (&typeobj, &typeid);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *bitmask_type = NULL, *type = NULL;
  ddsrt_mutex_lock (&gv->typelib_lock);
  ret = ddsi_type_ref_id_locked (gv, &bitmask_type, &bitmask_typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  if (ret == DDS_RETCODE_OK)
  {
    ret = ddsi_type_add_typeobj (gv, bitmask_type, &bitmask_typeobj);
    CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  }

  ret = ddsi_type_ref_id_locked (gv, &type, &typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_OK);
  if (ret == DDS_RETCODE_OK)
  {
    ret = ddsi_type_add_typeobj (gv, type, &typeobj);
    CU_ASSERT_EQ (ret, expected_ret);
  }
  ddsi_type_unref_locked (gv, type);
  ddsi_type_unref_locked (gv, bitmask_type);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

CU_Test (ddsc_typewrap, invalid_enum_typeobject, .init = typewrap_init, .fini = typewrap_fini)
{
  const struct enum_literal duplicate_adjacent[] = {
    { "DuplicateAdjacentA", 1 },
    { "DuplicateAdjacentB", 1 },
    { "DuplicateAdjacentC", 2 }
  };
  check_enum_typeobject ("DuplicateAdjacent", 4, duplicate_adjacent,
      sizeof (duplicate_adjacent) / sizeof (duplicate_adjacent[0]), DDS_RETCODE_BAD_PARAMETER);

  /* Literals must be in increasing order of their values, which also excludes
     duplicate values (XTypes 1.3 7.3.4.5) */
  const struct enum_literal duplicate_middle[] = {
    { "DuplicateMiddleA", 0 },
    { "DuplicateMiddleB", 3 },
    { "DuplicateMiddleC", 3 },
    { "DuplicateMiddleD", 12 }
  };
  check_enum_typeobject ("DuplicateMiddle", 5, duplicate_middle,
      sizeof (duplicate_middle) / sizeof (duplicate_middle[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal duplicate_at_min[] = {
    { "DuplicateAtMinA", 0 },
    { "DuplicateAtMinB", 0 },
    { "DuplicateAtMinC", 5 },
    { "DuplicateAtMinD", 7 }
  };
  check_enum_typeobject ("DuplicateAtMin", 4, duplicate_at_min,
      sizeof (duplicate_at_min) / sizeof (duplicate_at_min[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal duplicate_at_max[] = {
    { "DuplicateAtMaxA", 0 },
    { "DuplicateAtMaxB", 1 },
    { "DuplicateAtMaxC", 7 },
    { "DuplicateAtMaxD", 7 }
  };
  check_enum_typeobject ("DuplicateAtMax", 4, duplicate_at_max,
      sizeof (duplicate_at_max) / sizeof (duplicate_at_max[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal duplicate_run[] = {
    { "DuplicateRunA", 1 },
    { "DuplicateRunB", 2 },
    { "DuplicateRunC", 2 },
    { "DuplicateRunD", 2 },
    { "DuplicateRunE", 6 }
  };
  check_enum_typeobject ("DuplicateRun", 4, duplicate_run,
      sizeof (duplicate_run) / sizeof (duplicate_run[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal unsorted_unique[] = {
    { "UnsortedUniqueA", 1 },
    { "UnsortedUniqueB", 0 }
  };
  check_enum_typeobject ("UnsortedUnique", 4, unsorted_unique,
      sizeof (unsorted_unique) / sizeof (unsorted_unique[0]), DDS_RETCODE_BAD_PARAMETER);
  check_enum_typeobject_minimal (4, unsorted_unique,
      sizeof (unsorted_unique) / sizeof (unsorted_unique[0]), DDS_RETCODE_BAD_PARAMETER);

  /* The same literals in increasing order are valid */
  const struct enum_literal sorted_unique[] = {
    { "UnsortedUniqueB", 0 },
    { "UnsortedUniqueA", 1 }
  };
  check_enum_typeobject ("SortedUnique", 4, sorted_unique,
      sizeof (sorted_unique) / sizeof (sorted_unique[0]), DDS_RETCODE_OK);
  check_enum_typeobject_minimal (4, sorted_unique,
      sizeof (sorted_unique) / sizeof (sorted_unique[0]), DDS_RETCODE_OK);

  const struct enum_literal unsorted_negative[] = {
    { "UnsortedNegativeX", 0 },
    { "UnsortedNegativeY", -1 }
  };
  check_enum_typeobject ("UnsortedNegative", 4, unsorted_negative,
      sizeof (unsorted_negative) / sizeof (unsorted_negative[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal unsorted_with_duplicate_middle[] = {
    { "UnsortedWithDuplicateMiddleA", 0 },
    { "UnsortedWithDuplicateMiddleB", 3 },
    { "UnsortedWithDuplicateMiddleC", 12 },
    { "UnsortedWithDuplicateMiddleD", 3 }
  };
  check_enum_typeobject ("UnsortedWithDuplicateMiddle", 5, unsorted_with_duplicate_middle,
      sizeof (unsorted_with_duplicate_middle) / sizeof (unsorted_with_duplicate_middle[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal unsorted_with_duplicate_at_min[] = {
    { "UnsortedWithDuplicateAtMinA", 7 },
    { "UnsortedWithDuplicateAtMinB", 0 },
    { "UnsortedWithDuplicateAtMinC", 5 },
    { "UnsortedWithDuplicateAtMinD", 0 }
  };
  check_enum_typeobject ("UnsortedWithDuplicateAtMin", 4, unsorted_with_duplicate_at_min,
      sizeof (unsorted_with_duplicate_at_min) / sizeof (unsorted_with_duplicate_at_min[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal unsorted_with_duplicate_at_max[] = {
    { "UnsortedWithDuplicateAtMaxA", 0 },
    { "UnsortedWithDuplicateAtMaxB", 7 },
    { "UnsortedWithDuplicateAtMaxC", 1 },
    { "UnsortedWithDuplicateAtMaxD", 7 }
  };
  check_enum_typeobject ("UnsortedWithDuplicateAtMax", 4, unsorted_with_duplicate_at_max,
      sizeof (unsorted_with_duplicate_at_max) / sizeof (unsorted_with_duplicate_at_max[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal unsorted_with_duplicate_run[] = {
    { "UnsortedWithDuplicateRunA", 6 },
    { "UnsortedWithDuplicateRunB", 2 },
    { "UnsortedWithDuplicateRunC", 2 },
    { "UnsortedWithDuplicateRunD", 1 },
    { "UnsortedWithDuplicateRunE", 2 }
  };
  check_enum_typeobject ("UnsortedWithDuplicateRun", 4, unsorted_with_duplicate_run,
      sizeof (unsorted_with_duplicate_run) / sizeof (unsorted_with_duplicate_run[0]), DDS_RETCODE_BAD_PARAMETER);

  /* Duplicate names with values in increasing order */
  const struct enum_literal duplicate_name_adjacent[] = {
    { "DuplicateNameAdjacentA", 0 },
    { "DuplicateNameAdjacentA", 1 },
    { "DuplicateNameAdjacentC", 2 }
  };
  check_enum_typeobject ("DuplicateNameAdjacent", 4, duplicate_name_adjacent,
      sizeof (duplicate_name_adjacent) / sizeof (duplicate_name_adjacent[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal duplicate_name_non_adjacent[] = {
    { "DuplicateNameNonAdjacentA", 1 },
    { "DuplicateNameNonAdjacentB", 2 },
    { "DuplicateNameNonAdjacentA", 3 },
    { "DuplicateNameNonAdjacentD", 4 }
  };
  check_enum_typeobject ("DuplicateNameNonAdjacent", 4, duplicate_name_non_adjacent,
      sizeof (duplicate_name_non_adjacent) / sizeof (duplicate_name_non_adjacent[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal duplicate_name_run[] = {
    { "DuplicateNameRunB", 0 },
    { "DuplicateNameRunD", 2 },
    { "DuplicateNameRunB", 3 },
    { "DuplicateNameRunA", 4 },
    { "DuplicateNameRunB", 5 }
  };
  check_enum_typeobject ("DuplicateNameRun", 4, duplicate_name_run,
      sizeof (duplicate_name_run) / sizeof (duplicate_name_run[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal too_large_two_bits[] = {
    { "TwoBitsMin", -2 },
    { "TwoBitsMax", 1 },
    { "TwoBitsTooLarge", 2 }
  };
  check_enum_typeobject ("TooLargeForTwoBits", 2, too_large_two_bits,
      sizeof (too_large_two_bits) / sizeof (too_large_two_bits[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal too_large_eight_bits[] = {
    { "EightBitsMin", -128 },
    { "EightBitsMax", 127 },
    { "EightBitsTooLarge", 128 }
  };
  check_enum_typeobject ("TooLargeForEightBits", 8, too_large_eight_bits,
      sizeof (too_large_eight_bits) / sizeof (too_large_eight_bits[0]), DDS_RETCODE_BAD_PARAMETER);

  check_enum_typeobject ("NoSymbols", 8, NULL, 0, DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal negative_values[] = {
    { "NegativeMin", -1 },
    { "NegativeMid", 0 }
  };
  check_enum_typeobject ("NegativeValues", 1, negative_values,
      sizeof (negative_values) / sizeof (negative_values[0]), DDS_RETCODE_OK);

  /* At most one literal can be the default */
  const struct enum_literal two_defaults[] = {
    { "TwoDefaultsA", 0, DDS_XTypes_IS_DEFAULT },
    { "TwoDefaultsB", 1, DDS_XTypes_IS_DEFAULT }
  };
  check_enum_typeobject ("TwoDefaults", 4, two_defaults,
      sizeof (two_defaults) / sizeof (two_defaults[0]), DDS_RETCODE_BAD_PARAMETER);
  check_enum_typeobject_minimal (4, two_defaults,
      sizeof (two_defaults) / sizeof (two_defaults[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal one_default[] = {
    { "OneDefaultA", 0, 0 },
    { "OneDefaultB", 1, DDS_XTypes_IS_DEFAULT },
    { "OneDefaultC", 2, 0 }
  };
  check_enum_typeobject ("OneDefault", 4, one_default,
      sizeof (one_default) / sizeof (one_default[0]), DDS_RETCODE_OK);
  check_enum_typeobject_minimal (4, one_default,
      sizeof (one_default) / sizeof (one_default[0]), DDS_RETCODE_OK);

  const struct enum_literal no_default[] = {
    { "NoDefaultA", 0, 0 },
    { "NoDefaultB", 1, 0 }
  };
  check_enum_typeobject ("NoDefault", 4, no_default,
      sizeof (no_default) / sizeof (no_default[0]), DDS_RETCODE_OK);
}

CU_Test (ddsc_typewrap, invalid_bitmask_typeobject, .init = typewrap_init, .fini = typewrap_fini)
{
  const struct bitflag duplicate_adjacent[] = {
    { "DuplicateAdjacentA", 1 },
    { "DuplicateAdjacentB", 1 },
    { "DuplicateAdjacentC", 2 }
  };
  check_bitmask_typeobject ("DuplicateAdjacentBitflag", 8, duplicate_adjacent,
      sizeof (duplicate_adjacent) / sizeof (duplicate_adjacent[0]), DDS_RETCODE_BAD_PARAMETER);

  /* Flags must be in increasing order of their positions, which also excludes
     duplicate positions (XTypes 1.3 7.3.4.5) */
  const struct bitflag duplicate_sorted[] = {
    { "DuplicateSortedA", 0 },
    { "DuplicateSortedB", 3 },
    { "DuplicateSortedC", 3 },
    { "DuplicateSortedD", 7 }
  };
  check_bitmask_typeobject ("DuplicateSortedBitflag", 8, duplicate_sorted,
      sizeof (duplicate_sorted) / sizeof (duplicate_sorted[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct bitflag duplicate_run[] = {
    { "DuplicateRunA", 1 },
    { "DuplicateRunB", 2 },
    { "DuplicateRunC", 2 },
    { "DuplicateRunD", 2 },
    { "DuplicateRunE", 6 }
  };
  check_bitmask_typeobject ("DuplicateRunBitflag", 8, duplicate_run,
      sizeof (duplicate_run) / sizeof (duplicate_run[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct bitflag unsorted[] = {
    { "P2", 2 },
    { "P0", 0 }
  };
  check_bitmask_typeobject ("UnsortedBitflags", 8, unsorted,
      sizeof (unsorted) / sizeof (unsorted[0]), DDS_RETCODE_BAD_PARAMETER);
  check_bitmask_typeobject_minimal (8, unsorted,
      sizeof (unsorted) / sizeof (unsorted[0]), DDS_RETCODE_BAD_PARAMETER);

  /* The same flags in increasing order are valid */
  const struct bitflag sorted[] = {
    { "P0", 0 },
    { "P2", 2 }
  };
  check_bitmask_typeobject ("SortedBitflags", 8, sorted,
      sizeof (sorted) / sizeof (sorted[0]), DDS_RETCODE_OK);
  check_bitmask_typeobject_minimal (8, sorted,
      sizeof (sorted) / sizeof (sorted[0]), DDS_RETCODE_OK);

  const struct bitflag unsorted_unique[] = {
    { "UnsortedUniqueA", 3 },
    { "UnsortedUniqueB", 0 },
    { "UnsortedUniqueC", 7 }
  };
  check_bitmask_typeobject ("UnsortedUniqueBitflag", 8, unsorted_unique,
      sizeof (unsorted_unique) / sizeof (unsorted_unique[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct bitflag unsorted_with_duplicate[] = {
    { "UnsortedWithDuplicateA", 7 },
    { "UnsortedWithDuplicateB", 2 },
    { "UnsortedWithDuplicateC", 5 },
    { "UnsortedWithDuplicateD", 2 }
  };
  check_bitmask_typeobject ("UnsortedWithDuplicateBitflag", 8, unsorted_with_duplicate,
      sizeof (unsorted_with_duplicate) / sizeof (unsorted_with_duplicate[0]), DDS_RETCODE_BAD_PARAMETER);

  /* Duplicate names with positions in increasing order */
  const struct bitflag duplicate_name_adjacent[] = {
    { "DuplicateNameAdjacentA", 0 },
    { "DuplicateNameAdjacentA", 1 },
    { "DuplicateNameAdjacentC", 2 }
  };
  check_bitmask_typeobject ("DuplicateNameAdjacentBitflag", 8, duplicate_name_adjacent,
      sizeof (duplicate_name_adjacent) / sizeof (duplicate_name_adjacent[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct bitflag duplicate_name_non_adjacent[] = {
    { "DuplicateNameNonAdjacentA", 1 },
    { "DuplicateNameNonAdjacentB", 2 },
    { "DuplicateNameNonAdjacentA", 3 }
  };
  check_bitmask_typeobject ("DuplicateNameNonAdjacentBitflag", 8, duplicate_name_non_adjacent,
      sizeof (duplicate_name_non_adjacent) / sizeof (duplicate_name_non_adjacent[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct bitflag too_large_eight_bits[] = {
    { "EightBitsFirst", 0 },
    { "EightBitsLast", 7 },
    { "EightBitsTooLarge", 8 }
  };
  check_bitmask_typeobject ("TooLargeForEightBitBitmask", 8, too_large_eight_bits,
      sizeof (too_large_eight_bits) / sizeof (too_large_eight_bits[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct bitflag too_large_sixty_four_bits[] = {
    { "SixtyFourBitsFirst", 0 },
    { "SixtyFourBitsLast", 63 },
    { "SixtyFourBitsTooLarge", 64 }
  };
  check_bitmask_typeobject ("TooLargeForSixtyFourBitBitmask", 64, too_large_sixty_four_bits,
      sizeof (too_large_sixty_four_bits) / sizeof (too_large_sixty_four_bits[0]), DDS_RETCODE_BAD_PARAMETER);

  /* Unlike an enum, a bitmask need not have any flags */
  check_bitmask_typeobject ("NoBitflags", 8, NULL, 0, DDS_RETCODE_OK);
  check_bitmask_typeobject ("NoBitflagsOneBit", 1, NULL, 0, DDS_RETCODE_OK);
  check_bitmask_typeobject ("NoBitflagsSixteenBit", 16, NULL, 0, DDS_RETCODE_OK);
  check_bitmask_typeobject ("NoBitflagsSixtyFourBit", 64, NULL, 0, DDS_RETCODE_OK);
  check_bitmask_typeobject ("NoBitflagsZeroBit", 0, NULL, 0, DDS_RETCODE_BAD_PARAMETER);
  check_bitmask_typeobject ("NoBitflagsTooManyBits", 65, NULL, 0, DDS_RETCODE_BAD_PARAMETER);

  const struct bitflag valid_positions[] = {
    { "ValidFirst", 0 },
    { "ValidMiddle", 31 },
    { "ValidLast", 63 }
  };
  check_bitmask_typeobject ("ValidSixtyFourBitBitmask", 64, valid_positions,
      sizeof (valid_positions) / sizeof (valid_positions[0]), DDS_RETCODE_OK);
}

struct order_warning_count {
  const char *type_name;
  ddsrt_atomic_uint32_t warnings;
  ddsrt_atomic_uint32_t warnings_naming_type;
};

static void order_warning_logsink (void *varg, const dds_log_data_t *msg)
{
  struct order_warning_count *arg = varg;
  if ((msg->priority & DDS_LC_WARNING) && strstr (msg->message, "7.3.4.5"))
  {
    ddsrt_atomic_inc32 (&arg->warnings);
    if (strstr (msg->message, arg->type_name))
      ddsrt_atomic_inc32 (&arg->warnings_naming_type);
  }
}

CU_Test (ddsc_typewrap, unsorted_typeobject_warning, .init = typewrap_init, .fini = typewrap_fini)
{
  /* A type refused for the order of its literals or flags may come from a peer
     that used to match, so the refusal is logged as a warning that names the
     type and the section of the specification */
  struct order_warning_count count = { .type_name = NULL };

  count.type_name = "UnsortedEnumWarning";
  ddsrt_atomic_st32 (&count.warnings, 0);
  ddsrt_atomic_st32 (&count.warnings_naming_type, 0);
  dds_set_log_sink (order_warning_logsink, &count);
  const struct enum_literal unsorted_literals[] = {
    { "UnsortedEnumWarningA", 1 },
    { "UnsortedEnumWarningB", 0 }
  };
  check_enum_typeobject (count.type_name, 4, unsorted_literals,
      sizeof (unsorted_literals) / sizeof (unsorted_literals[0]), DDS_RETCODE_BAD_PARAMETER);
  dds_set_log_sink (NULL, NULL);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&count.warnings), 1);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&count.warnings_naming_type), 1);

  count.type_name = "UnsortedBitmaskWarning";
  ddsrt_atomic_st32 (&count.warnings, 0);
  ddsrt_atomic_st32 (&count.warnings_naming_type, 0);
  dds_set_log_sink (order_warning_logsink, &count);
  const struct bitflag unsorted_flags[] = {
    { "UnsortedBitmaskWarningA", 2 },
    { "UnsortedBitmaskWarningB", 0 }
  };
  check_bitmask_typeobject (count.type_name, 8, unsorted_flags,
      sizeof (unsorted_flags) / sizeof (unsorted_flags[0]), DDS_RETCODE_BAD_PARAMETER);
  dds_set_log_sink (NULL, NULL);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&count.warnings), 1);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&count.warnings_naming_type), 1);
}

CU_Test (ddsc_typewrap, empty_bitmask_assignability, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  static const uint16_t bit_bound[] = { 16, 16, 8 };
  struct ddsi_type bitmask[3];
  for (uint8_t i = 0; i < 3; i++)
  {
    bitmask[i] = (struct ddsi_type) { .refc = 1, .xt = {
      .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_BITMASK,
      ._u.bitmask = { .flags = DDS_XTypes_IS_FINAL, .bit_bound = bit_bound[i] } } };
    init_test_hash_id (&bitmask[i].xt.id, (uint8_t) (i + 1));
    CU_ASSERT_EQ (ddsi_xt_validate (gv, &bitmask[i]), DDS_RETCODE_OK);
  }
  struct ddsi_non_assignability_reason reason;
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &bitmask[0].xt, &bitmask[1].xt, &tce, &reason, 0));
  CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &bitmask[0].xt, &bitmask[2].xt, &tce, &reason, 0));
  CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_BOUND);
}

CU_Test (ddsc_typewrap, invalid_bitset_typeobject_hash)
{
  struct DDS_XTypes_TypeObject typeobj = {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_BITSET,
      ._u.bitset_type = {
        .bitset_flags = 0x8000u
      }
    }
  };
  ddsrt_strlcpy (typeobj._u.complete._u.bitset_type.header.detail.type_name, "InvalidBitsetHash",
      sizeof (typeobj._u.complete._u.bitset_type.header.detail.type_name));

  ddsi_typeid_t typeid;
  dds_return_t ret = ddsi_typeobj_get_hash_id (&typeobj, &typeid);
  CU_ASSERT_EQ (ret, DDS_RETCODE_BAD_PARAMETER);
  if (ret == DDS_RETCODE_OK)
    ddsi_typeid_fini (&typeid);
}

CU_Test (ddsc_typewrap, invalid_struct_typeobject, .init = typewrap_init, .fini = typewrap_fini)
{
  const struct struct_member duplicate_adjacent[] = {
    { "duplicate_adjacent_a", 1 },
    { "duplicate_adjacent_b", 1 },
    { "duplicate_adjacent_c", 2 }
  };
  check_struct_typeobject ("DuplicateAdjacentStructMember", duplicate_adjacent,
      sizeof (duplicate_adjacent) / sizeof (duplicate_adjacent[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct struct_member duplicate_unsorted[] = {
    { "duplicate_unsorted_a", 7 },
    { "duplicate_unsorted_b", 2 },
    { "duplicate_unsorted_c", 5 },
    { "duplicate_unsorted_d", 2 }
  };
  check_struct_typeobject ("DuplicateUnsortedStructMember", duplicate_unsorted,
      sizeof (duplicate_unsorted) / sizeof (duplicate_unsorted[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct struct_member duplicate_run[] = {
    { "duplicate_run_a", 6 },
    { "duplicate_run_b", 2 },
    { "duplicate_run_c", 2 },
    { "duplicate_run_d", 5 },
    { "duplicate_run_e", 2 }
  };
  check_struct_typeobject ("DuplicateRunStructMember", duplicate_run,
      sizeof (duplicate_run) / sizeof (duplicate_run[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct struct_member valid_member_ids[] = {
    { "valid_first", 1 },
    { "valid_middle", 12 },
    { "valid_last", 27 }
  };
  check_struct_typeobject ("ValidStructMemberIds", valid_member_ids,
      sizeof (valid_member_ids) / sizeof (valid_member_ids[0]), DDS_RETCODE_OK);
}

CU_Test (ddsc_typewrap, union_member_labels, .init = typewrap_init, .fini = typewrap_fini)
{
  int32_t label = 1;
  struct DDS_XTypes_CompleteUnionMember complete_members[2] = {
    { .common = { .member_id = 0, .member_flags = DDS_XTypes_TRY_CONSTRUCT1,
        .type_id._d = DDS_XTypes_TK_UINT8, .label_seq = { ._length = 1, ._buffer = &label } },
      .detail.name = "a" },
    { .common = { .member_id = 1, .member_flags = DDS_XTypes_TRY_CONSTRUCT1,
        .type_id._d = DDS_XTypes_TK_UINT64 }, .detail.name = "b" }
  };
  struct DDS_XTypes_MinimalUnionMember minimal_members[2] = {
    { .common = complete_members[0].common, .detail.name_hash = { 1 } },
    { .common = complete_members[1].common, .detail.name_hash = { 2 } }
  };

  /* Cover both imported representations, including an entirely empty label
     set. An unlabeled member is valid only when it is the default branch. */
  for (uint32_t first = 0; first < 2; first++)
  {
    for (uint32_t is_default = 0; is_default < 2; is_default++)
    {
      complete_members[1].common.member_flags = DDS_XTypes_TRY_CONSTRUCT1 | (is_default ? DDS_XTypes_IS_DEFAULT : 0);
      minimal_members[1].common.member_flags = complete_members[1].common.member_flags;
      struct DDS_XTypes_TypeObject complete = {
        ._d = DDS_XTypes_EK_COMPLETE,
        ._u.complete = {
          ._d = DDS_XTypes_TK_UNION,
          ._u.union_type = {
            .union_flags = DDS_XTypes_IS_FINAL,
            .header.detail.type_name = "UnionMemberLabels",
            .discriminator.common = { .member_flags = DDS_XTypes_TRY_CONSTRUCT1, .type_id._d = DDS_XTypes_TK_UINT32 },
            .member_seq = { ._length = 2 - first, ._buffer = complete_members + first }
          }
        }
      };
      struct DDS_XTypes_TypeObject minimal = {
        ._d = DDS_XTypes_EK_MINIMAL,
        ._u.minimal = {
          ._d = DDS_XTypes_TK_UNION,
          ._u.union_type = {
            .union_flags = DDS_XTypes_IS_FINAL,
            .discriminator.common = complete._u.complete._u.union_type.discriminator.common,
            .member_seq = { ._length = 2 - first, ._buffer = minimal_members + first }
          }
        }
      };
      const dds_return_t expected = is_default ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER;
      check_typeobject (&complete, expected);
      check_typeobject (&minimal, expected);
    }
  }
}

CU_Test (ddsc_typewrap, invalid_union_typeobject, .init = typewrap_init, .fini = typewrap_fini)
{
  const struct union_member duplicate_adjacent[] = {
    { "duplicate_adjacent_a", 1, 1 },
    { "duplicate_adjacent_b", 1, 2 },
    { "duplicate_adjacent_c", 2, 3 }
  };
  check_final_union_typeobject ("DuplicateAdjacentUnionMember", DDS_XTypes_TK_INT32, duplicate_adjacent,
      sizeof (duplicate_adjacent) / sizeof (duplicate_adjacent[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct union_member duplicate_unsorted[] = {
    { "duplicate_unsorted_a", 7, 1 },
    { "duplicate_unsorted_b", 2, 2 },
    { "duplicate_unsorted_c", 5, 3 },
    { "duplicate_unsorted_d", 2, 4 }
  };
  check_final_union_typeobject ("DuplicateUnsortedUnionMember", DDS_XTypes_TK_INT32, duplicate_unsorted,
      sizeof (duplicate_unsorted) / sizeof (duplicate_unsorted[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct union_member duplicate_run[] = {
    { "duplicate_run_a", 6, 1 },
    { "duplicate_run_b", 2, 2 },
    { "duplicate_run_c", 2, 3 },
    { "duplicate_run_d", 5, 4 },
    { "duplicate_run_e", 2, 5 }
  };
  check_final_union_typeobject ("DuplicateRunUnionMember", DDS_XTypes_TK_INT32, duplicate_run,
      sizeof (duplicate_run) / sizeof (duplicate_run[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct union_member overlapping_labels[] = {
    { "overlapping_label_a", 1, 1 },
    { "overlapping_label_b", 2, 1 },
    { "overlapping_label_c", 3, 3 }
  };
  check_final_union_typeobject ("OverlappingUnionLabels", DDS_XTypes_TK_INT32, overlapping_labels,
      sizeof (overlapping_labels) / sizeof (overlapping_labels[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct union_member label_outside_discriminator_range[] = {
    { "label_range_a", 1, INT8_MIN },
    { "label_range_b", 2, INT8_MAX },
    { "label_range_c", 3, (int32_t) INT8_MAX + 1 }
  };
  check_final_union_typeobject ("LabelOutsideDiscriminatorRange", DDS_XTypes_TK_INT8, label_outside_discriminator_range,
      sizeof (label_outside_discriminator_range) / sizeof (label_outside_discriminator_range[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal sparse_enum[] = {
    { "sparse_a", 1 },
    { "sparse_b", 3 },
    { "sparse_c", 7 }
  };
  const struct union_member valid_enum_labels[] = {
    { "valid_enum_a", 1, 1 },
    { "valid_enum_b", 2, 3 },
    { "valid_enum_c", 3, 7 }
  };
  check_union_enum_typeobject ("ValidEnumDiscriminatorLabels", "ValidEnumDiscriminator", 4, sparse_enum,
      sizeof (sparse_enum) / sizeof (sparse_enum[0]), valid_enum_labels,
      sizeof (valid_enum_labels) / sizeof (valid_enum_labels[0]), DDS_RETCODE_OK);

  const struct union_member undefined_enum_label[] = {
    { "undefined_enum_a", 1, 1 },
    { "undefined_enum_b", 2, 2 },
    { "undefined_enum_c", 3, 7 }
  };
  check_union_enum_typeobject ("UndefinedEnumDiscriminatorLabel", "UndefinedEnumDiscriminator", 4, sparse_enum,
      sizeof (sparse_enum) / sizeof (sparse_enum[0]), undefined_enum_label,
      sizeof (undefined_enum_label) / sizeof (undefined_enum_label[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct bitflag sparse_bitmask[] = {
    { "sparse_bit_a", 0 },
    { "sparse_bit_b", 2 },
    { "sparse_bit_c", 4 }
  };
  const struct union_member valid_bitmask_labels[] = {
    { "valid_bitmask_a", 1, 1 },
    { "valid_bitmask_b", 2, 4 },
    { "valid_bitmask_c", 3, 17 }
  };
  check_union_bitmask_typeobject ("ValidBitmaskDiscriminatorLabels", "ValidBitmaskDiscriminator", 5, sparse_bitmask,
      sizeof (sparse_bitmask) / sizeof (sparse_bitmask[0]), valid_bitmask_labels,
      sizeof (valid_bitmask_labels) / sizeof (valid_bitmask_labels[0]), DDS_RETCODE_OK);

  const struct union_member undefined_bitmask_bit[] = {
    { "undefined_bitmask_a", 1, 1 },
    { "undefined_bitmask_b", 2, 2 },
    { "undefined_bitmask_c", 3, 16 }
  };
  check_union_bitmask_typeobject ("UndefinedBitmaskDiscriminatorBit", "UndefinedBitmaskDiscriminator", 5, sparse_bitmask,
      sizeof (sparse_bitmask) / sizeof (sparse_bitmask[0]), undefined_bitmask_bit,
      sizeof (undefined_bitmask_bit) / sizeof (undefined_bitmask_bit[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct bitflag high_bitmask[] = {
    { "high_bit_a", 0 },
    { "high_bit_b", 31 }
  };
  const struct union_member high_bitmask_labels[] = {
    { "high_bitmask_a", 1, 1 },
    { "high_bitmask_b", 2, INT32_MIN }
  };
  check_union_bitmask_typeobject ("HighBitmaskDiscriminatorLabels", "HighBitmaskDiscriminator", 32, high_bitmask,
      sizeof (high_bitmask) / sizeof (high_bitmask[0]), high_bitmask_labels,
      sizeof (high_bitmask_labels) / sizeof (high_bitmask_labels[0]), DDS_RETCODE_OK);

  const struct DDS_XTypes_TypeIdentifier unresolved_enum_discriminator = {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.equivalence_hash = { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 }
  };
  const struct union_member unresolved_enum_labels[] = {
    { "unresolved_enum_a", 1, 1 },
    { "unresolved_enum_b", 2, 2 },
    { "unresolved_enum_c", 3, 7 }
  };
  check_union_discriminator_typeobject ("UnresolvedEnumDiscriminatorLabels", &unresolved_enum_discriminator,
      unresolved_enum_labels, sizeof (unresolved_enum_labels) / sizeof (unresolved_enum_labels[0]), DDS_RETCODE_OK);

  const struct DDS_XTypes_TypeIdentifier unresolved_bitmask_discriminator = {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.equivalence_hash = { 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2 }
  };
  const struct union_member unresolved_bitmask_labels[] = {
    { "unresolved_bitmask_a", 1, 1 },
    { "unresolved_bitmask_b", 2, 2 },
    { "unresolved_bitmask_c", 3, INT32_MIN }
  };
  check_union_discriminator_typeobject ("UnresolvedBitmaskDiscriminatorLabels", &unresolved_bitmask_discriminator,
      unresolved_bitmask_labels, sizeof (unresolved_bitmask_labels) / sizeof (unresolved_bitmask_labels[0]), DDS_RETCODE_OK);

  const struct union_member valid_member_ids[] = {
    { "valid_first", 1, 1 },
    { "valid_middle", 12, 2 },
    { "valid_last", 27, 3 }
  };
  check_final_union_typeobject ("ValidUnionMemberIds", DDS_XTypes_TK_INT32, valid_member_ids,
      sizeof (valid_member_ids) / sizeof (valid_member_ids[0]), DDS_RETCODE_OK);

  const struct union_member legacy_zero_member_id[] = {
    { "legacy_zero", 0, 1 },
    { "legacy_next", 1, 2 }
  };
  check_union_typeobject ("FinalUnionMemberIdZero", DDS_XTypes_TK_INT32, legacy_zero_member_id,
      sizeof (legacy_zero_member_id) / sizeof (legacy_zero_member_id[0]), DDS_XTypes_IS_FINAL, DDS_RETCODE_OK);
  check_union_typeobject ("AppendableUnionMemberIdZero", DDS_XTypes_TK_INT32, legacy_zero_member_id,
      sizeof (legacy_zero_member_id) / sizeof (legacy_zero_member_id[0]), DDS_XTypes_IS_APPENDABLE, DDS_RETCODE_OK);
  check_union_typeobject ("MutableUnionMemberIdZero", DDS_XTypes_TK_INT32, legacy_zero_member_id,
      sizeof (legacy_zero_member_id) / sizeof (legacy_zero_member_id[0]), DDS_XTypes_IS_MUTABLE, DDS_RETCODE_BAD_PARAMETER);
}

/* A type object of the given kind that is valid apart from its type flags */
static void check_type_flags (uint8_t kind, uint16_t flags, dds_return_t expected_ret)
{
  struct DDS_XTypes_CompleteStructMember struct_member = {
    .common = { .member_id = 1, .member_flags = DDS_XTypes_TRY_CONSTRUCT1, .member_type_id = { ._d = DDS_XTypes_TK_INT32 } },
    .detail = { .name = "m" }
  };
  struct DDS_XTypes_CompleteEnumeratedLiteral literal = { .common = { .value = 0 }, .detail = { .name = "l" } };
  struct DDS_XTypes_CompleteBitflag bitflag = { .common = { .position = 0 }, .detail = { .name = "f" } };
  struct DDS_XTypes_TypeObject typeobj = { ._d = DDS_XTypes_EK_COMPLETE, ._u.complete = { ._d = kind } };
  tprintf ("type kind 0x%"PRIx8" flags 0x%"PRIx16"\n", kind, flags);
  switch (kind)
  {
    case DDS_XTypes_TK_STRUCTURE:
      typeobj._u.complete._u.struct_type = (struct DDS_XTypes_CompleteStructType) {
        .struct_flags = flags,
        .header = { .detail = { .type_name = "TypeFlagsStruct" } },
        .member_seq = { ._maximum = 1, ._length = 1, ._buffer = &struct_member }
      };
      break;
    case DDS_XTypes_TK_UNION: {
      const struct union_member member = { "m", 1, 1 };
      check_union_typeobject ("TypeFlagsUnion", DDS_XTypes_TK_INT32, &member, 1, flags, expected_ret);
      return;
    }
    case DDS_XTypes_TK_ENUM:
      typeobj._u.complete._u.enumerated_type = (struct DDS_XTypes_CompleteEnumeratedType) {
        .enum_flags = flags,
        .header = { .common = { .bit_bound = 32 }, .detail = { .type_name = "TypeFlagsEnum" } },
        .literal_seq = { ._maximum = 1, ._length = 1, ._buffer = &literal }
      };
      break;
    case DDS_XTypes_TK_BITMASK:
      typeobj._u.complete._u.bitmask_type = (struct DDS_XTypes_CompleteBitmaskType) {
        .bitmask_flags = flags,
        .header = { .common = { .bit_bound = 32 }, .detail = { .type_name = "TypeFlagsBitmask" } },
        .flag_seq = { ._maximum = 1, ._length = 1, ._buffer = &bitflag }
      };
      break;
    default:
      CU_FAIL_FATAL ("unexpected type kind");
  }
  check_typeobject (&typeobj, expected_ret);
}

/* The assignability check and the typebuilder rely on a type having exactly
   one extensibility */
CU_Test (ddsc_typewrap, extensibility_flags, .init = typewrap_init, .fini = typewrap_fini)
{
#define F DDS_XTypes_IS_FINAL
#define A DDS_XTypes_IS_APPENDABLE
#define M DDS_XTypes_IS_MUTABLE
#define N DDS_XTypes_IS_NESTED
#define H DDS_XTypes_IS_AUTOID_HASH
  static const struct { uint16_t flags; bool ok; } aggregate_tests[] = {
    { F, true }, { A, true }, { M, true }, { F|N, true }, { M|H, true },
    { 0, false }, { N, false }, { F|A, false }, { F|M, false }, { A|M, false }, { F|A|M, false }, { F|A|N, false }
  };
  for (size_t i = 0; i < sizeof (aggregate_tests) / sizeof (aggregate_tests[0]); i++)
  {
    const dds_return_t ret = aggregate_tests[i].ok ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER;
    check_type_flags (DDS_XTypes_TK_STRUCTURE, aggregate_tests[i].flags, ret);
    check_type_flags (DDS_XTypes_TK_UNION, aggregate_tests[i].flags, ret);
  }

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  static const struct { uint16_t flags; bool ok; bool ok_if_allowed; } enumerated_tests[] = {
    { F, true, true }, { A, true, true },
    { 0, false, true },
    { F|A, false, false }, { M, false, false }, { F|M, false, false }
  };
  for (int allow = 0; allow <= 1; allow++)
  {
    gv->config.allow_invalid_extensibility = allow;
    for (size_t i = 0; i < sizeof (enumerated_tests) / sizeof (enumerated_tests[0]); i++)
    {
      const bool ok = allow ? enumerated_tests[i].ok_if_allowed : enumerated_tests[i].ok;
      const dds_return_t ret = ok ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER;
      check_type_flags (DDS_XTypes_TK_ENUM, enumerated_tests[i].flags, ret);
      check_type_flags (DDS_XTypes_TK_BITMASK, enumerated_tests[i].flags, ret);
    }
  }
#undef F
#undef A
#undef M
#undef N
#undef H
}

static void check_member_type_identifier (const struct DDS_XTypes_TypeIdentifier *member_type_id, dds_return_t expected_ret)
{
  struct DDS_XTypes_CompleteStructMember member = {
    .common = { .member_id = 1, .member_flags = DDS_XTypes_TRY_CONSTRUCT1, .member_type_id = *member_type_id },
    .detail = { .name = "m" }
  };
  struct DDS_XTypes_TypeObject typeobj = {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_STRUCTURE,
      ._u.struct_type = {
        .struct_flags = DDS_XTypes_IS_FINAL,
        .header = { .detail = { .type_name = "MemberTypeIdentifier" } },
        .member_seq = { ._maximum = 1, ._length = 1, ._buffer = &member }
      }
    }
  };
  tprintf ("member type identifier discriminator 0x%"PRIx8"\n", member_type_id->_d);
  check_typeobject (&typeobj, expected_ret);
}

/* Only primitive types are identified by their type kind. Strings have their
   own type identifiers, and the remaining low values are unassigned. */
CU_Test (ddsc_typewrap, non_primitive_typekind_identifier, .init = typewrap_init, .fini = typewrap_fini)
{
  for (uint8_t d = DDS_XTypes_TK_NONE; d <= DDS_XTypes_TK_STRING16; d++)
  {
    const bool primitive = (d >= DDS_XTypes_TK_BOOLEAN && d <= DDS_XTypes_TK_UINT8) || d == DDS_XTypes_TK_CHAR8 || d == DDS_XTypes_TK_CHAR16;
    check_member_type_identifier (&(struct DDS_XTypes_TypeIdentifier) { ._d = d },
        primitive ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
  }
  check_member_type_identifier (&(struct DDS_XTypes_TypeIdentifier) {
      ._d = DDS_XTypes_TI_STRING8_SMALL, ._u.string_sdefn = { .bound = 0 } }, DDS_RETCODE_OK);
  check_member_type_identifier (&(struct DDS_XTypes_TypeIdentifier) {
      ._d = DDS_XTypes_TI_STRING16_LARGE, ._u.string_ldefn = { .bound = 300 } }, DDS_RETCODE_OK);
}

/* Member ids have 28 bits: the other four bits of an EMHEADER are flags and
   the length code */
CU_Test (ddsc_typewrap, member_id_range, .init = typewrap_init, .fini = typewrap_fini)
{
  static const struct { uint32_t id; dds_return_t ret; } tests[] = {
    { 0x0fffbfffu, DDS_RETCODE_OK },
    { 0x0fffc000u, DDS_RETCODE_OK },
    { 0x0fffffffu, DDS_RETCODE_OK },
    { 0x10000000u, DDS_RETCODE_BAD_PARAMETER },
    { 0xffffffffu, DDS_RETCODE_BAD_PARAMETER }
  };
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("member id 0x%"PRIx32"\n", tests[i].id);
    const struct struct_member struct_members[] = { { "a", 1 }, { "b", tests[i].id } };
    check_struct_typeobject ("MemberIdRangeStruct", struct_members, 2, tests[i].ret);
    const struct union_member union_members[] = { { "a", 1, 1 }, { "b", tests[i].id, 2 } };
    check_final_union_typeobject ("MemberIdRangeUnion", DDS_XTypes_TK_INT32, union_members, 2, tests[i].ret);

    struct ddsi_type int32_type = { .refc = 1, .xt = { ._d = DDS_XTypes_TK_INT32 } }, base, derived;
    struct xt_struct_member base_member = { .id = tests[i].id, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type };
    struct xt_struct_member derived_member = { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type };
    init_assignability_struct (&base, 1, DDS_XTypes_IS_FINAL, 1, &base_member);
    init_assignability_struct (&derived, 2, DDS_XTypes_IS_FINAL, 1, &derived_member);
    derived.xt._u.structure.base_type = &base;
    CU_ASSERT_EQ (ddsi_xt_validate (gv, &derived), tests[i].ret);
  }
}

static void init_map (struct ddsi_type *map, uint8_t id, struct ddsi_type *key, struct ddsi_type *element)
{
  *map = (struct ddsi_type) {
    .refc = 1,
    .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_MAP, ._u.map = {
      .key_flags = DDS_XTypes_TRY_CONSTRUCT1, .key_type = key,
      .c = { .element_flags = DDS_XTypes_TRY_CONSTRUCT1, .element_type = element }
    } }
  };
  init_test_hash_id (&map->xt.id, id);
}

/* A map can be empty, so like a sequence it ends a recursive type. Nesting by
   value does not. */
CU_TheoryDataPoints (ddsc_typewrap, recursive_map_validation) = {
  CU_DataPoints (bool, false, true)
};
CU_Theory ((bool allow_recursive_types), ddsc_typewrap, recursive_map_validation, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  gv->config.allow_recursive_types = allow_recursive_types;
  struct ddsi_type int32_type = { .refc = 1, .xt = { ._d = DDS_XTypes_TK_INT32 } };

  /* struct Node { long v; map<long, Node> kids; } */
  struct ddsi_type node, kids;
  struct xt_struct_member node_members[] = {
    { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type },
    { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &kids }
  };
  init_assignability_struct (&node, 1, DDS_XTypes_IS_FINAL, 2, node_members);
  init_map (&kids, 2, &int32_type, &node);
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &node), allow_recursive_types ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &kids), allow_recursive_types ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);

  /* struct S { U u; }; union U switch (long) { case 1: long l; case 2: S s; } */
  struct ddsi_type s, u;
  struct xt_struct_member s_member = { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &u };
  int32_t labels[] = { 1, 2 };
  struct xt_union_member u_members[] = {
    { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type, .label_seq = { ._maximum = 1, ._length = 1, ._buffer = &labels[0] } },
    { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &s, .label_seq = { ._maximum = 1, ._length = 1, ._buffer = &labels[1] } }
  };
  init_assignability_struct (&s, 3, DDS_XTypes_IS_FINAL, 1, &s_member);
  u = (struct ddsi_type) {
    .refc = 1,
    .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_UNION, ._u.union_type = {
      .flags = DDS_XTypes_IS_FINAL, .disc_type = &int32_type, .disc_flags = DDS_XTypes_TRY_CONSTRUCT1,
      .members = { .length = 2, .seq = u_members }
    } }
  };
  init_test_hash_id (&u.xt.id, 4);
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &s), DDS_RETCODE_BAD_PARAMETER);

  /* A map elsewhere in the type does not make a cycle by value valid */
  struct ddsi_type by_value, plain_map;
  struct xt_struct_member by_value_members[] = {
    { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &plain_map },
    { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &by_value }
  };
  init_assignability_struct (&by_value, 5, DDS_XTypes_IS_FINAL, 2, by_value_members);
  init_map (&plain_map, 6, &int32_type, &int32_type);
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &by_value), DDS_RETCODE_BAD_PARAMETER);
}

/* Comparing recursive types must end also if the recursion is through a map */
CU_Test (ddsc_typewrap, recursive_map_assignability, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type int32_type = { .refc = 1, .xt = { ._d = DDS_XTypes_TK_INT32 } };
  struct ddsi_type bool_type = { .refc = 1, .xt = { ._d = DDS_XTypes_TK_BOOLEAN } };
  struct ddsi_type node[2], kids[2];
  struct xt_struct_member members[2][2];
  for (uint8_t i = 0; i < 2; i++)
  {
    members[i][0] = (struct xt_struct_member) { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &kids[i] };
    members[i][1] = (struct xt_struct_member) { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type };
    members[i][1].detail.name_hash[0] = 1;
    init_assignability_struct (&node[i], (uint8_t) (1 + 2 * i), DDS_XTypes_IS_MUTABLE, 2, members[i]);
    init_map (&kids[i], (uint8_t) (2 + 2 * i), &int32_type, &node[i]);
  }
  /* A different bound makes the types different, so the members are compared */
  kids[1].xt._u.map.bound = 1;
  CU_ASSERT_EQ_FATAL (ddsi_xt_validate (gv, &node[0]), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_xt_validate (gv, &node[1]), DDS_RETCODE_OK);
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  struct ddsi_non_assignability_reason reason;
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &node[0].xt, &node[1].xt, &tce, &reason, 0));
  members[1][1].type = &bool_type;
  CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &node[0].xt, &node[1].xt, &tce, &reason, 0));
}

static void count_extensibility_warnings (void *varg, const dds_log_data_t *data)
{
  uint32_t *count = varg;
  if (data->priority == DDS_LC_WARNING && strstr (data->message, "extensibility differs from that of its base"))
    (*count)++;
  (void) fputs (data->message, stdout);
}

CU_Test (ddsc_typewrap, validate_derived_extensibility, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type int32_type = { .refc = 1, .xt = { ._d = DDS_XTypes_TK_INT32 } };
  struct ddsi_type root, middle, alias, leaf;
  struct xt_struct_member members[3];
  for (uint32_t i = 0; i < 3; i++)
    members[i] = (struct xt_struct_member) { .id = i, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type };
  init_assignability_struct (&root, 1, 0, 1, &members[0]);
  init_assignability_struct (&middle, 2, 0, 1, &members[1]);
  init_assignability_struct (&leaf, 3, 0, 1, &members[2]);
  alias = (struct ddsi_type) { .refc = 1, .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_ALIAS, ._u.alias.related_type = &middle } };
  init_test_hash_id (&alias.xt.id, 4);
  middle.xt._u.structure.base_type = &root;
  leaf.xt._u.structure.base_type = &alias;

  static const struct { uint16_t root, middle, leaf; bool middle_ok, leaf_ok; } tests[] = {
    { DDS_XTypes_IS_FINAL, DDS_XTypes_IS_FINAL, DDS_XTypes_IS_FINAL, true, true },
    { DDS_XTypes_IS_APPENDABLE, DDS_XTypes_IS_APPENDABLE, DDS_XTypes_IS_APPENDABLE, true, true },
    /* The other flags need not be the same */
    { DDS_XTypes_IS_MUTABLE | DDS_XTypes_IS_NESTED, DDS_XTypes_IS_MUTABLE, DDS_XTypes_IS_MUTABLE | DDS_XTypes_IS_AUTOID_HASH, true, true },
    { DDS_XTypes_IS_FINAL, DDS_XTypes_IS_FINAL, DDS_XTypes_IS_MUTABLE, true, false },
    { DDS_XTypes_IS_MUTABLE, DDS_XTypes_IS_MUTABLE, DDS_XTypes_IS_FINAL, true, false },
    { DDS_XTypes_IS_FINAL, DDS_XTypes_IS_APPENDABLE, DDS_XTypes_IS_APPENDABLE, false, false }
  };
  uint32_t warnings = 0;
  dds_set_log_sink (count_extensibility_warnings, &warnings);
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("test %zu\n", i);
    root.xt._u.structure.flags = tests[i].root;
    middle.xt._u.structure.flags = tests[i].middle;
    leaf.xt._u.structure.flags = tests[i].leaf;
    warnings = 0;
    CU_ASSERT_EQ (ddsi_xt_validate (gv, &root), DDS_RETCODE_OK);
    CU_ASSERT_EQ (ddsi_xt_validate (gv, &middle), tests[i].middle_ok ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
    CU_ASSERT_EQ (warnings, tests[i].middle_ok ? 0 : 1);
    warnings = 0;
    CU_ASSERT_EQ (ddsi_xt_validate (gv, &leaf), tests[i].leaf_ok ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
    CU_ASSERT_EQ (warnings, tests[i].leaf_ok ? 0 : 1);
  }
  dds_set_log_sink (NULL, NULL);

  /* That a derived struct has key members does not make it invalid */
  root.xt._u.structure.flags = middle.xt._u.structure.flags = leaf.xt._u.structure.flags = DDS_XTypes_IS_MUTABLE;
  members[2].flags |= DDS_XTypes_IS_KEY;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &leaf), DDS_RETCODE_OK);
  members[0].flags |= DDS_XTypes_IS_KEY;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &leaf), DDS_RETCODE_OK);
}

static void init_struct_typeobject (struct DDS_XTypes_TypeObject *typeobj, struct DDS_XTypes_CompleteStructMember *member,
    const char *type_name, uint16_t flags, uint32_t member_id, const ddsi_typeid_t *member_type, const ddsi_typeid_t *base_type)
{
  *member = (struct DDS_XTypes_CompleteStructMember) {
    .common = { .member_id = member_id, .member_flags = DDS_XTypes_TRY_CONSTRUCT1, .member_type_id = member_type->x }
  };
  (void) snprintf (member->detail.name, sizeof (member->detail.name), "m%"PRIu32, member_id);
  *typeobj = (struct DDS_XTypes_TypeObject) {
    ._d = DDS_XTypes_EK_COMPLETE,
    ._u.complete = {
      ._d = DDS_XTypes_TK_STRUCTURE,
      ._u.struct_type = {
        .struct_flags = flags,
        .member_seq = { ._maximum = 1, ._length = 1, ._buffer = member }
      }
    }
  };
  if (base_type)
    typeobj->_u.complete._u.struct_type.header.base_type = base_type->x;
  ddsrt_strlcpy (typeobj->_u.complete._u.struct_type.header.detail.type_name, type_name,
      sizeof (typeobj->_u.complete._u.struct_type.header.detail.type_name));
}

/* The check needs the definition of the base, which may come last */
CU_TheoryDataPoints (ddsc_typewrap, deferred_derived_extensibility) = {
  CU_DataPoints (bool, false, true, false, true),
  CU_DataPoints (bool, false, false, true, true)
};
CU_Theory ((bool base_first, bool equal), ddsc_typewrap, deferred_derived_extensibility, .init = typewrap_init, .fini = typewrap_fini)
{
  enum { BASE, DERIVED, OUTER, NTYPES };
  const ddsi_typeid_t int32_id = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  struct DDS_XTypes_TypeObject objects[NTYPES];
  struct DDS_XTypes_CompleteStructMember members[NTYPES];
  ddsi_typeid_t ids[NTYPES];
  init_struct_typeobject (&objects[BASE], &members[BASE], "Base", DDS_XTypes_IS_FINAL, 1, &int32_id, NULL);
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[BASE], &ids[BASE]), DDS_RETCODE_OK);
  init_struct_typeobject (&objects[DERIVED], &members[DERIVED], "Derived",
      equal ? DDS_XTypes_IS_FINAL : DDS_XTypes_IS_MUTABLE, 2, &int32_id, &ids[BASE]);
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[DERIVED], &ids[DERIVED]), DDS_RETCODE_OK);
  init_struct_typeobject (&objects[OUTER], &members[OUTER], "Outer", DDS_XTypes_IS_FINAL, 1, &ids[DERIVED], NULL);
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[OUTER], &ids[OUTER]), DDS_RETCODE_OK);

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  uint32_t warnings = 0;
  dds_set_log_sink (count_extensibility_warnings, &warnings);
  struct ddsi_type *types[NTYPES];
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (uint32_t n = 0; n < NTYPES; n++)
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[n], &ids[n]), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[OUTER], &objects[OUTER]), DDS_RETCODE_OK);
  if (base_first)
    CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[BASE], &objects[BASE]), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[DERIVED], &objects[DERIVED]),
      (base_first && !equal) ? DDS_RETCODE_BAD_PARAMETER : DDS_RETCODE_OK);
  if (!base_first)
  {
    CU_ASSERT_EQ (types[DERIVED]->state, DDSI_TYPE_PARTIAL_RESOLVED);
    CU_ASSERT_EQ (types[OUTER]->state, DDSI_TYPE_PARTIAL_RESOLVED);
    CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[BASE], &objects[BASE]), DDS_RETCODE_OK);
  }
  CU_ASSERT_EQ (types[BASE]->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (types[DERIVED]->state, equal ? DDSI_TYPE_RESOLVED : DDSI_TYPE_INVALID);
  CU_ASSERT_EQ (types[OUTER]->state, equal ? DDSI_TYPE_RESOLVED : DDSI_TYPE_INVALID);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  dds_set_log_sink (NULL, NULL);
  CU_ASSERT_EQ (warnings, equal ? 0 : 1);
  for (uint32_t n = 0; n < NTYPES; n++)
    ddsi_type_unref (gv, types[n]);
}

/* A discriminator has no length, so TRIM has no meaning for it (XTypes 1.3
   Table 11). AllowInvalidTryConstruct only concerns the 00 encoding and does
   not make it acceptable. */
CU_Test (ddsc_typewrap, validate_disc_trim, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type int32_type = { .refc = 1, .xt = { ._d = DDS_XTypes_TK_INT32 } };
  int32_t label = 1;
  struct xt_union_member member = {
    .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD, .type = &int32_type,
    .label_seq = { ._maximum = 1, ._length = 1, ._buffer = &label }
  };
  struct ddsi_type u = {
    .refc = 1,
    .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_UNION, ._u.union_type = {
      .flags = DDS_XTypes_IS_FINAL, .disc_type = &int32_type,
      .members = { .length = 1, .seq = &member }
    } }
  };
  init_test_hash_id (&u.xt.id, 1);
  static const struct { uint16_t flags; bool ok; } tests[] = {
    { DDS_XTypes_TRY_CONSTRUCT_DISCARD, true },
    { DDS_XTypes_TRY_CONSTRUCT_USE_DEFAULT, true },
    { DDS_XTypes_TRY_CONSTRUCT_TRIM, false },
    { DDS_XTypes_TRY_CONSTRUCT_TRIM | DDS_XTypes_IS_KEY, false }
  };
  for (int allow = 0; allow <= 1; allow++)
  {
    gv->config.allow_invalid_try_construct = allow;
    for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
    {
      tprintf ("allow_invalid_try_construct %d disc flags 0x%"PRIx16"\n", allow, tests[i].flags);
      u.xt._u.union_type.disc_flags = tests[i].flags;
      CU_ASSERT_EQ (ddsi_xt_validate (gv, &u), tests[i].ok ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
    }
  }
  gv->config.allow_invalid_try_construct = false;
}

/* TRIM on a member that cannot be trimmed is refused by the local APIs, but a
   received type with it stays valid, so that deployed peers keep matching.
   The type builder reads it as DISCARD. */
CU_Test (ddsc_typewrap, validate_member_trim_lenient, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type int32_type = { .refc = 1, .xt = { ._d = DDS_XTypes_TK_INT32 } };
  struct xt_enum_literal literal = { .value = 0, .detail.name = "A" };
  struct ddsi_type enum_type = {
    .refc = 1,
    .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_ENUM, ._u.enum_type = {
      .flags = DDS_XTypes_IS_APPENDABLE, .bit_bound = 32, .literals = { .length = 1, .seq = &literal }
    } }
  };
  init_test_hash_id (&enum_type.xt.id, 1);
  struct xt_bitflag bitflag = { .position = 0, .detail.name = "F" };
  struct ddsi_type bitmask_type = {
    .refc = 1,
    .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_BITMASK, ._u.bitmask = {
      .flags = DDS_XTypes_IS_FINAL, .bit_bound = 8, .bitflags = { .length = 1, .seq = &bitflag }
    } }
  };
  init_test_hash_id (&bitmask_type.xt.id, 2);
  struct ddsi_type *member_types[] = { &int32_type, &enum_type, &bitmask_type };
  for (size_t i = 0; i < sizeof (member_types) / sizeof (member_types[0]); i++)
  {
    struct ddsi_type s;
    struct xt_struct_member member = { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT_TRIM, .type = member_types[i] };
    init_assignability_struct (&s, 3, DDS_XTypes_IS_FINAL, 1, &member);
    CU_ASSERT_EQ (ddsi_xt_validate (gv, &s), DDS_RETCODE_OK);

    int32_t label = 1;
    struct xt_union_member umember = {
      .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT_TRIM, .type = member_types[i],
      .label_seq = { ._maximum = 1, ._length = 1, ._buffer = &label }
    };
    struct ddsi_type u = {
      .refc = 1,
      .xt = { .kind = DDSI_TYPEID_KIND_COMPLETE, ._d = DDS_XTypes_TK_UNION, ._u.union_type = {
        .flags = DDS_XTypes_IS_FINAL, .disc_type = &int32_type, .disc_flags = DDS_XTypes_TRY_CONSTRUCT_DISCARD,
        .members = { .length = 1, .seq = &umember }
      } }
    };
    init_test_hash_id (&u.xt.id, 4);
    CU_ASSERT_EQ (ddsi_xt_validate (gv, &u), DDS_RETCODE_OK);

    struct ddsi_type seq;
    init_assignability_sequence (&seq, member_types[i], 0, false);
    seq.xt._u.seq.c.element_flags = DDS_XTypes_TRY_CONSTRUCT_TRIM;
    CU_ASSERT_EQ (ddsi_xt_validate (gv, &seq), DDS_RETCODE_OK);
  }
}
