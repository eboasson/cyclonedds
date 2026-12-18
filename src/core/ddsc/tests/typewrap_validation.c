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
#include "dds/ddsrt/threads.h"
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

/* Adds TYPEOBJ to the type library as a type object received for its type
   identifier, and returns a reference to the type in TYPE */
static dds_return_t add_typeobject (
    const struct DDS_XTypes_TypeObject *typeobj,
    struct ddsi_type **type)
{
  ddsi_typeid_t typeid;
  dds_return_t ret = ddsi_typeobj_get_hash_id (typeobj, &typeid);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  *type = NULL;
  ddsrt_mutex_lock (&gv->typelib_lock);
  ret = ddsi_type_ref_id_locked (gv, type, &typeid);
  CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
  ret = ddsi_type_add_typeobj (gv, *type, typeobj);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  return ret;
}

static void unref_type (struct ddsi_type *type)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  ddsrt_mutex_lock (&gv->typelib_lock);
  ddsi_type_unref_locked (gv, type);
  ddsrt_mutex_unlock (&gv->typelib_lock);
}

static void check_typeobject (
    const struct DDS_XTypes_TypeObject *typeobj,
    dds_return_t expected_ret)
{
  struct ddsi_type *type;
  dds_return_t ret = add_typeobject (typeobj, &type);
  CU_ASSERT_EQ (ret, expected_ret);
  unref_type (type);
}

#define MAX_TEST_LITERALS 5

/* A complete or minimal enum or bitmask type object with its literals or
   flags; the type object points into the buffer, so it cannot be copied */
struct test_typeobject {
  struct DDS_XTypes_TypeObject typeobj;
  union {
    struct DDS_XTypes_CompleteEnumeratedLiteral complete_literals[MAX_TEST_LITERALS];
    struct DDS_XTypes_MinimalEnumeratedLiteral minimal_literals[MAX_TEST_LITERALS];
    struct DDS_XTypes_CompleteBitflag complete_flags[MAX_TEST_LITERALS];
    struct DDS_XTypes_MinimalBitflag minimal_flags[MAX_TEST_LITERALS];
  } buf;
};

/* Initializes a final enum type object, a minimal one if NAME is NULL */
static void init_enum_typeobject (
    struct test_typeobject *t,
    const char *name,
    uint16_t bit_bound,
    const struct enum_literal *literals,
    uint32_t n_literals)
{
  CU_ASSERT_LEQ_FATAL (n_literals, MAX_TEST_LITERALS);
  memset (t, 0, sizeof (*t));
  if (name == NULL)
  {
    for (uint32_t n = 0; n < n_literals; n++)
    {
      t->buf.minimal_literals[n].common.value = literals[n].value;
      t->buf.minimal_literals[n].common.flags = literals[n].flags;
      ddsi_xt_get_namehash (t->buf.minimal_literals[n].detail.name_hash, literals[n].name);
    }
    t->typeobj = (struct DDS_XTypes_TypeObject) {
      ._d = DDS_XTypes_EK_MINIMAL,
      ._u.minimal = {
        ._d = DDS_XTypes_TK_ENUM,
        ._u.enumerated_type = {
          .enum_flags = DDS_XTypes_IS_FINAL,
          .header = { .common = { .bit_bound = bit_bound } },
          .literal_seq = {
            ._maximum = n_literals,
            ._length = n_literals,
            ._buffer = t->buf.minimal_literals,
            ._release = false
          }
        }
      }
    };
  }
  else
  {
    for (uint32_t n = 0; n < n_literals; n++)
    {
      t->buf.complete_literals[n].common.value = literals[n].value;
      t->buf.complete_literals[n].common.flags = literals[n].flags;
      ddsrt_strlcpy (t->buf.complete_literals[n].detail.name, literals[n].name, sizeof (t->buf.complete_literals[n].detail.name));
    }
    t->typeobj = (struct DDS_XTypes_TypeObject) {
      ._d = DDS_XTypes_EK_COMPLETE,
      ._u.complete = {
        ._d = DDS_XTypes_TK_ENUM,
        ._u.enumerated_type = {
          .enum_flags = DDS_XTypes_IS_FINAL,
          .header = { .common = { .bit_bound = bit_bound } },
          .literal_seq = {
            ._maximum = n_literals,
            ._length = n_literals,
            ._buffer = t->buf.complete_literals,
            ._release = false
          }
        }
      }
    };
    ddsrt_strlcpy (t->typeobj._u.complete._u.enumerated_type.header.detail.type_name, name,
        sizeof (t->typeobj._u.complete._u.enumerated_type.header.detail.type_name));
  }
}

/* Initializes a final bitmask type object, a minimal one if NAME is NULL */
static void init_bitmask_typeobject (
    struct test_typeobject *t,
    const char *name,
    uint16_t bit_bound,
    const struct bitflag *bitflags,
    uint32_t n_bitflags)
{
  CU_ASSERT_LEQ_FATAL (n_bitflags, MAX_TEST_LITERALS);
  memset (t, 0, sizeof (*t));
  if (name == NULL)
  {
    for (uint32_t n = 0; n < n_bitflags; n++)
    {
      t->buf.minimal_flags[n].common.position = bitflags[n].position;
      ddsi_xt_get_namehash (t->buf.minimal_flags[n].detail.name_hash, bitflags[n].name);
    }
    t->typeobj = (struct DDS_XTypes_TypeObject) {
      ._d = DDS_XTypes_EK_MINIMAL,
      ._u.minimal = {
        ._d = DDS_XTypes_TK_BITMASK,
        ._u.bitmask_type = {
          .bitmask_flags = DDS_XTypes_IS_FINAL,
          .header = { .common = { .bit_bound = bit_bound } },
          .flag_seq = {
            ._maximum = n_bitflags,
            ._length = n_bitflags,
            ._buffer = t->buf.minimal_flags,
            ._release = false
          }
        }
      }
    };
  }
  else
  {
    for (uint32_t n = 0; n < n_bitflags; n++)
    {
      t->buf.complete_flags[n].common.position = bitflags[n].position;
      ddsrt_strlcpy (t->buf.complete_flags[n].detail.name, bitflags[n].name, sizeof (t->buf.complete_flags[n].detail.name));
    }
    t->typeobj = (struct DDS_XTypes_TypeObject) {
      ._d = DDS_XTypes_EK_COMPLETE,
      ._u.complete = {
        ._d = DDS_XTypes_TK_BITMASK,
        ._u.bitmask_type = {
          .bitmask_flags = DDS_XTypes_IS_FINAL,
          .header = { .common = { .bit_bound = bit_bound } },
          .flag_seq = {
            ._maximum = n_bitflags,
            ._length = n_bitflags,
            ._buffer = t->buf.complete_flags,
            ._release = false
          }
        }
      }
    };
    ddsrt_strlcpy (t->typeobj._u.complete._u.bitmask_type.header.detail.type_name, name,
        sizeof (t->typeobj._u.complete._u.bitmask_type.header.detail.type_name));
  }
}

static void check_enum_typeobject (
    const char *name,
    uint16_t bit_bound,
    const struct enum_literal *literals,
    uint32_t n_literals,
    dds_return_t expected_ret)
{
  struct test_typeobject t;
  init_enum_typeobject (&t, name, bit_bound, literals, n_literals);
  check_typeobject (&t.typeobj, expected_ret);
}

static void check_bitmask_typeobject (
    const char *name,
    uint16_t bit_bound,
    const struct bitflag *bitflags,
    uint32_t n_bitflags,
    dds_return_t expected_ret)
{
  struct test_typeobject t;
  init_bitmask_typeobject (&t, name, bit_bound, bitflags, n_bitflags);
  check_typeobject (&t.typeobj, expected_ret);
}

static void check_enum_typeobject_minimal (
    uint16_t bit_bound,
    const struct enum_literal *literals,
    uint32_t n_literals,
    dds_return_t expected_ret)
{
  check_enum_typeobject (NULL, bit_bound, literals, n_literals, expected_ret);
}

static void check_bitmask_typeobject_minimal (
    uint16_t bit_bound,
    const struct bitflag *bitflags,
    uint32_t n_bitflags,
    dds_return_t expected_ret)
{
  check_bitmask_typeobject (NULL, bit_bound, bitflags, n_bitflags, expected_ret);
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
  ddsrt_atomic_uint32_t warnings_naming_option;
};

static void order_warning_logsink (void *varg, const dds_log_data_t *msg)
{
  struct order_warning_count *arg = varg;
  if ((msg->priority & DDS_LC_WARNING) && strstr (msg->message, "7.3.4.5"))
  {
    ddsrt_atomic_inc32 (&arg->warnings);
    if (strstr (msg->message, arg->type_name))
      ddsrt_atomic_inc32 (&arg->warnings_naming_type);
    if (strstr (msg->message, "Compatibility/AllowUnsortedLiterals"))
      ddsrt_atomic_inc32 (&arg->warnings_naming_option);
  }
}

CU_Test (ddsc_typewrap, unsorted_typeobject_warning, .init = typewrap_init, .fini = typewrap_fini)
{
  /* A type refused for the order of its literals or flags may come from a peer
     that used to match, so the refusal is logged as a warning that names the
     type, the section of the specification and the option that accepts it */
  struct order_warning_count count = { .type_name = NULL };

  count.type_name = "UnsortedEnumWarning";
  ddsrt_atomic_st32 (&count.warnings, 0);
  ddsrt_atomic_st32 (&count.warnings_naming_type, 0);
  ddsrt_atomic_st32 (&count.warnings_naming_option, 0);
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
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&count.warnings_naming_option), 1);

  count.type_name = "UnsortedBitmaskWarning";
  ddsrt_atomic_st32 (&count.warnings, 0);
  ddsrt_atomic_st32 (&count.warnings_naming_type, 0);
  ddsrt_atomic_st32 (&count.warnings_naming_option, 0);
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
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&count.warnings_naming_option), 1);
}

/* For a type object received with literals or flags out of order, the type
   library keeps a copy sorted by value or position if AllowUnsortedLiterals
   is set */
#define ALLOW_UNSORTED_LITERALS "<Compatibility><AllowUnsortedLiterals>true</AllowUnsortedLiterals></Compatibility>"

static void typewrap_allow_unsorted_init (void)
{
  typewrap_init_with_config (TYPEWRAP_CONFIG "," ALLOW_UNSORTED_LITERALS);
}

static void typewrap_allow_unsorted_trace_init (void)
{
  typewrap_init_with_config (TYPEWRAP_CONFIG "," ALLOW_UNSORTED_LITERALS
      "<Tracing><Category>trace</Category><OutputFile>stdout</OutputFile></Tracing>");
}

CU_Test (ddsc_typewrap, unsorted_typeobject_allowed, .init = typewrap_allow_unsorted_init, .fini = typewrap_fini)
{
  const struct enum_literal unsorted[] = {
    { "UnsortedA", 1 },
    { "UnsortedB", 0 }
  };
  check_enum_typeobject ("Unsorted", 4, unsorted,
      sizeof (unsorted) / sizeof (unsorted[0]), DDS_RETCODE_OK);
  check_enum_typeobject_minimal (4, unsorted,
      sizeof (unsorted) / sizeof (unsorted[0]), DDS_RETCODE_OK);

  const struct enum_literal unsorted_negative[] = {
    { "UnsortedNegativeX", 0 },
    { "UnsortedNegativeY", -1 },
    { "UnsortedNegativeZ", INT32_MIN }
  };
  check_enum_typeobject ("UnsortedNegative", 32, unsorted_negative,
      sizeof (unsorted_negative) / sizeof (unsorted_negative[0]), DDS_RETCODE_OK);

  const struct enum_literal unsorted_default[] = {
    { "UnsortedDefaultA", 2, 0 },
    { "UnsortedDefaultB", 0, DDS_XTypes_IS_DEFAULT },
    { "UnsortedDefaultC", 1, 0 }
  };
  check_enum_typeobject ("UnsortedDefault", 4, unsorted_default,
      sizeof (unsorted_default) / sizeof (unsorted_default[0]), DDS_RETCODE_OK);
  check_enum_typeobject_minimal (4, unsorted_default,
      sizeof (unsorted_default) / sizeof (unsorted_default[0]), DDS_RETCODE_OK);

  const struct bitflag unsorted_flags[] = {
    { "P2", 2 },
    { "P0", 0 }
  };
  check_bitmask_typeobject ("UnsortedBitflags", 8, unsorted_flags,
      sizeof (unsorted_flags) / sizeof (unsorted_flags[0]), DDS_RETCODE_OK);
  check_bitmask_typeobject_minimal (8, unsorted_flags,
      sizeof (unsorted_flags) / sizeof (unsorted_flags[0]), DDS_RETCODE_OK);

  const struct bitflag unsorted_wide_flags[] = {
    { "P63", 63 },
    { "P31", 31 },
    { "P0", 0 }
  };
  check_bitmask_typeobject ("UnsortedWideBitflags", 64, unsorted_wide_flags,
      sizeof (unsorted_wide_flags) / sizeof (unsorted_wide_flags[0]), DDS_RETCODE_OK);

  /* The other rules still apply after sorting */
  const struct enum_literal unsorted_with_duplicate[] = {
    { "UnsortedWithDuplicateA", 7 },
    { "UnsortedWithDuplicateB", 0 },
    { "UnsortedWithDuplicateC", 5 },
    { "UnsortedWithDuplicateD", 0 }
  };
  check_enum_typeobject ("UnsortedWithDuplicate", 4, unsorted_with_duplicate,
      sizeof (unsorted_with_duplicate) / sizeof (unsorted_with_duplicate[0]), DDS_RETCODE_BAD_PARAMETER);
  check_enum_typeobject_minimal (4, unsorted_with_duplicate,
      sizeof (unsorted_with_duplicate) / sizeof (unsorted_with_duplicate[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal unsorted_with_duplicate_run[] = {
    { "UnsortedWithDuplicateRunA", 6 },
    { "UnsortedWithDuplicateRunB", 2 },
    { "UnsortedWithDuplicateRunC", 2 },
    { "UnsortedWithDuplicateRunD", 1 },
    { "UnsortedWithDuplicateRunE", 2 }
  };
  check_enum_typeobject ("UnsortedWithDuplicateRun", 4, unsorted_with_duplicate_run,
      sizeof (unsorted_with_duplicate_run) / sizeof (unsorted_with_duplicate_run[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal unsorted_duplicate_name[] = {
    { "UnsortedDuplicateNameA", 1 },
    { "UnsortedDuplicateNameB", 0 },
    { "UnsortedDuplicateNameA", 2 }
  };
  check_enum_typeobject ("UnsortedDuplicateName", 4, unsorted_duplicate_name,
      sizeof (unsorted_duplicate_name) / sizeof (unsorted_duplicate_name[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal unsorted_two_defaults[] = {
    { "UnsortedTwoDefaultsA", 1, DDS_XTypes_IS_DEFAULT },
    { "UnsortedTwoDefaultsB", 0, DDS_XTypes_IS_DEFAULT }
  };
  check_enum_typeobject ("UnsortedTwoDefaults", 4, unsorted_two_defaults,
      sizeof (unsorted_two_defaults) / sizeof (unsorted_two_defaults[0]), DDS_RETCODE_BAD_PARAMETER);
  check_enum_typeobject_minimal (4, unsorted_two_defaults,
      sizeof (unsorted_two_defaults) / sizeof (unsorted_two_defaults[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct enum_literal unsorted_too_large[] = {
    { "UnsortedTooLargeA", 2 },
    { "UnsortedTooLargeB", 0 }
  };
  check_enum_typeobject ("UnsortedTooLarge", 2, unsorted_too_large,
      sizeof (unsorted_too_large) / sizeof (unsorted_too_large[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct bitflag unsorted_flags_with_duplicate[] = {
    { "UnsortedWithDuplicateA", 7 },
    { "UnsortedWithDuplicateB", 2 },
    { "UnsortedWithDuplicateC", 5 },
    { "UnsortedWithDuplicateD", 2 }
  };
  check_bitmask_typeobject ("UnsortedWithDuplicateBitflag", 8, unsorted_flags_with_duplicate,
      sizeof (unsorted_flags_with_duplicate) / sizeof (unsorted_flags_with_duplicate[0]), DDS_RETCODE_BAD_PARAMETER);
  check_bitmask_typeobject_minimal (8, unsorted_flags_with_duplicate,
      sizeof (unsorted_flags_with_duplicate) / sizeof (unsorted_flags_with_duplicate[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct bitflag unsorted_flags_duplicate_name[] = {
    { "UnsortedDuplicateNameA", 3 },
    { "UnsortedDuplicateNameB", 0 },
    { "UnsortedDuplicateNameA", 1 }
  };
  check_bitmask_typeobject ("UnsortedDuplicateNameBitflag", 8, unsorted_flags_duplicate_name,
      sizeof (unsorted_flags_duplicate_name) / sizeof (unsorted_flags_duplicate_name[0]), DDS_RETCODE_BAD_PARAMETER);

  const struct bitflag unsorted_flags_too_large[] = {
    { "UnsortedTooLargeA", 8 },
    { "UnsortedTooLargeB", 0 }
  };
  check_bitmask_typeobject ("UnsortedTooLargeBitflag", 8, unsorted_flags_too_large,
      sizeof (unsorted_flags_too_large) / sizeof (unsorted_flags_too_large[0]), DDS_RETCODE_BAD_PARAMETER);
}

static void check_sorted_enum (
    const struct enum_literal *literals,
    uint32_t n_literals,
    const uint32_t *expected_order,
    uint32_t expected_default)
{
  for (int minimal = 0; minimal <= 1; minimal++)
  {
    struct test_typeobject t;
    init_enum_typeobject (&t, minimal ? NULL : "SortedEnum", 8, literals, n_literals);
    struct ddsi_type *type;
    CU_ASSERT_EQ_FATAL (add_typeobject (&t.typeobj, &type), DDS_RETCODE_OK);
    const struct xt_enum *e = &type->xt._u.enum_type;
    CU_ASSERT_EQ_FATAL (e->literals.length, n_literals);
    for (uint32_t k = 0; k < n_literals; k++)
    {
      const struct enum_literal *l = &literals[expected_order[k]];
      DDS_XTypes_NameHash name_hash;
      ddsi_xt_get_namehash (name_hash, l->name);
      CU_ASSERT_EQ (e->literals.seq[k].value, l->value);
      CU_ASSERT_EQ (memcmp (e->literals.seq[k].detail.name_hash, name_hash, sizeof (name_hash)), 0);
      /* The default stays the same, with or without the flag in the type object */
      CU_ASSERT_EQ ((e->literals.seq[k].flags & DDS_XTypes_IS_DEFAULT) != 0, expected_order[k] == expected_default);
    }
    unref_type (type);
  }
}

static void check_sorted_bitmask (
    const struct bitflag *bitflags,
    uint32_t n_bitflags,
    const uint32_t *expected_order)
{
  for (int minimal = 0; minimal <= 1; minimal++)
  {
    struct test_typeobject t;
    init_bitmask_typeobject (&t, minimal ? NULL : "SortedBitmask", 16, bitflags, n_bitflags);
    struct ddsi_type *type;
    CU_ASSERT_EQ_FATAL (add_typeobject (&t.typeobj, &type), DDS_RETCODE_OK);
    const struct xt_bitmask *b = &type->xt._u.bitmask;
    CU_ASSERT_EQ_FATAL (b->bitflags.length, n_bitflags);
    for (uint32_t k = 0; k < n_bitflags; k++)
    {
      const struct bitflag *f = &bitflags[expected_order[k]];
      DDS_XTypes_NameHash name_hash;
      ddsi_xt_get_namehash (name_hash, f->name);
      CU_ASSERT_EQ (b->bitflags.seq[k].position, f->position);
      CU_ASSERT_EQ (memcmp (b->bitflags.seq[k].detail.name_hash, name_hash, sizeof (name_hash)), 0);
    }
    unref_type (type);
  }
}

CU_Test (ddsc_typewrap, unsorted_typeobject_sorted_copy, .init = typewrap_allow_unsorted_init, .fini = typewrap_fini)
{
  /* Without a default flag, the default is the first literal in the type
     object, so the flag goes with it */
  const struct enum_literal no_default[] = {
    { "A", 2, 0 },
    { "B", 0, 0 },
    { "C", -1, 0 },
    { "D", 1, 0 }
  };
  check_sorted_enum (no_default, sizeof (no_default) / sizeof (no_default[0]), (const uint32_t[]) { 2, 1, 3, 0 }, 0);

  const struct enum_literal with_default[] = {
    { "A", 2, 0 },
    { "B", 0, 0 },
    { "C", -1, DDS_XTypes_IS_DEFAULT },
    { "D", 1, 0 }
  };
  check_sorted_enum (with_default, sizeof (with_default) / sizeof (with_default[0]), (const uint32_t[]) { 2, 1, 3, 0 }, 2);

  /* A type object in increasing order is used as it is, without adding the
     flag to the first literal */
  const struct enum_literal sorted[] = {
    { "A", 0, 0 },
    { "B", 1, 0 }
  };
  check_sorted_enum (sorted, sizeof (sorted) / sizeof (sorted[0]), (const uint32_t[]) { 0, 1 }, UINT32_MAX);

  const struct bitflag flags[] = {
    { "P5", 5 },
    { "P0", 0 },
    { "P15", 15 },
    { "P3", 3 }
  };
  check_sorted_bitmask (flags, sizeof (flags) / sizeof (flags[0]), (const uint32_t[]) { 1, 3, 0, 2 });
}

static void check_typeobject_hash (const struct DDS_XTypes_TypeObject *typeobj, const struct DDS_XTypes_TypeIdentifier *expected)
{
  ddsi_typeid_t typeid;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (typeobj, &typeid), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsi_typeid_compare_impl (&typeid.x, expected), 0);
  ddsi_typeid_fini (&typeid);
}

/* Checks that the type object served for TYPE has its type identifier, and
   that the identifiers derived from TYPE are the received ones */
static void check_served_typeobject (struct ddsi_type *type, const struct DDS_XTypes_TypeIdentifier *expected_minimal_id)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  ddsrt_mutex_lock (&gv->typelib_lock);
  ddsi_typeobj_t *to = ddsi_type_get_typeobj (gv, type);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  CU_ASSERT_NEQ_FATAL (to, NULL);
  check_typeobject_hash (&to->x, &type->xt.id.x);
  ddsi_typeobj_fini (to);
  ddsrt_free (to);

  struct DDS_XTypes_TypeIdentifier ti;
  ddsi_xt_get_typeid_impl (&type->xt, &ti, type->xt.kind);
  CU_ASSERT_EQ (ddsi_typeid_compare_impl (&ti, &type->xt.id.x), 0);
  ddsi_typeid_fini_impl (&ti);
  if (expected_minimal_id)
  {
    ddsi_xt_get_typeid_impl (&type->xt, &ti, DDSI_TYPEID_KIND_MINIMAL);
    CU_ASSERT_EQ (ddsi_typeid_compare_impl (&ti, expected_minimal_id), 0);
    ddsi_typeid_fini_impl (&ti);
  }
}

/* Initializes a final struct type object with members numbered from 0, a
   minimal one if NAME is NULL */
static void init_final_struct_typeobject (
    struct DDS_XTypes_TypeObject *typeobj,
    struct DDS_XTypes_CompleteStructMember *complete_members,
    struct DDS_XTypes_MinimalStructMember *minimal_members,
    const char *name,
    const char **member_names,
    const struct DDS_XTypes_TypeIdentifier *member_type_ids,
    uint32_t n_members)
{
  memset (typeobj, 0, sizeof (*typeobj));
  for (uint32_t n = 0; n < n_members; n++)
  {
    struct DDS_XTypes_CommonStructMember common = {
      .member_id = n, .member_flags = DDS_XTypes_TRY_CONSTRUCT1, .member_type_id = member_type_ids[n]
    };
    if (name == NULL)
    {
      memset (&minimal_members[n], 0, sizeof (minimal_members[n]));
      minimal_members[n].common = common;
      ddsi_xt_get_namehash (minimal_members[n].detail.name_hash, member_names[n]);
    }
    else
    {
      memset (&complete_members[n], 0, sizeof (complete_members[n]));
      complete_members[n].common = common;
      ddsrt_strlcpy (complete_members[n].detail.name, member_names[n], sizeof (complete_members[n].detail.name));
    }
  }
  if (name == NULL)
  {
    typeobj->_d = DDS_XTypes_EK_MINIMAL;
    typeobj->_u.minimal._d = DDS_XTypes_TK_STRUCTURE;
    typeobj->_u.minimal._u.struct_type.struct_flags = DDS_XTypes_IS_FINAL;
    typeobj->_u.minimal._u.struct_type.member_seq = (DDS_XTypes_MinimalStructMemberSeq) {
      ._maximum = n_members, ._length = n_members, ._buffer = minimal_members, ._release = false
    };
  }
  else
  {
    typeobj->_d = DDS_XTypes_EK_COMPLETE;
    typeobj->_u.complete._d = DDS_XTypes_TK_STRUCTURE;
    typeobj->_u.complete._u.struct_type.struct_flags = DDS_XTypes_IS_FINAL;
    typeobj->_u.complete._u.struct_type.member_seq = (DDS_XTypes_CompleteStructMemberSeq) {
      ._maximum = n_members, ._length = n_members, ._buffer = complete_members, ._release = false
    };
    ddsrt_strlcpy (typeobj->_u.complete._u.struct_type.header.detail.type_name, name,
        sizeof (typeobj->_u.complete._u.struct_type.header.detail.type_name));
  }
}

CU_Test (ddsc_typewrap, unsorted_typeobject_served_unchanged, .init = typewrap_allow_unsorted_init, .fini = typewrap_fini)
{
  /* The type object that Cyclone serves for a received type, in a TypeLookup
     reply for example, is the received one: the sorted copy must not change
     it, nor the identifiers derived from it */
  const struct enum_literal literals[] = {
    { "ServedA", 1, 0 },
    { "ServedB", 0, 0 },
    { "ServedC", 2, 0 }
  };
  const uint32_t n_literals = sizeof (literals) / sizeof (literals[0]);
  const struct bitflag flags[] = {
    { "ServedP3", 3 },
    { "ServedP0", 0 }
  };
  const uint32_t n_flags = sizeof (flags) / sizeof (flags[0]);

  struct test_typeobject enum_m, enum_c, bitmask_m, bitmask_c;
  init_enum_typeobject (&enum_m, NULL, 8, literals, n_literals);
  init_enum_typeobject (&enum_c, "ServedEnum", 8, literals, n_literals);
  init_bitmask_typeobject (&bitmask_m, NULL, 8, flags, n_flags);
  init_bitmask_typeobject (&bitmask_c, "ServedBitmask", 8, flags, n_flags);

  struct ddsi_type *types[6];
  CU_ASSERT_EQ_FATAL (add_typeobject (&enum_m.typeobj, &types[0]), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (add_typeobject (&enum_c.typeobj, &types[1]), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (add_typeobject (&bitmask_m.typeobj, &types[2]), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (add_typeobject (&bitmask_c.typeobj, &types[3]), DDS_RETCODE_OK);
  /* Sorting happened */
  CU_ASSERT_EQ (types[1]->xt._u.enum_type.literals.seq[0].value, 0);
  CU_ASSERT_EQ (types[3]->xt._u.bitmask.bitflags.seq[0].position, 0);

  check_served_typeobject (types[0], NULL);
  check_served_typeobject (types[1], &types[0]->xt.id.x);
  check_served_typeobject (types[2], NULL);
  check_served_typeobject (types[3], &types[2]->xt.id.x);

  /* In a struct, the members refer to the received identifiers */
  const char *member_names[] = { "e", "m" };
  struct DDS_XTypes_TypeIdentifier member_ids_m[] = { types[0]->xt.id.x, types[2]->xt.id.x };
  struct DDS_XTypes_TypeIdentifier member_ids_c[] = { types[1]->xt.id.x, types[3]->xt.id.x };
  struct DDS_XTypes_MinimalStructMember minimal_members[2];
  struct DDS_XTypes_CompleteStructMember complete_members[2];
  struct DDS_XTypes_TypeObject struct_m, struct_c;
  init_final_struct_typeobject (&struct_m, NULL, minimal_members, NULL, member_names, member_ids_m, 2);
  init_final_struct_typeobject (&struct_c, complete_members, NULL, "ServedStruct", member_names, member_ids_c, 2);
  CU_ASSERT_EQ_FATAL (add_typeobject (&struct_m, &types[4]), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (add_typeobject (&struct_c, &types[5]), DDS_RETCODE_OK);
  check_served_typeobject (types[4], NULL);
  check_served_typeobject (types[5], &types[4]->xt.id.x);

  for (int n = 5; n >= 0; n--)
    unref_type (types[n]);

  /* A default flag in the type object stays where it is, also on the first
     literal */
  const struct enum_literal first_default[] = {
    { "ServedFirstDefaultA", 1, DDS_XTypes_IS_DEFAULT },
    { "ServedFirstDefaultB", 0, 0 },
    { "ServedFirstDefaultC", 2, 0 }
  };
  const struct enum_literal later_default[] = {
    { "ServedLaterDefaultA", 1, 0 },
    { "ServedLaterDefaultB", 0, 0 },
    { "ServedLaterDefaultC", 2, DDS_XTypes_IS_DEFAULT }
  };
  const struct enum_literal *defaults[] = { first_default, later_default };
  for (int k = 0; k < 2; k++)
  {
    init_enum_typeobject (&enum_m, NULL, 8, defaults[k], 3);
    init_enum_typeobject (&enum_c, k == 0 ? "ServedFirstDefault" : "ServedLaterDefault", 8, defaults[k], 3);
    CU_ASSERT_EQ_FATAL (add_typeobject (&enum_m.typeobj, &types[0]), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (add_typeobject (&enum_c.typeobj, &types[1]), DDS_RETCODE_OK);
    CU_ASSERT_EQ (types[1]->xt._u.enum_type.literals.seq[0].value, 0);
    check_served_typeobject (types[0], NULL);
    check_served_typeobject (types[1], &types[0]->xt.id.x);
    unref_type (types[1]);
    unref_type (types[0]);
  }
}

CU_Test (ddsc_typewrap, unsorted_typeobject_assignability, .init = typewrap_allow_unsorted_init, .fini = typewrap_fini)
{
  /* A received type with literals out of order is assignable to and from the
     same type with the literals in increasing order, as a local type has
     them */
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  struct ddsi_non_assignability_reason reason;

  const struct enum_literal unsorted[] = {
    { "A", 1, 0 },
    { "B", 0, 0 },
    { "C", 2, 0 }
  };
  const struct enum_literal sorted[] = {
    { "B", 0, 0 },
    { "A", 1, 0 },
    { "C", 2, 0 }
  };
  const struct enum_literal renamed[] = {
    { "A", 0, 0 },
    { "B", 1, 0 },
    { "C", 2, 0 }
  };
  const struct bitflag unsorted_flags[] = {
    { "P3", 3 },
    { "P0", 0 }
  };
  const struct bitflag sorted_flags[] = {
    { "P0", 0 },
    { "P3", 3 }
  };
  for (int minimal = 0; minimal <= 1; minimal++)
  {
    struct test_typeobject t;
    struct ddsi_type *t_unsorted, *t_sorted, *t_renamed, *b_unsorted, *b_sorted;
    init_enum_typeobject (&t, minimal ? NULL : "E", 8, unsorted, 3);
    CU_ASSERT_EQ_FATAL (add_typeobject (&t.typeobj, &t_unsorted), DDS_RETCODE_OK);
    init_enum_typeobject (&t, minimal ? NULL : "E", 8, sorted, 3);
    CU_ASSERT_EQ_FATAL (add_typeobject (&t.typeobj, &t_sorted), DDS_RETCODE_OK);
    init_enum_typeobject (&t, minimal ? NULL : "E", 8, renamed, 3);
    CU_ASSERT_EQ_FATAL (add_typeobject (&t.typeobj, &t_renamed), DDS_RETCODE_OK);
    init_bitmask_typeobject (&t, minimal ? NULL : "M", 8, unsorted_flags, 2);
    CU_ASSERT_EQ_FATAL (add_typeobject (&t.typeobj, &b_unsorted), DDS_RETCODE_OK);
    init_bitmask_typeobject (&t, minimal ? NULL : "M", 8, sorted_flags, 2);
    CU_ASSERT_EQ_FATAL (add_typeobject (&t.typeobj, &b_sorted), DDS_RETCODE_OK);

    /* Different type objects, so different identifiers */
    CU_ASSERT_NEQ (ddsi_typeid_compare (&t_unsorted->xt.id, &t_sorted->xt.id), 0);
    CU_ASSERT_NEQ (ddsi_typeid_compare (&b_unsorted->xt.id, &b_sorted->xt.id), 0);

    CU_ASSERT (ddsi_xt_is_assignable_from (gv, &t_sorted->xt, &t_unsorted->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    CU_ASSERT (ddsi_xt_is_assignable_from (gv, &t_unsorted->xt, &t_sorted->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    CU_ASSERT (ddsi_xt_is_assignable_from (gv, &b_sorted->xt, &b_unsorted->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    CU_ASSERT (ddsi_xt_is_assignable_from (gv, &b_unsorted->xt, &b_sorted->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    /* The names of the literals still matter */
    CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &t_renamed->xt, &t_unsorted->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &t_unsorted->xt, &t_renamed->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));

    unref_type (b_sorted);
    unref_type (b_unsorted);
    unref_type (t_renamed);
    unref_type (t_sorted);
    unref_type (t_unsorted);
  }
}

/* Initializes a final union type object with a discriminator of type
   DISC_TYPE_ID and members of type long with one label each, a minimal one
   if NAME is NULL. The discriminator has the flags the Dynamic Type API
   gives it. */
static void init_final_union_typeobject (
    struct DDS_XTypes_TypeObject *typeobj,
    struct DDS_XTypes_CompleteUnionMember *complete_members,
    struct DDS_XTypes_MinimalUnionMember *minimal_members,
    int32_t *labels,
    const char *name,
    const struct DDS_XTypes_TypeIdentifier *disc_type_id,
    const struct union_member *members,
    uint32_t n_members)
{
  memset (typeobj, 0, sizeof (*typeobj));
  for (uint32_t n = 0; n < n_members; n++)
  {
    labels[n] = members[n].label;
    struct DDS_XTypes_CommonUnionMember common = {
      .member_id = members[n].id, .member_flags = DDS_XTypes_TRY_CONSTRUCT1,
      .type_id = { ._d = DDS_XTypes_TK_INT32 },
      .label_seq = { ._maximum = 1, ._length = 1, ._buffer = &labels[n], ._release = false }
    };
    if (name == NULL)
    {
      memset (&minimal_members[n], 0, sizeof (minimal_members[n]));
      minimal_members[n].common = common;
      ddsi_xt_get_namehash (minimal_members[n].detail.name_hash, members[n].name);
    }
    else
    {
      memset (&complete_members[n], 0, sizeof (complete_members[n]));
      complete_members[n].common = common;
      ddsrt_strlcpy (complete_members[n].detail.name, members[n].name, sizeof (complete_members[n].detail.name));
    }
  }
  const struct DDS_XTypes_CommonDiscriminatorMember disc = {
    .member_flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_MUST_UNDERSTAND, .type_id = *disc_type_id
  };
  if (name == NULL)
  {
    typeobj->_d = DDS_XTypes_EK_MINIMAL;
    typeobj->_u.minimal._d = DDS_XTypes_TK_UNION;
    typeobj->_u.minimal._u.union_type.union_flags = DDS_XTypes_IS_FINAL;
    typeobj->_u.minimal._u.union_type.discriminator.common = disc;
    typeobj->_u.minimal._u.union_type.member_seq = (DDS_XTypes_MinimalUnionMemberSeq) {
      ._maximum = n_members, ._length = n_members, ._buffer = minimal_members, ._release = false
    };
  }
  else
  {
    typeobj->_d = DDS_XTypes_EK_COMPLETE;
    typeobj->_u.complete._d = DDS_XTypes_TK_UNION;
    typeobj->_u.complete._u.union_type.union_flags = DDS_XTypes_IS_FINAL;
    typeobj->_u.complete._u.union_type.discriminator.common = disc;
    typeobj->_u.complete._u.union_type.member_seq = (DDS_XTypes_CompleteUnionMemberSeq) {
      ._maximum = n_members, ._length = n_members, ._buffer = complete_members, ._release = false
    };
    ddsrt_strlcpy (typeobj->_u.complete._u.union_type.header.detail.type_name, name,
        sizeof (typeobj->_u.complete._u.union_type.header.detail.type_name));
  }
}

enum nested_type { NESTED_E, NESTED_M, NESTED_U, NESTED_I, NESTED_S, NESTED_COUNT };

static const struct union_member nested_union_members[] = {
  { "a", 1, 1 },
  { "b", 2, 0 }
};

/* Adds, as received type objects, enum E with LITERALS, bitmask M with
   FLAGS, final union U switch (E) { case 1: long a; case 0: long b; }, final
   struct I { M m; } and final struct S { U u; I i; E e; }, minimal ones if
   MINIMAL. The final union and structs are not delimited, so for
   assignability, those of the reader and the writer must be equivalent. */
static void add_nested_typeobjects (bool minimal, const struct enum_literal *literals, uint32_t n_literals,
    const struct bitflag *flags, uint32_t n_flags, struct ddsi_type *types[NESTED_COUNT])
{
  struct test_typeobject t;
  init_enum_typeobject (&t, minimal ? NULL : "E", 32, literals, n_literals);
  CU_ASSERT_EQ_FATAL (add_typeobject (&t.typeobj, &types[NESTED_E]), DDS_RETCODE_OK);
  init_bitmask_typeobject (&t, minimal ? NULL : "M", 32, flags, n_flags);
  CU_ASSERT_EQ_FATAL (add_typeobject (&t.typeobj, &types[NESTED_M]), DDS_RETCODE_OK);

  struct DDS_XTypes_TypeObject typeobj;
  int32_t labels[2];
  struct DDS_XTypes_CompleteUnionMember complete_umembers[2];
  struct DDS_XTypes_MinimalUnionMember minimal_umembers[2];
  init_final_union_typeobject (&typeobj, complete_umembers, minimal_umembers, labels, minimal ? NULL : "U",
      &types[NESTED_E]->xt.id.x, nested_union_members, 2);
  CU_ASSERT_EQ_FATAL (add_typeobject (&typeobj, &types[NESTED_U]), DDS_RETCODE_OK);

  struct DDS_XTypes_CompleteStructMember complete_members[3];
  struct DDS_XTypes_MinimalStructMember minimal_members[3];
  const char *i_names[] = { "m" };
  const struct DDS_XTypes_TypeIdentifier i_ids[] = { types[NESTED_M]->xt.id.x };
  init_final_struct_typeobject (&typeobj, complete_members, minimal_members, minimal ? NULL : "I", i_names, i_ids, 1);
  CU_ASSERT_EQ_FATAL (add_typeobject (&typeobj, &types[NESTED_I]), DDS_RETCODE_OK);
  const char *s_names[] = { "u", "i", "e" };
  const struct DDS_XTypes_TypeIdentifier s_ids[] = { types[NESTED_U]->xt.id.x, types[NESTED_I]->xt.id.x, types[NESTED_E]->xt.id.x };
  init_final_struct_typeobject (&typeobj, complete_members, minimal_members, minimal ? NULL : "S", s_names, s_ids, 3);
  CU_ASSERT_EQ_FATAL (add_typeobject (&typeobj, &types[NESTED_S]), DDS_RETCODE_OK);
}

static void unref_nested_types (struct ddsi_type *types[NESTED_COUNT])
{
  for (int n = NESTED_COUNT - 1; n >= 0; n--)
    unref_type (types[n]);
}

CU_Test (ddsc_typewrap, unsorted_typeobject_nested_assignability, .init = typewrap_allow_unsorted_init, .fini = typewrap_fini)
{
  /* A final type that uses a received enum or bitmask with literals out of
     order is assignable only if it is equivalent to the type of the other
     side. It must then be equivalent to the same type with the literals in
     increasing order, as a local type has it. */
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  const dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  struct ddsi_non_assignability_reason reason;

  /* The local type, with the same contents, members and member ids as the
     received ones. The Dynamic Type API sorts the literals, and flags the
     first one added as the default. */
  dds_dynamic_type_t de = dds_dynamic_type_create (typewrap_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_ENUMERATION, .name = "E" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_enum_literal (&de, "A", DDS_DYNAMIC_ENUM_LITERAL_VALUE (1), false), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_enum_literal (&de, "B", DDS_DYNAMIC_ENUM_LITERAL_VALUE (0), false), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_enum_literal (&de, "C", DDS_DYNAMIC_ENUM_LITERAL_VALUE (2), false), DDS_RETCODE_OK);
  dds_dynamic_type_t dm = dds_dynamic_type_create (typewrap_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_BITMASK, .name = "M" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_bitmask_field (&dm, "P3", 3), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_bitmask_field (&dm, "P0", 0), DDS_RETCODE_OK);
  dds_dynamic_type_t du = dds_dynamic_type_create (typewrap_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION, .name = "U", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&de))
  });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&du, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  for (uint32_t n = 0; n < 2; n++)
  {
    int32_t label = nested_union_members[n].label;
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&du, DDS_DYNAMIC_UNION_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32,
        nested_union_members[n].name, nested_union_members[n].id, 1, &label)), DDS_RETCODE_OK);
  }
  dds_dynamic_type_t di = dds_dynamic_type_create (typewrap_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "I" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&di, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&di, DDS_DYNAMIC_MEMBER_ID (dm, "m", 0)), DDS_RETCODE_OK);
  dds_dynamic_type_t ds = dds_dynamic_type_create (typewrap_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "S" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&ds, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&ds, DDS_DYNAMIC_MEMBER_ID (du, "u", 0)), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&ds, DDS_DYNAMIC_MEMBER_ID (di, "i", 1)), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&ds, DDS_DYNAMIC_MEMBER_ID (de, "e", 2)), DDS_RETCODE_OK);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&ds, &type_info), DDS_RETCODE_OK);

  /* The same with other names for the members of U and I */
  dds_dynamic_type_t du_renamed = dds_dynamic_type_create (typewrap_participant, (dds_dynamic_type_descriptor_t) {
    .kind = DDS_DYNAMIC_UNION, .name = "U", .discriminator_type = DDS_DYNAMIC_TYPE_SPEC (dds_dynamic_type_ref (&de))
  });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&du_renamed, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  for (uint32_t n = 0; n < 2; n++)
  {
    int32_t label = nested_union_members[n].label;
    char name[16];
    (void) snprintf (name, sizeof (name), "%s_renamed", nested_union_members[n].name);
    CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&du_renamed, DDS_DYNAMIC_UNION_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32,
        name, nested_union_members[n].id, 1, &label)), DDS_RETCODE_OK);
  }
  dds_dynamic_type_t di_renamed = dds_dynamic_type_create (typewrap_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "I" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&di_renamed, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&di_renamed, DDS_DYNAMIC_MEMBER_ID (dds_dynamic_type_ref (&dm), "m_renamed", 0)), DDS_RETCODE_OK);
  dds_dynamic_type_t ds_renamed = dds_dynamic_type_create (typewrap_participant, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = "S" });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&ds_renamed, DDS_DYNAMIC_TYPE_EXT_FINAL), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&ds_renamed, DDS_DYNAMIC_MEMBER_ID (du_renamed, "u", 0)), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&ds_renamed, DDS_DYNAMIC_MEMBER_ID (di_renamed, "i", 1)), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&ds_renamed, DDS_DYNAMIC_MEMBER_ID (dds_dynamic_type_ref (&de), "e", 2)), DDS_RETCODE_OK);
  dds_typeinfo_t *type_info_renamed;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&ds_renamed, &type_info_renamed), DDS_RETCODE_OK);
  const dds_type_consistency_enforcement_qospolicy_t tce_names = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, .ignore_member_names = true };

  const struct enum_literal unsorted[] = { { "A", 1, 0 }, { "B", 0, 0 }, { "C", 2, 0 } };
  const struct enum_literal sorted[] = { { "B", 0, 0 }, { "A", 1, DDS_XTypes_IS_DEFAULT }, { "C", 2, 0 } };
  const struct enum_literal sorted_other_default[] = { { "B", 0, 0 }, { "A", 1, 0 }, { "C", 2, 0 } };
  const struct bitflag unsorted_flags[] = { { "P3", 3 }, { "P0", 0 } };
  const struct bitflag sorted_flags[] = { { "P0", 0 }, { "P3", 3 } };
  for (int minimal = 0; minimal <= 1; minimal++)
  {
    struct ddsi_type *local = ddsi_type_lookup (gv, minimal ? ddsi_typeinfo_minimal_typeid (type_info) : ddsi_typeinfo_complete_typeid (type_info));
    CU_ASSERT_NEQ_FATAL (local, NULL);

    /* The received type objects in increasing order are those of the local
       type, so the local type is the sorted equivalent */
    struct ddsi_type *sorted_types[NESTED_COUNT];
    add_nested_typeobjects (minimal, sorted, 3, sorted_flags, 2, sorted_types);
    CU_ASSERT_EQ (ddsi_typeid_compare (&sorted_types[NESTED_S]->xt.id, &local->xt.id), 0);
    unref_nested_types (sorted_types);

    struct ddsi_type *unsorted_enum[NESTED_COUNT], *unsorted_bitmask[NESTED_COUNT], *other_default[NESTED_COUNT];
    add_nested_typeobjects (minimal, unsorted, 3, sorted_flags, 2, unsorted_enum);
    add_nested_typeobjects (minimal, sorted, 3, unsorted_flags, 2, unsorted_bitmask);
    add_nested_typeobjects (minimal, sorted_other_default, 3, sorted_flags, 2, other_default);
    CU_ASSERT_NEQ (ddsi_typeid_compare (&unsorted_enum[NESTED_S]->xt.id, &local->xt.id), 0);
    CU_ASSERT_NEQ (ddsi_typeid_compare (&unsorted_bitmask[NESTED_S]->xt.id, &local->xt.id), 0);

    CU_ASSERT (ddsi_xt_is_assignable_from (gv, &local->xt, &unsorted_enum[NESTED_S]->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    CU_ASSERT (ddsi_xt_is_assignable_from (gv, &unsorted_enum[NESTED_S]->xt, &local->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    CU_ASSERT (ddsi_xt_is_assignable_from (gv, &local->xt, &unsorted_bitmask[NESTED_S]->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    CU_ASSERT (ddsi_xt_is_assignable_from (gv, &unsorted_bitmask[NESTED_S]->xt, &local->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    CU_ASSERT (ddsi_xt_is_assignable_from (gv, &unsorted_enum[NESTED_S]->xt, &unsorted_bitmask[NESTED_S]->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    /* The default literal of an enum is part of the type: with B as the
       default, the union and struct are not equivalent */
    CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &other_default[NESTED_S]->xt, &unsorted_enum[NESTED_S]->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &unsorted_enum[NESTED_S]->xt, &other_default[NESTED_S]->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));

    /* With other member names as well, only the relaxed interpretation
       accepts the pair if member names are ignored, by comparing erased
       identifiers. These must also be derived from the sorted copies. */
    struct ddsi_type *renamed = ddsi_type_lookup (gv, minimal ? ddsi_typeinfo_minimal_typeid (type_info_renamed) : ddsi_typeinfo_complete_typeid (type_info_renamed));
    CU_ASSERT_NEQ_FATAL (renamed, NULL);
    struct ddsi_type * const received[] = { unsorted_enum[NESTED_S], unsorted_bitmask[NESTED_S] };
    for (size_t r = 0; r < sizeof (received) / sizeof (received[0]); r++)
    {
      CU_ASSERT (ddsi_xt_is_assignable_from (gv, &renamed->xt, &received[r]->xt, &tce_names, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
      CU_ASSERT (ddsi_xt_is_assignable_from (gv, &received[r]->xt, &renamed->xt, &tce_names, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
      CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &renamed->xt, &received[r]->xt, &tce_names, DDSI_STRONG_ASSIGNABILITY_STRICT, &reason, 0));
      CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &renamed->xt, &received[r]->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
    }
    CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &renamed->xt, &other_default[NESTED_S]->xt, &tce_names, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));

    /* Assignability does not change the identifiers derived from the
       received types */
    check_served_typeobject (unsorted_enum[NESTED_S], NULL);
    check_served_typeobject (unsorted_bitmask[NESTED_S], NULL);

    unref_nested_types (other_default);
    unref_nested_types (unsorted_bitmask);
    unref_nested_types (unsorted_enum);
  }
  dds_free_typeinfo (type_info_renamed);
  dds_free_typeinfo (type_info);
  /* S owns the other types */
  dds_dynamic_type_unref (&ds_renamed);
  dds_dynamic_type_unref (&ds);
}

struct unsorted_log_count {
  ddsrt_atomic_uint32_t warnings;
  ddsrt_atomic_uint32_t sorted_traces;
};

static void unsorted_logsink (void *varg, const dds_log_data_t *msg)
{
  struct unsorted_log_count *arg = varg;
  if ((msg->priority & DDS_LC_WARNING) && strstr (msg->message, "7.3.4.5"))
    ddsrt_atomic_inc32 (&arg->warnings);
  else if (strstr (msg->message, "7.3.4.5") && strstr (msg->message, "sorted") && strstr (msg->message, "UnsortedTrace"))
    ddsrt_atomic_inc32 (&arg->sorted_traces);
}

CU_Test (ddsc_typewrap, unsorted_typeobject_trace, .init = typewrap_allow_unsorted_trace_init, .fini = typewrap_fini)
{
  /* With AllowUnsortedLiterals, the order is not a warning, but sorting is
     traced, once for each type */
  struct unsorted_log_count count;
  ddsrt_atomic_st32 (&count.warnings, 0);
  ddsrt_atomic_st32 (&count.sorted_traces, 0);
  dds_set_log_sink (unsorted_logsink, &count);
  dds_set_trace_sink (unsorted_logsink, &count);
  const struct enum_literal literals[] = {
    { "UnsortedTraceA", 1 },
    { "UnsortedTraceB", 0 }
  };
  const struct bitflag flags[] = {
    { "UnsortedTraceA", 2 },
    { "UnsortedTraceB", 0 }
  };
  struct test_typeobject enum_t, bitmask_t;
  init_enum_typeobject (&enum_t, "UnsortedTraceEnum", 4, literals, 2);
  init_bitmask_typeobject (&bitmask_t, "UnsortedTraceBitmask", 8, flags, 2);
  struct ddsi_type *types[4];
  for (int n = 0; n < 2; n++)
  {
    CU_ASSERT_EQ (add_typeobject (&enum_t.typeobj, &types[2 * n]), DDS_RETCODE_OK);
    CU_ASSERT_EQ (add_typeobject (&bitmask_t.typeobj, &types[2 * n + 1]), DDS_RETCODE_OK);
  }
  for (int n = 0; n < 4; n++)
    unref_type (types[n]);
  dds_set_log_sink (NULL, NULL);
  dds_set_trace_sink (NULL, NULL);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&count.warnings), 0);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&count.sorted_traces), 2);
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
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &bitmask[0].xt, &bitmask[1].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
  CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &bitmask[0].xt, &bitmask[2].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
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

  /* The labels of a uint32 discriminator are the bit pattern of the value,
     so INT32_MIN is 2^31 and -1 is UINT32_MAX. Narrower unsigned types and
     uint64 take only non-negative labels. */
  static const struct {
    const char *name;
    uint8_t disc;
    int32_t label;
    dds_return_t ret;
  } unsigned_labels[] = {
    { "Uint32LabelHighBit", DDS_XTypes_TK_UINT32, INT32_MIN, DDS_RETCODE_OK },
    { "Uint32LabelMax", DDS_XTypes_TK_UINT32, -1, DDS_RETCODE_OK },
    { "Uint64LabelNegative", DDS_XTypes_TK_UINT64, -1, DDS_RETCODE_BAD_PARAMETER },
    { "Uint64LabelInt32Max", DDS_XTypes_TK_UINT64, INT32_MAX, DDS_RETCODE_OK },
    { "Uint16LabelNegative", DDS_XTypes_TK_UINT16, -1, DDS_RETCODE_BAD_PARAMETER },
    { "Uint16LabelMax", DDS_XTypes_TK_UINT16, UINT16_MAX, DDS_RETCODE_OK },
    { "Char8LabelNegative", DDS_XTypes_TK_CHAR8, -23, DDS_RETCODE_BAD_PARAMETER },
    { "Char8LabelHigh", DDS_XTypes_TK_CHAR8, 233, DDS_RETCODE_OK },
    { "Int64LabelNegative", DDS_XTypes_TK_INT64, INT32_MIN, DDS_RETCODE_OK }
  };
  for (size_t i = 0; i < sizeof (unsigned_labels) / sizeof (unsigned_labels[0]); i++)
  {
    const struct union_member members[] = {
      { "unsigned_label_a", 1, 1 },
      { "unsigned_label_b", 2, unsigned_labels[i].label }
    };
    check_final_union_typeobject (unsigned_labels[i].name, unsigned_labels[i].disc, members, 2, unsigned_labels[i].ret);
  }
  const struct union_member uint32_duplicate[] = {
    { "uint32_duplicate_a", 1, INT32_MIN },
    { "uint32_duplicate_b", 2, 1 },
    { "uint32_duplicate_c", 3, INT32_MIN }
  };
  check_final_union_typeobject ("Uint32LabelDuplicate", DDS_XTypes_TK_UINT32, uint32_duplicate,
      sizeof (uint32_duplicate) / sizeof (uint32_duplicate[0]), DDS_RETCODE_BAD_PARAMETER);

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
    struct xt_struct_member base_member = { .id = tests[i].id, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type, .detail.name = "a" };
    struct xt_struct_member derived_member = { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type, .detail.name = "b" };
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
    { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type, .detail.name = "v" },
    { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &kids, .detail.name = "kids" }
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
    { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type, .label_seq = { ._maximum = 1, ._length = 1, ._buffer = &labels[0] }, .detail.name = "l" },
    { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &s, .label_seq = { ._maximum = 1, ._length = 1, ._buffer = &labels[1] }, .detail.name = "s" }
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
    { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &plain_map, .detail.name = "m" },
    { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &by_value, .detail.name = "v" }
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
    members[i][0] = (struct xt_struct_member) { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &kids[i], .detail.name = "kids" };
    members[i][1] = (struct xt_struct_member) { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type, .detail.name = "v" };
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
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &node[0].xt, &node[1].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
  members[1][1].type = &bool_type;
  CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &node[0].xt, &node[1].xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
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
  {
    members[i] = (struct xt_struct_member) { .id = i, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type };
    (void) snprintf (members[i].detail.name, sizeof (members[i].detail.name), "m%"PRIu32, i);
  }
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

/* The members of a keyless base are in the key of a derived struct only
   if the derived struct declares no key of its own, as for the struct with
   the members of the base inlined, so only then may none of them be
   optional */
CU_Test (ddsc_typewrap, validate_optional_in_keyless_base, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type int32_type = { .refc = 1, .xt = { ._d = DDS_XTypes_TK_INT32 } };
  enum { A, B, M, N, K, D, NMEMBERS };
  struct xt_struct_member members[NMEMBERS];
  for (uint32_t i = 0; i < NMEMBERS; i++)
  {
    members[i] = (struct xt_struct_member) { .id = i, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type };
    (void) snprintf (members[i].detail.name, sizeof (members[i].detail.name), "m%"PRIu32, i);
  }
  /* base {a; b}, middle : base {m; n}, derived : middle {k; d},
     outer {@key derived o} */
  struct ddsi_type base, middle, derived, outer;
  struct xt_struct_member outer_member = { .id = 0, .flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_KEY, .type = &derived, .detail.name = "o" };
  init_assignability_struct (&base, 1, DDS_XTypes_IS_FINAL, 2, &members[A]);
  init_assignability_struct (&middle, 2, DDS_XTypes_IS_FINAL, 2, &members[M]);
  init_assignability_struct (&derived, 3, DDS_XTypes_IS_FINAL, 2, &members[K]);
  init_assignability_struct (&outer, 4, DDS_XTypes_IS_FINAL, 1, &outer_member);
  middle.xt._u.structure.base_type = &base;
  derived.xt._u.structure.base_type = &middle;

  static const struct {
    int optional, key;
    bool ok;
  } tests[] = {
    /* a key in the derived struct leaves base and middle out */
    { A, K, true }, { B, K, true }, { M, K, true }, { N, K, true },
    { D, K, true },
    /* a key in the middle leaves the base out */
    { A, M, true }, { N, M, true }, { K, M, true },
    /* without a key the whole chain is in the key */
    { A, -1, false }, { N, -1, false }, { D, -1, false },
    /* a key in the base puts only that member in the key */
    { B, A, true }, { N, A, true }, { D, A, true }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("test %zu: optional m%d, key m%d\n", i, tests[i].optional, tests[i].key);
    for (uint32_t n = 0; n < NMEMBERS; n++)
    {
      members[n].flags = DDS_XTypes_TRY_CONSTRUCT1;
      if ((int) n == tests[i].optional)
        members[n].flags |= DDS_XTypes_IS_OPTIONAL;
      if ((int) n == tests[i].key)
        members[n].flags |= DDS_XTypes_IS_KEY;
    }
    CU_ASSERT_EQ (ddsi_xt_validate (gv, &outer), tests[i].ok ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
    /* as a topic type, the optional member is outside the key */
    CU_ASSERT_EQ (ddsi_xt_validate (gv, &derived), DDS_RETCODE_OK);
  }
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

struct unref_type_arg {
  struct ddsi_domaingv *gv;
  struct ddsi_type *type;
};

static uint32_t unref_type_thread (void *varg)
{
  struct unref_type_arg *arg = varg;
  ddsi_type_unref (arg->gv, arg->type);
  return 0;
}

/* A chain of nested types from a peer that is too long is still in the
   type library until the peer goes away. Freeing such a chain does not
   recurse through it, and so works on a small stack.

   When the innermost type arrives first, a type that nests too deep is
   refused on arrival and does not refer to the type it contains, but when
   the outermost type arrives first, the whole chain is there when it is
   refused. Then each arrival increases the nesting depth of the partially
   resolved types that contain it, at most the nesting depth limit of them,
   and they are validated again using the depths recorded for the types they
   contain. */
CU_TheoryDataPoints (ddsc_typewrap, free_deep_chain) = {
  CU_DataPoints (bool, false, false, true, true),
  CU_DataPoints (bool, false, true, false, true)
};
CU_Theory ((bool inherit, bool outer_first), ddsc_typewrap, free_deep_chain, .init = typewrap_init, .fini = typewrap_fini, .timeout = 30)
{
  enum { NTYPES = 1000 };
  const ddsi_typeid_t int32_id = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  struct DDS_XTypes_TypeObject *objects = ddsrt_malloc (NTYPES * sizeof (*objects));
  struct DDS_XTypes_CompleteStructMember *members = ddsrt_malloc (NTYPES * sizeof (*members));
  ddsi_typeid_t *ids = ddsrt_malloc (NTYPES * sizeof (*ids));
  for (uint32_t n = 0; n < NTYPES; n++)
  {
    const ddsi_typeid_t *member_type = (n == 0 || inherit) ? &int32_id : &ids[n - 1];
    init_struct_typeobject (&objects[n], &members[n], "Deep", DDS_XTypes_IS_FINAL, n, member_type, (n > 0 && inherit) ? &ids[n - 1] : NULL);
    CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[n], &ids[n]), DDS_RETCODE_OK);
  }

  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type **types = ddsrt_malloc (NTYPES * sizeof (*types));
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (uint32_t i = 0; i < NTYPES; i++)
  {
    const uint32_t n = outer_first ? NTYPES - 1 - i : i;
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[n], &ids[n]), DDS_RETCODE_OK);
    /* S<n> nests n + 1 deep, one that nests too deep is refused on arrival
       after the types it contains, else when enough of those have arrived */
    const bool refused_on_arrival = !outer_first && n + 1 > DDS_MAX_TYPE_NESTING_DEPTH;
    CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (gv, types[n], &objects[n]), refused_on_arrival ? DDS_RETCODE_BAD_PARAMETER : DDS_RETCODE_OK);
    if (!outer_first && n > 0)
      ddsi_type_unref_locked (gv, types[n - 1]);
  }
  for (uint32_t n = 0; n < NTYPES; n++)
  {
    if (!outer_first && n < NTYPES - 1)
      continue;
    const bool valid = n + 1 <= DDS_MAX_TYPE_NESTING_DEPTH;
    CU_ASSERT_EQ_FATAL (types[n]->state, valid ? DDSI_TYPE_RESOLVED : DDSI_TYPE_INVALID);
    /* only a type refused on arrival does not refer to the one it contains */
    if (n > 0 && (outer_first || valid))
      CU_ASSERT_EQ_FATAL (inherit ? types[n]->xt._u.structure.base_type : types[n]->xt._u.structure.members.seq[0].type, types[n - 1]);
  }
  if (outer_first)
  {
    for (uint32_t n = 0; n < NTYPES - 1; n++)
      ddsi_type_unref_locked (gv, types[n]);
  }
  ddsrt_mutex_unlock (&gv->typelib_lock);
  for (uint32_t n = 0; n < NTYPES; n++)
    ddsi_typeid_fini (&ids[n]);

  struct unref_type_arg arg = { .gv = gv, .type = types[NTYPES - 1] };
  ddsrt_threadattr_t tattr;
  ddsrt_threadattr_init (&tattr);
  tattr.stackSize = 256 * 1024;
  ddsrt_thread_t tid;
  CU_ASSERT_EQ_FATAL (ddsrt_thread_create (&tid, "unref", &tattr, unref_type_thread, &arg), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsrt_thread_join (tid, NULL), DDS_RETCODE_OK);
  ddsrt_free (types);
  ddsrt_free (ids);
  ddsrt_free (members);
  ddsrt_free (objects);
}

/* Struct Inner, derived from Base, possibly through an alias, has an
   optional member. Neither has a key member, so in a key all of Inner is,
   and Inner is not valid in a key, but that is known only once the base is
   known. Struct Outer has Inner in its key, directly or as the case of a
   union, and is invalid whatever the order in which they arrive. Inner also
   has a sequence of Base, through which it can be resolved before it is
   noticed that what it sees of its base changed, and Outer also contains
   Base, through which it can be resolved directly after Inner. */
enum key_view_type { KV_BASE, KV_ALIAS, KV_INNER, KV_UNION, KV_OUTER, KV_NTYPES };

static void init_key_view_types (struct DDS_XTypes_TypeObject *objects, struct DDS_XTypes_CompleteStructMember *members,
    struct DDS_XTypes_CompleteUnionMember *case_member, int32_t *label, struct DDS_XTypes_TypeIdentifier *seq_element, ddsi_typeid_t *ids, uint32_t round, bool alias, bool via_union)
{
  const ddsi_typeid_t int32_id = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  char name[32];
  (void) snprintf (name, sizeof (name), "Base%"PRIu32, round);
  init_struct_typeobject (&objects[KV_BASE], &members[KV_BASE], name, DDS_XTypes_IS_FINAL, 1, &int32_id, NULL);
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[KV_BASE], &ids[KV_BASE]), DDS_RETCODE_OK);
  if (alias)
  {
    struct DDS_XTypes_CompleteAliasType *a = &objects[KV_ALIAS]._u.complete._u.alias_type;
    objects[KV_ALIAS] = (struct DDS_XTypes_TypeObject) { ._d = DDS_XTypes_EK_COMPLETE, ._u.complete._d = DDS_XTypes_TK_ALIAS };
    a->body.common.related_type = ids[KV_BASE].x;
    (void) snprintf (a->header.detail.type_name, sizeof (a->header.detail.type_name), "BaseAlias%"PRIu32, round);
    CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[KV_ALIAS], &ids[KV_ALIAS]), DDS_RETCODE_OK);
  }
  (void) snprintf (name, sizeof (name), "Inner%"PRIu32, round);
  init_struct_typeobject (&objects[KV_INNER], &members[KV_INNER], name, DDS_XTypes_IS_FINAL, 2, &int32_id, &ids[alias ? KV_ALIAS : KV_BASE]);
  members[KV_INNER].common.member_flags |= DDS_XTypes_IS_OPTIONAL;
  *seq_element = ids[KV_BASE].x;
  members[KV_NTYPES] = (struct DDS_XTypes_CompleteStructMember) {
    .common = { .member_id = 3, .member_flags = DDS_XTypes_TRY_CONSTRUCT1, .member_type_id = {
      ._d = DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL,
      ._u.seq_sdefn = { .header = { .equiv_kind = DDS_XTypes_EK_COMPLETE, .element_flags = DDS_XTypes_TRY_CONSTRUCT1 }, .bound = 0, .element_identifier = seq_element } } }
  };
  ddsrt_strlcpy (members[KV_NTYPES].detail.name, "s", sizeof (members[KV_NTYPES].detail.name));
  struct DDS_XTypes_CompleteStructMember *inner_members = &members[KV_NTYPES + 1];
  inner_members[0] = members[KV_INNER];
  inner_members[1] = members[KV_NTYPES];
  objects[KV_INNER]._u.complete._u.struct_type.member_seq = (DDS_XTypes_CompleteStructMemberSeq) { ._maximum = 2, ._length = 2, ._buffer = inner_members };
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[KV_INNER], &ids[KV_INNER]), DDS_RETCODE_OK);
  if (via_union)
  {
    *label = 1;
    *case_member = (struct DDS_XTypes_CompleteUnionMember) {
      .common = { .member_id = 1, .member_flags = DDS_XTypes_TRY_CONSTRUCT1, .type_id = ids[KV_INNER].x,
        .label_seq = { ._maximum = 1, ._length = 1, ._buffer = label } }
    };
    ddsrt_strlcpy (case_member->detail.name, "c", sizeof (case_member->detail.name));
    objects[KV_UNION] = (struct DDS_XTypes_TypeObject) {
      ._d = DDS_XTypes_EK_COMPLETE,
      ._u.complete = {
        ._d = DDS_XTypes_TK_UNION,
        ._u.union_type = {
          .union_flags = DDS_XTypes_IS_FINAL,
          .discriminator.common = { .member_flags = DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_IS_MUST_UNDERSTAND, .type_id = int32_id.x },
          .member_seq = { ._maximum = 1, ._length = 1, ._buffer = case_member }
        }
      }
    };
    (void) snprintf (objects[KV_UNION]._u.complete._u.union_type.header.detail.type_name,
        sizeof (objects[KV_UNION]._u.complete._u.union_type.header.detail.type_name), "Union%"PRIu32, round);
    CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[KV_UNION], &ids[KV_UNION]), DDS_RETCODE_OK);
  }
  (void) snprintf (name, sizeof (name), "Outer%"PRIu32, round);
  init_struct_typeobject (&objects[KV_OUTER], &members[KV_OUTER], name, DDS_XTypes_IS_FINAL, 1, &ids[via_union ? KV_UNION : KV_INNER], NULL);
  members[KV_OUTER].common.member_flags |= DDS_XTypes_IS_KEY;
  struct DDS_XTypes_CompleteStructMember *outer_members = &members[KV_NTYPES + 3];
  outer_members[0] = members[KV_OUTER];
  outer_members[1] = (struct DDS_XTypes_CompleteStructMember) {
    .common = { .member_id = 2, .member_flags = DDS_XTypes_TRY_CONSTRUCT1, .member_type_id = ids[KV_BASE].x }
  };
  ddsrt_strlcpy (outer_members[1].detail.name, "b", sizeof (outer_members[1].detail.name));
  objects[KV_OUTER]._u.complete._u.struct_type.member_seq = (DDS_XTypes_CompleteStructMemberSeq) { ._maximum = 2, ._length = 2, ._buffer = outer_members };
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[KV_OUTER], &ids[KV_OUTER]), DDS_RETCODE_OK);
}

CU_TheoryDataPoints (ddsc_typewrap, key_through_late_base) = {
  CU_DataPoints (bool, false, true, false, true),
  CU_DataPoints (bool, false, false, true, true)
};
CU_Theory ((bool alias, bool via_union), ddsc_typewrap, key_through_late_base, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  uint32_t present[KV_NTYPES], npresent = 0;
  for (uint32_t t = 0; t < KV_NTYPES; t++)
    if ((t != KV_ALIAS || alias) && (t != KV_UNION || via_union))
      present[npresent++] = t;
  /* Every order in which they can arrive, through the permutations of the
     indices into PRESENT in lexicographical order */
  uint32_t perm[KV_NTYPES];
  for (uint32_t i = 0; i < npresent; i++)
    perm[i] = i;
  uint32_t round = 0;
  bool more = true;
  while (more)
  {
    struct DDS_XTypes_TypeObject objects[KV_NTYPES];
    struct DDS_XTypes_CompleteStructMember members[KV_NTYPES + 5];
    struct DDS_XTypes_CompleteUnionMember case_member;
    int32_t label;
    struct DDS_XTypes_TypeIdentifier seq_element;
    ddsi_typeid_t ids[KV_NTYPES];
    init_key_view_types (objects, members, &case_member, &label, &seq_element, ids, round, alias, via_union);
    struct ddsi_type *types[KV_NTYPES];
    ddsrt_mutex_lock (&gv->typelib_lock);
    for (uint32_t i = 0; i < npresent; i++)
      CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[present[i]], &ids[present[i]]), DDS_RETCODE_OK);
    for (uint32_t i = 0; i < npresent; i++)
    {
      const uint32_t t = present[perm[i]];
      if (types[t]->state != DDSI_TYPE_INVALID)
        (void) ddsi_type_add_typeobj (gv, types[t], &objects[t]);
    }
    for (uint32_t i = 0; i < npresent; i++)
    {
      const uint32_t t = present[i];
      CU_ASSERT_EQ (types[t]->state, (t == KV_OUTER) ? DDSI_TYPE_INVALID : DDSI_TYPE_RESOLVED);
    }
    ddsrt_mutex_unlock (&gv->typelib_lock);
    for (uint32_t i = 0; i < npresent; i++)
    {
      ddsi_type_unref (gv, types[present[i]]);
      ddsi_typeid_fini (&ids[present[i]]);
    }
    round++;

    /* next permutation */
    uint32_t k = npresent - 1;
    while (k > 0 && perm[k - 1] > perm[k])
      k--;
    if (k == 0)
      more = false;
    else
    {
      uint32_t l = npresent - 1;
      while (perm[l] < perm[k - 1])
        l--;
      uint32_t tmp = perm[k - 1]; perm[k - 1] = perm[l]; perm[l] = tmp;
      for (uint32_t a = k, b = npresent - 1; a < b; a++, b--)
      {
        tmp = perm[a]; perm[a] = perm[b]; perm[b] = tmp;
      }
    }
  }
  uint32_t expected = 1;
  for (uint32_t i = 2; i <= npresent; i++)
    expected *= i;
  CU_ASSERT_EQ (round, expected);
}

/* Many types that wait for the types they contain each change only a little
   when one of those arrives, and handling an arrival takes time independent
   of the number of types waiting. A struct with many members that arrives
   before them took time quadratic in that number, and so did many types
   with a key member of the same type that turns out to be invalid in a key.
   The timeout is generous for a sanitizer build, but such a build took
   minutes before. */
CU_TheoryDataPoints (ddsc_typewrap, many_waiting) = {
  CU_DataPoints (bool, false, true, false),
  CU_DataPoints (bool, false, false, true)
};
CU_Theory ((bool key, bool many_containing), ddsc_typewrap, many_waiting, .init = typewrap_init, .fini = typewrap_fini, .timeout = 30)
{
  enum { N = 10000 };
  const ddsi_typeid_t int32_id = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  /* the contained types: N structs, or just one, with an optional member
     if they are in a key, so that they are not valid there */
  const uint32_t ncontained = many_containing ? 1 : N, ncontaining = many_containing ? N : 1;
  struct DDS_XTypes_TypeObject *objects = ddsrt_malloc ((ncontained + ncontaining) * sizeof (*objects));
  struct DDS_XTypes_CompleteStructMember *members = ddsrt_malloc ((ncontained + ncontaining + N) * sizeof (*members));
  ddsi_typeid_t *ids = ddsrt_malloc ((ncontained + ncontaining) * sizeof (*ids));
  for (uint32_t n = 0; n < ncontained; n++)
  {
    char name[32];
    (void) snprintf (name, sizeof (name), "Contained%"PRIu32, n);
    init_struct_typeobject (&objects[n], &members[n], name, DDS_XTypes_IS_FINAL, 1, &int32_id, NULL);
    if (key)
      members[n].common.member_flags |= DDS_XTypes_IS_OPTIONAL;
    CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[n], &ids[n]), DDS_RETCODE_OK);
  }
  for (uint32_t n = 0; n < ncontaining; n++)
  {
    const uint32_t k = ncontained + n;
    char name[32];
    (void) snprintf (name, sizeof (name), "Containing%"PRIu32, n);
    init_struct_typeobject (&objects[k], &members[k], name, DDS_XTypes_IS_FINAL, 0, &ids[0], NULL);
    if (!many_containing)
    {
      /* one struct containing all of them */
      struct DDS_XTypes_CompleteStructMember *ms = &members[ncontained + ncontaining];
      for (uint32_t m = 0; m < N; m++)
      {
        ms[m] = members[k];
        ms[m].common.member_id = m;
        ms[m].common.member_type_id = ids[m].x;
        (void) snprintf (ms[m].detail.name, sizeof (ms[m].detail.name), "m%"PRIu32, m);
      }
      objects[k]._u.complete._u.struct_type.member_seq = (DDS_XTypes_CompleteStructMemberSeq) { ._maximum = N, ._length = N, ._buffer = ms };
    }
    struct DDS_XTypes_CompleteStructMemberSeq *seq = &objects[k]._u.complete._u.struct_type.member_seq;
    for (uint32_t m = 0; m < seq->_length; m++)
      if (key)
        seq->_buffer[m].common.member_flags |= DDS_XTypes_IS_KEY;
    CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[k], &ids[k]), DDS_RETCODE_OK);
  }

  const uint32_t ntypes = ncontained + ncontaining;
  struct ddsi_type **types = ddsrt_malloc (ntypes * sizeof (*types));
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (uint32_t n = 0; n < ntypes; n++)
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[n], &ids[n]), DDS_RETCODE_OK);
  /* containing types first */
  const dds_time_t t0 = dds_time ();
  for (uint32_t n = ntypes; n > 0; n--)
    CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (gv, types[n - 1], &objects[n - 1]), DDS_RETCODE_OK);
  const dds_time_t t1 = dds_time ();
  for (uint32_t n = 0; n < ntypes; n++)
    CU_ASSERT_EQ (types[n]->state, (key && n >= ncontained) ? DDSI_TYPE_INVALID : DDSI_TYPE_RESOLVED);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  tprintf ("%"PRIu32" types in %.3f s\n", ntypes, (double) (t1 - t0) / 1e9);
  for (uint32_t n = 0; n < ntypes; n++)
  {
    ddsi_type_unref (gv, types[n]);
    ddsi_typeid_fini (&ids[n]);
  }
  ddsrt_free (types);
  ddsrt_free (ids);
  ddsrt_free (members);
  ddsrt_free (objects);
}

/* Struct C derives from B, which derives from A, and C has a member with
   the id or the name of a member of A or B, which makes it invalid, whatever
   the order in which they arrive. A and B are valid. */
CU_TheoryDataPoints (ddsc_typewrap, derived_member_clash) = {
  CU_DataPoints (bool, false, false, true, true, false, false, true, true),
  CU_DataPoints (bool, false, true, false, true, false, true, false, true),
  CU_DataPoints (bool, false, false, false, false, true, true, true, true)
};
CU_Theory ((bool same_name, bool in_root, bool derived_first), ddsc_typewrap, derived_member_clash, .init = typewrap_init, .fini = typewrap_fini)
{
  enum { A, B, C, NTYPES };
  const ddsi_typeid_t int32_id = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct DDS_XTypes_TypeObject objects[NTYPES];
  struct DDS_XTypes_CompleteStructMember members[NTYPES];
  ddsi_typeid_t ids[NTYPES];
  for (uint32_t t = 0; t < NTYPES; t++)
  {
    char name[32];
    (void) snprintf (name, sizeof (name), "Clash%c%d%d", 'A' + t, same_name, in_root);
    init_struct_typeobject (&objects[t], &members[t], name, DDS_XTypes_IS_FINAL, t + 1, &int32_id, t > 0 ? &ids[t - 1] : NULL);
    if (t == C)
    {
      const uint32_t other = in_root ? A : B;
      if (same_name)
        ddsrt_strlcpy (members[t].detail.name, members[other].detail.name, sizeof (members[t].detail.name));
      else
        members[t].common.member_id = members[other].common.member_id;
    }
    CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[t], &ids[t]), DDS_RETCODE_OK);
  }
  struct ddsi_type *types[NTYPES];
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (uint32_t t = 0; t < NTYPES; t++)
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[t], &ids[t]), DDS_RETCODE_OK);
  for (uint32_t i = 0; i < NTYPES; i++)
  {
    const uint32_t t = derived_first ? NTYPES - 1 - i : i;
    if (types[t]->state != DDSI_TYPE_INVALID)
      (void) ddsi_type_add_typeobj (gv, types[t], &objects[t]);
  }
  CU_ASSERT_EQ (types[A]->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (types[B]->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (types[C]->state, DDSI_TYPE_INVALID);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  for (uint32_t t = 0; t < NTYPES; t++)
  {
    ddsi_type_unref (gv, types[t]);
    ddsi_typeid_fini (&ids[t]);
  }
}

/* Many structs derived from a struct with many members, or from the end of
   a long chain of structs with a hundred members each, arriving after it or
   before. Checking that the member ids and names of each are distinct from
   those of its base types took time linear in the number of members of the
   base types, and so handling all of them time quadratic in the size of what
   arrived. When the derived types arrive first, each arrival of a base type
   still checks all of them again, but only against the new one. The timeout
   is generous for a sanitizer build, but such a build took minutes
   before. */
CU_TheoryDataPoints (ddsc_typewrap, many_derived) = {
  CU_DataPoints (bool, false, true, false, true),
  CU_DataPoints (bool, false, false, true, true)
};
CU_Theory ((bool chain, bool derived_first), ddsc_typewrap, many_derived, .init = typewrap_init, .fini = typewrap_fini, .timeout = 30)
{
  enum { N = 10000, CHAIN = 90 };
  const ddsi_typeid_t int32_id = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  /* the base types: one with N members, or a chain of them with N / CHAIN
     members each */
  const uint32_t nbase = chain ? CHAIN : 1, nbase_members = N / nbase, nderived = chain ? N / 5 : N, ntypes = nbase + nderived;
  struct DDS_XTypes_TypeObject *objects = ddsrt_malloc (ntypes * sizeof (*objects));
  struct DDS_XTypes_CompleteStructMember *members = ddsrt_malloc ((ntypes + nbase * nbase_members) * sizeof (*members));
  ddsi_typeid_t *ids = ddsrt_malloc (ntypes * sizeof (*ids));
  for (uint32_t b = 0; b < nbase; b++)
  {
    char name[32];
    (void) snprintf (name, sizeof (name), "Base%"PRIu32, b);
    init_struct_typeobject (&objects[b], &members[b], name, DDS_XTypes_IS_FINAL, 0, &int32_id, b > 0 ? &ids[b - 1] : NULL);
    struct DDS_XTypes_CompleteStructMember *ms = &members[ntypes + b * nbase_members];
    for (uint32_t m = 0; m < nbase_members; m++)
    {
      ms[m] = members[b];
      ms[m].common.member_id = b * nbase_members + m;
      (void) snprintf (ms[m].detail.name, sizeof (ms[m].detail.name), "m%"PRIu32, ms[m].common.member_id);
    }
    objects[b]._u.complete._u.struct_type.member_seq = (DDS_XTypes_CompleteStructMemberSeq) { ._maximum = nbase_members, ._length = nbase_members, ._buffer = ms };
    CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[b], &ids[b]), DDS_RETCODE_OK);
  }
  for (uint32_t n = 0; n < nderived; n++)
  {
    char name[32];
    (void) snprintf (name, sizeof (name), "Derived%"PRIu32, n);
    init_struct_typeobject (&objects[nbase + n], &members[nbase + n], name, DDS_XTypes_IS_FINAL, nbase * nbase_members, &int32_id, &ids[nbase - 1]);
    CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[nbase + n], &ids[nbase + n]), DDS_RETCODE_OK);
  }

  struct ddsi_type **types = ddsrt_malloc (ntypes * sizeof (*types));
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (uint32_t n = 0; n < ntypes; n++)
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[n], &ids[n]), DDS_RETCODE_OK);
  const dds_time_t t0 = dds_time ();
  for (uint32_t n = 0; n < ntypes; n++)
  {
    const uint32_t k = derived_first ? ntypes - 1 - n : n;
    CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (gv, types[k], &objects[k]), DDS_RETCODE_OK);
  }
  const dds_time_t t1 = dds_time ();
  for (uint32_t n = 0; n < ntypes; n++)
    CU_ASSERT_EQ (types[n]->state, DDSI_TYPE_RESOLVED);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  tprintf ("%"PRIu32" types in %.3f s\n", ntypes, (double) (t1 - t0) / 1e9);
  for (uint32_t n = 0; n < ntypes; n++)
  {
    ddsi_type_unref (gv, types[n]);
    ddsi_typeid_fini (&ids[n]);
  }
  ddsrt_free (types);
  ddsrt_free (ids);
  ddsrt_free (members);
  ddsrt_free (objects);
}

/* Struct D has many members and is in the key of many types that are not
   valid because their key also contains Bad, which has an optional member.
   Handling each of those took time linear in the size of D, because that D
   is valid in a key was recorded only when the whole validation succeeded.
   If D contains Bad as well, it is not valid in a key, and neither is Good,
   which only has D in its key. The timeout is generous for a sanitizer
   build, but such a build took minutes before. */
CU_TheoryDataPoints (ddsc_typewrap, valid_key_in_invalid_types) = {
  CU_DataPoints (bool, true, false)
};
CU_Theory ((bool d_valid), ddsc_typewrap, valid_key_in_invalid_types, .init = typewrap_init, .fini = typewrap_fini, .timeout = 30)
{
  enum { N = 10000, BAD = 0, D = 1, GOOD = 2, P0 = 3, NTYPES = P0 + N };
  const ddsi_typeid_t int32_id = { .x = { ._d = DDS_XTypes_TK_INT32 } };
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct DDS_XTypes_TypeObject *objects = ddsrt_malloc (NTYPES * sizeof (*objects));
  struct DDS_XTypes_CompleteStructMember *members = ddsrt_malloc ((NTYPES + N + 2 * N) * sizeof (*members));
  ddsi_typeid_t *ids = ddsrt_malloc (NTYPES * sizeof (*ids));

  init_struct_typeobject (&objects[BAD], &members[BAD], "Bad", DDS_XTypes_IS_FINAL, 1, &int32_id, NULL);
  members[BAD].common.member_flags |= DDS_XTypes_IS_OPTIONAL;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[BAD], &ids[BAD]), DDS_RETCODE_OK);

  init_struct_typeobject (&objects[D], &members[D], "D", DDS_XTypes_IS_FINAL, 0, &int32_id, NULL);
  struct DDS_XTypes_CompleteStructMember *dms = &members[NTYPES];
  for (uint32_t m = 0; m < N; m++)
  {
    dms[m] = members[D];
    dms[m].common.member_id = m;
    if (!d_valid && m == N - 1)
      dms[m].common.member_type_id = ids[BAD].x;
    (void) snprintf (dms[m].detail.name, sizeof (dms[m].detail.name), "m%"PRIu32, m);
  }
  objects[D]._u.complete._u.struct_type.member_seq = (DDS_XTypes_CompleteStructMemberSeq) { ._maximum = N, ._length = N, ._buffer = dms };
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[D], &ids[D]), DDS_RETCODE_OK);

  init_struct_typeobject (&objects[GOOD], &members[GOOD], "Good", DDS_XTypes_IS_FINAL, 0, &ids[D], NULL);
  members[GOOD].common.member_flags |= DDS_XTypes_IS_KEY;
  CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[GOOD], &ids[GOOD]), DDS_RETCODE_OK);

  struct DDS_XTypes_CompleteStructMember *pms = &members[NTYPES + N];
  for (uint32_t n = 0; n < N; n++)
  {
    char name[32];
    (void) snprintf (name, sizeof (name), "P%"PRIu32, n);
    init_struct_typeobject (&objects[P0 + n], &members[P0 + n], name, DDS_XTypes_IS_FINAL, 0, &ids[D], NULL);
    struct DDS_XTypes_CompleteStructMember *ms = &pms[2 * n];
    ms[0] = members[P0 + n];
    ms[0].common.member_flags |= DDS_XTypes_IS_KEY;
    ms[1] = ms[0];
    ms[1].common.member_id = 1;
    ms[1].common.member_type_id = ids[BAD].x;
    ddsrt_strlcpy (ms[1].detail.name, "b", sizeof (ms[1].detail.name));
    objects[P0 + n]._u.complete._u.struct_type.member_seq = (DDS_XTypes_CompleteStructMemberSeq) { ._maximum = 2, ._length = 2, ._buffer = ms };
    CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[P0 + n], &ids[P0 + n]), DDS_RETCODE_OK);
  }

  struct ddsi_type **types = ddsrt_malloc (NTYPES * sizeof (*types));
  ddsrt_mutex_lock (&gv->typelib_lock);
  for (uint32_t n = 0; n < NTYPES; n++)
    CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[n], &ids[n]), DDS_RETCODE_OK);
  /* the contained types first, Good last */
  const dds_time_t t0 = dds_time ();
  CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (gv, types[BAD], &objects[BAD]), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_add_typeobj (gv, types[D], &objects[D]), DDS_RETCODE_OK);
  for (uint32_t n = 0; n < N; n++)
    CU_ASSERT_NEQ_FATAL (ddsi_type_add_typeobj (gv, types[P0 + n], &objects[P0 + n]), DDS_RETCODE_OK);
  const dds_return_t ret_good = ddsi_type_add_typeobj (gv, types[GOOD], &objects[GOOD]);
  const dds_time_t t1 = dds_time ();
  CU_ASSERT_EQ (ret_good, d_valid ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (types[BAD]->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (types[D]->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (types[GOOD]->state, d_valid ? DDSI_TYPE_RESOLVED : DDSI_TYPE_INVALID);
  for (uint32_t n = 0; n < N; n++)
    CU_ASSERT_EQ (types[P0 + n]->state, DDSI_TYPE_INVALID);
  ddsrt_mutex_unlock (&gv->typelib_lock);
  tprintf ("%d types in %.3f s\n", (int) NTYPES, (double) (t1 - t0) / 1e9);
  for (uint32_t n = 0; n < NTYPES; n++)
  {
    ddsi_type_unref (gv, types[n]);
    ddsi_typeid_fini (&ids[n]);
  }
  ddsrt_free (types);
  ddsrt_free (ids);
  ddsrt_free (members);
  ddsrt_free (objects);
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

struct member_name_warnings {
  const char *expected;
  uint32_t warnings;
  uint32_t naming;
};

static void member_name_logsink (void *varg, const dds_log_data_t *msg)
{
  struct member_name_warnings *arg = varg;
  if ((msg->priority & DDS_LC_WARNING) && strstr (msg->message, "member name"))
  {
    arg->warnings++;
    if (arg->expected && strstr (msg->message, arg->expected))
      arg->naming++;
  }
}

/* Captures warnings about member names while validating, and checks that
   there is one that contains EXPECTED, or none if EXPECTED is NULL */
#define CHECK_MEMBER_NAME_WARNING(expected_, call_) do { \
    struct member_name_warnings w_ = { .expected = (expected_) }; \
    dds_set_log_sink (member_name_logsink, &w_); \
    call_; \
    dds_set_log_sink (NULL, NULL); \
    CU_ASSERT_EQ (w_.warnings, (w_.expected != NULL) ? 1u : 0u); \
    CU_ASSERT_EQ (w_.naming, (w_.expected != NULL) ? 1u : 0u); \
  } while (0)

/* Member names are unique in a struct and its base types, and in a union,
   where "discriminator" is reserved (XTypes 1.3 7.2.2.4.4.3, 7.2.2.4.4.4.1
   and 7.2.2.4.5). Only complete type objects have names. Older versions
   accepted such types, so the refusal is a warning that names the member. */
CU_Test (ddsc_typewrap, member_names, .init = typewrap_init, .fini = typewrap_fini)
{
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);

  const struct struct_member duplicate[] = { { "dup_a", 1 }, { "dup_b", 2 }, { "dup_a", 3 } };
  CHECK_MEMBER_NAME_WARNING ("DuplicateMemberName: member name dup_a",
    check_struct_typeobject ("DuplicateMemberName", duplicate, 3, DDS_RETCODE_BAD_PARAMETER));
  /* The type library does not keep a refused type, so adding it again
     validates it again, but the warning is only given once per type id */
  CHECK_MEMBER_NAME_WARNING (NULL,
    check_struct_typeobject ("DuplicateMemberName", duplicate, 3, DDS_RETCODE_BAD_PARAMETER));
  const struct struct_member distinct[] = { { "dup_a", 1 }, { "dup_b", 2 }, { "Dup_a", 3 } };
  CHECK_MEMBER_NAME_WARNING (NULL,
    check_struct_typeobject ("DistinctMemberName", distinct, 3, DDS_RETCODE_OK));

  const struct union_member reserved[] = { { "a", 1, 1 }, { "discriminator", 2, 2 } };
  CHECK_MEMBER_NAME_WARNING ("ReservedMemberName: member name discriminator",
    check_final_union_typeobject ("ReservedMemberName", DDS_XTypes_TK_INT32, reserved, 2, DDS_RETCODE_BAD_PARAMETER));
  const struct union_member not_reserved[] = { { "a", 1, 1 }, { "Discriminator", 2, 2 } };
  CHECK_MEMBER_NAME_WARNING (NULL,
    check_final_union_typeobject ("NotReservedMemberName", DDS_XTypes_TK_INT32, not_reserved, 2, DDS_RETCODE_OK));
  const struct union_member union_duplicate[] = { { "a", 1, 1 }, { "a", 2, 2 } };
  CHECK_MEMBER_NAME_WARNING ("DuplicateCaseName: member name a",
    check_final_union_typeobject ("DuplicateCaseName", DDS_XTypes_TK_INT32, union_duplicate, 2, DDS_RETCODE_BAD_PARAMETER));
  CHECK_MEMBER_NAME_WARNING (NULL,
    check_final_union_typeobject ("DuplicateCaseName", DDS_XTypes_TK_INT32, union_duplicate, 2, DDS_RETCODE_BAD_PARAMETER));

  /* struct SA { long x; }; struct SB : SA { long y; }; struct SC : SB { long x; }; */
  struct ddsi_type int32_type = { .refc = 1, .xt = { ._d = DDS_XTypes_TK_INT32 } };
  struct ddsi_type sa, sb, sc;
  struct xt_struct_member ma = { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type, .detail.name = "x" };
  struct xt_struct_member mb = { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type, .detail.name = "y" };
  struct xt_struct_member mc = { .id = 3, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type, .detail.name = "x" };
  init_assignability_struct (&sa, 1, DDS_XTypes_IS_FINAL, 1, &ma);
  init_assignability_struct (&sb, 2, DDS_XTypes_IS_FINAL, 1, &mb);
  init_assignability_struct (&sc, 3, DDS_XTypes_IS_FINAL, 1, &mc);
  sb.xt._u.structure.base_type = &sa;
  sc.xt._u.structure.base_type = &sb;
  ddsrt_strlcpy (sc.xt._u.structure.detail.type_name, "SC", sizeof (sc.xt._u.structure.detail.type_name));
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &sb), DDS_RETCODE_OK);
  CHECK_MEMBER_NAME_WARNING ("SC: member name x",
    CU_ASSERT_EQ (ddsi_xt_validate (gv, &sc), DDS_RETCODE_BAD_PARAMETER));
  ddsrt_strlcpy (mc.detail.name, "z", sizeof (mc.detail.name));
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &sc), DDS_RETCODE_OK);

  /* A key member need not be must-understand */
  mc.flags |= DDS_XTypes_IS_KEY;
  ma.flags |= DDS_XTypes_IS_KEY;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &sc), DDS_RETCODE_OK);
  mc.flags = ma.flags = DDS_XTypes_TRY_CONSTRUCT1;

  /* A minimal type object has only name hashes, which may be the same for
     different names, so the same type is valid as a minimal one. This is
     what a remote endpoint of an older version supplies. */
  ddsrt_strlcpy (mc.detail.name, "x", sizeof (mc.detail.name));
  struct ddsi_type *minimal[] = { &sa, &sb, &sc };
  for (size_t i = 0; i < sizeof (minimal) / sizeof (minimal[0]); i++)
    minimal[i]->xt.kind = DDSI_TYPEID_KIND_MINIMAL;
  ddsi_xt_get_namehash (ma.detail.name_hash, "x");
  ddsi_xt_get_namehash (mb.detail.name_hash, "y");
  ddsi_xt_get_namehash (mc.detail.name_hash, "x");
  CHECK_MEMBER_NAME_WARNING (NULL,
    CU_ASSERT_EQ (ddsi_xt_validate (gv, &sc), DDS_RETCODE_OK));

  /* Against the same type with the member renamed, it is assignable if
     member names are ignored */
  struct ddsi_type sc_renamed;
  struct xt_struct_member mc_renamed = mc;
  ddsi_xt_get_namehash (mc_renamed.detail.name_hash, "z");
  init_assignability_struct (&sc_renamed, 4, DDS_XTypes_IS_FINAL, 1, &mc_renamed);
  sc_renamed.xt.kind = DDSI_TYPEID_KIND_MINIMAL;
  sc_renamed.xt._u.structure.base_type = &sb;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &sc_renamed), DDS_RETCODE_OK);
  dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  struct ddsi_non_assignability_reason reason;
  /* The writer's x with id 3 has the name of x with id 1 */
  CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &sc_renamed.xt, &sc.xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
  CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_MEMBER_ID_DIFFERS);
  tce.ignore_member_names = true;
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &sc_renamed.xt, &sc.xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));

  /* Two different names may have the same hash in a minimal type object */
  struct xt_struct_member same_hash[2] = {
    { .id = 1, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type },
    { .id = 2, .flags = DDS_XTypes_TRY_CONSTRUCT1, .type = &int32_type }
  };
  ddsi_xt_get_namehash (same_hash[0].detail.name_hash, "x");
  ddsi_xt_get_namehash (same_hash[1].detail.name_hash, "x");
  struct ddsi_type st;
  init_assignability_struct (&st, 5, DDS_XTypes_IS_FINAL, 2, same_hash);
  st.xt.kind = DDSI_TYPEID_KIND_MINIMAL;
  CU_ASSERT_EQ (ddsi_xt_validate (gv, &st), DDS_RETCODE_OK);
}

#undef CHECK_MEMBER_NAME_WARNING

/* An older peer supplies only the minimal type objects of a type in which a
   member has the name of a member of a base type of its base type, as
   struct SA { long x; }; struct SB : SA { long y; }; struct SC : SB { long x; };
   Minimal type objects have only name hashes, so the type resolves, and it
   is assignable to the same type with the member renamed to z if member
   names are ignored. */
CU_Test (ddsc_typewrap, member_names_minimal_from_peer, .init = typewrap_init, .fini = typewrap_fini)
{
  enum { SA, SB, SC, SC_RENAMED, NTYPES };
  const char *names[NTYPES] = { "x", "y", "x", "z" };
  const DDS_XTypes_MemberId member_ids[NTYPES] = { 1, 2, 3, 3 };
  const struct DDS_XTypes_TypeIdentifier int32_id = { ._d = DDS_XTypes_TK_INT32 };
  struct DDS_XTypes_TypeObject objects[NTYPES];
  struct DDS_XTypes_MinimalStructMember members[NTYPES];
  ddsi_typeid_t ids[NTYPES];
  for (int i = 0; i < NTYPES; i++)
  {
    init_final_struct_typeobject (&objects[i], NULL, &members[i], NULL, &names[i], &int32_id, 1);
    members[i].common.member_id = member_ids[i];
    if (i != SA)
      objects[i]._u.minimal._u.struct_type.header.base_type = ids[(i == SB) ? SA : SB].x;
    CU_ASSERT_EQ_FATAL (ddsi_typeobj_get_hash_id (&objects[i], &ids[i]), DDS_RETCODE_OK);
  }

  /* The peer's type information for SC, with its base types as dependencies */
  struct ddsi_domaingv *gv = get_domaingv (typewrap_participant);
  struct ddsi_type *types[NTYPES];
  struct DDS_XTypes_TypeIdentifierWithSize deps[] = { { .type_id = ids[SA].x }, { .type_id = ids[SB].x } };
  ddsi_typeinfo_t info = { .x.minimal = {
    .typeid_with_size.type_id = ids[SC].x, .dependent_typeid_count = 2,
    .dependent_typeids = { ._maximum = 2, ._length = 2, ._buffer = deps }
  } };
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_proxy (gv, &types[SC], &info, DDSI_TYPEID_KIND_MINIMAL, NULL), DDS_RETCODE_OK);
  ddsrt_mutex_lock (&gv->typelib_lock);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[SA], &ids[SA]), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[SB], &ids[SB]), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (ddsi_type_ref_id_locked (gv, &types[SC_RENAMED], &ids[SC_RENAMED]), DDS_RETCODE_OK);
  for (int i = 0; i < NTYPES; i++)
    CU_ASSERT_EQ (ddsi_type_add_typeobj (gv, types[i], &objects[i]), DDS_RETCODE_OK);
  CU_ASSERT_EQ (types[SC]->state, DDSI_TYPE_RESOLVED);
  CU_ASSERT_EQ (types[SC_RENAMED]->state, DDSI_TYPE_RESOLVED);
  ddsrt_mutex_unlock (&gv->typelib_lock);

  dds_type_consistency_enforcement_qospolicy_t tce = { .kind = DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION };
  struct ddsi_non_assignability_reason reason;
  /* The writer's x with id 3 has the name of x with id 1 */
  CU_ASSERT (!ddsi_xt_is_assignable_from (gv, &types[SC_RENAMED]->xt, &types[SC]->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));
  CU_ASSERT_EQ (reason.code, DDSI_NONASSIGN_MEMBER_ID_DIFFERS);
  tce.ignore_member_names = true;
  CU_ASSERT (ddsi_xt_is_assignable_from (gv, &types[SC_RENAMED]->xt, &types[SC]->xt, &tce, DDSI_STRONG_ASSIGNABILITY_RELAXED, &reason, 0));

  for (int i = 0; i < NTYPES; i++)
  {
    ddsi_type_unref (gv, types[i]);
    ddsi_typeid_fini (&ids[i]);
  }
}
