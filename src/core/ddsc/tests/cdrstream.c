// Copyright(c) 2021 to 2022 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <wchar.h>
#include <stdint.h>
#include <setjmp.h>

#include "CUnit/Theory.h"
#include "dds/dds.h"
#include "dds/ddsrt/environ.h"
#include "dds/ddsrt/bswap.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/hopscotch.h"
#include "dds/ddsrt/io.h"
#include "dds/ddsrt/random.h"
#include "dds/ddsrt/string.h"
#include "dds/ddsrt/threads.h"
#include "dds/ddsrt/countargs.h"
#include "dds/ddsrt/foreach.h"
#include "dds/ddsi/ddsi_serdata.h"
#include "dds/ddsi/ddsi_typelib.h"
#include "dds/ddsc/dds_public_impl.h"
#include "dds/ddsc/dds_internal_api.h"
#include "dds/cdr/dds_cdrstream.h"
#include "dds__serdata_default.h"
#include "dds__cdrstream.h"
#include "dds__topic.h"
#include "test_util.h"
#include "MinXcdrVersion.h"
#include "CdrStreamOptimize.h"
#include "CdrStreamSkipDefault.h"
#include "CdrStreamKeySize.h"
#include "CdrStreamKeyExt.h"
#include "CdrStreamKeyFlags.h"
#include "CdrStreamDataTypeInfo.h"
#include "CdrStreamChecking.h"
#include "CdrStreamString.h"
#include "CdrStreamParamHeader.h"
#include "CdrStreamSerDes.h"
#include "CdrStreamXcdr1Opt.h"
#include "CdrStreamXcdr1Delimit.h"
#include "CdrStreamRevisit.h"
#include "CdrStreamTryconstruct.h"
#include "CdrStreamSignedUnion.h"
#include "CdrStreamUnionCase.h"
#include "CdrStreamNestedArrays.h"
#include "TypeBuilderLegacyArrays.h"
#include "mem_ser.h"

#define DDS_DOMAINID1 0
#define DDS_DOMAINID2 1
#define DDS_CONFIG "${CYCLONEDDS_URI}${CYCLONEDDS_URI:+,}<Discovery><ExternalDomainId>0</ExternalDomainId></Discovery>"

#define _C "0123456789"
#define RND_INT16 ((int16_t) ddsrt_random ())
#define RND_INT32 ((int32_t) ddsrt_random ())
#define RND_UINT32 (ddsrt_random ())
#define RND_CHAR (_C[ddsrt_random () % 10])
#define RND_CHAR4 RND_CHAR, RND_CHAR, RND_CHAR
#define RND_CHAR8 RND_CHAR4, RND_CHAR4
#define RND_STR32 (ddsrt_random () % 2 ? (char []){ 't', RND_CHAR4, 0 } : (char []){ 't', 'e', 's', 't', RND_CHAR8, RND_CHAR8, RND_CHAR8, RND_CHAR4, 0 })
#define RND_STR5 (ddsrt_random () % 2 ? (char []){ 't', RND_CHAR, 0 } : (char []){ 't', RND_CHAR4, 0 })

#define XCDR1 DDSI_RTPS_CDR_ENC_VERSION_1
#define XCDR2 DDSI_RTPS_CDR_ENC_VERSION_2

#define PAD4 32,0
#define PAD2 16,0
#define PAD1 8,0
#define PAD3 PAD1, PAD2
#define DHDR(...) 32,(SERSIZE(__VA_ARGS__)), __VA_ARGS__

#define CSEQ0 { ._length = 0, ._buffer = NULL }
#define CSEQ(type_, ...) { \
    ._length = DDSRT_COUNT_ARGS(__VA_ARGS__), \
    ._buffer = (type_ *)&(type_[]){ DDSRT_FOREACH_WRAP (IDENT, COMMA, __VA_ARGS__) } \
  }

#define UTF8(x_) 8,x_
#define STR0 32,1,UTF8(0)
#define STR(...) 32,(1+DDSRT_COUNT_ARGS(__VA_ARGS__)), DDSRT_FOREACH_WRAP(UTF8, COMMA, __VA_ARGS__), UTF8(0)
#define STRS(...) CSEQ(char *, __VA_ARGS__)
#define STRSB(...) CSEQ(CdrStreamString_string1, __VA_ARGS__)

#define UTF16(x_) 16,x_
#define WSTR0 32,0
#define WSTR(...) 32,(2*DDSRT_COUNT_ARGS(__VA_ARGS__)), DDSRT_FOREACH_WRAP(UTF16, COMMA, __VA_ARGS__)
#define WSTRS(...) CSEQ(wchar_t *, __VA_ARGS__)
#define WSTRSB(...) CSEQ(CdrStreamWstring_wstring1, __VA_ARGS__)

#define IDENT(x_) x_
#define FIRST(w_, v_) w_
#define PLUS() +
#define MAKE_SER(w_, v_) SER##w_(v_)
#define COMMA() ,
#define SERSIZE(...) ((DDSRT_FOREACH_PAIR_WRAP (FIRST, PLUS, __VA_ARGS__)) / 8)
#define CDR(...) SERSIZE(__VA_ARGS__), (uint8_t[]){ DDSRT_FOREACH_PAIR_WRAP (MAKE_SER, COMMA, __VA_ARGS__) }
#define ALIGNED_CDR_BUFFER(name_, size_) struct { uint32_t align; uint8_t data[size_]; } name_
#define ALIGNED_CDR_BUFFER_INIT(name_, ...) \
  ALIGNED_CDR_BUFFER (name_, sizeof ((uint8_t[]){ __VA_ARGS__ })) = { 0u, { __VA_ARGS__ } }

#define PHDR(pid,plen) 16,(pid),16,(plen)
#define PHDR_EXT(pid,plen) PHDR(DDS_XCDR1_PL_SHORT_PID_EXTENDED | DDS_XCDR1_PL_SHORT_FLAG_MU, 8), 32,(pid), 32,(plen)

typedef void * (*sample_empty) (void);
typedef void * (*sample_init) (void);
typedef bool (*keys_equal) (void *s1, void *s2);
typedef bool (*sample_equal) (void *s1, void *s2);
typedef void (*sample_free) (void *);
typedef void (*sample_free2) (void *, void *);

/**********************************************
 * Nested structs
 **********************************************/
static void * sample_init_nested (void)
{
  uint32_t *subf2 = ddsrt_malloc (sizeof (*subf2));
  *subf2 = RND_UINT32;
  TestIdl_MsgNested msg = {
            .msg_field1 = { .submsg_field1 = RND_UINT32 },
            .msg_field2 = { .submsg_field1 = RND_UINT32, .submsg_field2 = subf2, .submsg_field3 = { .submsg_field1 = RND_UINT32 } },
            .msg_field3 = { .submsg_field1 = RND_UINT32 } };
  return ddsrt_memdup (&msg, sizeof (TestIdl_MsgNested));
}

static bool sample_equal_nested (void *s1, void *s2)
{
  TestIdl_MsgNested *msg1 = s1, *msg2 = s2;
  return msg1->msg_field1.submsg_field1 == msg2->msg_field1.submsg_field1
    && msg1->msg_field2.submsg_field1 == msg2->msg_field2.submsg_field1
    && *msg1->msg_field2.submsg_field2 == *msg2->msg_field2.submsg_field2
    && msg1->msg_field2.submsg_field3.submsg_field1 == msg2->msg_field2.submsg_field3.submsg_field1
    && msg1->msg_field3.submsg_field1 == msg2->msg_field3.submsg_field1;
}

static void sample_free_nested (void *s)
{
  TestIdl_MsgNested *msg = s;
  ddsrt_free (msg->msg_field2.submsg_field2);
  ddsrt_free (msg);
}

/**********************************************
 * String types
 **********************************************/
static void * sample_init_str (void)
{
  TestIdl_MsgStr *msg = ddsrt_calloc (1, sizeof (*msg));
  msg->msg_field1.str1 = ddsrt_strdup (RND_STR32);
  ddsrt_strlcpy (msg->msg_field1.str2, RND_STR5, sizeof (msg->msg_field1.str2));

  msg->msg_field1.strseq3[0] = ddsrt_strdup (RND_STR32);
  msg->msg_field1.strseq3[1] = ddsrt_strdup (RND_STR32);

  ddsrt_strlcpy (msg->msg_field1.strseq4[0], RND_STR5, sizeof (msg->msg_field1.strseq4[0]));
  ddsrt_strlcpy (msg->msg_field1.strseq4[1], RND_STR5, sizeof (msg->msg_field1.strseq4[1]));
  ddsrt_strlcpy (msg->msg_field1.strseq4[2], RND_STR5, sizeof (msg->msg_field1.strseq4[2]));

  return msg;
}

static bool sample_equal_str (void *s1, void *s2)
{
  TestIdl_MsgStr *msg1 = s1, *msg2 = s2;
  bool eq = true;
  for (int i = 0; i < 2 && eq; i++)
    if (strcmp (msg1->msg_field1.strseq3[i], msg2->msg_field1.strseq3[i]))
      eq = false;
  for (int i = 0; i < 3 && eq; i++)
    if (strcmp (msg1->msg_field1.strseq4[i], msg2->msg_field1.strseq4[i]))
      eq = false;
  return (eq
    && !strcmp (msg1->msg_field1.str1, msg2->msg_field1.str1)
    && !strcmp (msg1->msg_field1.str2, msg2->msg_field1.str2));
}

static void sample_free_str (void *s)
{
  TestIdl_MsgStr *msg = s;
  ddsrt_free (msg->msg_field1.str1);
  ddsrt_free (msg->msg_field1.strseq3[0]);
  ddsrt_free (msg->msg_field1.strseq3[1]);
  ddsrt_free (msg);
}

/**********************************************
 * Unions
 **********************************************/
static void * sample_init_union (void)
{
  TestIdl_MsgUnion msg = { .msg_field1 = TestIdl_KIND1_1, .msg_field2 = TestIdl_KIND2_10, .msg_field3._d = TestIdl_KIND3_1, .msg_field3._u.field2 = TestIdl_KIND2_6 };
  return ddsrt_memdup (&msg, sizeof (TestIdl_MsgUnion));
}

static bool sample_equal_union (void *s1, void *s2)
{
  TestIdl_MsgUnion *msg1 = s1, *msg2 = s2;
  return msg1->msg_field1 == msg2->msg_field1
    && msg1->msg_field2 == msg2->msg_field2
    && msg1->msg_field3._d == msg2->msg_field3._d
    && msg1->msg_field3._u.field2 == msg2->msg_field3._u.field2;
}

static void sample_free_union (void *s)
{
  ddsrt_free (s);
}

/**********************************************
 * Recursive types
 **********************************************/

// FIXME: IDLC fails with memory leaks because of the recursion

struct TestIdl_SubMsgRecursive;

typedef struct TestIdl_SubMsgRecursive_submsg_field2_seq
{
  uint32_t _maximum;
  uint32_t _length;
  struct TestIdl_SubMsgRecursive *_buffer;
  bool _release;
} TestIdl_SubMsgRecursive_submsg_field2_seq;

typedef struct TestIdl_SubMsgRecursive
{
  uint32_t submsg_field1;
  TestIdl_SubMsgRecursive_submsg_field2_seq submsg_field2;
  int32_t submsg_field3;
} TestIdl_SubMsgRecursive;

typedef struct TestIdl_MsgRecursive
{
  uint32_t msg_field1;
  TestIdl_SubMsgRecursive msg_field2;
  int32_t msg_field3;
} TestIdl_MsgRecursive;

static const uint32_t TestIdl_MsgRecursive_ops [] =
{
  // MsgRecursive
  DDS_OP_ADR | DDS_OP_TYPE_4BY, offsetof (TestIdl_MsgRecursive, msg_field1),
  DDS_OP_ADR | DDS_OP_TYPE_EXT, offsetof (TestIdl_MsgRecursive, msg_field2), (3u << 16u) + 6u,   // SubMsg
  DDS_OP_ADR | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN, offsetof (TestIdl_MsgRecursive, msg_field3),
  DDS_OP_RTS,

  // SubMsgRecursive
  DDS_OP_ADR | DDS_OP_TYPE_4BY, offsetof (TestIdl_SubMsgRecursive, submsg_field1),
  DDS_OP_ADR | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_STU, offsetof (TestIdl_SubMsgRecursive, submsg_field2), sizeof (TestIdl_SubMsgRecursive), (6u << 16u) + 4u,   // sequence<SubMsgRecursive>
    DDS_OP_JSR | (65536 - 6), DDS_OP_RTS,   // SubMsgRecursive
  DDS_OP_ADR | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN, offsetof (TestIdl_SubMsgRecursive, submsg_field3),
  DDS_OP_RTS
};

const dds_topic_descriptor_t TestIdl_MsgRecursive_desc = { sizeof (TestIdl_MsgRecursive), 4u, 0u, 0u, "TestIdl::MsgRecursive", NULL, 18, TestIdl_MsgRecursive_ops, "" };

static void * sample_init_recursive (void)
{
  uint32_t sseqsz = RND_UINT32 % 1024;
  TestIdl_SubMsgRecursive *sseq = ddsrt_malloc (sseqsz * sizeof (*sseq));
  for (uint32_t n = 0; n < sseqsz; n++)
    sseq[n] = (TestIdl_SubMsgRecursive) { .submsg_field1 = RND_UINT32, .submsg_field3 = RND_INT32 };
  TestIdl_SubMsgRecursive_submsg_field2_seq seq = { ._length = sseqsz, ._maximum = sseqsz, ._buffer = sseq };
  TestIdl_SubMsgRecursive s1 = { .submsg_field1 = RND_UINT32, .submsg_field2 = seq, .submsg_field3 = RND_INT32 };
  TestIdl_MsgRecursive msg = { .msg_field1 = RND_UINT32, .msg_field2 = s1, .msg_field3 = RND_INT32};
  return ddsrt_memdup (&msg, sizeof (TestIdl_MsgRecursive));
}

static bool sample_equal_recursive_field2 (TestIdl_SubMsgRecursive *s1, TestIdl_SubMsgRecursive *s2)
{
  if (s1->submsg_field1 != s2->submsg_field1
    || s1->submsg_field2._length != s2->submsg_field2._length
    || s1->submsg_field3 != s2->submsg_field3)
    return false;

  for (uint32_t n = 0; n < s1->submsg_field2._length; n++)
    if (!sample_equal_recursive_field2 (&s1->submsg_field2._buffer[n], &s2->submsg_field2._buffer[n]))
      return false;

  return true;
}

static bool sample_equal_recursive (void *s1, void *s2)
{
  TestIdl_MsgRecursive *msg1 = s1, *msg2 = s2;
  return (msg1->msg_field1 == msg2->msg_field1
    && sample_equal_recursive_field2 (&msg1->msg_field2, &msg2->msg_field2)
    && msg1->msg_field3 == msg2->msg_field3);
}

static void sample_free_recursive (void *s)
{
  TestIdl_MsgRecursive *msg = s;
  ddsrt_free (msg->msg_field2.submsg_field2._buffer);
  ddsrt_free (s);
}

/**********************************************
 * External fields
 **********************************************/
static void * sample_init_ext (void)
{
  TestIdl_MsgExt *msg = ddsrt_malloc (sizeof (*msg));
  msg->f1 = ddsrt_strdup (RND_STR32);

  msg->f2 = ddsrt_malloc (sizeof (*msg->f2));
  ddsrt_strlcpy (*msg->f2, RND_STR32, sizeof (*msg->f2));

  msg->f3 = ddsrt_malloc (sizeof (*msg->f3));
  msg->f3->b1 = ddsrt_malloc (sizeof (*msg->f3->b1));
  *msg->f3->b1 = RND_INT32;

  msg->f4 = ddsrt_malloc (sizeof (*msg->f4));
  (*msg->f4)[0] = RND_INT16;
  (*msg->f4)[1] = RND_INT16;
  (*msg->f4)[2] = RND_INT16;

  msg->f5 = ddsrt_malloc (sizeof (*msg->f5));
  uint32_t seqsz5 = RND_UINT32 % 255;
  msg->f5->_length = msg->f5->_maximum = seqsz5;
  msg->f5->_buffer = ddsrt_malloc (seqsz5 * sizeof (*msg->f5->_buffer));
  msg->f5->_release = true;
  for (uint32_t n = 0; n < seqsz5; n++)
    msg->f5->_buffer[n] = RND_INT16;

  msg->f6 = ddsrt_malloc (sizeof (*msg->f6));
  uint32_t seqsz6 = RND_UINT32 % 255;
  msg->f6->_length = msg->f6->_maximum = seqsz6;
  msg->f6->_buffer = ddsrt_malloc (seqsz6 * sizeof (*msg->f6->_buffer));
  msg->f6->_release = true;
  for (uint32_t n = 0; n < seqsz6; n++)
  {
    msg->f6->_buffer[n].b1 = ddsrt_malloc (sizeof (*msg->f6->_buffer[n].b1));
    *msg->f6->_buffer[n].b1 = RND_INT32;
  }

  return msg;
}

static bool sample_equal_ext (void *s1, void *s2)
{
  TestIdl_MsgExt *msg1 = s1, *msg2 = s2;

  if (msg1->f5->_length != msg2->f5->_length)
    return false;
  for (uint32_t n = 0; n < msg1->f5->_length; n++)
    if (msg1->f5->_buffer[n] != msg2->f5->_buffer[n])
      return false;

  if (msg1->f6->_length != msg2->f6->_length)
    return false;
  for (uint32_t n = 0; n < msg1->f6->_length; n++)
    if (*msg1->f6->_buffer[n].b1 != *msg2->f6->_buffer[n].b1)
      return false;

  return
    !strcmp (msg1->f1, msg2->f1)
    && !strcmp (*msg1->f2, *msg2->f2)
    && *msg1->f3->b1 == *msg2->f3->b1
    && (*msg1->f4)[0] == (*msg2->f4)[0]
    && (*msg1->f4)[1] == (*msg2->f4)[1]
    && (*msg1->f4)[2] == (*msg2->f4)[2];
}

static void sample_free_ext (void *s)
{
  dds_stream_free_sample (s, &dds_cdrstream_default_allocator, TestIdl_MsgExt_desc.m_ops);
  ddsrt_free (s);
}

/**********************************************
 * Optional fields
 **********************************************/
static void * sample_init_opt (void)
{
  TestIdl_MsgOpt *msg = ddsrt_calloc (1, sizeof (*msg));

  if (RND_INT32 % 2)
  {
    msg->f1 = ddsrt_malloc (sizeof (*msg->f1));
    *msg->f1 = RND_INT32;
  }
  if (RND_INT32 % 2)
    msg->f2 = ddsrt_strdup (RND_STR32);
  if (RND_INT32 % 2)
  {
    msg->f3 = ddsrt_calloc (1, sizeof (*msg->f3));
    if (RND_INT32 % 2)
    {
      msg->f3->b1 = ddsrt_malloc (sizeof (*msg->f3->b1));
      *msg->f3->b1 = (RND_INT32 % 2);
    }
  }
  if (RND_INT32 % 2)
  {
    msg->f4 = ddsrt_malloc (sizeof (*msg->f4));
    ddsrt_strlcpy (*msg->f4, RND_STR32, sizeof (*msg->f4));
  }
  if (RND_INT32 % 2)
  {
    msg->f5 = ddsrt_malloc (sizeof (*msg->f5));
    (*msg->f5)[0] = RND_INT32;
    (*msg->f5)[1] = RND_INT32;
    (*msg->f5)[2] = RND_INT32;
  }
  if (RND_INT32 % 2)
  {
    msg->f6 = ddsrt_malloc (sizeof (*msg->f6));
    uint32_t seqsz6 = RND_UINT32 % 255;
    msg->f6->_length = msg->f6->_maximum = seqsz6;
    msg->f6->_buffer = ddsrt_calloc (seqsz6, sizeof (*msg->f6->_buffer));
    msg->f6->_release = true;
    for (uint32_t n = 0; n < seqsz6; n++)
    {
      if (RND_INT32 % 2)
      {
        msg->f6->_buffer[n].b1 = ddsrt_malloc (sizeof (*msg->f6->_buffer[n].b1));
        *msg->f6->_buffer[n].b1 = RND_INT32;
      }
    }
  }
  return msg;
}

static bool sample_equal_opt (void *s1, void *s2)
{
  TestIdl_MsgOpt *msg1 = s1, *msg2 = s2;

  if (((msg1->f1 == NULL && msg2->f1 != NULL) || (msg1->f1 != NULL && msg2->f1 == NULL))
      || ((msg1->f2 == NULL && msg2->f2 != NULL) || (msg1->f2 != NULL && msg2->f2 == NULL))
      || ((msg1->f3 == NULL && msg2->f3 != NULL) || (msg1->f3 != NULL && msg2->f3 == NULL))
      || (msg1->f3 != NULL && ((msg1->f3->b1 == NULL && msg2->f3->b1 != NULL) || (msg1->f3->b1 != NULL && msg2->f3->b1 == NULL)))
      || ((msg1->f4 == NULL && msg2->f4 != NULL) || (msg1->f4 != NULL && msg2->f4 == NULL))
      || ((msg1->f5 == NULL && msg2->f5 != NULL) || (msg1->f5 != NULL && msg2->f5 == NULL))
      || ((msg1->f6 == NULL && msg2->f6 != NULL) || (msg1->f6 != NULL && msg2->f6 == NULL)))
    return false;

  if (msg1->f6 != NULL)
  {
    if (msg1->f6->_length != msg2->f6->_length)
      return false;
    for (uint32_t n = 0; n < msg1->f6->_length; n++)
    {
      if ((msg1->f6->_buffer[n].b1 == NULL && msg2->f6->_buffer[n].b1 != NULL) || (msg1->f6->_buffer[n].b1 != NULL && msg2->f6->_buffer[n].b1 == NULL))
        return false;
      if (msg1->f6->_buffer[n].b1 != NULL && *msg1->f6->_buffer[n].b1 != *msg2->f6->_buffer[n].b1)
        return false;
    }
  }

  return
    (msg1->f1 == NULL || *msg1->f1 == *msg2->f1)
    && (msg1->f2 == NULL || !strcmp (msg1->f2, msg2->f2))
    && (msg1->f3 == NULL || msg1->f3->b1 == NULL || *msg1->f3->b1 == *msg2->f3->b1)
    && (msg1->f4 == NULL || !strcmp (*msg1->f4, *msg2->f4))
    && (msg1->f5 == NULL || ((*msg1->f5)[0] == (*msg2->f5)[0] && (*msg1->f5)[1] == (*msg2->f5)[1] && (*msg1->f5)[2] == (*msg2->f5)[2]));
}

static void sample_free_opt (void *s)
{
  dds_stream_free_sample (s, &dds_cdrstream_default_allocator, TestIdl_MsgOpt_desc.m_ops);
  ddsrt_free (s);
}

/**********************************************
 * Appendable types
 **********************************************/
static void * sample_init_appendable (void)
{
  TestIdl_AppendableSubMsg2 sseq[] = { { .submsg2_field1 = 111, .submsg2_field2 = 222 }, { .submsg2_field1 = 333, .submsg2_field2 = 444 } };
  TestIdl_AppendableUnion0 useq[] = { { ._d = 0, ._u.field1 = 555 }, { ._d = 1, ._u.field2 = -555 }, { ._d = 0, ._u.field1 = 666 } };
  TestIdl_MsgAppendable msg = {
          .msg_field1 = { .submsg1_field1 = 1100, .submsg1_field2 = "test0123" },
          .msg_field2 = { .submsg2_field1 = 2100, .submsg2_field2 = 2200 },
          .msg_field3 = { ._length = 2, ._maximum = 2, ._buffer = ddsrt_memdup (sseq, 2 * sizeof (TestIdl_AppendableSubMsg2)) },
          .msg_field4 = { ._d = 1, ._u.field2 = -10 },
          .msg_field5 = { ._length = 3, ._maximum = 3, ._buffer = ddsrt_memdup (useq, 3 * sizeof (TestIdl_AppendableUnion0)) }
  };
  return ddsrt_memdup (&msg, sizeof (TestIdl_MsgAppendable));
}

static bool sample_equal_appendable_TestIdl_AppendableSubMsg2_seq (dds_sequence_TestIdl_AppendableSubMsg2 *s1, dds_sequence_TestIdl_AppendableSubMsg2 *s2)
{
  if (s1->_length != s2->_length)
    return false;
  for (uint32_t n = 0; n < s1->_length; n++)
  {
    if (s1->_buffer[n].submsg2_field1 != s2->_buffer[n].submsg2_field1
      || s1->_buffer[n].submsg2_field2 != s2->_buffer[n].submsg2_field2)
      return false;
  }
  return true;
}

static bool sample_equal_appendable_TestIdl_AppendableUnion0_seq (dds_sequence_TestIdl_AppendableUnion0 *s1, dds_sequence_TestIdl_AppendableUnion0 *s2)
{
  if (s1->_length != s2->_length)
    return false;
  for (uint32_t n = 0; n < s1->_length; n++)
  {
    if (s1->_buffer[n]._d != s2->_buffer[n]._d
      || s1->_buffer[n]._u.field1 != s2->_buffer[n]._u.field1)
      return false;
  }
  return true;
}

static bool sample_equal_appendable (void *s1, void *s2)
{
  TestIdl_MsgAppendable *msg1 = (TestIdl_MsgAppendable *) s1, *msg2 = (TestIdl_MsgAppendable *) s2;
  return (
    msg1->msg_field1.submsg1_field1 == msg2->msg_field1.submsg1_field1
    && !strcmp (msg1->msg_field1.submsg1_field2, msg2->msg_field1.submsg1_field2)
    && msg1->msg_field2.submsg2_field1 == msg2->msg_field2.submsg2_field1
    && msg1->msg_field2.submsg2_field2 == msg2->msg_field2.submsg2_field2
    && sample_equal_appendable_TestIdl_AppendableSubMsg2_seq (&msg1->msg_field3, &msg2->msg_field3)
    && msg1->msg_field4._d == msg2->msg_field4._d
    && msg1->msg_field4._u.field2 == msg2->msg_field4._u.field2
    && sample_equal_appendable_TestIdl_AppendableUnion0_seq (&msg1->msg_field5, &msg2->msg_field5)
  );
}

static void sample_free_appendable (void *s)
{
  TestIdl_MsgAppendable *msg = (TestIdl_MsgAppendable *) s;
  ddsrt_free (msg->msg_field3._buffer);
  ddsrt_free (msg->msg_field5._buffer);
  ddsrt_free (s);
}

/**********************************************
 * Keys in nested (appendable/mutable) types
 **********************************************/
static void * sample_empty_keysnested (void)
{
  TestIdl_MsgKeysNested *msg = ddsrt_calloc (1, sizeof (*msg));
  return msg;
}

static void * sample_init_keysnested (void)
{
  TestIdl_SubMsgKeysNested sseq[] = { { .submsg_field1 = 2100, .submsg_field2 = 2200, .submsg_field3 = 2300, .submsg_field4.submsg2_field1 = 2310, .submsg_field4.submsg2_field2 = 2320 },
      { .submsg_field1 = 2101, .submsg_field2 = 2201, .submsg_field3 = 2301, .submsg_field4.submsg2_field1 = 2411, .submsg_field4.submsg2_field2 = 2412 } };
  TestIdl_MsgKeysNested msg = {
          .msg_field1 = { .submsg_field1 = 1100, .submsg_field2 = 1200, .submsg_field3 = 1300, .submsg_field4.submsg2_field1 = 1410, .submsg_field4.submsg2_field2 = 1420 },
          .msg_field2 = { ._length = 2, ._maximum = 2, ._buffer = ddsrt_memdup (sseq, 2 * sizeof (TestIdl_SubMsgKeysNested)) }
  };
  return ddsrt_memdup (&msg, sizeof (TestIdl_MsgKeysNested));
}

static bool keys_equal_keysnested (void *s1, void *s2)
{
  TestIdl_MsgKeysNested *msg1 = (TestIdl_MsgKeysNested *) s1, *msg2 = (TestIdl_MsgKeysNested *) s2;
  return
      msg1->msg_field1.submsg_field2 == msg2->msg_field1.submsg_field2
      && msg1->msg_field1.submsg_field3 == msg2->msg_field1.submsg_field3
      && msg1->msg_field1.submsg_field4.submsg2_field2 == msg2->msg_field1.submsg_field4.submsg2_field2;
}

static bool sample_equal_keysnested_TestIdl_SubMsgKeysNested (TestIdl_SubMsgKeysNested *s1, TestIdl_SubMsgKeysNested *s2)
{
  return (s1->submsg_field1 == s2->submsg_field1
    && s1->submsg_field2 == s2->submsg_field2
    && s1->submsg_field3 == s2->submsg_field3
    && s1->submsg_field4.submsg2_field1 == s2->submsg_field4.submsg2_field1
    && s1->submsg_field4.submsg2_field2 == s2->submsg_field4.submsg2_field2);
}

static bool sample_equal_keysnested (void *s1, void *s2)
{
  TestIdl_MsgKeysNested *msg1 = (TestIdl_MsgKeysNested *) s1, *msg2 = (TestIdl_MsgKeysNested *) s2;
  if (!sample_equal_keysnested_TestIdl_SubMsgKeysNested (&msg1->msg_field1, &msg2->msg_field1)
    || msg1->msg_field2._length != msg2->msg_field2._length)
    return false;
  for (uint32_t n = 0; n < msg1->msg_field2._length; n++)
  {
    if (!sample_equal_keysnested_TestIdl_SubMsgKeysNested (&msg1->msg_field2._buffer[n], &msg2->msg_field2._buffer[n]))
      return false;
  }
  return true;
}

static void sample_free_keysnested (void *s)
{
  TestIdl_MsgKeysNested *msg = (TestIdl_MsgKeysNested *) s;
  ddsrt_free (msg->msg_field2._buffer);
  ddsrt_free (s);
}

/**********************************************
 * Arrays
 **********************************************/
static void * sample_init_arr (void)
{
  TestIdl_MsgArr msg = {
    .msg_field1 = { 1, 2 },
    .msg_field2 = { { .field1 = 111, .field2 = 222 }, { .field1 = 333, .field2 = 444 } },
    .msg_field3 = { { ._d = 0, ._u.union_field1 = 1 }, { ._d = 1, ._u.union_field2 = 2 } }
  };
  return ddsrt_memdup (&msg, sizeof (TestIdl_MsgArr));
}

static bool sample_equal_arr (void *s1, void *s2)
{
  TestIdl_MsgArr *msg1 = s1, *msg2 = s2;
  return (msg1->msg_field1[0] == msg2->msg_field1[0]
    && msg1->msg_field1[1] == msg2->msg_field1[1]
    && msg1->msg_field2[0].field1 == msg2->msg_field2[0].field1
    && msg1->msg_field2[0].field2 == msg2->msg_field2[0].field2
    && msg1->msg_field2[1].field1 == msg2->msg_field2[1].field1
    && msg1->msg_field2[1].field2 == msg2->msg_field2[1].field2
    && msg1->msg_field3[0]._d == msg2->msg_field3[0]._d
    && msg1->msg_field3[0]._u.union_field1 == msg2->msg_field3[0]._u.union_field1
    && msg1->msg_field3[1]._d == msg2->msg_field3[1]._d
    && msg1->msg_field3[1]._u.union_field2 == msg2->msg_field3[1]._u.union_field2
  );
}

static void sample_free_arr (void *s)
{
  TestIdl_MsgArr *msg = s;
  ddsrt_free (msg);
}

/**********************************************
 * Appendable types: structs
 **********************************************/
static void * sample_init_appendstruct1 (void)
{
  TestIdl_MsgAppendStruct1 msg = { .msg_field1 = 1, .msg_field3 = 3 };
  msg.msg_field2 = ddsrt_malloc (sizeof (*msg.msg_field2));
  msg.msg_field2->submsg_field1 = 11;
  msg.msg_field2->submsg_field2 = 22;
  return ddsrt_memdup (&msg, sizeof (TestIdl_MsgAppendStruct1));
}

static void * sample_init_appendstruct2 (void)
{
  TestIdl_MsgAppendStruct2 msg = { .msg_field1 = 101, .msg_field3 = 103 };
  msg.msg_field2 = ddsrt_malloc (sizeof (*msg.msg_field2));
  msg.msg_field2->submsg_field1 = 1011;
  msg.msg_field2->submsg_field2 = 1022;
  for (uint32_t n = 0; n < 10000; n++)
  {
    msg.msg_field2->submsg_field3[n] = 1 + n;
    msg.msg_field4[n] = 1 + n;
  }
  return ddsrt_memdup (&msg, sizeof (TestIdl_MsgAppendStruct2));
}

static bool sample_equal_appendstruct1 (void *s_wr, void *s_rd)
{
  TestIdl_MsgAppendStruct1 *msg_wr = s_wr;
  TestIdl_MsgAppendStruct2 *msg_rd = s_rd;
  bool eq = true;
  for (int n = 0; n < 10000 && eq; n++)
    eq = msg_rd->msg_field2->submsg_field3[n] == 0 && msg_rd->msg_field4[n] == 0;
  return eq
    && msg_wr->msg_field1 == msg_rd->msg_field1
    && msg_wr->msg_field2->submsg_field1 == msg_rd->msg_field2->submsg_field1
    && msg_wr->msg_field2->submsg_field2 == msg_rd->msg_field2->submsg_field2
    && msg_wr->msg_field3 == msg_rd->msg_field3
  ;
}

static bool sample_equal_appendstruct2 (void *s_wr, void *s_rd)
{
  TestIdl_MsgAppendStruct2 *msg_wr = s_wr;
  TestIdl_MsgAppendStruct1 *msg_rd = s_rd;
  return
    msg_wr->msg_field1 == msg_rd->msg_field1
    && msg_wr->msg_field2->submsg_field1 == msg_rd->msg_field2->submsg_field1
    && msg_wr->msg_field2->submsg_field2 == msg_rd->msg_field2->submsg_field2
    && msg_wr->msg_field3 == msg_rd->msg_field3
  ;
}

static void sample_free_appendstruct (void *p1, void *p2)
{
  TestIdl_MsgAppendStruct1 *s1 = p1;
  TestIdl_MsgAppendStruct2 *s2 = p2;
  ddsrt_free (s1->msg_field2);
  ddsrt_free (s2->msg_field2);
  ddsrt_free (s1);
  ddsrt_free (s2);
}

/**********************************************
 * Appendable types: default values for types
 **********************************************/
static void * sample_init_appenddefaults1 (void)
{
  TestIdl_MsgAppendDefaults1 msg = { .msg_field1 = 123 };
  return ddsrt_memdup (&msg, sizeof (TestIdl_MsgAppendDefaults1));
}

static void * sample_init_appenddefaults2 (void)
{
  TestIdl_MsgAppendDefaults2 msg;
  memset (&msg, 0xff, sizeof (msg));
  msg.msg_field_str = NULL;
  msg.msg_field_bstr[0] = '\0';
  msg.msg_field_su8._length = 0;
  msg.msg_field_ssubm._length = 0;
  msg.msg_field_uni._d = 0;
  msg.msg_field_enum = TestIdl_APPEND_DEFAULTS_KIND2;
  msg.msg_field1 = 456;
  return ddsrt_memdup (&msg, sizeof (TestIdl_MsgAppendDefaults2));
}

static bool sample_equal_appenddefaults1 (void *s_wr, void *s_rd)
{
  TestIdl_MsgAppendDefaults1 *msg_wr = s_wr;
  TestIdl_MsgAppendDefaults2 *msg_rd = s_rd;
  return msg_wr->msg_field1 == msg_rd->msg_field1
    && msg_rd->msg_field_i8 == 0 && msg_rd->msg_field_u8 == 0
    && msg_rd->msg_field_i16 == 0 && msg_rd->msg_field_u16 == 0
    && msg_rd->msg_field_i32 == 0 && msg_rd->msg_field_u32 == 0
    && msg_rd->msg_field_i64 == 0 && msg_rd->msg_field_u64 == 0
    && msg_rd->msg_field_au8[0] == 0 && msg_rd->msg_field_au8[99] == 0
    && msg_rd->msg_field_au64[0] == 0 && msg_rd->msg_field_au64[99] == 0
    && msg_rd->msg_field_enum == TestIdl_APPEND_DEFAULTS_KIND1
    && msg_rd->msg_field_str != NULL && msg_rd->msg_field_str[0] == '\0'
    && msg_rd->msg_field_bstr[0] == '\0'
    && msg_rd->msg_field_uni._d == 0 && msg_rd->msg_field_uni._u.field1 == 0
    && msg_rd->msg_field_su8._length == 0
    && msg_rd->msg_field_subm.submsg_field1 == 0
    && msg_rd->msg_field_asubm[0].submsg_field1 == 0 && msg_rd->msg_field_asubm[99].submsg_field1 == 0
    && msg_rd->msg_field_ssubm._length == 0
  ;
}

static bool sample_equal_appenddefaults2 (void *s_wr, void *s_rd)
{
  TestIdl_MsgAppendDefaults2 *msg_wr = s_wr;
  TestIdl_MsgAppendDefaults1 *msg_rd = s_rd;
  return msg_wr->msg_field1 == msg_rd->msg_field1;
}

static void sample_free_appenddefaults (TestIdl_MsgAppendDefaults1 *s1, TestIdl_MsgAppendDefaults2 *s2)
{
  ddsrt_free (s1);
  ddsrt_free (s2->msg_field_str);
  ddsrt_free (s2);
}

static void sample_free_appenddefaults1 (void *s_wr, void *s_rd)
{
  sample_free_appenddefaults (s_wr, s_rd);
}

static void sample_free_appenddefaults2 (void *s_wr, void *s_rd)
{
  sample_free_appenddefaults (s_rd, s_wr);
}

/**********************************************
 * Mutable type
 **********************************************/
static void * sample_init_mutable1 (void)
{
  TestIdl_SubMsgMutable1 sseq[] = { { .submsg_field1 = 1001, .submsg_field2 = { 1002, 1003, 1004 } }, { .submsg_field1 = 1003, .submsg_field2 = { 1005, 1006, 1007 } } };
  dds_sequence_TestIdl_SubMsgMutable1 seq = { ._length = 2, ._maximum = 2, ._buffer = ddsrt_memdup (sseq, 2 * sizeof (TestIdl_SubMsgMutable1)) };
  TestIdl_MsgMutable1 msg = {
      .msg_field1 = 1,
      .msg_field2 = 2,
      .msg_field3 = { .submsg_field1 = 3, .submsg_field2 = { 4, 5, 6 } },
      .msg_field4 = { { .submsg_field1 = 10, .submsg_field2 = { 11, 12, 13 } }, { .submsg_field1 = 14, .submsg_field2 = { 15, 16, 17 } } },
      .msg_field5 = -5,
      .msg_field7 = 4.1,
      .msg_field8 = { .submsg_field1 = 8, .submsg_field2 = { 9, 10, 11 } },
      .msg_field10 = seq,
      .msg_field11 = 20
  };
  return ddsrt_memdup (&msg, sizeof (TestIdl_MsgMutable1));
}

static void * sample_init_mutable2 (void)
{
  TestIdl_SubMsgMutable2 sseq[] = { { .submsg_field1 = 2001, .submsg_field2 = { 2002, 2003, 2004 } }, { .submsg_field1 = 2003, .submsg_field2 = { 2005, 2006, 2007 } } };
  dds_sequence_TestIdl_SubMsgMutable2 seq = { ._length = 2, ._maximum = 2, ._buffer = ddsrt_memdup (sseq, 2 * sizeof (TestIdl_SubMsgMutable2)) };
  TestIdl_SubMsgMutable2 sseq2[] = { { .submsg_field1 = 2001, .submsg_field2 = { 2002, 2003, 2004 } }, { .submsg_field1 = 2005, .submsg_field2 = { 2006, 2007, 2008 } }, { .submsg_field1 = 2009, .submsg_field2 = { 2010, 2011, 2012 } } };
  dds_sequence_TestIdl_SubMsgMutable2 seq2 = { ._length = 3, ._maximum = 3, ._buffer = ddsrt_memdup (sseq2, 3 * sizeof (TestIdl_SubMsgMutable2)) };
  TestIdl_MsgMutable2 msg = {
      .msg_field1 = 101,
      .msg_field2 = 102,
      .msg_field3 = { .submsg_field1 = 103, .submsg_field2 = { 104, 105, 106 } },
      .msg_field4 = { { .submsg_field1 = 1010, .submsg_field2 = { 1011, 1012, 1013 } }, { .submsg_field1 = 1014, .submsg_field2 = { 1015, 1016, 1017 } } },
      .msg_field6 = -106,
      .msg_field7 = 104.1,
      .msg_field9 = { .submsg_field1 = 109, .submsg_field2 = { 1010, 1011, 1012 } },
      .msg_field10 = seq,
      .msg_field11 = 254,
      .msg_field12 = seq2,
  };
  return ddsrt_memdup (&msg, sizeof (TestIdl_MsgMutable2));
}

static bool sample_equal_mutable1_intseq (uint32_t *seq1, uint32_t *seq2, uint32_t len)
{
  for (uint32_t n = 0; n < len; n++)
    if (seq1[n] != seq2[n])
      return false;
  return true;
}

static bool sample_equal_mutable_TestIdl_SubMsgMutable_seq (dds_sequence_TestIdl_SubMsgMutable1 *s1, dds_sequence_TestIdl_SubMsgMutable2 *s2)
{
  if (s1->_length != s2->_length)
    return false;
  for (uint32_t n = 0; n < s1->_length; n++)
  {
    if (s1->_buffer[n].submsg_field1 != s2->_buffer[n].submsg_field1
      || !sample_equal_mutable1_intseq (s1->_buffer[n].submsg_field2, s2->_buffer[n].submsg_field2, 3))
      return false;
  }
  return true;
}

static bool sample_equal_mutable1 (void *s_wr, void *s_rd)
{
  TestIdl_MsgMutable1 *msg_wr = s_wr;
  TestIdl_MsgMutable2 *msg_rd = s_rd;
  return msg_wr->msg_field1 == msg_rd->msg_field1
    && msg_wr->msg_field2 == msg_rd->msg_field2
    && msg_wr->msg_field3.submsg_field1 == msg_rd->msg_field3.submsg_field1 && sample_equal_mutable1_intseq (msg_wr->msg_field3.submsg_field2, msg_rd->msg_field3.submsg_field2, 3)
    && msg_wr->msg_field4[0].submsg_field1 == msg_rd->msg_field4[0].submsg_field1 && sample_equal_mutable1_intseq (msg_wr->msg_field4[0].submsg_field2, msg_rd->msg_field4[0].submsg_field2, 3)
      && msg_wr->msg_field4[1].submsg_field1 == msg_rd->msg_field4[1].submsg_field1 && sample_equal_mutable1_intseq (msg_wr->msg_field4[1].submsg_field2, msg_rd->msg_field4[1].submsg_field2, 3)
    && msg_rd->msg_field6 == 0
    && msg_wr->msg_field7 == msg_rd->msg_field7
    && msg_rd->msg_field9.submsg_field1 == 0 && msg_rd->msg_field9.submsg_field2[0] == 0 && msg_rd->msg_field9.submsg_field2[1] == 0 && msg_rd->msg_field9.submsg_field2[2] == 0
    && msg_wr->msg_field10._length == msg_rd->msg_field10._length
    && sample_equal_mutable_TestIdl_SubMsgMutable_seq (&msg_wr->msg_field10, &msg_rd->msg_field10)
    && msg_wr->msg_field11 == msg_rd->msg_field11
    && msg_rd->msg_field12._length == 0
  ;
}

static bool sample_equal_mutable2 (void *s_wr, void *s_rd)
{
  TestIdl_MsgMutable2 *msg_wr = s_wr;
  TestIdl_MsgMutable1 *msg_rd = s_rd;
  return msg_wr->msg_field1 == msg_rd->msg_field1
    && msg_wr->msg_field2 == msg_rd->msg_field2
    && msg_wr->msg_field3.submsg_field1 == msg_rd->msg_field3.submsg_field1 && sample_equal_mutable1_intseq (msg_wr->msg_field3.submsg_field2, msg_rd->msg_field3.submsg_field2, 3)
    && msg_wr->msg_field4[0].submsg_field1 == msg_rd->msg_field4[0].submsg_field1 && sample_equal_mutable1_intseq (msg_wr->msg_field4[0].submsg_field2, msg_rd->msg_field4[0].submsg_field2, 3)
      && msg_wr->msg_field4[1].submsg_field1 == msg_rd->msg_field4[1].submsg_field1 && sample_equal_mutable1_intseq (msg_wr->msg_field4[1].submsg_field2, msg_rd->msg_field4[1].submsg_field2, 3)
    && msg_rd->msg_field5 == 0
    && msg_wr->msg_field7 == msg_rd->msg_field7
    && msg_rd->msg_field8.submsg_field1 == 0 && msg_rd->msg_field8.submsg_field2[0] == 0 && msg_rd->msg_field8.submsg_field2[1] == 0 && msg_rd->msg_field8.submsg_field2[2] == 0
    && msg_wr->msg_field10._length == msg_rd->msg_field10._length
    && sample_equal_mutable_TestIdl_SubMsgMutable_seq (&msg_rd->msg_field10, &msg_wr->msg_field10)
    && msg_wr->msg_field11 == msg_rd->msg_field11
  ;
}

static void sample_free_mutable (TestIdl_MsgMutable1 *s1, TestIdl_MsgMutable2 *s2)
{
  ddsrt_free (s1->msg_field10._buffer);
  ddsrt_free (s2->msg_field10._buffer);
  ddsrt_free (s2->msg_field12._buffer);
  ddsrt_free (s1);
  ddsrt_free (s2);
}

static void sample_free_mutable1 (void *s_wr, void *s_rd)
{
  sample_free_mutable (s_wr, s_rd);
}

static void sample_free_mutable2 (void *s_wr, void *s_rd)
{
  sample_free_mutable (s_rd, s_wr);
}


/**********************************************
 * Generic implementation and tests
 **********************************************/

static dds_entity_t d1, d2, tp1, tp2, dp1, dp2, rd, wr;

static void cdrstream_init (void)
{
  char * conf = ddsrt_expand_envvars (DDS_CONFIG, DDS_DOMAINID1);
  d1 = dds_create_domain (DDS_DOMAINID1, conf);
  CU_ASSERT_GT_FATAL (d1, 0);
  ddsrt_free (conf);
  conf = ddsrt_expand_envvars (DDS_CONFIG, DDS_DOMAINID2);
  d2 = dds_create_domain (DDS_DOMAINID2, conf);
  CU_ASSERT_GT_FATAL (d2, 0);
  ddsrt_free (conf);

  dp1 = dds_create_participant (DDS_DOMAINID1, NULL, NULL);
  CU_ASSERT_GT_FATAL (dp1, 0);
  dp2 = dds_create_participant (DDS_DOMAINID2, NULL, NULL);
  CU_ASSERT_GT_FATAL (dp2, 0);
}

static void entity_init (const dds_topic_descriptor_t *desc, dds_data_representation_id_t data_representation, bool exp_rd_wr_fail)
{
  char topicname[100];
  create_unique_topic_name ("ddsc_cdrstream", topicname, sizeof topicname);

  tp1 = dds_create_topic (dp1, desc, topicname, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp1, 0);
  tp2 = dds_create_topic (dp2, desc, topicname, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp2, 0);

  dds_qos_t *qos = dds_create_qos ();
  dds_qset_history(qos, DDS_HISTORY_KEEP_ALL, DDS_LENGTH_UNLIMITED);
  dds_qset_durability(qos, DDS_DURABILITY_TRANSIENT_LOCAL);
  dds_qset_reliability(qos, DDS_RELIABILITY_RELIABLE, DDS_INFINITY);
  dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { data_representation });

  rd = dds_create_reader (dp2, tp2, qos, NULL);
  CU_ASSERT_FATAL ((!exp_rd_wr_fail && rd > 0) || (exp_rd_wr_fail && rd <= 0));
  wr = dds_create_writer (dp1, tp1, qos, NULL);
  CU_ASSERT_FATAL ((!exp_rd_wr_fail && wr > 0) || (exp_rd_wr_fail && wr <= 0));
  if (!exp_rd_wr_fail)
    sync_reader_writer (dp2, rd, dp1, wr);
  dds_delete_qos (qos);
}

static void cdrstream_fini (void)
{
  dds_delete (d1);
  dds_delete (d2);
}

#define D(n) TestIdl_Msg ## n ## _desc
#define E(n) sample_empty_ ## n
#define I(n) sample_init_ ## n
#define K(n) keys_equal_ ## n
#define C(n) sample_equal_ ## n
#define F(n) sample_free_ ## n

CU_Test (ddsc_cdrstream, ser_des, .init = cdrstream_init, .fini = cdrstream_fini)
{
  const struct {
    const char *descr;
    bool test_xcdr1;
    const dds_topic_descriptor_t *desc;
    sample_empty sample_empty_fn;
    sample_init sample_init_fn;
    keys_equal keys_equal_fn;
    sample_equal sample_equal_fn;
    sample_free sample_free_fn;
  } tests[] = {
    { "nested structs", true, &D(Nested), 0, I(nested), 0,C(nested), F(nested) },
    { "string types", true, &D(Str), 0, I(str), 0, C(str), F(str) },
    { "unions", true, &D(Union), 0, I(union), 0, C(union), F(union) },
    { "recursive", true, &D(Recursive), 0, I(recursive), 0, C(recursive), F(recursive) },
    { "appendable", false, &D(Appendable), 0, I(appendable), 0, C(appendable), F(appendable) },
    { "keys nested", false, &D(KeysNested), E(keysnested), I(keysnested), K(keysnested), C(keysnested), F(keysnested) },
    { "arrays", true, &D(Arr), 0, I(arr), 0, C(arr), F(arr) },
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    for (uint32_t x = 0; x <= (tests[i].test_xcdr1 ? 1u : 0u); x++)
    {
      dds_return_t ret;
      tprintf ("Running test ser_des: %s, XCDR%d\n", tests[i].descr, x ? 1 : 2);

      entity_init (tests[i].desc, x ? DDS_DATA_REPRESENTATION_XCDR1 : DDS_DATA_REPRESENTATION_XCDR2, false);
      dds_set_status_mask (rd, DDS_DATA_AVAILABLE_STATUS);
      dds_entity_t ws = dds_create_waitset (dp2);
      ret = dds_waitset_attach (ws, rd, rd);
      CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);

      void * msg = tests[i].sample_init_fn ();

      ret = dds_write (wr, msg);
      CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
      if (tests[i].desc->m_nkeys > 0)
      {
        assert (tests[i].sample_empty_fn);
        assert (tests[i].keys_equal_fn);
        void * key_data = tests[i].sample_empty_fn ();
        dds_instance_handle_t ih = dds_lookup_instance (wr, msg);
        CU_ASSERT_NEQ_FATAL (ih, 0);
        ret = dds_instance_get_key(wr, ih, key_data);
        CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
        bool eq = tests[i].keys_equal_fn (msg, key_data);
        CU_ASSERT_FATAL (eq);
        tests[i].sample_free_fn (key_data);
      }

      dds_attach_t triggered;
      ret = dds_waitset_wait (ws, &triggered, 1, DDS_SECS(5));
      CU_ASSERT_EQ_FATAL (ret, 1);

      void * rds[1] = { NULL };
      dds_sample_info_t si[1];
      ret = dds_read (rd, rds, si, 1, 1);
      CU_ASSERT_EQ_FATAL (ret, 1);
      bool eq = tests[i].sample_equal_fn (msg, rds[0]);
      CU_ASSERT_FATAL (eq);
      dds_return_loan (rd, rds, 1);

      /* In case type has keys, write a dispose so that write key
        and read key code from cdrstream serializer is used */
      if (tests[i].desc->m_nkeys > 0)
      {
        ret = dds_dispose (wr, msg);
        CU_ASSERT_EQ_FATAL (ret, 0);
        ret = dds_waitset_wait (ws, &triggered, 1, DDS_SECS(5));
        CU_ASSERT_EQ_FATAL (ret, 1);
        ret = dds_read (rd, rds, si, 1, 1);
        CU_ASSERT_EQ_FATAL (ret, 1);
        CU_ASSERT_EQ_FATAL (si->instance_state, DDS_NOT_ALIVE_DISPOSED_INSTANCE_STATE);
        dds_return_loan (rd, rds, 1);
      }

      // cleanup
      tests[i].sample_free_fn (msg);
    }
  }
}

#define NUM_SAMPLES 10
CU_Test (ddsc_cdrstream, ser_des_multiple, .init = cdrstream_init, .fini = cdrstream_fini)
{
  const struct {
    const char *descr;
    bool test_xcdr1;
    const dds_topic_descriptor_t *desc;
    sample_init sample_init_fn;
    sample_equal sample_equal_fn;
    sample_free sample_free_fn;
  } tests[] = {
    { "nested structs", true, &D(Nested), I(nested), C(nested), F(nested) },
    { "string types", true, &D(Str), I(str), C(str), F(str) },
    { "unions", true, &D(Union), I(union), C(union), F(union) },
    { "recursive", true, &D(Recursive), I(recursive), C(recursive), F(recursive) },
    { "appendable", false, &D(Appendable), I(appendable), C(appendable), F(appendable) },
    { "keys nested", false, &D(KeysNested), I(keysnested), C(keysnested), F(keysnested) },
    { "arrays", true, &D(Arr), I(arr), C(arr), F(arr) },
    { "ext", true, &D(Ext), I(ext), C(ext), F(ext) },
    { "opt", true, &D(Opt), I(opt), C(opt), F(opt) }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    for (uint32_t x = 0; x <= (tests[i].test_xcdr1 ? 1u : 0u); x++)
    {
      dds_return_t ret;
      tprintf ("Running test ser_des_multiple: %s, XCDR%d\n", tests[i].descr, x ? 1 : 2);

      entity_init (tests[i].desc, x ? DDS_DATA_REPRESENTATION_XCDR1 : DDS_DATA_REPRESENTATION_XCDR2, false);

      void * rds[1] = { NULL };
      for (int n = 0; n < NUM_SAMPLES; n++)
      {
        void * msg = tests[i].sample_init_fn ();
        ret = dds_write (wr, msg);
        CU_ASSERT_EQ_FATAL (ret, DDS_RETCODE_OK);
        while (ret <= 0)
        {
          dds_sample_info_t si[1];
          if ((ret = dds_take (rd, rds, si, 1, 1)) > 0)
          {
            CU_ASSERT_EQ_FATAL (ret, 1);
            bool eq = tests[i].sample_equal_fn (msg, rds[0]);
            CU_ASSERT_FATAL (eq);
          }
          else
            dds_sleepfor (DDS_MSECS (10));
        }
        tests[i].sample_free_fn (msg);
      }
      dds_return_loan (rd, rds, 1);
    }
  }
}
#undef NUM_SAMPLES

CU_Test (ddsc_cdrstream, appendable_mutable, .init = cdrstream_init, .fini = cdrstream_fini)
{
  const struct {
    const char *descr;
    bool test_xcdr1;
    const dds_topic_descriptor_t *d1;
    const dds_topic_descriptor_t *d2;
    sample_init i1;
    sample_init i2;
    sample_equal e1;
    sample_equal e2;
    sample_free2 f1;
    sample_free2 f2;
  } tests[] = {
    { "appendable struct", true, &D(AppendStruct1), &D(AppendStruct2), I(appendstruct1), I(appendstruct2), C(appendstruct1), C(appendstruct2), F(appendstruct), F(appendstruct) },
    { "appendable defaults", true, &D(AppendDefaults1), &D(AppendDefaults2), I(appenddefaults1), I(appenddefaults2), C(appenddefaults1), C(appenddefaults2), F(appenddefaults1), F(appenddefaults2) },
    { "mutable", true, &D(Mutable1), &D(Mutable2), I(mutable1), I(mutable2), C(mutable1), C(mutable2), F(mutable1), F(mutable2) }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    for (uint32_t x = 0; x <= (tests[i].test_xcdr1 ? 1u : 0u); x++)
    {
      for (int t = 0; t <= 1; t++)
      {
        tprintf ("Running test appendable_mutable: %s, XCDR%d, (run %d/2)\n", tests[i].descr, x ? 1 : 2, t + 1);

        const dds_topic_descriptor_t *topic_desc_wr = t ? tests[i].d2 : tests[i].d1;
        const dds_topic_descriptor_t *topic_desc_rd = t ? tests[i].d1 : tests[i].d2;

        /* Write data */
        dds_ostream_t os;
        os.m_buffer = NULL;
        os.m_index = 0;
        os.m_size = 0;
        os.m_xcdr_version = x ? DDSI_RTPS_CDR_ENC_VERSION_1 : DDSI_RTPS_CDR_ENC_VERSION_2;

        struct dds_cdrstream_desc desc_wr;
        dds_cdrstream_desc_from_topic_desc (&desc_wr, topic_desc_wr);
        const uint32_t supported_representations_wr = dds_stream_supported_data_representations (desc_wr.ops.ops);
        CU_ASSERT (x == 0 || (supported_representations_wr & DDS_DATA_REPRESENTATION_FLAG_XCDR1));

        void * msg_wr = t ? tests[i].i2 () : tests[i].i1 ();
        bool ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, msg_wr, &desc_wr);
        CU_ASSERT_FATAL (ret);

        /* Read data */
        dds_istream_t is;
        is.m_buffer = os.m_buffer;
        is.m_index = 0;
        is.m_size = os.m_index;
        is.m_xcdr_version = os.m_xcdr_version;

        struct dds_cdrstream_desc desc_rd;
        dds_cdrstream_desc_from_topic_desc (&desc_rd, topic_desc_rd);
        const uint32_t supported_representations_rd = dds_stream_supported_data_representations (desc_rd.ops.ops);
        CU_ASSERT (x == 0 || (supported_representations_rd & DDS_DATA_REPRESENTATION_FLAG_XCDR1));

        uint32_t act_size;
        void *cdr_copy = ddsrt_memdup (os.m_buffer, os.m_index);
        const enum dds_stream_normalize_result res = dds_stream_normalize (cdr_copy, os.m_index, false, os.m_xcdr_version, &desc_rd, false, &act_size);
        CU_ASSERT_FATAL (res == DDS_STREAM_NORMALIZE_SUCCESS);
        ddsrt_free (cdr_copy);

        void *msg_rd = ddsrt_calloc (1, desc_rd.size);
        dds_stream_read_sample (&is, msg_rd, &dds_cdrstream_default_allocator, &desc_rd);

        /* Check for expected result */
        bool eq = t ? tests[i].e2 (msg_wr, msg_rd) : tests[i].e1 (msg_wr, msg_rd);
        CU_ASSERT_FATAL (eq);

        /* print result */
        char buf[5000];
        is.m_index = 0;
        dds_stream_print_sample (&is, &desc_rd, buf, 5000);
        tprintf ("read sample: %s\n\n", buf);

        // cleanup
        t ? tests[i].f2 (msg_wr, msg_rd) : tests[i].f1 (msg_wr, msg_rd);
        dds_free (os.m_buffer);
        dds_cdrstream_desc_fini (&desc_wr, &dds_cdrstream_default_allocator);
        dds_cdrstream_desc_fini (&desc_rd, &dds_cdrstream_default_allocator);
      } // wr/rd topic
    } // xcdr1/2
  } // iterate over tests
}

static dds_topic_descriptor_t topic_descriptor_without_type_information (const dds_topic_descriptor_t *src)
{
  return (dds_topic_descriptor_t) {
    .m_size = src->m_size,
    .m_align = src->m_align,
    .m_flagset = src->m_flagset & ~DDS_TOPIC_XTYPES_METADATA,
    .m_nkeys = src->m_nkeys,
    .m_typename = src->m_typename,
    .m_keys = src->m_keys,
    .m_nops = src->m_nops,
    .m_ops = src->m_ops,
    .m_meta = src->m_meta,
    .restrict_data_representation = src->restrict_data_representation
  };
}

CU_TheoryDataPoints (ddsc_cdrstream, appendable_omitted_member) = {
  CU_DataPoints (dds_data_representation_id_t, DDS_DATA_REPRESENTATION_XCDR1, DDS_DATA_REPRESENTATION_XCDR1,
    DDS_DATA_REPRESENTATION_XCDR2, DDS_DATA_REPRESENTATION_XCDR2),
  CU_DataPoints (bool, false, true, false, true)
};

CU_Theory ((dds_data_representation_id_t representation, bool padded), ddsc_cdrstream, appendable_omitted_member,
  .init = cdrstream_init, .fini = cdrstream_fini)
{
  /* Separate domains force the sample through serialization and reception. */
  char topicname[100];
  create_unique_topic_name ("appendable_omitted_member", topicname, sizeof (topicname));
  const dds_topic_descriptor_t *wrdesc_src = padded ? &CdrStreamAppendable_padded_narrow_desc : &CdrStreamAppendable_narrow_desc;
#ifdef DDS_HAS_TYPE_DISCOVERY
  dds_topic_descriptor_t wrdesc = *wrdesc_src;
  dds_topic_descriptor_t rddesc = padded ? CdrStreamAppendable_padded_wide_desc : CdrStreamAppendable_wide_desc;
#else
  /* Each domain knows only its own type. Without type discovery, omit the
     metadata so matching uses the common type name instead of unresolved IDs. */
  dds_topic_descriptor_t wrdesc = topic_descriptor_without_type_information (wrdesc_src);
  dds_topic_descriptor_t rddesc = topic_descriptor_without_type_information (
    padded ? &CdrStreamAppendable_padded_wide_desc : &CdrStreamAppendable_wide_desc);
#endif
  rddesc.m_typename = wrdesc.m_typename;
  tp1 = dds_create_topic (dp1, &wrdesc, topicname, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp1, 0);
  tp2 = dds_create_topic (dp2, &rddesc, topicname, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp2, 0);
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (5));
  dds_qset_data_representation (qos, 1, &representation);
  rd = dds_create_reader (dp2, tp2, qos, NULL);
  CU_ASSERT_GT_FATAL (rd, 0);
  wr = dds_create_writer (dp1, tp1, qos, NULL);
  CU_ASSERT_GT_FATAL (wr, 0);
  dds_delete_qos (qos);
  sync_reader_writer (dp2, rd, dp1, wr);

  dds_entity_t cond = dds_create_readcondition (rd, DDS_ANY_STATE);
  CU_ASSERT_GT_FATAL (cond, 0);
  dds_entity_t ws = dds_create_waitset (dp2);
  CU_ASSERT_GT_FATAL (ws, 0);
  CU_ASSERT_EQ_FATAL (dds_waitset_attach (ws, cond, 1), DDS_RETCODE_OK);
  const CdrStreamAppendable_narrow sample = { .m1 = 0x12345678 };
  const CdrStreamAppendable_padded_narrow padded_sample = { .m1 = 0x12345678, .m2 = 0x5a };
  CU_ASSERT_EQ_FATAL (dds_write (wr, padded ? (const void *) &padded_sample : (const void *) &sample), DDS_RETCODE_OK);
  dds_attach_t triggered;
  CU_ASSERT_EQ_FATAL (dds_waitset_wait (ws, &triggered, 1, DDS_SECS (5)), 1);

  struct ddsi_serdata *serdata;
  dds_sample_info_t info;
  CU_ASSERT_EQ_FATAL (dds_readcdr (rd, &serdata, 1, &info, DDS_ANY_STATE), 1);
  CU_ASSERT_FATAL (info.valid_data);
  struct dds_serdata_default *data = (struct dds_serdata_default *) serdata;
  CU_ASSERT_EQ_FATAL (ddsrt_fromBE2u (data->hdr.options) & DDS_CDR_HDR_PADDING_MASK, padded ? 3 : 0);
  /* Give any unused capacity a non-default value, independently of allocator
     contents. Leave the payload and its encapsulation padding unchanged. */
  memset (data->data + data->pos, 0x5a, data->size - data->pos);
  ddsi_serdata_unref (serdata);

  CdrStreamAppendable_wide received = { .m1 = -1, .m2 = -1 };
  CdrStreamAppendable_padded_wide padded_received = { .m1 = -1, .m2 = 0xff, .m3 = -1 };
  void *samples[] = { padded ? (void *) &padded_received : (void *) &received };
  CU_ASSERT_EQ_FATAL (dds_take (rd, samples, &info, 1, 1), 1);
  CU_ASSERT_FATAL (info.valid_data);
  if (padded)
  {
    CU_ASSERT_EQ (padded_received.m1, padded_sample.m1);
    CU_ASSERT_EQ (padded_received.m2, padded_sample.m2);
    CU_ASSERT_EQ (padded_received.m3, 0);
  }
  else
  {
    CU_ASSERT_EQ (received.m1, sample.m1);
    CU_ASSERT_EQ (received.m2, 0);
  }
}

#undef D
#undef E
#undef I
#undef K
#undef C
#undef F

/* A writer matched by type name alone, because it has no type information,
   can be of a type that is narrower or wider than the reader's. Matching
   cannot check that, so the reader checks the data: with prevent_type_widening
   it drops samples that lack a member of its type, and with
   DISALLOW_TYPE_COERCION also samples that have members its type lacks.
   Readers that allow type coercion get the default value for a missing
   member and ignore an unknown one. */
CU_TheoryDataPoints (ddsc_cdrstream, type_name_match_refuse) = {
  CU_DataPoints (bool, false, false, true, true),
  CU_DataPoints (dds_data_representation_id_t, DDS_DATA_REPRESENTATION_XCDR1, DDS_DATA_REPRESENTATION_XCDR2,
    DDS_DATA_REPRESENTATION_XCDR1, DDS_DATA_REPRESENTATION_XCDR2)
};

CU_Theory ((bool mutable_type, dds_data_representation_id_t representation), ddsc_cdrstream, type_name_match_refuse,
  .init = cdrstream_init, .fini = cdrstream_fini, .timeout = 60)
{
  char topicname[100];
  create_unique_topic_name ("type_name_match_refuse", topicname, sizeof (topicname));
  const dds_topic_descriptor_t *rddesc = mutable_type ? &CdrStreamTypeName_m_desc : &CdrStreamTypeName_a_desc;
  const dds_topic_descriptor_t *wrdescs_src[] = {
    mutable_type ? &CdrStreamTypeName_mn_desc : &CdrStreamTypeName_an_desc,
    rddesc,
    mutable_type ? &CdrStreamTypeName_mw_desc : &CdrStreamTypeName_aw_desc
  };
  enum { NARROWER, SAME, WIDER, NWR };
  enum { ALLOW, WIDENING, DISALLOW, NRD };
  // whether each reader receives the samples of each writer
  static const bool delivered[NRD][NWR] = {
    [ALLOW] = { true, true, true },
    [WIDENING] = { false, true, true },
    [DISALLOW] = { false, true, false }
  };

  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (5));
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, DDS_LENGTH_UNLIMITED);
  dds_qset_data_representation (qos, 2, (dds_data_representation_id_t[]) { DDS_DATA_REPRESENTATION_XCDR1, DDS_DATA_REPRESENTATION_XCDR2 });
  tp2 = dds_create_topic (dp2, rddesc, topicname, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp2, 0);
  dds_entity_t rds[NRD], conds[NRD], wss[NRD];
  for (int r = 0; r < NRD; r++)
  {
    switch (r)
    {
      case ALLOW: dds_qset_type_consistency (qos, DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, true, true, false, false, false); break;
      case WIDENING: dds_qset_type_consistency (qos, DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION, true, true, false, true, false); break;
      case DISALLOW: dds_qset_type_consistency (qos, DDS_TYPE_CONSISTENCY_DISALLOW_TYPE_COERCION, false, false, false, true, false); break;
    }
    rds[r] = dds_create_reader (dp2, tp2, qos, NULL);
    CU_ASSERT_GT_FATAL (rds[r], 0);
    conds[r] = dds_create_readcondition (rds[r], DDS_ANY_STATE);
    CU_ASSERT_GT_FATAL (conds[r], 0);
    wss[r] = dds_create_waitset (dp2);
    CU_ASSERT_GT_FATAL (wss[r], 0);
    CU_ASSERT_EQ_FATAL (dds_waitset_attach (wss[r], conds[r], 0), DDS_RETCODE_OK);
  }

  // the writers remain, so that the instance does not become not-alive and
  // give the readers an invalid sample
  dds_qset_data_representation (qos, 1, &representation);
  dds_entity_t pps[NWR];
  for (int w = 0; w < NWR; w++)
  {
    tprintf ("writer %d\n", w);
    // each writer in a participant of its own, as each has a type of its own
    const dds_entity_t pp = pps[w] = dds_create_participant (DDS_DOMAINID1, NULL, NULL);
    CU_ASSERT_GT_FATAL (pp, 0);
    dds_topic_descriptor_t wrdesc = topic_descriptor_without_type_information (wrdescs_src[w]);
    wrdesc.m_typename = rddesc->m_typename;
    const dds_entity_t tp = dds_create_topic (pp, &wrdesc, topicname, NULL, NULL);
    CU_ASSERT_GT_FATAL (tp, 0);
    const dds_entity_t wrw = dds_create_writer (pp, tp, qos, NULL);
    CU_ASSERT_GT_FATAL (wrw, 0);
    for (int r = 0; r < NRD; r++)
      sync_reader_writer (dp2, rds[r], pp, wrw);
    /* matching the first reader satisfies sync_reader_writer for the others,
       and the writer does not send samples written before it matches a
       reader to that reader */
    dds_publication_matched_status_t pm;
    const dds_time_t tend = dds_time () + DDS_SECS (10);
    dds_return_t rc;
    while ((rc = dds_get_publication_matched_status (wrw, &pm)) == DDS_RETCODE_OK && pm.current_count < NRD && dds_time () < tend)
      dds_sleepfor (DDS_MSECS (10));
    CU_ASSERT_EQ_FATAL (rc, DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (pm.current_count, NRD);

    // all types start with m1, m2 and m3, as far as they have them
    const int32_t sample[3] = { 11 + 10 * w, 12 + 10 * w, 13 + 10 * w };
    CU_ASSERT_EQ_FATAL (dds_write (wrw, sample), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_wait_for_acks (wrw, DDS_SECS (10)), DDS_RETCODE_OK);
    for (int r = 0; r < NRD; r++)
    {
      dds_attach_t triggered;
      const dds_return_t n = dds_waitset_wait (wss[r], &triggered, 1, delivered[r][w] ? DDS_SECS (10) : DDS_MSECS (500));
      CU_ASSERT_EQ (n, delivered[r][w] ? 1 : 0);
      int32_t received[2] = { -1, -1 };
      void *ptrs[1] = { received };
      dds_sample_info_t info;
      const dds_return_t ntaken = dds_take (rds[r], ptrs, &info, 1, 1);
      CU_ASSERT_EQ_FATAL (ntaken, delivered[r][w] ? 1 : 0);
      if (ntaken == 1)
      {
        CU_ASSERT_FATAL (info.valid_data);
        CU_ASSERT_EQ (received[0], sample[0]);
        CU_ASSERT_EQ (received[1], (w == NARROWER) ? 0 : sample[1]);
      }
    }
  }
  for (int w = 0; w < NWR; w++)
    CU_ASSERT_EQ (dds_delete (pps[w]), DDS_RETCODE_OK);
  dds_delete_qos (qos);
}

CU_Test (ddsc_cdrstream, descriptor_flag_initializer)
{
  /* The first three initializers are pointers. The fourth selects enum defaults. */
  const struct dds_cdrstream_desc_mid_table table = { NULL, NULL, NULL, true, .has_empty_key_external = false };
  CU_ASSERT (table.has_special_defaults != 0);
  CU_ASSERT (table.keyhash_needs_projection == 0);
  CU_ASSERT (table.has_keyholder_layouts == 0);
  CU_ASSERT (table.keyhash_order_unknown == 0);
  CU_ASSERT (table.has_empty_key_external == 0);
}

#define D(n) (&MinXcdrVersion_ ## n ## _desc)
CU_Test (ddsc_cdrstream, supported_data_representations)
{
  enum { XCDR12_REP = DDS_DATA_REPRESENTATION_FLAG_XCDR1 | DDS_DATA_REPRESENTATION_FLAG_XCDR2 };
  static const struct {
    const dds_topic_descriptor_t *desc;
    uint32_t supported_representations;
  } tests[] = {
    { D(t), XCDR12_REP },
    { D(t_nested), XCDR12_REP },
    { D(t_inherit), XCDR12_REP },
    { D(t_opt), XCDR12_REP },
    { D(t_ext), XCDR12_REP },
    { D(t_append), XCDR12_REP },
    { D(t_append_u), XCDR12_REP },
    { D(t_append_nested), DDS_DATA_REPRESENTATION_FLAG_XCDR2 },
    { D(t_append_nested_opt), XCDR12_REP },
    { D(t_mut_append), XCDR12_REP },
    { D(t_mut_append_nested), DDS_DATA_REPRESENTATION_FLAG_XCDR2 },
    { D(t_u_nested_append), DDS_DATA_REPRESENTATION_FLAG_XCDR2 },
    { D(t_append_nested_u), DDS_DATA_REPRESENTATION_FLAG_XCDR2 },
    { D(t_append_opt), XCDR12_REP },
    { D(t_append_opt_u), XCDR12_REP },
    { D(t_append_seq), DDS_DATA_REPRESENTATION_FLAG_XCDR2 },
    { D(t_append_bseq), DDS_DATA_REPRESENTATION_FLAG_XCDR2 },
    { D(t_append_arr), DDS_DATA_REPRESENTATION_FLAG_XCDR2 },
    { D(t_mut), XCDR12_REP },
    { D(t_nested_mut), XCDR12_REP },
    { D(t_nested_opt), XCDR12_REP }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf("running test for desc: %s\n", tests[i].desc->m_typename);
    cdrstream_init ();
    CU_ASSERT_EQ_FATAL (dds_stream_supported_data_representations (tests[i].desc->m_ops), tests[i].supported_representations);

    entity_init (tests[i].desc, DDS_DATA_REPRESENTATION_XCDR1, !(tests[i].supported_representations & DDS_DATA_REPRESENTATION_FLAG_XCDR1));
    entity_init (tests[i].desc, DDS_DATA_REPRESENTATION_XCDR2, false);
    cdrstream_fini ();
  }
}
#undef D


#define D(n) (&CdrStreamOptimize_ ## n ## _desc)
CU_Test (ddsc_cdrstream, check_optimize)
{
  static const struct {
    const dds_topic_descriptor_t *desc;
    size_t opt_size_xcdr1;
    size_t opt_size_xcdr2;
    const char *description;
  } tests[] = {
    { D(t1),     4,    4, "final type" },
    { D(t1_a),   0,    0, "appendable type: has DHEADER in CDR" },
    { D(t1_m),   0,    0, "mutable type: has EMHEADER and DHEADERS" },
    { D(t2),    16,    0, "XCDR2 uses 4 byte padding for 64-bits type, does not match memory layout" },
    { D(t3),     0,    0, "external field is pointer type" },
    { D(t4),     5,    5, "nested struct (aligned at 4 byte) at offset 0 can be optimized" },
    { D(t4a),   13,   13, "2 nested structs, alignment in CDR equal to memory alignment" },
    { D(t4b),   29,   29, "2 levels of nesting, also using same alignment in CDR and memory" },
    { D(t5),    16,    0, "XCDR2 uses 4 byte alignment for 64 bits types" },
    { D(t5a),    0,    0, "array of non-primitive type is currently not optimized (FIXME: could be optimized for XCDR1?)" },
    { D(t6),    16,   16, "CDR and memory have equal alignment" },
    { D(t6a),    0,    0, "CDR and memory have equal alignment but boolean prevents optimization" },
    { D(t7),     0,    0, "field f2 is 1-byte aligned in CDR (because of 1-byte type in nested type), but 2-byte in memory" },
    { D(t8),     0,    0, "type of f2 is appendable" },
    { D(t9),     0,    0, "bitmask array, not all bits named (and dheader in v2)" },
    { D(t10),   12,    0, "enum (bit bound 32) array (dheader in v2)" },
    { D(t11),  410,  410, "final type with array" },
    { D(t11a),   0,    0, "final type with array but boolean prevents optimization" },
    { D(t12),    0,    0, "32 bits bitmask, not all bits named" },
    { D(t13),    0,    0, "8 bit bitmask, not all bits named" },
    { D(t14),    0,    0, "64 bits bitmask, not all bits named" },
    { D(t15),  100,  100, "2 levels of nesting with array in inner type" },
    { D(t16),    0,    0, "string member is ptr" },
    { D(t17),    0,    0, "string array is array of ptrs" },
    { D(t18),    0,    0, "sequence has ptr" },
    { D(t19),    0,    0, "external member is ptr" },
    { D(t20),    0,    0, "external array is ptr" },
    { D(t21),    0,    0, "8 bit enum maps to 32 bits enum in memory" },
    { D(t22),    0,    0, "16 bits enum maps to 32 bits enum in memory" },
    { D(t23),    0,    0, "external nested struct is ptr" },
    { D(t24),    0,    0, "external memner in nested struct" },
    { D(t25),    0,    0, "union type currently not optimized" },
    { D(t26),    0,    0, "union type member currently not optimized" },
    { D(t27),   16,    0, "inheritance, base members before derived type members, xcdr2 has 4 byte alignment for long long" },
    { D(t28),    0,    0, "array of booleans" },
    { D(t29),    0,    0, "boolean in extended struct" },
    { D(t30),    0,    0, "boolean in base struct" },
    { D(t31),   24,   24, "nested struct reached by a backward jump" },
    { D(t32),    0,    0, "empty appendable struct at the start" }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf("running test for desc %s: %s ", tests[i].desc->m_typename, tests[i].description);
    struct dds_cdrstream_desc ddsi_desc = { .ops.nops = tests[i].desc->m_nops, .ops.ops = (uint32_t *) tests[i].desc->m_ops, .size = tests[i].desc->m_size };
    size_t opt1 = dds_stream_check_optimize (&ddsi_desc, XCDR1);
    size_t opt2 = dds_stream_check_optimize (&ddsi_desc, XCDR2);
    printf ("(opt cdr1: %zu, cdr2: %zu)\n", opt1, opt2);
    fflush (stdout);
    CU_ASSERT_EQ_FATAL (opt1, tests[i].opt_size_xcdr1);
    CU_ASSERT_EQ_FATAL (opt2, tests[i].opt_size_xcdr2);
  }
}
#undef D


/* A nested struct of which the ops were emitted for an earlier member is
   reached by a backward jump, and is as much part of the copied sample as
   one reached by a forward jump: the bytes written by copying and those
   written by following the ops must be the same, and read back the same */
CU_Test (ddsc_cdrstream, check_optimize_backward_jump)
{
  static const CdrStreamOptimize_t31 sample = { .p = { 1, 2 }, .s = { .a = { 3, 4 }, .b = { 5, 6 } } };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamOptimize_t31_desc), DDS_RETCODE_OK);
  const size_t opt[2] = { dds_stream_check_optimize (&desc, XCDR1), dds_stream_check_optimize (&desc, XCDR2) };
  CU_ASSERT_EQ (opt[0], sizeof (sample));
  CU_ASSERT_EQ (opt[1], sizeof (sample));
  for (int v = 0; v < 2; v++)
  {
    const enum dds_cdr_enc_version xcdrv = v ? XCDR2 : XCDR1;
    dds_ostream_t os[2];
    for (int copy = 0; copy < 2; copy++)
    {
      desc.opt_size_xcdr1 = copy ? opt[0] : 0;
      desc.opt_size_xcdr2 = copy ? opt[1] : 0;
      dds_ostream_init (&os[copy], a, 0, xcdrv);
      CU_ASSERT_FATAL (dds_stream_write_sample (&os[copy], a, &sample, &desc));
      CU_ASSERT_EQ (os[copy].m_index, sizeof (sample));
      CdrStreamOptimize_t31 read;
      memset (&read, 0xff, sizeof (read));
      dds_istream_t is;
      dds_istream_init_well_formed (&is, os[copy].m_index, os[copy].m_buffer, xcdrv);
      dds_stream_read_sample (&is, &read, a, &desc);
      CU_ASSERT_EQ (is.m_index, os[copy].m_index);
      CU_ASSERT_MEMEQ (&read, sizeof (read), &sample, sizeof (sample));
      dds_istream_fini (&is);
    }
    CU_ASSERT_MEMEQ (os[0].m_buffer, os[0].m_index, os[1].m_buffer, os[1].m_index);
    dds_ostream_fini (&os[0], a);
    dds_ostream_fini (&os[1], a);
  }
  dds_cdrstream_desc_fini (&desc, a);
}

/* Copying memory is limited to nesting through at most 100 backward jumps,
   which only a malformed descriptor that has a struct inside itself takes
   without end, but forward jumps do not count: xN of final structs xk {
   int32 v; x(k-1) n; } for 0 < k <= N, with x0 { int32 v; }, is copied for
   any depth */
CU_Test (ddsc_cdrstream, check_optimize_depth)
{
  enum { N = 150 };
  uint32_t ops[6 * N + 3], *op = ops;
  for (uint32_t k = N; k > 0; k--)
  {
    *op++ = DDS_OP_ADR | DDS_OP_TYPE_4BY;
    *op++ = 0;
    *op++ = DDS_OP_ADR | DDS_OP_TYPE_EXT;
    *op++ = 4;
    *op++ = (3u << 16) | 4u;
    *op++ = DDS_OP_RTS;
  }
  *op++ = DDS_OP_ADR | DDS_OP_TYPE_4BY;
  *op++ = 0;
  *op++ = DDS_OP_RTS;
  struct dds_cdrstream_desc desc;
  memset (&desc, 0, sizeof (desc));
  desc.size = 4 * (N + 1);
  desc.align = 4;
  desc.ops.ops = ops;
  desc.ops.nops = sizeof (ops) / sizeof (ops[0]);
  CU_ASSERT_EQ (dds_stream_check_optimize (&desc, XCDR1), desc.size);
  CU_ASSERT_EQ (dds_stream_check_optimize (&desc, XCDR2), desc.size);

  /* A struct inside itself, through a backward jump to the struct */
  static const uint32_t cycle[] = {
    DDS_OP_ADR | DDS_OP_TYPE_4BY, 0,
    DDS_OP_ADR | DDS_OP_TYPE_EXT, 4, (3u << 16) | (uint16_t) -2,
    DDS_OP_RTS
  };
  desc.size = 8;
  desc.ops.ops = (uint32_t *) cycle;
  desc.ops.nops = sizeof (cycle) / sizeof (cycle[0]);
  CU_ASSERT_EQ (dds_stream_check_optimize (&desc, XCDR1), 0);
  CU_ASSERT_EQ (dds_stream_check_optimize (&desc, XCDR2), 0);

  /* A cycle of K structs s_k { int32 v; s_(k+1) n; } joined by forward
     jumps, of which the last one jumps back to s_0. Going round it over and
     over before noticing would overflow the stack. */
  enum { K = 1000 };
  uint32_t *fwd = ddsrt_malloc ((6 * K) * sizeof (*fwd));
  op = fwd;
  for (uint32_t k = 0; k < K; k++)
  {
    *op++ = DDS_OP_ADR | DDS_OP_TYPE_4BY;
    *op++ = 0;
    *op++ = DDS_OP_ADR | DDS_OP_TYPE_EXT;
    *op++ = 4;
    *op++ = (3u << 16) | (k + 1 < K ? 4u : (uint16_t) -(int32_t) (6 * k + 2));
    *op++ = DDS_OP_RTS;
  }
  desc.ops.ops = fwd;
  desc.ops.nops = 6 * K;
  CU_ASSERT_EQ (dds_stream_check_optimize (&desc, XCDR1), 0);
  CU_ASSERT_EQ (dds_stream_check_optimize (&desc, XCDR2), 0);
  ddsrt_free (fwd);
}

/* Ops for final structs x<k> { int32 v; x<k-1> n; } for 0 < k <= N, with x0
   { int32 v; }, of which the nested types are N deep */
static uint32_t *nested_struct_ops (uint32_t n, uint32_t *nops)
{
  *nops = 6 * n + 3;
  uint32_t *ops = ddsrt_malloc (*nops * sizeof (*ops)), *op = ops;
  for (uint32_t k = 0; k < n; k++)
  {
    *op++ = DDS_OP_ADR | DDS_OP_TYPE_4BY;
    *op++ = 0;
    *op++ = DDS_OP_ADR | DDS_OP_TYPE_EXT;
    *op++ = 4;
    *op++ = (3u << 16) | 4u;
    *op++ = DDS_OP_RTS;
  }
  *op++ = DDS_OP_ADR | DDS_OP_TYPE_4BY;
  *op++ = 0;
  *op++ = DDS_OP_RTS;
  return ops;
}

/* Ops for a ring of N final structs r<k> { int32 v; sequence<r<k+1>> n; },
   of which the last contains a sequence of the first */
struct nested_ring { int32_t v; dds_sequence_t n; };
static uint32_t *nested_ring_ops (uint32_t n, uint32_t *nops)
{
  *nops = 7 * n;
  uint32_t *ops = ddsrt_malloc (*nops * sizeof (*ops)), *op = ops;
  for (uint32_t k = 0; k < n; k++)
  {
    *op++ = DDS_OP_ADR | DDS_OP_TYPE_4BY;
    *op++ = offsetof (struct nested_ring, v);
    *op++ = DDS_OP_ADR | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_STU;
    *op++ = offsetof (struct nested_ring, n);
    *op++ = sizeof (struct nested_ring);
    *op++ = (4u << 16) | ((k + 1 < n) ? 5u : (uint16_t) -(int32_t) (7 * k + 2));
    *op++ = DDS_OP_RTS;
  }
  return ops;
}

/* Ops for mutable structs m<k> : m<k+1> for 0 <= k < N, with m<N> an empty
   mutable struct, so N base types */
static uint32_t *nested_base_ops (uint32_t n, uint32_t *nops)
{
  *nops = 4 * n + 2;
  uint32_t *ops = ddsrt_malloc (*nops * sizeof (*ops)), *op = ops;
  for (uint32_t k = 0; k < n; k++)
  {
    *op++ = DDS_OP_PLC;
    *op++ = DDS_OP_PLM | (DDS_OP_FLAG_BASE << 16) | 3u;
    *op++ = 0;
    *op++ = DDS_OP_RTS;
  }
  *op++ = DDS_OP_PLC;
  *op++ = DDS_OP_RTS;
  return ops;
}

/* The same as nested_base_ops, but with members instead of bases, of which
   the instructions are those of the next mutable struct: no generator emits
   these, but a nested type is a nested type */
static uint32_t *nested_plm_ops (uint32_t n, uint32_t *nops)
{
  uint32_t *ops = nested_base_ops (n, nops);
  for (uint32_t k = 0; k < n; k++)
    ops[4 * k + 1] = DDS_OP_PLM | 3u;
  return ops;
}

/* Ops for the structs of nested_struct_ops, but with those of x<N> first and
   then those of x0 to x<N-1>, so that x<N> refers to x<N-1> ahead and each
   other x<k> to x<k-1> back, which looking at the ops sees as the last step
   of a recursion */
static uint32_t *nested_backward_ops (uint32_t n, uint32_t *nops)
{
  assert (n > 0);
  *nops = 6 * n + 3;
  uint32_t *ops = ddsrt_malloc (*nops * sizeof (*ops)), *op = ops;
  /* x<N> at 0, x0 at 6, x<k> at 6 * k + 3 for 0 < k < N */
  *op++ = DDS_OP_ADR | DDS_OP_TYPE_4BY;
  *op++ = 0;
  *op++ = DDS_OP_ADR | DDS_OP_TYPE_EXT;
  *op++ = 4;
  *op++ = (3u << 16) | ((n == 1) ? 4u : 6u * (n - 1) + 1u);
  *op++ = DDS_OP_RTS;
  *op++ = DDS_OP_ADR | DDS_OP_TYPE_4BY;
  *op++ = 0;
  *op++ = DDS_OP_RTS;
  for (uint32_t k = 1; k < n; k++)
  {
    /* from the EXT at 6 * k + 5 to x<k-1> */
    const int32_t jsr = (k == 1) ? -5 : -8;
    *op++ = DDS_OP_ADR | DDS_OP_TYPE_4BY;
    *op++ = 0;
    *op++ = DDS_OP_ADR | DDS_OP_TYPE_EXT;
    *op++ = 4;
    *op++ = (3u << 16) | (uint16_t) jsr;
    *op++ = DDS_OP_RTS;
  }
  assert (op == ops + *nops);
  return ops;
}

/* Ops for mutable structs x<k> { x<k-1> n; } for 0 < k <= N, with x0
   { int32 v; }, of which the nested types are N deep: the jump to the
   instructions of a member is not a nested type */
static uint32_t *nested_mutable_ops (uint32_t n, uint32_t *nops)
{
  *nops = 8 * n + 7;
  uint32_t *ops = ddsrt_malloc (*nops * sizeof (*ops)), *op = ops;
  for (uint32_t k = 0; k <= n; k++)
  {
    *op++ = DDS_OP_PLC;
    *op++ = DDS_OP_PLM | 3u;
    *op++ = 0;
    *op++ = DDS_OP_RTS;
    if (k < n)
    {
      *op++ = DDS_OP_ADR | DDS_OP_TYPE_EXT;
      *op++ = 0;
      *op++ = (3u << 16) | 4u;
    }
    else
    {
      *op++ = DDS_OP_ADR | DDS_OP_TYPE_4BY;
      *op++ = 0;
    }
    *op++ = DDS_OP_RTS;
  }
  return ops;
}

/* The ops of nested_backward_ops with every member a key, followed by the
   key descriptor of the first member */
static uint32_t *nested_backward_key_ops (uint32_t n, uint32_t *nops)
{
  uint32_t *ops = nested_backward_ops (n, nops);
  for (uint32_t i = 0; i < *nops; i++)
    if (DDS_OP (ops[i]) == DDS_OP_ADR)
      ops[i++] |= DDS_OP_FLAG_KEY;
  ops = ddsrt_realloc (ops, (*nops + 2) * sizeof (*ops));
  ops[(*nops)++] = DDS_OP_KOF | 1;
  ops[(*nops)++] = 0;
  return ops;
}

static dds_return_t desc_init_nested (uint32_t *ops, uint32_t nops, uint32_t size, uint32_t align)
{
  struct dds_cdrstream_desc desc;
  /* a descriptor ending in a KOF has a key, its first member */
  const bool key = nops >= 2 && ops[nops - 2] == (DDS_OP_KOF | 1);
  const dds_key_descriptor_t keys[] = { { "v", nops - 2, 0 } };
  const dds_return_t ret = dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, size, align, 0, ops, nops, key ? keys : NULL, key ? 1 : 0);
  if (ret == DDS_RETCODE_OK)
    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  ddsrt_free (ops);
  return ret;
}

struct desc_init_nested_arg {
  uint32_t *(*make_ops) (uint32_t n, uint32_t *nops);
  uint32_t n;
  uint32_t size;
};

static uint32_t desc_init_nested_thread (void *varg)
{
  const struct desc_init_nested_arg *arg = varg;
  uint32_t nops;
  uint32_t *ops = arg->make_ops (arg->n, &nops);
  return (uint32_t) desc_init_nested (ops, nops, arg->size, 4);
}

/* A descriptor of which the ops nest deeper than any type can that nests at
   most DDS_MAX_TYPE_NESTING_DEPTH deep is refused, without following the
   nesting all the way down */
CU_Test (ddsc_cdrstream, desc_nesting_depth)
{
  const uint32_t max = DDS_MAX_TYPE_NESTING_DEPTH;
  uint32_t nops, *ops;
  for (uint32_t n = max; n <= max + 1; n++)
  {
    const dds_return_t expected = (n <= max) ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER;
    ops = nested_struct_ops (n, &nops);
    CU_ASSERT_EQ (desc_init_nested (ops, nops, 4 * (n + 1), 4), expected);
    ops = nested_base_ops (n, &nops);
    CU_ASSERT_EQ (desc_init_nested (ops, nops, 4, 4), expected);
    ops = nested_mutable_ops (n, &nops);
    CU_ASSERT_EQ (desc_init_nested (ops, nops, 4, 4), expected);
    ops = nested_plm_ops (n, &nops);
    CU_ASSERT_EQ (desc_init_nested (ops, nops, 4, 4), expected);
    ops = nested_backward_ops (n, &nops);
    CU_ASSERT_EQ (desc_init_nested (ops, nops, 4 * (n + 1), 4), expected);
    ops = nested_backward_key_ops (n, &nops);
    CU_ASSERT_EQ (desc_init_nested (ops, nops, 4 * (n + 1), 4), expected);
    /* The step back to the first struct of the ring ends the recursion and
       does not count */
    ops = nested_ring_ops (n + 1, &nops);
    CU_ASSERT_EQ (desc_init_nested (ops, nops, sizeof (struct nested_ring), dds_alignof (struct nested_ring)), expected);
  }

  /* 1 MiB suffices for nesting as deep as allowed, also with the large
     frames of a build with sanitizers, but not for 3000 levels; the jumps
     in the ops limit the backward chain to fewer. The depth is checked
     before computing the key size, which also follows the nesting. */
  const struct desc_init_nested_arg args[] = {
    { nested_struct_ops, 3000, 4 * 3001 },
    { nested_plm_ops, 3000, 4 },
    { nested_backward_ops, 5000, 4 * 5001 },
    { nested_backward_key_ops, 5000, 4 * 5001 }
  };
  for (size_t i = 0; i < sizeof (args) / sizeof (args[0]); i++)
  {
    ddsrt_threadattr_t tattr;
    ddsrt_threadattr_init (&tattr);
    tattr.stackSize = 1024 * 1024;
    ddsrt_thread_t tid;
    uint32_t ret;
    CU_ASSERT_EQ_FATAL (ddsrt_thread_create (&tid, "desc_init", &tattr, desc_init_nested_thread, (void *) &args[i]), DDS_RETCODE_OK);
    CU_ASSERT_EQ (ddsrt_thread_join (tid, &ret), DDS_RETCODE_OK);
    CU_ASSERT_EQ ((dds_return_t) ret, DDS_RETCODE_BAD_PARAMETER);
  }
}

/* A struct that contains itself without anything in between has no finite
   value, and constructing its default value would not end */
CU_Test (ddsc_cdrstream, desc_self_contained)
{
  uint32_t *ops = ddsrt_malloc (4 * sizeof (*ops));
  ops[0] = DDS_OP_ADR | DDS_OP_TYPE_4BY;
  ops[1] = 0;
  ops[2] = DDS_OP_JSR | (uint16_t) -2;
  ops[3] = DDS_OP_RTS;
  CU_ASSERT_EQ (desc_init_nested (ops, 4, 4, 4), DDS_RETCODE_UNSUPPORTED);
}

static bool write_with_opt_size (struct dds_cdrstream_desc *desc, const void *sample, enum dds_cdr_enc_version xcdr_version)
{
  /* Set the optimised sizes as a sertype does: the writer copies memory if
     they allow it */
  desc->opt_size_xcdr1 = dds_stream_check_optimize (desc, DDSI_RTPS_CDR_ENC_VERSION_1);
  desc->opt_size_xcdr2 = dds_stream_check_optimize (desc, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_ostream_t os;
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, xcdr_version);
  const bool ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, sample, desc);
  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  return ret;
}

CU_Test (ddsc_cdrstream, bitmask_check_optimize)
{
  /* Copying the memory of a sample would skip the writer's refusal of bits
     that the bitmask does not name, so only types whose bitmasks name every
     bit of their holder may be copied */
  static const struct {
    const dds_topic_descriptor_t *desc;
    size_t opt_size_xcdr1;
    size_t opt_size_xcdr2;
  } tests[] = {
    { &CdrStreamOptimizeBitmask_flat_part_desc, 0, 0 },
    { &CdrStreamOptimizeBitmask_flat_full_desc, 8, 8 },
    { &CdrStreamOptimizeBitmask_arr_part_desc, 0, 0 },
    { &CdrStreamOptimizeBitmask_arr_full_desc, 3, 0 } // XCDR2 has a DHEADER
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("running test for desc %s\n", tests[i].desc->m_typename);
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, tests[i].desc), DDS_RETCODE_OK);
    CU_ASSERT_EQ (dds_stream_check_optimize (&desc, XCDR1), tests[i].opt_size_xcdr1);
    CU_ASSERT_EQ (dds_stream_check_optimize (&desc, XCDR2), tests[i].opt_size_xcdr2);
    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }

  /* An unnamed bit is refused by the writer in both representations, also
     in a type that would otherwise be copied */
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamOptimizeBitmask_flat_part_desc), DDS_RETCODE_OK);
  const CdrStreamOptimizeBitmask_flat_part valid = { .f = CdrStreamOptimizeBitmask_P0, .g = 7 };
  const CdrStreamOptimizeBitmask_flat_part invalid = { .f = 5, .g = 7 };
  CU_ASSERT (write_with_opt_size (&desc, &valid, XCDR1));
  CU_ASSERT (write_with_opt_size (&desc, &valid, XCDR2));
  CU_ASSERT (!write_with_opt_size (&desc, &invalid, XCDR1));
  CU_ASSERT (!write_with_opt_size (&desc, &invalid, XCDR2));
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);

  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamOptimizeBitmask_arr_part_desc), DDS_RETCODE_OK);
  const CdrStreamOptimizeBitmask_arr_part arr_invalid = { .f = { 1, 4, 2 } };
  CU_ASSERT (!write_with_opt_size (&desc, &arr_invalid, XCDR1));
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

/* In XCDR1 an array of typedef'd arrays of primitives, enums or bitmasks
   is copied as one array of these if one array of them would be, in XCDR2
   its DHEADER prevents that; the bytes and the samples read back are the
   same whether copied or not */
CU_Test (ddsc_cdrstream, nested_array_check_optimize)
{
  static const CdrStreamOptimizeNestedArrays_aoa_i aoa_i = { .x = { { 1, 2 }, { 3, 4 }, { 5, 6 } } };
  static const CdrStreamOptimizeNestedArrays_aoa_s aoa_s = { .x = { { "a", "bb" }, { "ccc", "dddd" }, { "e", "f" } } };
  static const CdrStreamOptimizeNestedArrays_aoa_l aoa_l = { .c = 'c', .x = { { 1, -2 }, { INT64_MAX, INT64_MIN } } };
  static const CdrStreamOptimizeNestedArrays_aoaoa_i aoaoa_i = { .x = { { { 1, 2 }, { 3, 4 }, { 5, 6 } }, { { 7, 8 }, { 9, 10 }, { 11, 12 } } }, .y = 13 };
  static const CdrStreamOptimizeNestedArrays_aoa_b aoa_b = { .x = { { true, false }, { false, true }, { true, true } } };
  static const CdrStreamOptimizeNestedArrays_aoa_c aoa_c = { .x = { { 'a', 'b', 'c' }, { 'd', 'e', 'f' } }, .y = 7 };
  static const CdrStreamOptimizeNestedArrays_md_i md_i = { .x = { { 1, 2 }, { 3, 4 }, { 5, 6 } } };
#define E(n) CdrStreamOptimizeNestedArrays_EN##n
  static const CdrStreamOptimizeNestedArrays_aoa_e aoa_e = { .x = { { E(0), E(1) }, { E(2), E(0) }, { E(1), E(2) } } };
  static const CdrStreamOptimizeNestedArrays_aoa_e_def aoa_e_def = { .x = { { E(0), E(1) }, { E(2), E(0) }, { E(1), E(2) } } };
  static const CdrStreamOptimizeNestedArrays_aoa_e_eldef aoa_e_eldef = { .x = { { E(0), E(1) }, { E(2), E(0) }, { E(1), E(2) } } };
  static const CdrStreamOptimizeNestedArrays_aoa_ed_def aoa_ed_def = { .x = { { E(0), E(1) }, { E(2), E(0) }, { E(1), E(2) } } };
#undef E
  static const CdrStreamOptimizeNestedArrays_aoa_f aoa_f = { .x = { { 0x01, 0xff }, { 0x80, 0x00 }, { 0x5a, 0xa5 } } };
  static const CdrStreamOptimizeNestedArrays_aoa_p aoa_p = { .x = { { 0x01, 0x03 }, { 0x02, 0x00 }, { 0x01, 0x02 } } };
  static const struct {
    const dds_topic_descriptor_t *desc;
    const void *sample;
    size_t opt_size_xcdr1;
    size_t opt_size_xcdr2;
  } tests[] = {
    { &CdrStreamOptimizeNestedArrays_aoa_i_desc, &aoa_i, 24, 0 },
    { &CdrStreamOptimizeNestedArrays_aoa_s_desc, &aoa_s, 0, 0 }, // strings
    { &CdrStreamOptimizeNestedArrays_aoa_l_desc, &aoa_l, 40, 0 }, // 1 + 7 (pad) + 4 * 8
    { &CdrStreamOptimizeNestedArrays_aoaoa_i_desc, &aoaoa_i, 52, 0 }, // 2 levels of typedef'd arrays
    { &CdrStreamOptimizeNestedArrays_aoa_b_desc, &aoa_b, 0, 0 }, // booleans
    { &CdrStreamOptimizeNestedArrays_aoa_c_desc, &aoa_c, 8, 0 },
    { &CdrStreamOptimizeNestedArrays_md_i_desc, &md_i, 24, 24 }, // a multi-dimensional array is one array
    { &CdrStreamOptimizeNestedArrays_seq_i_desc, NULL, 0, 0 }, // sequence
    { &CdrStreamOptimizeNestedArrays_aoa_e_desc, &aoa_e, 24, 0 }, // enums, as one array
    { &CdrStreamOptimizeNestedArrays_aoa_e_def_desc, &aoa_e_def, 0, 0 }, // enums with DISCARD in USE_DEFAULT
    { &CdrStreamOptimizeNestedArrays_aoa_e_eldef_desc, &aoa_e_eldef, 0, 0 }, // the same, in an inner array
    { &CdrStreamOptimizeNestedArrays_aoa_ed_def_desc, &aoa_ed_def, 24, 0 }, // enums with USE_DEFAULT
    { &CdrStreamOptimizeNestedArrays_aoa_f_desc, &aoa_f, 6, 0 }, // bitmasks naming every bit
    { &CdrStreamOptimizeNestedArrays_aoa_p_desc, &aoa_p, 0, 0 } // bitmasks not naming every bit
  };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("running test for desc %s\n", tests[i].desc->m_typename);
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, tests[i].desc), DDS_RETCODE_OK);
    const size_t opt[2] = { dds_stream_check_optimize (&desc, XCDR1), dds_stream_check_optimize (&desc, XCDR2) };
    CU_ASSERT_EQ (opt[0], tests[i].opt_size_xcdr1);
    CU_ASSERT_EQ (opt[1], tests[i].opt_size_xcdr2);
    if (tests[i].sample != NULL)
    {
      for (int v = 0; v < 2; v++)
      {
        const enum dds_cdr_enc_version xcdrv = v ? XCDR2 : XCDR1;
        dds_ostream_t os[2];
        for (int copy = 0; copy < 2; copy++)
        {
          desc.opt_size_xcdr1 = copy ? opt[0] : 0;
          desc.opt_size_xcdr2 = copy ? opt[1] : 0;
          dds_ostream_init (&os[copy], a, 0, xcdrv);
          CU_ASSERT_FATAL (dds_stream_write_sample (&os[copy], a, tests[i].sample, &desc));
          void *read = ddsrt_calloc (1, desc.size);
          dds_istream_t is;
          dds_istream_init_well_formed (&is, os[copy].m_index, os[copy].m_buffer, xcdrv);
          dds_stream_read_sample (&is, read, a, &desc);
          CU_ASSERT_EQ (is.m_index, os[copy].m_index);
          CU_ASSERT_MEMEQ (read, desc.size, tests[i].sample, desc.size);
          dds_istream_fini (&is);
          dds_stream_free_sample (read, a, desc.ops.ops);
          ddsrt_free (read);
        }
        CU_ASSERT_MEMEQ (os[0].m_buffer, os[0].m_index, os[1].m_buffer, os[1].m_index);
        dds_ostream_fini (&os[0], a);
        dds_ostream_fini (&os[1], a);
      }
    }
    dds_cdrstream_desc_fini (&desc, a);
  }
}

/* Bitmasks that no front end can declare: one without flags (16-bit holder)
   and one that names every bit of a 64-bit holder */
typedef struct CdrStreamBitmaskHolder16 { uint16_t r; } CdrStreamBitmaskHolder16;
static const uint32_t CdrStreamBitmaskEmpty16_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_BMK | (1u << DDS_OP_FLAG_SZ_SHIFT), offsetof (CdrStreamBitmaskHolder16, r), 0u, 0u,
  DDS_OP_RTS
};
typedef struct CdrStreamBitmaskHolder64 { uint64_t v; } CdrStreamBitmaskHolder64;
static const uint32_t CdrStreamBitmaskFull64_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_BMK | (3u << DDS_OP_FLAG_SZ_SHIFT), offsetof (CdrStreamBitmaskHolder64, v), UINT32_MAX, UINT32_MAX,
  DDS_OP_RTS
};

CU_Test (ddsc_cdrstream, bitmask_check_optimize_holder_size)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamBitmaskHolder16), dds_alignof (CdrStreamBitmaskHolder16), 0, CdrStreamBitmaskEmpty16_ops, sizeof (CdrStreamBitmaskEmpty16_ops) / sizeof (CdrStreamBitmaskEmpty16_ops[0]), NULL, 0);
  CU_ASSERT_EQ (dds_stream_check_optimize (&desc, XCDR1), 0u);
  CU_ASSERT_EQ (dds_stream_check_optimize (&desc, XCDR2), 0u);
  CU_ASSERT (write_with_opt_size (&desc, &(CdrStreamBitmaskHolder16) { .r = 0 }, XCDR2));
  CU_ASSERT (!write_with_opt_size (&desc, &(CdrStreamBitmaskHolder16) { .r = 1 }, XCDR2));
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);

  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamBitmaskHolder64), dds_alignof (CdrStreamBitmaskHolder64), 0, CdrStreamBitmaskFull64_ops, sizeof (CdrStreamBitmaskFull64_ops) / sizeof (CdrStreamBitmaskFull64_ops[0]), NULL, 0);
  CU_ASSERT_EQ (dds_stream_check_optimize (&desc, XCDR1), 8u);
  CU_ASSERT_EQ (dds_stream_check_optimize (&desc, XCDR2), 8u);
  CU_ASSERT (write_with_opt_size (&desc, &(CdrStreamBitmaskHolder64) { .v = UINT64_MAX }, XCDR2));
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

#define D(n) (&CdrStreamDataTypeInfo_ ## n ## _desc)
CU_Test (ddsc_cdrstream, data_type_info)
{
  static const struct {
    const dds_topic_descriptor_t *desc;
    uint64_t data_types;
  } tests[] = {
    { D(dti_struct),   DDS_DATA_TYPE_IS_MEMCPY_SAFE },
    { D(dti_string),   0 },
    { D(dti_bstring),  DDS_DATA_TYPE_IS_MEMCPY_SAFE },
    { D(dti_seq),      0 },
    { D(dti_bseq),     0 },
    { D(dti_seq_str),  0 },
    { D(dti_arr),      DDS_DATA_TYPE_IS_MEMCPY_SAFE },
    { D(dti_arr_bstr), DDS_DATA_TYPE_IS_MEMCPY_SAFE },
    { D(dti_opt),      DDS_DATA_TYPE_DEFAULTS_TO_XCDR2 },
    { D(dti_ext),      0 },
    { D(dti_struct_key),          DDS_DATA_TYPE_CONTAINS_KEY | DDS_DATA_TYPE_IS_MEMCPY_SAFE },
    { D(dti_struct_nested_key),   DDS_DATA_TYPE_CONTAINS_KEY | DDS_DATA_TYPE_IS_MEMCPY_SAFE },
    { D(dti_struct_nested_nokey), DDS_DATA_TYPE_IS_MEMCPY_SAFE },
    { D(dti_union),    DDS_DATA_TYPE_IS_MEMCPY_SAFE },
    { D(dti_union_string),  0 },
    { D(dti_union_enum),    DDS_DATA_TYPE_IS_MEMCPY_SAFE },
    { D(dti_union_seq),     0 },
    { D(dti_union_arr),     DDS_DATA_TYPE_IS_MEMCPY_SAFE },
    { D(dti_union_struct),  DDS_DATA_TYPE_IS_MEMCPY_SAFE },
    { D(dti_base_seq),      DDS_DATA_TYPE_DEFAULTS_TO_XCDR2 },
    { D(dti_derived),       DDS_DATA_TYPE_DEFAULTS_TO_XCDR2 }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf("running test for desc %s ", tests[i].desc->m_typename);
    uint64_t data_types = dds_stream_data_types (tests[i].desc->m_ops);
    printf ("(data types actual %"PRIu64", expected %"PRIu64")\n", data_types, tests[i].data_types);
    fflush (stdout);
    CU_ASSERT_EQ_FATAL (data_types, tests[i].data_types);
  }
}

CU_Test (ddsc_cdrstream, recursion_through_derived_type)
{
  /* Recursion through the base of a mutable type, not through a backward
     jump, must be recognized when the ops are inspected */
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, D(dti_base_seq)), DDS_RETCODE_OK);
  CU_ASSERT_EQ (desc.ops.nops, D(dti_base_seq)->m_nops);
  CdrStreamDataTypeInfo_dti_derived inner = { .f2 = 7 };
  const CdrStreamDataTypeInfo_dti_base_seq sample = { .f1 = { ._length = 1, ._maximum = 1, ._buffer = &inner } };
  dds_ostream_t os;
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  CU_ASSERT_FATAL (dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc));
  uint32_t actual_size;
  CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, os.m_index, false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actual_size), DDS_STREAM_NORMALIZE_SUCCESS);
  CdrStreamDataTypeInfo_dti_base_seq read = { 0 };
  dds_istream_t is;
  dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_stream_read_sample (&is, &read, &dds_cdrstream_default_allocator, &desc);
  CU_ASSERT_EQ_FATAL (read.f1._length, 1);
  CU_ASSERT_EQ (read.f1._buffer[0].f2, 7);
  CU_ASSERT_EQ (read.f1._buffer[0].parent.f1._length, 0);
  dds_stream_free_sample (&read, &dds_cdrstream_default_allocator, desc.ops.ops);
  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

/* A mutable type that is its own base, directly or through another base, is
   malformed, and inspecting its ops must not follow the bases forever. A
   base that is only a base is fine. */
CU_Test (ddsc_cdrstream, desc_rejects_inheritance_cycle)
{
#define PLM_BASE(offs) (DDS_OP_PLM | ((uint32_t) DDS_OP_FLAG_BASE << 16) | ((uint32_t) (offs) & 0xffffu))
  const struct {
    const char *descr;
    uint32_t ops[11];
    uint32_t nops;
    dds_return_t ret;
  } tests[] = {
    { "own base", { DDS_OP_PLC, PLM_BASE (-1), 0, DDS_OP_RTS }, 4, DDS_RETCODE_BAD_PARAMETER },
    { "base of base", {
        DDS_OP_PLC, PLM_BASE (3), 0, DDS_OP_RTS,
        DDS_OP_PLC, PLM_BASE (-5), 0, DDS_OP_RTS }, 8, DDS_RETCODE_BAD_PARAMETER },
    { "base", {
        DDS_OP_PLC, PLM_BASE (3), 0, DDS_OP_RTS,
        DDS_OP_PLC, DDS_OP_PLM | 3u, 1, DDS_OP_RTS,
        DDS_OP_ADR | DDS_OP_TYPE_4BY, 0, DDS_OP_RTS }, 11, DDS_RETCODE_OK }
  };
#undef PLM_BASE
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("running test %s\n", tests[i].descr);
    struct dds_cdrstream_desc desc;
    const dds_return_t ret = dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (int32_t), dds_alignof (int32_t), 0, tests[i].ops, tests[i].nops, NULL, 0);
    CU_ASSERT_EQ (ret, tests[i].ret);
    if (ret == DDS_RETCODE_OK)
      dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}

/* In data of that type, the only backward jumps in the ops are in the PLMs
   of the bases, but every nested value counts towards the depth of nesting:
   otherwise a sender could make normalizing recurse until the stack
   overflowed. Each level is the element of the sequence and its base, two
   nested values, so that 100 levels, 200 nested values, are accepted, in
   either byte order, and 101 are not. */
CU_Test (ddsc_cdrstream, recursion_through_derived_type_depth)
{
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, D(dti_base_seq)), DDS_RETCODE_OK);
  enum { MAXN = 150 };
  CdrStreamDataTypeInfo_dti_derived *nodes = ddsrt_calloc (MAXN, sizeof (*nodes));
  const struct { uint32_t n; bool valid; } tests[] = { { 50, true }, { 99, true }, { 100, true }, { 101, false }, { MAXN, false } };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    /* sample.f1[0] is nodes[0], nodes[k].parent.f1[0] is nodes[k+1] */
    const uint32_t n = tests[i].n;
    memset (nodes, 0, MAXN * sizeof (*nodes));
    for (uint32_t k = 0; k + 1 < n; k++)
      nodes[k].parent.f1 = (dds_sequence_CdrStreamDataTypeInfo_dti_derived) { ._length = 1, ._maximum = 1, ._buffer = &nodes[k + 1] };
    const CdrStreamDataTypeInfo_dti_base_seq sample = { .f1 = { ._length = 1, ._maximum = 1, ._buffer = &nodes[0] } };
    for (int v = 0; v < 2; v++)
    {
      for (int be = 0; be < 2; be++)
      {
        tprintf ("running test %zu %d %d\n", i, v, be);
        const enum dds_cdr_enc_version xcdrv = v ? XCDR2 : XCDR1;
        dds_ostreamLE_t osle;
        dds_ostreamBE_t osbe;
        dds_ostream_t *os;
        /* Writing the sample refuses it if normalizing does, so the data
           for normalizing are written without that limit */
        if (be)
        {
          dds_ostreamBE_init (&osbe, &dds_cdrstream_default_allocator, 0, xcdrv);
          CU_ASSERT_EQ (dds_stream_write_sampleBE (&osbe, &dds_cdrstream_default_allocator, &sample, &desc), tests[i].valid);
          dds_ostreamBE_fini (&osbe, &dds_cdrstream_default_allocator);
          dds_ostreamBE_init (&osbe, &dds_cdrstream_default_allocator, 0, xcdrv);
          CU_ASSERT_NEQ_FATAL (dds_stream_write_with_midBE (&osbe, &dds_cdrstream_default_allocator, &desc.member_ids, (const char *) &sample, desc.ops.ops), NULL);
          os = &osbe.x;
        }
        else
        {
          dds_ostreamLE_init (&osle, &dds_cdrstream_default_allocator, 0, xcdrv);
          CU_ASSERT_EQ (dds_stream_write_sampleLE (&osle, &dds_cdrstream_default_allocator, &sample, &desc), tests[i].valid);
          dds_ostreamLE_fini (&osle, &dds_cdrstream_default_allocator);
          dds_ostreamLE_init (&osle, &dds_cdrstream_default_allocator, 0, xcdrv);
          CU_ASSERT_NEQ_FATAL (dds_stream_write_with_midLE (&osle, &dds_cdrstream_default_allocator, &desc.member_ids, (const char *) &sample, desc.ops.ops), NULL);
          os = &osle.x;
        }
        const bool bswap = be ? (DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN) : (DDSRT_ENDIAN == DDSRT_BIG_ENDIAN);
        uint32_t actual_size;
        const enum dds_stream_normalize_result res = dds_stream_normalize (os->m_buffer, os->m_index, bswap, xcdrv, &desc, false, &actual_size);
        CU_ASSERT_EQ (res == DDS_STREAM_NORMALIZE_SUCCESS, tests[i].valid);
        dds_ostream_fini (os, &dds_cdrstream_default_allocator);
      }
    }
  }
  ddsrt_free (nodes);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}
#undef D



// Skip-default tests
typedef void sample_init_fn (uint8_t *data);
typedef void default_check_fn (uint8_t *data);

static void init_sub1 (uint8_t *data)
{
  struct CdrStreamSkipDefault_t1_sub *t1 = (struct CdrStreamSkipDefault_t1_sub *) data;
  t1->f2.s2 = NULL;
  t1->f2.s3 = (dds_sequence_string) { ._length = 1, ._maximum = 1, ._release = true, ._buffer = ddsrt_malloc (1 * sizeof (*t1->f2.s3._buffer)) };
  t1->f2.s3._buffer[0] = ddsrt_strdup ("test");
}

static void check_t1 (uint8_t *data)
{
  struct CdrStreamSkipDefault_t1_sub *t1 = (struct CdrStreamSkipDefault_t1_sub *) data;
  CU_ASSERT_EQ_FATAL (t1->f2.s1, 0);
  CU_ASSERT_EQ_FATAL (strlen (t1->f2.s2), 0);
  CU_ASSERT_EQ_FATAL (t1->f2.s3._length, 0);
  CU_ASSERT_EQ_FATAL (t1->f2.s3._maximum, 1);
  CU_ASSERT_EQ_FATAL (t1->f2.s3._release, true);
  CU_ASSERT_NEQ_FATAL (t1->f2.s3._buffer, NULL);
}

static void init_sub2 (uint8_t *data)
{
  struct CdrStreamSkipDefault_t2_sub *t2 = (struct CdrStreamSkipDefault_t2_sub *) data;
  t2->f2.s2 = ddsrt_strdup ("test");
  t2->f2.s4 = NULL;
}

static void check_t2 (uint8_t *data)
{
  struct CdrStreamSkipDefault_t2_sub *t2 = (struct CdrStreamSkipDefault_t2_sub *) data;
  CU_ASSERT_EQ_FATAL (t2->f2.s1, 0);
  CU_ASSERT_EQ_FATAL (strlen (t2->f2.s2), 0);
  CU_ASSERT_EQ_FATAL (t2->f2.s3, 0);
  CU_ASSERT_NEQ_FATAL (t2->f2.s4, NULL);
  CU_ASSERT_EQ_FATAL (*t2->f2.s4, 0);
  CU_ASSERT_EQ_FATAL (t2->f3, 0.0);
}

static void init_sub3 (uint8_t *data)
{
  struct CdrStreamSkipDefault_t3_sub *t3 = (struct CdrStreamSkipDefault_t3_sub *) data;
  t3->f2.s2.s1 = NULL;
  t3->f2.s2.s2 = (dds_sequence_long) { ._length = 0, ._maximum = 0, ._release = false };
  t3->f4.s1 = NULL;
  t3->f4.s2 = (dds_sequence_long) { ._length = 2, ._maximum = 2, ._release = true, ._buffer = ddsrt_malloc (2 * sizeof (*t3->f4.s2._buffer)) };
}

static void check_t3 (uint8_t *data)
{
  struct CdrStreamSkipDefault_t3_sub *t3 = (struct CdrStreamSkipDefault_t3_sub *) data;
  CU_ASSERT_EQ_FATAL (t3->f2.s1, 0);
  CU_ASSERT_EQ_FATAL (strlen (t3->f2.s2.s1), 0);
  CU_ASSERT_EQ_FATAL (t3->f2.s2.s2._length, 0);
  CU_ASSERT_EQ_FATAL (t3->f2.s2.s2._maximum, 0);
  CU_ASSERT_EQ_FATAL (t3->f3, 0);
  CU_ASSERT_EQ_FATAL (strlen (t3->f4.s1), 0);
  CU_ASSERT_EQ_FATAL (t3->f4.s2._length, 0);
  CU_ASSERT_EQ_FATAL (t3->f4.s2._maximum, 2);
  CU_ASSERT_EQ_FATAL (t3->f4.s2._release, true);
  CU_ASSERT_NEQ_FATAL (t3->f4.s2._buffer, NULL);
}

static void init_sub4 (uint8_t *data)
{
  struct CdrStreamSkipDefault_t4_sub *t4 = (struct CdrStreamSkipDefault_t4_sub *) data;
  t4->f2.s2.s2 = ddsrt_malloc (sizeof (*t4->f2.s2.s2));
  (*t4->f2.s2.s2) = (dds_sequence_long) { ._length = 3, ._maximum = 3, ._release = true, ._buffer = ddsrt_malloc (3 * sizeof (*t4->f2.s2.s2->_buffer)) };
  t4->f4.s2 = ddsrt_malloc (sizeof (*t4->f2.s2.s2));
  (*t4->f4.s2) = (dds_sequence_long) { ._length = 1, ._maximum = 4, ._release = true, ._buffer = ddsrt_malloc (4 * sizeof (*t4->f4.s2->_buffer)) };
}

static void check_t4 (uint8_t *data)
{
  struct CdrStreamSkipDefault_t4_sub *t4 = (struct CdrStreamSkipDefault_t4_sub *) data;
  CU_ASSERT_EQ_FATAL (t4->f2.s1, 0);
  CU_ASSERT_EQ_FATAL (t4->f2.s2.s1, 0);
  CU_ASSERT_NEQ_FATAL (t4->f2.s2.s2, NULL);
  CU_ASSERT_EQ_FATAL (t4->f2.s2.s2->_length, 0); // only length is reset, buffer and max are retained
  CU_ASSERT_EQ_FATAL (t4->f4.s1, 0);
  CU_ASSERT_NEQ_FATAL (t4->f4.s2, NULL);
  CU_ASSERT_EQ_FATAL (t4->f4.s2->_length, 0);
}


static void init_sub5 (uint8_t *data)
{
  struct CdrStreamSkipDefault_t5_sub *t5 = (struct CdrStreamSkipDefault_t5_sub *) data;
  t5->f2.s2.s2 = (dds_sequence_long) { ._release = false, ._length = 0, ._maximum = 0 };
}

static void check_t5 (uint8_t *data)
{
  struct CdrStreamSkipDefault_t5_sub *t5 = (struct CdrStreamSkipDefault_t5_sub *) data;
  CU_ASSERT_EQ_FATAL (t5->f2.s2.s1, 0);
  CU_ASSERT_EQ_FATAL (t5->f2.s2.s2._length, 0);
  CU_ASSERT_EQ_FATAL (t5->f2.s2.s2._maximum, 0);
}

#define D(n) (&CdrStreamSkipDefault_ ## n ## _desc)
CU_Test (ddsc_cdrstream, skip_default)
{
  static const struct {
    const dds_topic_descriptor_t *desc_pub;
    const dds_topic_descriptor_t *desc_sub;
    sample_init_fn *init_sub;
    default_check_fn *check_sub;
    const char *description;
    bool test_xcdr1;
  } tests[] = {
    { D(t1_pub), D(t1_sub), init_sub1, check_t1, "appendable top-level, appendable member", false },
    { D(t2_pub), D(t2_sub), init_sub2, check_t2, "appendable top-level, mutable member", true },
    { D(t3_pub), D(t3_sub), init_sub3, check_t3, "mutable top-level, nested mutable member", true },
    { D(t4_pub), D(t4_sub), init_sub4, check_t4, "mutable top-level, nested appendable member", false },
    /* t5_sub has an appendable struct in a member of an appendable struct,
       which XCDR1 does not delimit */
    { D(t5_pub), D(t5_sub), init_sub5, check_t5, "top-level equal, mutable member different", false }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    for (uint32_t x = 0; x <= (tests[i].test_xcdr1 ? 1u : 0u); x++)
    {
      tprintf("running test for desc %s/%s, XCDR%u: %s\n", tests[i].desc_pub->m_typename, tests[i].desc_sub->m_typename, x ? 1 : 2, tests[i].description);

      struct dds_cdrstream_desc desc_pub, desc_sub;
      dds_cdrstream_desc_from_topic_desc (&desc_pub, tests[i].desc_pub);
      assert (desc_pub.ops.ops);
      dds_cdrstream_desc_from_topic_desc (&desc_sub, tests[i].desc_sub);
      assert (desc_sub.ops.ops);

      dds_ostream_t os = { .m_xcdr_version = x ? DDSI_RTPS_CDR_ENC_VERSION_1 : DDSI_RTPS_CDR_ENC_VERSION_2 };
      uint8_t *sample_pub = ddsrt_malloc (desc_pub.size);
      memset (sample_pub, 0xef, desc_pub.size); // assumes no pointers (strings, sequences, @external, @optional) in pub type
      bool ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, sample_pub, &desc_pub);
      CU_ASSERT_FATAL (ret);

      uint8_t *sample_sub = ddsrt_malloc (desc_sub.size);
      memset (sample_sub, 0xbe, desc_sub.size);
      tests[i].init_sub (sample_sub);
      dds_istream_t is = { .m_buffer = os.m_buffer, .m_index = 0, .m_size = os.m_index, .m_xcdr_version = os.m_xcdr_version };
      dds_stream_read_sample (&is, sample_sub, &dds_cdrstream_default_allocator, &desc_sub);
      tests[i].check_sub (sample_sub);

      // clean-up
      dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
      ddsrt_free (sample_pub);
      dds_stream_free_sample (sample_sub, &dds_cdrstream_default_allocator, desc_sub.ops.ops);
      ddsrt_free (sample_sub);

      dds_cdrstream_desc_fini (&desc_pub, &dds_cdrstream_default_allocator);
      dds_cdrstream_desc_fini (&desc_sub, &dds_cdrstream_default_allocator);
    }
  }
}
#undef D

CU_Test (ddsc_cdrstream, wide_default_storage)
{
  struct dds_cdrstream_desc desc, desc_short;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamSkipDefault_wide_defaults_desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc_short, &CdrStreamSkipDefault_t3_pub_desc), DDS_RETCODE_OK);

  wchar_t ext_chars[3] = { L'x', L'y', L'z' };
  wchar_t text[2] = L"a";
  wchar_t texts[2][2] = { L"b", L"c" };
  CdrStreamSkipDefault_wide_defaults sample = {
    .f1 = 42, .chars = { L'd', L'e', L'f' }, .ext_chars = &ext_chars,
    .text = &text, .texts = &texts
  };
  const CdrStreamSkipDefault_t3_pub sample_short = { .f1 = 42 };

  for (uint32_t version = XCDR1; version <= XCDR2; version++)
  {
    CdrStreamSkipDefault_wide_defaults sample_rd = { 0 };
    // Defaulting must clear every wchar_t, including storage past the CDR width.
    for (uint32_t i = 0; i < 3; i++)
      sample_rd.chars[i] = L'!';

    // Default fresh storage, read both union cases, then default populated storage.
    for (uint32_t pass = 0; pass < 4; pass++)
    {
      const bool defaults = (pass == 0 || pass == 3);
      sample.choice._d = (pass == 2) ? 1 : 0;
      if (sample.choice._d == 0)
        sample.choice._u.text = &text;
      else
        sample.choice._u.texts = &texts;

      dds_ostream_t os;
      dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, version);
      CU_ASSERT_FATAL (dds_stream_write_sample (&os, &dds_cdrstream_default_allocator,
        defaults ? (const void *) &sample_short : (const void *) &sample, defaults ? &desc_short : &desc));
      uint32_t actual_size = 0;
      CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, os.m_index, false, version, &desc, false, &actual_size), DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ_FATAL (actual_size, os.m_index);
      dds_istream_t is;
      dds_istream_init_well_formed (&is, actual_size, os.m_buffer, version);
      dds_stream_read_sample (&is, &sample_rd, &dds_cdrstream_default_allocator, &desc);
      CU_ASSERT_EQ_FATAL (is.m_index, actual_size);

      CU_ASSERT_EQ_FATAL (sample_rd.f1, 42);
      CU_ASSERT_NEQ_FATAL (sample_rd.ext_chars, NULL);
      CU_ASSERT_NEQ_FATAL (sample_rd.text, NULL);
      CU_ASSERT_NEQ_FATAL (sample_rd.texts, NULL);
      for (uint32_t i = 0; i < 3; i++)
      {
        CU_ASSERT_EQ_FATAL (sample_rd.chars[i], defaults ? L'\0' : sample.chars[i]);
        CU_ASSERT_EQ_FATAL ((*sample_rd.ext_chars)[i], defaults ? L'\0' : ext_chars[i]);
      }
      CU_ASSERT_EQ_FATAL (wcscmp (*sample_rd.text, defaults ? L"" : text), 0);
      for (uint32_t i = 0; i < 2; i++)
        CU_ASSERT_EQ_FATAL (wcscmp ((*sample_rd.texts)[i], defaults ? L"" : texts[i]), 0);

      CU_ASSERT_EQ_FATAL (sample_rd.choice._d, defaults ? 0 : sample.choice._d);
      if (sample_rd.choice._d == 0)
      {
        CU_ASSERT_NEQ_FATAL (sample_rd.choice._u.text, NULL);
        CU_ASSERT_EQ_FATAL (wcscmp (*sample_rd.choice._u.text, defaults ? L"" : text), 0);
      }
      else
      {
        CU_ASSERT_NEQ_FATAL (sample_rd.choice._u.texts, NULL);
        for (uint32_t i = 0; i < 2; i++)
          CU_ASSERT_EQ_FATAL (wcscmp ((*sample_rd.choice._u.texts)[i], texts[i]), 0);
      }
      dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
    }
    dds_stream_free_sample (&sample_rd, &dds_cdrstream_default_allocator, desc.ops.ops);
  }
  dds_cdrstream_desc_fini (&desc_short, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

#define VAR (DDS_FIXED_KEY_MAX_SIZE + 1)
#define D(n) (&CdrStreamKeySize_ ## n ## _desc)
CU_Test(ddsc_cdrstream, key_size)
{
  static const struct {
    const dds_topic_descriptor_t *desc;
    bool fixed_key_xcdr1;
    bool fixed_key_xcdr2;
    uint32_t keysz_xcdr1;
    uint32_t keysz_xcdr2;
    bool fixed_key_xcdrv2_keyhash;
  } tests[] = {
    { D(t1), true, true, 6, 6, true },   // key size: 4 + 2
    { D(t2), false, true, VAR, 14, true },  // key size: 1 + 7/3 (pad) + 8 + 2
    { D(t3), false, true, VAR, 14, true },  // key size: 1 + 7/3 (pad) + 8 + 2
    { D(t4), false, true, VAR, 13, true },  // key size: 1 + 1 (pad) + 2 + 4/0 (pad) + 8 + 1
    { D(t5), false, false, VAR, VAR, false },
    { D(t6), true, true, 16, 16, true }, // key size: 8 + 1 + 3 (pad) + 4
    { D(t7), false, true, VAR, 16, true }, // key size: 2 + 6/2 (pad) + 8 + 1 + 1 (pad) 2
    { D(t8), true, true, 15, 15, true },
    { D(t9), true, true, 12, 12, true },
    { D(t10), true, true, 8, 8, true }, // key size: 8
    { D(t11), true, true, 16, 16, true }, // key size: 8 + 8
    { D(t12), true, true, 16, 16, true }, // key size: 1 + 3 (pad) + 8 + 4
    { D(t13), true, true, 16, 16, true }, // key size XCDR1: 4 + 1 + 3 (pad) + 8 / XCDR2: 8 + 1 + 3 (pad) + 4
    { D(t14), false, true, VAR, 16, true }, // key size XCDR1: 1 + 7 (pad) + 8 + 4 / XCDR2: 1 + 3 (pad) + 8 + 4
    { D(t15), true, true, 12, 12, false }, // key size XCDR1: 1 + 1 + 1 + 1 (pad) + 4 + 4 / XCDR2: 1 + 1 + 1 + 1 (pad) + 4 + 4 / XCDR2_KH: 1 + 3 (pad) + 4 + 1 + 3 (pad) + 4 + 1
    { D(t16), true, true, 4, 4, true }, // key size: 4
    { D(t17), true, true, 1, 1, true }, // key size: 1
    { D(t18), true, true, 10, 16, true }, // key size XCDR1: 1 + 1 (pad) + 4 * 2 / XCDR2: 1 + 3 (pad) + 4 (dheader) + 4 * 2
    { D(t19), true, true, 4, 4, true }, // key size: 4
    { D(t20), true, true, 1, 1, true }, // key size: 1
    { D(t21), true, true, 16, 16, true }, // key size XCDR1: 1 + 7 (pad) + 1 * 8 / XCDR2: 1 + 3 (pad) + 4 (dheader) + 1 * 8 /

    { D(t22), true, true, 4, 8, true }, // key size: XCDR1: 4 / XCDR2: 4 (dh) + 4
    { D(t23), false, true, VAR, 12, true }, // key size: XCDR2: 4 (dh) + 4 (emh) + 4
    { D(t24), false, true, 0, 12, true }, // key size: XCDR2: 4 (dh) + 4 (dh) + 4
    { D(t25), false, false, VAR, VAR, true }, // key size: XCDR2: 4 (dh) + 4 (emh) + 4 (dh) + 4 (emh) + 4
    // XCDR1 bounds the nested value with a 12-byte parameter header: 12 + 1 + 3 (pad) + 4 (list end).
    { D(t26), false, false, VAR, VAR, true }, // XCDR2: 4 (dh) + 4 (emh) + 4 (emh-nextint) + 4 (dh) + 1
    { D(t27), false, true, 0, 9, true }, // key size: XCDR2: 4 (dh) + 4 (dh) + 1
    { D(t28), false, true, VAR, 14, true }, // key size: XCDR2: 4 (dh) + 4 (emh) + 4 (dh) + 2 * 1
    { D(t29), false, true, VAR, 12, true }, // key size: XCDR2: 4 (dh) + 4 (emh) + 4

    { D(t30), false, false, VAR, VAR, false },
    { D(t31), true, true, 16, 16, true }, // key size: 4 (length) + 3 * 4
    { D(t32), true, true, 11, 11, true }, // key size: 1 + 3 (pad) + 4 (length) + 3 * 1
    { D(t33), true, true, 6, 10, true }, // key size: XCDR1: 4 (length) + 2 * 1 / XCDR2: 4 (dh) + 4 (length) + 2 * 1
    { D(t34), false, false, VAR, VAR, false },
    { D(t35), false, true, 0, 13, true }, // key size: XCDR2: 4 (dh) + 4 (length) + 4 (dh) + 1
    { D(t36), true, true, 16, 16, true }, // key size: 4 (length) + 12 * 1
    { D(t37), false, true, VAR, 16, true }, // key size: XCDR2: 4 (dh) + 4 (emh) + 4 (length) + 4
    { D(t38), true, true, 12, 16, true }, // key size: XCDR1: 4 (length) + 2 * (1 + 1 (pad) + 2) / XCDR2: 4 (dh) + 4 (length) + 2 * (1 + 1 (pad) + 2)

    { D(t39), true, true, 2, 6, true }, // key size: XCDR1: 2 * 1 / XCDR2: 4 (dh) + 2 * 1
    { D(t40), true, true, 4, 8, true }, // key size: XCDR1: 4 * 1 / XCDR2: 4 (dh) + 4 * 1
    { D(t41), false, true, 0, 9, true }, // key size: XCDR2: 4 (dh) + 4 (dh) + 1
    { D(t42), false, true, VAR, 16, true }, // key size: XCDR2: 4 (dh) + 4 (emh) + 4 (dh) + 4
    { D(t43), true, true, 8, 12, true }, // key size: XCDR1: 2 * (1 + 1 (pad) + 2) / XCDR2: 4 (dh) + 2 * (1 + 1 (pad) + 2)

    { D(t44), false, false, VAR, VAR, false },
    { D(t45), false, false, VAR, VAR, false },
    { D(t46), false, false, VAR, VAR, false },
    { D(seq_size_17), false, false, VAR, VAR, false }, // 4 + 13, one byte larger than t36
    { D(seq_size_add_overflow), false, false, VAR, VAR, false }, // 4 + (2^32 - 4)
    { D(seq_size_mul_overflow), false, false, VAR, VAR, false }, // 4 + 4 * 2^30

    { D(empty_key_array), true, true, 0, 4, true }, // XCDR2 DHEADER only
    { D(empty_key_bseq), true, true, 4, 8, true }, // sequence length plus XCDR2 DHEADER
    { D(empty_key_seq), true, true, 4, 8, true },

    { D(t47), true, true, 4, 4, true },
    { D(t48), true, true, 5, 5, true },
    { D(shared_union_key_offsets), true, true, 13, 13, true },
  };

  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
    tprintf ("running test for type: %s\n", tests[i].desc->m_typename);

    uint32_t keysz_xcdrv1 = 0, keysz_xcdrv2 = 0;
    struct dds_cdrstream_desc desc;
    dds_cdrstream_desc_from_topic_desc (&desc, tests[i].desc);
    uint32_t key_flags = dds_stream_descriptor_flags (&desc, tests[i].desc->m_flagset, &keysz_xcdrv1,
        &keysz_xcdrv2);
    CU_ASSERT_EQ_FATAL (key_flags, desc.flagset);
    CU_ASSERT_EQ_FATAL ((key_flags & DDS_TOPIC_FIXED_KEY) != 0, tests[i].fixed_key_xcdr1);
    CU_ASSERT_EQ_FATAL ((key_flags & DDS_TOPIC_FIXED_KEY_XCDR2) != 0, tests[i].fixed_key_xcdr2);
    CU_ASSERT_EQ_FATAL (keysz_xcdrv1, tests[i].keysz_xcdr1);
    CU_ASSERT_EQ_FATAL (keysz_xcdrv2, tests[i].keysz_xcdr2);
    CU_ASSERT_EQ_FATAL ((key_flags & DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH) != 0, tests[i].fixed_key_xcdrv2_keyhash);
    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}
#undef VAR
#undef D

/* A struct that declares key members while deriving from another (which
   needs -f derived-keys) has the key of the struct with the members of its
   bases inlined: the same key size and flags, the same key from the same
   data, and the same data */
#define D(n) (&CdrStreamKeySize_ ## n ## _desc)
CU_Test(ddsc_cdrstream, derived_key_size)
{
  static const CdrStreamKeySize_dk_flat f3_elems[2] = {
    { .a = 1, .b = 2, .k = 3, .d = 4 }, { .a = 5, .b = 6, .k = 7, .d = 8 }
  };
  static const CdrStreamKeySize_dk_f1 f1 = { .a = 1, .b = 2, .k = 3, .d = 4 };
  static const CdrStreamKeySize_dk_f2 f2 = { .p = 1, .o = { .a = 2, .b = 3, .k = 4, .d = 5 }, .q = 6 };
  static const CdrStreamKeySize_dk_f3 f3 = { .p = 1, .o = { ._maximum = 2, ._length = 2, ._buffer = (CdrStreamKeySize_dk_flat *) f3_elems, ._release = false } };
  static const CdrStreamKeySize_dk_f4 f4 = { .a = 1, .b = 2, .k = 3 };
  static const CdrStreamKeySize_dk_f5 f5 = { .o = { .a = 1, .b = 2, .k = 3, .d = 4 } };
  static const CdrStreamKeySize_dk_f6 f6 = { .o = { .a = 1, .b = 2, .k = 3, .d = 4 } };
  static const CdrStreamKeySize_dk_f7 f7 = { .a = 1, .b = 2, .x = { .a = 3, .b = 4 }, .d = 5 };
  static const CdrStreamKeySize_dk_f8 f8 = { .x = { .a = 1, .b = 2 }, .o = { .a = 3, .b = 4, .k = 5, .d = 6 } };
  static const struct {
    const dds_topic_descriptor_t *derived, *flat;
    const void *sample; /* of the flat type */
  } tests[] = {
    { D(dk_t1), D(dk_f1), &f1 },
    { D(dk_t2), D(dk_f2), &f2 },
    { D(dk_t3), D(dk_f3), &f3 },
    { D(dk_t4), D(dk_f4), &f4 },
    { D(dk_t5), D(dk_f5), &f5 },
    { D(dk_t6), D(dk_f6), &f6 },
    { D(dk_t7), D(dk_f7), &f7 },
    { D(dk_t8), D(dk_f8), &f8 }
  };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  const uint32_t key_flags_mask = DDS_TOPIC_FIXED_KEY | DDS_TOPIC_FIXED_KEY_XCDR2 | DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH;

  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
    tprintf ("running test for types: %s %s\n", tests[i].derived->m_typename, tests[i].flat->m_typename);
    struct dds_cdrstream_desc desc[2];
    uint32_t key_flags[2], keysz_xcdrv1[2] = { 0, 0 }, keysz_xcdrv2[2] = { 0, 0 };
    const dds_topic_descriptor_t *topic_descs[2] = { tests[i].derived, tests[i].flat };
    for (int k = 0; k < 2; k++) {
      CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc[k], topic_descs[k]), DDS_RETCODE_OK);
      key_flags[k] = dds_stream_descriptor_flags (&desc[k], topic_descs[k]->m_flagset, &keysz_xcdrv1[k], &keysz_xcdrv2[k]);
    }
    CU_ASSERT_EQ (key_flags[0] & key_flags_mask, key_flags[1] & key_flags_mask);
    CU_ASSERT_EQ (keysz_xcdrv1[0], keysz_xcdrv1[1]);
    CU_ASSERT_EQ (keysz_xcdrv2[0], keysz_xcdrv2[1]);
    CU_ASSERT_EQ (desc[0].keys.nkeys, desc[1].keys.nkeys);

    const uint32_t versions[] = { XCDR1, XCDR2 };
    for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++) {
      /* XCDR1 does not delimit an appendable struct that is a member of a
         final one, as in dk_t5 and dk_f5 */
      if (!(dds_stream_supported_data_representations (desc[1].ops.ops) & (versions[v] == XCDR1 ? DDS_DATA_REPRESENTATION_FLAG_XCDR1 : DDS_DATA_REPRESENTATION_FLAG_XCDR2)))
        continue;
      dds_ostream_t data, key[2], reser;
      dds_ostreamBE_t hash[2];
      dds_istream_t is;
      dds_ostream_init (&data, a, 0, versions[v]);
      CU_ASSERT_FATAL (dds_stream_write_sample (&data, a, tests[i].sample, &desc[1]));
      for (int k = 0; k < 2; k++) {
        dds_ostream_init (&key[k], a, 0, versions[v]);
        dds_istream_init_well_formed (&is, data.m_index, data.m_buffer, versions[v]);
        CU_ASSERT_FATAL (dds_stream_extract_key_from_data (&is, &key[k], a, &desc[k]));
        dds_ostreamBE_init (&hash[k], a, 0, versions[v]);
        dds_istream_init_well_formed (&is, data.m_index, data.m_buffer, versions[v]);
        CU_ASSERT_FATAL (dds_stream_extract_keyBE_from_data (&is, &hash[k], a, &desc[k]));
      }
      CU_ASSERT_MEMEQ (key[0].m_buffer, key[0].m_index, key[1].m_buffer, key[1].m_index);
      CU_ASSERT_MEMEQ (hash[0].x.m_buffer, hash[0].x.m_index, hash[1].x.m_buffer, hash[1].x.m_index);

      /* the data of the flat type read as the derived type serializes the same */
      void *sample = ddsrt_calloc (1, desc[0].size);
      dds_istream_init_well_formed (&is, data.m_index, data.m_buffer, versions[v]);
      dds_stream_read_sample (&is, sample, a, &desc[0]);
      dds_ostream_init (&reser, a, 0, versions[v]);
      CU_ASSERT_FATAL (dds_stream_write_sample (&reser, a, sample, &desc[0]));
      CU_ASSERT_MEMEQ (reser.m_buffer, reser.m_index, data.m_buffer, data.m_index);
      dds_stream_free_sample (sample, a, desc[0].ops.ops);
      ddsrt_free (sample);

      dds_ostream_fini (&reser, a);
      for (int k = 0; k < 2; k++) {
        dds_ostreamBE_fini (&hash[k], a);
        dds_ostream_fini (&key[k], a);
      }
      dds_ostream_fini (&data, a);
    }
    for (int k = 0; k < 2; k++)
      dds_cdrstream_desc_fini (&desc[k], a);
  }
}
#undef D

CU_Test(ddsc_cdrstream, keyhash_output_version)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  const CdrStreamKeySize_t14 sample = { .b = 'x', .a = 1.0, .c = 2.0f };
  const unsigned char expected[] = { 'x', 0, 0, 0, SER64BE(UINT64_C(0x3ff0000000000000)), SER32BE(0x40000000) };
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamKeySize_t14_desc), DDS_RETCODE_OK);
  dds_ostream_t key;
  dds_ostream_init (&key, a, 0, XCDR1);
  CU_ASSERT_FATAL (dds_stream_write_key (&key, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, (const char *) &sample, &desc));
  CU_ASSERT_EQ (key.m_index, 20); /* XCDR1 aligns the double to eight bytes. */

  dds_ostreamBE_t hash;
  dds_ostreamBE_init (&hash, a, 0, XCDR1);
  CU_ASSERT_FATAL (dds_stream_write_keyBE (&hash, DDS_CDR_KEY_SERIALIZATION_KEYHASH, a, (const char *) &sample, &desc));
  CU_ASSERT_MEMEQ (hash.x.m_buffer, hash.x.m_index, expected, sizeof (expected));
  CU_ASSERT_EQ (hash.x.m_xcdr_version, XCDR1);

  hash.x.m_index = 0;
  dds_istream_t is;
  dds_istream_init_well_formed (&is, key.m_index, key.m_buffer, XCDR1);
  dds_stream_extract_keyBE_from_key (&is, &hash, DDS_CDR_KEY_SERIALIZATION_KEYHASH, a, &desc);
  CU_ASSERT_MEMEQ (hash.x.m_buffer, hash.x.m_index, expected, sizeof (expected));
  CU_ASSERT_EQ (hash.x.m_xcdr_version, XCDR1);
  CU_ASSERT_EQ (is.m_index, key.m_index);
  CU_ASSERT_EQ (is.m_xcdr_version, XCDR1);
  dds_ostreamBE_fini (&hash, a);
  dds_ostream_fini (&key, a);
  dds_cdrstream_desc_fini (&desc, a);
}

CU_Test(ddsc_cdrstream, standalone_key_descriptor)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  const CdrStreamKeyFlags_ordered sample = { .elements = {{ .first = 1, .second = 2 }}, .tag = 3, .payload = 4 };
  const uint8_t key_cdr[] = { SER32(2), 1, 2, 3 };
  const uint8_t keyhash[DDS_FIXED_KEY_MAX_SIZE] = { 3, 0, 0, 0, 0, 0, 0, 2, 2, 1 };

  struct dds_cdrstream_desc initialized;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&initialized, &CdrStreamKeyFlags_ordered_desc), DDS_RETCODE_OK);
  const struct dds_cdrstream_desc *descs[] = { &initialized, &CdrStreamKeyFlags_ordered_cdrstream_desc };
  for (size_t i = 0; i < sizeof (descs) / sizeof (descs[0]); i++)
  {
    const struct dds_cdrstream_desc *desc = descs[i];
    dds_ostream_t data, key, extracted;
    dds_ostream_init (&data, a, 0, XCDR2);
    dds_ostream_init (&key, a, 0, XCDR2);
    dds_ostream_init (&extracted, a, 0, XCDR2);
    CU_ASSERT_FATAL (dds_stream_write_sample (&data, a, &sample, desc));
    CU_ASSERT_EQ_FATAL (dds_stream_getsize_key ((const char *) &sample, desc, XCDR2), sizeof (key_cdr));
    CU_ASSERT_FATAL (dds_stream_write_key (&key, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, (const char *) &sample, desc));
    CU_ASSERT_MEMEQ_FATAL (key.m_buffer, key.m_index, key_cdr, sizeof (key_cdr));
    dds_istream_t is;
    dds_istream_init_well_formed (&is, data.m_index, data.m_buffer, XCDR2);
    CU_ASSERT_FATAL (dds_stream_extract_key_from_data (&is, &extracted, a, desc));
    CU_ASSERT_MEMEQ_FATAL (extracted.m_buffer, extracted.m_index, key_cdr, sizeof (key_cdr));
    uint32_t actual_size;
    CU_ASSERT_EQ_FATAL (dds_stream_normalize (key.m_buffer, key.m_index, false, XCDR2, desc, true, &actual_size), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ_FATAL (actual_size, key.m_index);

    dds_ostreamBE_t hash;
    dds_ostreamBE_init (&hash, a, 0, XCDR1);
    CU_ASSERT_FATAL (dds_stream_write_keyBE (&hash, DDS_CDR_KEY_SERIALIZATION_KEYHASH, a, (const char *) &sample, desc));
    CU_ASSERT_MEMEQ_FATAL (hash.x.m_buffer, hash.x.m_index, keyhash, 10);
    hash.x.m_index = 0;
    dds_istream_init_well_formed (&is, key.m_index, key.m_buffer, XCDR2);
    dds_stream_extract_keyBE_from_key (&is, &hash, DDS_CDR_KEY_SERIALIZATION_KEYHASH, a, desc);
    CU_ASSERT_MEMEQ_FATAL (hash.x.m_buffer, hash.x.m_index, keyhash, 10);

    CdrStreamKeyFlags_ordered result = {0};
    dds_istream_init_well_formed (&is, key.m_index, key.m_buffer, XCDR2);
    dds_stream_read_key (&is, (char *) &result, a, desc);
    CU_ASSERT_EQ (result.elements[0].first, sample.elements[0].first);
    CU_ASSERT_EQ (result.elements[0].second, sample.elements[0].second);
    CU_ASSERT_EQ (result.tag, sample.tag);
    CU_ASSERT_EQ (result.payload, 0);
    memset (&result, 0, sizeof (result));
    CU_ASSERT_FATAL (dds_stream_read_keyhash (keyhash, &result, a, desc, DDS_STREAM_NORMALIZE_FLAG_NONE));
    CU_ASSERT_EQ (result.elements[0].first, sample.elements[0].first);
    CU_ASSERT_EQ (result.elements[0].second, sample.elements[0].second);
    CU_ASSERT_EQ (result.tag, sample.tag);
    CU_ASSERT_EQ (result.payload, 0);
    dds_ostreamBE_fini (&hash, a);
    dds_ostream_fini (&extracted, a);
    dds_ostream_fini (&key, a);
    dds_ostream_fini (&data, a);
  }
  dds_cdrstream_desc_fini (&initialized, a);
}

static void write_empty_sequence_keyhash (unsigned char hash[DDS_FIXED_KEY_MAX_SIZE], const void *src, const struct dds_cdrstream_desc *desc)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  dds_ostreamBE_t os;
  dds_ostreamBE_init (&os, a, 0, XCDR2);
  CU_ASSERT_FATAL (dds_stream_write_keyBE (&os, DDS_CDR_KEY_SERIALIZATION_KEYHASH, a, src, desc));
  CU_ASSERT_EQ_FATAL (os.x.m_index, 8);
  memcpy (hash, os.x.m_buffer, os.x.m_index);
  dds_ostreamBE_fini (&os, a);
}

CU_Test(ddsc_cdrstream, direct_keyhash_empty_sequence_budget)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamKeySize_empty_key_seq_desc), DDS_RETCODE_OK);
  /* A key hash has a storage budget of 64 KiB: the buffer counts as 16 bytes
     more than its size, and each element without bytes as at least 16 */
  const uint32_t elem_cost = sizeof (CdrStreamKeySize_empty_key_element) > 16 ? (uint32_t) sizeof (CdrStreamKeySize_empty_key_element) : 16;
  const uint32_t limit = (65536 - 16) / elem_cost;
  for (uint32_t n = limit; n <= limit + 1; n++)
  {
    CdrStreamKeySize_empty_key_seq src = { .elements = {
      ._length = n, ._maximum = n, ._buffer = ddsrt_calloc (n, sizeof (*src.elements._buffer)) } };
    unsigned char hash[DDS_FIXED_KEY_MAX_SIZE] = { 0 };
    write_empty_sequence_keyhash (hash, &src, &desc);
    ddsrt_free (src.elements._buffer);

    CdrStreamKeySize_empty_key_seq dst = { 0 };
    CU_ASSERT_EQ (dds_stream_read_keyhash (hash, &dst, a, &desc, DDS_STREAM_NORMALIZE_FLAG_NONE), n == limit);
    CU_ASSERT_EQ (dst.elements._maximum, n == limit ? n : 0);
    dds_stream_free_sample (&dst, a, desc.ops.ops);
  }
  dds_cdrstream_desc_fini (&desc, a);
}

CU_Test(ddsc_cdrstream, direct_keyhash_empty_external_sequence_budget)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamKeySize_empty_external_seq_desc), DDS_RETCODE_OK);
  CdrStreamKeySize_empty_external_leaf leaf = { .payload = { 1 } };
  CdrStreamKeySize_empty_external_middle middle = { .leaf = &leaf };
  /* Each external member counts as 16 bytes more than its size */
  const uint32_t limit = (65536 - 16) / (sizeof (CdrStreamKeySize_empty_external_element) + sizeof (middle) + 16 + sizeof (leaf) + 16);
  for (uint32_t n = limit; n <= limit + 1; n++)
  {
    CdrStreamKeySize_empty_external_seq src = { .elements = {
      ._length = n, ._maximum = n, ._buffer = ddsrt_malloc (n * sizeof (*src.elements._buffer)) } };
    for (uint32_t i = 0; i < n; i++)
      src.elements._buffer[i].middle = &middle;
    unsigned char hash[DDS_FIXED_KEY_MAX_SIZE] = { 0 };
    write_empty_sequence_keyhash (hash, &src, &desc);
    ddsrt_free (src.elements._buffer);

    CdrStreamKeySize_empty_external_seq dst = { 0 };
    CU_ASSERT_EQ_FATAL (dds_stream_read_keyhash (hash, &dst, a, &desc, DDS_STREAM_NORMALIZE_FLAG_NONE), n == limit);
    CU_ASSERT_EQ_FATAL (dst.elements._length, n == limit ? n : 0);
    for (uint32_t i = 0; i < dst.elements._length; i++)
    {
      CU_ASSERT_FATAL (dst.elements._buffer[i].middle != NULL);
      CU_ASSERT_FATAL (dst.elements._buffer[i].middle->leaf != NULL);
      CU_ASSERT_EQ (dst.elements._buffer[i].middle->leaf->payload[0], 0);
    }
    dds_stream_free_sample (&dst, a, desc.ops.ops);
  }
  dds_cdrstream_desc_fini (&desc, a);
}

CU_Test(ddsc_cdrstream, desc_init_rejects_invalid_ops)
{
  /* A malformed descriptor must fail initialization rather than abort or spin. */
  static const uint32_t unknown_opcode[] = { 0xfe000000u, DDS_OP_RTS };
  static const uint32_t toplevel_stu[] = { DDS_OP_ADR | DDS_OP_TYPE_STU, 0, DDS_OP_RTS };
  static const uint32_t kof_member[] = { DDS_OP_KOF | 1, 0, DDS_OP_RTS };
  static const uint32_t seq_of_ext[] = {
    DDS_OP_ADR | DDS_OP_TYPE_SEQ | (DDS_OP_VAL_EXT << 8), 0, 0, (4u << 16) + 5u,
    DDS_OP_RTS, DDS_OP_RTS
  };
  static const uint32_t plc_without_plm[] = { DDS_OP_PLC, DDS_OP_ADR | DDS_OP_TYPE_4BY, 0, DDS_OP_RTS };
  static const struct { const char *name; const uint32_t *ops; uint32_t nops; } tests[] = {
    { "unknown opcode", unknown_opcode, sizeof (unknown_opcode) / sizeof (unknown_opcode[0]) },
    { "top-level STU", toplevel_stu, sizeof (toplevel_stu) / sizeof (toplevel_stu[0]) },
    { "KOF member", kof_member, sizeof (kof_member) / sizeof (kof_member[0]) },
    { "sequence of EXT", seq_of_ext, sizeof (seq_of_ext) / sizeof (seq_of_ext[0]) },
    { "PLC without PLM", plc_without_plm, sizeof (plc_without_plm) / sizeof (plc_without_plm[0]) }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    printf ("desc_init_rejects_invalid_ops: %s\n", tests[i].name);
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ (dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (uint32_t), dds_alignof (uint32_t), 0,
      tests[i].ops, tests[i].nops, NULL, 0), DDS_RETCODE_BAD_PARAMETER);
    CU_ASSERT (desc.ops.ops == NULL);
  }

  enum dds_cdr_type_extensibility ext;
  CU_ASSERT (!dds_stream_extensibility (unknown_opcode, &ext));
  CU_ASSERT (!dds_stream_extensibility (kof_member, &ext));
}

CU_Test(ddsc_cdrstream, standalone_key_ops_report_invalid_desc)
{
  /* A standalone descriptor derives its key metadata per call. If that
     fails, reading or converting a key must report it to the caller. */
  static const uint32_t ops[] = { 0xfe000000u, DDS_OP_RTS };
  const struct dds_cdrstream_desc desc = {
    .size = sizeof (uint32_t), .align = dds_alignof (uint32_t),
    .ops = { .nops = sizeof (ops) / sizeof (ops[0]), .ops = (uint32_t *) ops }
  };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  unsigned char buf[4] = { 0 };
  uint32_t sample = 0;

  dds_istream_t is;
  dds_istream_init_well_formed (&is, sizeof (buf), buf, DDSI_RTPS_CDR_ENC_VERSION_2);
  CU_ASSERT (!dds_stream_read_key (&is, (char *) &sample, a, &desc));

  dds_istream_init_well_formed (&is, sizeof (buf), buf, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_ostream_t os;
  dds_ostream_init (&os, a, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  CU_ASSERT (!dds_stream_extract_key_from_key (&is, &os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, &desc));
  CU_ASSERT_EQ (os.m_index, 0);
  dds_ostream_fini (&os, a);

  dds_istream_init_well_formed (&is, sizeof (buf), buf, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_ostreamBE_t osbe;
  dds_ostreamBE_init (&osbe, a, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  CU_ASSERT (!dds_stream_extract_keyBE_from_key (&is, &osbe, DDS_CDR_KEY_SERIALIZATION_KEYHASH, a, &desc));
  dds_ostreamBE_fini (&osbe, a);
}

CU_Test(ddsc_cdrstream, direct_keyhash_zero_stride_sequence)
{
  /* A descriptor from the type builder gives an empty struct a zero stride.
     Its key fits in a key hash, which must give the key back, but direct
     KeyHash recovery charges such an element 16 bytes of its budget of 64
     KiB, as reading it takes time and the length word can be anything. The
     buffer costs 16 bytes as well. */
  static const uint32_t ops[] = {
    DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_STU, 0, 0, (4u << 16) + 5u,
    DDS_OP_RTS, DDS_OP_RTS
  };
  static const dds_key_descriptor_t keys[] = { { .m_name = "elements", .m_offset = 0, .m_idx = 0 } };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_init_with_nops (&desc, a, sizeof (dds_sequence_t), dds_alignof (dds_sequence_t), 0,
    ops, sizeof (ops) / sizeof (ops[0]), keys, 1), DDS_RETCODE_OK);
  const uint32_t limit = (65536 - 16) / 16;
  const uint32_t ns[] = { 0, 1, limit, limit + 1, UINT32_MAX };
  for (size_t i = 0; i < sizeof (ns) / sizeof (ns[0]); i++)
  {
    const uint32_t n = ns[i];
    const bool ok = n <= limit;
    uint8_t placeholder = 0;
    dds_sequence_t src = { ._length = n, ._maximum = n, ._buffer = &placeholder }, dst = { 0 };
    unsigned char hash[DDS_FIXED_KEY_MAX_SIZE] = { 0 };
    write_empty_sequence_keyhash (hash, &src, &desc);
    CU_ASSERT_EQ (dds_stream_read_keyhash (hash, &dst, a, &desc, DDS_STREAM_NORMALIZE_FLAG_NONE), ok);
    CU_ASSERT_EQ (dst._length, ok ? n : 0);
    CU_ASSERT ((dst._buffer == NULL) == (!ok || n == 0));
    dds_stream_free_sample (&dst, a, desc.ops.ops);
  }
  dds_cdrstream_desc_fini (&desc, a);
}

static void *empty_element_malloc (size_t size)
{
  /* The external-sequence test also allocates the sequence header. */
  CU_ASSERT (size == 1 || size == sizeof (dds_sequence_t));
  return dds_alloc (size);
}

static void *empty_element_realloc (void *ptr, size_t size)
{
  CU_ASSERT_EQ (size, 1);
  return dds_realloc (ptr, size);
}

CU_Test (ddsc_cdrstream, allocate_zero_stride_external_sequence)
{
  /* Reading the newly allocated sequence uses malloc for its element buffer.
     Reading into an existing sequence exercises realloc in the test below. */
  static const uint32_t ops[] = {
    DDS_OP_ADR | DDS_OP_FLAG_EXT | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_STU,
      0, 0, (4u << 16) + 5u,
    DDS_OP_RTS, DDS_OP_RTS
  };
  const struct dds_cdrstream_allocator a = { empty_element_malloc, empty_element_realloc, dds_free };
  const uint32_t cdr[] = { 4, 3 };
  dds_sequence_t *seq = NULL;
  dds_istream_t is;
  dds_istream_init_well_formed (&is, sizeof (cdr), cdr, XCDR2);
  CU_ASSERT_FATAL (dds_stream_read (&is, (char *) &seq, &a, ops) == ops + 4);
  CU_ASSERT_EQ (is.m_index, sizeof (cdr));
  CU_ASSERT_FATAL (seq != NULL);
  CU_ASSERT_EQ (seq->_length, 3);
  CU_ASSERT (seq->_buffer != NULL);
  dds_stream_free_sample (&seq, &a, ops);
}

CU_TheoryDataPoints (ddsc_cdrstream, normalize_zero_stride_sequence) = {
  CU_DataPoints (uint32_t, XCDR1, XCDR1, XCDR2, XCDR2),
  CU_DataPoints (bool, false, true, false, true)
};

CU_Theory ((uint32_t version, bool swap), ddsc_cdrstream, normalize_zero_stride_sequence)
{
  struct sample {
    dds_sequence_t elements;
    uint32_t marker;
  };
  /* Match the zero native stride of a dynamically built empty final struct.
     The following member must remain readable even for a nonempty sequence. */
  static const uint32_t ops[] = {
    DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_STU,
      offsetof (struct sample, elements), 0, (4u << 16) + 7u,
    DDS_OP_ADR | DDS_OP_TYPE_4BY, offsetof (struct sample, marker),
    DDS_OP_RTS, DDS_OP_RTS
  };
  static const dds_key_descriptor_t keys[] = { { .m_name = "elements", .m_offset = 0, .m_idx = 0 } };
  static const uint32_t lengths[] = { 0, 1, 3 };
  const struct dds_cdrstream_allocator sample_allocator = { empty_element_malloc, empty_element_realloc, dds_free };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_init_with_nops (&desc, a, sizeof (struct sample), dds_alignof (struct sample), 0,
    ops, sizeof (ops) / sizeof (ops[0]), keys, 1), DDS_RETCODE_OK);
  struct sample dst = { 0 };
  for (size_t n = 0; n < sizeof (lengths) / sizeof (lengths[0]); n++)
  {
    /* XCDR2 adds a collection DHEADER covering only the length word. */
    const uint32_t expected[] = { 4, lengths[n], 0x12345678 };
    const uint32_t first = (version == XCDR1) ? 1 : 0;
    const uint32_t size = (uint32_t) sizeof (expected) - first * (uint32_t) sizeof (expected[0]);
    /* Swap all of expected rather than the first size bytes of cdr: gcc's
       analyzer cannot bound a loop over size / 4 and reports an overflow. */
    uint32_t input[sizeof (expected) / sizeof (expected[0])];
    for (size_t i = 0; i < sizeof (expected) / sizeof (expected[0]); i++)
      input[i] = swap ? ddsrt_bswap4u (expected[i]) : expected[i];
    uint32_t cdr[3];
    memcpy (cdr, input + first, size);
    uint32_t actual_size = 0;
    const enum dds_stream_normalize_result res = dds_stream_normalize (cdr, size, swap, version, &desc, false, &actual_size);
    CU_ASSERT_EQ (res, DDS_STREAM_NORMALIZE_SUCCESS);
    if (res != DDS_STREAM_NORMALIZE_SUCCESS)
      continue;
    CU_ASSERT_EQ_FATAL (actual_size, size);
    CU_ASSERT_MEMEQ_FATAL (cdr, actual_size, expected + first, size);

    dds_istream_t is;
    dds_istream_init_well_formed (&is, actual_size, cdr, version);
    dds_stream_read_sample (&is, &dst, &sample_allocator, &desc);
    CU_ASSERT_EQ_FATAL (is.m_index, actual_size);
    CU_ASSERT_EQ_FATAL (dst.elements._length, lengths[n]);
    CU_ASSERT_EQ_FATAL (dst.elements._buffer != NULL, lengths[n] > 0);
    CU_ASSERT_EQ_FATAL (dst.marker, 0x12345678);

    dds_ostream_t os;
    dds_ostream_init (&os, a, 0, version);
    CU_ASSERT_EQ (dds_stream_getsize_sample ((const char *) &dst, &desc, version), size);
    CU_ASSERT_FATAL (dds_stream_write_sample (&os, a, &dst, &desc));
    CU_ASSERT_MEMEQ_FATAL (os.m_buffer, os.m_index, expected + first, size);
    dds_ostream_fini (&os, a);

    /* A caller-owned sequence can retain fewer elements than arrived. */
    uint8_t storage = 0xa5;
    struct sample borrowed = { .elements = { ._buffer = &storage, ._maximum = 1 } };
    dds_istream_init_well_formed (&is, size, cdr, version);
    dds_stream_read_sample (&is, &borrowed, &sample_allocator, &desc);
    CU_ASSERT_EQ (borrowed.elements._length, lengths[n] > 0 ? 1 : 0);
    CU_ASSERT_EQ (borrowed.elements._buffer, &storage);
    CU_ASSERT (!borrowed.elements._release);
    CU_ASSERT_EQ (storage, 0xa5);
    CU_ASSERT_EQ (borrowed.marker, dst.marker);
    CU_ASSERT_EQ (is.m_index, size);
  }
  dds_stream_free_sample (&dst, &sample_allocator, desc.ops.ops);
  dds_cdrstream_desc_fini (&desc, a);
}

CU_Test (ddsc_cdrstream, zero_stride_appendable_sequence)
{
  /* A zero-stride appendable element still has its own DHEADER in XCDR2. */
  static const uint32_t ops[] = {
    DDS_OP_ADR | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_STU, 0, 0, (4u << 16) + 5u,
    DDS_OP_RTS, DDS_OP_DLC, DDS_OP_RTS
  };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_init_with_nops (&desc, a, sizeof (dds_sequence_t), dds_alignof (dds_sequence_t),
    0, ops, sizeof (ops) / sizeof (ops[0]), NULL, 0), DDS_RETCODE_OK);
  const uint32_t expected[] = { 12, 2, 0, 0 };
  uint8_t placeholder = 0;
  dds_sequence_t src = { ._length = 2, ._maximum = 2, ._buffer = &placeholder };
  dds_ostream_t os;
  dds_ostream_init (&os, a, 0, XCDR2);
  CU_ASSERT_EQ (dds_stream_getsize_sample ((const char *) &src, &desc, XCDR2), sizeof (expected));
  CU_ASSERT_FATAL (dds_stream_write_sample (&os, a, &src, &desc));
  CU_ASSERT_MEMEQ_FATAL (os.m_buffer, os.m_index, expected, sizeof (expected));
  uint32_t size;
  CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, os.m_index, false, XCDR2, &desc, false, &size), DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (size, sizeof (expected));
  dds_istream_t is;
  dds_istream_init_well_formed (&is, size, os.m_buffer, XCDR2);
  dds_sequence_t dst = { 0 };
  dds_stream_read_sample (&is, &dst, a, &desc);
  CU_ASSERT_EQ (dst._length, 2);
  CU_ASSERT_NEQ (dst._buffer, NULL);
  CU_ASSERT_EQ (is.m_index, size);
  dds_stream_free_sample (&dst, a, ops);
  dds_ostream_fini (&os, a);
  dds_cdrstream_desc_fini (&desc, a);
}

#define D(n) (&CdrStreamKeyExt_ ## n ## _desc)
CU_Test(ddsc_cdrstream, key_flags_ext)
{
  static const struct {
    const dds_topic_descriptor_t *desc;
    bool key_appendable;
    bool key_mutable;
  } tests[] = {
    { D(t1), false, false },
    { D(t1a), false, false },
    { D(t2), true, false },
    { D(t3), false, true },
    { D(t4), false, false },
    { D(t4a), true, false },
    { D(t4b), true, false },
    { D(t5), false, false },
    { D(t5a), false, true },
    { D(t5b), false, true },
    { D(t6), true, false },
    { D(t6a), true, true },
    { D(t6b), true, true },
  };

  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
    tprintf ("running test for type: %s\n", tests[i].desc->m_typename);
    struct dds_cdrstream_desc desc;
    dds_cdrstream_desc_from_topic_desc (&desc, tests[i].desc);
    uint32_t key_flags = desc.flagset;
    CU_ASSERT_EQ_FATAL ((key_flags & DDS_TOPIC_KEY_APPENDABLE) != 0, tests[i].key_appendable);
    CU_ASSERT_EQ_FATAL ((key_flags & DDS_TOPIC_KEY_MUTABLE) != 0, tests[i].key_mutable);
    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}
#undef D

/* A wide character is a UTF-16 code unit in the CDR and a wchar_t in
   memory, also in an array in the key of a final type, which is read and
   sized through the key list of the descriptor */
CU_Test (ddsc_cdrstream, key_wchar_final)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  const CdrStreamKeyExt_wkn s = { .v = 1, .n = { .a = L'a', .b = { 0x20ac, 0xffff }, .v = 2 } };
  const uint16_t expected[] = { 0x61, 0x20ac, 0xffff };
  const unsigned char expectedBE[] = { 0x00, 0x61, 0x20, 0xac, 0xff, 0xff };
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamKeyExt_wkn_desc), DDS_RETCODE_OK);
  CU_ASSERT_FATAL (!(desc.flagset & (DDS_TOPIC_KEY_APPENDABLE | DDS_TOPIC_KEY_MUTABLE | DDS_TOPIC_KEY_ARRAY_NONPRIM)));
  for (int v = 0; v < 2; v++)
  {
    const enum dds_cdr_enc_version xv = v ? XCDR2 : XCDR1;
    dds_ostream_t os;
    dds_ostream_init (&os, a, 0, xv);
    CU_ASSERT_FATAL (dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, (const char *) &s, &desc));
    CU_ASSERT_MEMEQ (os.m_buffer, os.m_index, expected, sizeof (expected));
    CU_ASSERT_EQ (dds_stream_getsize_key ((const char *) &s, &desc, xv), sizeof (expected));
    uint32_t actsize;
    CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, os.m_index, false, xv, &desc, true, &actsize), DDS_STREAM_NORMALIZE_SUCCESS);
    dds_istream_t is;
    dds_istream_init_well_formed (&is, actsize, os.m_buffer, xv);
    CdrStreamKeyExt_wkn r;
    memset (&r, 0, sizeof (r));
    CU_ASSERT (dds_stream_read_key (&is, (char *) &r, a, &desc));
    CU_ASSERT_EQ (is.m_index, actsize);
    CU_ASSERT_EQ (r.n.a, s.n.a);
    CU_ASSERT_EQ (r.n.b[0], s.n.b[0]);
    CU_ASSERT_EQ (r.n.b[1], s.n.b[1]);
    dds_ostream_fini (&os, a);

    /* The same in big-endian, byte-swapped by normalizing it */
    dds_ostreamBE_t osbe;
    dds_ostreamBE_init (&osbe, a, 0, xv);
    CU_ASSERT_FATAL (dds_stream_write_keyBE (&osbe, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, (const char *) &s, &desc));
    CU_ASSERT_MEMEQ (osbe.x.m_buffer, osbe.x.m_index, expectedBE, sizeof (expectedBE));
    CU_ASSERT_EQ_FATAL (dds_stream_normalize (osbe.x.m_buffer, osbe.x.m_index, DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN, xv, &desc, true, &actsize), DDS_STREAM_NORMALIZE_SUCCESS);
    dds_istream_init_well_formed (&is, actsize, osbe.x.m_buffer, xv);
    memset (&r, 0, sizeof (r));
    CU_ASSERT (dds_stream_read_key (&is, (char *) &r, a, &desc));
    CU_ASSERT_EQ (is.m_index, actsize);
    CU_ASSERT_EQ (r.n.a, s.n.a);
    CU_ASSERT_EQ (r.n.b[0], s.n.b[0]);
    CU_ASSERT_EQ (r.n.b[1], s.n.b[1]);
    dds_ostreamBE_fini (&osbe, a);
  }

  /* The key hash is the big-endian key, padded with zeros */
  {
    dds_ostreamBE_t hash;
    dds_ostreamBE_init (&hash, a, 0, XCDR2);
    CU_ASSERT_FATAL (dds_stream_write_keyBE (&hash, DDS_CDR_KEY_SERIALIZATION_KEYHASH, a, (const char *) &s, &desc));
    CU_ASSERT_MEMEQ_FATAL (hash.x.m_buffer, hash.x.m_index, expectedBE, sizeof (expectedBE));
    unsigned char keyhash[DDS_FIXED_KEY_MAX_SIZE] = { 0 };
    memcpy (keyhash, expectedBE, sizeof (expectedBE));
    CdrStreamKeyExt_wkn r;
    memset (&r, 0, sizeof (r));
    CU_ASSERT_FATAL (dds_stream_read_keyhash (keyhash, &r, a, &desc, DDS_STREAM_NORMALIZE_FLAG_NONE));
    CU_ASSERT_EQ (r.n.a, s.n.a);
    CU_ASSERT_EQ (r.n.b[0], s.n.b[0]);
    CU_ASSERT_EQ (r.n.b[1], s.n.b[1]);
    dds_ostreamBE_fini (&hash, a);
  }
  dds_cdrstream_desc_fini (&desc, a);

  /* Taking the invalid sample of a dispose of an instance that the reader
     has not seen reads the key */
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  char name[100];
  create_unique_topic_name ("ddsc_cdrstream", name, sizeof (name));
  const dds_entity_t tp = dds_create_topic (pp, &CdrStreamKeyExt_wkn_desc, name, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp, 0);
  const dds_entity_t reader = dds_create_reader (pp, tp, NULL, NULL);
  CU_ASSERT_GT_FATAL (reader, 0);
  const dds_entity_t writer = dds_create_writer (pp, tp, NULL, NULL);
  CU_ASSERT_GT_FATAL (writer, 0);
  CU_ASSERT_EQ_FATAL (dds_dispose (writer, &s), DDS_RETCODE_OK);
  void *ptrs[1] = { NULL };
  dds_sample_info_t si;
  CU_ASSERT_EQ_FATAL (dds_take (reader, ptrs, &si, 1, 1), 1);
  CU_ASSERT (!si.valid_data);
  CU_ASSERT_EQ (si.instance_state, DDS_NOT_ALIVE_DISPOSED_INSTANCE_STATE);
  const CdrStreamKeyExt_wkn *r = ptrs[0];
  CU_ASSERT_EQ (r->n.a, s.n.a);
  CU_ASSERT_EQ (r->n.b[0], s.n.b[0]);
  CU_ASSERT_EQ (r->n.b[1], s.n.b[1]);
  CU_ASSERT_EQ (dds_return_loan (reader, ptrs, 1), DDS_RETCODE_OK);
  dds_delete (pp);
}

/* An error in the size of a key that is sized by going through all
   instructions, here a bounded string without a terminator, gives
   SIZE_MAX, as for keys sized through the key list */
CU_Test (ddsc_cdrstream, key_size_error)
{
  const CdrStreamKeyExt_bk s = { .s = { 'a', 'b', 'c', 'd' }, .v = 1 };
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamKeyExt_bk_desc), DDS_RETCODE_OK);
  CU_ASSERT_FATAL (desc.flagset & DDS_TOPIC_KEY_APPENDABLE);
  CU_ASSERT_EQ (dds_stream_getsize_key ((const char *) &s, &desc, XCDR2), SIZE_MAX);
  dds_ostream_t os;
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, XCDR2);
  CU_ASSERT (!dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, &dds_cdrstream_default_allocator, (const char *) &s, &desc));
  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  const CdrStreamKeyExt_bk t = { .s = "abc", .v = 1 };
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, XCDR2);
  CU_ASSERT_FATAL (dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, &dds_cdrstream_default_allocator, (const char *) &t, &desc));
  CU_ASSERT_EQ (dds_stream_getsize_key ((const char *) &t, &desc, XCDR2), os.m_index);
  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

static ddsrt_hh_hash_fn layout_hash;
static uint32_t layout_lookups;

static uint32_t count_layout_lookup (const void *key)
{
  layout_lookups++;
  return layout_hash (key);
}

CU_Test(ddsc_cdrstream, shared_union_key_size)
{
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamKeySize_shared_union_key_desc), DDS_RETCODE_OK);
  CU_ASSERT_FATAL (desc.member_ids.has_keyholder_layouts != 0);
  /* Each of four unions has three labels for the same arm. Count canonical
     layout lookups on this descriptor only, independently of machine speed. */
  layout_hash = desc.member_ids.table->hash;
  desc.member_ids.table->hash = count_layout_lookup;
  layout_lookups = 0;
  uint32_t sz1, sz2;
  const uint32_t flags = dds_stream_descriptor_flags (&desc, 0, &sz1, &sz2);
  desc.member_ids.table->hash = layout_hash;
  tprintf ("shared union layout lookups: %"PRIu32"\n", layout_lookups);
  CU_ASSERT_LEQ (layout_lookups, 8);
  CU_ASSERT_EQ (sz1, 6);
  CU_ASSERT_EQ (sz2, 6);
  CU_ASSERT (flags & DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

#define D(n) (&CdrStreamKeyFlags_ ## n ## _desc)
CU_Test(ddsc_cdrstream, key_flags_various)
{
  static const struct {
    const dds_topic_descriptor_t *desc;
    bool key_array_non_prim;
  } tests[] = {
    { D(t1), true },
  };

  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++) {
    tprintf ("running test for type: %s\n", tests[i].desc->m_typename);
    struct dds_cdrstream_desc desc;
    dds_cdrstream_desc_from_topic_desc (&desc, tests[i].desc);
    uint32_t key_flags = desc.flagset;
    CU_ASSERT_EQ_FATAL ((key_flags & DDS_TOPIC_KEY_ARRAY_NONPRIM) != 0, tests[i].key_array_non_prim);
    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}
#undef D

typedef struct MutStructSeq
{
  dds_sequence_long b;
  uint8_t c;
} MutStructSeq;

typedef struct ExternMutStructSeq
{
  struct MutStructSeq * x;
} ExternMutStructSeq;

static const uint32_t ExternMutStructSeq_ops [] =
{
  /* ExternMutStructSeq */
  DDS_OP_DLC,
  DDS_OP_ADR | DDS_OP_FLAG_OPT | DDS_OP_FLAG_EXT | DDS_OP_TYPE_EXT, offsetof (ExternMutStructSeq, x), (4u << 16u) + 5u /* MutStructSeq */, sizeof (MutStructSeq),
  DDS_OP_RTS,

  /* MutStructSeq */
  DDS_OP_PLC,
  DDS_OP_PLM | 5, 1u,
  DDS_OP_PLM | 6, 2u,
  DDS_OP_RTS,
  DDS_OP_ADR | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN, offsetof (MutStructSeq, b),
  DDS_OP_RTS,
  DDS_OP_ADR | DDS_OP_TYPE_1BY, offsetof (MutStructSeq, c),
  DDS_OP_RTS
};

CU_Test(ddsc_cdrstream, init_sequence_in_external_struct)
{
  static ALIGNED_CDR_BUFFER_INIT (cdr,
    0x0d, 0x00, 0x00, 0x00, // 13 bytes follow for ExternMutStructSeq
    0x01, 0x00, 0x00, 0x00, // optional member present + 3x pad
    0x05, 0x00, 0x00, 0x00, // 5 bytes follow for MutStructSeq
    0x02, 0x00, 0x00, 0x00, // EM: id=2, length code 0 = 1B
    0x7b                    // 123: magic value for "c"
  );
  struct dds_cdrstream_desc descr;
  memset (&descr, 0, sizeof (descr));
  dds_cdrstream_desc_init_with_nops (&descr, &dds_cdrstream_default_allocator, sizeof (ExternMutStructSeq), dds_alignof (ExternMutStructSeq), 0, ExternMutStructSeq_ops, sizeof (ExternMutStructSeq_ops) / sizeof (ExternMutStructSeq_ops[0]), NULL, 0);
  uint32_t actual_size;
  const bool byteswap = (DDSRT_ENDIAN != DDSRT_LITTLE_ENDIAN);
  const enum dds_stream_normalize_result norm_ok = dds_stream_normalize (cdr.data, sizeof (cdr.data), byteswap, DDSI_RTPS_CDR_ENC_VERSION_2, &descr, false, &actual_size);
  CU_ASSERT_FATAL (norm_ok == DDS_STREAM_NORMALIZE_SUCCESS && actual_size == sizeof (cdr.data));
  dds_istream_t is;
  dds_istream_init_well_formed (&is, sizeof (cdr.data), cdr.data, DDSI_RTPS_CDR_ENC_VERSION_2);
  ExternMutStructSeq * sample = ddsrt_calloc (1, sizeof (*sample));
  dds_stream_read_sample (&is, sample, &dds_cdrstream_default_allocator, &descr);
  dds_stream_free_sample (sample, &dds_cdrstream_default_allocator, descr.ops.ops);
  ddsrt_free (sample);
  dds_cdrstream_desc_fini (&descr, &dds_cdrstream_default_allocator);
}


#define D(n) (&CdrStreamChecking_ ## n ## _desc)
#define C(n) &(CdrStreamChecking_ ## n)
CU_Test (ddsc_cdrstream, check_write_reject)
{
  // Most are for checking it rejects something, but for example with @external
  // it needs to accept null pointers in some cases.  Hence the handful of cases
  // that are expected to result in correct CDR
  const union { CdrStreamChecking_en2 u; int i; } out_of_range_enum = { .i = 1 };
  const struct {
    const dds_topic_descriptor_t *desc;
    const void *sample;
    const char *description;
    uint32_t cdrsize_if_ok;
    const uint8_t *cdr_if_ok;
  } tests[] = {
    { D(t1), C(t1){.f1={._length=2,._buffer=(uint8_t[]){1,2}}}, "oversize sequence" },
    { D(t1), C(t1){.f1={._length=1,._buffer=NULL}}, "non-empty sequence with null pointer" },
    { D(t2), C(t2){.f1=out_of_range_enum.u}, "out-of-range enum" },
    { D(t3), C(t3){.f1=2}, "out-of-range bitmask" },
    { D(t4), C(t4){.f1=NULL}, "@external w/ null pointer" },
    { D(t4a), C(t4a){.f1=NULL}, "@external @optional w/ null pointer", 1, (uint8_t[]){0} },
    { D(t4b), C(t4b){.f1=NULL}, "@external string w/ null pointer", 5, (uint8_t[]){SER32(1),0} },
    { D(t5), C(t5){.f1={._d=0,._u={.c0=NULL}}}, "union with @external w/ null pointer" },
    { D(t5), C(t5){.f1={._d=1,._u={.c1=NULL}}}, "union with @external string w/ null pointer", 9, (uint8_t[]){1, 0,0,0, SER32(1),0} },
    { D(t6), C(t6x){.f1=0}, "boolean 0", 1, (uint8_t[]){0} },
    { D(t6), C(t6x){.f1=1}, "boolean 1", 1, (uint8_t[]){1} },
    { D(t6), C(t6x){.f1=2}, "boolean 2", 1, (uint8_t[]){1} },
    { D(t6), C(t6x){.f1=255}, "boolean 255", 1, (uint8_t[]){1} },
    { D(t7), C(t7x){.f1={._d=0,._u={.c1=3}}}, "disc bool 0", 1, (uint8_t[]){0} },
    { D(t7), C(t7x){.f1={._d=1,._u={.c1=3}}}, "disc bool 1", 2, (uint8_t[]){1,1} },
    { D(t7), C(t7x){.f1={._d=2,._u={.c1=3}}}, "disc bool 2", 2, (uint8_t[]){1,1} },
    { D(t7), C(t7x){.f1={._d=255,._u={.c1=3}}}, "disc bool 255", 2, (uint8_t[]){1,1} },
    { D(t8), C(t8x){.f1={0,0}}, "boolean arr 0", 2, (uint8_t[]){0,0} },
    { D(t8), C(t8x){.f1={1,1}}, "boolean arr 1", 2, (uint8_t[]){1,1} },
    { D(t8), C(t8x){.f1={1,2}}, "boolean arr 2", 2, (uint8_t[]){1,1} },
    { D(t8), C(t8x){.f1={255,2}}, "boolean arr 255", 2, (uint8_t[]){1,1} }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    const uint32_t xcdr_version = DDSI_RTPS_CDR_ENC_VERSION_2;
    tprintf("running test for desc %s: %s\n", tests[i].desc->m_typename, tests[i].description);

    struct dds_cdrstream_desc desc;
    dds_cdrstream_desc_from_topic_desc (&desc, tests[i].desc);
    assert (desc.ops.ops);

    size_t size = dds_stream_getsize_sample (tests[i].sample, &desc, xcdr_version);
    dds_ostream_t os = { .m_xcdr_version = xcdr_version };
    bool ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, tests[i].sample, &desc);
    CU_ASSERT_FATAL (ret == (tests[i].cdr_if_ok != NULL));
    if (tests[i].cdr_if_ok)
    {
      CU_ASSERT_EQ_FATAL (size, os.m_index);
      CU_ASSERT_MEMEQ_FATAL (tests[i].cdr_if_ok, tests[i].cdrsize_if_ok, os.m_buffer, os.m_index);
    }

    if (desc.keys.nkeys)
    {
      // Repeat with key serialization: type and data are so simple that the result should
      // be exactly the same as for the full sample. The point is to check that the key
      // serialization handling also handles these edge cases correctly.
      size = dds_stream_getsize_key (tests[i].sample, &desc, xcdr_version);
      os.m_index = 0;
      ret = dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, &dds_cdrstream_default_allocator, tests[i].sample, &desc);
      CU_ASSERT_FATAL (ret == (tests[i].cdr_if_ok != NULL));
      if (tests[i].cdr_if_ok)
      {
        CU_ASSERT_EQ_FATAL (size, os.m_index);
        CU_ASSERT_MEMEQ_FATAL (tests[i].cdr_if_ok, tests[i].cdrsize_if_ok, os.m_buffer, os.m_index);
      }
    }

    dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}
#undef C
#undef D


#define D(n) (&CdrStreamChecking_ ## n ## _desc)
CU_Test (ddsc_cdrstream, check_normalize_boolean)
{
  // Need to verify that stream_normalize cleans up the booleans
  const struct {
    const dds_topic_descriptor_t *desc;
    const char *description;
    uint32_t cdrsize;
    const uint8_t *cdr;
    const uint8_t *ncdr;
  } tests[] = {
    { D(t6), "boolean 0", 1, (uint8_t[]){0}, (uint8_t[]){0} },
    { D(t6), "boolean 1", 1, (uint8_t[]){1}, (uint8_t[]){1} },
    { D(t6), "boolean 2", 1, (uint8_t[]){2}, (uint8_t[]){1} },
    { D(t6), "boolean 255", 1, (uint8_t[]){255}, (uint8_t[]){1} },
    { D(t7), "disc bool 0", 1, (uint8_t[]){0}, (uint8_t[]){0} },
    // also check correct label is entered by checking it normalizes the bool there, too
    { D(t7), "disc bool 1", 2, (uint8_t[]){1,3}, (uint8_t[]){1,1} },
    { D(t7), "disc bool 2", 2, (uint8_t[]){2,3}, (uint8_t[]){1,1} },
    { D(t7), "disc bool 255", 2, (uint8_t[]){255,3}, (uint8_t[]){1,1} },
    { D(t8), "boolean arr 0", 2, (uint8_t[]){0,0}, (uint8_t[]){0,0} },
    { D(t8), "boolean arr 1", 2, (uint8_t[]){1,1}, (uint8_t[]){1,1} },
    { D(t8), "boolean arr 2", 2, (uint8_t[]){1,2}, (uint8_t[]){1,1} },
    { D(t8), "boolean arr 255", 2, (uint8_t[]){255,1}, (uint8_t[]){1,1} }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf("running test for desc %s: %s\n", tests[i].desc->m_typename, tests[i].description);

    struct dds_cdrstream_desc desc;
    dds_cdrstream_desc_from_topic_desc (&desc, tests[i].desc);
    assert (desc.ops.ops);

    void *cdr = ddsrt_memdup (tests[i].cdr, tests[i].cdrsize);
    uint32_t act_size;
    enum dds_stream_normalize_result ret = dds_stream_normalize (cdr, tests[i].cdrsize, false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &act_size);
    CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_MEMEQ_FATAL (cdr, act_size, tests[i].ncdr, tests[i].cdrsize);
    if (desc.keys.nkeys)
    {
      ret = dds_stream_normalize (cdr, tests[i].cdrsize, true, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &act_size);
      CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_MEMEQ_FATAL (cdr, act_size, tests[i].ncdr, tests[i].cdrsize);
    }
    ddsrt_free (cdr);
    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}
#undef D

typedef struct CdrStreamEnumMeta {
  uint32_t e;
} CdrStreamEnumMeta;

#define CDRSTREAM_ENUM_META_INSN32 (DDS_OP_ADR | DDS_OP_TYPE_ENU | DDS_OP_FLAG_TYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT))
#define CDRSTREAM_ENUM_META_INSN8 (DDS_OP_ADR | DDS_OP_TYPE_ENU | DDS_OP_FLAG_TYPE_TC_DEF | (0u << DDS_OP_FLAG_SZ_SHIFT))

static const uint32_t CdrStreamEnumMeta_ops[] = {
  CDRSTREAM_ENUM_META_INSN32, offsetof (CdrStreamEnumMeta, e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 0u, 0u,
  DDS_OP_RTS
};

static const uint32_t CdrStreamEnumMetaKey_ops[] = {
  CDRSTREAM_ENUM_META_INSN32 | DDS_OP_FLAG_KEY, offsetof (CdrStreamEnumMeta, e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 0u, 0u,
  DDS_OP_RTS
};

static const dds_key_descriptor_t CdrStreamEnumMeta_keys[] = {
  { .m_name = "e", .m_offset = 0u, .m_idx = 0u }
};

static const uint32_t CdrStreamEnumMetaReject_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_ENU | DDS_OP_FLAG_TYPE_TC_DEF | DDS_OP_FLAG_TYPE_TC_TRIM | (2u << DDS_OP_FLAG_SZ_SHIFT), offsetof (CdrStreamEnumMeta, e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 0u, 0u,
  DDS_OP_RTS
};

static const uint32_t CdrStreamEnumMetaOld_ops[] = {
  CDRSTREAM_ENUM_META_INSN32, offsetof (CdrStreamEnumMeta, e), UINT32_MAX,
  DDS_OP_RTS
};

static const uint32_t CdrStreamEnumMeta8_ops[] = {
  CDRSTREAM_ENUM_META_INSN8, offsetof (CdrStreamEnumMeta, e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, UINT32_MAX, 1u, 0xffu,
  DDS_OP_RTS,
  DDS_OP_EVM | 0u, 0u,
  DDS_OP_RTS
};

static const uint32_t CdrStreamEnumMeta8Key_ops[] = {
  CDRSTREAM_ENUM_META_INSN8 | DDS_OP_FLAG_KEY, offsetof (CdrStreamEnumMeta, e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, UINT32_MAX, 1u, 0xffu,
  DDS_OP_RTS,
  DDS_OP_EVM | 0u, 0u,
  DDS_OP_RTS
};

typedef struct CdrStreamEnumArrayMeta {
  uint32_t e[3];
} CdrStreamEnumArrayMeta;

static const uint32_t CdrStreamEnumArrayMeta_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ENU | DDS_OP_FLAG_SUBTYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), offsetof (CdrStreamEnumArrayMeta, e), 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 0u, 0u,
  DDS_OP_RTS
};

typedef struct CdrStreamEnumAppendableDefaultMeta {
  uint32_t a;
  uint32_t e;
} CdrStreamEnumAppendableDefaultMeta;

typedef struct CdrStreamEnumUnionDefaultMeta {
  uint32_t d;
  union {
    uint32_t e;
  } u;
} CdrStreamEnumUnionDefaultMeta;

static const uint32_t CdrStreamEnumAppendableDefaultMeta_ops[] = {
  DDS_OP_DLC,
  DDS_OP_ADR | DDS_OP_TYPE_4BY, offsetof (CdrStreamEnumAppendableDefaultMeta, a),
  CDRSTREAM_ENUM_META_INSN32, offsetof (CdrStreamEnumAppendableDefaultMeta, e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 3u, 0u,
  DDS_OP_RTS
};

static const uint32_t CdrStreamEnumAppendableDefaultMetaKey_ops[] = {
  DDS_OP_DLC,
  CDRSTREAM_ENUM_META_INSN32 | DDS_OP_FLAG_KEY, offsetof (CdrStreamEnumMeta, e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_KOF | 1u, 1u,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 1u, 0u,
  DDS_OP_RTS
};

static const dds_key_descriptor_t CdrStreamEnumAppendableDefaultMetaKey_keys[] = {
  { .m_name = "e", .m_offset = 5u, .m_idx = 0u }
};

static const uint32_t CdrStreamEnumArrayAppendableDefaultMeta_ops[] = {
  DDS_OP_DLC,
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ENU | DDS_OP_FLAG_SUBTYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), offsetof (CdrStreamEnumArrayMeta, e), 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 1u, 0u,
  DDS_OP_RTS
};

static const uint32_t CdrStreamEnumMutableDefaultMeta_ops[] = {
  DDS_OP_PLC,
  DDS_OP_PLM | 3u, 7u,
  DDS_OP_RTS,
  CDRSTREAM_ENUM_META_INSN32, offsetof (CdrStreamEnumMeta, e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 4u, 0u,
  DDS_OP_RTS
};

static const uint32_t CdrStreamEnumMutableDefaultMetaKey_ops[] = {
  DDS_OP_PLC,
  DDS_OP_PLM | 3u, 7u,
  DDS_OP_RTS,
  CDRSTREAM_ENUM_META_INSN32 | DDS_OP_FLAG_KEY, offsetof (CdrStreamEnumMeta, e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_KOF | 1u, 4u,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 4u, 0u,
  DDS_OP_RTS
};

static const dds_key_descriptor_t CdrStreamEnumMutableDefaultMetaKey_keys[] = {
  { .m_name = "e", .m_offset = 8u, .m_idx = 0u }
};

static const uint32_t CdrStreamEnumUnionAppendableDefaultMeta_ops[] = {
  DDS_OP_DLC,
  DDS_OP_ADR | DDS_OP_TYPE_UNI | DDS_OP_SUBTYPE_ENU | DDS_OP_FLAG_SUBTYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), offsetof (CdrStreamEnumUnionDefaultMeta, d), 1u, (9u << 16u) + 5u, UINT32_MAX,
  DDS_OP_JEQ4 | DDS_OP_TYPE_ENU | DDS_OP_FLAG_TYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), 3u, offsetof (CdrStreamEnumUnionDefaultMeta, u.e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 1u, 0u,
  DDS_OP_EVM | 6u, 0u,
  DDS_OP_RTS
};

static const uint32_t CdrStreamEnumUnionAppendableNegativeDefaultMeta_ops[] = {
  DDS_OP_DLC,
  DDS_OP_ADR | DDS_OP_TYPE_UNI | DDS_OP_SUBTYPE_ENU | DDS_OP_FLAG_SUBTYPE_TC_DEF | (0u << DDS_OP_FLAG_SZ_SHIFT), offsetof (CdrStreamEnumUnionDefaultMeta, d), 1u, (9u << 16u) + 5u, UINT32_MAX,
  DDS_OP_JEQ4 | DDS_OP_TYPE_ENU | DDS_OP_FLAG_TYPE_TC_DEF | (0u << DDS_OP_FLAG_SZ_SHIFT), 0xffu, offsetof (CdrStreamEnumUnionDefaultMeta, u.e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, UINT32_MAX, 1u, 0xffu,
  DDS_OP_RTS,
  DDS_OP_EVM | 1u, 0u,
  DDS_OP_EVM | 6u, 0u,
  DDS_OP_RTS
};

static const uint32_t CdrStreamEnumUnionFinalDiscUseDefaultMeta_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_UNI | DDS_OP_SUBTYPE_ENU | DDS_OP_FLAG_SUBTYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), offsetof (CdrStreamEnumUnionDefaultMeta, d), 1u, (9u << 16u) + 5u, UINT32_MAX,
  DDS_OP_JEQ4 | DDS_OP_TYPE_ENU | DDS_OP_FLAG_TYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), 3u, offsetof (CdrStreamEnumUnionDefaultMeta, u.e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 0u, 0u,
  DDS_OP_EVM | 5u, 0u,
  DDS_OP_RTS
};

static const uint32_t CdrStreamEnumUnionMutableDefaultMeta_ops[] = {
  DDS_OP_PLC,
  DDS_OP_ADR | DDS_OP_TYPE_UNI | DDS_OP_SUBTYPE_ENU | DDS_OP_FLAG_SUBTYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), offsetof (CdrStreamEnumUnionDefaultMeta, d), 1u, (9u << 16u) + 5u, UINT32_MAX,
  DDS_OP_JEQ4 | DDS_OP_TYPE_ENU | DDS_OP_FLAG_TYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), 3u, offsetof (CdrStreamEnumUnionDefaultMeta, u.e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_MID | 6u, 123u,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 1u, 0u,
  DDS_OP_EVM | 6u, 0u,
  DDS_OP_RTS
};

typedef struct CdrStreamEnumUnionStructMeta {
  uint32_t before;
  CdrStreamEnumUnionDefaultMeta u;
  uint32_t after;
} CdrStreamEnumUnionStructMeta;

typedef struct CdrStreamMutableUnionKeySkipMeta {
  uint32_t k;
  CdrStreamEnumUnionDefaultMeta u;
} CdrStreamMutableUnionKeySkipMeta;

typedef struct CdrStreamUint8MutableUnionKeyMeta {
  uint8_t d;
  union {
    int16_t i16;
    int32_t i32;
    int64_t i64;
  } u;
} CdrStreamUint8MutableUnionKeyMeta;

typedef struct CdrStreamMutableStructUnionKeyMeta {
  CdrStreamUint8MutableUnionKeyMeta x1;
} CdrStreamMutableStructUnionKeyMeta;

static const uint32_t CdrStreamMutableUnionKeySkipMeta_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_4BY | DDS_OP_FLAG_KEY, offsetof (CdrStreamMutableUnionKeySkipMeta, k),
  DDS_OP_ADR | DDS_OP_TYPE_EXT, offsetof (CdrStreamMutableUnionKeySkipMeta, u), (3u << 16u) + 4u,
  DDS_OP_RTS,
  DDS_OP_PLC,
  DDS_OP_ADR | DDS_OP_TYPE_UNI | DDS_OP_SUBTYPE_ENU | DDS_OP_FLAG_SUBTYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), offsetof (CdrStreamEnumUnionDefaultMeta, d), 1u, (9u << 16u) + 5u, UINT32_MAX,
  DDS_OP_JEQ4 | DDS_OP_TYPE_ENU | DDS_OP_FLAG_TYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), 3u, offsetof (CdrStreamEnumUnionDefaultMeta, u.e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_MID | 12u, 123u,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 7u, 0u,
  DDS_OP_EVM | 12u, 0u,
  DDS_OP_RTS
};

static const dds_key_descriptor_t CdrStreamMutableUnionKeySkipMeta_keys[] = {
  { .m_name = "k", .m_offset = 0u, .m_idx = 0u }
};

static const uint32_t CdrStreamMutableStructUnionKeyMeta_writer_ops[] = {
  DDS_OP_PLC,
  DDS_OP_PLM | 3u, 0u,
  DDS_OP_RTS,
  DDS_OP_ADR | DDS_OP_TYPE_EXT | DDS_OP_FLAG_KEY, offsetof (CdrStreamMutableStructUnionKeyMeta, x1), (3u << 16u) + 4u,
  DDS_OP_RTS,
  DDS_OP_PLC,
  DDS_OP_ADR | DDS_OP_TYPE_UNI | DDS_OP_SUBTYPE_1BY | DDS_OP_FLAG_KEY | DDS_OP_FLAG_MU,
    offsetof (CdrStreamUint8MutableUnionKeyMeta, d), 2u, (12u << 16u) + 4u,
  DDS_OP_JEQ4 | DDS_OP_TYPE_2BY | DDS_OP_FLAG_SGN, 1u, offsetof (CdrStreamUint8MutableUnionKeyMeta, u.i16), UINT32_MAX,
  DDS_OP_JEQ4 | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN, 2u, offsetof (CdrStreamUint8MutableUnionKeyMeta, u.i32), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_KOF | 2u, 4u, 1u,
  DDS_OP_MID | 13u, 1u,
  DDS_OP_MID | 17u, 2u,
  DDS_OP_RTS
};

static const uint32_t CdrStreamMutableStructUnionKeyMeta_reader_ops[] = {
  DDS_OP_PLC,
  DDS_OP_PLM | 3u, 0u,
  DDS_OP_RTS,
  DDS_OP_ADR | DDS_OP_TYPE_EXT | DDS_OP_FLAG_KEY, offsetof (CdrStreamMutableStructUnionKeyMeta, x1), (3u << 16u) + 4u,
  DDS_OP_RTS,
  DDS_OP_PLC,
  DDS_OP_ADR | DDS_OP_TYPE_UNI | DDS_OP_SUBTYPE_1BY | DDS_OP_FLAG_KEY | DDS_OP_FLAG_MU,
    offsetof (CdrStreamUint8MutableUnionKeyMeta, d), 3u, (16u << 16u) + 4u,
  DDS_OP_JEQ4 | DDS_OP_TYPE_2BY | DDS_OP_FLAG_SGN, 1u, offsetof (CdrStreamUint8MutableUnionKeyMeta, u.i16), UINT32_MAX,
  DDS_OP_JEQ4 | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN, 2u, offsetof (CdrStreamUint8MutableUnionKeyMeta, u.i32), UINT32_MAX,
  DDS_OP_JEQ4 | DDS_OP_TYPE_8BY | DDS_OP_FLAG_SGN, 3u, offsetof (CdrStreamUint8MutableUnionKeyMeta, u.i64), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_KOF | 2u, 4u, 1u,
  DDS_OP_MID | 13u, 1u,
  DDS_OP_MID | 17u, 2u,
  DDS_OP_MID | 21u, 3u,
  DDS_OP_RTS
};

static const dds_key_descriptor_t CdrStreamMutableStructUnionKeyMeta_writer_keys[] = {
  { .m_name = "x1._d", .m_offset = 22u, .m_idx = 0u }
};

static const dds_key_descriptor_t CdrStreamMutableStructUnionKeyMeta_reader_keys[] = {
  { .m_name = "x1._d", .m_offset = 26u, .m_idx = 0u }
};

static const uint32_t CdrStreamFinalStructUnionLastDiscUseDefaultMeta_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_4BY, offsetof (CdrStreamEnumUnionStructMeta, before),
  DDS_OP_ADR | DDS_OP_TYPE_EXT, offsetof (CdrStreamEnumUnionStructMeta, u), (3u << 16u) + 4u,
  DDS_OP_RTS,
  DDS_OP_ADR | DDS_OP_TYPE_UNI | DDS_OP_SUBTYPE_ENU | DDS_OP_FLAG_SUBTYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), offsetof (CdrStreamEnumUnionDefaultMeta, d), 1u, (9u << 16u) + 5u, UINT32_MAX,
  DDS_OP_JEQ4 | DDS_OP_TYPE_ENU | DDS_OP_FLAG_TYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), 3u, offsetof (CdrStreamEnumUnionDefaultMeta, u.e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 6u, 0u,
  DDS_OP_EVM | 11u, 0u,
  DDS_OP_RTS
};

static const uint32_t CdrStreamFinalStructUnionThenMemberDiscUseDefaultMeta_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_EXT, offsetof (CdrStreamEnumUnionStructMeta, u), (3u << 16u) + 6u,
  DDS_OP_ADR | DDS_OP_TYPE_4BY, offsetof (CdrStreamEnumUnionStructMeta, after),
  DDS_OP_RTS,
  DDS_OP_ADR | DDS_OP_TYPE_UNI | DDS_OP_SUBTYPE_ENU | DDS_OP_FLAG_SUBTYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), offsetof (CdrStreamEnumUnionDefaultMeta, d), 1u, (9u << 16u) + 5u, UINT32_MAX,
  DDS_OP_JEQ4 | DDS_OP_TYPE_ENU | DDS_OP_FLAG_TYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), 3u, offsetof (CdrStreamEnumUnionDefaultMeta, u.e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 6u, 0u,
  DDS_OP_EVM | 11u, 0u,
  DDS_OP_RTS
};

static const uint32_t CdrStreamAppendableStructUnionLastDiscUseDefaultMeta_ops[] = {
  DDS_OP_DLC,
  DDS_OP_ADR | DDS_OP_TYPE_4BY, offsetof (CdrStreamEnumUnionStructMeta, before),
  DDS_OP_ADR | DDS_OP_TYPE_EXT, offsetof (CdrStreamEnumUnionStructMeta, u), (3u << 16u) + 4u,
  DDS_OP_RTS,
  DDS_OP_ADR | DDS_OP_TYPE_UNI | DDS_OP_SUBTYPE_ENU | DDS_OP_FLAG_SUBTYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), offsetof (CdrStreamEnumUnionDefaultMeta, d), 1u, (9u << 16u) + 5u, UINT32_MAX,
  DDS_OP_JEQ4 | DDS_OP_TYPE_ENU | DDS_OP_FLAG_TYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), 3u, offsetof (CdrStreamEnumUnionDefaultMeta, u.e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 7u, 0u,
  DDS_OP_EVM | 12u, 0u,
  DDS_OP_RTS
};

static const uint32_t CdrStreamAppendableStructUnionThenMemberDiscUseDefaultMeta_ops[] = {
  DDS_OP_DLC,
  DDS_OP_ADR | DDS_OP_TYPE_EXT, offsetof (CdrStreamEnumUnionStructMeta, u), (3u << 16u) + 6u,
  DDS_OP_ADR | DDS_OP_TYPE_4BY, offsetof (CdrStreamEnumUnionStructMeta, after),
  DDS_OP_RTS,
  DDS_OP_ADR | DDS_OP_TYPE_UNI | DDS_OP_SUBTYPE_ENU | DDS_OP_FLAG_SUBTYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), offsetof (CdrStreamEnumUnionDefaultMeta, d), 1u, (9u << 16u) + 5u, UINT32_MAX,
  DDS_OP_JEQ4 | DDS_OP_TYPE_ENU | DDS_OP_FLAG_TYPE_TC_DEF | (2u << DDS_OP_FLAG_SZ_SHIFT), 3u, offsetof (CdrStreamEnumUnionDefaultMeta, u.e), UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVS | 0u, 3u, 3u, 1u, 3u, UINT32_MAX,
  DDS_OP_RTS,
  DDS_OP_EVM | 7u, 0u,
  DDS_OP_EVM | 12u, 0u,
  DDS_OP_RTS
};

CU_Test (ddsc_cdrstream, check_normalize_enum_value_metadata)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumMeta), dds_alignof (CdrStreamEnumMeta), 0, CdrStreamEnumMeta_ops, sizeof (CdrStreamEnumMeta_ops) / sizeof (CdrStreamEnumMeta_ops[0]), NULL, 0);

  uint32_t actual_size = 0;
  uint32_t cdr = 2u;
  enum dds_stream_normalize_result ret = dds_stream_normalize (&cdr, sizeof (cdr), false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actual_size);
  CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (actual_size, sizeof (cdr));
  CU_ASSERT_EQ_FATAL (cdr, 3u);

  cdr = UINT32_MAX;
  ret = dds_stream_normalize (&cdr, sizeof (cdr), false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actual_size);
  CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (cdr, UINT32_MAX);

  cdr = ddsrt_bswap4u (2u);
  ret = dds_stream_normalize (&cdr, sizeof (cdr), true, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actual_size);
  CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (cdr, 3u);

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);

  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumMeta), dds_alignof (CdrStreamEnumMeta), 0, CdrStreamEnumMetaKey_ops, sizeof (CdrStreamEnumMetaKey_ops) / sizeof (CdrStreamEnumMetaKey_ops[0]), CdrStreamEnumMeta_keys, 1);
  cdr = UINT32_MAX;
  ret = dds_stream_normalize (&cdr, sizeof (cdr), false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, true, &actual_size);
  CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (actual_size, sizeof (cdr));
  CU_ASSERT_EQ_FATAL (cdr, UINT32_MAX);

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, check_normalize_enum_value_metadata_reject)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumMeta), dds_alignof (CdrStreamEnumMeta), 0, CdrStreamEnumMetaReject_ops, sizeof (CdrStreamEnumMetaReject_ops) / sizeof (CdrStreamEnumMetaReject_ops[0]), NULL, 0);

  uint32_t actual_size = 0;
  uint32_t cdr = 2u;
  const enum dds_stream_normalize_result ret = dds_stream_normalize (&cdr, sizeof (cdr), false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actual_size);
  CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_ERROR);

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, check_normalize_enum_value_metadata_old_descriptor)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumMeta), dds_alignof (CdrStreamEnumMeta), 0, CdrStreamEnumMetaOld_ops, sizeof (CdrStreamEnumMetaOld_ops) / sizeof (CdrStreamEnumMetaOld_ops[0]), NULL, 0);

  uint32_t actual_size = 0;
  uint32_t cdr = 2u;
  const enum dds_stream_normalize_result ret = dds_stream_normalize (&cdr, sizeof (cdr), false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actual_size);
  CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (cdr, 2u);

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, check_normalize_enum_array_value_metadata)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumArrayMeta), dds_alignof (CdrStreamEnumArrayMeta), 0, CdrStreamEnumArrayMeta_ops, sizeof (CdrStreamEnumArrayMeta_ops) / sizeof (CdrStreamEnumArrayMeta_ops[0]), NULL, 0);

  uint32_t actual_size = 0;
  uint32_t cdr[] = { 12u, 1u, 2u, UINT32_MAX };
  const enum dds_stream_normalize_result ret = dds_stream_normalize (cdr, sizeof (cdr), false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actual_size);
  CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (actual_size, sizeof (cdr));
  CU_ASSERT_EQ_FATAL (cdr[1], 1u);
  CU_ASSERT_EQ_FATAL (cdr[2], 3u);
  CU_ASSERT_EQ_FATAL (cdr[3], UINT32_MAX);

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, check_normalize_generated_enum_value_metadata)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_from_topic_desc (&desc, &TestIdl_MsgUnion_desc);

  uint32_t actual_size = 0;
  uint32_t valid[] = { TestIdl_KIND1_1, TestIdl_KIND2_10, TestIdl_KIND3_1, TestIdl_KIND2_6 };
  enum dds_stream_normalize_result ret = dds_stream_normalize (valid, sizeof (valid), false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actual_size);
  CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (actual_size, sizeof (valid));

  uint32_t invalid_field[] = { TestIdl_KIND1_1, 2u, TestIdl_KIND3_1, TestIdl_KIND2_6 };
  ret = dds_stream_normalize (invalid_field, sizeof (invalid_field), false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actual_size);
  CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_ERROR);

  uint32_t invalid_union_field[] = { TestIdl_KIND1_1, TestIdl_KIND2_10, TestIdl_KIND3_1, 2u };
  ret = dds_stream_normalize (invalid_union_field, sizeof (invalid_union_field), false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actual_size);
  CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_ERROR);

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, write_enum_value_metadata)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumMeta), dds_alignof (CdrStreamEnumMeta), 0, CdrStreamEnumMeta_ops, sizeof (CdrStreamEnumMeta_ops) / sizeof (CdrStreamEnumMeta_ops[0]), NULL, 0);

  CU_ASSERT_EQ_FATAL (dds_stream_check_optimize (&desc, XCDR1), 0u);
  CU_ASSERT_EQ_FATAL (dds_stream_check_optimize (&desc, XCDR2), 0u);

  dds_ostream_t os;
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);

  CdrStreamEnumMeta sample = { .e = 3u };
  bool ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc);
  const uint8_t expected_3[] = { SER32 (3u) };
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_MEMEQ_FATAL (os.m_buffer, os.m_index, expected_3, sizeof (expected_3));

  os.m_index = 0;
  sample.e = UINT32_MAX;
  ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc);
  const uint8_t expected_max[] = { SER32 (UINT32_MAX) };
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_MEMEQ_FATAL (os.m_buffer, os.m_index, expected_max, sizeof (expected_max));

  os.m_index = 0;
  sample.e = 2u;
  ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc);
  CU_ASSERT_FATAL (!ret);

  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);

  dds_ostreamBE_t osbe;
  dds_ostreamBE_init (&osbe, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);

  sample.e = 3u;
  ret = dds_stream_write_sampleBE (&osbe, &dds_cdrstream_default_allocator, &sample, &desc);
  const uint8_t expected_3_be[] = { SER32BE (3u) };
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_MEMEQ_FATAL (osbe.x.m_buffer, osbe.x.m_index, expected_3_be, sizeof (expected_3_be));

  osbe.x.m_index = 0;
  sample.e = 2u;
  ret = dds_stream_write_sampleBE (&osbe, &dds_cdrstream_default_allocator, &sample, &desc);
  CU_ASSERT_FATAL (!ret);

  dds_ostreamBE_fini (&osbe, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, write_enum_value_metadata_8bit_signed)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumMeta), dds_alignof (CdrStreamEnumMeta), 0, CdrStreamEnumMeta8_ops, sizeof (CdrStreamEnumMeta8_ops) / sizeof (CdrStreamEnumMeta8_ops[0]), NULL, 0);

  dds_ostream_t os;
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);

  CdrStreamEnumMeta sample = { .e = UINT32_MAX };
  bool ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc);
  const uint8_t expected[] = { 0xffu };
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_MEMEQ_FATAL (os.m_buffer, os.m_index, expected, sizeof (expected));

  os.m_index = 0;
  sample.e = 0xffu;
  ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc);
  CU_ASSERT_FATAL (!ret);

  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);

  dds_ostreamBE_t osbe;
  dds_ostreamBE_init (&osbe, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);

  sample.e = UINT32_MAX;
  ret = dds_stream_write_sampleBE (&osbe, &dds_cdrstream_default_allocator, &sample, &desc);
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_MEMEQ_FATAL (osbe.x.m_buffer, osbe.x.m_index, expected, sizeof (expected));

  osbe.x.m_index = 0;
  sample.e = 0xffu;
  ret = dds_stream_write_sampleBE (&osbe, &dds_cdrstream_default_allocator, &sample, &desc);
  CU_ASSERT_FATAL (!ret);

  dds_ostreamBE_fini (&osbe, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, read_enum_value_metadata_8bit_signed)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumMeta), dds_alignof (CdrStreamEnumMeta), 0, CdrStreamEnumMeta8_ops, sizeof (CdrStreamEnumMeta8_ops) / sizeof (CdrStreamEnumMeta8_ops[0]), NULL, 0);

  ALIGNED_CDR_BUFFER_INIT (cdr, 0xffu);
  CdrStreamEnumMeta sample = { .e = 0u };
  dds_istream_t is;
  dds_istream_init_well_formed (&is, sizeof (cdr.data), cdr.data, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_stream_read_sample (&is, &sample, &dds_cdrstream_default_allocator, &desc);

  CU_ASSERT_EQ_FATAL (is.m_index, sizeof (cdr.data));
  CU_ASSERT_EQ_FATAL (sample.e, UINT32_MAX);

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, extract_enum_key_metadata_8bit_signed)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumMeta), dds_alignof (CdrStreamEnumMeta), 0, CdrStreamEnumMeta8Key_ops, sizeof (CdrStreamEnumMeta8Key_ops) / sizeof (CdrStreamEnumMeta8Key_ops[0]), CdrStreamEnumMeta_keys, 1);

  ALIGNED_CDR_BUFFER_INIT (cdr, 0xffu);
  const uint8_t expected[] = { 0xffu };
  dds_istream_t is;
  dds_ostream_t os;
  dds_istream_init_well_formed (&is, sizeof (cdr.data), cdr.data, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  bool ret = dds_stream_extract_key_from_data (&is, &os, &dds_cdrstream_default_allocator, &desc);
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_EQ_FATAL (is.m_index, sizeof (cdr.data));
  CU_ASSERT_MEMEQ_FATAL (os.m_buffer, os.m_index, expected, sizeof (expected));
  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);

  dds_ostreamBE_t osbe;
  dds_istream_init_well_formed (&is, sizeof (cdr.data), cdr.data, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_ostreamBE_init (&osbe, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  ret = dds_stream_extract_keyBE_from_data (&is, &osbe, &dds_cdrstream_default_allocator, &desc);
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_EQ_FATAL (is.m_index, sizeof (cdr.data));
  CU_ASSERT_MEMEQ_FATAL (osbe.x.m_buffer, osbe.x.m_index, expected, sizeof (expected));
  dds_ostreamBE_fini (&osbe, &dds_cdrstream_default_allocator);

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, write_enum_mutable_value_metadata)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumMeta), dds_alignof (CdrStreamEnumMeta), 0, CdrStreamEnumMutableDefaultMeta_ops, sizeof (CdrStreamEnumMutableDefaultMeta_ops) / sizeof (CdrStreamEnumMutableDefaultMeta_ops[0]), NULL, 0);

  dds_ostream_t os;
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);

  CdrStreamEnumMeta sample = { .e = 3u };
  bool ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc);
  const uint8_t expected[] = { SER_DHEADER (8u), SER_EMHEADER (0, 2, 7), SER32 (3u) };
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_MEMEQ_FATAL (os.m_buffer, os.m_index, expected, sizeof (expected));

  os.m_index = 0;
  sample.e = 2u;
  ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc);
  CU_ASSERT_FATAL (!ret);
  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);

  dds_ostreamBE_t osbe;
  dds_ostreamBE_init (&osbe, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);

  sample.e = 3u;
  ret = dds_stream_write_sampleBE (&osbe, &dds_cdrstream_default_allocator, &sample, &desc);
  const uint8_t expected_be[] = { SER_DHEADERBE (8u), SER32BE ((2u << 28) | 7u), SER32BE (3u) };
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_MEMEQ_FATAL (osbe.x.m_buffer, osbe.x.m_index, expected_be, sizeof (expected_be));

  osbe.x.m_index = 0;
  sample.e = 2u;
  ret = dds_stream_write_sampleBE (&osbe, &dds_cdrstream_default_allocator, &sample, &desc);
  CU_ASSERT_FATAL (!ret);

  dds_ostreamBE_fini (&osbe, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, write_enum_value_metadata_old_descriptor)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumMeta), dds_alignof (CdrStreamEnumMeta), 0, CdrStreamEnumMetaOld_ops, sizeof (CdrStreamEnumMetaOld_ops) / sizeof (CdrStreamEnumMetaOld_ops[0]), NULL, 0);

  dds_ostream_t os;
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);

  CdrStreamEnumMeta sample = { .e = 2u };
  const bool ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc);
  const uint8_t expected[] = { SER32 (2u) };
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_MEMEQ_FATAL (os.m_buffer, os.m_index, expected, sizeof (expected));

  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, write_enum_array_value_metadata)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumArrayMeta), dds_alignof (CdrStreamEnumArrayMeta), 0, CdrStreamEnumArrayMeta_ops, sizeof (CdrStreamEnumArrayMeta_ops) / sizeof (CdrStreamEnumArrayMeta_ops[0]), NULL, 0);

  dds_ostream_t os;
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);

  CdrStreamEnumArrayMeta sample = { .e = { 1u, 3u, UINT32_MAX } };
  bool ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc);
  const uint8_t expected[] = { SER_DHEADER (12u), SER32 (1u), SER32 (3u), SER32 (UINT32_MAX) };
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_MEMEQ_FATAL (os.m_buffer, os.m_index, expected, sizeof (expected));

  os.m_index = 0;
  sample = (CdrStreamEnumArrayMeta) { .e = { 1u, 2u, 3u } };
  ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc);
  CU_ASSERT_FATAL (!ret);

  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, write_enum_key_value_metadata)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumMeta), dds_alignof (CdrStreamEnumMeta), 0, CdrStreamEnumMetaKey_ops, sizeof (CdrStreamEnumMetaKey_ops) / sizeof (CdrStreamEnumMetaKey_ops[0]), CdrStreamEnumMeta_keys, 1);

  dds_ostream_t os;
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);

  CdrStreamEnumMeta sample = { .e = 3u };
  bool ret = dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, &dds_cdrstream_default_allocator, (const char *) &sample, &desc);
  const uint8_t expected[] = { SER32 (3u) };
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_MEMEQ_FATAL (os.m_buffer, os.m_index, expected, sizeof (expected));

  dds_istream_t is;
  dds_ostream_t osk;
  dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, os.m_xcdr_version);
  dds_ostream_init (&osk, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  ret = dds_stream_extract_key_from_data (&is, &osk, &dds_cdrstream_default_allocator, &desc);
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_EQ_FATAL (is.m_index, is.m_size);
  CU_ASSERT_MEMEQ_FATAL (osk.m_buffer, osk.m_index, expected, sizeof (expected));
  dds_ostream_fini (&osk, &dds_cdrstream_default_allocator);

  dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, os.m_xcdr_version);
  dds_ostream_init (&osk, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_stream_extract_key_from_key (&is, &osk, DDS_CDR_KEY_SERIALIZATION_SAMPLE, &dds_cdrstream_default_allocator, &desc);
  CU_ASSERT_EQ_FATAL (is.m_index, is.m_size);
  CU_ASSERT_MEMEQ_FATAL (osk.m_buffer, osk.m_index, expected, sizeof (expected));
  dds_ostream_fini (&osk, &dds_cdrstream_default_allocator);

  os.m_index = 0;
  sample.e = 2u;
  ret = dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, &dds_cdrstream_default_allocator, (const char *) &sample, &desc);
  CU_ASSERT_FATAL (!ret);

  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);

  dds_ostreamBE_t osbe;
  dds_ostreamBE_init (&osbe, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);

  sample.e = 3u;
  ret = dds_stream_write_keyBE (&osbe, DDS_CDR_KEY_SERIALIZATION_SAMPLE, &dds_cdrstream_default_allocator, (const char *) &sample, &desc);
  const uint8_t expected_be[] = { SER32BE (3u) };
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_MEMEQ_FATAL (osbe.x.m_buffer, osbe.x.m_index, expected_be, sizeof (expected_be));

  osbe.x.m_index = 0;
  sample.e = 2u;
  ret = dds_stream_write_keyBE (&osbe, DDS_CDR_KEY_SERIALIZATION_SAMPLE, &dds_cdrstream_default_allocator, (const char *) &sample, &desc);
  CU_ASSERT_FATAL (!ret);

  dds_ostreamBE_fini (&osbe, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

typedef bool (*check_key_sample_fn) (const void *sample);

static bool check_t47_key_sample (const void *sample)
{
  const CdrStreamKeySize_t47 *s = sample;
  return s->_d == 2;
}

static bool check_t48_key_sample (const void *sample)
{
  const CdrStreamKeySize_t48 *s = sample;
  return s->t1.s1._d == 1 && s->t1.s2 == 7;
}

static void assert_union_key_cdr (const dds_topic_descriptor_t *tdesc, const void *sample, const uint8_t *key_cdr, size_t key_cdr_size, const uint8_t *keyhash_cdr, size_t keyhash_cdr_size, check_key_sample_fn check_key_sample)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_from_topic_desc (&desc, tdesc);
  CU_ASSERT_FATAL (desc.flagset & DDS_TOPIC_KEY_UNION);
  CU_ASSERT_FATAL (desc.flagset & DDS_TOPIC_FIXED_KEY);
  CU_ASSERT_FATAL (desc.flagset & DDS_TOPIC_FIXED_KEY_XCDR2);

  ALIGNED_CDR_BUFFER (key_input, 16);
  ALIGNED_CDR_BUFFER (key_copy, 16);
  CU_ASSERT_FATAL (key_cdr_size <= sizeof (key_input.data));
  memcpy (key_input.data, key_cdr, key_cdr_size);
  const uint32_t key_cdr_size32 = (uint32_t) key_cdr_size;

  const enum dds_cdr_enc_version versions[] = { DDSI_RTPS_CDR_ENC_VERSION_1, DDSI_RTPS_CDR_ENC_VERSION_2 };
  for (uint32_t i = 0; i < sizeof (versions) / sizeof (versions[0]); i++)
  {
    const enum dds_cdr_enc_version version = versions[i];
    CU_ASSERT_EQ_FATAL (dds_stream_getsize_key (sample, &desc, version), key_cdr_size);

    dds_ostream_t osk;
    dds_ostream_init (&osk, &dds_cdrstream_default_allocator, 0, version);
    bool ret = dds_stream_write_key (&osk, DDS_CDR_KEY_SERIALIZATION_SAMPLE, &dds_cdrstream_default_allocator, sample, &desc);
    CU_ASSERT_FATAL (ret);
    CU_ASSERT_MEMEQ_FATAL (osk.m_buffer, osk.m_index, key_cdr, key_cdr_size);

    memcpy (key_copy.data, key_cdr, key_cdr_size);
    uint32_t actual_size = 0;
    enum dds_stream_normalize_result nres = dds_stream_normalize (key_copy.data, key_cdr_size32, false, version, &desc, true, &actual_size);
    CU_ASSERT_EQ_FATAL (nres, DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ_FATAL (actual_size, key_cdr_size);
    CU_ASSERT_MEMEQ_FATAL (key_copy.data, actual_size, key_cdr, key_cdr_size);

    dds_ostream_t osd;
    dds_ostream_init (&osd, &dds_cdrstream_default_allocator, 0, version);
    ret = dds_stream_write_sample (&osd, &dds_cdrstream_default_allocator, sample, &desc);
    CU_ASSERT_FATAL (ret);
    CU_ASSERT_FATAL (osd.m_index > key_cdr_size);

    dds_istream_t is;
    dds_istream_init_well_formed (&is, osd.m_index, osd.m_buffer, osd.m_xcdr_version);
    dds_ostream_t ose;
    dds_ostream_init (&ose, &dds_cdrstream_default_allocator, 0, version);
    ret = dds_stream_extract_key_from_data (&is, &ose, &dds_cdrstream_default_allocator, &desc);
    CU_ASSERT_FATAL (ret);
    CU_ASSERT_EQ_FATAL (is.m_index, is.m_size);
    CU_ASSERT_MEMEQ_FATAL (ose.m_buffer, ose.m_index, key_cdr, key_cdr_size);
    dds_ostream_fini (&ose, &dds_cdrstream_default_allocator);

    dds_istream_init_well_formed (&is, key_cdr_size32, key_input.data, version);
    dds_ostream_init (&ose, &dds_cdrstream_default_allocator, 0, version);
    dds_stream_extract_key_from_key (&is, &ose, DDS_CDR_KEY_SERIALIZATION_SAMPLE, &dds_cdrstream_default_allocator, &desc);
    CU_ASSERT_EQ_FATAL (is.m_index, is.m_size);
    CU_ASSERT_MEMEQ_FATAL (ose.m_buffer, ose.m_index, key_cdr, key_cdr_size);
    dds_ostream_fini (&ose, &dds_cdrstream_default_allocator);

    dds_istream_init_well_formed (&is, key_cdr_size32, key_input.data, version);
    dds_ostreamBE_t osbe;
    dds_ostreamBE_init (&osbe, &dds_cdrstream_default_allocator, 0, version);
    dds_stream_extract_keyBE_from_key (&is, &osbe, DDS_CDR_KEY_SERIALIZATION_KEYHASH, &dds_cdrstream_default_allocator, &desc);
    CU_ASSERT_EQ_FATAL (is.m_index, is.m_size);
    CU_ASSERT_MEMEQ_FATAL (osbe.x.m_buffer, osbe.x.m_index, keyhash_cdr, keyhash_cdr_size);
    dds_ostreamBE_fini (&osbe, &dds_cdrstream_default_allocator);

    void *key_sample = dds_alloc (desc.size);
    memset (key_sample, 0, desc.size);
    dds_istream_init_well_formed (&is, key_cdr_size32, key_input.data, version);
    dds_stream_read_key (&is, key_sample, &dds_cdrstream_default_allocator, &desc);
    CU_ASSERT_EQ_FATAL (is.m_index, is.m_size);
    CU_ASSERT_FATAL (check_key_sample (key_sample));
    dds_free (key_sample);

    char strbuf[128];
    dds_istream_init_well_formed (&is, key_cdr_size32, key_input.data, version);
    dds_stream_print_key (&is, &desc, strbuf, sizeof (strbuf));
    CU_ASSERT_EQ_FATAL (is.m_index, is.m_size);

    dds_ostream_fini (&osd, &dds_cdrstream_default_allocator);
    dds_ostream_fini (&osk, &dds_cdrstream_default_allocator);
  }

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, union_discriminator_key_cdr)
{
  const CdrStreamKeySize_t47 t47 = { ._d = 2, ._u = { .u2 = 11 } };
  const uint8_t t47_key[] = { SER32 (2u) };
  const uint8_t t47_keyhash[] = { SER32BE (2u) };
  assert_union_key_cdr (&CdrStreamKeySize_t47_desc, &t47, t47_key, sizeof (t47_key), t47_keyhash, sizeof (t47_keyhash), check_t47_key_sample);

  const CdrStreamKeySize_t48 t48 = { .t1 = { .s1 = { ._d = 1, ._u = { .u1 = 99 } }, .s2 = 7 } };
  const uint8_t t48_key[] = { SER32 (1u), 7 };
  const uint8_t t48_keyhash[] = { SER32BE (1u), 7 };
  assert_union_key_cdr (&CdrStreamKeySize_t48_desc, &t48, t48_key, sizeof (t48_key), t48_keyhash, sizeof (t48_keyhash), check_t48_key_sample);
}

CU_TheoryDataPoints (ddsc_cdrstream, reused_discriminator_only_key) = {
  CU_DataPoints (uint32_t, XCDR1, XCDR2)
};

CU_Theory ((uint32_t version), ddsc_cdrstream, reused_discriminator_only_key)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamSkipDefault_reused_key_choices_desc), DDS_RETCODE_OK);
  CdrStreamSkipDefault_reused_key_choices src = { .first._d = 1, .second._d = 1 };
  CdrStreamSkipDefault_reused_key_choices dst = { .first._u.number = 37, .untouched = 91 };
  memset (dst.second._u.bytes, 37, sizeof (dst.second._u.bytes));
  dds_ostream_t os;
  dds_ostream_init (&os, a, 0, version);
  CU_ASSERT_FATAL (dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, (const char *) &src, &desc));

  dds_istream_t is;
  dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, version);
  dds_stream_read_key (&is, (char *) &dst, a, &desc);
  CU_ASSERT_EQ_FATAL (is.m_index, os.m_index);
  CU_ASSERT_EQ_FATAL (dst.first._d, 1);
  CU_ASSERT_EQ_FATAL (dst.second._d, 1);
  CU_ASSERT_FATAL (dst.first._u.label == NULL);
  CU_ASSERT_FATAL (dst.second._u.fields.s2 == NULL);
  CU_ASSERT_FATAL (dst.second._u.fields.s4 == NULL);
  CU_ASSERT_EQ (dst.untouched, 91);

  /* Reading the same discriminator again preserves the non-key arm. */
  char *label = dds_string_dup ("label"), *field = dds_string_dup ("field");
  dst.first._u.label = label;
  dst.second._u.fields.s2 = field;
  is.m_index = 0;
  dds_stream_read_key (&is, (char *) &dst, a, &desc);
  CU_ASSERT_FATAL (dst.first._u.label == label);
  CU_ASSERT_FATAL (dst.second._u.fields.s2 == field);

  /* Switching back releases the old arms and initializes the new ones. */
  src.first._d = src.second._d = 0;
  os.m_index = 0;
  CU_ASSERT_FATAL (dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, (const char *) &src, &desc));
  dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, version);
  dds_stream_read_key (&is, (char *) &dst, a, &desc);
  CU_ASSERT_EQ_FATAL (is.m_index, os.m_index);
  CU_ASSERT_EQ_FATAL (dst.first._d, 0);
  CU_ASSERT_EQ_FATAL (dst.second._d, 0);
  CU_ASSERT_EQ (dst.first._u.number, 0u);
  CU_ASSERT_EQ (dst.second._u.bytes[sizeof (dst.second._u.bytes) - 1], 0);
  CU_ASSERT_EQ (dst.untouched, 91);
  dds_stream_free_sample (&dst, a, desc.ops.ops);
  dds_ostream_fini (&os, a);
  dds_cdrstream_desc_fini (&desc, a);
}

CU_Test (ddsc_cdrstream, bitmask_union_key_byte_order)
{
  const CdrStreamKeyFlags_narrow_discriminators sample = {
    .u8 = { ._d = CdrStreamKeyFlags_bit7, ._u.value = 0xa5 },
    .u16 = { ._d = CdrStreamKeyFlags_bit9, ._u.value = 0xb6 },
    .u32 = { ._d = CdrStreamKeyFlags_bit24, ._u.value = 0xc7 }
  };
  const uint8_t expected[] = { 0x80, 0xa5, 0x02, 0x00, 0xb6, 0, 0, 0, 0x01, 0x00, 0x00, 0x00, 0xc7 };
  const struct dds_cdrstream_allocator *alloc = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamKeyFlags_narrow_discriminators_desc), DDS_RETCODE_OK);
  dds_ostreamBE_t os;
  dds_ostreamBE_init (&os, alloc, 0, XCDR2);
  CU_ASSERT_FATAL (dds_stream_write_keyBE (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, alloc, (const char *) &sample, &desc));
  CU_ASSERT_MEMEQ (os.x.m_buffer, os.x.m_index, expected, sizeof (expected));
  os.x.m_index = 0;
  CU_ASSERT_FATAL (dds_stream_write_keyBE (&os, DDS_CDR_KEY_SERIALIZATION_KEYHASH, alloc, (const char *) &sample, &desc));
  CU_ASSERT_MEMEQ (os.x.m_buffer, os.x.m_index, expected, sizeof (expected));
  dds_ostreamBE_fini (&os, alloc);
  dds_cdrstream_desc_fini (&desc, alloc);
}

CU_Test (ddsc_cdrstream, extract_enum_key_default_metadata)
{
  const ALIGNED_CDR_BUFFER_INIT (appendable_default_key_cdr, SER_DHEADER (0u));
  const ALIGNED_CDR_BUFFER_INIT (mutable_default_key_cdr, SER_DHEADER (0u));
  struct test_cdr_data {
    const uint8_t *data;
    size_t size;
  };
  const struct {
    const uint32_t *ops;
    const dds_key_descriptor_t *keys;
    struct test_cdr_data cdr;
    struct test_cdr_data expected;
    struct test_cdr_data expected_be;
    size_t nops;
  } tests[] = {
    {
      .ops = CdrStreamEnumAppendableDefaultMetaKey_ops,
      .keys = CdrStreamEnumAppendableDefaultMetaKey_keys,
      .cdr = { appendable_default_key_cdr.data, sizeof (appendable_default_key_cdr.data) },
      .expected = { (const uint8_t[]) { SER_DHEADER (4u), SER32 (3u) }, 8u },
      .expected_be = { (const uint8_t[]) { SER_DHEADERBE (4u), SER32BE (3u) }, 8u },
      .nops = sizeof (CdrStreamEnumAppendableDefaultMetaKey_ops) / sizeof (CdrStreamEnumAppendableDefaultMetaKey_ops[0])
    },
    {
      .ops = CdrStreamEnumMutableDefaultMetaKey_ops,
      .keys = CdrStreamEnumMutableDefaultMetaKey_keys,
      .cdr = { mutable_default_key_cdr.data, sizeof (mutable_default_key_cdr.data) },
      .expected = { (const uint8_t[]) { SER_DHEADER (8u), SER_EMHEADER (0, 2, 7), SER32 (3u) }, 12u },
      .expected_be = { (const uint8_t[]) { SER_DHEADERBE (8u), SER32BE ((2u << 28) | 7u), SER32BE (3u) }, 12u },
      .nops = sizeof (CdrStreamEnumMutableDefaultMetaKey_ops) / sizeof (CdrStreamEnumMutableDefaultMetaKey_ops[0])
    }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    struct dds_cdrstream_desc desc;
    const uint32_t cdrsize = (uint32_t) tests[i].cdr.size;
    dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumMeta), dds_alignof (CdrStreamEnumMeta), 0, tests[i].ops, (uint32_t) tests[i].nops, tests[i].keys, 1);
    CU_ASSERT_FATAL (desc.member_ids.has_special_defaults != 0);

    dds_istream_t is;
    dds_ostream_t os;
    dds_istream_init_well_formed (&is, cdrsize, tests[i].cdr.data, DDSI_RTPS_CDR_ENC_VERSION_2);
    dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
    bool ret = dds_stream_extract_key_from_data (&is, &os, &dds_cdrstream_default_allocator, &desc);
    CU_ASSERT_FATAL (ret);
    CU_ASSERT_EQ_FATAL (is.m_index, is.m_size);
    CU_ASSERT_MEMEQ_FATAL (os.m_buffer, os.m_index, tests[i].expected.data, tests[i].expected.size);
    dds_ostream_fini (&os, &dds_cdrstream_default_allocator);

    dds_ostreamBE_t osbe;
    dds_istream_init_well_formed (&is, cdrsize, tests[i].cdr.data, DDSI_RTPS_CDR_ENC_VERSION_2);
    dds_ostreamBE_init (&osbe, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
    ret = dds_stream_extract_keyBE_from_data (&is, &osbe, &dds_cdrstream_default_allocator, &desc);
    CU_ASSERT_FATAL (ret);
    CU_ASSERT_EQ_FATAL (is.m_index, is.m_size);
    CU_ASSERT_MEMEQ_FATAL (osbe.x.m_buffer, osbe.x.m_index, tests[i].expected_be.data, tests[i].expected_be.size);
    dds_ostreamBE_fini (&osbe, &dds_cdrstream_default_allocator);

    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}

CU_Test (ddsc_cdrstream, write_enum_union_value_metadata)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumUnionDefaultMeta), dds_alignof (CdrStreamEnumUnionDefaultMeta), 0, CdrStreamEnumUnionAppendableDefaultMeta_ops, sizeof (CdrStreamEnumUnionAppendableDefaultMeta_ops) / sizeof (CdrStreamEnumUnionAppendableDefaultMeta_ops[0]), NULL, 0);

  dds_ostream_t os;
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);

  CdrStreamEnumUnionDefaultMeta sample = { .d = 3u, .u = { .e = 3u } };
  bool ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc);
  const uint8_t expected[] = { SER_DHEADER (8u), SER32 (3u), SER32 (3u) };
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_MEMEQ_FATAL (os.m_buffer, os.m_index, expected, sizeof (expected));

  os.m_index = 0;
  sample = (CdrStreamEnumUnionDefaultMeta) { .d = 2u, .u = { .e = 3u } };
  ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc);
  CU_ASSERT_FATAL (!ret);

  os.m_index = 0;
  sample = (CdrStreamEnumUnionDefaultMeta) { .d = 3u, .u = { .e = 2u } };
  ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc);
  CU_ASSERT_FATAL (!ret);

  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, mutable_union_value_metadata)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumUnionDefaultMeta), dds_alignof (CdrStreamEnumUnionDefaultMeta), 0, CdrStreamEnumUnionMutableDefaultMeta_ops, sizeof (CdrStreamEnumUnionMutableDefaultMeta_ops) / sizeof (CdrStreamEnumUnionMutableDefaultMeta_ops[0]), NULL, 0);
  CU_ASSERT_FATAL (desc.member_ids.has_special_defaults != 0);
  CU_ASSERT_EQ_FATAL (dds_stream_supported_data_representations (CdrStreamEnumUnionMutableDefaultMeta_ops),
      DDS_DATA_REPRESENTATION_FLAG_XCDR1 | DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  CU_ASSERT_FATAL (dds_stream_data_types (CdrStreamEnumUnionMutableDefaultMeta_ops) & DDS_DATA_TYPE_DEFAULTS_TO_XCDR2);
  enum dds_cdr_type_extensibility ext;
  CU_ASSERT_FATAL (dds_stream_extensibility (CdrStreamEnumUnionMutableDefaultMeta_ops, &ext));
  CU_ASSERT_EQ_FATAL (ext, DDS_CDR_TYPE_EXT_MUTABLE);

  CdrStreamEnumUnionDefaultMeta sample = { .d = 3u, .u = { .e = 3u } };
  const uint8_t expected_xcdr2[] = {
    SER_DHEADER (24u),
    SER32 (0xc0000000u), SER32 (4u), SER32 (3u),
    SER32 (0x4000007bu), SER32 (4u), SER32 (3u)
  };
  const uint8_t expected_xcdr1[] = {
    SER16 (DDS_XCDR1_PL_SHORT_FLAG_MU | DDS_XCDR1_PL_SHORT_PID_EXTENDED), SER16 (DDS_XCDR1_PL_SHORT_PID_EXT_LEN), SER32 (DDS_XCDR1_PL_LONG_FLAG_MU), SER32 (4u), SER32 (3u),
    SER16 (DDS_XCDR1_PL_SHORT_FLAG_MU | DDS_XCDR1_PL_SHORT_PID_EXTENDED), SER16 (DDS_XCDR1_PL_SHORT_PID_EXT_LEN), SER32 (123u), SER32 (4u), SER32 (3u),
    SER16 (DDS_XCDR1_PL_SHORT_FLAG_MU | DDS_XCDR1_PL_SHORT_PID_LIST_END), SER16 (0u)
  };

  dds_ostream_t os;
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  bool ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc);
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_MEMEQ_FATAL (os.m_buffer, os.m_index, expected_xcdr2, sizeof (expected_xcdr2));

  ALIGNED_CDR_BUFFER (cdr_xcdr2, sizeof (expected_xcdr2));
  memcpy (cdr_xcdr2.data, expected_xcdr2, sizeof (cdr_xcdr2.data));
  uint32_t actual_size = 0;
  enum dds_stream_normalize_result nres = dds_stream_normalize (cdr_xcdr2.data, sizeof (cdr_xcdr2.data), false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actual_size);
  CU_ASSERT_EQ_FATAL (nres, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (actual_size, sizeof (cdr_xcdr2.data));

  CdrStreamEnumUnionDefaultMeta sample_rd = { .d = 1u, .u = { .e = 99u } };
  dds_istream_t is;
  dds_istream_init_well_formed (&is, sizeof (cdr_xcdr2.data), cdr_xcdr2.data, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_stream_read_sample (&is, &sample_rd, &dds_cdrstream_default_allocator, &desc);
  CU_ASSERT_EQ_FATAL (is.m_index, sizeof (cdr_xcdr2.data));
  CU_ASSERT_EQ_FATAL (sample_rd.d, 3u);
  CU_ASSERT_EQ_FATAL (sample_rd.u.e, 3u);

  char strbuf[64];
  dds_istream_init_well_formed (&is, sizeof (cdr_xcdr2.data), cdr_xcdr2.data, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_stream_print_sample (&is, &desc, strbuf, sizeof (strbuf));
  CU_ASSERT_EQ_FATAL (is.m_index, sizeof (cdr_xcdr2.data));
  CU_ASSERT_FATAL (strcmp (strbuf, "{3:3}") == 0);

  ALIGNED_CDR_BUFFER_INIT (absent_xcdr2, SER_DHEADER (12u), SER32 (0xc0000000u), SER32 (4u), SER32 (3u));
  actual_size = 0;
  nres = dds_stream_normalize (absent_xcdr2.data, sizeof (absent_xcdr2.data), false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actual_size);
  CU_ASSERT_EQ_FATAL (nres, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (actual_size, sizeof (absent_xcdr2.data));

  sample_rd = (CdrStreamEnumUnionDefaultMeta) { .d = 1u, .u = { .e = 99u } };
  dds_istream_init_well_formed (&is, sizeof (absent_xcdr2.data), absent_xcdr2.data, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_stream_read_sample (&is, &sample_rd, &dds_cdrstream_default_allocator, &desc);
  CU_ASSERT_EQ_FATAL (is.m_index, sizeof (absent_xcdr2.data));
  CU_ASSERT_EQ_FATAL (sample_rd.d, 3u);
  CU_ASSERT_EQ_FATAL (sample_rd.u.e, 3u);

  os.m_index = 0;
  os.m_xcdr_version = DDSI_RTPS_CDR_ENC_VERSION_1;
  ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc);
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_MEMEQ_FATAL (os.m_buffer, os.m_index, expected_xcdr1, sizeof (expected_xcdr1));

  ALIGNED_CDR_BUFFER (cdr_xcdr1, sizeof (expected_xcdr1));
  memcpy (cdr_xcdr1.data, expected_xcdr1, sizeof (cdr_xcdr1.data));
  actual_size = 0;
  nres = dds_stream_normalize (cdr_xcdr1.data, sizeof (cdr_xcdr1.data), false, DDSI_RTPS_CDR_ENC_VERSION_1, &desc, false, &actual_size);
  CU_ASSERT_EQ_FATAL (nres, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (actual_size, sizeof (cdr_xcdr1.data));

  sample_rd = (CdrStreamEnumUnionDefaultMeta) { .d = 1u, .u = { .e = 99u } };
  dds_istream_init_well_formed (&is, sizeof (cdr_xcdr1.data), cdr_xcdr1.data, DDSI_RTPS_CDR_ENC_VERSION_1);
  dds_stream_read_sample (&is, &sample_rd, &dds_cdrstream_default_allocator, &desc);
  CU_ASSERT_EQ_FATAL (is.m_index, sizeof (cdr_xcdr1.data));
  CU_ASSERT_EQ_FATAL (sample_rd.d, 3u);
  CU_ASSERT_EQ_FATAL (sample_rd.u.e, 3u);

  dds_istream_init_well_formed (&is, sizeof (cdr_xcdr1.data), cdr_xcdr1.data, DDSI_RTPS_CDR_ENC_VERSION_1);
  dds_stream_print_sample (&is, &desc, strbuf, sizeof (strbuf));
  CU_ASSERT_EQ_FATAL (is.m_index, sizeof (cdr_xcdr1.data));
  CU_ASSERT_FATAL (strcmp (strbuf, "{3:3}") == 0);

  ALIGNED_CDR_BUFFER_INIT (absent_xcdr1,
    SER16 (DDS_XCDR1_PL_SHORT_FLAG_MU | DDS_XCDR1_PL_SHORT_PID_EXTENDED), SER16 (DDS_XCDR1_PL_SHORT_PID_EXT_LEN), SER32 (DDS_XCDR1_PL_LONG_FLAG_MU), SER32 (4u), SER32 (3u),
    SER16 (DDS_XCDR1_PL_SHORT_FLAG_MU | DDS_XCDR1_PL_SHORT_PID_LIST_END), SER16 (0u)
  );
  actual_size = 0;
  nres = dds_stream_normalize (absent_xcdr1.data, sizeof (absent_xcdr1.data), false, DDSI_RTPS_CDR_ENC_VERSION_1, &desc, false, &actual_size);
  CU_ASSERT_EQ_FATAL (nres, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (actual_size, sizeof (absent_xcdr1.data));

  sample_rd = (CdrStreamEnumUnionDefaultMeta) { .d = 1u, .u = { .e = 99u } };
  dds_istream_init_well_formed (&is, sizeof (absent_xcdr1.data), absent_xcdr1.data, DDSI_RTPS_CDR_ENC_VERSION_1);
  dds_stream_read_sample (&is, &sample_rd, &dds_cdrstream_default_allocator, &desc);
  CU_ASSERT_EQ_FATAL (is.m_index, sizeof (absent_xcdr1.data));
  CU_ASSERT_EQ_FATAL (sample_rd.d, 3u);
  CU_ASSERT_EQ_FATAL (sample_rd.u.e, 3u);

  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, extract_key_skips_mutable_union)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamMutableUnionKeySkipMeta), dds_alignof (CdrStreamMutableUnionKeySkipMeta), 0, CdrStreamMutableUnionKeySkipMeta_ops, sizeof (CdrStreamMutableUnionKeySkipMeta_ops) / sizeof (CdrStreamMutableUnionKeySkipMeta_ops[0]), CdrStreamMutableUnionKeySkipMeta_keys, 1);

  const CdrStreamMutableUnionKeySkipMeta sample = { .k = 42u, .u = { .d = 3u, .u = { .e = 3u } } };
  const uint8_t expected_key[] = { SER32 (42u) };
  for (uint32_t version = DDSI_RTPS_CDR_ENC_VERSION_1; version <= DDSI_RTPS_CDR_ENC_VERSION_2; version++)
  {
    dds_ostream_t os;
    dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, version);
    bool ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc);
    CU_ASSERT_FATAL (ret);

    dds_istream_t is;
    dds_ostream_t osk;
    dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, version);
    dds_ostream_init (&osk, &dds_cdrstream_default_allocator, 0, version);
    ret = dds_stream_extract_key_from_data (&is, &osk, &dds_cdrstream_default_allocator, &desc);
    CU_ASSERT_FATAL (ret);
    CU_ASSERT_EQ_FATAL (is.m_index, is.m_size);
    CU_ASSERT_MEMEQ_FATAL (osk.m_buffer, osk.m_index, expected_key, sizeof (expected_key));
    dds_ostream_fini (&osk, &dds_cdrstream_default_allocator);

    dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  }

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, mutable_union_key_struct_type_widening)
{
  struct dds_cdrstream_desc desc_wr, desc_rd;
  dds_cdrstream_desc_init_with_nops (&desc_wr, &dds_cdrstream_default_allocator, sizeof (CdrStreamMutableStructUnionKeyMeta), dds_alignof (CdrStreamMutableStructUnionKeyMeta), 0,
      CdrStreamMutableStructUnionKeyMeta_writer_ops, sizeof (CdrStreamMutableStructUnionKeyMeta_writer_ops) / sizeof (CdrStreamMutableStructUnionKeyMeta_writer_ops[0]),
      CdrStreamMutableStructUnionKeyMeta_writer_keys, 1);
  dds_cdrstream_desc_init_with_nops (&desc_rd, &dds_cdrstream_default_allocator, sizeof (CdrStreamMutableStructUnionKeyMeta), dds_alignof (CdrStreamMutableStructUnionKeyMeta), 0,
      CdrStreamMutableStructUnionKeyMeta_reader_ops, sizeof (CdrStreamMutableStructUnionKeyMeta_reader_ops) / sizeof (CdrStreamMutableStructUnionKeyMeta_reader_ops[0]),
      CdrStreamMutableStructUnionKeyMeta_reader_keys, 1);

  const CdrStreamMutableStructUnionKeyMeta sample = { .x1 = { .d = 1u, .u = { .i16 = 1234 } } };
  const uint8_t expected_data[] = {
    SER_DHEADER (34u),
    SER32 (0x40000000u), SER32 (26u),
    SER_DHEADER (22u),
    SER32 (0xc0000000u), SER32 (1u), 0x01u, 0x00u, 0x00u, 0x00u,
    SER32 (0x40000001u), SER32 (2u), SER16 (1234u)
  };

  dds_ostream_t os;
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  bool ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc_wr);
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_MEMEQ_FATAL (os.m_buffer, os.m_index, expected_data, sizeof (expected_data));

  ALIGNED_CDR_BUFFER (cdr_xcdr2, sizeof (expected_data));
  memcpy (cdr_xcdr2.data, os.m_buffer, os.m_index);
  uint32_t actual_size = 0;
  enum dds_stream_normalize_result nres = dds_stream_normalize (cdr_xcdr2.data, os.m_index, false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc_rd, false, &actual_size);
  CU_ASSERT_EQ_FATAL (nres, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (actual_size, os.m_index);

  ALIGNED_CDR_BUFFER (cdr_xcdr2_padded, sizeof (expected_data) + 2u) = { 0 };
  memcpy (cdr_xcdr2_padded.data, os.m_buffer, os.m_index);
  actual_size = 0;
  nres = dds_stream_normalize (cdr_xcdr2_padded.data, sizeof (cdr_xcdr2_padded.data), false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc_rd, false, &actual_size);
  CU_ASSERT_EQ_FATAL (nres, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (actual_size, os.m_index);

  CdrStreamMutableStructUnionKeyMeta sample_rd = { 0 };
  dds_istream_t is;
  dds_istream_init_well_formed (&is, actual_size, cdr_xcdr2.data, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_stream_read_sample (&is, &sample_rd, &dds_cdrstream_default_allocator, &desc_rd);
  CU_ASSERT_EQ_FATAL (is.m_index, actual_size);
  CU_ASSERT_EQ_FATAL (sample_rd.x1.d, 1u);
  CU_ASSERT_EQ_FATAL (sample_rd.x1.u.i16, 1234);

  dds_ostream_t osk;
  dds_istream_init_well_formed (&is, actual_size, cdr_xcdr2.data, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_ostream_init (&osk, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  ret = dds_stream_extract_key_from_data (&is, &osk, &dds_cdrstream_default_allocator, &desc_rd);
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_EQ_FATAL (is.m_index, is.m_size);
  const uint8_t expected_key[] = {
    SER_DHEADER (21u),
    SER32 (0x40000000u), SER32 (13u),
    SER_DHEADER (9u),
    SER32 (0xc0000000u), SER32 (1u), 0x01u
  };
  CU_ASSERT_MEMEQ_FATAL (osk.m_buffer, osk.m_index, expected_key, sizeof (expected_key));
  dds_ostream_fini (&osk, &dds_cdrstream_default_allocator);

  os.m_index = 0;
  os.m_xcdr_version = DDSI_RTPS_CDR_ENC_VERSION_1;
  ret = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc_wr);
  CU_ASSERT_FATAL (ret);
  ALIGNED_CDR_BUFFER (cdr_xcdr1, 128);
  CU_ASSERT_FATAL (os.m_index <= sizeof (cdr_xcdr1.data));
  memcpy (cdr_xcdr1.data, os.m_buffer, os.m_index);
  actual_size = 0;
  nres = dds_stream_normalize (cdr_xcdr1.data, os.m_index, false, DDSI_RTPS_CDR_ENC_VERSION_1, &desc_rd, false, &actual_size);
  CU_ASSERT_EQ_FATAL (nres, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (actual_size, os.m_index);

  sample_rd = (CdrStreamMutableStructUnionKeyMeta) { 0 };
  dds_istream_init_well_formed (&is, actual_size, cdr_xcdr1.data, DDSI_RTPS_CDR_ENC_VERSION_1);
  dds_stream_read_sample (&is, &sample_rd, &dds_cdrstream_default_allocator, &desc_rd);
  CU_ASSERT_EQ_FATAL (is.m_index, actual_size);
  CU_ASSERT_EQ_FATAL (sample_rd.x1.d, 1u);
  CU_ASSERT_EQ_FATAL (sample_rd.x1.u.i16, 1234);

  dds_istream_init_well_formed (&is, actual_size, cdr_xcdr1.data, DDSI_RTPS_CDR_ENC_VERSION_1);
  dds_ostream_init (&osk, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_1);
  ret = dds_stream_extract_key_from_data (&is, &osk, &dds_cdrstream_default_allocator, &desc_rd);
  CU_ASSERT_FATAL (ret);
  CU_ASSERT_EQ_FATAL (is.m_index, is.m_size);
  ALIGNED_CDR_BUFFER (key_xcdr1, 128);
  CU_ASSERT_FATAL (osk.m_index <= sizeof (key_xcdr1.data));
  memcpy (key_xcdr1.data, osk.m_buffer, osk.m_index);
  actual_size = 0;
  nres = dds_stream_normalize (key_xcdr1.data, osk.m_index, false, DDSI_RTPS_CDR_ENC_VERSION_1, &desc_rd, true, &actual_size);
  CU_ASSERT_EQ_FATAL (nres, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (actual_size, osk.m_index);
  CdrStreamMutableStructUnionKeyMeta key_sample = { 0 };
  dds_istream_init_well_formed (&is, actual_size, key_xcdr1.data, DDSI_RTPS_CDR_ENC_VERSION_1);
  dds_stream_read_key (&is, (char *) &key_sample, &dds_cdrstream_default_allocator, &desc_rd);
  CU_ASSERT_EQ_FATAL (is.m_index, actual_size);
  CU_ASSERT_EQ_FATAL (key_sample.x1.d, 1u);

  dds_ostream_fini (&osk, &dds_cdrstream_default_allocator);
  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc_rd, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc_wr, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, read_appendable_enum_default_metadata)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumAppendableDefaultMeta), dds_alignof (CdrStreamEnumAppendableDefaultMeta), 0, CdrStreamEnumAppendableDefaultMeta_ops, sizeof (CdrStreamEnumAppendableDefaultMeta_ops) / sizeof (CdrStreamEnumAppendableDefaultMeta_ops[0]), NULL, 0);
  CU_ASSERT_FATAL (desc.member_ids.has_special_defaults != 0);

  uint32_t cdr[] = { 4u, 11u };
  CdrStreamEnumAppendableDefaultMeta sample = { .a = 0xaaau, .e = 99u };
  dds_istream_t is;
  dds_istream_init_well_formed (&is, sizeof (cdr), cdr, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_stream_read_sample (&is, &sample, &dds_cdrstream_default_allocator, &desc);

  CU_ASSERT_EQ_FATAL (is.m_index, sizeof (cdr));
  CU_ASSERT_EQ_FATAL (sample.a, 11u);
  CU_ASSERT_EQ_FATAL (sample.e, 3u);

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, read_appendable_enum_array_default_metadata)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumArrayMeta), dds_alignof (CdrStreamEnumArrayMeta), 0, CdrStreamEnumArrayAppendableDefaultMeta_ops, sizeof (CdrStreamEnumArrayAppendableDefaultMeta_ops) / sizeof (CdrStreamEnumArrayAppendableDefaultMeta_ops[0]), NULL, 0);
  CU_ASSERT_FATAL (desc.member_ids.has_special_defaults != 0);

  uint32_t cdr[] = { 0u };
  CdrStreamEnumArrayMeta sample = { .e = { 99u, 99u, 99u } };
  dds_istream_t is;
  dds_istream_init_well_formed (&is, sizeof (cdr), cdr, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_stream_read_sample (&is, &sample, &dds_cdrstream_default_allocator, &desc);

  CU_ASSERT_EQ_FATAL (is.m_index, sizeof (cdr));
  CU_ASSERT_EQ_FATAL (sample.e[0], 3u);
  CU_ASSERT_EQ_FATAL (sample.e[1], 3u);
  CU_ASSERT_EQ_FATAL (sample.e[2], 3u);

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, read_mutable_enum_default_metadata)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumMeta), dds_alignof (CdrStreamEnumMeta), 0, CdrStreamEnumMutableDefaultMeta_ops, sizeof (CdrStreamEnumMutableDefaultMeta_ops) / sizeof (CdrStreamEnumMutableDefaultMeta_ops[0]), NULL, 0);
  CU_ASSERT_FATAL (desc.member_ids.has_special_defaults != 0);

  uint32_t cdr[] = { 0u };
  CdrStreamEnumMeta sample = { .e = 99u };
  dds_istream_t is;
  dds_istream_init_well_formed (&is, sizeof (cdr), cdr, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_stream_read_sample (&is, &sample, &dds_cdrstream_default_allocator, &desc);

  CU_ASSERT_EQ_FATAL (is.m_index, sizeof (cdr));
  CU_ASSERT_EQ_FATAL (sample.e, 3u);

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, read_appendable_enum_union_default_metadata)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumUnionDefaultMeta), dds_alignof (CdrStreamEnumUnionDefaultMeta), 0, CdrStreamEnumUnionAppendableDefaultMeta_ops, sizeof (CdrStreamEnumUnionAppendableDefaultMeta_ops) / sizeof (CdrStreamEnumUnionAppendableDefaultMeta_ops[0]), NULL, 0);
  CU_ASSERT_FATAL (desc.member_ids.has_special_defaults != 0);

  uint32_t cdr[] = { 0u };
  CdrStreamEnumUnionDefaultMeta sample = { .d = 1u, .u = { .e = 99u } };
  dds_istream_t is;
  dds_istream_init_well_formed (&is, sizeof (cdr), cdr, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_stream_read_sample (&is, &sample, &dds_cdrstream_default_allocator, &desc);

  CU_ASSERT_EQ_FATAL (is.m_index, sizeof (cdr));
  CU_ASSERT_EQ_FATAL (sample.d, 3u);
  CU_ASSERT_EQ_FATAL (sample.u.e, 3u);

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, union_discriminator_use_default_data_representations)
{
  const uint32_t xcdr12 = DDS_DATA_REPRESENTATION_FLAG_XCDR1 | DDS_DATA_REPRESENTATION_FLAG_XCDR2;
  CU_ASSERT_EQ_FATAL (dds_stream_supported_data_representations (CdrStreamEnumUnionFinalDiscUseDefaultMeta_ops), xcdr12);
  CU_ASSERT_EQ_FATAL (dds_stream_supported_data_representations (CdrStreamFinalStructUnionLastDiscUseDefaultMeta_ops), xcdr12);
  CU_ASSERT_EQ_FATAL (dds_stream_supported_data_representations (CdrStreamFinalStructUnionThenMemberDiscUseDefaultMeta_ops), 0u);
  CU_ASSERT_EQ_FATAL (dds_stream_supported_data_representations (CdrStreamEnumUnionAppendableDefaultMeta_ops), xcdr12);
  CU_ASSERT_EQ_FATAL (dds_stream_supported_data_representations (CdrStreamAppendableStructUnionLastDiscUseDefaultMeta_ops), xcdr12);
  CU_ASSERT_EQ_FATAL (dds_stream_supported_data_representations (CdrStreamAppendableStructUnionThenMemberDiscUseDefaultMeta_ops), 0u);
}

/* Whether something delimits a value depends on where it is, and so the
   serializer looks at a type again for each place in which it is used. It
   looked at a type it reached again by referring back to it only in part,
   and that missed the union in PU in DelimitedFirst.q and OptionalFirst.q,
   and in R in the elements of Recursive.r.s, after looking at it where
   something delimits it. The serializer then accepted the types in XCDR1
   and XCDR2, and in XCDR1 data with a case it did not know, it read the
   members after the union from the bytes of that case. */
CU_Test (ddsc_cdrstream, union_discriminator_use_default_revisited)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  const uint32_t xcdr12 = DDS_DATA_REPRESENTATION_FLAG_XCDR1 | DDS_DATA_REPRESENTATION_FLAG_XCDR2;
  static const struct {
    const dds_topic_descriptor_t *td;
    uint32_t supported;
  } tests[] = {
    { &CdrStreamRevisit_InMutable_desc, xcdr12 },
    { &CdrStreamRevisit_NotDelimited_desc, 0 },
    { &CdrStreamRevisit_DelimitedFirst_desc, 0 },
    { &CdrStreamRevisit_OptionalFirst_desc, 0 },
    { &CdrStreamRevisit_Recursive_desc, 0 },
    { &CdrStreamRevisit_RecursiveAppendable_desc, DDS_DATA_REPRESENTATION_FLAG_XCDR2 }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("%s\n", tests[i].td->m_typename);
    CU_ASSERT_EQ (dds_stream_supported_data_representations (tests[i].td->m_ops), tests[i].supported);
  }

  /* XCDR1 data of DelimitedFirst, in which the union in q.p takes the
     values of q.after, are refused */
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamRevisit_DelimitedFirst_desc), DDS_RETCODE_OK);
  const CdrStreamRevisit_DelimitedFirst s = {
    .k = 1,
    .p = { .u = { ._d = CdrStreamRevisit_EU2, ._u.b = 2 } },
    .q = { .p = { .u = { ._d = CdrStreamRevisit_EU2, ._u.b = 3 } }, .after = 4 }
  };
  dds_ostream_t os;
  dds_ostream_init (&os, a, 0, XCDR1);
  CU_ASSERT_FATAL (dds_stream_write_with_byte_order (&os, a, &desc.member_ids, (const char *) &s, desc.ops.ops, DDSRT_BOSEL_NATIVE) != NULL);
  uint32_t actual;
  CU_ASSERT_EQ (dds_stream_normalize (os.m_buffer, os.m_index, false, XCDR1, &desc, false, &actual), DDS_STREAM_NORMALIZE_ERROR);
  dds_ostream_fini (&os, a);
  dds_cdrstream_desc_fini (&desc, a);
}

CU_Test (ddsc_cdrstream, normalize_read_union_discriminator_use_default)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumUnionDefaultMeta), dds_alignof (CdrStreamEnumUnionDefaultMeta), 0, CdrStreamEnumUnionAppendableDefaultMeta_ops, sizeof (CdrStreamEnumUnionAppendableDefaultMeta_ops) / sizeof (CdrStreamEnumUnionAppendableDefaultMeta_ops[0]), NULL, 0);
  CU_ASSERT_FATAL (desc.member_ids.has_special_defaults != 0);

  uint32_t cdr[] = { 8u, 2u, 1u };
  uint32_t actual_size = 0;
  enum dds_stream_normalize_result ret = dds_stream_normalize (cdr, sizeof (cdr), false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actual_size);
  CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (actual_size, sizeof (cdr));
  CU_ASSERT_EQ_FATAL (cdr[1], 3u);
  CU_ASSERT_EQ_FATAL (cdr[2], 1u);

  CdrStreamEnumUnionDefaultMeta sample = { .d = 1u, .u = { .e = 99u } };
  dds_istream_t is;
  dds_istream_init_well_formed (&is, sizeof (cdr), cdr, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_stream_read_sample (&is, &sample, &dds_cdrstream_default_allocator, &desc);

  CU_ASSERT_EQ_FATAL (is.m_index, sizeof (cdr));
  CU_ASSERT_EQ_FATAL (sample.d, 3u);
  CU_ASSERT_EQ_FATAL (sample.u.e, 1u);

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);

  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumUnionDefaultMeta), dds_alignof (CdrStreamEnumUnionDefaultMeta), 0, CdrStreamEnumUnionFinalDiscUseDefaultMeta_ops, sizeof (CdrStreamEnumUnionFinalDiscUseDefaultMeta_ops) / sizeof (CdrStreamEnumUnionFinalDiscUseDefaultMeta_ops[0]), NULL, 0);
  CU_ASSERT_FATAL (desc.member_ids.has_special_defaults != 0);

  uint32_t final_cdr[] = { 2u, 1u };
  actual_size = 0;
  ret = dds_stream_normalize (final_cdr, sizeof (final_cdr), false, DDSI_RTPS_CDR_ENC_VERSION_1, &desc, false, &actual_size);
  CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (actual_size, sizeof (final_cdr));
  CU_ASSERT_EQ_FATAL (final_cdr[0], 3u);
  CU_ASSERT_EQ_FATAL (final_cdr[1], 1u);

  sample = (CdrStreamEnumUnionDefaultMeta) { .d = 1u, .u = { .e = 99u } };
  dds_istream_init_well_formed (&is, sizeof (final_cdr), final_cdr, DDSI_RTPS_CDR_ENC_VERSION_1);
  dds_stream_read_sample (&is, &sample, &dds_cdrstream_default_allocator, &desc);

  CU_ASSERT_EQ_FATAL (is.m_index, sizeof (final_cdr));
  CU_ASSERT_EQ_FATAL (sample.d, 3u);
  CU_ASSERT_EQ_FATAL (sample.u.e, 1u);

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, normalize_read_union_negative_enum_discriminator_use_default)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (CdrStreamEnumUnionDefaultMeta), dds_alignof (CdrStreamEnumUnionDefaultMeta), 0, CdrStreamEnumUnionAppendableNegativeDefaultMeta_ops, sizeof (CdrStreamEnumUnionAppendableNegativeDefaultMeta_ops) / sizeof (CdrStreamEnumUnionAppendableNegativeDefaultMeta_ops[0]), NULL, 0);
  CU_ASSERT_FATAL (desc.member_ids.has_special_defaults != 0);

  ALIGNED_CDR_BUFFER_INIT (cdr, SER_DHEADER (2u), 0x00u, 0x00u);
  uint32_t actual_size = 0;
  enum dds_stream_normalize_result ret = dds_stream_normalize (cdr.data, sizeof (cdr.data), false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &actual_size);
  CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ_FATAL (actual_size, sizeof (cdr.data));
  CU_ASSERT_EQ_FATAL (cdr.data[4], 0xffu);
  CU_ASSERT_EQ_FATAL (cdr.data[5], 0xffu);

  CdrStreamEnumUnionDefaultMeta sample = { .d = 1u, .u = { .e = 99u } };
  dds_istream_t is;
  dds_istream_init_well_formed (&is, sizeof (cdr.data), cdr.data, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_stream_read_sample (&is, &sample, &dds_cdrstream_default_allocator, &desc);

  CU_ASSERT_EQ_FATAL (is.m_index, sizeof (cdr.data));
  CU_ASSERT_EQ_FATAL (sample.d, UINT32_MAX);
  CU_ASSERT_EQ_FATAL (sample.u.e, UINT32_MAX);

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

#define D(n) (&CdrStreamChecking_ ## n ## _desc)
CU_Test (ddsc_cdrstream, check_sequence_alloc)
{
  // Need to verify that stream_normalize cleans up the booleans
  const struct {
    const dds_topic_descriptor_t *desc;
    const char *description;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    { D(t9), "seq/bstring", CDR(32,3, STR('a','b','c'), STR('d','e','f'), STR('g','h','i')) },
    { D(t10), "seq/struct-w-bstring", CDR(32,3, STR('a','b','c'), STR('d','e','f'), STR('g','h','i')) },
    { D(t11), "seq/union-w-bstring", CDR(32,3, 8,0,8,0,8,0) },
    { D(t12), "seq/union-w-array", CDR(32,3, 8,0,8,0,8,0) }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf("running test for desc %s: %s\n", tests[i].desc->m_typename, tests[i].description);

    struct dds_cdrstream_desc desc;
    dds_cdrstream_desc_from_topic_desc (&desc, tests[i].desc);
    assert (desc.ops.ops);

    void *cdr = ddsrt_memdup (tests[i].cdr, tests[i].cdrsize);
    uint32_t act_size;
    enum dds_stream_normalize_result ret = dds_stream_normalize (cdr, tests[i].cdrsize, false, DDSI_RTPS_CDR_ENC_VERSION_1, &desc, false, &act_size);
    CU_ASSERT_EQ_FATAL (ret, DDS_STREAM_NORMALIZE_ERROR);
    ddsrt_free (cdr);
    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}
#undef D


static jmp_buf sequence_alloc_jmp;
static size_t sequence_alloc_size;

static void *record_sequence_malloc (size_t size)
{
  sequence_alloc_size = size;
  longjmp (sequence_alloc_jmp, 1);
  return NULL;
}

static void *record_sequence_realloc (void *ptr, size_t size)
{
  (void) ptr;
  return record_sequence_malloc (size);
}

static void record_sequence_free (void *ptr)
{
  (void) ptr;
}

CU_Test (ddsc_cdrstream, sequence_allocation_size_does_not_wrap)
{
  if (sizeof (size_t) <= sizeof (uint32_t))
    return;

  // Exit from the allocator callback so this checks the requested size
  // without constructing or allocating a multi-gigabyte sample.
  const struct dds_cdrstream_allocator allocator = {
    .malloc = record_sequence_malloc,
    .realloc = record_sequence_realloc,
    .free = record_sequence_free
  };
  const uint32_t num = UINT32_MAX / (uint32_t) sizeof (wchar_t *) + 1;
  const uint32_t cdr[] = { num };
  CdrStreamWstring_t4 sample = { 0 };
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamWstring_t4_desc);

  sequence_alloc_size = 0;
  if (setjmp (sequence_alloc_jmp) == 0)
  {
    dds_istream_t is;
    dds_istream_init_well_formed (&is, sizeof (cdr), cdr, DDSI_RTPS_CDR_ENC_VERSION_1);
    dds_stream_read_sample (&is, &sample, &allocator, &desc);
    CU_FAIL_FATAL ("sequence allocation was not attempted");
  }
  CU_ASSERT_EQ (sequence_alloc_size, (size_t) num * sizeof (wchar_t *));

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}


CU_Test (ddsc_cdrstream, truncate_complex_sequence_to_buffer_capacity)
{
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &TestIdl_MsgRecursive_desc), DDS_RETCODE_OK);
  TestIdl_SubMsgRecursive children[] = {
    { .submsg_field1 = 1, .submsg_field3 = 2 }, { .submsg_field1 = 9, .submsg_field3 = 10 }
  };
  TestIdl_SubMsgRecursive elements[] = {
    { .submsg_field1 = 3, .submsg_field2 = { ._maximum = 1, ._length = 1, ._buffer = children }, .submsg_field3 = 4 },
    { .submsg_field1 = 5, .submsg_field2 = { ._maximum = 2, ._length = 2, ._buffer = children }, .submsg_field3 = 6 }
  };
  const TestIdl_MsgRecursive sample = {
    .msg_field2 = { .submsg_field2 = { ._maximum = 2, ._length = 2, ._buffer = elements }, .submsg_field3 = 7 },
    .msg_field3 = 8
  };

  for (uint32_t version = XCDR1; version <= XCDR2; version++)
  {
    dds_ostream_t os;
    dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, version);
    CU_ASSERT_FATAL (dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &sample, &desc));

    // Only the first slot is offered to the reader. The second is a guard.
    TestIdl_SubMsgRecursive slots[2] = { 0 };
    TestIdl_MsgRecursive result = {
      .msg_field2.submsg_field2 = { ._maximum = 1, ._buffer = slots, ._release = false }
    };
    dds_istream_t is;
    dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, version);
    dds_stream_read_sample (&is, &result, &dds_cdrstream_default_allocator, &desc);

    CU_ASSERT_EQ_FATAL (result.msg_field2.submsg_field2._buffer, &slots[0]);
    CU_ASSERT_EQ_FATAL (result.msg_field2.submsg_field2._maximum, 1);
    CU_ASSERT_EQ_FATAL (result.msg_field2.submsg_field2._length, 1);
    CU_ASSERT_FATAL (!result.msg_field2.submsg_field2._release);
    CU_ASSERT_FATAL (sample_equal_recursive_field2 (&slots[0], &elements[0]));
    CU_ASSERT_EQ_FATAL (slots[1].submsg_field1, 0);
    CU_ASSERT_EQ_FATAL (slots[1].submsg_field3, 0);
    CU_ASSERT_EQ_FATAL (result.msg_field2.submsg_field3, sample.msg_field2.submsg_field3);
    CU_ASSERT_EQ_FATAL (result.msg_field3, sample.msg_field3);
    CU_ASSERT_EQ_FATAL (is.m_index, is.m_size);

    dds_stream_free_sample (&result, &dds_cdrstream_default_allocator, desc.ops.ops);
    dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  }
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}


CU_Test (ddsc_cdrstream, truncate_key_sequence_to_buffer_capacity)
{
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamKeySize_t33_desc), DDS_RETCODE_OK);
  // Only member a of each element is present in the serialized key.
  CdrStreamKeySize_nested33 elements[] = { { .a = 1, .b = 2 }, { .a = 3, .b = 4 } };
  const CdrStreamKeySize_t33 sample = { .a = { ._maximum = 2, ._length = 2, ._buffer = elements } };

  for (uint32_t version = XCDR1; version <= XCDR2; version++)
  {
    dds_ostream_t os;
    dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, version);
    CU_ASSERT_FATAL (dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE,
      &dds_cdrstream_default_allocator, (const char *) &sample, &desc));

    CdrStreamKeySize_nested33 slots[2] = { 0 };
    CdrStreamKeySize_t33 result = { .a = { ._maximum = 1, ._buffer = slots, ._release = false } };
    dds_istream_t is;
    dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, version);
    dds_stream_read_key (&is, (char *) &result, &dds_cdrstream_default_allocator, &desc);
    CU_ASSERT_EQ_FATAL (result.a._buffer, &slots[0]);
    CU_ASSERT_EQ_FATAL (result.a._length, 1);
    CU_ASSERT_EQ_FATAL (slots[0].a, elements[0].a);
    CU_ASSERT_EQ_FATAL (slots[0].b, 0);
    CU_ASSERT_EQ_FATAL (slots[1].a, 0);
    CU_ASSERT_EQ_FATAL (is.m_index, is.m_size);
    dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  }
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}


struct test_cdr_params {
  const dds_topic_descriptor_t *desc;
  bool (*eq) (const void *a, const void *b);
  bool (*eq_key) (const void *a, const void *b);
  const void *data;
  bool input_valid;
  bool input_key_valid;
  bool do_write;
  bool xcdr_valid;
  bool xcdr_key_valid;
  uint32_t xcdr_version;
  uint32_t cdrsize;
  const uint8_t *cdr;
  uint32_t cdrsize_key;
  const uint8_t *cdr_key;
};

static void test_cdr (const struct test_cdr_params *test)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_from_topic_desc (&desc, test->desc);
  assert (desc.ops.ops);

  dds_ostream_t os;
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, test->cdrsize, test->xcdr_version);
  if (test->do_write)
  {
    const bool wok = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, test->data, &desc);
    CU_ASSERT_EQ (wok, test->input_valid);
    if (!test->input_valid)
      goto done;
    CU_ASSERT_MEMEQ (os.m_buffer, os.m_index, test->cdr, test->cdrsize);
  }
  else
  {
    memcpy (os.m_buffer, test->cdr, test->cdrsize);
    os.m_index = test->cdrsize;
  }

  uint32_t act_size;
  const enum dds_stream_normalize_result norm_res = dds_stream_normalize (os.m_buffer, test->cdrsize, false, test->xcdr_version, &desc, false, &act_size);
  const bool nok = norm_res == DDS_STREAM_NORMALIZE_SUCCESS;
  CU_ASSERT_EQ (test->xcdr_valid, nok);
  if (!nok)
    goto done;
  CU_ASSERT_MEMEQ (os.m_buffer, act_size, test->cdr, test->cdrsize); // nothing should've changed

  dds_istream_t is;
  if (desc.keys.nkeys > 0)
  {
    dds_ostream_t osk;
    dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, os.m_xcdr_version);
    dds_ostream_init (&osk, &dds_cdrstream_default_allocator, 0, test->xcdr_version);
    const bool kok = dds_stream_extract_key_from_data (&is, &osk, &dds_cdrstream_default_allocator, &desc);
    CU_ASSERT (kok);
    // key is a 32-bit int at the end, so need to consume all input and result must match tail of expected CDR
    CU_ASSERT_EQ (is.m_index, os.m_index);
    CU_ASSERT_MEMEQ (osk.m_buffer, osk.m_index, test->cdr + test->cdrsize - 4, 4);
    dds_ostream_fini (&osk, &dds_cdrstream_default_allocator);
  }

  dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, os.m_xcdr_version);
  void *data = dds_alloc (desc.size);
  dds_stream_read_sample (&is, data, &dds_cdrstream_default_allocator, &desc);
  CU_ASSERT_EQ (is.m_index, is.m_size);
  CU_ASSERT_NEQ (test->eq (test->data, data), 0);
  dds_stream_free_sample (data, &dds_cdrstream_default_allocator, desc.ops.ops);
  dds_free (data);

  dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, os.m_xcdr_version);
  char strbuf[1024];
  dds_stream_print_sample (&is, &desc, strbuf, sizeof (strbuf));
  tprintf ("print: %s\n", strbuf);

done:
  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

static void test_cdr_key (const struct test_cdr_params *test)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_from_topic_desc (&desc, test->desc);
  assert (desc.ops.ops);

  dds_ostream_t os;
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, test->cdrsize, test->xcdr_version);
  if (test->do_write)
  {
    const bool wok = dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, &dds_cdrstream_default_allocator, test->data, &desc);
    CU_ASSERT_EQ (wok, test->input_key_valid);
    if (!test->input_key_valid)
      goto done;
    CU_ASSERT_MEMEQ (os.m_buffer, os.m_index, test->cdr_key, test->cdrsize_key);
  }
  else
  {
    memcpy (os.m_buffer, test->cdr, test->cdrsize);
    os.m_index = test->cdrsize;
  }

  uint32_t act_size;
  const enum dds_stream_normalize_result norm_res = dds_stream_normalize (os.m_buffer, test->cdrsize_key, false, test->xcdr_version, &desc, true, &act_size);
  const bool nok = norm_res == DDS_STREAM_NORMALIZE_SUCCESS;
  CU_ASSERT_EQ (test->xcdr_key_valid, nok);
  if (!nok)
    goto done;
  CU_ASSERT_MEMEQ (os.m_buffer, act_size, test->cdr_key, test->cdrsize_key); // nothing should've changed

  dds_istream_t is;
  dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, os.m_xcdr_version);
  void *data = dds_alloc (desc.size);
  dds_stream_read_key (&is, data, &dds_cdrstream_default_allocator, &desc);
  CU_ASSERT_EQ (is.m_index, is.m_size);
  CU_ASSERT_NEQ (test->eq_key (test->data, data), 0);
  dds_stream_free_sample (data, &dds_cdrstream_default_allocator, desc.ops.ops);
  dds_free (data);

  dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, os.m_xcdr_version);
  char strbuf[1024];
  dds_stream_print_key (&is, &desc, strbuf, sizeof (strbuf));
  tprintf ("print: %s\n", strbuf);

done:
  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}


static bool eq_CdrStreamString_t1 (const void *va, const void *vb)
{
  const CdrStreamString_t1 *a = va;
  const CdrStreamString_t1 *b = vb;
  return strcmp (a->ws, b->ws) == 0 && a->k == b->k;
}

static bool eq_key_CdrStreamString_t1 (const void *va, const void *vb)
{
  const CdrStreamString_t1 *a = va;
  const CdrStreamString_t1 *b = vb;
  return a->k == b->k;
}

static bool eq_CdrStreamString_t2 (const void *va, const void *vb)
{
  const CdrStreamString_t2 *a = va;
  const CdrStreamString_t2 *b = vb;
  return strcmp (a->ws1, b->ws1) == 0 && strcmp (a->ws2, b->ws2) == 0 && a->k == b->k;
}

static bool eq_key_CdrStreamString_t2 (const void *va, const void *vb)
{
  const CdrStreamString_t2 *a = va;
  const CdrStreamString_t2 *b = vb;
  return a->k == b->k;
}

static bool eq_CdrStreamString_t3 (const void *va, const void *vb)
{
  const CdrStreamString_t3 *a = va;
  const CdrStreamString_t3 *b = vb;
  return strcmp (a->ws1a[0], b->ws1a[0]) == 0 && strcmp (a->ws1a[1], b->ws1a[1]) == 0 && a->k == b->k;
}

static bool eq_key_CdrStreamString_t3 (const void *va, const void *vb)
{
  const CdrStreamString_t3 *a = va;
  const CdrStreamString_t3 *b = vb;
  return a->k == b->k;
}

static bool eq_CdrStreamString_t4 (const void *va, const void *vb)
{
  const CdrStreamString_t4 *a = va;
  const CdrStreamString_t4 *b = vb;
  if (a->ws1s._length != b->ws1s._length)
    return false;
  for (uint32_t i = 0; i < a->ws1s._length; i++)
    if (strcmp (a->ws1s._buffer[i], b->ws1s._buffer[i]) != 0)
      return false;
  if (a->ws1bs._length != b->ws1bs._length)
    return false;
  for (uint32_t i = 0; i < a->ws1bs._length; i++)
    if (strcmp (a->ws1bs._buffer[i], b->ws1bs._buffer[i]) != 0)
      return false;
  if (a->k != b->k)
    return false;
  return true;
}

static bool eq_key_CdrStreamString_t4 (const void *va, const void *vb)
{
  const CdrStreamString_t4 *a = va;
  const CdrStreamString_t4 *b = vb;
  return a->k == b->k;
}

static bool eq_CdrStreamString_t5 (const void *va, const void *vb)
{
  const CdrStreamString_t5 *a = va;
  const CdrStreamString_t5 *b = vb;
  if (a->u._d != b->u._d)
    return false;
  switch (a->u._d)
  {
    case 1:
      if (strcmp (a->u._u.ws, b->u._u.ws) != 0)
        return false;
      break;
    case 2:
      if (strcmp (a->u._u.ws1, b->u._u.ws1) != 0)
        return false;
      break;
    case 3:
      if (a->u._u.wss._length != b->u._u.wss._length)
        return false;
      for (uint32_t i = 0; i < a->u._u.wss._length; i++)
        if (strcmp (a->u._u.wss._buffer[i], b->u._u.wss._buffer[i]) != 0)
          return false;
      break;
    case 4:
      if (a->u._u.ws1bs._length != b->u._u.ws1bs._length)
        return false;
      for (uint32_t i = 0; i < a->u._u.ws1bs._length; i++)
        if (strcmp (a->u._u.ws1bs._buffer[i], b->u._u.ws1bs._buffer[i]) != 0)
          return false;
      break;
    case 5:
      if (strcmp (a->u._u.ws1a[0], b->u._u.ws1a[0]) != 0)
        return false;
      if (strcmp (a->u._u.ws1a[1], b->u._u.ws1a[1]) != 0)
        return false;
      break;
    case 6:
      for (uint32_t j = 0; j < 2; j++)
      {
        if (a->u._u.ws1abs[j]._length != b->u._u.ws1abs[j]._length)
          return false;
        for (uint32_t i = 0; i < a->u._u.ws1abs[j]._length; i++)
          if (strcmp (a->u._u.ws1abs[j]._buffer[i], b->u._u.ws1abs[j]._buffer[i]) != 0)
            return false;
      }
      break;
    default:
      break;
  }
  if (a->k != b->k)
    return false;
  return true;
}

static bool eq_key_CdrStreamString_t5 (const void *va, const void *vb)
{
  const CdrStreamString_t5 *a = va;
  const CdrStreamString_t5 *b = vb;
  return a->k == b->k;
}

static bool eq_CdrStreamString_t6 (const void *va, const void *vb)
{
  const CdrStreamString_t6 *a = va;
  const CdrStreamString_t6 *b = vb;
  return strcmp (a->k, b->k) == 0;
}

static bool eq_key_CdrStreamString_t6 (const void *va, const void *vb)
{
  const CdrStreamString_t6 *a = va;
  const CdrStreamString_t6 *b = vb;
  return strcmp (a->k, b->k) == 0;
}

static bool eq_CdrStreamString_t7 (const void *va, const void *vb)
{
  const CdrStreamString_t7 *a = va;
  const CdrStreamString_t7 *b = vb;
  return strcmp (a->k[0], b->k[0]) == 0 && strcmp (a->k[1], b->k[1]) == 0;
}

static bool eq_key_CdrStreamString_t7 (const void *va, const void *vb)
{
  const CdrStreamString_t7 *a = va;
  const CdrStreamString_t7 *b = vb;
  return strcmp (a->k[0], b->k[0]) == 0 && strcmp (a->k[1], b->k[1]) == 0;
}

#define D(n, ...) (&CdrStreamString_ ## n ## _desc), eq_CdrStreamString_ ## n, eq_key_CdrStreamString_ ## n, (&(CdrStreamString_ ## n){ __VA_ARGS__ }), true, true, true, true, true
CU_Test (ddsc_cdrstream, check_string_valid)
{
  const struct test_cdr_params tests[] = {
    /* 0 */
    { D(t1, "",   2), XCDR2, CDR(STR0, PAD3, 32,2), CDR(32,2) },
    { D(t1, "a",  3), XCDR2, CDR(STR('a'), PAD2, 32,3), CDR(32,3) },
    { D(t1, "ab", 5), XCDR2, CDR(STR('a','b'), PAD1, 32,5), CDR(32,5) },
    { D(t2, "",   "",    2), XCDR2, CDR(STR0, PAD3, STR0, PAD3, 32,2), CDR(32,2) },
    { D(t2, "a",  "",    3), XCDR2, CDR(STR('a'), PAD2, STR0, PAD3, 32,3), CDR(32,3) },
    /* 5 */
    { D(t2, "",   "c",   5), XCDR2, CDR(STR0, PAD3, STR('c'), PAD2, 32,5), CDR(32,5) },
    { D(t2, "",   "cd",  7), XCDR2, CDR(STR0, PAD3, STR('c','d'), PAD1, 32,7), CDR(32,7) },
    { D(t2, "a",  "c",  11), XCDR2, CDR(STR('a'), PAD2, STR('c'), PAD2, 32,11), CDR(32,11) },
    { D(t2, "a",  "cd", 13), XCDR2, CDR(STR('a'), PAD2, STR('c','d'), PAD1, 32,13), CDR(32,13) },
    { D(t3, {"", ""},    2), XCDR2, CDR(DHDR(STR0, PAD3, STR0), PAD3, 32,2), CDR(32,2) },
    /* 10 */
    { D(t3, {"a", ""},   3), XCDR2, CDR(DHDR(STR('a'), PAD2, STR0), PAD3, 32,3), CDR(32,3) },
    { D(t3, {"", "c"},   5), XCDR2, CDR(DHDR(STR0, PAD3, STR('c')), PAD2, 32,5), CDR(32,5) },
    { D(t3, {"a", "c"},  7), XCDR2, CDR(DHDR(STR('a'), PAD2, STR('c')), PAD2, 32,7), CDR(32,7) },
    { D(t4, CSEQ0, CSEQ0, 2), XCDR2, CDR(DHDR(32,0), DHDR(32,0), 32,2), CDR(32,2) },
    { D(t4, STRS("a"), CSEQ0, 3), XCDR2, CDR(DHDR(32,1, STR('a')), PAD2, DHDR(32,0), 32,3), CDR(32,3) },
    /* 15 */
    { D(t4, STRS("a", "b"), CSEQ0, 5), XCDR2, CDR(DHDR(32,2, STR('a'), PAD2, STR('b')), PAD2, DHDR(32,0), 32,5), CDR(32,5) },
    { D(t4, CSEQ0, STRSB("c"), 7), XCDR2, CDR(DHDR(32,0), DHDR(32,1, STR('c')), PAD2, 32,7), CDR(32,7) },
    { D(t4, CSEQ0, STRSB("c","d"), 11), XCDR2, CDR(DHDR(32,0), DHDR(32,2, STR('c'), PAD2, STR('d')), PAD2, 32,11), CDR(32,11) },
    { D(t4, STRS("a"), STRSB("c"), 13), XCDR2, CDR(DHDR(32,1, STR('a')), PAD2, DHDR(32,1, STR('c')), PAD2, 32,13), CDR(32,13) },
    { D(t4, STRS("a"), STRSB("c","d"), 17), XCDR2, CDR(DHDR(32,1, STR('a')), PAD2, DHDR(32,2, STR('c'), PAD2, STR('d')), PAD2, 32,17), CDR(32,17) },
    /* 20 */
    { D(t4, STRS("a", "b"), STRSB("c"), 19), XCDR2, CDR(DHDR(32,2, STR('a'), PAD2, STR('b')), PAD2, DHDR(32,1, STR('c')), PAD2, 32,19), CDR(32,19) },
    { D(t4, STRS("a", "b"), STRSB("c","d"), 23), XCDR2, CDR(DHDR(32,2, STR('a'), PAD2, STR('b')), PAD2, DHDR(32,2, STR('c'), PAD2, STR('d')), PAD2, 32,23), CDR(32,23) },
    { D(t5, {0}, 2), XCDR2, CDR(32,0, 32,2), CDR(32,2) },
    { D(t5, {1,{.ws="abcd"}}, 3), XCDR2, CDR(32,1, STR('a','b','c','d'), PAD3, 32,3), CDR(32,3) },
    { D(t5, {2,{.ws1="a"}}, 5), XCDR2, CDR(32,2, STR('a'), PAD2, 32,5), CDR(32,5) },
    /* 25 */
    { D(t5, {3,{.wss=CSEQ0}}, 7), XCDR2, CDR(32,3, DHDR(32,0), 32,7), CDR(32,7) },
    { D(t5, {3,{.wss=STRS("a","b")}}, 11), XCDR2, CDR(32,3, DHDR(32,2, STR('a'), PAD2, STR('b')), PAD2, 32,11), CDR(32,11) },
    { D(t5, {4,{.ws1bs=STRSB("a","b")}}, 13), XCDR2, CDR(32,4, DHDR(32,2, STR('a'), PAD2, STR('b')), PAD2, 32,13), CDR(32,13) },
    { D(t5, {5,{.ws1a={"a","b"}}}, 17), XCDR2, CDR(32,5, DHDR(STR('a'), PAD2, STR('b')), PAD2, 32,17), CDR(32,17) },
    { D(t5, {6,{.ws1abs={STRSB("a","b"),STRSB("c","d")}}}, 19), XCDR2,
      CDR(32,6,
        DHDR(DHDR(32,2, STR('a'), PAD2, STR('b')), PAD2,
             DHDR(32,2, STR('c'), PAD2, STR('d'))),
          PAD2, 32,19),
      CDR(32,19) },
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf("running test %"PRIu32" for desc %s\n", i, tests[i].desc->m_typename);
    test_cdr (&tests[i]);
    test_cdr_key (&tests[i]);
  }
}
#undef D


#define D(n, keyvalid_, ...) (&CdrStreamString_ ## n ## _desc), eq_CdrStreamString_ ## n, eq_key_CdrStreamString_ ## n, (&(CdrStreamString_ ## n){ __VA_ARGS__ }), false, keyvalid_, true, false, keyvalid_, XCDR2
CU_Test (ddsc_cdrstream, check_string_invalid)
{
  const struct test_cdr_params tests[] = {
    { D(t2, true, {'a','b'}, "cd", 3), 0,NULL, CDR(32,3) },
    { D(t3, true, { "a", {'c','d'} }, 5), 0,NULL, CDR(32,5) },
    { D(t4, true, CSEQ0, STRSB({'c','d'}), 7), 0,NULL, CDR(32,7) },
    { D(t5, true, { 2, { .ws1 = {'a','b'} } }, 11), 0,NULL, CDR(32,11) },
    { D(t5, true, { 4, { .ws1bs = STRSB({'c','d'}) } }, 13), 0,NULL, CDR(32,13) },
    { D(t5, true, { 5, { .ws1a = { "a", {'c','d'} } } }, 17), 0,NULL, CDR(32,17) },
    { D(t5, true, { 6, { .ws1abs = { CSEQ0, STRSB({'c','d'}) } } }, 19), 0,NULL, CDR(32,19) },
    { D(t6, false, {'a','b'}), 0,NULL, 0,NULL },
    { D(t7, false, { "a", {'a','b'} }), 0,NULL, 0,NULL },
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf("running test %"PRIu32" for desc %s\n", i, tests[i].desc->m_typename);
    test_cdr (&tests[i]);
    test_cdr_key (&tests[i]);
  }
}
#undef D


static bool eq_CdrStreamWstring_t1 (const void *va, const void *vb)
{
  const CdrStreamWstring_t1 *a = va;
  const CdrStreamWstring_t1 *b = vb;
  return wcscmp (a->ws, b->ws) == 0 && a->k == b->k;
}

static bool eq_key_CdrStreamWstring_t1 (const void *va, const void *vb)
{
  const CdrStreamWstring_t1 *a = va;
  const CdrStreamWstring_t1 *b = vb;
  return a->k == b->k;
}

static bool eq_CdrStreamWstring_t2 (const void *va, const void *vb)
{
  const CdrStreamWstring_t2 *a = va;
  const CdrStreamWstring_t2 *b = vb;
  return wcscmp (a->ws1, b->ws1) == 0 && wcscmp (a->ws2, b->ws2) == 0 && a->k == b->k;
}

static bool eq_key_CdrStreamWstring_t2 (const void *va, const void *vb)
{
  const CdrStreamWstring_t2 *a = va;
  const CdrStreamWstring_t2 *b = vb;
  return a->k == b->k;
}

static bool eq_CdrStreamWstring_t3 (const void *va, const void *vb)
{
  const CdrStreamWstring_t3 *a = va;
  const CdrStreamWstring_t3 *b = vb;
  return wcscmp (a->ws1a[0], b->ws1a[0]) == 0 && wcscmp (a->ws1a[1], b->ws1a[1]) == 0 && a->k == b->k;
}

static bool eq_key_CdrStreamWstring_t3 (const void *va, const void *vb)
{
  const CdrStreamWstring_t3 *a = va;
  const CdrStreamWstring_t3 *b = vb;
  return a->k == b->k;
}

static bool eq_CdrStreamWstring_t4 (const void *va, const void *vb)
{
  const CdrStreamWstring_t4 *a = va;
  const CdrStreamWstring_t4 *b = vb;
  if (a->ws1s._length != b->ws1s._length)
    return false;
  for (uint32_t i = 0; i < a->ws1s._length; i++)
    if (wcscmp (a->ws1s._buffer[i], b->ws1s._buffer[i]) != 0)
      return false;
  if (a->ws1bs._length != b->ws1bs._length)
    return false;
  for (uint32_t i = 0; i < a->ws1bs._length; i++)
    if (wcscmp (a->ws1bs._buffer[i], b->ws1bs._buffer[i]) != 0)
      return false;
  if (a->k != b->k)
    return false;
  return true;
}

static bool eq_key_CdrStreamWstring_t4 (const void *va, const void *vb)
{
  const CdrStreamWstring_t4 *a = va;
  const CdrStreamWstring_t4 *b = vb;
  return a->k == b->k;
}

static bool eq_CdrStreamWstring_t5 (const void *va, const void *vb)
{
  const CdrStreamWstring_t5 *a = va;
  const CdrStreamWstring_t5 *b = vb;
  if (a->u._d != b->u._d)
    return false;
  switch (a->u._d)
  {
    case 1:
      if (wcscmp (a->u._u.ws, b->u._u.ws) != 0)
        return false;
      break;
    case 2:
      if (wcscmp (a->u._u.ws1, b->u._u.ws1) != 0)
        return false;
      break;
    case 3:
      if (a->u._u.wss._length != b->u._u.wss._length)
        return false;
      for (uint32_t i = 0; i < a->u._u.wss._length; i++)
        if (wcscmp (a->u._u.wss._buffer[i], b->u._u.wss._buffer[i]) != 0)
          return false;
      break;
    case 4:
      if (a->u._u.ws1bs._length != b->u._u.ws1bs._length)
        return false;
      for (uint32_t i = 0; i < a->u._u.ws1bs._length; i++)
        if (wcscmp (a->u._u.ws1bs._buffer[i], b->u._u.ws1bs._buffer[i]) != 0)
          return false;
      break;
    case 5:
      if (wcscmp (a->u._u.ws1a[0], b->u._u.ws1a[0]) != 0)
        return false;
      if (wcscmp (a->u._u.ws1a[1], b->u._u.ws1a[1]) != 0)
        return false;
      break;
    case 6:
      for (uint32_t j = 0; j < 2; j++)
      {
        if (a->u._u.ws1abs[j]._length != b->u._u.ws1abs[j]._length)
          return false;
        for (uint32_t i = 0; i < a->u._u.ws1abs[j]._length; i++)
          if (wcscmp (a->u._u.ws1abs[j]._buffer[i], b->u._u.ws1abs[j]._buffer[i]) != 0)
            return false;
      }
      break;
    default:
      break;
  }
  if (a->k != b->k)
    return false;
  return true;
}

static bool eq_key_CdrStreamWstring_t5 (const void *va, const void *vb)
{
  const CdrStreamWstring_t5 *a = va;
  const CdrStreamWstring_t5 *b = vb;
  return a->k == b->k;
}

static bool eq_CdrStreamWstring_t6 (const void *va, const void *vb)
{
  const CdrStreamWstring_t6 *a = va;
  const CdrStreamWstring_t6 *b = vb;
  return wcscmp (a->k, b->k) == 0;
}

static bool eq_key_CdrStreamWstring_t6 (const void *va, const void *vb)
{
  const CdrStreamWstring_t6 *a = va;
  const CdrStreamWstring_t6 *b = vb;
  return wcscmp (a->k, b->k) == 0;
}

static bool eq_CdrStreamWstring_t7 (const void *va, const void *vb)
{
  const CdrStreamWstring_t7 *a = va;
  const CdrStreamWstring_t7 *b = vb;
  return wcscmp (a->k[0], b->k[0]) == 0 && wcscmp (a->k[1], b->k[1]) == 0;
}

static bool eq_key_CdrStreamWstring_t7 (const void *va, const void *vb)
{
  const CdrStreamWstring_t7 *a = va;
  const CdrStreamWstring_t7 *b = vb;
  return wcscmp (a->k[0], b->k[0]) == 0 && wcscmp (a->k[1], b->k[1]) == 0;
}

#define D(n, ...) (&CdrStreamWstring_ ## n ## _desc), eq_CdrStreamWstring_ ## n, eq_key_CdrStreamWstring_ ## n, (&(CdrStreamWstring_ ## n){ __VA_ARGS__ }), true, true, true, true, true
CU_Test (ddsc_cdrstream, check_wstring_valid)
{
  const struct test_cdr_params tests[] = {
    /* 0 */
    { D(t1, L"",   2), XCDR2, CDR(WSTR0, 32,2), CDR(32,2) },
    { D(t1, L"a",  3), XCDR2, CDR(WSTR('a'), PAD2, 32,3), CDR(32,3) },
    { D(t1, L"ab", 5), XCDR2, CDR(WSTR('a','b'), 32,5), CDR(32,5) },
    { D(t2, L"",   L"",    2), XCDR2, CDR(WSTR0, WSTR0, 32,2), CDR(32,2) },
    { D(t2, L"a",  L"",    3), XCDR2, CDR(WSTR('a'), PAD2, WSTR0, 32,3), CDR(32,3) },
    /* 5 */
    { D(t2, L"",   L"c",   5), XCDR2, CDR(WSTR0, WSTR('c'), PAD2, 32,5), CDR(32,5) },
    { D(t2, L"",   L"cd",  7), XCDR2, CDR(WSTR0, WSTR('c','d'), 32,7), CDR(32,7) },
    { D(t2, L"a",  L"c",  11), XCDR2, CDR(WSTR('a'), PAD2, WSTR('c'), PAD2, 32,11), CDR(32,11) },
    { D(t2, L"a",  L"cd", 13), XCDR2, CDR(WSTR('a'), PAD2, WSTR('c','d'), 32,13), CDR(32,13) },
    { D(t3, {L"", L""},    2), XCDR2, CDR(DHDR(WSTR0, WSTR0), 32,2), CDR(32,2) },
    /* 10 */
    { D(t3, {L"a", L""},   3), XCDR2, CDR(DHDR(WSTR('a'), PAD2, WSTR0), 32,3), CDR(32,3) },
    { D(t3, {L"", L"c"},   5), XCDR2, CDR(DHDR(WSTR0, WSTR('c')), PAD2, 32,5), CDR(32,5) },
    { D(t3, {L"a", L"c"},  7), XCDR2, CDR(DHDR(WSTR('a'), PAD2, WSTR('c')), PAD2, 32,7), CDR(32,7) },
    { D(t4, CSEQ0, CSEQ0, 2), XCDR2, CDR(DHDR(32,0), DHDR(32,0), 32,2), CDR(32,2) },
    { D(t4, WSTRS(L"a"), CSEQ0, 3), XCDR2, CDR(DHDR(32,1, WSTR('a')), PAD2, DHDR(32,0), 32,3), CDR(32,3) },
    /* 15 */
    { D(t4, WSTRS(L"a", L"b"), CSEQ0, 5), XCDR2, CDR(DHDR(32,2, WSTR('a'), PAD2, WSTR('b')), PAD2, DHDR(32,0), 32,5), CDR(32,5) },
    { D(t4, CSEQ0, WSTRSB(L"c"), 7), XCDR2, CDR(DHDR(32,0), DHDR(32,1, WSTR('c')), PAD2, 32,7), CDR(32,7) },
    { D(t4, CSEQ0, WSTRSB(L"c",L"d"), 11), XCDR2, CDR(DHDR(32,0), DHDR(32,2, WSTR('c'), PAD2, WSTR('d')), PAD2, 32,11), CDR(32,11) },
    { D(t4, WSTRS(L"a"), WSTRSB(L"c"), 13), XCDR2, CDR(DHDR(32,1, WSTR('a')), PAD2, DHDR(32,1, WSTR('c')), PAD2, 32,13), CDR(32,13) },
    { D(t4, WSTRS(L"a"), WSTRSB(L"c",L"d"), 17), XCDR2, CDR(DHDR(32,1, WSTR('a')), PAD2, DHDR(32,2, WSTR('c'), PAD2, WSTR('d')), PAD2, 32,17), CDR(32,17) },
    /* 20 */
    { D(t4, WSTRS(L"a", L"b"), WSTRSB(L"c"), 19), XCDR2, CDR(DHDR(32,2, WSTR('a'), PAD2, WSTR('b')), PAD2, DHDR(32,1, WSTR('c')), PAD2, 32,19), CDR(32,19) },
    { D(t4, WSTRS(L"a", L"b"), WSTRSB(L"c",L"d"), 23), XCDR2, CDR(DHDR(32,2, WSTR('a'), PAD2, WSTR('b')), PAD2, DHDR(32,2, WSTR('c'), PAD2, WSTR('d')), PAD2, 32,23), CDR(32,23) },
    { D(t5, {0}, 2), XCDR2, CDR(32,0, 32,2), CDR(32,2) },
    { D(t5, {1,{.ws=L"abcd"}}, 3), XCDR2, CDR(32,1, WSTR('a','b','c','d'), 32,3), CDR(32,3) },
    { D(t5, {2,{.ws1=L"a"}}, 5), XCDR2, CDR(32,2, WSTR('a'), PAD2, 32,5), CDR(32,5) },
    /* 25 */
    { D(t5, {3,{.wss=CSEQ0}}, 7), XCDR2, CDR(32,3, DHDR(32,0), 32,7), CDR(32,7) },
    { D(t5, {3,{.wss=WSTRS(L"a",L"b")}}, 11), XCDR2, CDR(32,3, DHDR(32,2, WSTR('a'), PAD2, WSTR('b')), PAD2, 32,11), CDR(32,11) },
    { D(t5, {4,{.ws1bs=WSTRSB(L"a",L"b")}}, 13), XCDR2, CDR(32,4, DHDR(32,2, WSTR('a'), PAD2, WSTR('b')), PAD2, 32,13), CDR(32,13) },
    { D(t5, {5,{.ws1a={L"a",L"b"}}}, 17), XCDR2, CDR(32,5, DHDR(WSTR('a'), PAD2, WSTR('b')), PAD2, 32,17), CDR(32,17) },
    { D(t5, {6,{.ws1abs={WSTRSB(L"a",L"b"),WSTRSB(L"c",L"d")}}}, 19), XCDR2,
      CDR(32,6,
        DHDR(DHDR(32,2, WSTR('a'), PAD2, WSTR('b')), PAD2,
             DHDR(32,2, WSTR('c'), PAD2, WSTR('d'))),
          PAD2, 32,19),
      CDR(32,19) },
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf("running test %"PRIu32" for desc %s\n", i, tests[i].desc->m_typename);
    test_cdr (&tests[i]);
    test_cdr_key (&tests[i]);
  }
}
#undef D


#define D(n, keyvalid_, ...) (&CdrStreamWstring_ ## n ## _desc), eq_CdrStreamWstring_ ## n, eq_key_CdrStreamWstring_ ## n, (&(CdrStreamWstring_ ## n){ __VA_ARGS__ }), false, keyvalid_, true, false, keyvalid_, XCDR2
CU_Test (ddsc_cdrstream, check_wstring_invalid)
{
  const struct test_cdr_params tests[] = {
    { D(t2, true, {L'a',L'b'}, L"cd", 3), 0,NULL, CDR(32,3) },
    { D(t3, true, { L"a", {L'c',L'd'} }, 5), 0,NULL, CDR(32,5) },
    { D(t4, true, CSEQ0, WSTRSB({L'c',L'd'}), 7), 0,NULL, CDR(32,7) },
    { D(t5, true, { 2, { .ws1 = {L'a',L'b'} } }, 11), 0,NULL, CDR(32,11) },
    { D(t5, true, { 4, { .ws1bs = WSTRSB({L'c',L'd'}) } }, 13), 0,NULL, CDR(32,13) },
    { D(t5, true, { 5, { .ws1a = { L"a", {L'c',L'd'} } } }, 17), 0,NULL, CDR(32,17) },
    { D(t5, true, { 6, { .ws1abs = { CSEQ0, WSTRSB({L'c',L'd'}) } } }, 19), 0,NULL, CDR(32,19) },
    { D(t6, false, {L'a',L'b'}), 0,NULL, 0,NULL },
    { D(t7, false, { L"a", {L'a',L'b'} }), 0,NULL, 0,NULL },
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf("running test %"PRIu32" for desc %s\n", i, tests[i].desc->m_typename);
    test_cdr (&tests[i]);
    test_cdr_key (&tests[i]);
  }
}
#undef D


CU_Test (ddsc_cdrstream, sequence_string_wstring_free_contents_release_false)
{
  char wr1_s0[] = "abc";
  char wr2_s0[] = "";
  wchar_t wr1_w0[] = L"abc";
  wchar_t wr2_w0[] = L"";
  char *wr1_ss[] = { wr1_s0 };
  char *wr2_ss[] = { wr2_s0 };
  wchar_t *wr1_ws[] = { wr1_w0 };
  wchar_t *wr2_ws[] = { wr2_w0 };
  CdrStreamStringWstring_t1 wr1 = {
    .ss = { ._length = 1, ._maximum = 1, ._release = false, ._buffer = wr1_ss },
    .ws = { ._length = 1, ._maximum = 1, ._release = false, ._buffer = wr1_ws },
    .k = 1
  };
  CdrStreamStringWstring_t1 wr2 = {
    .ss = { ._length = 1, ._maximum = 1, ._release = false, ._buffer = wr2_ss },
    .ws = { ._length = 1, ._maximum = 1, ._release = false, ._buffer = wr2_ws },
    .k = 2
  };

  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamStringWstring_t1_desc);
  assert (desc.ops.ops);

  dds_ostream_t os1;
  dds_ostream_t os2;
  dds_ostream_init (&os1, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  dds_ostream_init (&os2, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
  bool ret = dds_stream_write_sample (&os1, &dds_cdrstream_default_allocator, &wr1, &desc);
  CU_ASSERT_FATAL (ret);
  ret = dds_stream_write_sample (&os2, &dds_cdrstream_default_allocator, &wr2, &desc);
  CU_ASSERT_FATAL (ret);

  char *rd_ss[1] = { NULL };
  wchar_t *rd_ws[1] = { NULL };
  CdrStreamStringWstring_t1 sample_rd = {
    .ss = { ._length = 1, ._maximum = 1, ._release = false, ._buffer = rd_ss },
    .ws = { ._length = 1, ._maximum = 1, ._release = false, ._buffer = rd_ws },
    .k = 0
  };

  dds_istream_t is;
  dds_istream_init_well_formed (&is, os1.m_index, os1.m_buffer, os1.m_xcdr_version);
  dds_stream_read_sample (&is, &sample_rd, &dds_cdrstream_default_allocator, &desc);
  CU_ASSERT_EQ_FATAL (is.m_index, is.m_size);
  CU_ASSERT_FATAL (strcmp (sample_rd.ss._buffer[0], "abc") == 0);
  CU_ASSERT_FATAL (wcscmp (sample_rd.ws._buffer[0], L"abc") == 0);
  CU_ASSERT_EQ_FATAL (sample_rd.k, 1);

  dds_sample_free (&sample_rd, &CdrStreamStringWstring_t1_desc, DDS_FREE_CONTENTS);
  CU_ASSERT_FATAL (sample_rd.ss._buffer == rd_ss);
  CU_ASSERT_FATAL (sample_rd.ws._buffer == rd_ws);
  CU_ASSERT_FATAL (sample_rd.ss._buffer[0] != NULL);
  CU_ASSERT_FATAL (sample_rd.ws._buffer[0] != NULL);

  dds_istream_init_well_formed (&is, os2.m_index, os2.m_buffer, os2.m_xcdr_version);
  dds_stream_read_sample (&is, &sample_rd, &dds_cdrstream_default_allocator, &desc);
  CU_ASSERT_EQ_FATAL (is.m_index, is.m_size);
  CU_ASSERT_FATAL (strcmp (sample_rd.ss._buffer[0], "") == 0);
  CU_ASSERT_FATAL (wcscmp (sample_rd.ws._buffer[0], L"") == 0);
  CU_ASSERT_EQ_FATAL (sample_rd.k, 2);

  ddsrt_free (sample_rd.ss._buffer[0]);
  ddsrt_free (sample_rd.ws._buffer[0]);
  dds_ostream_fini (&os2, &dds_cdrstream_default_allocator);
  dds_ostream_fini (&os1, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}


static bool eq_CdrStreamMutable_t1 (const void *va, const void *vb)
{
  const CdrStreamMutable_t1 *a = va;
  const CdrStreamMutable_t1 *b = vb;
  return (a->f1 == b->f1 && a->f2._length == b->f2._length &&
          (a->f2._length == 0 || memcmp (a->f2._buffer, b->f2._buffer, a->f2._length) == 0));
}

#define D(n, ...) (&CdrStreamMutable_ ## n ## _desc), eq_CdrStreamMutable_ ## n, NULL, (&(CdrStreamMutable_ ## n){ __VA_ARGS__ }), true, true, true
#define D_NOWRITE(n, ...) (&CdrStreamMutable_ ## n ## _desc), eq_CdrStreamMutable_ ## n, NULL, (&(CdrStreamMutable_ ## n){ __VA_ARGS__ }), true, true, false
CU_Test (ddsc_cdrstream, check_mutable_paramlen)
{
  const struct test_cdr_params tests[] = {
    //{ D(t1, 0x12345678, {0}), XCDR1, CDR(32,0, 32,2), 0,NULL },
    { D(t1, 0x12345678, {0}),         true,  true, XCDR2, CDR(DHDR(32,0x20000001,      32,0x12345678, 32,0x60000002,32,0)), 0,NULL },
    { D_NOWRITE(t1, 0x12345678, {0}), true,  true, XCDR2, CDR(DHDR(32,0x40000001,32,4, 32,0x12345678, 32,0x60000002,32,0)), 0,NULL },
    { D_NOWRITE(t1, 0x12345678, {0}), false, false, XCDR2,
      CDR(DHDR(/*f1*/32,0x40000001,32,12, 32,0x12345678, /*fake header*/32,0x60000002,32,100000000, /*f2*/32,0x60000002,32,0)),
      0,NULL },
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf("running test %"PRIu32" for desc %s\n", i, tests[i].desc->m_typename);
    test_cdr (&tests[i]);
  }
}
#undef D


#define OPT(type_, val_) (type_[]){val_}
#define OPTi32(val_) OPT(int32_t,val_)
#define OPTi64(val_) OPT(int64_t,val_)
#define OPTNULL NULL

#define D(n, ...) (&CdrStreamXcdr1Optional_ ## n ## _desc), eq_CdrStreamXcdr1Optional_ ## n, NULL, (&(CdrStreamXcdr1Optional_ ## n){ __VA_ARGS__ }), true, true, true, true, true

static bool eq_CdrStreamXcdr1Optional_t1 (const void *va, const void *vb)
{
  const CdrStreamXcdr1Optional_t1 *a = va;
  const CdrStreamXcdr1Optional_t1 *b = vb;
  if (a->k != b->k)
    return false;
  if ((a->f1 == NULL) != (b->f1 == NULL))
    return false;
  if (a->f1 && *a->f1 != *b->f1)
    return false;
  return true;
}

static bool eq_CdrStreamXcdr1Optional_t2 (const void *va, const void *vb)
{
  const CdrStreamXcdr1Optional_t2 *a = va;
  const CdrStreamXcdr1Optional_t2 *b = vb;
  if (a->k != b->k || a->f0 != b->f0 || a->f2 != b->f2)
    return false;
  if ((a->f1 == NULL) != (b->f1 == NULL))
    return false;
  if (a->f1 && *a->f1 != *b->f1)
    return false;
  return true;
}

static bool eq_CdrStreamXcdr1Optional_t3 (const void *va, const void *vb)
{
  const CdrStreamXcdr1Optional_t3 *a = va;
  const CdrStreamXcdr1Optional_t3 *b = vb;
  if (a->k != b->k || a->f2 != b->f2)
    return false;
  if ((a->f1 == NULL) != (b->f1 == NULL))
    return false;
  if (a->f1 && *a->f1 != *b->f1)
    return false;
  return true;
}

CU_Test (ddsc_cdrstream, check_xcdr1_optional_valid)
{
  const struct test_cdr_params tests[] = {
    { D(t1, OPTi32(1), 2),  XCDR1, CDR(PHDR_EXT(0,4), 32,1, 32,2) },
    { D(t1, OPTNULL, 2),    XCDR1, CDR(PHDR_EXT(0,0), 32,2) },

    { D(t2, 1, OPTi32(1), 3ULL, 2), XCDR1, CDR(32,1, PHDR_EXT(1,4), 32,1, PAD4, 64,3, 32,2) },
    { D(t2, 1, OPTNULL, 3ULL, 2),   XCDR1, CDR(32,1, PHDR_EXT(1,0), 64,3, 32,2) },

    { D(t3, OPTi64(1), 3ULL, 2),    XCDR1, CDR(PHDR_EXT(0,8), 64,1, PAD4, 64,3, 32,2) },
    { D(t3, OPTNULL, 3ULL, 2),      XCDR1, CDR(PHDR_EXT(0,0), PAD4, 64,3, 32,2) },
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf("running test %"PRIu32" for desc %s\n", i, tests[i].desc->m_typename);
    test_cdr (&tests[i]);
  }
}
#undef D

CU_Test (ddsc_cdrstream, check_xcdr1_optional_trusted_read_without_mid_table)
{
  const struct {
    bool present;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    { true,  CDR(PHDR(0, 4), 32, 11, 32, 2) },
    { false, CDR(PHDR(0, 0), 32, 2) }
  };

  struct dds_cdrstream_desc desc_norm, desc_read;
  dds_cdrstream_desc_from_topic_desc (&desc_norm, &CdrStreamXcdr1Optional_t1_desc);
  dds_cdrstream_desc_init (&desc_read, &dds_cdrstream_default_allocator,
      CdrStreamXcdr1Optional_t1_desc.m_size, CdrStreamXcdr1Optional_t1_desc.m_align,
      CdrStreamXcdr1Optional_t1_desc.m_flagset, CdrStreamXcdr1Optional_t1_desc.m_ops,
      NULL, 0);

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    void *cdr = ddsrt_memdup (tests[i].cdr, tests[i].cdrsize);
    uint32_t actual_size = 0;

    void *legacy_cdr = ddsrt_memdup (tests[i].cdr, tests[i].cdrsize);
    enum dds_stream_normalize_result norm_res = dds_stream_normalize (legacy_cdr, tests[i].cdrsize, false, DDSI_RTPS_CDR_ENC_VERSION_1, &desc_read, false, &actual_size);
    CU_ASSERT_EQ_FATAL (norm_res, DDS_STREAM_NORMALIZE_ERROR);
    ddsrt_free (legacy_cdr);

    norm_res = dds_stream_normalize (cdr, tests[i].cdrsize, false, DDSI_RTPS_CDR_ENC_VERSION_1, &desc_norm, false, &actual_size);
    CU_ASSERT_EQ_FATAL (norm_res, DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ_FATAL (actual_size, tests[i].cdrsize);

    CdrStreamXcdr1Optional_t1 sample = { 0 };
    dds_istream_t is;
    dds_istream_init_well_formed (&is, actual_size, cdr, DDSI_RTPS_CDR_ENC_VERSION_1);
    dds_stream_read_sample (&is, &sample, &dds_cdrstream_default_allocator, &desc_read);
    CU_ASSERT_EQ_FATAL (sample.f1 != NULL, tests[i].present);
    if (sample.f1)
      CU_ASSERT_EQ_FATAL (*sample.f1, 11);
    CU_ASSERT_EQ_FATAL (sample.k, 2);
    CU_ASSERT_EQ_FATAL (is.m_index, actual_size);

    dds_stream_free_sample (&sample, &dds_cdrstream_default_allocator, desc_read.ops.ops);
    ddsrt_free (cdr);
  }

  dds_cdrstream_desc_fini (&desc_read, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc_norm, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, check_xcdr1_mutable_zero_length_member_normalize)
{
  const struct {
    const char *name;
    enum dds_stream_normalize_result result;
    uint32_t f1;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    { "unknown-zero-length", DDS_STREAM_NORMALIZE_SUCCESS, 0, CDR(PHDR(3, 0), PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },
    { "unknown-zero-length-mu", DDS_STREAM_NORMALIZE_ERROR, 0, CDR(PHDR(DDS_XCDR1_PL_SHORT_FLAG_MU | 3, 0), PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },
    { "known-uint32-zero-length", DDS_STREAM_NORMALIZE_ERROR, 0, CDR(PHDR(1, 0), PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },
    { "known-sequence-zero-length", DDS_STREAM_NORMALIZE_ERROR, 0, CDR(PHDR(2, 0), PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },
    { "known-uint32-present", DDS_STREAM_NORMALIZE_SUCCESS, 7, CDR(PHDR(1, 4), 32, 7, PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) }
  };
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamMutable_t1_desc);

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("running test %s\n", tests[i].name);
    uint32_t actual_size = 0;
    void *cdr = ddsrt_memdup (tests[i].cdr, tests[i].cdrsize);
    const enum dds_stream_normalize_result norm_res = dds_stream_normalize (cdr, tests[i].cdrsize, false, DDSI_RTPS_CDR_ENC_VERSION_1, &desc, false, &actual_size);
    CU_ASSERT_EQ_FATAL (norm_res, tests[i].result);
    if (norm_res == DDS_STREAM_NORMALIZE_SUCCESS)
    {
      CdrStreamMutable_t1 sample = { 0 };
      dds_istream_t is;
      dds_istream_init_well_formed (&is, actual_size, cdr, DDSI_RTPS_CDR_ENC_VERSION_1);
      dds_stream_read_sample (&is, &sample, &dds_cdrstream_default_allocator, &desc);
      CU_ASSERT_EQ_FATAL (sample.f1, tests[i].f1);
      CU_ASSERT_EQ_FATAL (sample.f2._length, 0);
      CU_ASSERT_EQ_FATAL (is.m_index, actual_size);
      dds_stream_free_sample (&sample, &dds_cdrstream_default_allocator, desc.ops.ops);
    }
    ddsrt_free (cdr);
  }

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

/* A member of the topic key must be present. A must-understand member need
   not be: it concerns writer members unknown to the reader, which the
   reader drops because of the flag in the data. */
CU_Test (ddsc_cdrstream, check_mutable_required_members_normalize)
{
  const struct {
    const char *name;
    const dds_topic_descriptor_t *topic_desc;
    enum dds_cdr_enc_version xcdr_version;
    enum dds_stream_normalize_result result;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    { "key-xcdr1-empty", &CdrStreamMutable_key_tail_desc, XCDR1, DDS_STREAM_NORMALIZE_ERROR, CDR(PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },
    { "key-xcdr1-f1-only", &CdrStreamMutable_key_tail_desc, XCDR1, DDS_STREAM_NORMALIZE_ERROR, CDR(PHDR(1, 4), 32, 7, PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },
    { "key-xcdr1-f2-present", &CdrStreamMutable_key_tail_desc, XCDR1, DDS_STREAM_NORMALIZE_SUCCESS, CDR(PHDR(2, 4), 32, 9, PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },
    { "mu-xcdr1-empty", &CdrStreamMutable_mu_tail_desc, XCDR1, DDS_STREAM_NORMALIZE_SUCCESS, CDR(PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },
    { "mu-xcdr1-f1-only", &CdrStreamMutable_mu_tail_desc, XCDR1, DDS_STREAM_NORMALIZE_SUCCESS, CDR(PHDR(1, 4), 32, 7, PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },
    { "mu-xcdr1-f2-present", &CdrStreamMutable_mu_tail_desc, XCDR1, DDS_STREAM_NORMALIZE_SUCCESS, CDR(PHDR(2, 4), 32, 9, PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },
    { "optional-mu-xcdr1-empty", &CdrStreamMutable_optional_mu_tail_desc, XCDR1, DDS_STREAM_NORMALIZE_SUCCESS, CDR(PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },
    { "optional-mu-xcdr1-f1-only", &CdrStreamMutable_optional_mu_tail_desc, XCDR1, DDS_STREAM_NORMALIZE_SUCCESS, CDR(PHDR(1, 4), 32, 7, PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },

    { "key-xcdr2-empty", &CdrStreamMutable_key_tail_desc, XCDR2, DDS_STREAM_NORMALIZE_ERROR, CDR(32, 0) },
    { "key-xcdr2-f1-only", &CdrStreamMutable_key_tail_desc, XCDR2, DDS_STREAM_NORMALIZE_ERROR, CDR(DHDR(32, 0x20000001, 32, 7)) },
    { "key-xcdr2-f2-present", &CdrStreamMutable_key_tail_desc, XCDR2, DDS_STREAM_NORMALIZE_SUCCESS, CDR(DHDR(32, 0x20000002, 32, 9)) },
    { "mu-xcdr2-empty", &CdrStreamMutable_mu_tail_desc, XCDR2, DDS_STREAM_NORMALIZE_SUCCESS, CDR(32, 0) },
    { "mu-xcdr2-f1-only", &CdrStreamMutable_mu_tail_desc, XCDR2, DDS_STREAM_NORMALIZE_SUCCESS, CDR(DHDR(32, 0x20000001, 32, 7)) },
    { "mu-xcdr2-f2-present", &CdrStreamMutable_mu_tail_desc, XCDR2, DDS_STREAM_NORMALIZE_SUCCESS, CDR(DHDR(32, 0x20000002, 32, 9)) },
    { "optional-mu-xcdr2-empty", &CdrStreamMutable_optional_mu_tail_desc, XCDR2, DDS_STREAM_NORMALIZE_SUCCESS, CDR(32, 0) },
    { "optional-mu-xcdr2-f1-only", &CdrStreamMutable_optional_mu_tail_desc, XCDR2, DDS_STREAM_NORMALIZE_SUCCESS, CDR(DHDR(32, 0x20000001, 32, 7)) }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("running test %s\n", tests[i].name);
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, tests[i].topic_desc), DDS_RETCODE_OK);
    uint32_t actual_size = 0;
    void *cdr = ddsrt_memdup (tests[i].cdr, tests[i].cdrsize);
    const enum dds_stream_normalize_result norm_res = dds_stream_normalize (cdr, tests[i].cdrsize, false, tests[i].xcdr_version, &desc, false, &actual_size);
    CU_ASSERT_EQ_FATAL (norm_res, tests[i].result);
    if (norm_res == DDS_STREAM_NORMALIZE_SUCCESS)
      CU_ASSERT_EQ_FATAL (actual_size, tests[i].cdrsize);
    ddsrt_free (cdr);
    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}

static void check_mutable_selected_arm (const struct dds_cdrstream_desc *reader, enum dds_cdr_enc_version version)
{
  /* A complete two_fields, then the same value without its base or derived member. */
  const struct field_list {
    uint32_t size;
    const uint8_t *cdr;
  } xcdr1[] = {
    { CDR(PHDR(1, 4), 32, 34, PHDR(2, 4), 32, 56, PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },
    { CDR(PHDR(2, 4), 32, 56, PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },
    { CDR(PHDR(1, 4), 32, 34, PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) }
  }, xcdr2[] = {
    { CDR(DHDR(32, 0x20000001, 32, 34, 32, 0x20000002, 32, 56)) },
    { CDR(DHDR(32, 0x20000002, 32, 56)) },
    { CDR(DHDR(32, 0x20000001, 32, 34)) }
  };
  const struct field_list *fields = version == XCDR1 ? xcdr1 : xcdr2;
  for (size_t i = 0; i < sizeof (xcdr1) / sizeof (xcdr1[0]); i++)
  {
    /* The full sample begins with a complete ordinary member. Both encodings
       align the mutable arm to four bytes after the union's char discriminator. */
    const uint32_t key_size = 4 + fields[i].size;
    const uint32_t size = fields[0].size + key_size;
    uint8_t *data = ddsrt_calloc (1, size);
    uint8_t *key = data + fields[0].size;
    memcpy (data, fields[0].cdr, fields[0].size);
    key[0] = 'a';
    memcpy (key + 4, fields[i].cdr, fields[i].size);

    const enum dds_stream_normalize_result expected = i == 0 ? DDS_STREAM_NORMALIZE_SUCCESS : DDS_STREAM_NORMALIZE_ERROR;
    uint32_t actual_size;
    CU_ASSERT_EQ (dds_stream_normalize (data, size, false, version, reader, false, &actual_size), expected);
    if (expected == DDS_STREAM_NORMALIZE_SUCCESS)
      CU_ASSERT_EQ (actual_size, size);
    CU_ASSERT_EQ (dds_stream_normalize (key, key_size, false, version, reader, true, &actual_size), expected);
    if (expected == DDS_STREAM_NORMALIZE_SUCCESS)
      CU_ASSERT_EQ (actual_size, key_size);
    ddsrt_free (data);
  }
}

static void check_mutable_shared_union_key (const dds_topic_descriptor_t *topic_desc, bool declared_key)
{
  const CdrStreamMutable_older sample = {
    .ordinary.first = 12,
    .choice = { ._d = 'a', ._u.implicit_fields = { .parent.first = 34, .added = 56 } }
  };
  const struct dds_cdrstream_allocator *alloc = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc writer, reader;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&writer, &CdrStreamMutable_older_desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&reader, topic_desc), DDS_RETCODE_OK);
  for (enum dds_cdr_enc_version version = XCDR1; version <= XCDR2; version++)
  {
    dds_ostream_t os;
    dds_ostream_init (&os, alloc, 0, version);
    CU_ASSERT_FATAL (dds_stream_write_sample (&os, alloc, &sample, &writer));
    uint32_t actual_size;
    CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, os.m_index, false, version, &reader, false, &actual_size), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ_FATAL (actual_size, os.m_index);
    dds_istream_t is;
    dds_istream_init_well_formed (&is, actual_size, os.m_buffer, version);
    CdrStreamMutable_key_choice choice;
    if (declared_key)
    {
      /* f2 is a key of key_tail, but ordinary is outside the topic key. */
      CdrStreamMutable_declared result = { .ordinary.f2 = 99 };
      dds_stream_read_sample (&is, &result, alloc, &reader);
      CU_ASSERT_EQ (result.ordinary.f1, sample.ordinary.first);
      CU_ASSERT_EQ (result.ordinary.f2, 0);
      choice = result.choice;
    }
    else
    {
      CdrStreamMutable_newer result = { 0 };
      dds_stream_read_sample (&is, &result, alloc, &reader);
      CU_ASSERT_EQ (result.ordinary.parent.first, sample.ordinary.first);
      CU_ASSERT_EQ (result.ordinary.added, 0);
      choice = result.choice;
    }
    CU_ASSERT_EQ (choice._d, sample.choice._d);
    CU_ASSERT_EQ (choice._u.implicit_fields.parent.first, sample.choice._u.implicit_fields.parent.first);
    CU_ASSERT_EQ (choice._u.implicit_fields.added, sample.choice._u.implicit_fields.added);
    check_mutable_selected_arm (&reader, version);
    CU_ASSERT_EQ (dds_stream_normalize_with_flags (os.m_buffer, os.m_index, false, version, &reader, false,
      DDS_STREAM_NORMALIZE_FLAG_REFUSE_MISSING, &actual_size), DDS_STREAM_NORMALIZE_ERROR);
    dds_ostream_fini (&os, alloc);
  }
  dds_cdrstream_desc_fini (&reader, alloc);
  dds_cdrstream_desc_fini (&writer, alloc);
}

CU_Test (ddsc_cdrstream, mutable_shared_union_key)
{
  check_mutable_shared_union_key (&CdrStreamMutable_newer_desc, false);
  check_mutable_shared_union_key (&CdrStreamMutable_declared_desc, true);
#ifdef DDS_HAS_TYPELIB
  const dds_entity_t participant = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (participant, 0);
  const dds_entity_t topic = dds_create_topic (participant, &CdrStreamMutable_newer_desc, "MutableSharedUnionKey", NULL, NULL);
  CU_ASSERT_GT_FATAL (topic, 0);
  dds_typeinfo_t *type_info;
  CU_ASSERT_EQ_FATAL (dds_get_typeinfo (topic, &type_info), DDS_RETCODE_OK);
  dds_topic_descriptor_t *runtime;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, participant, type_info, 0, &runtime), DDS_RETCODE_OK);
  check_mutable_shared_union_key (runtime, false);
  dds_delete_topic_descriptor (runtime);
  dds_free_typeinfo (type_info);
  dds_delete (participant);
#endif
}

CU_Test (ddsc_cdrstream, mutable_key_only_omits_must_understand)
{
  const CdrStreamMutable_newer sample = { .choice = { ._d = 'b', ._u.declared_fields = { .first = 3, .second = 9 } } };
  const struct dds_cdrstream_allocator *alloc = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamMutable_newer_desc), DDS_RETCODE_OK);
  for (enum dds_cdr_enc_version version = XCDR1; version <= XCDR2; version++)
  {
    dds_ostream_t os;
    dds_ostream_init (&os, alloc, 0, version);
    CU_ASSERT_FATAL (dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, alloc, (const char *) &sample, &desc));
    uint32_t actual_size;
    CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, os.m_index, false, version, &desc, true, &actual_size), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ_FATAL (dds_stream_normalize_with_flags (os.m_buffer, os.m_index, false, version, &desc, true,
      DDS_STREAM_NORMALIZE_FLAG_REFUSE_MISSING, &actual_size), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (actual_size, os.m_index);
    CdrStreamMutable_newer result = { 0 };
    dds_istream_t is;
    dds_istream_init_well_formed (&is, actual_size, os.m_buffer, version);
    dds_stream_read_key (&is, (char *) &result, alloc, &desc);
    CU_ASSERT_EQ (result.choice._d, sample.choice._d);
    CU_ASSERT_EQ (result.choice._u.declared_fields.first, sample.choice._u.declared_fields.first);
    CU_ASSERT_EQ (result.choice._u.declared_fields.second, 0);
    dds_ostream_fini (&os, alloc);
  }
  dds_cdrstream_desc_fini (&desc, alloc);
}

CU_Test (ddsc_cdrstream, check_mutable_prevent_type_widening_normalize)
{
  const struct {
    const char *name;
    const dds_topic_descriptor_t *topic_desc;
    enum dds_cdr_enc_version xcdr_version;
    enum dds_stream_normalize_result normal_result;
    enum dds_stream_normalize_result strict_result;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    { "xcdr1-empty", &CdrStreamMutable_t1_desc, XCDR1, DDS_STREAM_NORMALIZE_SUCCESS, DDS_STREAM_NORMALIZE_ERROR, CDR(PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },
    { "xcdr1-f1-only", &CdrStreamMutable_t1_desc, XCDR1, DDS_STREAM_NORMALIZE_SUCCESS, DDS_STREAM_NORMALIZE_ERROR, CDR(PHDR(1, 4), 32, 7, PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },
    { "xcdr1-complete", &CdrStreamMutable_t1_desc, XCDR1, DDS_STREAM_NORMALIZE_SUCCESS, DDS_STREAM_NORMALIZE_SUCCESS, CDR(PHDR(1, 4), 32, 7, PHDR(2, 4), 32, 0, PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },
    { "xcdr1-optional-tail-missing", &CdrStreamMutable_optional_mu_tail_desc, XCDR1, DDS_STREAM_NORMALIZE_SUCCESS, DDS_STREAM_NORMALIZE_SUCCESS, CDR(PHDR(1, 4), 32, 7, PHDR(DDS_XCDR1_PL_SHORT_PID_LIST_END, 0)) },

    { "xcdr2-empty", &CdrStreamMutable_t1_desc, XCDR2, DDS_STREAM_NORMALIZE_SUCCESS, DDS_STREAM_NORMALIZE_ERROR, CDR(32, 0) },
    { "xcdr2-f1-only", &CdrStreamMutable_t1_desc, XCDR2, DDS_STREAM_NORMALIZE_SUCCESS, DDS_STREAM_NORMALIZE_ERROR, CDR(DHDR(32, 0x20000001, 32, 7)) },
    { "xcdr2-complete", &CdrStreamMutable_t1_desc, XCDR2, DDS_STREAM_NORMALIZE_SUCCESS, DDS_STREAM_NORMALIZE_SUCCESS, CDR(DHDR(32, 0x20000001, 32, 7, 32, 0x60000002, 32, 0)) },
    { "xcdr2-optional-tail-missing", &CdrStreamMutable_optional_mu_tail_desc, XCDR2, DDS_STREAM_NORMALIZE_SUCCESS, DDS_STREAM_NORMALIZE_SUCCESS, CDR(DHDR(32, 0x20000001, 32, 7)) }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("running test %s\n", tests[i].name);
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, tests[i].topic_desc), DDS_RETCODE_OK);

    uint32_t actual_size = 0;
    void *cdr = ddsrt_memdup (tests[i].cdr, tests[i].cdrsize);
    enum dds_stream_normalize_result norm_res = dds_stream_normalize (cdr, tests[i].cdrsize, false, tests[i].xcdr_version, &desc, false, &actual_size);
    CU_ASSERT_EQ_FATAL (norm_res, tests[i].normal_result);
    ddsrt_free (cdr);

    actual_size = 0;
    cdr = ddsrt_memdup (tests[i].cdr, tests[i].cdrsize);
    norm_res = dds_stream_normalize_with_flags (cdr, tests[i].cdrsize, false, tests[i].xcdr_version, &desc, false, DDS_STREAM_NORMALIZE_FLAG_REFUSE_MISSING, &actual_size);
    CU_ASSERT_EQ_FATAL (norm_res, tests[i].strict_result);
    ddsrt_free (cdr);

    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}

/* Construct parameter lists independently of the writer so they can contain
   repeated and reordered members, including members inherited through two bases. */
struct mutable_test_cdr {
  uint32_t data[256];
  uint32_t size;
  bool swap;
};

static void mutable_test_append (struct mutable_test_cdr *cdr, const void *data, uint32_t size)
{
  CU_ASSERT_FATAL (cdr->size + size <= sizeof (cdr->data));
  memcpy ((char *) cdr->data + cdr->size, data, size);
  cdr->size += size;
}

static void mutable_test_u32 (struct mutable_test_cdr *cdr, uint32_t value)
{
  if (cdr->swap)
    value = ddsrt_bswap4u (value);
  mutable_test_append (cdr, &value, sizeof (value));
}

static void mutable_test_u16 (struct mutable_test_cdr *cdr, uint16_t value)
{
  if (cdr->swap)
    value = ddsrt_bswap2u (value);
  mutable_test_append (cdr, &value, sizeof (value));
}

static void mutable_test_delimiter (struct mutable_test_cdr *cdr, uint32_t offset)
{
  uint32_t size = cdr->size - offset - 4;
  cdr->data[offset / 4] = cdr->swap ? ddsrt_bswap4u (size) : size;
}

static void mutable_test_parameter (struct mutable_test_cdr *cdr, enum dds_cdr_enc_version version, uint32_t id)
{
  struct mutable_test_cdr value = { .swap = cdr->swap };
  switch (id)
  {
    case 1: case 8:
      mutable_test_u32 (&value, 4);
      mutable_test_append (&value, "abc", 4);
      break;
    case 2: case 99:
      mutable_test_u32 (&value, 42);
      break;
    case 3:
      for (uint16_t n = 1; n <= 4; n++)
        mutable_test_u16 (&value, n);
      break;
    case 5:
      mutable_test_u32 (&value, 4);
      mutable_test_u16 (&value, 'a');
      mutable_test_u16 (&value, 'b');
      break;
    case 6:
      if (version == XCDR2)
        mutable_test_u32 (&value, 20); // sequence of strings DHEADER
      mutable_test_u32 (&value, 2);
      mutable_test_u32 (&value, 4);
      mutable_test_append (&value, "abc", 4);
      mutable_test_u32 (&value, 4);
      mutable_test_append (&value, "def", 4);
      break;
    default:
      abort ();
  }
  if (version == XCDR1)
  {
    // Use extended headers, as in the OSS-Fuzz reproducer.
    mutable_test_u16 (cdr, DDS_XCDR1_PL_SHORT_PID_EXTENDED);
    mutable_test_u16 (cdr, 8);
    mutable_test_u32 (cdr, id);
    mutable_test_u32 (cdr, value.size);
  }
  else
  {
    mutable_test_u32 (cdr, 0x40000000u | id); // NEXTINT
    mutable_test_u32 (cdr, value.size);
  }
  mutable_test_append (cdr, value.data, value.size);
}

static void mutable_test_input (struct mutable_test_cdr *cdr, enum dds_cdr_enc_version version, bool optional, bool key, uint32_t duplicate)
{
  struct mutable_test_cdr array = { .swap = cdr->swap };
  if (version == XCDR2)
    mutable_test_u32 (&array, 0); // array DHEADER
  for (uint32_t i = 0; i < 2; i++)
  {
    const uint32_t start = array.size;
    if (version == XCDR2)
      mutable_test_u32 (&array, 0); // mutable object DHEADER
    const uint32_t ids[] = { 8, 3, 6, 2, 99, 1, 5 };
    for (uint32_t n = 0; n < sizeof (ids) / sizeof (ids[0]); n++)
      if (!key || (ids[n] != 3 && ids[n] != 8))
        mutable_test_parameter (&array, version, ids[n]);
    // Only repeat within the first object. The same IDs in the second object
    // must remain valid, even when duplicate detection is enabled.
    if (i == 0 && duplicate)
      mutable_test_parameter (&array, version, duplicate);
    if (version == XCDR1)
    {
      mutable_test_u16 (&array, DDS_XCDR1_PL_SHORT_PID_LIST_END);
      mutable_test_u16 (&array, 0);
    }
    else
      mutable_test_delimiter (&array, start);
  }
  if (version == XCDR2)
    mutable_test_delimiter (&array, 0);
  if (optional)
  {
    if (version == XCDR1)
    {
      mutable_test_u16 (cdr, 0);
      mutable_test_u16 (cdr, (uint16_t) array.size);
    }
    else
    {
      const uint8_t present[4] = { 1, 0, 0, 0 }; // presence flag and alignment
      mutable_test_append (cdr, present, sizeof (present));
    }
  }
  mutable_test_append (cdr, array.data, array.size);
  if (!key)
    mutable_test_u32 (cdr, 0); // empty sequence key
}

static size_t mutable_test_allocations;

static void *mutable_test_malloc (size_t size)
{
  mutable_test_allocations++;
  return ddsrt_malloc (size);
}

static void *mutable_test_realloc (void *ptr, size_t size)
{
  CU_ASSERT_FATAL (size > 0);
  if (ptr == NULL)
    mutable_test_allocations++;
  return ddsrt_realloc (ptr, size);
}

static void mutable_test_free (void *ptr)
{
  if (ptr != NULL)
  {
    CU_ASSERT_FATAL (mutable_test_allocations > 0);
    mutable_test_allocations--;
  }
  ddsrt_free (ptr);
}

static const struct dds_cdrstream_allocator mutable_test_allocator = {
  .malloc = mutable_test_malloc, .realloc = mutable_test_realloc, .free = mutable_test_free
};

static void check_mutable_allocations (enum dds_cdr_enc_version version, bool swap, bool optional, bool key, uint32_t duplicate)
{
  tprintf ("XCDR%u swap=%d optional=%d key=%d duplicate=%u\n", version, swap, optional, key, duplicate);
  const dds_topic_descriptor_t *topic = key ? &CdrStreamMutable_allocation_key_sample_desc :
    optional ? &CdrStreamMutable_allocation_optional_sample_desc : &CdrStreamMutable_allocation_sample_desc;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, topic), DDS_RETCODE_OK);
  struct mutable_test_cdr cdr = { .swap = swap };
  mutable_test_input (&cdr, version, optional, key, duplicate);
  uint32_t actual_size = 0;
  const enum dds_stream_normalize_result expected = duplicate != 0 && duplicate != 99 ? DDS_STREAM_NORMALIZE_ERROR : DDS_STREAM_NORMALIZE_SUCCESS;
  const enum dds_stream_normalize_result result = dds_stream_normalize (cdr.data, cdr.size, swap, version, &desc, key, &actual_size);
  CU_ASSERT_EQ_FATAL (result, expected);
  if (result != DDS_STREAM_NORMALIZE_SUCCESS)
  {
    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
    return;
  }
  CU_ASSERT_EQ_FATAL (actual_size, cdr.size);

  // Re-read into populated storage as well as into freshly allocated storage.
  void *sample = ddsrt_calloc (1, desc.size);
  for (uint32_t pass = 0; pass < 2; pass++)
  {
    dds_istream_t is;
    dds_istream_init_well_formed (&is, actual_size, cdr.data, version);
    if (key)
      dds_stream_read_key (&is, sample, &mutable_test_allocator, &desc);
    else
      dds_stream_read_sample (&is, sample, &mutable_test_allocator, &desc);
    CU_ASSERT_EQ_FATAL (is.m_index, actual_size);
    for (uint32_t i = 0; i < 2; i++)
    {
      const CdrStreamMutable_allocation_base *base;
      if (key)
        base = &(*((CdrStreamMutable_allocation_key_sample *) sample)->values)[i];
      else
      {
        CdrStreamMutable_allocation_derived *derived = optional ?
          &(*((CdrStreamMutable_allocation_optional_sample *) sample)->values)[i] :
          &(*((CdrStreamMutable_allocation_sample *) sample)->values)[i];
        base = &derived->parent.parent;
        CU_ASSERT_EQ_FATAL (derived->parent.defaulted, 0);
        CU_ASSERT_FATAL (derived->absent == NULL);
        CU_ASSERT_STREQ_FATAL (derived->derived_text, "abc");
        CU_ASSERT_FATAL (derived->parent.optional_values != NULL);
        for (uint32_t j = 0; j < 4; j++)
          CU_ASSERT_EQ_FATAL ((*derived->parent.optional_values)[j / 2][j % 2], (int16_t) (j + 1));
        if (pass == 0)
        {
          // The next read must restore the default and free the absent optional.
          derived->parent.defaulted = 99;
          derived->absent = mutable_test_malloc (sizeof (*derived->absent));
          *derived->absent = 99;
        }
      }
      CU_ASSERT_STREQ_FATAL (base->text, "abc");
      CU_ASSERT_FATAL (base->number != NULL);
      CU_ASSERT_EQ_FATAL (*base->number, 42);
      CU_ASSERT_EQ_FATAL (wcscmp (base->wide, L"ab"), 0);
      CU_ASSERT_EQ_FATAL (base->strings._length, 2);
      CU_ASSERT_STREQ_FATAL (base->strings._buffer[0], "abc");
      CU_ASSERT_STREQ_FATAL (base->strings._buffer[1], "def");
    }
  }

  // Compare each extraction path with serialization of the checked sample.
  dds_ostream_t expected_key;
  dds_ostream_init (&expected_key, &dds_cdrstream_default_allocator, 0, version);
  CU_ASSERT_FATAL (dds_stream_write_key (&expected_key, DDS_CDR_KEY_SERIALIZATION_SAMPLE, &dds_cdrstream_default_allocator, sample, &desc));
  dds_ostreamBE_t expected_be;
  dds_ostreamBE_init (&expected_be, &dds_cdrstream_default_allocator, 0, version);
  CU_ASSERT_FATAL (dds_stream_write_keyBE (&expected_be, DDS_CDR_KEY_SERIALIZATION_SAMPLE, &dds_cdrstream_default_allocator, sample, &desc));
  dds_stream_free_sample (sample, &mutable_test_allocator, desc.ops.ops);
  ddsrt_free (sample);
  CU_ASSERT_EQ_FATAL (mutable_test_allocations, 0);

  for (uint32_t be = 0; be < 2; be++)
  {
    dds_istream_t is;
    dds_istream_init_well_formed (&is, actual_size, cdr.data, version);
    dds_ostreamBE_t os;
    dds_ostreamBE_init (&os, &mutable_test_allocator, 0, version);
    if (key && be)
      dds_stream_extract_keyBE_from_key (&is, &os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, &mutable_test_allocator, &desc);
    else if (key)
      dds_stream_extract_key_from_key (&is, &os.x, DDS_CDR_KEY_SERIALIZATION_SAMPLE, &mutable_test_allocator, &desc);
    else if (be)
      CU_ASSERT_FATAL (dds_stream_extract_keyBE_from_data (&is, &os, &mutable_test_allocator, &desc));
    else
      CU_ASSERT_FATAL (dds_stream_extract_key_from_data (&is, &os.x, &mutable_test_allocator, &desc));
    CU_ASSERT_EQ_FATAL (is.m_index, actual_size);
    const dds_ostream_t *ref = be ? &expected_be.x : &expected_key;
    CU_ASSERT_MEMEQ_FATAL (os.x.m_buffer, os.x.m_index, ref->m_buffer, ref->m_index);
    dds_ostreamBE_fini (&os, &mutable_test_allocator);
    CU_ASSERT_EQ_FATAL (mutable_test_allocations, 0);
  }
  dds_ostreamBE_fini (&expected_be, &dds_cdrstream_default_allocator);
  dds_ostream_fini (&expected_key, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, mutable_member_allocations)
{
  const uint32_t duplicates[] = { 0, 1, 2, 3, 5, 6, 8, 99 };
  const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
  for (uint32_t v = 0; v < 2; v++)
    for (uint32_t swap = 0; swap < 2; swap++)
      for (uint32_t kind = 0; kind < 3; kind++)
        for (uint32_t d = 0; d < sizeof (duplicates) / sizeof (duplicates[0]); d++)
          if (kind != 2 || (duplicates[d] != 3 && duplicates[d] != 8))
            check_mutable_allocations (versions[v], swap != 0, kind == 1, kind == 2, duplicates[d]);
}

CU_Test (ddsc_cdrstream, check_mutable_member_limit_descriptor_init)
{
  // Check the last bitmap bit and rejection one past it, also when the count
  // is split across a base and a derived type or reached in a nested type.
  for (uint32_t nmembers = 512; nmembers <= 513; nmembers++)
    for (uint32_t inherited = 0; inherited < 2; inherited++)
      for (uint32_t nested = 0; nested < 2; nested++)
      {
        const uint32_t nbase = inherited ? 256 : 0;
        const uint32_t nderived = nmembers - nbase;
        const uint32_t root = nested ? 5 : 0;
        const uint32_t base = root + 2 + 2 * (nderived + inherited);
        const uint32_t members = base + (inherited ? 2 + 2 * nbase : 0);
        const uint32_t nops = members + 3 * nmembers;
        uint32_t *ops = ddsrt_calloc (nops, sizeof (*ops));
        if (nested)
        {
          ops[0] = DDS_OP_ADR | DDS_OP_FLAG_EXT | DDS_OP_TYPE_EXT;
          ops[2] = (4u << 16) | root;
          ops[3] = nmembers * sizeof (uint32_t);
          ops[4] = DDS_OP_RTS;
        }
        ops[root] = DDS_OP_PLC;
        if (inherited)
        {
          ops[root + 1] = DDS_OP_PLM | (DDS_OP_FLAG_BASE << 16) | (base - root - 1);
          ops[base] = DDS_OP_PLC;
          ops[base + 1 + 2 * nbase] = DDS_OP_RTS;
        }
        ops[root + 1 + 2 * (nderived + inherited)] = DDS_OP_RTS;
        for (uint32_t n = 0; n < nmembers; n++)
        {
          const uint32_t plm = n < nbase ? base + 1 + 2 * n : root + 1 + 2 * (inherited + n - nbase);
          const uint32_t adr = members + 3 * n;
          ops[plm] = DDS_OP_PLM | (adr - plm);
          ops[plm + 1] = 0x10000u + n;
          ops[adr] = DDS_OP_ADR | DDS_OP_TYPE_4BY;
          ops[adr + 1] = n * sizeof (uint32_t);
          ops[adr + 2] = DDS_OP_RTS;
        }
        struct dds_cdrstream_desc desc;
        const dds_return_t ret = dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator,
          nested ? sizeof (void *) : nmembers * sizeof (uint32_t), nested ? dds_alignof (void *) : dds_alignof (uint32_t), 0, ops, nops, NULL, 0);
        CU_ASSERT_EQ_FATAL (ret, nmembers == 512 ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
        if (ret == DDS_RETCODE_OK)
        {
          const uint32_t slots[] = { 31, 32, 255, 256, 511 };
          const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
          for (uint32_t v = 0; v < 2; v++)
            for (uint32_t s = 0; s < sizeof (slots) / sizeof (slots[0]); s++)
              for (uint32_t repeat = 0; repeat < 2; repeat++)
              {
                struct mutable_test_cdr cdr = { 0 };
                if (versions[v] == XCDR2)
                  mutable_test_u32 (&cdr, 0);
                for (uint32_t i = 0; i <= repeat; i++)
                {
                  if (versions[v] == XCDR1)
                  {
                    mutable_test_u16 (&cdr, DDS_XCDR1_PL_SHORT_PID_EXTENDED);
                    mutable_test_u16 (&cdr, 8);
                    mutable_test_u32 (&cdr, 0x10000u + slots[s]);
                    mutable_test_u32 (&cdr, 4);
                  }
                  else
                    mutable_test_u32 (&cdr, 0x20010000u + slots[s]);
                  mutable_test_u32 (&cdr, 42);
                }
                if (versions[v] == XCDR1)
                {
                  mutable_test_u16 (&cdr, DDS_XCDR1_PL_SHORT_PID_LIST_END);
                  mutable_test_u16 (&cdr, 0);
                }
                else
                  mutable_test_delimiter (&cdr, 0);
                uint32_t actual_size;
                const enum dds_stream_normalize_result expected = repeat ? DDS_STREAM_NORMALIZE_ERROR : DDS_STREAM_NORMALIZE_SUCCESS;
                CU_ASSERT_EQ_FATAL (dds_stream_normalize (cdr.data, cdr.size, false, versions[v], &desc, false, &actual_size), expected);
              }
          dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
        }
        ddsrt_free (ops);
      }
}


CU_Test (ddsc_cdrstream, mutable_empty_base_last)
{
  // The list of an empty mutable base consists of just an RTS. When it comes
  // last, that RTS is also the last instruction of the type.
  static const uint32_t one_level_ops[] = {
    DDS_OP_PLC,
    DDS_OP_PLM | (DDS_OP_FLAG_BASE << 16) | 8, 0u,
    DDS_OP_PLM | 3, 0u,
    DDS_OP_RTS,
    DDS_OP_ADR | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN, 0u,
    DDS_OP_RTS,
    DDS_OP_PLC,
    DDS_OP_RTS
  };
  static const uint32_t two_level_ops[] = {
    DDS_OP_PLC,
    DDS_OP_PLM | (DDS_OP_FLAG_BASE << 16) | 8, 0u,
    DDS_OP_PLM | 3, 0u,
    DDS_OP_RTS,
    DDS_OP_ADR | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN, 0u,
    DDS_OP_RTS,
    DDS_OP_PLC,
    DDS_OP_PLM | (DDS_OP_FLAG_BASE << 16) | 3, 0u,
    DDS_OP_RTS,
    DDS_OP_PLC,
    DDS_OP_RTS
  };
  const struct {
    const uint32_t *ops;
    uint32_t nops;
  } tests[] = {
    { one_level_ops, sizeof (one_level_ops) / sizeof (one_level_ops[0]) },
    { two_level_ops, sizeof (two_level_ops) / sizeof (two_level_ops[0]) }
  };
  const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  for (uint32_t t = 0; t < sizeof (tests) / sizeof (tests[0]); t++)
  {
    tprintf ("running test %"PRIu32"\n", t);
    CU_ASSERT_EQ (dds_stream_countops (tests[t].ops, 0, NULL), tests[t].nops);
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_init_with_nops (&desc, a, sizeof (int32_t), dds_alignof (int32_t), 0, tests[t].ops, tests[t].nops, NULL, 0), DDS_RETCODE_OK);
    for (uint32_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
    {
      const int32_t in = 42;
      int32_t out = 0;
      dds_ostream_t os;
      dds_ostream_init (&os, a, 0, versions[v]);
      CU_ASSERT_FATAL (dds_stream_write_sample (&os, a, &in, &desc));
      uint32_t size;
      CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, os.m_index, false, versions[v], &desc, false, &size), DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ (size, os.m_index);
      dds_istream_t is;
      dds_istream_init_well_formed (&is, size, os.m_buffer, versions[v]);
      dds_stream_read_sample (&is, &out, a, &desc);
      CU_ASSERT_EQ (out, in);
      dds_ostream_fini (&os, a);
    }
    dds_cdrstream_desc_fini (&desc, a);
  }
}

CU_Test (ddsc_cdrstream, desc_rejects_malformed_metadata)
{
#define OPS(...) (const uint32_t[]) { DDS_OP_ADR | DDS_OP_TYPE_ENU, 0u, 3u, DDS_OP_RTS, __VA_ARGS__ }, \
    4 + sizeof ((const uint32_t[]) { __VA_ARGS__ }) / sizeof (uint32_t)
  const struct {
    const char *descr;
    const uint32_t *ops;
    size_t nops;
    dds_return_t ret;
  } tests[] = {
    { "well-formed", OPS (
        DDS_OP_MID | 0u, 7u, DDS_OP_RTS,
        DDS_OP_EVS | 0u, 1u, 2u, 1u, 3u, DDS_OP_EVS | 1u, 0u, 0u, DDS_OP_RTS,
        DDS_OP_EVM | 0u, 0u, DDS_OP_RTS), DDS_RETCODE_OK },
    { "not metadata", OPS (DDS_OP_ADR | DDS_OP_TYPE_4BY, 0u), DDS_RETCODE_BAD_PARAMETER },
    { "not metadata, truncated", OPS (DDS_OP_ADR | DDS_OP_TYPE_4BY), DDS_RETCODE_BAD_PARAMETER },
    { "stray RTS", OPS (DDS_OP_RTS), DDS_RETCODE_BAD_PARAMETER },
    { "junk after metadata", OPS (DDS_OP_MID | 0u, 7u, DDS_OP_RTS, DDS_OP_PLC), DDS_RETCODE_BAD_PARAMETER },
    { "MID without RTS", OPS (DDS_OP_MID | 0u, 7u), DDS_RETCODE_BAD_PARAMETER },
    { "MID truncated", OPS (DDS_OP_MID | 0u), DDS_RETCODE_BAD_PARAMETER },
    { "other op among MIDs", OPS (DDS_OP_MID | 0u, 7u, DDS_OP_EVM | 0u, 0u, DDS_OP_RTS), DDS_RETCODE_BAD_PARAMETER },
    { "EVS without RTS", OPS (DDS_OP_EVS | 0u, 0u, 2u, 0u, 3u), DDS_RETCODE_BAD_PARAMETER },
    { "EVS truncated", OPS (DDS_OP_EVS | 0u, 0u), DDS_RETCODE_BAD_PARAMETER },
    { "EVS values truncated", OPS (DDS_OP_EVS | 0u, 0u, 2u, 0u), DDS_RETCODE_BAD_PARAMETER },
    { "EVS huge number of values", OPS (DDS_OP_EVS | 0u, 0u, UINT32_MAX, 0u, DDS_OP_RTS), DDS_RETCODE_BAD_PARAMETER },
    { "EVS values unsorted", OPS (DDS_OP_EVS | 0u, 0u, 2u, 3u, 0u, DDS_OP_RTS), DDS_RETCODE_BAD_PARAMETER },
    { "EVS duplicate value", OPS (DDS_OP_EVS | 0u, 0u, 2u, 3u, 3u, DDS_OP_RTS), DDS_RETCODE_BAD_PARAMETER },
    { "other op among EVSs", OPS (DDS_OP_EVS | 0u, 0u, 1u, 0u, DDS_OP_MID | 0u, 7u, DDS_OP_RTS), DDS_RETCODE_BAD_PARAMETER },
    { "EVM without EVS", OPS (DDS_OP_EVM | 0u, 0u, DDS_OP_RTS), DDS_RETCODE_BAD_PARAMETER },
    { "EVM with unknown set", OPS (DDS_OP_EVS | 0u, 0u, 1u, 0u, DDS_OP_RTS, DDS_OP_EVM | 0u, 1u, DDS_OP_RTS), DDS_RETCODE_BAD_PARAMETER },
    { "EVM without RTS", OPS (DDS_OP_EVS | 0u, 0u, 1u, 0u, DDS_OP_RTS, DDS_OP_EVM | 0u, 0u), DDS_RETCODE_BAD_PARAMETER },
    { "EVM truncated", OPS (DDS_OP_EVS | 0u, 0u, 1u, 0u, DDS_OP_RTS, DDS_OP_EVM | 0u), DDS_RETCODE_BAD_PARAMETER },
    { "other op among EVMs", OPS (DDS_OP_EVS | 0u, 0u, 1u, 0u, DDS_OP_RTS, DDS_OP_EVM | 0u, 0u, DDS_OP_MID | 0u, 7u, DDS_OP_RTS), DDS_RETCODE_BAD_PARAMETER }
  };
#undef OPS
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("running test %s\n", tests[i].descr);
    struct dds_cdrstream_desc desc;
    const dds_return_t ret = dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, sizeof (int32_t), dds_alignof (int32_t), 0, tests[i].ops, (uint32_t) tests[i].nops, NULL, 0);
    CU_ASSERT_EQ (ret, tests[i].ret);
    if (ret == DDS_RETCODE_OK)
      dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}

CU_Test (ddsc_cdrstream, desc_rejects_union_discriminator_types)
{
  /* union switch (T) { case 1: long v; } for discriminator types T that
     XTypes allows, and for some that it does not */
#define OPS(disc) { \
    DDS_OP_ADR | DDS_OP_TYPE_UNI | (disc), 0u, 1u, (8u << 16u) + 4u, \
    DDS_OP_JEQ4 | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN, 1u, 4u, 0u, \
    DDS_OP_RTS }
  const struct {
    const char *descr;
    uint32_t ops[9];
    dds_return_t ret;
  } tests[] = {
    { "long", OPS (DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN), DDS_RETCODE_OK },
    { "octet", OPS (DDS_OP_SUBTYPE_1BY), DDS_RETCODE_OK },
    { "boolean", OPS (DDS_OP_SUBTYPE_BLN), DDS_RETCODE_OK },
    { "wchar", OPS (DDS_OP_SUBTYPE_WCHAR), DDS_RETCODE_OK },
    { "float128", OPS (DDS_OP_SUBTYPE_16BY), DDS_RETCODE_BAD_PARAMETER },
    { "string", OPS (DDS_OP_SUBTYPE_STR), DDS_RETCODE_BAD_PARAMETER }
  };
#undef OPS
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("running test %s\n", tests[i].descr);
    struct dds_cdrstream_desc desc;
    const dds_return_t ret = dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, 2 * sizeof (int32_t), dds_alignof (int32_t), 0, tests[i].ops, 9, NULL, 0);
    CU_ASSERT_EQ (ret, tests[i].ret);
    if (ret == DDS_RETCODE_OK)
      dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}

enum shared_nested_member {
  SNM_DIRECT, /* xk */
  SNM_ARRAY, /* xk[1] */
  SNM_BSEQ /* sequence<xk,1> */
};

/* Ops for a struct with an int32 and a key member of type xN, in which xk is
   { @key x(k-1) a, b; } for 0 < k <= N, and, with PAD, an octet, while x0 is
   empty or, with PAD, { octet pad; }. The key has no key fields, so that its
   size stays zero, but following its members visits 2^N structs. With ARRAY,
   the key member is an array of one xN, and MEMBER says whether a and b are
   an x(k-1), an array of one or a sequence of at most one. */
static uint32_t *make_keyed_shared_nested_structs (uint32_t n, bool pad, bool array, enum shared_nested_member member, uint32_t *nops, uint32_t *size)
{
  const uint32_t msize = member == SNM_DIRECT ? 3 : 5; /* instructions for a or b */
  const uint32_t top = array ? 8 : 6, level = 2 * msize + (pad ? 3 : 1), last = pad ? 3 : 1;
  *nops = top + n * level + last;
  uint32_t *ops = ddsrt_malloc (*nops * sizeof (*ops)), *op = ops;
  /* size of xk, for k = 0 .. n */
  uint32_t *xsize = ddsrt_malloc ((n + 1) * sizeof (*xsize));
  xsize[0] = pad ? 1 : 0;
  for (uint32_t k = 1; k <= n; k++)
  {
    if (member == SNM_BSEQ)
      xsize[k] = 2 * (uint32_t) sizeof (dds_sequence_t) + (pad ? (uint32_t) dds_alignof (dds_sequence_t) : 0);
    else
      xsize[k] = pad ? 2 * xsize[k - 1] + 1 : 0;
  }
  *size = 4 + xsize[n];
  *op++ = DDS_OP_ADR | DDS_OP_TYPE_4BY;
  *op++ = 0;
  if (array)
  {
    *op++ = DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_STU;
    *op++ = 4;
    *op++ = 1;
    *op++ = (5u << 16) | 6u;
    *op++ = xsize[n];
  }
  else
  {
    *op++ = DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_EXT;
    *op++ = 4;
    *op++ = (3u << 16) | 4u;
  }
  *op++ = DDS_OP_RTS;
  for (uint32_t k = n; k > 0; k--)
  {
    const uint32_t sub = member == SNM_BSEQ ? (uint32_t) sizeof (dds_sequence_t) : xsize[k - 1]; /* size of a */
    for (uint32_t m = 0; m < 2; m++)
    {
      const uint32_t jsr = level - m * msize;
      switch (member)
      {
        case SNM_DIRECT:
          *op++ = DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_EXT;
          *op++ = m * sub;
          *op++ = (3u << 16) | jsr;
          break;
        case SNM_ARRAY:
          *op++ = DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_STU;
          *op++ = m * sub;
          *op++ = 1;
          *op++ = (5u << 16) | jsr;
          *op++ = xsize[k - 1];
          break;
        case SNM_BSEQ:
          *op++ = DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_BSQ | DDS_OP_SUBTYPE_STU;
          *op++ = m * sub;
          *op++ = 1;
          *op++ = xsize[k - 1];
          *op++ = (5u << 16) | jsr;
          break;
      }
    }
    if (pad)
    {
      *op++ = DDS_OP_ADR | DDS_OP_TYPE_1BY;
      *op++ = 2 * sub;
    }
    *op++ = DDS_OP_RTS;
  }
  if (pad)
  {
    *op++ = DDS_OP_ADR | DDS_OP_TYPE_1BY;
    *op++ = 0;
  }
  *op++ = DDS_OP_RTS;
  assert (op == ops + *nops);
  ddsrt_free (xsize);
  return ops;
}

/* Computing the size of the key, as initializing a descriptor does, would
   take 2^28 steps if a nested struct, or the elements of a key collection,
   were looked at once for every member they end up in */
CU_Test (ddsc_cdrstream, key_size_shared_nested_structs)
{
  static const char *member_names[] = { "direct", "array", "sequence" };
  for (int member = SNM_DIRECT; member <= SNM_BSEQ; member++)
  {
    for (int pad = 0; pad <= 1; pad++)
    {
      for (int array = 0; array <= 1; array++)
      {
        tprintf ("running test %s pad %d array %d\n", member_names[member], pad, array);
        uint32_t nops, size;
        uint32_t *ops = make_keyed_shared_nested_structs (28, pad, array, (enum shared_nested_member) member, &nops, &size);
        struct dds_cdrstream_desc desc;
        CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, size, 4, 0, ops, nops, NULL, 0), DDS_RETCODE_OK);
        /* XCDR2 has a DHEADER for each array of structs at all 28 levels,
           and both have the lengths of the sequences, while the one DHEADER
           of the top-level array fits */
        CU_ASSERT_EQ ((desc.flagset & DDS_TOPIC_FIXED_KEY) != 0, member != SNM_BSEQ);
        CU_ASSERT_EQ ((desc.flagset & DDS_TOPIC_FIXED_KEY_XCDR2) != 0, member == SNM_DIRECT);
        dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
        ddsrt_free (ops);
      }
    }
  }
}

struct key_size_empty_cycle_E { dds_sequence_t s; };
struct key_size_empty_cycle_X { struct key_size_empty_cycle_E e[1]; };
struct key_size_empty_cycle_U { int32_t _d; union { struct key_size_empty_cycle_X w, x; } _u; };

/* A key sequence with bound 0 has no elements, so that it adds only its
   length to the key even if its element type holds it. The key size must
   not depend on whether that element type was met before: here the union
   arms W and X are both an array of one E, which holds a sequence of X with
   bound 0, and the key is the same with the arms in either order. */
CU_Test (ddsc_cdrstream, key_size_empty_collection_cycle)
{
  const uint32_t esz = (uint32_t) sizeof (struct key_size_empty_cycle_E);
  const uint32_t xsz = (uint32_t) sizeof (struct key_size_empty_cycle_X);
  const uint32_t usz = (uint32_t) sizeof (struct key_size_empty_cycle_U);
  const uint32_t uoff = (uint32_t) offsetof (struct key_size_empty_cycle_U, _u);
  for (int x_first = 0; x_first <= 1; x_first++)
  {
    tprintf ("running test x_first %d\n", x_first);
    /* first arm at 17, second arm at 29, E at 23 */
    const uint32_t a1_to_e = 6, a2_to_e = 65530, e_to_x = x_first ? 65530 : 6;
    const uint32_t ops[] = {
      DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_EXT, 0, (3u << 16) | 4u,
      DDS_OP_RTS,
      /* U */
      DDS_OP_ADR | DDS_OP_FLAG_MU | DDS_OP_TYPE_UNI | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN, 0, 2, (12u << 16) | 4u,
      DDS_OP_JEQ4 | DDS_OP_TYPE_STU | 9, 0, uoff, xsz,
      DDS_OP_JEQ4 | DDS_OP_TYPE_STU | 17, 1, uoff, xsz,
      DDS_OP_RTS,
      /* first arm: W, or X if x_first */
      DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_STU, 0, 1, (5u << 16) | a1_to_e, esz,
      DDS_OP_RTS,
      /* E */
      DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_BSQ | DDS_OP_SUBTYPE_STU, 0, 0, xsz, (5u << 16) | e_to_x,
      DDS_OP_RTS,
      /* second arm: X, or W if x_first */
      DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_STU, 0, 1, (5u << 16) | a2_to_e, esz,
      DDS_OP_RTS,
      /* member IDs, for the key structs in collections */
      DDS_OP_MID | 17, 0, DDS_OP_MID | 23, 0, DDS_OP_MID | 29, 0,
      DDS_OP_RTS
    };
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, usz, 8, 0, ops, (uint32_t) (sizeof (ops) / sizeof (ops[0])), NULL, 0), DDS_RETCODE_OK);
    /* discriminator and sequence length, plus in XCDR2 the DHEADERs of the
       array and the sequence: 8 and 16 bytes */
    const uint32_t fixed = DDS_TOPIC_FIXED_KEY | DDS_TOPIC_FIXED_KEY_XCDR2 | DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH;
    CU_ASSERT_EQ (desc.flagset & fixed, fixed);
    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}

CU_Test (ddsc_cdrstream, check_wstring_normalize)
{
  // all illegal inputs, no need to worry much about unbounded/bounded, arrays or sequences:
  // they all pass through the same functions, so "t2" suffices
  const struct {
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    { CDR(32,2) }, // insufficient data
    { CDR(32,1, 8,0, 8,0,8,0,8,0, 32,0) }, // odd length
    { CDR(32,2, 16,0xc800, PAD2, 32,0) }, // unpaired surrogate
    { CDR(32,2, 16,0xefff, PAD2, 32,0) }, // unpaired
    { CDR(32,4, 16,0xc800, 16,0xc800, 32,0) }, // unpaired
    { CDR(32,4, 16,0xe000, 16,0xe000, 32,0) }, // unpaired
    { CDR(32,4, 16,0xc800, 16,0xe000, 32,0) }, // wrong order
    { CDR(WSTR('a','b'), WSTR('a','b')) } // oversize bounded string
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf("running test %"PRIu32" \n", i);
    struct dds_cdrstream_desc desc;
    dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamWstring_t2_desc);
    assert (desc.ops.ops);
    dds_ostream_t os;
    dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, DDSI_RTPS_CDR_ENC_VERSION_2);
    uint32_t act_size;
    void *cdr = ddsrt_memdup (tests[i].cdr, tests[i].cdrsize);
    const enum dds_stream_normalize_result norm_res = dds_stream_normalize (cdr, tests[i].cdrsize, false, DDSI_RTPS_CDR_ENC_VERSION_2, &desc, false, &act_size);
    const bool nok = norm_res == DDS_STREAM_NORMALIZE_SUCCESS;
    CU_ASSERT_FATAL (!nok);
    ddsrt_free (cdr);
    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}

/* A string must not contain a NUL character before its end, as IDL strings
   have none: reading would end it at the first, and in the key, a key taken
   from the data would keep what follows, so that the instance would differ
   from what the application sees. Only where trimming or defaulting a
   string beyond its bound puts a NUL is one accepted, so that normalizing
   normalized data changes nothing. A struct of strings is the same in XCDR1
   and XCDR2. */
CU_Test (ddsc_cdrstream, string_nul_character)
{
#define K(...) STR(__VA_ARGS__)
  const struct {
    bool valid;
    const char *s, *tr, *df;
    const wchar_t *w;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    { true,  "def", "ghi", "jkl", L"mn", CDR(K('a','b','c'), WSTR('x','y'), STR('d','e','f'), STR('g','h','i'), STR('j','k','l'), WSTR('m','n')) },
    // in the key
    { false, NULL, NULL, NULL, NULL,     CDR(K('a',0,'c'), WSTR('x','y'), STR('d','e','f'), STR('g','h','i'), STR('j','k','l'), WSTR('m','n')) },
    { false, NULL, NULL, NULL, NULL,     CDR(K(0,'b','c'), WSTR('x','y'), STR('d','e','f'), STR('g','h','i'), STR('j','k','l'), WSTR('m','n')) },
    { false, NULL, NULL, NULL, NULL,     CDR(K('a','b','c'), WSTR('x',0), STR('d','e','f'), STR('g','h','i'), STR('j','k','l'), WSTR('m','n')) },
    // elsewhere
    { false, NULL, NULL, NULL, NULL,     CDR(K('a','b','c'), WSTR('x','y'), STR('d',0,'f'), STR('g','h','i'), STR('j','k','l'), WSTR('m','n')) },
    { false, NULL, NULL, NULL, NULL,     CDR(K('a','b','c'), WSTR('x','y'), STR('d','e',0), STR('g','h','i'), STR('j','k','l'), WSTR('m','n')) },
    { false, NULL, NULL, NULL, NULL,     CDR(K('a','b','c'), WSTR('x','y'), STR('d','e','f'), STR('g',0,'i'), STR('j','k','l'), WSTR('m','n')) },
    { false, NULL, NULL, NULL, NULL,     CDR(K('a','b','c'), WSTR('x','y'), STR('d','e','f'), STR('g','h','i'), STR(0,'k','l'), WSTR('m','n')) },
    { false, NULL, NULL, NULL, NULL,     CDR(K('a','b','c'), WSTR('x','y'), STR('d','e','f'), STR('g','h','i'), STR('j','k','l'), WSTR('m',0)) },
    { false, NULL, NULL, NULL, NULL,     CDR(K('a','b','c'), WSTR('x','y'), STR('d','e','f'), STR('g','h','i'), STR('j','k','l'), WSTR(0,'n')) },
    // beyond the bound, with TRIM and USE_DEFAULT: only where they put a NUL
    { true,  "def", "ghi", "jkl", L"mn", CDR(K('a','b','c'), WSTR('x','y'), STR('d','e','f'), STR('g','h','i',0,'x','y','z'), STR('j','k','l'), WSTR('m','n')) },
    { false, NULL, NULL, NULL, NULL,     CDR(K('a','b','c'), WSTR('x','y'), STR('d','e','f'), STR('g','h','i',0,'x',0,'z'), STR('j','k','l'), WSTR('m','n')) },
    { false, NULL, NULL, NULL, NULL,     CDR(K('a','b','c'), WSTR('x','y'), STR('d','e','f'), STR('g',0,'i','x','y','z','w'), STR('j','k','l'), WSTR('m','n')) },
    { true,  "def", "ghi", "", L"mn",    CDR(K('a','b','c'), WSTR('x','y'), STR('d','e','f'), STR('g','h','i'), STR(0,'k','l','m','n','o','p'), WSTR('m','n')) },
    { false, NULL, NULL, NULL, NULL,     CDR(K('a','b','c'), WSTR('x','y'), STR('d','e','f'), STR('g','h','i'), STR(0,'k','l','m','n',0,'p'), WSTR('m','n')) },
    { false, NULL, NULL, NULL, NULL,     CDR(K('a','b','c'), WSTR('x','y'), STR('d','e','f'), STR('g','h','i'), STR('j',0,'l','m','n','o','p'), WSTR('m','n')) },
  };
#undef K
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamStringNul_t1_desc), DDS_RETCODE_OK);
  for (int v = 0; v < 2; v++)
  {
    const enum dds_cdr_enc_version xcdrv = v ? XCDR2 : XCDR1;
    for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
    {
      tprintf ("running test %d %zu\n", v, i);
      unsigned char *cdr = ddsrt_memdup (tests[i].cdr, tests[i].cdrsize);
      uint32_t size1, size2;
      const enum dds_stream_normalize_result res = dds_stream_normalize (cdr, tests[i].cdrsize, false, xcdrv, &desc, false, &size1);
      CU_ASSERT_EQ_FATAL (res == DDS_STREAM_NORMALIZE_SUCCESS, tests[i].valid);
      if (tests[i].valid)
      {
        unsigned char * const once = ddsrt_memdup (cdr, size1);
        CU_ASSERT_EQ_FATAL (dds_stream_normalize (cdr, size1, false, xcdrv, &desc, false, &size2), DDS_STREAM_NORMALIZE_SUCCESS);
        CU_ASSERT_EQ (size2, size1);
        CU_ASSERT_EQ (memcmp (cdr, once, size1), 0);
        ddsrt_free (once);

        CdrStreamStringNul_t1 sample;
        memset (&sample, 0, sizeof (sample));
        dds_istream_t is;
        dds_istream_init_well_formed (&is, size1, cdr, xcdrv);
        dds_stream_read_sample (&is, &sample, a, &desc);
        dds_istream_fini (&is);
        CU_ASSERT_STREQ (sample.k, "abc");
        CU_ASSERT_EQ (wcscmp (sample.kw, L"xy"), 0);
        CU_ASSERT_STREQ (sample.s, tests[i].s);
        CU_ASSERT_STREQ (sample.tr, tests[i].tr);
        CU_ASSERT_STREQ (sample.df, tests[i].df);
        CU_ASSERT_EQ (wcscmp (sample.w, tests[i].w), 0);
        dds_stream_free_sample (&sample, a, desc.ops.ops);
      }
      ddsrt_free (cdr);
    }

    // The same for key-only data
    const struct {
      bool valid;
      uint32_t cdrsize;
      const uint8_t *cdr;
    } keys[] = {
      { true, CDR(STR('a','b','c'), WSTR('x','y')) },
      { false, CDR(STR('a',0,'c'), WSTR('x','y')) },
      { false, CDR(STR(0,'b','c'), WSTR('x','y')) },
      { false, CDR(STR('a','b','c'), WSTR(0,'y')) }
    };
    for (size_t i = 0; i < sizeof (keys) / sizeof (keys[0]); i++)
    {
      tprintf ("running key test %d %zu\n", v, i);
      unsigned char *cdr = ddsrt_memdup (keys[i].cdr, keys[i].cdrsize);
      uint32_t size1;
      const enum dds_stream_normalize_result res = dds_stream_normalize (cdr, keys[i].cdrsize, false, xcdrv, &desc, true, &size1);
      CU_ASSERT_EQ (res == DDS_STREAM_NORMALIZE_SUCCESS, keys[i].valid);
      ddsrt_free (cdr);
    }
  }
  dds_cdrstream_desc_fini (&desc, a);
}

/* The same for strings in arrays and sequences, in XCDR2 */
CU_Test (ddsc_cdrstream, string_nul_character_collections)
{
  const struct {
    bool valid;
    const char *a0, *q1;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    { true, "ghi", "pqr", CDR(32,16, STR('a','b','c'), STR('d','e','f'), 32,16, STR('g','h','i'), STR('j','k','l'), 32,20, 32,2, STR('m','n','o'), STR('p','q','r')) },
    { false, NULL, NULL,  CDR(32,16, STR('a','b','c'), STR('d',0,'f'), 32,16, STR('g','h','i'), STR('j','k','l'), 32,20, 32,2, STR('m','n','o'), STR('p','q','r')) },
    { false, NULL, NULL,  CDR(32,16, STR('a','b','c'), STR('d','e','f'), 32,16, STR('g',0,'i'), STR('j','k','l'), 32,20, 32,2, STR('m','n','o'), STR('p','q','r')) },
    { false, NULL, NULL,  CDR(32,16, STR('a','b','c'), STR('d','e','f'), 32,16, STR('g','h','i'), STR('j','k','l'), 32,20, 32,2, STR('m','n','o'), STR('p',0,'r')) },
  };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamStringNul_t2_desc), DDS_RETCODE_OK);
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("running test %zu\n", i);
    unsigned char *cdr = ddsrt_memdup (tests[i].cdr, tests[i].cdrsize);
    uint32_t size1;
    const enum dds_stream_normalize_result res = dds_stream_normalize (cdr, tests[i].cdrsize, false, XCDR2, &desc, false, &size1);
    CU_ASSERT_EQ_FATAL (res == DDS_STREAM_NORMALIZE_SUCCESS, tests[i].valid);
    if (tests[i].valid)
    {
      CdrStreamStringNul_t2 sample;
      memset (&sample, 0, sizeof (sample));
      dds_istream_t is;
      dds_istream_init_well_formed (&is, size1, cdr, XCDR2);
      dds_stream_read_sample (&is, &sample, a, &desc);
      dds_istream_fini (&is);
      CU_ASSERT_STREQ (sample.ka[1], "def");
      CU_ASSERT_STREQ (sample.a[0], tests[i].a0);
      CU_ASSERT_EQ_FATAL (sample.q._length, 2);
      CU_ASSERT_STREQ (sample.q._buffer[1], tests[i].q1);
      dds_stream_free_sample (&sample, a, desc.ops.ops);
    }
    ddsrt_free (cdr);
  }
  dds_cdrstream_desc_fini (&desc, a);
}

/* Normalizes CDR in XCDR1 and XCDR2 with DESC, expecting RES, and if that is
   success, normalizes the result again, which must change nothing, and
   reads it into SAMPLE, a buffer of DESC's sample size, for CHECK */
static void string_nul_normalize_read (const dds_topic_descriptor_t *tdesc, uint32_t cdrsize, const uint8_t *cdr, enum dds_stream_normalize_result exp, void (*check) (const void *sample, size_t i), size_t i)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, tdesc), DDS_RETCODE_OK);
  for (int v = 0; v < 2; v++)
  {
    const enum dds_cdr_enc_version xcdrv = v ? XCDR2 : XCDR1;
    tprintf ("running test %zu xcdr%d\n", i, v ? 2 : 1);
    unsigned char *data = ddsrt_memdup (cdr, cdrsize);
    uint32_t size1, size2;
    CU_ASSERT_EQ_FATAL (dds_stream_normalize (data, cdrsize, false, xcdrv, &desc, false, &size1), exp);
    if (exp == DDS_STREAM_NORMALIZE_SUCCESS)
    {
      CU_ASSERT_EQ_FATAL (size1, cdrsize);
      unsigned char * const once = ddsrt_memdup (data, size1);
      CU_ASSERT_EQ_FATAL (dds_stream_normalize (data, size1, false, xcdrv, &desc, false, &size2), DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ (size2, size1);
      CU_ASSERT_EQ (memcmp (data, once, size1), 0);
      ddsrt_free (once);
      void *sample = ddsrt_calloc (1, tdesc->m_size);
      dds_istream_t is;
      dds_istream_init_well_formed (&is, size1, data, xcdrv);
      dds_stream_read_sample (&is, sample, a, &desc);
      CU_ASSERT_EQ (is.m_index, size1);
      check (sample, i);
      dds_stream_free_sample (sample, a, desc.ops.ops);
      ddsrt_free (sample);
    }
    ddsrt_free (data);
  }
  dds_cdrstream_desc_fini (&desc, a);
}

static const char *string_nul_tc_f2[16], *string_nul_tc_f3[16];
static const wchar_t *wstring_nul_tc_f2[24], *wstring_nul_tc_f3[24];

static void string_nul_tc_check (const void *vs, size_t i)
{
  const CdrStreamTryconstruct_t2 *s = vs;
  CU_ASSERT_STREQ (s->f1, "abc");
  CU_ASSERT_STREQ (s->f2, string_nul_tc_f2[i]);
  CU_ASSERT_STREQ (s->f3, string_nul_tc_f3[i]);
  CU_ASSERT_STREQ (s->f4, "jkl");
}

static void wstring_nul_tc_check (const void *vs, size_t i)
{
  const CdrStreamTryconstruct_t3 *s = vs;
  CU_ASSERT_EQ (wcscmp (s->f1, L"ab"), 0);
  CU_ASSERT_EQ (wcscmp (s->f2, wstring_nul_tc_f2[i]), 0);
  CU_ASSERT_EQ (wcscmp (s->f3, wstring_nul_tc_f3[i]), 0);
  CU_ASSERT_EQ (wcscmp (s->f4, L"gh"), 0);
}

/* An embedded NUL makes the data malformed whatever the bound and the
   try-construct setting: such a string is not discarded, trimmed or
   defaulted. A NUL is only accepted where trimming or defaulting a string
   beyond its bound puts one itself, as normalizing normalized data must
   change nothing, and reading then gives what trimming or defaulting would.
   In both structs, the bound is 3, f1 has DISCARD, f2 TRIM, f3 USE_DEFAULT
   and f4 is unbounded. */
CU_Test (ddsc_cdrstream, string_nul_character_tryconstruct)
{
  const enum dds_stream_normalize_result OK = DDS_STREAM_NORMALIZE_SUCCESS, ERR = DDS_STREAM_NORMALIZE_ERROR, DIS = DDS_STREAM_NORMALIZE_DISCARD;
  const struct {
    enum dds_stream_normalize_result res;
    const char *f2, *f3;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    { OK,  "def", "ghi", CDR(STR('a','b','c'), STR('d','e','f'), STR('g','h','i'), STR('j','k','l')) },
    // DISCARD
    { ERR, NULL, NULL,   CDR(STR('a',0,'c'), STR('d','e','f'), STR('g','h','i'), STR('j','k','l')) },
    { DIS, NULL, NULL,   CDR(STR('a','b','c','d','e','f','g'), STR('d','e','f'), STR('g','h','i'), STR('j','k','l')) },
    { ERR, NULL, NULL,   CDR(STR('a','b','c',0,'e','f','g'), STR('d','e','f'), STR('g','h','i'), STR('j','k','l')) },
    // TRIM
    { ERR, NULL, NULL,   CDR(STR('a','b','c'), STR('d',0,'f'), STR('g','h','i'), STR('j','k','l')) },
    { OK,  "def", "ghi", CDR(STR('a','b','c'), STR('d','e','f','g','x','y','z'), STR('g','h','i'), STR('j','k','l')) },
    { OK,  "def", "ghi", CDR(STR('a','b','c'), STR('d','e','f',0,'x','y','z'), STR('g','h','i'), STR('j','k','l')) },
    { ERR, NULL, NULL,   CDR(STR('a','b','c'), STR('d',0,'f','g','x','y','z'), STR('g','h','i'), STR('j','k','l')) },
    { ERR, NULL, NULL,   CDR(STR('a','b','c'), STR('d','e','f',0,'x',0,'z'), STR('g','h','i'), STR('j','k','l')) },
    // USE_DEFAULT
    { ERR, NULL, NULL,   CDR(STR('a','b','c'), STR('d','e','f'), STR(0,'h','i'), STR('j','k','l')) },
    { OK,  "def", "",    CDR(STR('a','b','c'), STR('d','e','f'), STR('g','h','i','x','y','z','w'), STR('j','k','l')) },
    { OK,  "def", "",    CDR(STR('a','b','c'), STR('d','e','f'), STR(0,'h','i','x','y','z','w'), STR('j','k','l')) },
    { ERR, NULL, NULL,   CDR(STR('a','b','c'), STR('d','e','f'), STR('g',0,'i','x','y','z','w'), STR('j','k','l')) },
    { ERR, NULL, NULL,   CDR(STR('a','b','c'), STR('d','e','f'), STR(0,'h','i','x','y',0,'w'), STR('j','k','l')) },
    // unbounded
    { ERR, NULL, NULL,   CDR(STR('a','b','c'), STR('d','e','f'), STR('g','h','i'), STR('j','k',0)) },
  };
  DDSRT_STATIC_ASSERT (sizeof (tests) / sizeof (tests[0]) <= sizeof (string_nul_tc_f2) / sizeof (string_nul_tc_f2[0]));
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    string_nul_tc_f2[i] = tests[i].f2;
    string_nul_tc_f3[i] = tests[i].f3;
    string_nul_normalize_read (&CdrStreamTryconstruct_t2_desc, tests[i].cdrsize, tests[i].cdr, tests[i].res, string_nul_tc_check, i);
  }

  // The same for wide strings, with trimming putting two NULs in place of a
  // surrogate pair at the bound, and defaulting two in place of one at the
  // start (see tryconstruct_wstring_trim_surrogate_pair)
  const struct {
    enum dds_stream_normalize_result res;
    const wchar_t *f2, *f3;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } wtests[] = {
    { OK,  L"cd", L"ef",  CDR(WSTR('a','b'), WSTR('c','d'), WSTR('e','f'), WSTR('g','h')) },
    // DISCARD
    { ERR, NULL, NULL,    CDR(WSTR('a',0), WSTR('c','d'), WSTR('e','f'), WSTR('g','h')) },
    { DIS, NULL, NULL,    CDR(WSTR('a','b','c','d'), WSTR('c','d'), WSTR('e','f'), WSTR('g','h')) },
    { ERR, NULL, NULL,    CDR(WSTR('a','b','c',0), WSTR('c','d'), WSTR('e','f'), WSTR('g','h')) },
    // TRIM
    { ERR, NULL, NULL,    CDR(WSTR('a','b'), WSTR('c',0), WSTR('e','f'), WSTR('g','h')) },
    { OK,  L"cde", L"ef", CDR(WSTR('a','b'), WSTR('c','d','e','x'), WSTR('e','f'), WSTR('g','h')) },
    { OK,  L"cde", L"ef", CDR(WSTR('a','b'), WSTR('c','d','e',0), WSTR('e','f'), WSTR('g','h')) },
    { OK,  L"cd", L"ef",  CDR(WSTR('a','b'), WSTR('c','d',0,0), WSTR('e','f'), WSTR('g','h')) },
    { OK,  L"cde", L"ef", CDR(WSTR('a','b'), WSTR('c','d','e',0,0,'x'), WSTR('e','f'), WSTR('g','h')) },
    { ERR, NULL, NULL,    CDR(WSTR('a','b'), WSTR('c',0,'e','x'), WSTR('e','f'), WSTR('g','h')) },
    { ERR, NULL, NULL,    CDR(WSTR('a','b'), WSTR('c','d','e',0,'x',0), WSTR('e','f'), WSTR('g','h')) },
    { ERR, NULL, NULL,    CDR(WSTR('a','b'), WSTR('c','d','e',0,0,0), WSTR('e','f'), WSTR('g','h')) },
    { ERR, NULL, NULL,    CDR(WSTR('a','b'), WSTR('c','d',0,'x'), WSTR('e','f'), WSTR('g','h')) },
    // USE_DEFAULT
    { ERR, NULL, NULL,    CDR(WSTR('a','b'), WSTR('c','d'), WSTR(0,'f'), WSTR('g','h')) },
    { OK,  L"cd", L"",    CDR(WSTR('a','b'), WSTR('c','d'), WSTR('e','f','g','h'), WSTR('g','h')) },
    { OK,  L"cd", L"",    CDR(WSTR('a','b'), WSTR('c','d'), WSTR(0,'f','g','h'), WSTR('g','h')) },
    { OK,  L"cd", L"",    CDR(WSTR('a','b'), WSTR('c','d'), WSTR(0,0,'g','h'), WSTR('g','h')) },
    { ERR, NULL, NULL,    CDR(WSTR('a','b'), WSTR('c','d'), WSTR('e',0,'g','h'), WSTR('g','h')) },
    { ERR, NULL, NULL,    CDR(WSTR('a','b'), WSTR('c','d'), WSTR(0,'f',0,'h'), WSTR('g','h')) },
    // unbounded
    { ERR, NULL, NULL,    CDR(WSTR('a','b'), WSTR('c','d'), WSTR('e','f'), WSTR('g',0)) },
    { ERR, NULL, NULL,    CDR(WSTR('a','b'), WSTR('c','d'), WSTR('e','f'), WSTR(0,'h')) },
  };
  DDSRT_STATIC_ASSERT (sizeof (wtests) / sizeof (wtests[0]) <= sizeof (wstring_nul_tc_f2) / sizeof (wstring_nul_tc_f2[0]));
  for (size_t i = 0; i < sizeof (wtests) / sizeof (wtests[0]); i++)
  {
    wstring_nul_tc_f2[i] = wtests[i].f2;
    wstring_nul_tc_f3[i] = wtests[i].f3;
    string_nul_normalize_read (&CdrStreamTryconstruct_t3_desc, wtests[i].cdrsize, wtests[i].cdr, wtests[i].res, wstring_nul_tc_check, i);
  }
}

/* Replaces the middle character of the one occurrence of "a#c" (if WIDE,
   in UTF-16 in native byte order) in BUF with a NUL */
static void string_nul_patch (unsigned char *buf, uint32_t size, bool wide)
{
  const unsigned char pat[] = { 'a', '#', 'c' };
  const uint32_t w = wide ? 2 : 1;
  uint32_t found = 0, pos = 0;
  for (uint32_t i = 0; i + 3 * w <= size; i++)
  {
    bool eq = true;
    for (uint32_t k = 0; k < 3 && eq; k++)
    {
      uint16_t u = (uint16_t) pat[k];
      if (wide)
        eq = (memcmp (buf + i + 2 * k, &u, 2) == 0);
      else
        eq = (buf[i + k] == pat[k]);
    }
    if (eq)
    {
      found++;
      pos = i + w;
    }
  }
  CU_ASSERT_EQ_FATAL (found, 1);
  memset (buf + pos, 0, w);
}

/* An embedded NUL in a string or wide string is refused wherever it is: in
   the key, in a sequence, in a union case and in an optional member, in
   sample data and in a serialized key. The data are those of a valid sample
   with "a#c" in one place, and the '#' replaced by a NUL. */
CU_Test (ddsc_cdrstream, string_nul_character_positions)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamStringNul_t3_desc), DDS_RETCODE_OK);
  char *q[] = { "xyz", "uvw" };
  wchar_t *qw[] = { L"xyz", L"uvw" };
  char o[] = "opq";
  wchar_t ow[] = L"opq";
  const CdrStreamStringNul_t3 base = {
    .k = "key", .kw = L"keyw",
    .q = { ._length = 2, ._maximum = 2, ._buffer = q },
    .qw = { ._length = 2, ._maximum = 2, ._buffer = qw },
    .u = { ._d = 1, ._u.s = "union" },
    .o = o, .ow = ow, .dc = "bounded"
  };
  enum { K, KW, Q, QW, US, UW, O, OW, DC, NONE };
  for (int field = K; field <= NONE; field++)
  {
    CdrStreamStringNul_t3 s = base;
    char *q1[] = { "xyz", "a#c" };
    wchar_t *qw1[] = { L"a#c", L"uvw" };
    char o1[] = "a#c";
    wchar_t ow1[] = L"a#c";
    bool wide = false;
    switch (field)
    {
      case K: s.k = "a#c"; break;
      case KW: s.kw = L"a#c"; wide = true; break;
      case Q: s.q._buffer = q1; break;
      case QW: s.qw._buffer = qw1; wide = true; break;
      case US: s.u._u.s = "a#c"; break;
      case UW: s.u._d = 2; s.u._u.w = L"a#c"; wide = true; break;
      case O: s.o = o1; break;
      case OW: s.ow = ow1; wide = true; break;
      case DC: ddsrt_strlcpy (s.dc, "a#c", sizeof (s.dc)); break;
      case NONE: break;
    }
    for (int v = 0; v < 2; v++)
    {
      const enum dds_cdr_enc_version xcdrv = v ? XCDR2 : XCDR1;
      tprintf ("field %d xcdr%d\n", field, v ? 2 : 1);
      for (int just_key = 0; just_key < 2; just_key++)
      {
        if (just_key && field != K && field != KW && field != NONE)
          continue;
        dds_ostream_t os;
        dds_ostream_init (&os, a, 0, xcdrv);
        if (just_key)
          CU_ASSERT_FATAL (dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, (const char *) &s, &desc));
        else
          CU_ASSERT_FATAL (dds_stream_write_sample (&os, a, &s, &desc));
        uint32_t size;
        if (field != NONE)
          string_nul_patch (os.m_buffer, os.m_index, wide);
        CU_ASSERT_EQ (dds_stream_normalize (os.m_buffer, os.m_index, false, xcdrv, &desc, just_key, &size),
                      (field == NONE) ? DDS_STREAM_NORMALIZE_SUCCESS : DDS_STREAM_NORMALIZE_ERROR);
        dds_ostream_fini (&os, a);
      }
    }
  }
  dds_cdrstream_desc_fini (&desc, a);
}

/* Type objects and type mappings are validated like samples, and so an
   embedded NUL in, e.g., a member name is refused */
CU_Test (ddsc_cdrstream, string_nul_character_type_mapping)
{
  const struct dds_type_meta_ser *tm = &CdrStreamStringNul_str_desc.type_mapping;
  CU_ASSERT_FATAL (tm->sz > 0);
  ddsi_typemap_t *map = ddsi_typemap_deser (tm->data, tm->sz);
  CU_ASSERT_NEQ_FATAL (map, NULL);
  ddsi_typemap_fini (map);
  ddsrt_free (map);

  unsigned char *data = ddsrt_memdup (tm->data, tm->sz);
  const char *name = "nul_marker_member";
  const size_t len = strlen (name);
  uint32_t found = 0;
  for (uint32_t i = 0; i + len <= tm->sz; i++)
  {
    if (memcmp (data + i, name, len) == 0)
    {
      data[i + 3] = 0;
      found++;
    }
  }
  CU_ASSERT_EQ_FATAL (found, 1);
  CU_ASSERT_EQ (ddsi_typemap_deser (data, tm->sz), NULL);
  ddsrt_free (data);
}

/* Takes all samples from RD, expecting exactly one, with string S */
static void string_nul_take_one (dds_entity_t reader, const char *s)
{
  void *samples[2] = { NULL, NULL };
  dds_sample_info_t infos[2];
  dds_return_t n = dds_take (reader, samples, infos, 2, 2);
  CU_ASSERT_EQ_FATAL (n, 1);
  CU_ASSERT_FATAL (infos[0].valid_data);
  const CdrStreamStringNul_str *x = samples[0];
  CU_ASSERT_STREQ (x->nul_marker_member, s);
  CU_ASSERT_EQ (dds_return_loan (reader, samples, n), DDS_RETCODE_OK);
}

/* A peer that writes a string with an embedded NUL loses the sample at a C
   reader, whether it is delivered over the network or in the same process,
   and writing or forwarding such data with a writer of the string type
   fails. Here the writer sends the bytes of such a string as a sequence of
   characters, without type information, so that matching uses the type name
   only. */
CU_Test (ddsc_cdrstream, string_nul_character_delivery, .init = cdrstream_init, .fini = cdrstream_fini, .timeout = 60)
{
  char topicname[100], topicname2[100];
  create_unique_topic_name ("string_nul_character_delivery", topicname, sizeof (topicname));
  create_unique_topic_name ("string_nul_character_delivery2", topicname2, sizeof (topicname2));
  dds_topic_descriptor_t wrdesc = topic_descriptor_without_type_information (&CdrStreamStringNul_chars_desc);
  wrdesc.m_typename = CdrStreamStringNul_str_desc.m_typename;
  const dds_entity_t dp1b = dds_create_participant (DDS_DOMAINID1, NULL, NULL);
  CU_ASSERT_GT_FATAL (dp1b, 0);
  tp1 = dds_create_topic (dp1, &wrdesc, topicname, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp1, 0);
  const dds_entity_t tp1b = dds_create_topic (dp1b, &CdrStreamStringNul_str_desc, topicname, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp1b, 0);
  const dds_entity_t tp1c = dds_create_topic (dp1b, &CdrStreamStringNul_str_desc, topicname2, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp1c, 0);
  tp2 = dds_create_topic (dp2, &CdrStreamStringNul_str_desc, topicname, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp2, 0);

  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (5));
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, DDS_LENGTH_UNLIMITED);
  rd = dds_create_reader (dp2, tp2, qos, NULL);
  CU_ASSERT_GT_FATAL (rd, 0);
  const dds_entity_t rdl = dds_create_reader (dp1b, tp1b, qos, NULL);
  CU_ASSERT_GT_FATAL (rdl, 0);
  const dds_entity_t rdc = dds_create_reader (dp1b, tp1c, qos, NULL);
  CU_ASSERT_GT_FATAL (rdc, 0);
  wr = dds_create_writer (dp1, tp1, qos, NULL);
  CU_ASSERT_GT_FATAL (wr, 0);
  const dds_entity_t wrc = dds_create_writer (dp1b, tp1c, qos, NULL);
  CU_ASSERT_GT_FATAL (wrc, 0);
  dds_delete_qos (qos);
  sync_reader_writer (dp2, rd, dp1, wr);
  sync_reader_writer (dp1b, rdl, dp1, wr);
  sync_reader_writer (dp1b, rdc, dp1b, wrc);
  /* the writer matching the local reader satisfies sync_reader_writer, and
     the writer does not send samples written before it matches the remote
     reader to that reader */
  dds_publication_matched_status_t pm;
  const dds_time_t tend = dds_time () + DDS_SECS (10);
  dds_return_t rc;
  while ((rc = dds_get_publication_matched_status (wr, &pm)) == DDS_RETCODE_OK && pm.current_count < 2 && dds_time () < tend)
    dds_sleepfor (DDS_MSECS (10));
  CU_ASSERT_EQ_FATAL (rc, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (pm.current_count, 2);

  char bad_chars[] = { 'a', 0, 'c', 0 }, good_chars[] = { 'a', 'b', 'c', 0 };
  const CdrStreamStringNul_chars bad = { .nul_marker_member = { ._length = 4, ._maximum = 4, ._buffer = bad_chars } };
  const CdrStreamStringNul_chars good = { .nul_marker_member = { ._length = 4, ._maximum = 4, ._buffer = good_chars } };

  // the reader drops the first, and the second follows it
  const dds_entity_t cond = dds_create_readcondition (rd, DDS_ANY_STATE);
  CU_ASSERT_GT_FATAL (cond, 0);
  const dds_entity_t ws = dds_create_waitset (dp2);
  CU_ASSERT_GT_FATAL (ws, 0);
  CU_ASSERT_EQ_FATAL (dds_waitset_attach (ws, cond, 0), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_write (wr, &bad), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_write (wr, &good), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_wait_for_acks (wr, DDS_SECS (10)), DDS_RETCODE_OK);
  dds_attach_t triggered;
  CU_ASSERT_EQ_FATAL (dds_waitset_wait (ws, &triggered, 1, DDS_SECS (10)), 1);
  string_nul_take_one (rd, "abc");
  // local delivery is synchronous
  string_nul_take_one (rdl, "abc");

  // writing or forwarding converts the data to the type of the writer
  const struct ddsi_sertype *st;
  CU_ASSERT_EQ_FATAL (dds_get_entity_sertype (wr, &st), DDS_RETCODE_OK);
  struct ddsi_serdata *sd_bad = ddsi_serdata_from_sample (st, SDK_DATA, &bad);
  CU_ASSERT_NEQ_FATAL (sd_bad, NULL);
  struct ddsi_serdata *sd_good = ddsi_serdata_from_sample (st, SDK_DATA, &good);
  CU_ASSERT_NEQ_FATAL (sd_good, NULL);
  CU_ASSERT_EQ (dds_writecdr (wrc, ddsi_serdata_ref (sd_bad)), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_forwardcdr (wrc, ddsi_serdata_ref (sd_bad)), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_forwardcdr (wrc, ddsi_serdata_ref (sd_good)), DDS_RETCODE_OK);
  string_nul_take_one (rdc, "abc");
  ddsi_serdata_unref (sd_bad);
  ddsi_serdata_unref (sd_good);
}

/* Writing or forwarding data of another type converts it to the type of the
   writer, which validates it, and data that are not valid for the writer's
   type are a bad parameter, as for dds_write. Here the data are the bytes of
   a sequence of characters, of which the last must be a NUL to be a string. */
CU_Test (ddsc_cdrstream, writecdr_convert_invalid)
{
  char topicname[100], topicname2[100];
  create_unique_topic_name ("writecdr_convert_invalid", topicname, sizeof (topicname));
  create_unique_topic_name ("writecdr_convert_invalid2", topicname2, sizeof (topicname2));
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  const dds_entity_t tpc = dds_create_topic (pp, &CdrStreamStringNul_chars_desc, topicname, NULL, NULL);
  CU_ASSERT_GT_FATAL (tpc, 0);
  const dds_entity_t tps = dds_create_topic (pp, &CdrStreamStringNul_str_desc, topicname2, NULL, NULL);
  CU_ASSERT_GT_FATAL (tps, 0);
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (5));
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, DDS_LENGTH_UNLIMITED);
  const dds_entity_t rds = dds_create_reader (pp, tps, qos, NULL);
  CU_ASSERT_GT_FATAL (rds, 0);
  const dds_entity_t wrs = dds_create_writer (pp, tps, qos, NULL);
  CU_ASSERT_GT_FATAL (wrs, 0);
  dds_delete_qos (qos);
  sync_reader_writer (pp, rds, pp, wrs);

  char bad_chars[] = { 'a', 'b', 'c' }, good_chars[] = { 'a', 'b', 'c', 0 };
  const CdrStreamStringNul_chars bad = { .nul_marker_member = { ._length = 3, ._maximum = 3, ._buffer = bad_chars } };
  const CdrStreamStringNul_chars good = { .nul_marker_member = { ._length = 4, ._maximum = 4, ._buffer = good_chars } };
  const struct ddsi_sertype *st;
  CU_ASSERT_EQ_FATAL (dds_get_entity_sertype (tpc, &st), DDS_RETCODE_OK);
  struct ddsi_serdata *sd_bad = ddsi_serdata_from_sample (st, SDK_DATA, &bad);
  CU_ASSERT_NEQ_FATAL (sd_bad, NULL);
  struct ddsi_serdata *sd_good = ddsi_serdata_from_sample (st, SDK_DATA, &good);
  CU_ASSERT_NEQ_FATAL (sd_good, NULL);
  CU_ASSERT_EQ (dds_writecdr (wrs, ddsi_serdata_ref (sd_bad)), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&sd_bad->refc), 1);
  CU_ASSERT_EQ (dds_forwardcdr (wrs, ddsi_serdata_ref (sd_bad)), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&sd_bad->refc), 1);
  CU_ASSERT_EQ (dds_forwardcdr (wrs, ddsi_serdata_ref (sd_good)), DDS_RETCODE_OK);
  CU_ASSERT_EQ (ddsrt_atomic_ld32 (&sd_good->refc), 1);
  ddsi_serdata_unref (sd_bad);
  ddsi_serdata_unref (sd_good);

  void *samples[2] = { NULL, NULL };
  dds_sample_info_t infos[2];
  const dds_return_t n = dds_take (rds, samples, infos, 2, 2);
  CU_ASSERT_EQ_FATAL (n, 1);
  CU_ASSERT_FATAL (infos[0].valid_data);
  CU_ASSERT_STREQ (((const CdrStreamStringNul_str *) samples[0])->nul_marker_member, "abc");
  CU_ASSERT_EQ (dds_return_loan (rds, samples, n), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_delete (pp), DDS_RETCODE_OK);
}

static void run_test_normalize (
    const dds_topic_descriptor_t *tdesc, const uint8_t *cdr, uint32_t cdrsize,
    enum dds_cdr_enc_version xcdr_version, bool valid, uint32_t flags, uint32_t *act_size)
{
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, tdesc), DDS_RETCODE_OK);
  assert (desc.ops.ops);
  uint8_t empty = 0;
  void *cdr_copy = cdrsize ? ddsrt_memdup (cdr, cdrsize) : &empty;
  const enum dds_stream_normalize_result norm_res =
    dds_stream_normalize_with_flags (cdr_copy, cdrsize, false, xcdr_version, &desc, false, flags, act_size);
  const bool res = norm_res == DDS_STREAM_NORMALIZE_SUCCESS;
  CU_ASSERT_EQ_FATAL (res, valid);
  if (cdrsize)
    ddsrt_free (cdr_copy);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

static void run_test_xcdr1_normalize (const dds_topic_descriptor_t *tdesc, const uint8_t *cdr, uint32_t cdrsize, bool valid, uint32_t *act_size)
{
  run_test_normalize (tdesc, cdr, cdrsize, DDSI_RTPS_CDR_ENC_VERSION_1, valid, DDS_STREAM_NORMALIZE_FLAG_NONE, act_size);
}

static void run_test_xcdr2_normalize (const dds_topic_descriptor_t *tdesc, const uint8_t *cdr, uint32_t cdrsize, bool valid, uint32_t *act_size)
{
  run_test_normalize (tdesc, cdr, cdrsize, DDSI_RTPS_CDR_ENC_VERSION_2, valid, DDS_STREAM_NORMALIZE_FLAG_NONE, act_size);
}

#define D(n) (&CdrStreamParamHeader_ ## n ## _desc)
CU_Test (ddsc_cdrstream, check_xcdr1_param_normalize)
{
  const struct {
    const dds_topic_descriptor_t *desc;
    bool valid;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    { D(t1), false, CDR(PHDR(0, 4), 8,1) },    // insufficient data (len 4 in header, 1 byte present)
    { D(t1), false, CDR(PHDR(1, 4), 32,1) },   // incorrect member id 1 (should be 0)
    { D(t1), false, CDR(PHDR(0, 2), 16,1) },   // incorrect member length (member is int32)
    { D(t1), true,  CDR(PHDR(0, 4), 32,1) },   // valid, present
    { D(t1), true,  CDR(PHDR(0, 0)) },         // valid, not present

    { D(t1), false, CDR(PHDR(DDS_XCDR1_PL_SHORT_PID_EXTENDED, 6), 32,0, 32,4, 32,1) },   // extended header: incorrect slen for extended header (should be 8)
    { D(t1), true, CDR(PHDR(DDS_XCDR1_PL_SHORT_PID_EXTENDED, 8), 32,0, 32,4, 32,1) },   // extended header: MU flag missing
    { D(t1), true, CDR(PHDR(DDS_XCDR1_PL_SHORT_FLAG_MU | DDS_XCDR1_PL_SHORT_PID_EXTENDED, 8), 32,0, 32,4, 32,1) },   // extended header: MU flag present
    { D(t1), false, CDR(PHDR_EXT(1, 4), 32,1) },   // extended header: incorrect member id
    { D(t1), false, CDR(PHDR_EXT(1, 2), 16,1) },   // extended header: incorrect member length
    { D(t1), true,  CDR(PHDR_EXT(0, 4), 32,1) },   // extended header: valid, present
    { D(t1), true,  CDR(PHDR_EXT(0, 0)) },          // extended header: valid, not present

    { D(t2), true,  CDR(PHDR(321, 1), 8,1, PAD3, PHDR(123, 4), 32,1 ) },       // valid, present
    { D(t2), true,  CDR(PHDR(321, 0),            PHDR(123, 4), 32,1 ) },       // valid, not-present/present
    { D(t2), false, CDR(PHDR(321, 0),            PHDR(124, 0) ) },             // invalid, incorrect member id
    { D(t2), true,  CDR(PHDR(321, 1), 8,1, PAD3, PHDR_EXT(123, 4), 32,1 ) },   // valid, short/extended header, present
    { D(t2), true,  CDR(PHDR_EXT(321, 0),        PHDR_EXT(123, 0) ) },         // valid, extended header, not-present
    { D(t2), false, CDR(PHDR(321, 0),            PHDR(DDS_XCDR1_PL_SHORT_FLAG_IMPL_EXT | DDS_XCDR1_PL_SHORT_PID_EXTENDED, 8), 32,123, 32,4, 32,1) },   // invalid extended header: impl_ext flag set

    { D(t3), true,  CDR(PHDR(10, 1), 8,1, PAD3, PHDR(99, 9), 32,5, 8,'a', 8,'b', 8,'c', 8,'d', 8,'\0', PAD3, PHDR(100, 8), 64,1) },          // valid, present
    { D(t3), true,  CDR(PHDR_EXT(10, 1), 8,1, PAD3, PHDR_EXT(99, 9), 32,5, 8,'a', 8,'b', 8,'c', 8,'d', 8,'\0', PAD3, PHDR(100, 8), 64,1) },  // valid, short/extended header, present
    { D(t3), false, CDR(PHDR_EXT(10, 5), 8,1, PAD3, PHDR(99, 0), PHDR(100,8), 64,1) },                                                       // incorrect length, present/not-present
    { D(t3), false, CDR(PHDR_EXT(10, 0), PHDR(99, 0), PHDR(100,5), 64,1) }                                                                  // incorrect length, present/not-present
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    uint32_t act_size;
    tprintf("running test %"PRIu32" for type %s\n", i, tests[i].desc->m_typename);
    run_test_xcdr1_normalize (tests[i].desc, tests[i].cdr, tests[i].cdrsize, tests[i].valid, &act_size);
    if (tests[i].valid)
      CU_ASSERT_EQ_FATAL (tests[i].cdrsize, act_size);
  }
}
#undef D

/* Validates CDR as XCDR1 and, if valid, reads and prints it into SAMPLE */
static enum dds_stream_normalize_result xcdr1_normalize_read (const struct dds_cdrstream_desc *desc, uint32_t cdrsize, const uint8_t *cdr, void *sample)
{
  void *cdr_copy = ddsrt_memdup (cdr, cdrsize);
  uint32_t act_size;
  const enum dds_stream_normalize_result res = dds_stream_normalize (cdr_copy, cdrsize, false, XCDR1, desc, false, &act_size);
  if (res == DDS_STREAM_NORMALIZE_SUCCESS)
  {
    dds_istream_t is;
    dds_istream_init_well_formed (&is, act_size, cdr_copy, XCDR1);
    dds_stream_read_sample (&is, sample, &dds_cdrstream_default_allocator, desc);
    char buf[200];
    dds_istream_init_well_formed (&is, act_size, cdr_copy, XCDR1);
    (void) dds_stream_print_sample (&is, desc, buf, sizeof (buf));
    tprintf ("%s\n", buf);
  }
  ddsrt_free (cdr_copy);
  return res;
}

/* Short parameter ids 0x3F04 .. 0x3FFF are reserved: validation skips such
   a parameter as one of an unknown member, without looking at its bytes, and
   so reading must skip it too, rather than reading it as the case of a
   mutable union or a member with that id. The bytes below are a sequence
   length of 2^20 with nothing following it. */
CU_Test (ddsc_cdrstream, xcdr1_reserved_param_id)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc udesc, sdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&udesc, &CdrStreamReservedPid_tu_desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&sdesc, &CdrStreamReservedPid_ms_desc), DDS_RETCODE_OK);
  const uint16_t mu = DDS_XCDR1_PL_SHORT_FLAG_MU;
  const uint16_t end = DDS_XCDR1_PL_SHORT_PID_LIST_END;

  {
    /* the union has no case, which reading constructs with its default */
    CdrStreamReservedPid_tu u;
    memset (&u, 0, sizeof (u));
    CU_ASSERT_EQ (xcdr1_normalize_read (&udesc, CDR (PHDR (0, 4), 32,1, PHDR (0x3F04, 8), 32,0x100000, 32,0, PHDR (end, 0)), &u), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (u.v._d, 1);
    CU_ASSERT_EQ (u.v._u.q._length, 0);
    dds_stream_free_sample (&u, a, udesc.ops.ops);
    memset (&u, 0, sizeof (u));
    CU_ASSERT_EQ (xcdr1_normalize_read (&udesc, CDR (PHDR (0, 4), 32,1, PHDR (0x3FFF, 4), 32,0x100000, PHDR (end, 0)), &u), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (u.v._d, 1);
    CU_ASSERT_EQ (u.v._u.q._length, 0);
    dds_stream_free_sample (&u, a, udesc.ops.ops);
    /* with must-understand, it is refused */
    CU_ASSERT_EQ (xcdr1_normalize_read (&udesc, CDR (PHDR (0, 4), 32,1, PHDR (mu | 0x3F04, 4), 32,0x100000, PHDR (end, 0)), &u), DDS_STREAM_NORMALIZE_ERROR);
    /* a case following it is read */
    memset (&u, 0, sizeof (u));
    CU_ASSERT_EQ (xcdr1_normalize_read (&udesc, CDR (PHDR (0, 4), 32,1, PHDR (0x3F04, 4), 32,0x100000, PHDR (1, 8), 32,1, 32,5, PHDR (end, 0)), &u), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (u.v._d, 1);
    CU_ASSERT_EQ_FATAL (u.v._u.q._length, 1);
    CU_ASSERT_EQ (u.v._u.q._buffer[0], 5);
    dds_stream_free_sample (&u, a, udesc.ops.ops);
    /* an ordinary case is still read */
    memset (&u, 0, sizeof (u));
    CU_ASSERT_EQ (xcdr1_normalize_read (&udesc, CDR (PHDR (0, 4), 32,2, PHDR (2, 4), 32,7, PHDR (end, 0)), &u), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (u.v._d, 2);
    CU_ASSERT_EQ (u.v._u.i, 7);
    dds_stream_free_sample (&u, a, udesc.ops.ops);
  }

  {
    /* the member with id 0x3F04 is absent from the data */
    CdrStreamReservedPid_ms m;
    memset (&m, 0, sizeof (m));
    CU_ASSERT_EQ (xcdr1_normalize_read (&sdesc, CDR (PHDR (0x3F04, 8), 32,0x100000, 32,0, PHDR (1, 4), 32,7, PHDR (end, 0)), &m), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (m.q._length, 0);
    CU_ASSERT_EQ (m.x, 7);
    dds_stream_free_sample (&m, a, sdesc.ops.ops);
    CU_ASSERT_EQ (xcdr1_normalize_read (&sdesc, CDR (PHDR (mu | 0x3F04, 4), 32,0x100000, PHDR (end, 0)), &m), DDS_STREAM_NORMALIZE_ERROR);

    /* PID_IGNORE (0x3F03) and a short id with the implementation-extension
       flag mean nothing special to a reader: they are looked up as member
       ids, which the type lacks, and so they are skipped without the
       must-understand flag, and refused with it */
    static const uint16_t unknown_pids[] = { 0x3F03, DDS_XCDR1_PL_SHORT_FLAG_IMPL_EXT | 1 };
    for (size_t i = 0; i < sizeof (unknown_pids) / sizeof (unknown_pids[0]); i++)
    {
      memset (&m, 0, sizeof (m));
      CU_ASSERT_EQ (xcdr1_normalize_read (&sdesc, CDR (PHDR (unknown_pids[i], 4), 32,5, PHDR (1, 4), 32,7, PHDR (end, 0)), &m), DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ (m.q._length, 0);
      CU_ASSERT_EQ (m.x, 7);
      dds_stream_free_sample (&m, a, sdesc.ops.ops);
      CU_ASSERT_EQ (xcdr1_normalize_read (&sdesc, CDR (PHDR (mu | unknown_pids[i], 4), 32,5, PHDR (1, 4), 32,7, PHDR (end, 0)), &m), DDS_STREAM_NORMALIZE_ERROR);
    }

    /* with the extended header that writing uses, it is present */
    memset (&m, 0, sizeof (m));
    CU_ASSERT_EQ (xcdr1_normalize_read (&sdesc, CDR (PHDR_EXT (0x3F04, 8), 32,1, 32,5, PHDR (1, 4), 32,7, PHDR (end, 0)), &m), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ_FATAL (m.q._length, 1);
    CU_ASSERT_EQ (m.q._buffer[0], 5);
    CU_ASSERT_EQ (m.x, 7);
    dds_stream_free_sample (&m, a, sdesc.ops.ops);

    int32_t q[] = { 1, 2, 3 };
    const CdrStreamReservedPid_ms w = { .q = { ._length = 3, ._maximum = 3, ._buffer = q }, .x = 9 };
    dds_ostream_t os;
    dds_ostream_init (&os, a, 0, XCDR1);
    CU_ASSERT_FATAL (dds_stream_write_sample (&os, a, &w, &sdesc));
    memset (&m, 0, sizeof (m));
    CU_ASSERT_EQ (xcdr1_normalize_read (&sdesc, os.m_index, os.m_buffer, &m), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ_FATAL (m.q._length, 3);
    CU_ASSERT_EQ (m.q._buffer[2], 3);
    CU_ASSERT_EQ (m.x, 9);
    dds_stream_free_sample (&m, a, sdesc.ops.ops);
    dds_ostream_fini (&os, a);
  }

  dds_cdrstream_desc_fini (&udesc, a);
  dds_cdrstream_desc_fini (&sdesc, a);
}

/* A union case that reading constructs because the data have a parameter
   with a reserved id instead counts against the storage budget of the
   sample, like one that is absent: N elements of 16 bytes each, of which
   the default case needs 32 KiB */
CU_Test (ddsc_cdrstream, xcdr1_reserved_param_id_storage)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamReservedPid_tub_desc), DDS_RETCODE_OK);
  const uint32_t ns[] = { 100, 1000 };
  for (size_t k = 0; k < sizeof (ns) / sizeof (ns[0]); k++)
  {
    const uint32_t n = ns[k];
    const uint32_t size = 4 + 16 * n;
    uint32_t *cdr = ddsrt_malloc (size);
    cdr[0] = n;
    for (uint32_t i = 0; i < n; i++)
    {
      uint16_t *ph = (uint16_t *) &cdr[1 + 4 * i];
      ph[0] = 0; ph[1] = 4; // discriminator
      cdr[2 + 4 * i] = 1;
      ph[4] = 0x3F04; ph[5] = 0; // reserved, no bytes
      ph[6] = DDS_XCDR1_PL_SHORT_PID_LIST_END; ph[7] = 0;
    }
    CdrStreamReservedPid_tub s;
    memset (&s, 0, sizeof (s));
    const enum dds_stream_normalize_result res = xcdr1_normalize_read (&desc, size, (const uint8_t *) cdr, &s);
    tprintf ("%"PRIu32" elements: %d\n", n, (int) res);
    if (n * (32768u + 16u) <= DDS_STREAM_SAMPLE_STORAGE_BASE + DDS_STREAM_SAMPLE_STORAGE_FACTOR * size)
    {
      CU_ASSERT_EQ_FATAL (res, DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ_FATAL (s.s._length, n);
      CU_ASSERT_EQ (s.s._buffer[n - 1]._d, 1);
      CU_ASSERT_NEQ (s.s._buffer[n - 1]._u.e.b, NULL);
      dds_stream_free_sample (&s, a, desc.ops.ops);
    }
    else
    {
      CU_ASSERT_EQ (res, DDS_STREAM_NORMALIZE_ERROR);
    }
    ddsrt_free (cdr);
  }
  dds_cdrstream_desc_fini (&desc, a);
}

#define D(n) (&CdrStreamAppendable_ ## n ## _desc)
CU_Test (ddsc_cdrstream, check_xcdr1_appendable_normalize)
{
  static const uint8_t empty_cdr[] = { 0 };
  const struct {
    const dds_topic_descriptor_t *desc;
    bool normalize_valid;
    int32_t dsize;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    { D(a1), true, 0,  CDR(32,1, 32,2) },         // valid
    { D(a1), true, 0,  CDR(32,1, 32,2, 32,3) },   // valid, 1 extra member in CDR
    { D(a1), true, 0,  CDR(32,1) },               // valid, 1 member missing in CDR
    { D(a1), false, 0, 0, empty_cdr },             // invalid, no members consumed
    { D(a1_key), true, 0, CDR(32,1) },             // valid, keyed member present
    { D(a1_key), false, 0, 0, empty_cdr },         // invalid, no keyed member consumed
    { D(narrow), true, 0, CDR(32,1) },             // valid, narrow type
    { D(wide), true, 0, CDR(32,1) },               // valid, narrow type widened to wide
    { D(key_tail), false, 0, CDR(32,1) },           // invalid, key member missing in CDR
    { D(key_tail), true, 0, CDR(32,1, 32,2) },      // valid, key member present
    { D(mu_tail), true, 0, CDR(32,1) },             // valid, a must-understand member of the reader may be missing in CDR
    { D(mu_tail), true, 0, CDR(32,1, 32,2) },       // valid, must-understand member present
    { D(optional_mu_tail), false, 0, 0, empty_cdr }, // invalid, no members consumed
    { D(optional_mu_tail), true, 0, CDR(32,1) },    // valid, optional must-understand member missing in CDR

    { D(f1), true,  0, CDR(32,1, 32,2) },         // valid
    { D(f1), true,  4, CDR(32,1, 32,2, 32,3) },   // too much data in CDR, normalize succeeds, but actual size differs from CDR size
    { D(f1), false, 0, CDR(32,1) },               // insufficient data in CDR

    { D(a2), true, 0,  CDR(32,1, PHDR(1, 4), 32,2, 32,3) },     // valid, 1 extra member in CDR
    { D(a2), true, 0,  CDR(32,1, PHDR(1, 0), 32,3) },           // valid, 1 extra member in CDR after not-present optional
    { D(a2), true, 0,  CDR(32,1) },                             // valid, optional member missing in CDR
    { D(a2), true, 0,  CDR(32,1, PHDR(1, 0), PHDR(2, 0)) },     // valid, 1 extra optional member in CDR after not-present optional
    { D(a2), true, 0,  CDR(32,1, PHDR_EXT(1, 4), 32,1, PHDR_EXT(2, 8), 64,1) },  // valid, 1 extra optional member in CDR after not-present optional, with extended headers

    { D(a3), true, 0,  CDR(32,1, PHDR(1, 8), 32,2, 32,3) },               // valid
    { D(a3), true, 0,  CDR(32,1, PHDR(1, 8), 32,2, 32,3, 32,4) },         // valid, 1 extra member for type a3
    { D(a3), true, 0,  CDR(32,1, PHDR(1, 12), 32,2, 32,3, 32,4) },        // valid, 1 extra member for type a3_1
    { D(a3), true, 0,  CDR(32,1, PHDR(1, 12), 32,2, 32,3, 32,4, 32,5) },  // valid, 1 extra member for type a3 and a3_1
    { D(a3), true, 0,  CDR(32,1, PHDR(1, 4), 32,2) },                     // valid, 1 member missing for a3_1
    { D(a3), true, 0,  CDR(32,1, PHDR(1, 0), 32,2) },                     // valid, m2 not present, extra member for a3
    { D(a3), true, 0,  CDR(32,1, PHDR(1, 24), 32,2, 32,3, PHDR_EXT(1, 4), 32,4) },  // valid, extra optional member for a3_1
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    uint32_t act_size;
    tprintf("running test %"PRIu32" for type %s\n", i, tests[i].desc->m_typename);
    run_test_xcdr1_normalize (tests[i].desc, tests[i].cdr, tests[i].cdrsize, tests[i].normalize_valid, &act_size);
    if (tests[i].normalize_valid)
      CU_ASSERT_EQ_FATAL (tests[i].cdrsize, (uint32_t) ((int32_t) act_size + tests[i].dsize));
  }
}
#undef D

#define D(n) (&CdrStreamAppendable_ ## n ## _desc)
CU_Test (ddsc_cdrstream, check_xcdr2_appendable_normalize)
{
  static const uint8_t empty_cdr[] = { 0 };
  const struct {
    const dds_topic_descriptor_t *desc;
    bool normalize_valid;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    { D(a1), false, 0, empty_cdr },                   // invalid, missing DHEADER
    { D(a1), false, CDR(32,0) },                      // invalid, zero DHEADER and no members consumed
    { D(a1_key), false, CDR(32,0) },                  // invalid, zero DHEADER and no keyed member consumed
    { D(a1_key), true, CDR(DHDR(32,1)) },             // valid, keyed member present
    { D(narrow), true, CDR(DHDR(32,1)) },             // valid, narrow type
    { D(wide), true, CDR(DHDR(32,1)) },               // valid, narrow type widened to wide
    { D(key_tail), false, CDR(DHDR(32,1)) },           // invalid, key member missing in CDR
    { D(key_tail), true, CDR(DHDR(32,1, 32,2)) },      // valid, key member present
    { D(mu_tail), true, CDR(DHDR(32,1)) },             // valid, a must-understand member of the reader may be missing in CDR
    { D(mu_tail), true, CDR(DHDR(32,1, 32,2)) },       // valid, must-understand member present
    { D(optional_mu_tail), false, CDR(32,0) },         // invalid, zero DHEADER and no members consumed
    { D(optional_mu_tail), true, CDR(DHDR(32,1)) },    // valid, optional must-understand member missing in CDR
    { D(a1), true, CDR(DHDR(32,1)) },                 // valid, 1 member missing in CDR
    { D(a1), true, CDR(DHDR(32,1, 32,2)) },           // valid
    { D(a1), true, CDR(DHDR(32,1, 32,2, 32,3)) }      // valid, 1 extra member in CDR
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    uint32_t act_size;
    tprintf("running test %"PRIu32" for type %s\n", i, tests[i].desc->m_typename);
    run_test_xcdr2_normalize (tests[i].desc, tests[i].cdr, tests[i].cdrsize, tests[i].normalize_valid, &act_size);
    if (tests[i].normalize_valid)
      CU_ASSERT_EQ_FATAL (tests[i].cdrsize, act_size);
  }
}
#undef D

static void check_appendable_inherited_key_tail (const dds_topic_descriptor_t *td, bool selected)
{
  struct dds_cdrstream_desc desc;
  const struct dds_cdrstream_allocator *alloc = &dds_cdrstream_default_allocator;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, td), DDS_RETCODE_OK);
  for (enum dds_cdr_enc_version version = XCDR1; version <= XCDR2; version++)
  {
    /* A final wrapper with an id and one trailing appendable value. Its base
       members and derived member share a single delimiter in XCDR2. XCDR1
       does not delimit it, and so XCDR1 data are invalid. */
    for (uint32_t count = 0; count <= 4; count++)
    {
      uint32_t data[6] = { 73 };
      uint32_t pos = 1;
      if (version == XCDR2)
        data[pos++] = count * sizeof (uint32_t);
      for (uint32_t i = 1; i <= count; i++)
        data[pos++] = i;
      const uint32_t size = pos * sizeof (uint32_t);
      const bool valid = version == XCDR2 && count >= (selected ? 3u : 1u);
      uint32_t actual;
      tprintf ("appendable %s XCDR%d count=%"PRIu32"\n", td->m_typename, version == XCDR1 ? 1 : 2, count);
      CU_ASSERT_EQ_FATAL (dds_stream_normalize (data, size, false, version, &desc, false, &actual),
                          valid ? DDS_STREAM_NORMALIZE_SUCCESS : DDS_STREAM_NORMALIZE_ERROR);
      if (valid)
      {
        CU_ASSERT_EQ_FATAL (actual, size);
        dds_istream_t is;
        dds_istream_init_well_formed (&is, size, data, version);
        CdrStreamAppendable_extended_key_tail value;
        if (selected)
        {
          CdrStreamAppendable_selected_tail sample;
          memset (&sample, 0x55, sizeof (sample));
          dds_stream_read_sample (&is, &sample, alloc, &desc);
          CU_ASSERT_EQ (sample.id, 73);
          value = sample.value;
        }
        else
        {
          CdrStreamAppendable_ordinary_tail sample;
          memset (&sample, 0x55, sizeof (sample));
          dds_stream_read_sample (&is, &sample, alloc, &desc);
          CU_ASSERT_EQ (sample.id, 73);
          value = sample.value;
        }
        CU_ASSERT_EQ (is.m_index, size);
        CU_ASSERT_EQ (value.parent.first, 1);
        CU_ASSERT_EQ (value.parent.middle, count >= 2 ? 2 : 0);
        CU_ASSERT_EQ (value.parent.last, count >= 3 ? 3 : 0);
        CU_ASSERT_EQ (value.added, count >= 4 ? 4 : 0);
        char printed[128];
        dds_istream_init_well_formed (&is, size, data, version);
        dds_stream_print_sample (&is, &desc, printed, sizeof (printed));
        CU_ASSERT_EQ (is.m_index, size);
      }
      CU_ASSERT_EQ_FATAL (dds_stream_normalize_with_flags (data, size, false, version, &desc, false,
        DDS_STREAM_NORMALIZE_FLAG_REFUSE_MISSING, &actual),
        (version == XCDR2 && count == 4) ? DDS_STREAM_NORMALIZE_SUCCESS : DDS_STREAM_NORMALIZE_ERROR);
    }
  }
  dds_cdrstream_desc_fini (&desc, alloc);
}

CU_Test (ddsc_cdrstream, appendable_inherited_key_tail)
{
#ifdef DDS_HAS_TYPELIB
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
#endif
  const dds_topic_descriptor_t *types[] = { &CdrStreamAppendable_ordinary_tail_desc, &CdrStreamAppendable_selected_tail_desc };
  for (size_t i = 0; i < sizeof (types) / sizeof (types[0]); i++)
  {
    check_appendable_inherited_key_tail (types[i], i == 1);
#ifdef DDS_HAS_TYPELIB
    const dds_entity_t tp = dds_create_topic (pp, types[i], "AppendableInheritedKeyTail", NULL, NULL);
    CU_ASSERT_GT_FATAL (tp, 0);
    dds_typeinfo_t *ti;
    dds_topic_descriptor_t *runtime;
    CU_ASSERT_EQ_FATAL (dds_get_typeinfo (tp, &ti), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, pp, ti, 0, &runtime), DDS_RETCODE_OK);
    check_appendable_inherited_key_tail (runtime, i == 1);
    dds_delete_topic_descriptor (runtime);
    dds_free_typeinfo (ti);
    dds_delete (tp);
#endif
  }
#ifdef DDS_HAS_TYPELIB
  dds_delete (pp);
#endif
}

CU_Test (ddsc_cdrstream, appendable_shared_key_tail)
{
  /* The same nested type is a key through x, and ordinary data through y.
     Its missing key defaults in y. An ordinary middle field preceding the
     declared key in x must not hide that key from the presence check. */
  const struct {
    bool valid;
    uint32_t size;
    const uint8_t *cdr;
  } tests[] = {
    { true, CDR(DHDR(32,1, 32,2, 32,3), DHDR(32,4), 32,91) },
    { false, CDR(DHDR(32,1), DHDR(32,4), 32,91) }
  };
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamAppendable_shared_tail_desc), DDS_RETCODE_OK);
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    void *cdr = ddsrt_memdup (tests[i].cdr, tests[i].size);
    uint32_t actual;
    CU_ASSERT_EQ_FATAL (dds_stream_normalize (cdr, tests[i].size, false, XCDR2, &desc, false, &actual),
                        tests[i].valid ? DDS_STREAM_NORMALIZE_SUCCESS : DDS_STREAM_NORMALIZE_ERROR);
    if (tests[i].valid)
    {
      CU_ASSERT_EQ_FATAL (actual, tests[i].size);
      CdrStreamAppendable_shared_tail s;
      memset (&s, 0x55, sizeof (s));
      dds_istream_t is;
      dds_istream_init_well_formed (&is, actual, cdr, XCDR2);
      dds_stream_read_sample (&is, &s, &dds_cdrstream_default_allocator, &desc);
      CU_ASSERT_EQ (s.x.last, 3);
      CU_ASSERT_EQ (s.y.first, 4);
      CU_ASSERT_EQ (s.y.middle, 0);
      CU_ASSERT_EQ (s.y.last, 0);
      CU_ASSERT_EQ (s.guard, 91);
    }
    ddsrt_free (cdr);
  }
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, appendable_omitted_base_before_guard)
{
  /* The present optional member has a parameter length in XCDR1. In XCDR2
     its appendable value has a DHEADER. Both bound the base and derived
     fields before the guard, which belongs to the enclosing final type. */
  const struct {
    enum dds_cdr_enc_version version;
    uint32_t size;
    const uint8_t *cdr;
  } tests[] = {
    { XCDR1, CDR(PHDR(0,4), 32,4, 32,91) },
    { XCDR2, CDR(8,1, PAD3, DHDR(32,4), 32,91) }
  };
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamAppendable_guarded_tail_desc), DDS_RETCODE_OK);
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    void *cdr = ddsrt_memdup (tests[i].cdr, tests[i].size);
    uint32_t actual;
    CU_ASSERT_EQ_FATAL (dds_stream_normalize (cdr, tests[i].size, false, tests[i].version, &desc, false, &actual),
                        DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ_FATAL (actual, tests[i].size);
    dds_istream_t is;
    dds_istream_init_well_formed (&is, actual, cdr, tests[i].version);
    CdrStreamAppendable_guarded_tail s = { 0 };
    dds_stream_read_sample (&is, &s, &dds_cdrstream_default_allocator, &desc);
    CU_ASSERT_EQ (is.m_index, actual);
    CU_ASSERT_NEQ_FATAL (s.y, NULL);
    CU_ASSERT_EQ (s.y->parent.first, 4);
    CU_ASSERT_EQ (s.y->parent.middle, 0);
    CU_ASSERT_EQ (s.y->parent.last, 0);
    CU_ASSERT_EQ (s.y->added, 0);
    CU_ASSERT_EQ (s.guard, 91);
    char printed[128];
    dds_istream_init_well_formed (&is, actual, cdr, tests[i].version);
    dds_stream_print_sample (&is, &desc, printed, sizeof (printed));
    CU_ASSERT_EQ (is.m_index, actual);
    CU_ASSERT_FATAL (strstr (printed, ",91}") != NULL);
    CdrStreamAppendable_guarded_tail_free (&s, DDS_FREE_CONTENTS);
    ddsrt_free (cdr);
  }
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

// Regression coverage for the bounded-string schema in issue #2432.
// A missing first required member is invalid, but an appendable writer may
// legitimately have fewer trailing members than the reader.
CU_Test (ddsc_cdrstream, check_appendable_zero_payload_bounded_string)
{
  static const uint8_t empty_cdr[] = { 0 };
  const struct {
    enum dds_cdr_enc_version version;
    bool valid;
    uint32_t size;
    const uint8_t *cdr;
  } tests[] = {
    { XCDR1, false, 0, empty_cdr },
    { XCDR1, true, CDR(32,7) },
    { XCDR1, true, CDR(32,7, STR0) },
    { XCDR1, true, CDR(32,7, STR('x')) },
    { XCDR1, false, CDR(32,7, 32,2, 8,'x') },
    { XCDR2, false, 0, empty_cdr },
    { XCDR2, false, CDR(32,0) },
    { XCDR2, true, CDR(DHDR(32,7)) },
    { XCDR2, true, CDR(DHDR(32,7, STR0)) },
    { XCDR2, true, CDR(DHDR(32,7, STR('x'))) },
    { XCDR2, false, CDR(DHDR(32,7, 32,2, 8,'x')) }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    uint32_t actual_size = 0;
    run_test_normalize (&CdrStreamAppendable_bounded_string_desc,
                        tests[i].cdr, tests[i].size, tests[i].version,
                        tests[i].valid, DDS_STREAM_NORMALIZE_FLAG_NONE,
                        &actual_size);
    if (tests[i].valid)
      CU_ASSERT_EQ_FATAL (actual_size, tests[i].size);
  }
}

#define D(n) (&CdrStreamAppendable_ ## n ## _desc)
CU_Test (ddsc_cdrstream, check_appendable_prevent_type_widening_normalize)
{
  // With prevent_type_widening, a reader rejects data that lacks a
  // non-optional member of an appendable type, which it would have to give its
  // default value. A missing optional member is simply absent, as it is in a
  // mutable type. A reader that requires the writer's type to be its own also
  // rejects a missing optional member, because a writer of that type would
  // have sent it, if only as absent. A must-understand member is not required
  // by itself: it concerns members of the writer that the reader lacks.
  // XCDR1 does not delimit the appendable member of ordinary_mu and
  // ordinary_optional_mu, and so XCDR1 data for them are invalid.
  const struct {
    const char *name;
    const dds_topic_descriptor_t *desc;
    enum dds_cdr_enc_version xcdr_version;
    bool normal_valid;
    bool strict_valid;
    bool exact_valid;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    { "xcdr1-wide-missing-tail", D(wide), XCDR1, true, false, false, CDR(32,1) },
    { "xcdr1-wide-complete", D(wide), XCDR1, true, true, true, CDR(32,1, 32,2) },
    { "xcdr1-optional-missing", D(a2), XCDR1, true, true, false, CDR(32,1) },
    { "xcdr1-optional-absent", D(a2), XCDR1, true, true, true, CDR(32,1, PHDR(1, 0)) },
    { "xcdr2-wide-missing-tail", D(wide), XCDR2, true, false, false, CDR(DHDR(32,1)) },
    { "xcdr2-wide-complete", D(wide), XCDR2, true, true, true, CDR(DHDR(32,1, 32,2)) },
    { "xcdr2-optional-missing", D(a2), XCDR2, true, true, false, CDR(DHDR(32,1)) },
    { "xcdr2-optional-absent", D(a2), XCDR2, true, true, true, CDR(DHDR(32,1, 8,0)) },
    { "nested-mu-missing", D(ordinary_mu), XCDR1, false, false, false, CDR(32,7, 32,1) },
    { "nested-mu-missing", D(ordinary_mu), XCDR2, true, false, false, CDR(32,7, DHDR(32,1)) },
    { "nested-mu-present", D(ordinary_mu), XCDR1, false, false, false, CDR(32,7, 32,1, 32,2) },
    { "nested-mu-present", D(ordinary_mu), XCDR2, true, true, true, CDR(32,7, DHDR(32,1, 32,2)) },
    { "nested-optional-mu-missing", D(ordinary_optional_mu), XCDR1, false, false, false, CDR(32,7, 32,1) },
    { "nested-optional-mu-missing", D(ordinary_optional_mu), XCDR2, true, true, false, CDR(32,7, DHDR(32,1)) },
    { "nested-optional-mu-absent", D(ordinary_optional_mu), XCDR1, false, false, false, CDR(32,7, 32,1, PHDR(1,0)) },
    { "nested-optional-mu-absent", D(ordinary_optional_mu), XCDR2, true, true, true, CDR(32,7, DHDR(32,1, 8,0)) }
  };

  // The flags that the default sertype derives for a reader with
  // prevent_type_widening, and for DISALLOW_TYPE_COERCION
  const uint32_t strict_flags = DDS_STREAM_NORMALIZE_FLAG_REFUSE_MISSING;
  const uint32_t exact_flags = strict_flags | DDS_STREAM_NORMALIZE_FLAG_REFUSE_UNKNOWN | DDS_STREAM_NORMALIZE_PRIVATE_FLAG_EXACT_TYPE;
  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    uint32_t act_size;
    tprintf ("running test %s for type %s\n", tests[i].name, tests[i].desc->m_typename);
    run_test_normalize (tests[i].desc, tests[i].cdr, tests[i].cdrsize, tests[i].xcdr_version, tests[i].normal_valid, DDS_STREAM_NORMALIZE_FLAG_NONE, &act_size);
    run_test_normalize (tests[i].desc, tests[i].cdr, tests[i].cdrsize, tests[i].xcdr_version, tests[i].strict_valid, strict_flags, &act_size);
    run_test_normalize (tests[i].desc, tests[i].cdr, tests[i].cdrsize, tests[i].xcdr_version, tests[i].exact_valid, exact_flags, &act_size);
  }
}
#undef D

#define D(n) (&CdrStreamAppendable_ ## n ## _desc)
CU_Test (ddsc_cdrstream, check_refuse_unknown_trailing_normalize)
{
  // Regression coverage for issue #2453: a payload in which the length of a
  // bounded sequence is zero while the serialized elements are still present.
  // Octets beyond the extent of the reader's type are indistinguishable from
  // the serialized form of a different but assignable type, so they are
  // accepted by default; a reader that knows no type coercion is allowed can
  // ask for them to be rejected.
  const struct {
    const char *name;
    enum dds_cdr_enc_version xcdr_version;
    bool normal_valid;
    bool strict_valid;
    bool normal_consumes_all;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    { "complete", XCDR1, true, true, true,
      CDR(STR('o','c','k','g','k','n','z','e'), PAD3, 32,3, 32,63, 32,64, 32,65) },
    { "seq-len-zero-with-tail", XCDR1, true, false, false,
      CDR(STR('o','c','k','g','k','n','z','e'), PAD3, 32,0, 32,63, 32,64, 32,65) },
    { "trailing-octets", XCDR1, true, false, false,
      CDR(STR('o','c','k','g','k','n','z','e'), PAD3, 32,3, 32,63, 32,64, 32,65, 32,0) },
    { "seq-truncated", XCDR1, false, false, false,
      CDR(STR('o','c','k','g','k','n','z','e'), PAD3, 32,3, 32,63) },
    { "complete", XCDR2, true, true, true,
      CDR(STR('o','c','k','g','k','n','z','e'), PAD3, 32,3, 32,63, 32,64, 32,65) },
    { "seq-len-zero-with-tail", XCDR2, true, false, false,
      CDR(STR('o','c','k','g','k','n','z','e'), PAD3, 32,0, 32,63, 32,64, 32,65) }
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    uint32_t act_size = 0;
    tprintf ("running test %"PRIu32" %s for type %s\n", i, tests[i].name, D(bounded_seq)->m_typename);
    run_test_normalize (D(bounded_seq), tests[i].cdr, tests[i].cdrsize, tests[i].xcdr_version,
                        tests[i].normal_valid, DDS_STREAM_NORMALIZE_FLAG_NONE, &act_size);
    if (tests[i].normal_valid && tests[i].normal_consumes_all)
      CU_ASSERT_EQ_FATAL (act_size, tests[i].cdrsize);
    run_test_normalize (D(bounded_seq), tests[i].cdr, tests[i].cdrsize, tests[i].xcdr_version,
                        tests[i].strict_valid, DDS_STREAM_NORMALIZE_FLAG_REFUSE_UNKNOWN, &act_size);
    if (tests[i].strict_valid)
      CU_ASSERT_EQ_FATAL (act_size, tests[i].cdrsize);
  }
}
#undef D


/* With DDS_STREAM_NORMALIZE_FLAG_REFUSE_UNKNOWN, data that the reader's type
   has no place for are an error at every level: data left in the DHEADER
   (XCDR2) or the bound (XCDR1) of an appendable value after the reader's
   last member, a member of a mutable type or a case of a mutable union that
   the reader's type lacks, and data after the top-level value. Padding to a
   multiple of 4 at the end of an XCDR1 parameter is still accepted, as
   writers pad parameters of members of mutable types (Cyclone too, except
   for appendable values) and some pad the parameters of optional members. In
   XCDR2 a member must fill its EMHEADER exactly, with or without the flag. */
#define D(n) (&CdrStreamRefuseUnknown_ ## n ## _desc)
#define EMH(lc_, id_) 32,(((uint32_t) (lc_) << 28) | (uint32_t) (id_))
CU_Test (ddsc_cdrstream, check_refuse_unknown_normalize)
{
  const uint16_t end = DDS_XCDR1_PL_SHORT_PID_LIST_END;
  const struct {
    const char *name;
    const dds_topic_descriptor_t *desc;
    enum dds_cdr_enc_version xcdr_version;
    bool normal_valid;
    bool refuse_valid;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    // top-level appendable
    { "a-complete", D(a), XCDR1, true, true, CDR(32,1, 32,2) },
    { "a-trailing", D(a), XCDR1, true, false, CDR(32,1, 32,2, 32,3) },
    { "a-trailing-byte", D(a), XCDR1, true, false, CDR(32,1, 32,2, 8,0) },
    { "a-complete", D(a), XCDR2, true, true, CDR(DHDR(32,1, 32,2)) },
    { "a-dheader-trailing", D(a), XCDR2, true, false, CDR(DHDR(32,1, 32,2, 32,3)) },
    { "a-trailing", D(a), XCDR2, true, false, CDR(DHDR(32,1, 32,2), 32,3) },
    // appendable union
    { "fau-complete", D(fau), XCDR2, true, true, CDR(DHDR(32,1, 32,7)) },
    { "fau-dheader-trailing", D(fau), XCDR2, true, false, CDR(DHDR(32,1, 32,7, 32,9)) },
    // members of a mutable struct in XCDR1
    { "m-complete", D(m), XCDR1, true, true, CDR(PHDR(1,8), 32,1, 32,2, PHDR(2,1), 8,5, PAD3, PHDR(3,1), 8,6, PAD3, PHDR(4,4), 32,7, PHDR(end,0)) },
    { "m-appendable-trailing", D(m), XCDR1, true, false, CDR(PHDR(1,12), 32,1, 32,2, 32,3, PHDR(end,0)) },
    { "m-appendable-padded", D(m), XCDR1, true, true, CDR(PHDR(2,4), 8,5, PAD3, PHDR(end,0)) },
    { "m-appendable-overlong", D(m), XCDR1, true, false, CDR(PHDR(2,8), 8,5, PAD3, 32,0, PHDR(end,0)) },
    { "m-appendable-odd", D(m), XCDR1, true, false, CDR(PHDR(2,2), 8,5, 8,0, PAD2, PHDR(end,0)) },
    { "m-octet-padded", D(m), XCDR1, true, true, CDR(PHDR(3,4), 8,6, PAD3, PHDR(end,0)) },
    { "m-octet-overlong", D(m), XCDR1, true, false, CDR(PHDR(3,8), 8,6, PAD3, 32,0, PHDR(end,0)) },
    { "m-unknown", D(m), XCDR1, true, false, CDR(PHDR(9,4), 32,0, PHDR(4,4), 32,7, PHDR(end,0)) },
    { "m-unknown-extended", D(m), XCDR1, true, false, CDR(PHDR_EXT(0x10000,4), 32,0, PHDR(end,0)) },
    { "m-reserved", D(m), XCDR1, true, false, CDR(PHDR(0x3F04,4), 32,0, PHDR(end,0)) },
    { "m-impl-ext", D(m), XCDR1, true, false, CDR(PHDR(DDS_XCDR1_PL_SHORT_FLAG_IMPL_EXT | 9,4), 32,0, PHDR(end,0)) },
    { "m-ignore", D(m), XCDR1, true, false, CDR(PHDR(0x3F03,4), 32,0, PHDR(4,4), 32,7, PHDR(end,0)) },
    { "m-trailing", D(m), XCDR1, true, false, CDR(PHDR(4,4), 32,7, PHDR(end,0), 32,0) },
    // members of a mutable struct in XCDR2
    { "m-complete", D(m), XCDR2, true, true, CDR(DHDR(EMH(4,1), 32,12, DHDR(32,1, 32,2), EMH(0,3), 8,6, PAD3, EMH(2,4), 32,7)) },
    { "m-appendable-trailing", D(m), XCDR2, true, false, CDR(DHDR(EMH(4,1), 32,16, DHDR(32,1, 32,2, 32,3))) },
    { "m-octet-padded", D(m), XCDR2, false, false, CDR(DHDR(EMH(4,3), 32,4, 8,6, PAD3)) },
    { "m-unknown", D(m), XCDR2, true, false, CDR(DHDR(EMH(2,9), 32,0, EMH(2,4), 32,7)) },
    { "m-trailing", D(m), XCDR2, true, false, CDR(DHDR(EMH(2,4), 32,7), 32,0) },
    // optional members of a final struct in XCDR1
    { "fo-complete", D(fo), XCDR1, true, true, CDR(PHDR(1,1), 8,5, PAD3, PHDR(2,1), 8,6, PAD3, 32,7) },
    { "fo-octet-padded", D(fo), XCDR1, true, true, CDR(PHDR(1,4), 8,5, PAD3, PHDR(2,1), 8,6, PAD3, 32,7) },
    { "fo-octet-overlong", D(fo), XCDR1, true, false, CDR(PHDR(1,8), 8,5, PAD3, 32,0, PHDR(2,1), 8,6, PAD3, 32,7) },
    { "fo-appendable-padded", D(fo), XCDR1, true, true, CDR(PHDR(1,0), PHDR(2,4), 8,6, PAD3, 32,7) },
    { "fo-appendable-trailing", D(fo), XCDR1, true, false, CDR(PHDR(1,0), PHDR(2,8), 8,6, PAD3, 32,9, 32,7) },
    // cases of a mutable union
    { "fmu-complete", D(fmu), XCDR1, true, true, CDR(PHDR(0,4), 32,1, PHDR(1,4), 32,7, PHDR(end,0)) },
    { "fmu-no-case", D(fmu), XCDR1, true, true, CDR(PHDR(0,4), 32,2, PHDR(end,0)) },
    { "fmu-unknown-case", D(fmu), XCDR1, true, false, CDR(PHDR(0,4), 32,2, PHDR(5,4), 32,7, PHDR(end,0)) },
    { "fmu-reserved", D(fmu), XCDR1, true, false, CDR(PHDR(0,4), 32,1, PHDR(0x3F04,4), 32,7, PHDR(end,0)) },
    { "fmu-case-overlong", D(fmu), XCDR1, true, false, CDR(PHDR(0,4), 32,1, PHDR(1,8), 32,7, 32,0, PHDR(end,0)) },
    { "fmu-disc-overlong", D(fmu), XCDR1, true, false, CDR(PHDR(0,8), 32,1, 32,0, PHDR(1,4), 32,7, PHDR(end,0)) },
    { "fmu-complete", D(fmu), XCDR2, true, true, CDR(DHDR(EMH(2,0), 32,1, EMH(2,1), 32,7)) },
    { "fmu-no-case", D(fmu), XCDR2, true, true, CDR(DHDR(EMH(2,0), 32,2)) },
    { "fmu-unknown-case", D(fmu), XCDR2, true, false, CDR(DHDR(EMH(2,0), 32,2, EMH(2,5), 32,7)) }
  };
  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    uint32_t act_size = 0;
    tprintf ("running test %s for type %s xcdr%d\n", tests[i].name, tests[i].desc->m_typename, tests[i].xcdr_version == XCDR1 ? 1 : 2);
    run_test_normalize (tests[i].desc, tests[i].cdr, tests[i].cdrsize, tests[i].xcdr_version, tests[i].normal_valid, DDS_STREAM_NORMALIZE_FLAG_NONE, &act_size);
    run_test_normalize (tests[i].desc, tests[i].cdr, tests[i].cdrsize, tests[i].xcdr_version, tests[i].refuse_valid, DDS_STREAM_NORMALIZE_FLAG_REFUSE_UNKNOWN, &act_size);
    if (tests[i].refuse_valid)
      CU_ASSERT_EQ (act_size, tests[i].cdrsize);
  }
}

/* Validates CDR with FLAGS and, if valid, reads it into SAMPLE and prints
   it into BUF */
static enum dds_stream_normalize_result case_id_normalize_read (const struct dds_cdrstream_desc *desc, enum dds_cdr_enc_version xcdr_version, uint32_t cdrsize, const uint8_t *cdr, uint32_t flags, void *sample, char *buf, size_t bufsize)
{
  void *cdr_copy = ddsrt_memdup (cdr, cdrsize);
  uint32_t act_size;
  const enum dds_stream_normalize_result res = dds_stream_normalize_with_flags (cdr_copy, cdrsize, false, xcdr_version, desc, false, flags, &act_size);
  buf[0] = 0;
  if (res == DDS_STREAM_NORMALIZE_SUCCESS)
  {
    CU_ASSERT_EQ (act_size, cdrsize);
    dds_istream_t is;
    dds_istream_init_well_formed (&is, act_size, cdr_copy, xcdr_version);
    dds_stream_read_sample (&is, sample, &dds_cdrstream_default_allocator, desc);
    CU_ASSERT_EQ (is.m_index, act_size);
    dds_istream_init_well_formed (&is, act_size, cdr_copy, xcdr_version);
    (void) dds_stream_print_sample (&is, desc, buf, bufsize);
    CU_ASSERT_EQ (is.m_index, act_size);
  }
  ddsrt_free (cdr_copy);
  return res;
}

/* The discriminator of a mutable union identifies its case, whatever the
   member id of the case in the data. In XCDR1, the case is the first
   parameter after the discriminator whose id can be a member id. Short ids
   from PID_IGNORE (0x3F03) up and ids with the implementation-extension
   flag cannot be: such a parameter is that of an unknown member, which the
   reader skips, or refuses with the must-understand flag or when it refuses
   unknown data, and if no parameter that can be a member follows, the case
   is absent, and reading constructs its default value. XCDR2 has no such
   ids: the member after the discriminator is the case. A second case is an
   error, and so is a case of which the reader's type has none for the
   discriminator, with the must-understand flag or for a reader that
   refuses unknown data. Printing shows what reading reads. */
CU_Test (ddsc_cdrstream, mutable_union_case_param)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc, rdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamUnionCaseId_t_desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rdesc, &CdrStreamUnionCaseId_tr_desc), DDS_RETCODE_OK);
  const uint16_t end = DDS_XCDR1_PL_SHORT_PID_LIST_END;
  const uint16_t mu = DDS_XCDR1_PL_SHORT_FLAG_MU;
  const uint16_t ie = DDS_XCDR1_PL_SHORT_FLAG_IMPL_EXT;
  const uint32_t lmu = DDS_XCDR1_PL_LONG_FLAG_MU;
  const uint32_t lie = DDS_XCDR1_PL_LONG_FLAG_IMPL_EXT;
  const uint32_t emu = 0x80000000u;
  const enum dds_stream_normalize_result OK = DDS_STREAM_NORMALIZE_SUCCESS, ERR = DDS_STREAM_NORMALIZE_ERROR;
  /* Discriminator value 1 selects case a, with id 10, 2 selects case b,
     with id 20, and the reader's type has no case for 3 */
  const struct {
    const char *name;
    enum dds_cdr_enc_version xcdr_version;
    enum dds_stream_normalize_result normal, refuse_unknown;
    int32_t d;
    int16_t a; /* the case value read, 0 for the default */
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    /* ids that can be member ids: the case */
    { "case", XCDR1, OK, OK, 1, 9, CDR (PHDR (0,4), 32,1, PHDR (10,4), 16,9, PAD2, PHDR (end,0)) },
    { "case-mu", XCDR1, OK, OK, 1, 9, CDR (PHDR (0,4), 32,1, PHDR (mu | 10,4), 16,9, PAD2, PHDR (end,0)) },
    { "case-ext", XCDR1, OK, OK, 1, 9, CDR (PHDR (0,4), 32,1, PHDR_EXT (10,4), 16,9, PAD2, PHDR (end,0)) },
    { "case-ext-mu", XCDR1, OK, OK, 1, 9, CDR (PHDR (0,4), 32,1, PHDR_EXT (lmu | 10,4), 16,9, PAD2, PHDR (end,0)) },
    { "other-case", XCDR1, OK, OK, 1, 9, CDR (PHDR (0,4), 32,1, PHDR (20,4), 16,9, PAD2, PHDR (end,0)) },
    { "other-case-mu", XCDR1, OK, OK, 1, 9, CDR (PHDR (0,4), 32,1, PHDR (mu | 20,4), 16,9, PAD2, PHDR (end,0)) },
    { "unknown", XCDR1, OK, OK, 1, 9, CDR (PHDR (0,4), 32,1, PHDR (99,4), 16,9, PAD2, PHDR (end,0)) },
    { "unknown-mu", XCDR1, OK, OK, 1, 9, CDR (PHDR (0,4), 32,1, PHDR (mu | 99,4), 16,9, PAD2, PHDR (end,0)) },
    { "unknown-ext", XCDR1, OK, OK, 1, 9, CDR (PHDR (0,4), 32,1, PHDR_EXT (0x10000,4), 16,9, PAD2, PHDR (end,0)) },
    { "unknown-ext-mu", XCDR1, OK, OK, 1, 9, CDR (PHDR (0,4), 32,1, PHDR_EXT (lmu | 0x10000,4), 16,9, PAD2, PHDR (end,0)) },
    /* only the short form reserves 0x3F03 and up */
    { "ignore-ext", XCDR1, OK, OK, 1, 9, CDR (PHDR (0,4), 32,1, PHDR_EXT (0x3F03,4), 16,9, PAD2, PHDR (end,0)) },
    { "reserved-ext", XCDR1, OK, OK, 1, 9, CDR (PHDR (0,4), 32,1, PHDR_EXT (0x3F04,4), 16,9, PAD2, PHDR (end,0)) },
    /* ids that cannot be member ids: skipped, and the case is absent */
    { "no-case", XCDR1, OK, OK, 1, 0, CDR (PHDR (0,4), 32,1, PHDR (end,0)) },
    { "ignore", XCDR1, OK, ERR, 1, 0, CDR (PHDR (0,4), 32,1, PHDR (0x3F03,4), 16,9, PAD2, PHDR (end,0)) },
    { "ignore-mu", XCDR1, ERR, ERR, 0, 0, CDR (PHDR (0,4), 32,1, PHDR (mu | 0x3F03,4), 16,9, PAD2, PHDR (end,0)) },
    { "reserved", XCDR1, OK, ERR, 1, 0, CDR (PHDR (0,4), 32,1, PHDR (0x3F04,4), 16,9, PAD2, PHDR (end,0)) },
    { "reserved-mu", XCDR1, ERR, ERR, 0, 0, CDR (PHDR (0,4), 32,1, PHDR (mu | 0x3F04,4), 16,9, PAD2, PHDR (end,0)) },
    { "reserved-last", XCDR1, OK, ERR, 1, 0, CDR (PHDR (0,4), 32,1, PHDR (0x3FFF,4), 16,9, PAD2, PHDR (end,0)) },
    { "reserved-last-mu", XCDR1, ERR, ERR, 0, 0, CDR (PHDR (0,4), 32,1, PHDR (mu | 0x3FFF,4), 16,9, PAD2, PHDR (end,0)) },
    { "impl-ext", XCDR1, OK, ERR, 1, 0, CDR (PHDR (0,4), 32,1, PHDR (ie | 10,4), 16,9, PAD2, PHDR (end,0)) },
    { "impl-ext-mu", XCDR1, ERR, ERR, 0, 0, CDR (PHDR (0,4), 32,1, PHDR (ie | mu | 10,4), 16,9, PAD2, PHDR (end,0)) },
    { "impl-ext-long", XCDR1, OK, ERR, 1, 0, CDR (PHDR (0,4), 32,1, PHDR_EXT (lie | 10,4), 16,9, PAD2, PHDR (end,0)) },
    { "impl-ext-long-mu", XCDR1, ERR, ERR, 0, 0, CDR (PHDR (0,4), 32,1, PHDR_EXT (lie | lmu | 10,4), 16,9, PAD2, PHDR (end,0)) },
    { "skipped-then-end", XCDR1, OK, ERR, 1, 0, CDR (PHDR (0,4), 32,1, PHDR (0x3F03,0), PHDR (0x3F04,4), 32,9, PHDR (ie | 10,4), 16,9, PAD2, PHDR_EXT (lie | 10,0), PHDR (end,0)) },
    /* a parameter that cannot carry a member before or after the case */
    { "ignore-then-case", XCDR1, OK, ERR, 1, 9, CDR (PHDR (0,4), 32,1, PHDR (0x3F03,4), 16,7, PAD2, PHDR (10,4), 16,9, PAD2, PHDR (end,0)) },
    { "ignore-mu-then-case", XCDR1, ERR, ERR, 0, 0, CDR (PHDR (0,4), 32,1, PHDR (mu | 0x3F03,4), 16,7, PAD2, PHDR (10,4), 16,9, PAD2, PHDR (end,0)) },
    { "skipped-then-case", XCDR1, OK, ERR, 1, 9, CDR (PHDR (0,4), 32,1, PHDR (0x3F04,0), PHDR (ie | 10,4), 16,7, PAD2, PHDR_EXT (lie | 10,4), 16,7, PAD2, PHDR (20,4), 16,9, PAD2, PHDR (end,0)) },
    { "case-then-ignore", XCDR1, OK, ERR, 1, 9, CDR (PHDR (0,4), 32,1, PHDR (10,4), 16,9, PAD2, PHDR (0x3F03,4), 16,7, PAD2, PHDR (end,0)) },
    { "case-then-ignore-mu", XCDR1, ERR, ERR, 0, 0, CDR (PHDR (0,4), 32,1, PHDR (10,4), 16,9, PAD2, PHDR (mu | 0x3F03,4), 16,7, PAD2, PHDR (end,0)) },
    /* a second case, or a case with the id of the discriminator */
    { "two-cases", XCDR1, ERR, ERR, 0, 0, CDR (PHDR (0,4), 32,1, PHDR (10,4), 16,9, PAD2, PHDR (20,4), 16,7, PAD2, PHDR (end,0)) },
    { "two-cases-same-id", XCDR1, ERR, ERR, 0, 0, CDR (PHDR (0,4), 32,1, PHDR (10,4), 16,9, PAD2, PHDR (10,4), 16,7, PAD2, PHDR (end,0)) },
    { "case-id-0", XCDR1, ERR, ERR, 0, 0, CDR (PHDR (0,4), 32,1, PHDR (0,4), 16,9, PAD2, PHDR (end,0)) },
    /* the discriminator must come first */
    { "ignore-then-disc", XCDR1, ERR, ERR, 0, 0, CDR (PHDR (0x3F03,4), 32,1, PHDR (0,4), 32,1, PHDR (10,4), 16,9, PAD2, PHDR (end,0)) },
    /* without a case for the discriminator, the case is an unknown member */
    { "no-reader-case", XCDR1, OK, ERR, 3, 0, CDR (PHDR (0,4), 32,3, PHDR (10,4), 16,9, PAD2, PHDR (end,0)) },
    { "no-reader-case-mu", XCDR1, ERR, ERR, 0, 0, CDR (PHDR (0,4), 32,3, PHDR (mu | 10,4), 16,9, PAD2, PHDR (end,0)) },
    { "no-reader-case-ignore", XCDR1, OK, ERR, 3, 0, CDR (PHDR (0,4), 32,3, PHDR (0x3F03,4), 16,9, PAD2, PHDR (end,0)) },
    { "no-reader-case-none", XCDR1, OK, OK, 3, 0, CDR (PHDR (0,4), 32,3, PHDR (end,0)) },
    { "no-reader-case-two", XCDR1, ERR, ERR, 0, 0, CDR (PHDR (0,4), 32,3, PHDR (10,4), 16,9, PAD2, PHDR (20,4), 16,7, PAD2, PHDR (end,0)) },

    { "case", XCDR2, OK, OK, 1, 9, CDR (DHDR (EMH (2,0), 32,1, EMH (1,10), 16,9)) },
    { "case-mu", XCDR2, OK, OK, 1, 9, CDR (DHDR (EMH (2,0), 32,1, EMH (1,emu | 10), 16,9)) },
    { "other-case", XCDR2, OK, OK, 1, 9, CDR (DHDR (EMH (2,0), 32,1, EMH (1,20), 16,9)) },
    { "other-case-mu", XCDR2, OK, OK, 1, 9, CDR (DHDR (EMH (2,0), 32,1, EMH (1,emu | 20), 16,9)) },
    { "unknown", XCDR2, OK, OK, 1, 9, CDR (DHDR (EMH (2,0), 32,1, EMH (1,99), 16,9)) },
    { "unknown-mu", XCDR2, OK, OK, 1, 9, CDR (DHDR (EMH (2,0), 32,1, EMH (1,emu | 99), 16,9)) },
    { "ignore", XCDR2, OK, OK, 1, 9, CDR (DHDR (EMH (2,0), 32,1, EMH (1,0x3F03), 16,9)) },
    { "ignore-mu", XCDR2, OK, OK, 1, 9, CDR (DHDR (EMH (2,0), 32,1, EMH (1,emu | 0x3F03), 16,9)) },
    { "reserved", XCDR2, OK, OK, 1, 9, CDR (DHDR (EMH (2,0), 32,1, EMH (1,0x3F04), 16,9)) },
    { "high-id", XCDR2, OK, OK, 1, 9, CDR (DHDR (EMH (2,0), 32,1, EMH (1,0x0FFFFFFF), 16,9)) },
    { "no-case", XCDR2, OK, OK, 1, 0, CDR (DHDR (EMH (2,0), 32,1)) },
    { "two-cases", XCDR2, ERR, ERR, 0, 0, CDR (DHDR (EMH (2,0), 32,1, EMH (1,99), 16,7, PAD2, EMH (1,10), 16,9)) },
    { "case-id-0", XCDR2, ERR, ERR, 0, 0, CDR (DHDR (EMH (2,0), 32,1, EMH (1,0), 16,9)) },
    { "no-reader-case", XCDR2, OK, ERR, 3, 0, CDR (DHDR (EMH (2,0), 32,3, EMH (1,10), 16,9)) },
    { "no-reader-case-mu", XCDR2, ERR, ERR, 0, 0, CDR (DHDR (EMH (2,0), 32,3, EMH (1,emu | 10), 16,9)) },
    { "no-reader-case-none", XCDR2, OK, OK, 3, 0, CDR (DHDR (EMH (2,0), 32,3)) }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    const uint32_t flags[] = { DDS_STREAM_NORMALIZE_FLAG_NONE, DDS_STREAM_NORMALIZE_FLAG_REFUSE_MISSING, DDS_STREAM_NORMALIZE_FLAG_REFUSE_UNKNOWN };
    for (size_t k = 0; k < sizeof (flags) / sizeof (flags[0]); k++)
    {
      const enum dds_stream_normalize_result exp = (k < 2) ? tests[i].normal : tests[i].refuse_unknown;
      CdrStreamUnionCaseId_t s;
      memset (&s, 0, sizeof (s));
      char buf[100];
      const enum dds_stream_normalize_result res = case_id_normalize_read (&desc, tests[i].xcdr_version, tests[i].cdrsize, tests[i].cdr, flags[k], &s, buf, sizeof (buf));
      tprintf ("%s xcdr%d flags %"PRIx32": %d %s\n", tests[i].name, tests[i].xcdr_version == XCDR1 ? 1 : 2, flags[k], (int) res, buf);
      CU_ASSERT_EQ (res, exp);
      if (res == DDS_STREAM_NORMALIZE_SUCCESS)
      {
        CU_ASSERT_EQ (s.v._d, tests[i].d);
        if (tests[i].d == 1)
          CU_ASSERT_EQ (s.v._u.a, tests[i].a);
        /* printing shows the case only if the data have it */
        char exp_buf[100];
        if (tests[i].a != 0)
          (void) snprintf (exp_buf, sizeof (exp_buf), "{{%"PRId32":%"PRId16"}}", tests[i].d, tests[i].a);
        else
          (void) snprintf (exp_buf, sizeof (exp_buf), "{{%"PRId32":}}", tests[i].d);
        CU_ASSERT_STREQ (buf, exp_buf);
        dds_stream_free_sample (&s, a, desc.ops.ops);
      }
    }
  }

  /* A skipped parameter leaves the case absent, and so data in which the
     discriminator selects a case with an infinite default value are
     refused, while the other case gets its default value. The id of the
     case in the data does not matter. */
  const struct {
    const char *name;
    enum dds_cdr_enc_version xcdr_version;
    enum dds_stream_normalize_result normal;
    int32_t x; /* the case value read, 0 for the default */
    uint32_t cdrsize;
    const uint8_t *cdr;
  } rtests[] = {
    { "no-case-infinite", XCDR1, ERR, 0, CDR (PHDR (0,4), 8,0, PAD3, PHDR (end,0)) },
    { "ignore-infinite", XCDR1, ERR, 0, CDR (PHDR (0,4), 8,0, PAD3, PHDR (0x3F03,4), 32,9, PHDR (end,0)) },
    { "reserved-infinite", XCDR1, ERR, 0, CDR (PHDR (0,4), 8,0, PAD3, PHDR (0x3F04,4), 32,9, PHDR (end,0)) },
    { "impl-ext-infinite", XCDR1, ERR, 0, CDR (PHDR (0,4), 8,0, PAD3, PHDR (ie | 1,4), 32,9, PHDR (end,0)) },
    { "impl-ext-long-infinite", XCDR1, ERR, 0, CDR (PHDR (0,4), 8,0, PAD3, PHDR_EXT (lie | 1,4), 32,9, PHDR (end,0)) },
    { "no-case-finite", XCDR1, OK, 0, CDR (PHDR (0,4), 8,1, PAD3, PHDR (end,0)) },
    { "ignore-finite", XCDR1, OK, 0, CDR (PHDR (0,4), 8,1, PAD3, PHDR (0x3F03,4), 32,9, PHDR (end,0)) },
    { "case-finite", XCDR1, OK, 9, CDR (PHDR (0,4), 8,1, PAD3, PHDR (2,4), 32,9, PHDR (end,0)) },
    { "other-case-finite", XCDR1, OK, 9, CDR (PHDR (0,4), 8,1, PAD3, PHDR (1,4), 32,9, PHDR (end,0)) },
    { "unknown-finite", XCDR1, OK, 9, CDR (PHDR (0,4), 8,1, PAD3, PHDR (99,4), 32,9, PHDR (end,0)) },
    { "ignore-then-case-finite", XCDR1, OK, 9, CDR (PHDR (0,4), 8,1, PAD3, PHDR (0x3F03,4), 32,7, PHDR (2,4), 32,9, PHDR (end,0)) },
    { "no-case-infinite", XCDR2, ERR, 0, CDR (DHDR (EMH (0,0), 8,0)) },
    { "no-case-finite", XCDR2, OK, 0, CDR (DHDR (EMH (0,0), 8,1)) },
    { "case-finite", XCDR2, OK, 9, CDR (DHDR (EMH (0,0), 8,1, PAD3, EMH (2,2), 32,9)) },
    { "other-case-finite", XCDR2, OK, 9, CDR (DHDR (EMH (0,0), 8,1, PAD3, EMH (2,1), 32,9)) },
    { "unknown-finite", XCDR2, OK, 9, CDR (DHDR (EMH (0,0), 8,1, PAD3, EMH (2,99), 32,9)) }
  };
  for (size_t i = 0; i < sizeof (rtests) / sizeof (rtests[0]); i++)
  {
    CdrStreamUnionCaseId_tr s;
    memset (&s, 0, sizeof (s));
    char buf[100];
    const enum dds_stream_normalize_result res = case_id_normalize_read (&rdesc, rtests[i].xcdr_version, rtests[i].cdrsize, rtests[i].cdr, DDS_STREAM_NORMALIZE_FLAG_NONE, &s, buf, sizeof (buf));
    tprintf ("%s xcdr%d: %d %s\n", rtests[i].name, rtests[i].xcdr_version == XCDR1 ? 1 : 2, (int) res, buf);
    CU_ASSERT_EQ (res, rtests[i].normal);
    if (res == DDS_STREAM_NORMALIZE_SUCCESS)
    {
      CU_ASSERT (s.v._d);
      CU_ASSERT_EQ (s.v._u.x, rtests[i].x);
      CU_ASSERT_STREQ (buf, rtests[i].x ? "{{1:9}}" : "{{1:}}");
      dds_stream_free_sample (&s, a, rdesc.ops.ops);
    }
  }

  dds_cdrstream_desc_fini (&desc, a);
  dds_cdrstream_desc_fini (&rdesc, a);
}

/* A descriptor that is not initialized, such as one that idlc generates
   with -f cdrstream-desc, has no metadata, which validating and reading
   then compute, such as where a default value is infinite. Mutable unions
   need no member ids. */
CU_Test (ddsc_cdrstream, uninitialized_descriptor)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  const uint16_t end = DDS_XCDR1_PL_SHORT_PID_LIST_END;
  const struct dds_cdrstream_desc desc = {
    .size = sizeof (CdrStreamUnionCaseId_t), .align = dds_alignof (CdrStreamUnionCaseId_t),
    .flagset = CdrStreamUnionCaseId_t_desc.m_flagset,
    .ops = { .nops = CdrStreamUnionCaseId_t_desc.m_nops, .ops = (uint32_t *) CdrStreamUnionCaseId_t_desc.m_ops }
  };
  const struct dds_cdrstream_desc rdesc = {
    .size = sizeof (CdrStreamUnionCaseId_tr), .align = dds_alignof (CdrStreamUnionCaseId_tr),
    .flagset = CdrStreamUnionCaseId_tr_desc.m_flagset,
    .ops = { .nops = CdrStreamUnionCaseId_tr_desc.m_nops, .ops = (uint32_t *) CdrStreamUnionCaseId_tr_desc.m_ops }
  };
  const enum dds_stream_normalize_result OK = DDS_STREAM_NORMALIZE_SUCCESS, ERR = DDS_STREAM_NORMALIZE_ERROR;
  const struct {
    const char *name;
    const struct dds_cdrstream_desc *desc;
    enum dds_cdr_enc_version xcdr_version;
    enum dds_stream_normalize_result normal;
    int32_t value; /* the case value read, 0 for the default */
    const char *printed;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    { "case", &desc, XCDR1, OK, 9, "{{1:9}}", CDR (PHDR (0,4), 32,1, PHDR (10,4), 16,9, PAD2, PHDR (end,0)) },
    { "other-case", &desc, XCDR1, OK, 9, "{{1:9}}", CDR (PHDR (0,4), 32,1, PHDR (20,4), 16,9, PAD2, PHDR (end,0)) },
    { "ignore", &desc, XCDR1, OK, 0, "{{1:}}", CDR (PHDR (0,4), 32,1, PHDR (0x3F03,4), 16,9, PAD2, PHDR (end,0)) },
    { "case", &desc, XCDR2, OK, 9, "{{1:9}}", CDR (DHDR (EMH (2,0), 32,1, EMH (1,10), 16,9)) },
    { "other-case", &desc, XCDR2, OK, 9, "{{1:9}}", CDR (DHDR (EMH (2,0), 32,1, EMH (1,20), 16,9)) },
    { "no-case-infinite", &rdesc, XCDR1, ERR, 0, "", CDR (PHDR (0,4), 8,0, PAD3, PHDR (end,0)) },
    { "ignore-infinite", &rdesc, XCDR1, ERR, 0, "", CDR (PHDR (0,4), 8,0, PAD3, PHDR (0x3F03,4), 32,9, PHDR (end,0)) },
    { "case-finite", &rdesc, XCDR1, OK, 9, "{{1:9}}", CDR (PHDR (0,4), 8,1, PAD3, PHDR (2,4), 32,9, PHDR (end,0)) },
    { "no-case-infinite", &rdesc, XCDR2, ERR, 0, "", CDR (DHDR (EMH (0,0), 8,0)) },
    { "case-finite", &rdesc, XCDR2, OK, 9, "{{1:9}}", CDR (DHDR (EMH (0,0), 8,1, PAD3, EMH (2,2), 32,9)) }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    union { CdrStreamUnionCaseId_t t; CdrStreamUnionCaseId_tr tr; } s;
    memset (&s, 0, sizeof (s));
    char buf[100];
    const enum dds_stream_normalize_result res = case_id_normalize_read (tests[i].desc, tests[i].xcdr_version, tests[i].cdrsize, tests[i].cdr, DDS_STREAM_NORMALIZE_FLAG_NONE, &s, buf, sizeof (buf));
    tprintf ("%s xcdr%d: %d %s\n", tests[i].name, tests[i].xcdr_version == XCDR1 ? 1 : 2, (int) res, buf);
    CU_ASSERT_EQ (res, tests[i].normal);
    CU_ASSERT_STREQ (buf, tests[i].printed);
    if (res == DDS_STREAM_NORMALIZE_SUCCESS)
    {
      if (tests[i].desc == &desc)
        CU_ASSERT_EQ (s.t.v._u.a, tests[i].value);
      else
        CU_ASSERT_EQ (s.tr.v._u.x, tests[i].value);
      dds_stream_free_sample (&s, a, tests[i].desc->ops.ops);
    }
  }
}

#undef EMH
#undef D

static bool eq_CdrStreamTryconstruct_t1 (const void *va, const void *vb)
{
  const CdrStreamTryconstruct_t1 *a = va;
  const CdrStreamTryconstruct_t1 *b = vb;
  return a->f1 == b->f1 && a->f2 == b->f2 && a->f3 == b->f3 && strcmp (a->f4, b->f4) == 0;
}

static bool eq_CdrStreamTryconstruct_t2 (const void *va, const void *vb)
{
  const CdrStreamTryconstruct_t2 *a = va;
  const CdrStreamTryconstruct_t2 *b = vb;
  return strcmp (a->f1, b->f1) == 0 && strcmp (a->f2, b->f2) == 0 && strcmp (a->f3, b->f3) == 0 && strcmp (a->f4, b->f4) == 0;
}

static bool eq_CdrStreamTryconstruct_t3 (const void *va, const void *vb)
{
  const CdrStreamTryconstruct_t3 *a = va;
  const CdrStreamTryconstruct_t3 *b = vb;
  return wcscmp (a->f1, b->f1) == 0 && wcscmp (a->f2, b->f2) == 0 && wcscmp (a->f3, b->f3) == 0 && wcscmp (a->f4, b->f4) == 0;
}

CU_Test (ddsc_cdrstream, wstring_byte_order)
{
  // Three bounded strings followed by an unbounded string. U+1F680 uses
  // the UTF-16 surrogate pair D83D DE80 on the wire.
  const CdrStreamTryconstruct_t3 sample = { L"\u03a9", L"\U0001f680", L"", L"\u03a9\U0001f680" };
  static const uint8_t expected[2][30] = {
    { 2,0,0,0, 0xa9,0x03, 0,0, 4,0,0,0, 0x3d,0xd8,0x80,0xde, 0,0,0,0,
      6,0,0,0, 0xa9,0x03,0x3d,0xd8,0x80,0xde },
    { 0,0,0,2, 0x03,0xa9, 0,0, 0,0,0,4, 0xd8,0x3d,0xde,0x80, 0,0,0,0,
      0,0,0,6, 0x03,0xa9,0xd8,0x3d,0xde,0x80 }
  };
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamTryconstruct_t3_desc), DDS_RETCODE_OK);
  const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
  for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
  {
    dds_ostreamLE_t le;
    dds_ostreamBE_t be;
    dds_ostreamLE_init (&le, &dds_cdrstream_default_allocator, 0, versions[v]);
    dds_ostreamBE_init (&be, &dds_cdrstream_default_allocator, 0, versions[v]);
    CU_ASSERT_FATAL (dds_stream_write_sampleLE (&le, &dds_cdrstream_default_allocator, &sample, &desc));
    CU_ASSERT_FATAL (dds_stream_write_sampleBE (&be, &dds_cdrstream_default_allocator, &sample, &desc));
    dds_ostream_t * const streams[] = { &le.x, &be.x };
    for (size_t i = 0; i < sizeof (streams) / sizeof (streams[0]); i++)
    {
      dds_ostream_t *os = streams[i];
      CU_ASSERT_MEMEQ (os->m_buffer, os->m_index, expected[i], sizeof (expected[i]));
      const bool swap = i == 0 ? DDSRT_ENDIAN == DDSRT_BIG_ENDIAN : DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN;
      dds_istream_t is;
      uint32_t actual_size;
      CU_ASSERT_EQ_FATAL (dds_stream_normalize_to_istream (&is, os->m_buffer, os->m_index, swap,
        versions[v], &desc, false, &actual_size), DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ_FATAL (actual_size, os->m_index);
      CdrStreamTryconstruct_t3 decoded = { 0 };
      dds_stream_read_sample (&is, &decoded, &dds_cdrstream_default_allocator, &desc);
      CU_ASSERT (eq_CdrStreamTryconstruct_t3 (&sample, &decoded));
      dds_stream_free_sample (&decoded, &dds_cdrstream_default_allocator, desc.ops.ops);
    }
    dds_ostreamBE_fini (&be, &dds_cdrstream_default_allocator);
    dds_ostreamLE_fini (&le, &dds_cdrstream_default_allocator);
  }
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

static bool eq_CdrStreamTryconstruct_t456 (const void *va, const void *vb)
{
  // t4, t5, t6 are the same except for try construct
  const CdrStreamTryconstruct_t4 *a = va;
  const CdrStreamTryconstruct_t4 *b = vb;
  if (a->f1._length != b->f1._length)
    return false;
  if (a->f1._length > 0 && memcmp (a->f1._buffer, b->f1._buffer, a->f1._length) != 0)
    return false;
  if (a->f2._length != b->f2._length)
    return false;
  if (a->f2._length > 0 && memcmp (a->f2._buffer, b->f2._buffer, a->f2._length) != 0)
    return false;
  if (a->f3._length != b->f3._length)
    return false;
  for (size_t i = 0; i < a->f3._length; i++)
    if (strcmp (a->f3._buffer[i], b->f3._buffer[i]) != 0)
      return false;
  if (a->f4._length != b->f4._length)
    return false;
  for (size_t i = 0; i < a->f4._length; i++)
    if (strcmp (a->f4._buffer[i], b->f4._buffer[i]) != 0)
      return false;
  if (a->f5._length != b->f5._length)
    return false;
  for (size_t i = 0; i < a->f5._length; i++)
    if (strcmp (a->f5._buffer[i], b->f5._buffer[i]) != 0)
      return false;
  if (strcmp (a->f6, b->f6) != 0)
    return false;
  return true;
}

static bool eq_CdrStreamTryconstruct_t4 (const void *va, const void *vb)
{
  return eq_CdrStreamTryconstruct_t456 (va, vb);
}

static bool eq_CdrStreamTryconstruct_t5 (const void *va, const void *vb)
{
  return eq_CdrStreamTryconstruct_t456 (va, vb);
}

static bool eq_CdrStreamTryconstruct_t6 (const void *va, const void *vb)
{
  return eq_CdrStreamTryconstruct_t456 (va, vb);
}

static bool eq_CdrStreamTryconstruct_t8 (const void *va, const void *vb)
{
  const CdrStreamTryconstruct_t8 *a = va;
  const CdrStreamTryconstruct_t8 *b = vb;
  return a->f1 == b->f1 && a->f2 == b->f2 && a->f3 == b->f3 && a->f4 == b->f4 && strcmp (a->f5, b->f5) == 0;
}

#define D(n) (&CdrStreamTryconstruct_##n##_desc), eq_CdrStreamTryconstruct_##n
#define X(n, ...) (&(CdrStreamTryconstruct_##n){ __VA_ARGS__ })
#define X_ERROR ((const void *) 1)
#define X_DISCARD ((const void *) 2)
#define ena2 CdrStreamTryconstruct_ena2
#define E1a CdrStreamTryconstruct_E1a
#define E2a CdrStreamTryconstruct_E2a
typedef char str3[4];

static dds_istream_t normalize_to_istream_poison_stream (void)
{
  static const unsigned char sentinel;
  return (dds_istream_t) {
    .m_buffer = &sentinel,
    .m_size = UINT32_MAX,
    .m_index = UINT32_MAX,
    .m_xcdr_version = XCDR1
  };
}

static void assert_normalize_to_istream_empty_stream (const dds_istream_t *is, enum dds_cdr_enc_version xcdr_version)
{
  CU_ASSERT_FATAL (is->m_buffer == NULL);
  CU_ASSERT_EQ_FATAL (is->m_size, 0);
  CU_ASSERT_EQ_FATAL (is->m_index, 0);
  CU_ASSERT_EQ_FATAL (is->m_xcdr_version, xcdr_version);
}

static void assert_normalize_to_istream_t1_xcdr (dds_istream_t *is, const unsigned char *buffer, uint32_t size, const struct dds_cdrstream_desc *desc)
{
  CU_ASSERT_FATAL (is->m_buffer == buffer);
  CU_ASSERT_EQ_FATAL (is->m_size, size);
  CU_ASSERT_EQ_FATAL (is->m_index, 0);
  CU_ASSERT_EQ_FATAL (is->m_xcdr_version, XCDR2);

  CdrStreamTryconstruct_t1 sample = { 0 };
  dds_stream_read_sample (is, &sample, &dds_cdrstream_default_allocator, desc);
  CU_ASSERT_EQ_FATAL (is->m_index, is->m_size);
  CU_ASSERT_EQ_FATAL (sample.f1, CdrStreamTryconstruct_E1f);
  CU_ASSERT_EQ_FATAL (sample.f2, CdrStreamTryconstruct_E1a);
  CU_ASSERT_EQ_FATAL (sample.f3, CdrStreamTryconstruct_E1a);
  CU_ASSERT_FATAL (strcmp (sample.f4, "1a") == 0);
  dds_stream_free_sample (&sample, &dds_cdrstream_default_allocator, desc->ops.ops);
}

CU_Test (ddsc_cdrstream, tryconstruct)
{
  const struct test {
    const struct dds_topic_descriptor *desc;
    bool (*eq) (const void *va, const void *vb);
    const void *expected;
    uint32_t xcdr2size;
    const uint8_t *xcdr2;
  } tests[] = {
    { D(t1), X(t1, 0,0,0,"1a"), CDR(32,0, 32,0, 32,0, STR('1','a')) },
    { D(t1), X_ERROR, CDR(32,2, 32,0, 32,0, STR('1','b')) },
    { D(t1), X_DISCARD, CDR(32,0, 32,2, 32,0, STR('1','c')) },
    { D(t1), X(t1, 0,0,0,"1d"), CDR(32,0, 32,0, 32,2, STR('1','d')) },
    // r2
    { D(t2), X(t2, "a","b","c","2a"), CDR(STR('a'), PAD2, STR('b'), PAD2, STR('c'), PAD2, STR('2','a')) },
    { D(t2), X_DISCARD, CDR(STR('a','b','c','d'), PAD3, STR('e'), PAD2, STR('f'), PAD2, STR('2','b')) },
    { D(t2), X(t2, "a","bcd","f","2c"), CDR(STR('a'), PAD2, STR('b','c','d','e'), PAD3, STR('f'), PAD2, STR('2','c')) },
    { D(t2), X(t2, "a","b","","2d"), CDR(STR('a'), PAD2, STR('b'), PAD2, STR ('c','d','e','f'), PAD3, STR('2','d')) },
    // t3
    { D(t3), X(t3, L"a",L"b",L"c",L"3a"), CDR(WSTR(L'a'), PAD2, WSTR(L'b'), PAD2, WSTR(L'c'), PAD2, WSTR(L'3',L'a')) },
    { D(t3), X_DISCARD, CDR(WSTR(L'a',L'b',L'c',L'd'), WSTR(L'e'), PAD2, WSTR(L'f'), PAD2, WSTR(L'3',L'b')) },
    { D(t3), X(t3, L"a",L"bcd",L"f",L"3c"), CDR(WSTR(L'a'), PAD2, WSTR(L'b',L'c',L'd',L'e'), WSTR(L'f'), PAD2, WSTR(L'3',L'c')) },
    { D(t3), X(t3, L"a",L"b",L"",L"3d"), CDR(WSTR(L'a'), PAD2, WSTR(L'b'), PAD2, WSTR (L'c',L'd',L'e',L'f'), WSTR(L'3',L'd')) },
    // t4 (sequence try-construct = discard)
    { D(t4), X(t4, CSEQ0,CSEQ0,CSEQ0,CSEQ0,CSEQ0, "4a"), CDR(DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,0), STR('4','a')) },
    { D(t4), X(t4, CSEQ(ena2,E2a),CSEQ(ena2,E2a),CSEQ0,CSEQ0,CSEQ0, "4b"),
      CDR(DHDR(32,1, 32,(int)E2a), DHDR(32,1, 32,(int)E2a), DHDR(32,0), DHDR(32,0), DHDR(32,0), STR('4','b')) },
    { D(t4), X_DISCARD, // oversize sequence f1
      CDR(DHDR(32,4, 32,0,32,0,32,0,32,0), DHDR(32,1, 32,1), DHDR(32,0), DHDR(32,0), DHDR(32,0), STR('4','c')) },
    { D(t4), X_DISCARD, // out-of-range enum f1
      CDR(DHDR(32,1, 32,4), DHDR(32,1, 32,1), DHDR(32,0), DHDR(32,0), DHDR(32,0), STR('4','d')) },
    { D(t4), X(t4, CSEQ(ena2,E2a),CSEQ(ena2,E1a),CSEQ0,CSEQ0,CSEQ0, "4e"), // f2 -> use_default
      CDR(DHDR(32,1, 32,1), DHDR(32,1, 32,4), DHDR(32,0), DHDR(32,0), DHDR(32,0), STR('4','e')) },
    { D(t4), X_DISCARD, // oversize sequence f2
      CDR(DHDR(32,1, 32,1), DHDR(32,4, 32,0,32,0,32,0), DHDR(32,0), DHDR(32,0), DHDR(32,0), STR('4','f')) },
    { D(t4), X(t4, CSEQ0,CSEQ0,CSEQ(str3,"a"), CSEQ0, CSEQ0, "4g"), // f3 ok
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,1, STR('a')), PAD2, DHDR(32,0), DHDR(32,0), STR('4','g')) },
    { D(t4), X_DISCARD, // f3 oversize
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,1, STR('a','b','c','d')), PAD3, DHDR(32,0), DHDR(32,0), STR('4','h')) },
    { D(t4), X(t4, CSEQ0,CSEQ0,CSEQ0, CSEQ(str3,"a"), CSEQ0, "4i"), // f4 ok
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,1, STR('a')), PAD2, DHDR(32,0), STR('4','i')) },
    { D(t4), X(t4, CSEQ0,CSEQ0,CSEQ0, CSEQ(str3,"abc"), CSEQ0, "4j"), // f4 -> trim
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,1, STR('a','b','c','d')), PAD3, DHDR(32,0), STR('4','j')) },
    { D(t4), X(t4, CSEQ0,CSEQ0,CSEQ0, CSEQ0, CSEQ(str3,"a"), "4k"), // f5 ok
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,1, STR('a')), PAD2, STR('4','k')) },
    { D(t4), X(t4, CSEQ0,CSEQ0,CSEQ0, CSEQ0, CSEQ(str3,""), "4l"), // f5 -> use_default
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,1, STR('a','b','c','d')), PAD3, STR('4','l')) },
    // t5 (sequence try-construct = trim)
    { D(t5), X(t5, CSEQ(ena2, E2a,E1a,E2a), CSEQ0, CSEQ0, CSEQ0, CSEQ0, "5a"), // oversize seq f1
      CDR(DHDR(32,4, 32,1,32,0,32,1,32,0), DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,0), STR('5','a')) },
    { D(t5), X_DISCARD, // out-of-range enum f1 beyond bound
      CDR(DHDR(32,4, 32,1,32,0,32,1,32,4), DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,0), STR('5','b')) },
    { D(t5), X(t5, CSEQ0, CSEQ(ena2, E2a,E1a,E2a), CSEQ0, CSEQ0, CSEQ0, "5c"), // like 5b but f2 (use-default)
      CDR(DHDR(32,0), DHDR(32,4, 32,1,32,0,32,1,32,4), DHDR(32,0), DHDR(32,0), DHDR(32,0), STR('5','c')) },
    { D(t5), X(t5, CSEQ0, CSEQ0, CSEQ(str3, "a","b","c"), CSEQ0, CSEQ0, "5d"), // oversize seq f3
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,4, STR('a'),PAD2,STR('b'),PAD2,STR('c'),PAD2,STR('d')), PAD2, DHDR(32,0), DHDR(32,0), STR('5','d')) },
    { D(t5), X_DISCARD, // f3 w oversize str
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,1, STR('a','b','c','d')), PAD3, DHDR(32,0), DHDR(32,0), STR('5','e')) },
    { D(t5), X_DISCARD, // f3 w oversize str beyond bound
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,4, STR('a'),PAD2,STR('b'),PAD2,STR('c'),PAD2,STR('a','b','c','d')),
          PAD3, DHDR(32,0), DHDR(32,0), STR('5','f')) },
    { D(t5), X_DISCARD, // 5f rotated: where the oversize str is must not matter
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,4, STR('a','b','c','d'),PAD3,STR('a'),PAD2,STR('b'),PAD2,STR('c')),
          PAD2, DHDR(32,0), DHDR(32,0), STR('5','k')) },
    { D(t5), X(t5, CSEQ0, CSEQ0, CSEQ0, CSEQ(str3, "abc"), CSEQ0, "5g"), // f4 w oversize str (use default)
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,1, STR('a','b','c','d')), PAD3, DHDR(32,0), STR('5','g')) },
    { D(t5), X(t5, CSEQ0, CSEQ0, CSEQ0, CSEQ(str3, "a","b","c"), CSEQ0, "5h"), // f4 w oversize str beyond bound
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,4, STR('a'),PAD2,STR('b'),PAD2,STR('c'),PAD2,STR('a','b','c','d')),
          PAD3, DHDR(32,0), STR('5','h')) },
    { D(t5), X(t5, CSEQ0, CSEQ0, CSEQ0, CSEQ0, CSEQ(str3, ""), "5i"), // f5 w oversize str (use default)
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,1, STR('a','b','c','d')), PAD3, STR('5','i')) },
    { D(t5), X(t5, CSEQ0, CSEQ0, CSEQ0, CSEQ0, CSEQ(str3, "a","b","c"), "5j"), // f5 w oversize str beyond bound
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,4, STR('a'),PAD2,STR('b'),PAD2,STR('c'),PAD2,STR('a','b','c','d')),
          PAD3, STR('5','j')) },
    // t6 (sequence try-construct = use_default)
    { D(t6), X(t6, CSEQ0, CSEQ0, CSEQ0, CSEQ0, CSEQ0, "6a"), // oversize seq f1
      CDR(DHDR(32,4, 32,1,32,0,32,1,32,0), DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,0), STR('6','a')) },
    { D(t6), X(t6, CSEQ0, CSEQ0, CSEQ0, CSEQ0, CSEQ0, "6b"), // out-of-range enum f1 beyond bound: the sequence contains it
      CDR(DHDR(32,4, 32,1,32,0,32,1,32,4), DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,0), STR('6','b')) },
    { D(t6), X(t6, CSEQ0, CSEQ0, CSEQ0, CSEQ0, CSEQ0, "6c"), // like 5b but f2 (use-default)
      CDR(DHDR(32,0), DHDR(32,4, 32,1,32,0,32,1,32,4), DHDR(32,0), DHDR(32,0), DHDR(32,0), STR('6','c')) },
    { D(t6), X(t6, CSEQ0, CSEQ0, CSEQ0, CSEQ0, CSEQ0, "6d"), // oversize seq f3
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,4, STR('a'),PAD2,STR('b'),PAD2,STR('c'),PAD2,STR('d')), PAD2, DHDR(32,0), DHDR(32,0), STR('6','d')) },
    { D(t6), X(t6, CSEQ0, CSEQ0, CSEQ0, CSEQ0, CSEQ0, "6e"), // f3 w oversize str: the sequence contains it
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,1, STR('a','b','c','d')), PAD3, DHDR(32,0), DHDR(32,0), STR('6','e')) },
    { D(t6), X(t6, CSEQ0, CSEQ0, CSEQ0, CSEQ0, CSEQ0, "6f"), // f3 w oversize str beyond bound
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,4, STR('a'),PAD2,STR('b'),PAD2,STR('c'),PAD2,STR('a','b','c','d')),
          PAD3, DHDR(32,0), DHDR(32,0), STR('6','f')) },
    { D(t6), X(t6, CSEQ0, CSEQ0, CSEQ0, CSEQ(str3, "abc"), CSEQ0, "6g"), // f4 w oversize str (use default)
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,1, STR('a','b','c','d')), PAD3, DHDR(32,0), STR('6','g')) },
    { D(t6), X(t6, CSEQ0, CSEQ0, CSEQ0, CSEQ0, CSEQ0, "6h"), // f4 w oversize str beyond bound
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,4, STR('a'),PAD2,STR('b'),PAD2,STR('c'),PAD2,STR('a','b','c','d')),
          PAD3, DHDR(32,0), STR('6','h')) },
    { D(t6), X(t6, CSEQ0, CSEQ0, CSEQ0, CSEQ0, CSEQ(str3, ""), "6i"), // f5 w oversize str (use default)
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,1, STR('a','b','c','d')), PAD3, STR('6','i')) },
    { D(t6), X(t6, CSEQ0, CSEQ0, CSEQ0, CSEQ0, CSEQ0, "6j"), // f5 w oversize str beyond bound
      CDR(DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,0), DHDR(32,4, STR('a'),PAD2,STR('b'),PAD2,STR('c'),PAD2,STR('a','b','c','d')),
          PAD3, STR('6','j')) },
    // t8 (bitmask try-construct): outside the key an unknown bit is dropped,
    // whatever the try-construct setting (XTypes 1.3 Table 18)
    { D(t8), X(t8, 1,2,1,2,"8a"), CDR(8,1, 8,2, 8,1, 8,2, STR('8','a')) },
    { D(t8), X(t8, 1,2,1,2,"8b"), CDR(8,5, 8,2, 8,1, 8,2, STR('8','b')) }, // final bitmask f1, discard
    { D(t8), X(t8, 1,1,1,2,"8c"), CDR(8,1, 8,5, 8,1, 8,2, STR('8','c')) }, // final bitmask f2, use_default
    { D(t8), X(t8, 1,2,1,2,"8d"), CDR(8,1, 8,2, 8,5, 8,2, STR('8','d')) }, // appendable bitmask f3, discard
    { D(t8), X(t8, 1,2,1,1,"8e"), CDR(8,1, 8,2, 8,1, 8,5, STR('8','e')) }, // appendable bitmask f4, use_default
  };

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    struct test const * const test = &tests[i];
    tprintf("running test %"PRIu32" for desc %s\n", i, test->desc->m_typename);

    struct dds_cdrstream_desc desc;
    dds_cdrstream_desc_from_topic_desc (&desc, test->desc);
    assert (desc.ops.ops);

    unsigned char * const xcdr2 = ddsrt_memdup (test->xcdr2, test->xcdr2size);
    uint32_t act_size;
    const enum dds_stream_normalize_result norm_res = dds_stream_normalize (xcdr2, test->xcdr2size, false, XCDR2, &desc, false, &act_size);

    if (test->expected == X_ERROR)
      CU_ASSERT_EQ_FATAL (norm_res, DDS_STREAM_NORMALIZE_ERROR);
    else if (test->expected == X_DISCARD)
      CU_ASSERT_EQ_FATAL (norm_res, DDS_STREAM_NORMALIZE_DISCARD);
    else
    {
      CU_ASSERT_EQ_FATAL (norm_res, DDS_STREAM_NORMALIZE_SUCCESS);

      dds_istream_t is;
      dds_istream_init_well_formed (&is, act_size, xcdr2, XCDR2);

      void * const data = dds_alloc (desc.size);
      dds_stream_read (&is, data, &dds_cdrstream_default_allocator, desc.ops.ops);
      CU_ASSERT_EQ (is.m_index, is.m_size);
      CU_ASSERT_NEQ (test->eq (test->expected, data), 0);
      dds_stream_free_sample (data, &dds_cdrstream_default_allocator, desc.ops.ops);
      dds_free (data);

      dds_istream_init_well_formed (&is, act_size, xcdr2, XCDR2);
      char strbuf[1024];
      dds_stream_print_sample (&is, &desc, strbuf, sizeof (strbuf));
      tprintf ("print: %s\n", strbuf);
    }

    ddsrt_free (xcdr2);
    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}

CU_Test (ddsc_cdrstream, tryconstruct_wstring_trim_surrogate_pair)
{
  /* Trimming a wide string to its bound must not cut a surrogate pair in
     half: neither half may remain, in the string or beyond the terminator.
     The result is valid UTF-16, and normalizing it again changes nothing.
     The bound of t3.f2 is 3, so in "ab" + U+1F600 the high surrogate is
     the last code unit to be kept, in "abc" + U+1F600 the first to be
     removed. The same holds for USE_DEFAULT on t3.f3, which empties the
     string by cutting it before the first code unit: a pair there goes as
     a whole. The data is the same in XCDR1 and XCDR2. */
  const struct {
    uint32_t size;
    const uint8_t *cdr;
    const wchar_t *f2, *f3;
  } tests[] = {
    { CDR(WSTR(L'a'), PAD2, WSTR(L'a',L'b',0xd83d,0xde00), WSTR(L'c'), PAD2, WSTR(L'd')), L"ab", L"c" },
    { CDR(WSTR(L'a'), PAD2, WSTR(L'a',L'b',L'c',0xd83d,0xde00), PAD2, WSTR(L'c'), PAD2, WSTR(L'd')), L"abc", L"c" },
    { CDR(WSTR(L'a'), PAD2, WSTR(L'a',0xd83d,0xde00,L'b'), WSTR(L'c'), PAD2, WSTR(L'd')), L"a\U0001F600", L"c" },
    { CDR(WSTR(L'a'), PAD2, WSTR(L'a'), PAD2, WSTR(0xd83d,0xde00,L'a',L'b',L'c'), PAD2, WSTR(L'd')), L"a", L"" }
  };
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamTryconstruct_t3_desc), DDS_RETCODE_OK);
  static const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
  for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
  {
    for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
    {
      tprintf ("running test %zu xcdr%d\n", i, versions[v] == XCDR1 ? 1 : 2);
      unsigned char * const cdr = ddsrt_memdup (tests[i].cdr, tests[i].size);
      uint32_t size1, size2;
      CU_ASSERT_EQ_FATAL (dds_stream_normalize (cdr, tests[i].size, false, versions[v], &desc, false, &size1), DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ_FATAL (size1, tests[i].size);
      unsigned char * const once = ddsrt_memdup (cdr, size1);
      CU_ASSERT_EQ_FATAL (dds_stream_normalize (cdr, size1, false, versions[v], &desc, false, &size2), DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ_FATAL (size2, size1);
      CU_ASSERT_EQ (memcmp (cdr, once, size1), 0);

      dds_istream_t is;
      dds_istream_init_well_formed (&is, size2, cdr, versions[v]);
      CdrStreamTryconstruct_t3 r;
      memset (&r, 0, sizeof (r));
      dds_stream_read_sample (&is, &r, &dds_cdrstream_default_allocator, &desc);
      CU_ASSERT_EQ (is.m_index, size2);
      CU_ASSERT_EQ (wcscmp (r.f1, L"a"), 0);
      CU_ASSERT_EQ (wcscmp (r.f2, tests[i].f2), 0);
      CU_ASSERT_EQ (wcscmp (r.f3, tests[i].f3), 0);
      CU_ASSERT_EQ (wcscmp (r.f4, L"d"), 0);
      dds_stream_free_sample (&r, &dds_cdrstream_default_allocator, desc.ops.ops);
      ddsrt_free (once);
      ddsrt_free (cdr);
    }
  }
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

static void put_cdr_uint32 (unsigned char *dst, uint32_t v, bool bswap)
{
  if (bswap)
    v = ddsrt_bswap4u (v);
  memcpy (dst, &v, sizeof (v));
}

static void put_cdr_uint64 (unsigned char *dst, uint64_t v, bool bswap)
{
  if (bswap)
    v = ddsrt_bswap8u (v);
  memcpy (dst, &v, sizeof (v));
}

CU_Test (ddsc_cdrstream, bitmask_use_default_64bit_unaligned)
{
  /* XCDR2 aligns 8-byte values to 4, so f (offset 4) and k (offset 12) are
     not 8-aligned in memory. Constructing a value must not assume they are:
     a misaligned 8-byte store is undefined behaviour, which UBSan reports.
     The non-key f keeps its known bits. The key k cannot be constructed,
     which discards the sample whatever its try-construct setting. */
  const uint64_t valid = CdrStreamTryconstructBm64_L0 | CdrStreamTryconstructBm64_H40;
  const uint64_t invalid = valid | (UINT64_C (1) << 41) | (UINT64_C (1) << 1);
  const struct {
    uint64_t f, k;
    enum dds_stream_normalize_result res;
    CdrStreamTryconstructBm64_t expected;
  } tests[] = {
    { invalid, valid, DDS_STREAM_NORMALIZE_SUCCESS, { .a = 0x11223344, .f = valid, .k = valid } },
    { valid, invalid, DDS_STREAM_NORMALIZE_DISCARD, { .a = 0x11223344 } }
  };
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamTryconstructBm64_t_desc), DDS_RETCODE_OK);
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    for (int bswap = 0; bswap <= 1; bswap++)
    {
      tprintf ("running test %zu bswap %d\n", i, bswap);
      union { uint64_t align; unsigned char b[28]; } cdr;
      put_cdr_uint32 (cdr.b + 0, tests[i].expected.a, bswap);
      put_cdr_uint64 (cdr.b + 4, tests[i].f, bswap);
      put_cdr_uint64 (cdr.b + 12, tests[i].k, bswap);
      put_cdr_uint32 (cdr.b + 20, 4, bswap);
      memcpy (cdr.b + 24, "ok!", 4);
      uint32_t size;
      CU_ASSERT_EQ_FATAL (dds_stream_normalize (cdr.b, sizeof (cdr.b), bswap, XCDR2, &desc, false, &size), tests[i].res);
      if (tests[i].res != DDS_STREAM_NORMALIZE_SUCCESS)
        continue;
      CU_ASSERT_EQ_FATAL (size, sizeof (cdr.b));

      dds_istream_t is;
      dds_istream_init_well_formed (&is, size, cdr.b, XCDR2);
      CdrStreamTryconstructBm64_t s;
      memset (&s, 0, sizeof (s));
      dds_stream_read_sample (&is, &s, &dds_cdrstream_default_allocator, &desc);
      CU_ASSERT_EQ (is.m_index, size);
      CU_ASSERT_EQ (s.a, tests[i].expected.a);
      CU_ASSERT_EQ (s.f, tests[i].expected.f);
      CU_ASSERT_EQ (s.k, tests[i].expected.k);
      CU_ASSERT_STREQ (s.s, "ok!");
      dds_stream_free_sample (&s, &dds_cdrstream_default_allocator, desc.ops.ops);
    }
  }
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

static void bm_mask_init_writer (CdrStreamTryconstructBmMask_tw *w, uint8_t k)
{
  static CdrStreamTryconstructBmMask_bmw f2[] = {
    CdrStreamTryconstructBmMask_W1 | CdrStreamTryconstructBmMask_W2,
    CdrStreamTryconstructBmMask_W0
  };
  static CdrStreamTryconstructBmMask_bm64w f7[] = {
    CdrStreamTryconstructBmMask_WL1 | CdrStreamTryconstructBmMask_WH40,
    CdrStreamTryconstructBmMask_WL0 | CdrStreamTryconstructBmMask_WH41
  };
  memset (w, 0, sizeof (*w));
  w->f1 = CdrStreamTryconstructBmMask_W0 | CdrStreamTryconstructBmMask_W2;
  w->f2._length = w->f2._maximum = 2;
  w->f2._buffer = f2;
  w->f3[0] = CdrStreamTryconstructBmMask_W1;
  w->f3[1] = CdrStreamTryconstructBmMask_W0 | CdrStreamTryconstructBmMask_W2;
  w->f4._d = 1;
  w->f4._u.c = CdrStreamTryconstructBmMask_W1 | CdrStreamTryconstructBmMask_W2;
  w->k = k;
  w->f5 = "ok";
  w->f6 = CdrStreamTryconstructBmMask_WL0 | CdrStreamTryconstructBmMask_WL1 | CdrStreamTryconstructBmMask_WH40 | CdrStreamTryconstructBmMask_WH41;
  w->f7._length = w->f7._maximum = 2;
  w->f7._buffer = f7;
}

static enum dds_stream_normalize_result bm_mask_write_normalize (const struct dds_cdrstream_desc *wdesc, const struct dds_cdrstream_desc *rdesc, const CdrStreamTryconstructBmMask_tw *w, enum dds_cdr_enc_version xcdr_version, bool big_endian, CdrStreamTryconstructBmMask_t *r)
{
  dds_ostream_t os;
  bool ok;
  if (big_endian)
  {
    dds_ostreamBE_t osbe;
    dds_ostreamBE_init (&osbe, &dds_cdrstream_default_allocator, 0, xcdr_version);
    ok = dds_stream_write_sampleBE (&osbe, &dds_cdrstream_default_allocator, w, wdesc);
    os = osbe.x;
  }
  else
  {
    dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, xcdr_version);
    ok = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, w, wdesc);
  }
  CU_ASSERT_FATAL (ok);
  const bool bswap = big_endian == (DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN);
  uint32_t size;
  const enum dds_stream_normalize_result res = dds_stream_normalize (os.m_buffer, os.m_index, bswap, xcdr_version, rdesc, false, &size);
  if (res == DDS_STREAM_NORMALIZE_SUCCESS)
  {
    CU_ASSERT_EQ (size, os.m_index);
    dds_istream_t is;
    dds_istream_init_well_formed (&is, size, os.m_buffer, xcdr_version);
    dds_stream_read_sample (&is, r, &dds_cdrstream_default_allocator, rdesc);
    CU_ASSERT_EQ (is.m_index, size);
  }
  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  return res;
}

CU_Test (ddsc_cdrstream, bitmask_mask_unknown_bits)
{
  /* XTypes 1.3 Table 18 keeps the bits that both bitmasks name, without a
     failure case. A reader therefore drops unknown bits from members,
     sequence and array elements and union cases, in both words of a 64-bit
     bitmask. In a key, an unknown bit discards the sample, because
     dropping it could merge instances. */
  struct dds_cdrstream_desc wdesc, rdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&wdesc, &CdrStreamTryconstructBmMask_tw_desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rdesc, &CdrStreamTryconstructBmMask_t_desc), DDS_RETCODE_OK);
  const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
  for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
  {
    for (int big_endian = 0; big_endian <= 1; big_endian++)
    {
      tprintf ("xcdr%d big_endian %d\n", versions[v] == XCDR1 ? 1 : 2, big_endian);
      CdrStreamTryconstructBmMask_tw w;
      CdrStreamTryconstructBmMask_t r;

      bm_mask_init_writer (&w, CdrStreamTryconstructBmMask_W0);
      memset (&r, 0, sizeof (r));
      CU_ASSERT_EQ_FATAL (bm_mask_write_normalize (&wdesc, &rdesc, &w, versions[v], big_endian, &r), DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ (r.f1, CdrStreamTryconstructBmMask_B0);
      CU_ASSERT_EQ_FATAL (r.f2._length, 2);
      CU_ASSERT_EQ (r.f2._buffer[0], CdrStreamTryconstructBmMask_B1);
      CU_ASSERT_EQ (r.f2._buffer[1], CdrStreamTryconstructBmMask_B0);
      CU_ASSERT_EQ (r.f3[0], CdrStreamTryconstructBmMask_B1);
      CU_ASSERT_EQ (r.f3[1], CdrStreamTryconstructBmMask_B0);
      CU_ASSERT_EQ (r.f4._d, 1);
      CU_ASSERT_EQ (r.f4._u.c, CdrStreamTryconstructBmMask_B1);
      CU_ASSERT_EQ (r.k, CdrStreamTryconstructBmMask_B0);
      CU_ASSERT_STREQ (r.f5, "ok");
      CU_ASSERT_EQ (r.f6, CdrStreamTryconstructBmMask_L0 | CdrStreamTryconstructBmMask_H40);
      CU_ASSERT_EQ_FATAL (r.f7._length, 2);
      CU_ASSERT_EQ (r.f7._buffer[0], CdrStreamTryconstructBmMask_H40);
      CU_ASSERT_EQ (r.f7._buffer[1], CdrStreamTryconstructBmMask_L0);
      dds_stream_free_sample (&r, &dds_cdrstream_default_allocator, rdesc.ops.ops);

      bm_mask_init_writer (&w, CdrStreamTryconstructBmMask_W0 | CdrStreamTryconstructBmMask_W2);
      CU_ASSERT_EQ (bm_mask_write_normalize (&wdesc, &rdesc, &w, versions[v], big_endian, &r), DDS_STREAM_NORMALIZE_DISCARD);
    }
  }
  dds_cdrstream_desc_fini (&rdesc, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&wdesc, &dds_cdrstream_default_allocator);
}

/* Returns a copy of the ops of TOPIC_DESC in which the single instruction
   INSN also has FLAGS set. No front end produces TRIM on a bitmask, but
   received types can carry it. */
static uint32_t *bm_patch_ops (const dds_topic_descriptor_t *topic_desc, uint32_t insn, uint32_t flags)
{
  uint32_t *ops = ddsrt_memdup (topic_desc->m_ops, topic_desc->m_nops * sizeof (*ops));
  uint32_t n = 0;
  for (uint32_t i = 0; i < topic_desc->m_nops; i++)
  {
    if (ops[i] == insn)
    {
      ops[i] |= flags;
      n++;
    }
  }
  CU_ASSERT_EQ_FATAL (n, 1);
  return ops;
}

static enum dds_stream_normalize_result bm_normalize_patched (const dds_topic_descriptor_t *topic_desc, const uint32_t *ops, unsigned char *cdr, uint32_t size, bool just_key)
{
  dds_topic_descriptor_t patched = *topic_desc;
  patched.m_ops = ops;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &patched), DDS_RETCODE_OK);
  uint32_t actual_size;
  const enum dds_stream_normalize_result res = dds_stream_normalize (cdr, size, false, XCDR2, &desc, just_key, &actual_size);
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  return res;
}

CU_Test (ddsc_cdrstream, bitmask_discriminator_strict)
{
  /* Dropping an unknown bit of a discriminator could select another case,
     so the discriminator keeps its try-construct setting. A discriminator
     cannot have TRIM: the ops validation refuses it (see
     tryconstruct_ops_validation). */
  const dds_topic_descriptor_t *td = &CdrStreamTryconstructBmMask_td_desc;
  union { uint32_t u[3]; unsigned char b[12]; } valid = { .u = { CdrStreamTryconstructBmMask_B0, 7, 9 } };
  union { uint32_t u[3]; unsigned char b[12]; } invalid = { .u = { CdrStreamTryconstructBmMask_B0 | 4, 7, 9 } };
  // the discriminator is 8 bits wide, followed by 3 bytes of padding
  if (DDSRT_ENDIAN == DDSRT_BIG_ENDIAN)
  {
    valid.b[0] = (unsigned char) CdrStreamTryconstructBmMask_B0; valid.b[3] = 0;
    invalid.b[0] = (unsigned char) (CdrStreamTryconstructBmMask_B0 | 4); invalid.b[3] = 0;
  }
  CU_ASSERT_EQ (bm_normalize_patched (td, td->m_ops, valid.b, sizeof (valid.b), false), DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ (bm_normalize_patched (td, td->m_ops, invalid.b, sizeof (invalid.b), false), DDS_STREAM_NORMALIZE_DISCARD);
}

CU_Test (ddsc_cdrstream, bitmask_key_only_strict)
{
  /* Normalizing only the key is strict: an unknown bit rejects the key, also
     with TRIM, rather than zeroing it. Key-only normalization reports any
     failure as an error. */
  const dds_topic_descriptor_t *t = &CdrStreamTryconstructBmMask_t_desc;
  const uint32_t key_insn = DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_BMK;
  uint32_t *trim_ops = bm_patch_ops (t, key_insn, DDS_OP_FLAG_TYPE_TC_TRIM);
  const uint32_t *ops[] = { t->m_ops, trim_ops };
  for (size_t i = 0; i < sizeof (ops) / sizeof (ops[0]); i++)
  {
    unsigned char valid[] = { CdrStreamTryconstructBmMask_B1 };
    unsigned char invalid[] = { CdrStreamTryconstructBmMask_B1 | 4 };
    CU_ASSERT_EQ (bm_normalize_patched (t, ops[i], valid, sizeof (valid), true), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (bm_normalize_patched (t, ops[i], invalid, sizeof (invalid), true), DDS_STREAM_NORMALIZE_ERROR);
  }
  ddsrt_free (trim_ops);
}

CU_Test (ddsc_cdrstream, bitmask_key_trim_discards)
{
  /* TRIM on a bitmask in the key must not zero the key (which would merge
     instances), but discard the sample, as type matching treats TRIM as
     DISCARD. This holds for an explicit key member and for a member of a
     nested struct that is part of the key. The same nested struct outside
     the key keeps the known bits. */
  const uint32_t key_insn = DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_BMK;
  const dds_topic_descriptor_t *tn = &CdrStreamTryconstructBmMask_tn_desc;
  uint32_t *tn_ops = bm_patch_ops (tn, key_insn, DDS_OP_FLAG_TYPE_TC_TRIM);
  // tn: k.a, k.b, m.a, m.b, g; a is 8 bits wide, followed by 3 bytes of padding
  const uint32_t unknown = DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN ? 4 : (4u << 24);
  const uint32_t b1 = DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN ? CdrStreamTryconstructBmMask_B1 : ((uint32_t) CdrStreamTryconstructBmMask_B1 << 24);
  {
    uint32_t cdr[] = { b1 | unknown, 3, b1, 5, 6 };
    CU_ASSERT_EQ (bm_normalize_patched (tn, tn_ops, (unsigned char *) cdr, sizeof (cdr), false), DDS_STREAM_NORMALIZE_DISCARD);
  }
  {
    uint32_t cdr[] = { b1, 3, b1 | unknown, 5, 6 };
    CU_ASSERT_EQ (bm_normalize_patched (tn, tn_ops, (unsigned char *) cdr, sizeof (cdr), false), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (cdr[2], b1);
  }
  ddsrt_free (tn_ops);

  const dds_topic_descriptor_t *t = &CdrStreamTryconstructBmMask_t_desc;
  uint32_t *t_ops = bm_patch_ops (t, key_insn, DDS_OP_FLAG_TYPE_TC_TRIM);
  struct dds_cdrstream_desc wdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&wdesc, &CdrStreamTryconstructBmMask_tw_desc), DDS_RETCODE_OK);
  CdrStreamTryconstructBmMask_tw w;
  bm_mask_init_writer (&w, CdrStreamTryconstructBmMask_W0 | CdrStreamTryconstructBmMask_W2);
  // only the key has an unknown bit
  w.f1 = CdrStreamTryconstructBmMask_W0;
  w.f2._length = 0;
  w.f3[1] = CdrStreamTryconstructBmMask_W0;
  w.f4._u.c = CdrStreamTryconstructBmMask_W1;
  w.f6 = CdrStreamTryconstructBmMask_WL0 | CdrStreamTryconstructBmMask_WH40;
  w.f7._length = 0;
  dds_ostream_t os;
  dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, XCDR2);
  CU_ASSERT_FATAL (dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &w, &wdesc));
  CU_ASSERT_EQ (bm_normalize_patched (t, t_ops, os.m_buffer, os.m_index, false), DDS_STREAM_NORMALIZE_DISCARD);
  dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&wdesc, &dds_cdrstream_default_allocator);
  ddsrt_free (t_ops);
}

CU_Test (ddsc_cdrstream, bitmask_key_array_trim_discards)
{
  /* The elements of a key array of bitmasks are part of the key, so TRIM on
     them discards the sample like on a single key bitmask, rather than
     zeroing the element with the unknown bit. */
  const dds_topic_descriptor_t *t = &CdrStreamTryconstructBmKeyArr_t_desc;
  const uint32_t arr_insn = DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_BMK;
  uint32_t *t_ops = bm_patch_ops (t, arr_insn, DDS_OP_FLAG_SUBTYPE_TC_TRIM);
  dds_topic_descriptor_t patched = *t;
  patched.m_ops = t_ops;
  struct dds_cdrstream_desc wdesc, rdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&wdesc, &CdrStreamTryconstructBmKeyArr_tw_desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rdesc, &patched), DDS_RETCODE_OK);
  const CdrStreamTryconstructBmKeyArr_tw w = {
    .ka = { CdrStreamTryconstructBmKeyArr_W0, CdrStreamTryconstructBmKeyArr_W0 | CdrStreamTryconstructBmKeyArr_W2 },
    .g = 0x11223344
  };
  static const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
  for (size_t i = 0; i < sizeof (versions) / sizeof (versions[0]); i++)
  {
    tprintf ("XCDR%d\n", versions[i] == XCDR1 ? 1 : 2);
    dds_ostream_t os;
    dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, versions[i]);
    CU_ASSERT_FATAL (dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &w, &wdesc));
    uint32_t size;
    CU_ASSERT_EQ (dds_stream_normalize (os.m_buffer, os.m_index, false, versions[i], &rdesc, false, &size), DDS_STREAM_NORMALIZE_DISCARD);
    dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
  }
  dds_cdrstream_desc_fini (&rdesc, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&wdesc, &dds_cdrstream_default_allocator);
  ddsrt_free (t_ops);
}

#define KL(n) CdrStreamTryconstructKeyLeaf_##n
#define KEY_USE_REGULAR (DDS_TOPIC_KEY_APPENDABLE | DDS_TOPIC_KEY_MUTABLE | DDS_TOPIC_KEY_SEQUENCE | DDS_TOPIC_KEY_ARRAY_NONPRIM | DDS_TOPIC_KEY_UNION)

/* Writes W of writer type WTD, as a sample or, if JUST_KEY, as a key, in
   native or big-endian byte order, normalizes the result for reader type RTD
   and, if that succeeds for a sample, reads it into R. */
static enum dds_stream_normalize_result keyleaf_normalize (const dds_topic_descriptor_t *wtd, const dds_topic_descriptor_t *rtd, const void *w, enum dds_cdr_enc_version xcdr_version, bool big_endian, bool just_key, void *r)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc wdesc, rdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&wdesc, wtd), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rdesc, rtd), DDS_RETCODE_OK);
  dds_ostream_t os;
  if (big_endian)
  {
    dds_ostreamBE_t osbe;
    dds_ostreamBE_init (&osbe, a, 0, xcdr_version);
    CU_ASSERT_FATAL (just_key ? dds_stream_write_keyBE (&osbe, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, w, &wdesc) : dds_stream_write_sampleBE (&osbe, a, w, &wdesc));
    os = osbe.x;
  }
  else
  {
    dds_ostream_init (&os, a, 0, xcdr_version);
    CU_ASSERT_FATAL (just_key ? dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, w, &wdesc) : dds_stream_write_sample (&os, a, w, &wdesc));
  }
  const bool bswap = big_endian && DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN;
  uint32_t size;
  const enum dds_stream_normalize_result res = dds_stream_normalize (os.m_buffer, os.m_index, bswap, xcdr_version, &rdesc, just_key, &size);
  if (res == DDS_STREAM_NORMALIZE_SUCCESS && !just_key)
  {
    dds_istream_t is;
    dds_istream_init_well_formed (&is, size, os.m_buffer, xcdr_version);
    dds_stream_read_sample (&is, r, a, &rdesc);
    CU_ASSERT_EQ (is.m_index, size);
  }
  dds_ostream_fini (&os, a);
  dds_cdrstream_desc_fini (&rdesc, a);
  dds_cdrstream_desc_fini (&wdesc, a);
  return res;
}

/* Runs a writer sample in every encoding and byte order, as a sample and as
   a key. A failure in the key discards the sample and makes the key invalid.
   Otherwise CHECK verifies the sample the reader constructed. */
static void keyleaf_run (const dds_topic_descriptor_t *wtd, const dds_topic_descriptor_t *rtd, const void *w, size_t rsize, bool in_key, bool keyed, void (*check) (const void *r, int bad), int bad)
{
  static const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
  for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
  {
    /* Skip XCDR1 for a type that XCDR1 cannot encode, such as one with an
       appendable struct that is a member of a final struct */
    const uint32_t flag = (versions[v] == XCDR1) ? DDS_DATA_REPRESENTATION_FLAG_XCDR1 : DDS_DATA_REPRESENTATION_FLAG_XCDR2;
    if (!(dds_stream_supported_data_representations (wtd->m_ops) & dds_stream_supported_data_representations (rtd->m_ops) & flag))
      continue;
    for (int big_endian = 0; big_endian <= 1; big_endian++)
    {
      tprintf ("%s case %d xcdr%d big_endian %d\n", rtd->m_typename, bad, versions[v] == XCDR1 ? 1 : 2, big_endian);
      void *r = ddsrt_calloc (1, rsize);
      const enum dds_stream_normalize_result res = keyleaf_normalize (wtd, rtd, w, versions[v], big_endian, false, r);
      CU_ASSERT_EQ (res, in_key ? DDS_STREAM_NORMALIZE_DISCARD : DDS_STREAM_NORMALIZE_SUCCESS);
      if (res == DDS_STREAM_NORMALIZE_SUCCESS)
      {
        if (!in_key)
          check (r, bad);
        dds_stream_free_sample (r, &dds_cdrstream_default_allocator, rtd->m_ops);
      }
      ddsrt_free (r);
      if (keyed)
        CU_ASSERT_EQ (keyleaf_normalize (wtd, rtd, w, versions[v], big_endian, true, NULL),
                      in_key ? DDS_STREAM_NORMALIZE_ERROR : DDS_STREAM_NORMALIZE_SUCCESS);
    }
  }
}

static void keyleaf_flat_writer (KL(flatw) *w, int bad)
{
  memset (w, 0, sizeof (*w));
  w->k1 = w->d1 = KL(EWA);
  w->k2 = w->d2 = KL(W0);
  strcpy (w->k3, "abc"); strcpy (w->k4, "abc"); strcpy (w->d3, "abc"); strcpy (w->d4, "abc");
  wcscpy (w->k5, L"abc"); wcscpy (w->k6, L"abc"); wcscpy (w->d5, L"abc"); wcscpy (w->d6, L"abc");
  w->k7[0] = w->d7[0] = KL(EWA);
  w->k7[1] = w->d7[1] = KL(EWB);
  switch (bad % 7)
  {
    case 0: *(bad < 7 ? &w->k1 : &w->d1) = KL(EWC); break;
    case 1: *(bad < 7 ? &w->k2 : &w->d2) = KL(W0) | KL(W2); break;
    case 2: strcpy (bad < 7 ? w->k3 : w->d3, "abcdefg"); break;
    case 3: strcpy (bad < 7 ? w->k4 : w->d4, "abcdefg"); break;
    case 4: wcscpy (bad < 7 ? w->k5 : w->d5, L"abcdefg"); break;
    case 5: wcscpy (bad < 7 ? w->k6 : w->d6, L"abcdefg"); break;
    case 6: (bad < 7 ? w->k7 : w->d7)[1] = KL(EWC); break;
  }
}

static void keyleaf_flat_check (const void *vr, int bad)
{
  const KL(flat) *r = vr;
  CU_ASSERT (r->k1 == KL(EA) && r->k2 == KL(B0) && strcmp (r->k3, "abc") == 0 && strcmp (r->k4, "abc") == 0);
  CU_ASSERT (wcscmp (r->k5, L"abc") == 0 && wcscmp (r->k6, L"abc") == 0 && r->k7[0] == KL(EA) && r->k7[1] == KL(EB));
  switch (bad)
  {
    case 7: CU_ASSERT_EQ (r->d1, KL(EA)); break;
    case 8: CU_ASSERT_EQ (r->d2, KL(B0)); break;
    case 9: CU_ASSERT_STREQ (r->d3, "abcde"); break;
    case 10: CU_ASSERT_STREQ (r->d4, ""); break;
    case 11: CU_ASSERT_EQ (wcscmp (r->d5, L"abcde"), 0); break;
    case 12: CU_ASSERT_EQ (wcscmp (r->d6, L""), 0); break;
    case 13: CU_ASSERT (r->d7[0] == KL(EA) && r->d7[1] == KL(EA)); break;
    default: CU_ASSERT_FATAL (0);
  }
}

static void keyleaf_nested_writer (KL(nestedw) *w, int bad)
{
  static int32_t valid[] = { 1, 2 }, toolong[] = { 1, 2, 3 };
  static char strs[][9] = { "a" }, longstrs[][9] = { "abcdefg" };
  memset (w, 0, sizeof (*w));
  w->k1._length = w->k2._length = w->d1._length = w->d2._length = 2;
  w->k1._buffer = w->k2._buffer = w->d1._buffer = w->d2._buffer = valid;
  w->k3._length = w->d3._length = 1;
  w->k3._buffer = w->d3._buffer = strs;
  w->k4.a = w->d4.a = KL(EWA);
  w->k4.b = w->d4.b = KL(W0);
  strcpy (w->k4.c, "abc"); strcpy (w->d4.c, "abc");
  w->k5._d = w->d5._d = 1;
  w->k5._u.c1 = w->d5._u.c1 = KL(EWA);
  w->k6.a = w->d6.a = 7;
  w->k6.b = w->d6.b = KL(EWA);
  w->k6.c = w->d6.c = KL(W0);
  strcpy (w->k6.d, "abc"); strcpy (w->d6.d, "abc");
  // 0-11 are key members, 12-23 the same ordinary members
  KL(sw) * const s = bad < 12 ? &w->k4 : &w->d4;
  KL(uw) * const u = bad < 12 ? &w->k5 : &w->d5;
  KL(skw) * const sk = bad < 12 ? &w->k6 : &w->d6;
  switch (bad % 12)
  {
    case 0: (bad < 12 ? &w->k1 : &w->d1)->_length = 3; (bad < 12 ? &w->k1 : &w->d1)->_buffer = toolong; break;
    case 1: (bad < 12 ? &w->k2 : &w->d2)->_length = 3; (bad < 12 ? &w->k2 : &w->d2)->_buffer = toolong; break;
    case 2: (bad < 12 ? &w->k3 : &w->d3)->_buffer = longstrs; break;
    case 3: s->a = KL(EWC); break;
    case 4: s->b = KL(W0) | KL(W2); break;
    case 5: strcpy (s->c, "abcdefg"); break;
    case 6: u->_u.c1 = KL(EWC); break;
    case 7: u->_d = 2; u->_u.c2 = KL(W1) | KL(W2); break;
    case 8: u->_d = 3; strcpy (u->_u.c3, "abcdefg"); break;
    case 9: sk->b = KL(EWC); break;
    case 10: sk->c = KL(W1) | KL(W2); break;
    case 11: strcpy (sk->d, "abcdefg"); break;
  }
}

static void keyleaf_nested_check (const void *vr, int bad)
{
  const KL(nested) *r = vr;
  const KL(sk) *sk = bad < 12 ? &r->k6 : &r->d6;
  switch (bad)
  {
    case 9: case 21: CU_ASSERT_EQ (sk->b, KL(EA)); break;
    case 10: case 22: CU_ASSERT_EQ (sk->c, KL(B1)); break;
    case 11: case 23: CU_ASSERT_STREQ (sk->d, "abcde"); break;
    case 12: CU_ASSERT (r->d1._length == 2 && r->d1._buffer[1] == 2); break;
    case 13: CU_ASSERT_EQ (r->d2._length, 0); break;
    case 14: CU_ASSERT_FATAL (r->d3._length == 1); CU_ASSERT_STREQ (r->d3._buffer[0], "abcde"); break;
    case 15: CU_ASSERT_EQ (r->d4.a, KL(EA)); break;
    case 16: CU_ASSERT_EQ (r->d4.b, KL(B0)); break;
    case 17: CU_ASSERT_STREQ (r->d4.c, "abcde"); break;
    case 18: CU_ASSERT (r->d5._d == 1 && r->d5._u.c1 == KL(EA)); break;
    case 19: CU_ASSERT (r->d5._d == 2 && r->d5._u.c2 == KL(B1)); break;
    case 20: CU_ASSERT (r->d5._d == 3 && strcmp (r->d5._u.c3, "abcde") == 0); break;
    default: CU_ASSERT_FATAL (0);
  }
}

static void keyleaf_disc_writer (KL(discw) *w, int bad)
{
  static KL(ukw) elems[1];
  memset (w, 0, sizeof (*w));
  w->k1._d = KL(EWA); w->k1._u.a = 1;
  w->k2._d = KL(EWA); w->k2._u.a = 2;
  w->d1._d = KL(EWA); w->d1._u.a = 3;
  elems[0]._d = KL(EWA); elems[0]._u.a = 4;
  w->d2._length = 1; w->d2._buffer = elems;
  w->d3._d = 1; w->d3._u.c._d = KL(EWA); w->d3._u.c._u.a = 5;
  switch (bad)
  {
    case 0: w->k1._d = KL(EWC); break;
    case 1: w->k2._d = KL(EWC); break;
    case 2: w->d1._d = KL(EWC); break;
    case 3: elems[0]._d = KL(EWC); break;
    case 4: w->d3._u.c._d = KL(EWC); break;
  }
}

static void keyleaf_disc_check (const void *vr, int bad)
{
  /* The discriminator gets its default, and the value of case EWC becomes
     that of the default case */
  const KL(disc) *r = vr;
  switch (bad)
  {
    case 2: CU_ASSERT (r->d1._d == KL(EA) && r->d1._u.a == 3); break;
    case 3: CU_ASSERT_FATAL (r->d2._length == 1); CU_ASSERT (r->d2._buffer[0]._d == KL(EA) && r->d2._buffer[0]._u.a == 4); break;
    case 4: CU_ASSERT (r->d3._d == 1 && r->d3._u.c._d == KL(EA) && r->d3._u.c._u.a == 5); break;
    default: CU_ASSERT_FATAL (0);
  }
}

static void keyleaf_elems_writer (KL(elemsw) *w, int bad)
{
  static char kstrs[2][9], dstrs[2][9];
  memset (w, 0, sizeof (*w));
  strcpy (kstrs[0], "a"); strcpy (kstrs[1], "b");
  strcpy (dstrs[0], "a"); strcpy (dstrs[1], "b");
  strcpy (w->k1[0], "a"); strcpy (w->k1[1], "b"); strcpy (w->d1[0], "a"); strcpy (w->d1[1], "b");
  wcscpy (w->k2[0], L"a"); wcscpy (w->k2[1], L"b"); wcscpy (w->d2[0], L"a"); wcscpy (w->d2[1], L"b");
  w->k3._length = w->d3._length = 2;
  w->k3._buffer = kstrs;
  w->d3._buffer = dstrs;
  strcpy (w->k4.a, "abc"); strcpy (w->d4.a, "abc");
  w->k4.b = w->d4.b = KL(EWB);
  wcscpy (w->k4.c, L"abc"); wcscpy (w->d4.c, L"abc");
  // 0-5 are key members, 6-11 the same ordinary members
  KL(saw) * const sa = bad < 6 ? &w->k4 : &w->d4;
  switch (bad % 6)
  {
    case 0: strcpy ((bad < 6 ? w->k1 : w->d1)[1], "abcdefg"); break;
    case 1: wcscpy ((bad < 6 ? w->k2 : w->d2)[1], L"abcdefg"); break;
    case 2: strcpy ((bad < 6 ? kstrs : dstrs)[1], "abcdefg"); break;
    case 3: strcpy (sa->a, "abcdefg"); break;
    case 4: sa->b = KL(EWC); break;
    case 5: wcscpy (sa->c, L"abcdefg"); break;
  }
}

static void keyleaf_elems_check (const void *vr, int bad)
{
  const KL(elems) *r = vr;
  switch (bad)
  {
    case 6: CU_ASSERT (strcmp (r->d1[0], "a") == 0 && strcmp (r->d1[1], "abcde") == 0); break;
    case 7: CU_ASSERT (wcscmp (r->d2[0], L"a") == 0 && wcscmp (r->d2[1], L"") == 0); break;
    case 8: CU_ASSERT_FATAL (r->d3._length == 2); CU_ASSERT (strcmp (r->d3._buffer[0], "a") == 0 && strcmp (r->d3._buffer[1], "") == 0); break;
    case 9: CU_ASSERT (strcmp (r->d4.a, "abcde") == 0 && r->d4.b == KL(EB) && wcscmp (r->d4.c, L"abc") == 0); break;
    case 10: CU_ASSERT (strcmp (r->d4.a, "abc") == 0 && r->d4.b == KL(EA) && wcscmp (r->d4.c, L"abc") == 0); break;
    case 11: CU_ASSERT (strcmp (r->d4.a, "abc") == 0 && r->d4.b == KL(EB) && wcscmp (r->d4.c, L"") == 0); break;
    default: CU_ASSERT_FATAL (0);
  }
}

static void keyleaf_union_topic_check (const void *vr, int bad)
{
  const KL(u) *r = vr;
  switch (bad)
  {
    case 0: CU_ASSERT (r->_d == 1 && r->_u.c1 == KL(EA)); break;
    case 1: CU_ASSERT (r->_d == 2 && r->_u.c2 == KL(B1)); break;
    case 2: CU_ASSERT (r->_d == 3 && strcmp (r->_u.c3, "abcde") == 0); break;
    default: CU_ASSERT_FATAL (0);
  }
}

static void keyleaf_key_union_topic_check (const void *vr, int bad)
{
  const KL(uk) *r = vr;
  CU_ASSERT (bad == 0 && r->_d == KL(EB) && r->_u.b == 6);
}

CU_Test (ddsc_cdrstream, tryconstruct_key_leaf_discard)
{
  /* A value in the topic key that the reader cannot construct discards the
     sample, whatever its try-construct setting, because a default or a
     trimmed value could merge instances: with TRIM, "abcdeX" and "abcdeY"
     would both become "abcde". As a key it is invalid. The same values
     outside the topic key are constructed as before. */
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &KL(flat_desc)), DDS_RETCODE_OK);
  CU_ASSERT ((desc.flagset & KEY_USE_REGULAR) == 0); // key normalized through key offsets
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &KL(nested_desc)), DDS_RETCODE_OK);
  CU_ASSERT ((desc.flagset & KEY_USE_REGULAR) != 0); // key normalized by walking the type
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);

  /* Enums and bitmasks with USE_DEFAULT, bounded strings and wide strings
     with TRIM and USE_DEFAULT, an enum array with USE_DEFAULT elements */
  for (int bad = 0; bad < 14; bad++)
  {
    KL(flatw) w;
    keyleaf_flat_writer (&w, bad);
    keyleaf_run (&KL(flatw_desc), &KL(flat_desc), &w, sizeof (KL(flat)), bad < 7, true, keyleaf_flat_check, bad);
  }

  /* Bounded sequences with TRIM and USE_DEFAULT, a sequence of strings with
     TRIM, a struct without keys, a union and a struct with a key, as key
     members (0-11) and as ordinary members (12-23). Of the struct with a key
     (9-11) only that key is part of the topic key. A bitmask in the union
     is masked outside the topic key (19), but not in it (7). */
  for (int bad = 0; bad < 24; bad++)
  {
    KL(nestedw) w;
    keyleaf_nested_writer (&w, bad);
    keyleaf_run (&KL(nestedw_desc), &KL(nested_desc), &w, sizeof (KL(nested)), bad < 9, true, keyleaf_nested_check, bad);
  }

  /* A bounded string array element with TRIM, a bounded wide string array
     element and a bounded string sequence element with USE_DEFAULT, and a
     struct of which all members are keys, with TRIM on a string and
     USE_DEFAULT on an enum and a wide string, as key members (0-5) and as
     ordinary members (6-11) */
  for (int bad = 0; bad < 12; bad++)
  {
    KL(elemsw) w;
    keyleaf_elems_writer (&w, bad);
    keyleaf_run (&KL(elemsw_desc), &KL(elems_desc), &w, sizeof (KL(elems)), bad < 6, true, keyleaf_elems_check, bad);
  }

  /* An enum discriminator with USE_DEFAULT, of a union in the topic key,
     marked as a key (1) or not (0), and of unions outside the topic key that
     are marked as a key: a member (2), a sequence element (3) and a union
     case (4) */
  for (int bad = 0; bad < 5; bad++)
  {
    KL(discw) w;
    keyleaf_disc_writer (&w, bad);
    keyleaf_run (&KL(discw_desc), &KL(disc_desc), &w, sizeof (KL(disc)), bad < 2, true, keyleaf_disc_check, bad);
  }

  /* A union topic whose discriminator is not a key has no key: its cases
     are ordinary data, and a bitmask in them is masked */
  for (int bad = 0; bad < 3; bad++)
  {
    KL(uw) w;
    memset (&w, 0, sizeof (w));
    switch (bad)
    {
      case 0: w._d = 1; w._u.c1 = KL(EWC); break;
      case 1: w._d = 2; w._u.c2 = KL(W1) | KL(W2); break;
      case 2: w._d = 3; strcpy (w._u.c3, "abcdefg"); break;
    }
    keyleaf_run (&KL(uw_desc), &KL(u_desc), &w, sizeof (KL(u)), false, false, keyleaf_union_topic_check, bad);
  }

  /* A union topic with a key discriminator: that discriminator is the key */
  {
    const KL(ukw) valid = { ._d = KL(EWB), ._u.b = 6 }, invalid = { ._d = KL(EWC), ._u.c = 6 };
    keyleaf_run (&KL(ukw_desc), &KL(uk_desc), &valid, sizeof (KL(uk)), false, true, keyleaf_key_union_topic_check, 0);
    keyleaf_run (&KL(ukw_desc), &KL(uk_desc), &invalid, sizeof (KL(uk)), true, true, keyleaf_key_union_topic_check, 1);
  }
}

#define RC(n) CdrStreamTryconstructReadCtx_##n

static void readctx_check_s (const RC(s) *r)
{
  CU_ASSERT_STREQ (r->a, "abc");
  CU_ASSERT_EQ (r->b, RC(EA));
}

static void readctx_check_t (const void *vr, int bad)
{
  const RC(t) *r = vr;
  (void) bad;
  CU_ASSERT_EQ (r->id, 1);
  readctx_check_s (&r->m);
  CU_ASSERT_FATAL (r->q._length == 1);
  readctx_check_s (&r->q._buffer[0]);
  CU_ASSERT_FATAL (r->v._d == 1);
  readctx_check_s (&r->v._u.c);
}

static void readctx_check_u (const void *vr, int bad)
{
  const RC(u) *r = vr;
  (void) bad;
  CU_ASSERT_FATAL (r->_d == 1);
  readctx_check_s (&r->_u.c);
}

static void readctx_check_uk (const void *vr, int bad)
{
  const RC(uk) *r = vr;
  (void) bad;
  CU_ASSERT_FATAL (r->_d == 1);
  readctx_check_s (&r->_u.c);
}

CU_Test (ddsc_cdrstream, tryconstruct_read_key_context)
{
  /* Key members that are not part of the topic key: the members of the case
     of a union topic, with or without a key discriminator, and of a member
     that is not a key. Normalization trims and defaults their values as for
     any other data. Reading follows the topic key in the same way, which a
     debug build checks: if it considered such a value part of the topic key,
     the value would be invalid there. */
  RC(sw) sw = { .a = "abcdefg", .b = RC(EWC) };
  RC(sw) qbuf[1] = { { .a = "abcdefg", .b = RC(EWC) } };
  const RC(tw) tw = {
    .id = 1, .m = sw,
    .q = { ._length = 1, ._maximum = 1, ._buffer = qbuf },
    .v = { ._d = 1, ._u.c = sw }
  };
  const RC(uw) uw = { ._d = 1, ._u.c = sw };
  const RC(ukw) ukw = { ._d = 1, ._u.c = sw };
  keyleaf_run (&RC(tw_desc), &RC(t_desc), &tw, sizeof (RC(t)), false, true, readctx_check_t, 0);
  keyleaf_run (&RC(uw_desc), &RC(u_desc), &uw, sizeof (RC(u)), false, false, readctx_check_u, 0);
  keyleaf_run (&RC(ukw_desc), &RC(uk_desc), &ukw, sizeof (RC(uk)), false, true, readctx_check_uk, 0);
}

#undef RC
#define CT(n) CdrStreamTryconstructContain_##n

/* Sets FLAG in every instruction with opcode OP, type TYPE, subtype SUBTYPE
   (unless 0) and member offset OFF (for a JEQ4: the offset of the case), or
   if EMITTED, checks that idlc has set it in all of them */
struct contain_patch { uint32_t op, type, subtype, off, flag; bool emitted; };

static uint32_t *contain_patched_ops (const dds_topic_descriptor_t *td, const struct contain_patch *patches)
{
  uint32_t *ops = ddsrt_memdup (td->m_ops, td->m_nops * sizeof (*ops));
  for (const struct contain_patch *p = patches; p->op != 0; p++)
  {
    uint32_t n = 0;
    for (uint32_t i = 0; i + 2 < td->m_nops; i++)
    {
      if (DDS_OP (ops[i]) == p->op && DDS_OP_TYPE (ops[i]) == p->type && (p->subtype == 0 || DDS_OP_SUBTYPE (ops[i]) == p->subtype) &&
          ops[i + (p->op == DDS_OP_JEQ4 ? 2 : 1)] == p->off)
      {
        if (p->emitted)
          CU_ASSERT_EQ (ops[i] & p->flag, p->flag);
        else
          ops[i] |= p->flag;
        n++;
      }
    }
    CU_ASSERT_FATAL (n > 0);
  }
  return ops;
}

/* Debug builds count the values that normalization stopped a failure to
   construct something at and that reading gave their default value. Reading
   repeats the decisions of normalization, so for one sample they are equal.
   The counts are those since the previous call; the first call resets
   them. */
static void contain_check_counts (bool reset)
{
#ifndef NDEBUG
  uint32_t normalized, read;
  dds_stream_take_containment_counts (&normalized, &read);
  if (!reset)
  {
    tprintf ("contained: normalize %"PRIu32" read %"PRIu32"\n", normalized, read);
    CU_ASSERT_EQ (normalized, read);
  }
#else
  (void) reset;
#endif
}

/* Writes W of writer type WTD in native or big-endian byte order, normalizes
   it in place for the reader type with descriptor RDESC and, if that
   succeeds, reads the normalized buffer into R, checks that reading gave the
   same values their defaults as normalization decided, prints it into PRINT
   (if not null) and extracts its key */
static enum dds_stream_normalize_result contain_normalize (const dds_topic_descriptor_t *wtd, const struct dds_cdrstream_desc *rdesc, const void *w, enum dds_cdr_enc_version xcdr_version, bool big_endian, void *r, char *print, size_t print_size)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc wdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&wdesc, wtd), DDS_RETCODE_OK);
  dds_ostream_t os;
  if (big_endian)
  {
    dds_ostreamBE_t osbe;
    dds_ostreamBE_init (&osbe, a, 0, xcdr_version);
    CU_ASSERT_FATAL (dds_stream_write_sampleBE (&osbe, a, w, &wdesc));
    os = osbe.x;
  }
  else
  {
    dds_ostream_init (&os, a, 0, xcdr_version);
    CU_ASSERT_FATAL (dds_stream_write_sample (&os, a, w, &wdesc));
  }
  const bool bswap = big_endian && DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN;
  uint32_t size;
  contain_check_counts (true);
  const enum dds_stream_normalize_result res = dds_stream_normalize (os.m_buffer, os.m_index, bswap, xcdr_version, rdesc, false, &size);
  if (res == DDS_STREAM_NORMALIZE_SUCCESS)
  {
    dds_istream_t is;
    dds_istream_init_well_formed (&is, size, os.m_buffer, xcdr_version);
    dds_stream_read_sample (&is, r, a, rdesc);
    CU_ASSERT_EQ (is.m_index, size);
    contain_check_counts (false);

    /* Printing and key extraction walk the values that reading replaced by
       their defaults as they are */
    char buf[1024];
    dds_istream_init_well_formed (&is, size, os.m_buffer, xcdr_version);
    (void) dds_stream_print_sample (&is, rdesc, buf, sizeof (buf));
    tprintf ("print: %s\n", buf);
    if (print)
      (void) ddsrt_strlcpy (print, buf, print_size);
    dds_ostream_t keyos;
    dds_ostream_init (&keyos, a, 0, xcdr_version);
    dds_istream_init_well_formed (&is, size, os.m_buffer, xcdr_version);
    CU_ASSERT (dds_stream_extract_key_from_data (&is, &keyos, a, rdesc));
    dds_ostream_fini (&keyos, a);
  }
  dds_ostream_fini (&os, a);
  dds_cdrstream_desc_fini (&wdesc, a);
  return res;
}

#define CT_SEQ(arr) { ._maximum = sizeof (arr) / sizeof ((arr)[0]), ._length = sizeof (arr) / sizeof ((arr)[0]), ._buffer = (arr), ._release = false }
#define CT_IN_BAD { "abcdefg", 5 } // string too long for the reader

static void contain_check_in (const CT(InR) *in, const char *s, uint32_t x)
{
  CU_ASSERT_STREQ (in->s, s);
  CU_ASSERT_EQ (in->x, x);
}

static CT(OutW) contain_out_bad = { .k = 1, .in = CT_IN_BAD, .g = 7 };
static void contain_check_out_default (const void *vr)
{
  const CT(OutR) *r = vr;
  CU_ASSERT_EQ (r->k, 1);
  contain_check_in (&r->in, "", 0);
  CU_ASSERT_EQ (r->g, 7);
}

static CT(OutW) contain_out_ok = { .k = 1, .in = { "abc", 5 }, .g = 7 };
static void contain_check_out_ok (const void *vr)
{
  const CT(OutR) *r = vr;
  CU_ASSERT_EQ (r->k, 1);
  contain_check_in (&r->in, "abc", 5);
  CU_ASSERT_EQ (r->g, 7);
}

static CT(OutKW) contain_outk_bad = { .k = 1, .in = CT_IN_BAD };

static CT(UW) contain_u_bad = { ._d = 1, ._u.a = CT_IN_BAD };
static void contain_check_u_default (const void *vr)
{
  const CT(UR) *r = vr;
  CU_ASSERT_EQ_FATAL (r->_d, 1);
  contain_check_in (&r->_u.a, "", 0);
}

static CT(UTW) contain_ut_bad = { .u = { ._d = 1, ._u.a = CT_IN_BAD }, .g = 7 };
static void contain_check_ut_default (const void *vr)
{
  const CT(UTR) *r = vr;
  contain_check_u_default (&r->u);
  CU_ASSERT_EQ (r->g, 7);
}

static CT(UKW) contain_uk_bad = { .u = { ._d = 1, ._u.a = CT_IN_BAD }, .g = 7 };

static char contain_sq_v[][9] = { "ab", "abcdef" };
static CT(SqW) contain_sq_v_bad = { .v = CT_SEQ (contain_sq_v), .g = 7 };
static void contain_check_sq_v (const void *vr)
{
  const CT(SqR) *r = vr;
  CU_ASSERT_EQ (r->v._length, 0);
  CU_ASSERT_EQ (r->w._length, 0);
  CU_ASSERT_EQ (r->z._length, 0);
  CU_ASSERT_EQ (r->g, 7);
}

static CT(InW) contain_sq_w[] = { { "a", 1 }, CT_IN_BAD, { "c", 3 } };
static CT(SqW) contain_sq_w_bad = { .w = CT_SEQ (contain_sq_w), .g = 7 };
static void contain_check_sq_w (const void *vr)
{
  const CT(SqR) *r = vr;
  CU_ASSERT_EQ (r->v._length, 0);
  CU_ASSERT_EQ_FATAL (r->w._length, 3);
  contain_check_in (&r->w._buffer[0], "a", 1);
  contain_check_in (&r->w._buffer[1], "", 0);
  contain_check_in (&r->w._buffer[2], "c", 3);
  CU_ASSERT_EQ (r->z._length, 0);
  CU_ASSERT_EQ (r->g, 7);
}

static CT(InW) contain_sq_z[] = { { "a", 1 }, CT_IN_BAD };
static CT(SqW) contain_sq_z_bad = { .z = CT_SEQ (contain_sq_z), .g = 7 };

static char contain_tr_trim[][9] = { "a", "b", "c", "d" };
static CT(TrW) contain_tr_t_trim = { .t = CT_SEQ (contain_tr_trim) };
static void contain_check_tr_t_trim (const void *vr)
{
  const CT(TrR) *r = vr;
  CU_ASSERT_EQ_FATAL (r->t._length, 3);
  CU_ASSERT_STREQ (r->t._buffer[0], "a");
  CU_ASSERT_STREQ (r->t._buffer[2], "c");
  CU_ASSERT_EQ (r->u._length, 0);
}
static char contain_tr_u5[][9] = { "a", "b", "c", "d", "e" };
static CT(TrW) contain_tr_u_long = { .u = CT_SEQ (contain_tr_u5) };
static void contain_check_tr_u_long (const void *vr)
{
  const CT(TrR) *r = vr;
  CU_ASSERT_EQ (r->t._length, 0);
  CU_ASSERT_EQ_FATAL (r->u._length, 5);
  for (uint32_t i = 0; i < 5; i++)
    CU_ASSERT_STREQ (r->u._buffer[i], contain_tr_u5[i]);
}
static char contain_tr_bad[][9] = { "a", "toolong" };
static char contain_tr_bad_beyond[][9] = { "a", "b", "c", "toolong" };
static CT(TrW) contain_tr_t_bad = { .t = CT_SEQ (contain_tr_bad) };
static CT(TrW) contain_tr_u_bad = { .u = CT_SEQ (contain_tr_bad) };
static CT(TrOW) contain_tro_bad = { .in = { .t = CT_SEQ (contain_tr_bad) }, .g = 7 };
static CT(TrOW) contain_tro_bad_beyond = { .in = { .t = CT_SEQ (contain_tr_bad_beyond) }, .g = 7 };
static void contain_check_tro_default (const void *vr)
{
  const CT(TrOR) *r = vr;
  CU_ASSERT_EQ (r->in.t._length, 0);
  CU_ASSERT_EQ (r->in.u._length, 0);
  CU_ASSERT_EQ (r->g, 7);
}

static CT(ArW) contain_ar_b_bad = { .b = { CT_IN_BAD, { "b", 2 } }, .e = { { "c", 3 }, { "d", 4 } }, .g = 7 };
static void contain_check_ar_b (const void *vr)
{
  const CT(ArR) *r = vr;
  contain_check_in (&r->b[0], "", 0);
  contain_check_in (&r->b[1], "b", 2);
  contain_check_in (&r->e[0], "c", 3);
  contain_check_in (&r->e[1], "d", 4);
  CU_ASSERT_EQ (r->g, 7);
}
static CT(ArW) contain_ar_e_bad = { .b = { { "a", 1 }, { "b", 2 } }, .e = { { "c", 3 }, CT_IN_BAD }, .g = 7 };
static void contain_check_ar_e (const void *vr)
{
  const CT(ArR) *r = vr;
  contain_check_in (&r->b[0], "a", 1);
  contain_check_in (&r->b[1], "b", 2);
  contain_check_in (&r->e[0], "c", 3);
  contain_check_in (&r->e[1], "", 0);
  CU_ASSERT_EQ (r->g, 7);
}

static CdrStreamTryconstructContainArray_AwW contain_aw_bad = { .b = { { "a", 1 }, CT_IN_BAD }, .g = 7 };
static void contain_check_aw (const void *vr)
{
  const CdrStreamTryconstructContainArray_AwR *r = vr;
  contain_check_in (&r->b[0], "", 0);
  contain_check_in (&r->b[1], "", 0);
  CU_ASSERT_EQ (r->g, 7);
}

static CT(InW) contain_opt_in = CT_IN_BAD;
static CT(OptW) contain_opt_bad = { .in = &contain_opt_in, .g = 7 };
static CT(OptW) contain_opt_absent = { .in = NULL, .g = 7 };
static void contain_check_opt_absent (const void *vr)
{
  const CT(OptR) *r = vr;
  CU_ASSERT (r->in == NULL);
  CU_ASSERT_EQ (r->g, 7);
}

static CT(MutW) contain_mut_bad = { .k = 1, .in = CT_IN_BAD, .g = 7 };
static void contain_check_mut_default (const void *vr)
{
  const CT(MutR) *r = vr;
  CU_ASSERT_EQ (r->k, 1);
  contain_check_in (&r->in, "", 0);
  CU_ASSERT_EQ (r->g, 7);
}

static CT(NW) contain_n_bad = { .o = { .k = 1, .in = CT_IN_BAD, .g = 7 }, .g = 8 };
static void contain_check_n (const void *vr)
{
  const CT(NR) *r = vr;
  contain_check_out_default (&r->o);
  CU_ASSERT_EQ (r->g, 8);
}

static CT(BW) contain_b_bad = { .u = { ._d = CT(E3C), ._u.c = 5 }, .g = 7 };
static CT(BW) contain_b_ok = { .u = { ._d = CT(E3A), ._u.a = 5 }, .g = 7 };
static void contain_check_b_ok (const void *vr)
{
  const CT(BR) *r = vr;
  CU_ASSERT_EQ_FATAL (r->u._d, CT(E2A));
  CU_ASSERT_EQ (r->u._u.a, 5);
  CU_ASSERT_EQ (r->g, 7);
}

static CT(MuW) contain_mu = { .in = { .extra = 1, .x = 2 }, .g = 7 };

static CT(DeepW) contain_deep_both = { .o = { .in = CT_IN_BAD, .s = "abcdefg" }, .g = 7 };
static void contain_check_deep_both (const void *vr)
{
  const CT(DeepR) *r = vr;
  contain_check_in (&r->o.in, "", 0);
  CU_ASSERT_STREQ (r->o.s, "");
  CU_ASSERT_EQ (r->q._length, 0);
  CU_ASSERT_EQ (r->g, 7);
}
static CT(InW) contain_deep_q_beyond[] = { { "a", 1 }, { "b", 2 }, CT_IN_BAD };
static CT(DeepW) contain_deep_beyond = { .q = CT_SEQ (contain_deep_q_beyond), .g = 7 };
static void contain_check_deep_beyond (const void *vr)
{
  const CT(DeepR) *r = vr;
  CU_ASSERT_EQ_FATAL (r->q._length, 2);
  contain_check_in (&r->q._buffer[0], "a", 1);
  contain_check_in (&r->q._buffer[1], "b", 2);
  CU_ASSERT_EQ (r->g, 7);
}
static CT(InW) contain_deep_q_within[] = { CT_IN_BAD, { "b", 2 }, { "c", 3 } };
static CT(DeepW) contain_deep_within = { .q = CT_SEQ (contain_deep_q_within), .g = 7 };
static void contain_check_deep_within (const void *vr)
{
  const CT(DeepR) *r = vr;
  CU_ASSERT_EQ_FATAL (r->q._length, 2);
  contain_check_in (&r->q._buffer[0], "", 0);
  contain_check_in (&r->q._buffer[1], "b", 2);
  CU_ASSERT_EQ (r->g, 7);
}

#define CT_DEF DDS_OP_FLAG_TYPE_TC_DEF
#define CT_SUBDEF DDS_OP_FLAG_SUBTYPE_TC_DEF
#define CT_EXT(t, m) { DDS_OP_ADR, DDS_OP_VAL_EXT, 0, offsetof (CT(t), m), CT_DEF, true }
#define CT_CASE(t, m) { DDS_OP_JEQ4, DDS_OP_VAL_STU, 0, offsetof (CT(t), m), CT_DEF, true }
#define CT_END { 0, 0, 0, 0, 0, false }

/* The try-construct settings in the reader types that idlc emits in the ops,
   and those of arrays, that the test sets */
static const struct contain_patch contain_patch_out[] = { CT_EXT (OutR, in), CT_END };
static const struct contain_patch contain_patch_outk[] = { CT_EXT (OutKR, in), CT_END };
static const struct contain_patch contain_patch_u[] = { CT_CASE (UR, _u.a), CT_END };
static const struct contain_patch contain_patch_sq[] = {
  { DDS_OP_ADR, DDS_OP_VAL_SEQ, DDS_OP_VAL_STU, offsetof (CT(SqR), w), CT_SUBDEF, true },
  { DDS_OP_ADR, DDS_OP_VAL_SEQ, DDS_OP_VAL_STU, offsetof (CT(SqR), z), CT_DEF, true },
  CT_END
};
static const struct contain_patch contain_patch_none[] = { CT_END };
static const struct contain_patch contain_patch_tro[] = { CT_EXT (TrOR, in), CT_END };
static const struct contain_patch contain_patch_ar[] = {
  { DDS_OP_ADR, DDS_OP_VAL_ARR, DDS_OP_VAL_STU, offsetof (CT(ArR), b), CT_SUBDEF, true },
  { DDS_OP_ADR, DDS_OP_VAL_ARR, DDS_OP_VAL_STU, offsetof (CT(ArR), e), CT_SUBDEF, false },
  CT_END
};
static const struct contain_patch contain_patch_aw[] = {
  { DDS_OP_ADR, DDS_OP_VAL_ARR, DDS_OP_VAL_STU, offsetof (CdrStreamTryconstructContainArray_AwR, b), CT_DEF, false },
  CT_END
};
static const struct contain_patch contain_patch_opt[] = { CT_EXT (OptR, in), CT_END };
static const struct contain_patch contain_patch_mut[] = { CT_EXT (MutR, in), CT_END };
static const struct contain_patch contain_patch_n[] = { CT_EXT (NR, o), CT_EXT (OutR, in), CT_END };
static const struct contain_patch contain_patch_b[] = { CT_EXT (BR, u), CT_END };
static const struct contain_patch contain_patch_mu[] = { CT_EXT (MuR, in), CT_END };
static const struct contain_patch contain_patch_deep[] = {
  CT_EXT (DeepR, o), CT_EXT (DeepInR, in),
  { DDS_OP_ADR, DDS_OP_VAL_BSQ, DDS_OP_VAL_STU, offsetof (CT(DeepR), q), CT_SUBDEF, true },
  CT_END
};

CU_Test (ddsc_cdrstream, tryconstruct_containment)
{
  static const struct {
    const char *what;
    const dds_topic_descriptor_t *wtd, *rtd;
    const struct contain_patch *patches;
    const void *w;
    size_t rsize;
    enum dds_stream_normalize_result res;
    void (*check) (const void *r);
    const char *print; // if not null, the print of the sample contains it
  } tests[] = {
#define OK DDS_STREAM_NORMALIZE_SUCCESS
#define DROP DDS_STREAM_NORMALIZE_DISCARD
#define ERR DDS_STREAM_NORMALIZE_ERROR
#define T(w, r) &CT(w##_desc), &CT(r##_desc)
    // printing shows the value as received
    { "member", T(OutW, OutR), contain_patch_out, &contain_out_bad, sizeof (CT(OutR)), OK, contain_check_out_default, "\"abcdefg\"" },
    { "member, valid", T(OutW, OutR), contain_patch_out, &contain_out_ok, sizeof (CT(OutR)), OK, contain_check_out_ok },
    // nothing in the topic key may get a default value
    { "key member", T(OutKW, OutKR), contain_patch_outk, &contain_outk_bad, sizeof (CT(OutKR)), DROP, 0 },
    { "union topic case", T(UW, UR), contain_patch_u, &contain_u_bad, sizeof (CT(UR)), OK, contain_check_u_default, "\"abcdefg\"" },
    { "union member case", T(UTW, UTR), contain_patch_u, &contain_ut_bad, sizeof (CT(UTR)), OK, contain_check_ut_default },
    { "case of a key union", T(UKW, UKR), contain_patch_u, &contain_uk_bad, sizeof (CT(UKR)), DROP, 0 },
    // a bounded sequence of bounded strings with USE_DEFAULT
    { "sequence, element", T(SqW, SqR), contain_patch_sq, &contain_sq_v_bad, sizeof (CT(SqR)), OK, contain_check_sq_v },
    { "sequence element", T(SqW, SqR), contain_patch_sq, &contain_sq_w_bad, sizeof (CT(SqR)), OK, contain_check_sq_w },
    { "unbounded sequence", T(SqW, SqR), contain_patch_sq, &contain_sq_z_bad, sizeof (CT(SqR)), OK, contain_check_sq_v },
    // TRIM only applies to the length of the sequence, and has no effect on
    // an unbounded one; a member with USE_DEFAULT contains any other failure
    { "trimmed sequence", T(TrW, TrR), contain_patch_none, &contain_tr_t_trim, sizeof (CT(TrR)), OK, contain_check_tr_t_trim },
    { "trimmed sequence, element", T(TrW, TrR), contain_patch_none, &contain_tr_t_bad, sizeof (CT(TrR)), DROP, 0 },
    { "unbounded sequence, long", T(TrW, TrR), contain_patch_none, &contain_tr_u_long, sizeof (CT(TrR)), OK, contain_check_tr_u_long },
    { "unbounded sequence, discard", T(TrW, TrR), contain_patch_none, &contain_tr_u_bad, sizeof (CT(TrR)), DROP, 0 },
    { "member, trimmed sequence", T(TrOW, TrOR), contain_patch_tro, &contain_tro_bad, sizeof (CT(TrOR)), OK, contain_check_tro_default },
    { "member, trimmed sequence beyond bound", T(TrOW, TrOR), contain_patch_tro, &contain_tro_bad_beyond, sizeof (CT(TrOR)), OK, contain_check_tro_default },
    // the annotation of an array member applies to its elements
    { "array", T(ArW, ArR), contain_patch_ar, &contain_ar_b_bad, sizeof (CT(ArR)), OK, contain_check_ar_b },
    { "array element", T(ArW, ArR), contain_patch_ar, &contain_ar_e_bad, sizeof (CT(ArR)), OK, contain_check_ar_e },
    { "whole array", &CdrStreamTryconstructContainArray_AwW_desc, &CdrStreamTryconstructContainArray_AwR_desc, contain_patch_aw, &contain_aw_bad, sizeof (CdrStreamTryconstructContainArray_AwR), OK, contain_check_aw },
    // a sent optional member is absent, see also tryconstruct_optional_absent
    { "optional member", T(OptW, OptR), contain_patch_opt, &contain_opt_bad, sizeof (CT(OptR)), OK, contain_check_opt_absent },
    { "optional member, absent", T(OptW, OptR), contain_patch_opt, &contain_opt_absent, sizeof (CT(OptR)), OK, contain_check_opt_absent },
    { "mutable member", T(MutW, MutR), contain_patch_mut, &contain_mut_bad, sizeof (CT(MutR)), OK, contain_check_mut_default },
    // the innermost member with USE_DEFAULT contains the failure
    { "nested members", T(NW, NR), contain_patch_n, &contain_n_bad, sizeof (CT(NR)), OK, contain_check_n },
    // nothing after an invalid discriminator can be validated
    { "discriminator", T(BW, BR), contain_patch_b, &contain_b_bad, sizeof (CT(BR)), DROP, 0 },
    { "discriminator, valid", T(BW, BR), contain_patch_b, &contain_b_ok, sizeof (CT(BR)), OK, contain_check_b_ok },
    // must-understand is not subject to try-construct
    { "must understand", T(MuW, MuR), contain_patch_mu, &contain_mu, sizeof (CT(MuR)), ERR, 0 },
    // the outer member contains also the failure of the inner one
    { "inner and outer member", T(DeepW, DeepR), contain_patch_deep, &contain_deep_both, sizeof (CT(DeepR)), OK, contain_check_deep_both },
    // trimming drops an element that would get its default
    { "trimmed sequence, element beyond bound", T(DeepW, DeepR), contain_patch_deep, &contain_deep_beyond, sizeof (CT(DeepR)), OK, contain_check_deep_beyond },
    { "trimmed sequence, element within bound", T(DeepW, DeepR), contain_patch_deep, &contain_deep_within, sizeof (CT(DeepR)), OK, contain_check_deep_within }
#undef T
#undef ERR
#undef DROP
#undef OK
  };
  static const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    uint32_t *ops = contain_patched_ops (tests[i].rtd, tests[i].patches);
    dds_topic_descriptor_t rtd = *tests[i].rtd;
    rtd.m_ops = ops;
    struct dds_cdrstream_desc rdesc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rdesc, &rtd), DDS_RETCODE_OK);
    const uint32_t reprs = dds_stream_supported_data_representations (rdesc.ops.ops);
    for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
    {
      // a nested appendable type has no XCDR1 representation
      if (!(reprs & (versions[v] == XCDR1 ? DDS_DATA_REPRESENTATION_FLAG_XCDR1 : DDS_DATA_REPRESENTATION_FLAG_XCDR2)))
        continue;
      for (int big_endian = 0; big_endian <= 1; big_endian++)
      {
        tprintf ("%s xcdr%d big_endian %d\n", tests[i].what, versions[v] == XCDR1 ? 1 : 2, big_endian);
        void *r = ddsrt_calloc (1, tests[i].rsize);
        char print[1024] = "";
        const enum dds_stream_normalize_result res = contain_normalize (tests[i].wtd, &rdesc, tests[i].w, versions[v], big_endian, r, print, sizeof (print));
        CU_ASSERT_EQ (res, tests[i].res);
        if (res == DDS_STREAM_NORMALIZE_SUCCESS)
        {
          if (tests[i].check)
            tests[i].check (r);
          if (tests[i].print)
            CU_ASSERT (strstr (print, tests[i].print) != NULL);
          dds_stream_free_sample (r, &dds_cdrstream_default_allocator, rdesc.ops.ops);
        }
        ddsrt_free (r);
      }
    }
    dds_cdrstream_desc_fini (&rdesc, &dds_cdrstream_default_allocator);
    ddsrt_free (ops);
  }
}

#define CO(n) CdrStreamTryconstructOptional_##n

/* The writer values of tryconstruct_optional_absent: valid ones, and ones the
   reader cannot construct */
static char co_s_ok[9] = "ab", co_s_long[9] = "abcdefg";
static wchar_t co_w_ok[9] = L"ab", co_w_long[9] = L"abcdefg";
static CT(E3) co_e_ok = CT(E3B), co_e_bad = CT(E3C);
static uint16_t co_q_ok_buf[] = { 1, 2 }, co_q_long_buf[] = { 1, 2, 3 };
static dds_sequence_unsigned_short co_q_ok = CT_SEQ (co_q_ok_buf), co_q_long = CT_SEQ (co_q_long_buf);
static CT(E3) co_qe_ok_buf[] = { CT(E3A), CT(E3B) }, co_qe_bad_buf[] = { CT(E3A), CT(E3C) };
static dds_sequence_CdrStreamTryconstructContain_E3 co_qe_ok = CT_SEQ (co_qe_ok_buf), co_qe_bad = CT_SEQ (co_qe_bad_buf);
static CO(BmW) co_b_ok = CO(WA) | CO(WB), co_b_unknown = CO(WA) | CO(WC);
static CO(UW) co_u_ok = { ._d = 1, ._u.a = { "ab", 1 } }, co_u_bad = { ._d = 1, ._u.a = CT_IN_BAD };
static CO(InWA) co_a_ok = { { "ab", 1 }, { "cd", 2 } }, co_a_bad = { { "ab", 1 }, CT_IN_BAD };

/* The members of CO(FW); for b, failing means an unknown bit */
enum co_member { CO_S = 1, CO_W = 2, CO_E = 4, CO_Q = 8, CO_QE = 16, CO_T = 32, CO_B = 64, CO_U = 128, CO_A = 256 };

/* The writer sample with the members in FAIL out of the reader's range */
static void co_writer_sample (CO(FW) *w, unsigned fail)
{
  w->s = (fail & CO_S) ? &co_s_long : &co_s_ok;
  w->w = (fail & CO_W) ? &co_w_long : &co_w_ok;
  w->e = (fail & CO_E) ? &co_e_bad : &co_e_ok;
  w->q = (fail & CO_Q) ? &co_q_long : &co_q_ok;
  w->qe = (fail & CO_QE) ? &co_qe_bad : &co_qe_ok;
  w->t = (fail & CO_T) ? &co_s_long : &co_s_ok;
  w->b = (fail & CO_B) ? &co_b_unknown : &co_b_ok;
  w->u = (fail & CO_U) ? &co_u_bad : &co_u_ok;
  w->a = (fail & CO_A) ? &co_a_bad : &co_a_ok;
  w->g = 7;
}

/* Checks a reader sample read from co_writer_sample (FAIL): the members with
   USE_DEFAULT in FAIL are absent, except b, which loses its unknown bit; t is
   trimmed; and the others have the values that were sent */
static void co_check (const CO(FR) *r, unsigned fail)
{
  if (fail & CO_S)
    CU_ASSERT (r->s == NULL);
  else if (r->s == NULL)
    CU_FAIL ("s absent");
  else
    CU_ASSERT_STREQ (*r->s, "ab");
  if (fail & CO_W)
    CU_ASSERT (r->w == NULL);
  else if (r->w == NULL)
    CU_FAIL ("w absent");
  else
    CU_ASSERT (wcscmp (*r->w, L"ab") == 0);
  if (fail & CO_E)
    CU_ASSERT (r->e == NULL);
  else if (r->e == NULL)
    CU_FAIL ("e absent");
  else
    CU_ASSERT_EQ (*r->e, CT(E2B));
  if (fail & CO_Q)
    CU_ASSERT (r->q == NULL);
  else if (r->q == NULL)
    CU_FAIL ("q absent");
  else
  {
    CU_ASSERT_EQ_FATAL (r->q->_length, 2);
    CU_ASSERT_EQ (r->q->_buffer[0], 1);
    CU_ASSERT_EQ (r->q->_buffer[1], 2);
  }
  if (fail & CO_QE)
    CU_ASSERT (r->qe == NULL);
  else if (r->qe == NULL)
    CU_FAIL ("qe absent");
  else
  {
    CU_ASSERT_EQ_FATAL (r->qe->_length, 2);
    CU_ASSERT_EQ (r->qe->_buffer[0], CT(E2A));
    CU_ASSERT_EQ (r->qe->_buffer[1], CT(E2B));
  }
  if (r->t == NULL)
    CU_FAIL ("t absent");
  else
    CU_ASSERT_STREQ (*r->t, (fail & CO_T) ? "abcd" : "ab");
  if (r->b == NULL)
    CU_FAIL ("b absent");
  else
    CU_ASSERT_EQ (*r->b, (fail & CO_B) ? CO(RA) : (CO(RA) | CO(RB)));
  if (fail & CO_U)
    CU_ASSERT (r->u == NULL);
  else if (r->u == NULL)
    CU_FAIL ("u absent");
  else
  {
    CU_ASSERT_EQ_FATAL (r->u->_d, 1);
    contain_check_in (&r->u->_u.a, "ab", 1);
  }
  if (fail & CO_A)
    CU_ASSERT (r->a == NULL);
  else if (r->a == NULL)
    CU_FAIL ("a absent");
  else
  {
    contain_check_in (&(*r->a)[0], "ab", 1);
    contain_check_in (&(*r->a)[1], "cd", 2);
  }
  CU_ASSERT_EQ (r->g, 7);
}

CU_Test (ddsc_cdrstream, tryconstruct_optional_absent)
{
  /* An optional member with USE_DEFAULT whose value cannot be constructed is
     absent, whatever its type, rather than present with the default value of
     its type. TRIM still trims, and a bitmask drops the bits that the reader
     does not know, which is not a failure. The three pairs of types differ only in their
     extensibility and so share their C layout, that of CO(FR) and CO(FW). */
  static const struct { const dds_topic_descriptor_t *wtd, *rtd; } types[] = {
    { &CO(FW_desc), &CO(FR_desc) },
    { &CO(AW_desc), &CO(AR_desc) },
    { &CO(MW_desc), &CO(MR_desc) }
  };
  static const unsigned fails[] = {
    0, CO_S, CO_W, CO_E, CO_Q, CO_QE, CO_T, CO_B, CO_U, CO_A,
    CO_S | CO_W | CO_E | CO_Q | CO_QE | CO_T | CO_B | CO_U | CO_A
  };
  static const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  for (size_t t = 0; t < sizeof (types) / sizeof (types[0]); t++)
  {
    struct dds_cdrstream_desc rdesc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rdesc, types[t].rtd), DDS_RETCODE_OK);
    const uint32_t reprs = dds_stream_supported_data_representations (rdesc.ops.ops);
    for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
    {
      if (!(reprs & (versions[v] == XCDR1 ? DDS_DATA_REPRESENTATION_FLAG_XCDR1 : DDS_DATA_REPRESENTATION_FLAG_XCDR2)))
        continue;
      for (int big_endian = 0; big_endian <= 1; big_endian++)
      {
        for (size_t f = 0; f < sizeof (fails) / sizeof (fails[0]); f++)
        {
          tprintf ("%s xcdr%d big_endian %d fail %x\n", types[t].rtd->m_typename, versions[v] == XCDR1 ? 1 : 2, big_endian, fails[f]);
          /* Read a valid sample first, so that reading the next one into the
             same sample also has to free the members that become absent */
          CO(FR) r;
          memset (&r, 0, sizeof (r));
          CO(FW) w;
          co_writer_sample (&w, 0);
          CU_ASSERT_EQ_FATAL (contain_normalize (types[t].wtd, &rdesc, &w, versions[v], big_endian, &r, NULL, 0), DDS_STREAM_NORMALIZE_SUCCESS);
          co_check (&r, 0);
          co_writer_sample (&w, fails[f]);
          CU_ASSERT_EQ_FATAL (contain_normalize (types[t].wtd, &rdesc, &w, versions[v], big_endian, &r, NULL, 0), DDS_STREAM_NORMALIZE_SUCCESS);
          co_check (&r, fails[f]);
          dds_stream_free_sample (&r, a, rdesc.ops.ops);
        }
      }
    }
    dds_cdrstream_desc_fini (&rdesc, a);
  }
}

/* Runs both versions and endiannesses (as far as the reader type supports
   them) of writer type WTD and reader type RTD, reading sample W into a new
   sample and checking it with CHECK. With W0, it also reads W0 first and
   checks it with CHECK0, so that reading W into the same sample also frees the
   members that become absent. */
static void co_run (const dds_topic_descriptor_t *wtd, const dds_topic_descriptor_t *rtd, const void *w0, void (*check0) (const void *r), const void *w, size_t rsize, void (*check) (const void *r))
{
  static const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc rdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rdesc, rtd), DDS_RETCODE_OK);
  const uint32_t reprs = dds_stream_supported_data_representations (rdesc.ops.ops);
  for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
  {
    if (!(reprs & (versions[v] == XCDR1 ? DDS_DATA_REPRESENTATION_FLAG_XCDR1 : DDS_DATA_REPRESENTATION_FLAG_XCDR2)))
      continue;
    for (int big_endian = 0; big_endian <= 1; big_endian++)
    {
      tprintf ("%s xcdr%d big_endian %d reuse %d\n", rtd->m_typename, versions[v] == XCDR1 ? 1 : 2, big_endian, w0 != NULL);
      void *r = ddsrt_calloc (1, rsize);
      if (w0)
      {
        CU_ASSERT_EQ_FATAL (contain_normalize (wtd, &rdesc, w0, versions[v], big_endian, r, NULL, 0), DDS_STREAM_NORMALIZE_SUCCESS);
        check0 (r);
      }
      CU_ASSERT_EQ_FATAL (contain_normalize (wtd, &rdesc, w, versions[v], big_endian, r, NULL, 0), DDS_STREAM_NORMALIZE_SUCCESS);
      check (r);
      dds_stream_free_sample (r, a, rdesc.ops.ops);
      ddsrt_free (r);
    }
  }
  dds_cdrstream_desc_fini (&rdesc, a);
}

/* The writer and reader types of tryconstruct_optional_absent_nested and
   tryconstruct_optional_absent_in_key differ only in their extensibility and
   so share their C layout, that of CO(NW) and CO(NR), and of CO(KW) and
   CO(KR) */
static CO(NInW) co_n_q[] = {
  { .s = &co_s_long, .e = &co_e_ok, .x = 4 },
  { .s = &co_s_ok, .e = &co_e_bad, .x = 5 },
  { .s = &co_s_ok, .e = &co_e_ok, .x = 6 }
};
static CO(NW) co_n = { .in = { .s = &co_s_long, .e = &co_e_bad, .x = 3 }, .q = CT_SEQ (co_n_q), .g = 7 };
static CO(NInW) co_n_q_ok[] = {
  { .s = &co_s_ok, .e = &co_e_ok, .x = 4 },
  { .s = &co_s_ok, .e = &co_e_ok, .x = 5 },
  { .s = &co_s_ok, .e = &co_e_ok, .x = 6 }
};
static CO(NW) co_n_ok = { .in = { .s = &co_s_ok, .e = &co_e_ok, .x = 3 }, .q = CT_SEQ (co_n_q_ok), .g = 7 };

/* Checks optional member S and E of NIN for presence and value, and X */
static void co_check_nin (const CO(NInR) *nin, bool s, bool e, uint32_t x)
{
  if (!s)
    CU_ASSERT (nin->s == NULL);
  else if (nin->s == NULL)
    CU_FAIL ("s absent");
  else
    CU_ASSERT_STREQ (*nin->s, "ab");
  if (!e)
    CU_ASSERT (nin->e == NULL);
  else if (nin->e == NULL)
    CU_FAIL ("e absent");
  else
    CU_ASSERT_EQ (*nin->e, CT(E2B));
  CU_ASSERT_EQ (nin->x, x);
}

static void co_check_n (const void *vr)
{
  const CO(NR) *r = vr;
  co_check_nin (&r->in, false, false, 3);
  CU_ASSERT_EQ_FATAL (r->q._length, 3);
  co_check_nin (&r->q._buffer[0], false, true, 4);
  co_check_nin (&r->q._buffer[1], true, false, 5);
  co_check_nin (&r->q._buffer[2], true, true, 6);
  CU_ASSERT_EQ (r->g, 7);
}

static void co_check_n_ok (const void *vr)
{
  const CO(NR) *r = vr;
  co_check_nin (&r->in, true, true, 3);
  CU_ASSERT_EQ_FATAL (r->q._length, 3);
  for (uint32_t i = 0; i < 3; i++)
    co_check_nin (&r->q._buffer[i], true, true, 4 + i);
  CU_ASSERT_EQ (r->g, 7);
}

static CT(InW) co_k_in_ok = { "ab", 1 };
static CO(KW) co_k_bad = {
  .k = { .id = 1, .s = &co_s_long, .w = &co_w_long, .e = &co_e_bad, .q = &co_q_long, .i = &contain_opt_in, .b = &co_b_unknown, .u = &co_u_bad, .a = &co_a_bad },
  .g = 7
};
static CO(KW) co_k_ok = {
  .k = { .id = 1, .s = &co_s_ok, .w = &co_w_ok, .e = &co_e_ok, .q = &co_q_ok, .i = &co_k_in_ok, .b = &co_b_ok, .u = &co_u_ok, .a = &co_a_ok },
  .g = 7
};

static void co_check_k_absent (const void *vr)
{
  const CO(KR) *r = vr;
  CU_ASSERT_EQ (r->k.id, 1);
  CU_ASSERT (r->k.s == NULL);
  CU_ASSERT (r->k.w == NULL);
  CU_ASSERT (r->k.e == NULL);
  CU_ASSERT (r->k.q == NULL);
  CU_ASSERT (r->k.i == NULL);
  CU_ASSERT (r->k.u == NULL);
  CU_ASSERT (r->k.a == NULL);
  if (r->k.b == NULL)
    CU_FAIL ("b absent");
  else
    CU_ASSERT_EQ (*r->k.b, CO(RA));
  CU_ASSERT_EQ (r->g, 7);
}

static void co_check_k_present (const void *vr)
{
  const CO(KR) *r = vr;
  CU_ASSERT_EQ (r->k.id, 1);
  if (!(r->k.s && r->k.w && r->k.e && r->k.q && r->k.i && r->k.b && r->k.u && r->k.a))
    CU_FAIL ("member absent");
  else
  {
    CU_ASSERT_STREQ (*r->k.s, "ab");
    CU_ASSERT (wcscmp (*r->k.w, L"ab") == 0);
    CU_ASSERT_EQ (*r->k.e, CT(E2B));
    CU_ASSERT_EQ (r->k.q->_length, 2);
    contain_check_in (r->k.i, "ab", 1);
    CU_ASSERT_EQ (*r->k.b, CO(RA) | CO(RB));
    CU_ASSERT_EQ_FATAL (r->k.u->_d, 1);
    contain_check_in (&r->k.u->_u.a, "ab", 1);
    contain_check_in (&(*r->k.a)[0], "ab", 1);
    contain_check_in (&(*r->k.a)[1], "cd", 2);
  }
  CU_ASSERT_EQ (r->g, 7);
}

CU_Test (ddsc_cdrstream, tryconstruct_optional_absent_nested)
{
  /* An optional member contains its own failure also inside a member or a
     sequence element with USE_DEFAULT, which then keep their other values */
  static const struct { const dds_topic_descriptor_t *wtd, *rtd; } types[] = {
    { &CO(NW_desc), &CO(NR_desc) },
    { &CO(MNW_desc), &CO(MNR_desc) }
  };
  for (size_t t = 0; t < sizeof (types) / sizeof (types[0]); t++)
  {
    co_run (types[t].wtd, types[t].rtd, NULL, NULL, &co_n_ok, sizeof (CO(NR)), co_check_n_ok);
    co_run (types[t].wtd, types[t].rtd, NULL, NULL, &co_n, sizeof (CO(NR)), co_check_n);
    co_run (types[t].wtd, types[t].rtd, &co_n_ok, co_check_n_ok, &co_n, sizeof (CO(NR)), co_check_n);
  }
}

CU_Test (ddsc_cdrstream, tryconstruct_optional_absent_in_key)
{
  /* The optional members of a keyed struct in the topic key are not part of
     the key, so they are absent if they cannot be constructed, whatever their
     type, and a bitmask drops its unknown bits */
  static const struct { const dds_topic_descriptor_t *wtd, *rtd; } types[] = {
    { &CO(KW_desc), &CO(KR_desc) },
    { &CO(MKW_desc), &CO(MKR_desc) },
    { &CO(MKW2_desc), &CO(MKR2_desc) },
    { &CO(AKW_desc), &CO(AKR_desc) }
  };
  for (size_t t = 0; t < sizeof (types) / sizeof (types[0]); t++)
  {
    co_run (types[t].wtd, types[t].rtd, NULL, NULL, &co_k_ok, sizeof (CO(KR)), co_check_k_present);
    co_run (types[t].wtd, types[t].rtd, NULL, NULL, &co_k_bad, sizeof (CO(KR)), co_check_k_absent);
    co_run (types[t].wtd, types[t].rtd, &co_k_ok, co_check_k_present, &co_k_bad, sizeof (CO(KR)), co_check_k_absent);
  }
}

#undef CO

CU_Test (ddsc_cdrstream, tryconstruct_containment_flat)
{
  /* A type in which every member has the same layout in memory as in CDR is
     read by copying the data, but that would copy an enum value that the
     reader does not know into a member that should get its default value */
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  static const CdrStreamTryconstructContainFlat_OutW w = { .a = 1, .in = { .e = CdrStreamTryconstructContain_E3C, .x = 5 }, .g = 7 };
  struct dds_cdrstream_desc rdesc, wdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rdesc, &CdrStreamTryconstructContainFlat_OutR_desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&wdesc, &CdrStreamTryconstructContainFlat_OutW_desc), DDS_RETCODE_OK);
  rdesc.opt_size_xcdr1 = dds_stream_check_optimize (&rdesc, XCDR1);
  rdesc.opt_size_xcdr2 = dds_stream_check_optimize (&rdesc, XCDR2);
  static const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
  for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
  {
    tprintf ("xcdr%d\n", versions[v] == XCDR1 ? 1 : 2);
    // without USE_DEFAULT, the type would be copied
    CU_ASSERT_NEQ (dds_stream_check_optimize (&wdesc, versions[v]), 0);
    CdrStreamTryconstructContainFlat_OutR r;
    memset (&r, 0xff, sizeof (r));
    CU_ASSERT_EQ (contain_normalize (&CdrStreamTryconstructContainFlat_OutW_desc, &rdesc, &w, versions[v], false, &r, NULL, 0), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (r.a, 1);
    CU_ASSERT_EQ (r.in.e, CdrStreamTryconstructContain_E2A);
    CU_ASSERT_EQ (r.in.x, 0);
    CU_ASSERT_EQ (r.g, 7);
  }
  dds_cdrstream_desc_fini (&wdesc, a);
  dds_cdrstream_desc_fini (&rdesc, a);

  /* A member with USE_DEFAULT that contains nothing that can fail is still
     copied */
  static const CdrStreamTryconstructContainFlat_PR pw = { .a = 1, .p = { .x = -2, .y = 3 }, .g = 7 };
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rdesc, &CdrStreamTryconstructContainFlat_PR_desc), DDS_RETCODE_OK);
  for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
  {
    tprintf ("PR xcdr%d\n", versions[v] == XCDR1 ? 1 : 2);
    CU_ASSERT_NEQ (dds_stream_check_optimize (&rdesc, versions[v]), 0);
    CdrStreamTryconstructContainFlat_PR r;
    memset (&r, 0xff, sizeof (r));
    CU_ASSERT_EQ (contain_normalize (&CdrStreamTryconstructContainFlat_PR_desc, &rdesc, &pw, versions[v], false, &r, NULL, 0), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (memcmp (&r, &pw, sizeof (r)), 0);
  }
  dds_cdrstream_desc_fini (&rdesc, a);

  /* A typedef'd array of enums with USE_DEFAULT whose elements have DISCARD
     gets its default value as a whole, so it must not be copied either */
  static const CdrStreamTryconstructContainFlatArray_AW aw = { .a = 1, .x = { CdrStreamTryconstructContain_E3B, CdrStreamTryconstructContain_E3C }, .g = 7 };
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rdesc, &CdrStreamTryconstructContainFlatArray_AR_desc), DDS_RETCODE_OK);
  rdesc.opt_size_xcdr1 = dds_stream_check_optimize (&rdesc, XCDR1);
  rdesc.opt_size_xcdr2 = dds_stream_check_optimize (&rdesc, XCDR2);
  for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
  {
    tprintf ("AR xcdr%d\n", versions[v] == XCDR1 ? 1 : 2);
    CU_ASSERT_EQ (dds_stream_check_optimize (&rdesc, versions[v]), 0);
    CdrStreamTryconstructContainFlatArray_AR r;
    memset (&r, 0xff, sizeof (r));
    CU_ASSERT_EQ (contain_normalize (&CdrStreamTryconstructContainFlatArray_AW_desc, &rdesc, &aw, versions[v], false, &r, NULL, 0), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (r.a, 1);
    CU_ASSERT_EQ (r.x[0], CdrStreamTryconstructContain_E2A);
    CU_ASSERT_EQ (r.x[1], CdrStreamTryconstructContain_E2A);
    CU_ASSERT_EQ (r.g, 7);
  }
  dds_cdrstream_desc_fini (&rdesc, a);
}

CU_Test (ddsc_cdrstream, tryconstruct_containment_truncated)
{
  /* Malformed data inside a member with USE_DEFAULT remains an error */
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  uint32_t *ops = contain_patched_ops (&CT(OutR_desc), contain_patch_out);
  dds_topic_descriptor_t rtd = CT(OutR_desc);
  rtd.m_ops = ops;
  struct dds_cdrstream_desc rdesc, wdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rdesc, &rtd), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&wdesc, &CT(OutW_desc)), DDS_RETCODE_OK);
  static const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
  for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
  {
    dds_ostream_t os;
    dds_ostream_init (&os, a, 0, versions[v]);
    CU_ASSERT_FATAL (dds_stream_write_sample (&os, a, &contain_out_bad, &wdesc));
    // k, the length of in.s, and part of in.s
    uint32_t size;
    CU_ASSERT_EQ (dds_stream_normalize (os.m_buffer, 10, false, versions[v], &rdesc, false, &size), DDS_STREAM_NORMALIZE_ERROR);
    dds_ostream_fini (&os, a);
  }
  dds_cdrstream_desc_fini (&wdesc, a);
  dds_cdrstream_desc_fini (&rdesc, a);
  ddsrt_free (ops);
}

#define CA(n) CdrStreamTryconstructArray_##n

/* Which string in the writer sample of the array tests is too long */
enum array_tc_bad { ATB_NONE, ATB_A, ATB_E, ATB_W, ATB_T, ATB_B, ATB_R, ATB_S, ATB_Y, ATB_Q, ATB_UA, ATB_UE };

static void array_tc_set2 (char (*dst)[9], const char *s0, const char *s1)
{
  ddsrt_strlcpy (dst[0], s0, sizeof (dst[0]));
  ddsrt_strlcpy (dst[1], s1, sizeof (dst[1]));
}

static void array_tc_set2r (char (*dst)[5], const char *s0, const char *s1)
{
  ddsrt_strlcpy (dst[0], s0, sizeof (dst[0]));
  ddsrt_strlcpy (dst[1], s1, sizeof (dst[1]));
}

/* Fills in writer sample W, with string BAD where ATB says, and in X what the
   reader should get */
static void array_tc_samples (CA(ArW) *w, CA(SW) *wq, CA(ArR) *x, CA(SA) *xq, enum array_tc_bad atb)
{
  static const char bad[] = "abcdefg", trimmed[] = "abcd";
  memset (w, 0, sizeof (*w));
  memset (x, 0, sizeof (*x));
  array_tc_set2 (w->a, "a0", (atb == ATB_A) ? bad : "a1");
  array_tc_set2 (w->e, "e0", (atb == ATB_E) ? bad : "e1");
  array_tc_set2 (w->w, "w0", (atb == ATB_W) ? bad : "w1");
  array_tc_set2 (w->t, "t0", (atb == ATB_T) ? bad : "t1");
  ddsrt_strlcpy (w->b[0].s, "b0", sizeof (w->b[0].s));
  w->b[0].x = 1;
  ddsrt_strlcpy (w->b[1].s, (atb == ATB_B) ? bad : "b1", sizeof (w->b[1].s));
  w->b[1].x = 2;
  array_tc_set2 (w->r, "r0", (atb == ATB_R) ? bad : "r1");
  array_tc_set2 (w->s, "s0", (atb == ATB_S) ? bad : "s1");
  array_tc_set2 (w->y, "y0", (atb == ATB_Y) ? bad : "y1");
  array_tc_set2 (wq[0], "q0", (atb == ATB_Q) ? bad : "q1");
  array_tc_set2 (wq[1], "q2", "q3");
  w->q = (dds_sequence_CdrStreamTryconstructArray_SW) { ._maximum = 2, ._length = 2, ._buffer = wq, ._release = false };
  if (atb == ATB_UE)
  {
    w->u._d = 2;
    array_tc_set2 (w->u._u.e, "u0", bad);
  }
  else
  {
    w->u._d = 1;
    array_tc_set2 (w->u._u.a, "u0", (atb == ATB_UA) ? bad : "u1");
  }
  w->g = 7;

  // USE_DEFAULT for the elements: only that element
  array_tc_set2r (x->a, "a0", (atb == ATB_A) ? "" : "a1");
  array_tc_set2r (x->e, "e0", (atb == ATB_E) ? "" : "e1");
  // USE_DEFAULT for the array, DISCARD for the elements: the whole array,
  // also for a typedef'd array, which has no element flags of its own here
  array_tc_set2r (x->w, (atb == ATB_W) ? "" : "w0", (atb == ATB_W) ? "" : "w1");
  array_tc_set2r (x->t, (atb == ATB_T) ? "" : "t0", (atb == ATB_T) ? "" : "t1");
  ddsrt_strlcpy (x->b[0].s, "b0", sizeof (x->b[0].s));
  x->b[0].x = 1;
  ddsrt_strlcpy (x->b[1].s, (atb == ATB_B) ? "" : "b1", sizeof (x->b[1].s));
  x->b[1].x = (atb == ATB_B) ? 0 : 2;
  // TRIM on the member, on the member with a typedef'd array, and in the
  // typedef: the elements are trimmed
  array_tc_set2r (x->r, "r0", (atb == ATB_R) ? trimmed : "r1");
  array_tc_set2r (x->s, "s0", (atb == ATB_S) ? trimmed : "s1");
  array_tc_set2r (x->y, "y0", (atb == ATB_Y) ? trimmed : "y1");
  // USE_DEFAULT on the elements of a sequence that are typedef'd arrays: the
  // whole array that is an element
  array_tc_set2r (xq[0], (atb == ATB_Q) ? "" : "q0", (atb == ATB_Q) ? "" : "q1");
  array_tc_set2r (xq[1], "q2", "q3");
  x->q = (dds_sequence_CdrStreamTryconstructArray_SA) { ._maximum = 2, ._length = 2, ._buffer = xq, ._release = false };
  // the same in union cases
  if (atb == ATB_UE)
  {
    x->u._d = 2;
    array_tc_set2r (x->u._u.e, "u0", "");
  }
  else
  {
    x->u._d = 1;
    array_tc_set2r (x->u._u.a, (atb == ATB_UA) ? "" : "u0", (atb == ATB_UA) ? "" : "u1");
  }
  x->g = 7;
}

static void array_tc_check2 (const char *what, const char (*r)[5], const char (*x)[5])
{
  for (int i = 0; i < 2; i++)
  {
    if (strcmp (r[i], x[i]) != 0)
    {
      tprintf ("%s[%d]: \"%s\", expected \"%s\"\n", what, i, r[i], x[i]);
      CU_FAIL ("unexpected value");
    }
  }
}

static void array_tc_check (const CA(ArR) *r, const CA(ArR) *x)
{
  array_tc_check2 ("a", r->a, x->a);
  array_tc_check2 ("e", r->e, x->e);
  array_tc_check2 ("w", r->w, x->w);
  array_tc_check2 ("t", r->t, x->t);
  for (int i = 0; i < 2; i++)
  {
    CU_ASSERT_STREQ (r->b[i].s, x->b[i].s);
    CU_ASSERT_EQ (r->b[i].x, x->b[i].x);
  }
  array_tc_check2 ("r", r->r, x->r);
  array_tc_check2 ("s", r->s, x->s);
  array_tc_check2 ("y", r->y, x->y);
  CU_ASSERT_EQ_FATAL (r->q._length, x->q._length);
  for (uint32_t i = 0; i < x->q._length; i++)
    array_tc_check2 ("q", r->q._buffer[i], x->q._buffer[i]);
  CU_ASSERT_EQ_FATAL (r->u._d, x->u._d);
  if (x->u._d == 1)
    array_tc_check2 ("u.a", r->u._u.a, x->u._u.a);
  else
    array_tc_check2 ("u.e", r->u._u.e, x->u._u.e);
  CU_ASSERT_EQ (r->g, x->g);
}

/* The try-construct of a member, union case or sequence element that holds
   an array applies to the array as a whole, and the element flags in the type
   object to each element, also for a typedef'd array. TRIM on the array
   applies to its elements. Written in both byte orders, normalized in place
   and read. */
CU_Test (ddsc_cdrstream, tryconstruct_array)
{
  static const struct { const char *what; enum array_tc_bad atb; } tests[] = {
    { "valid", ATB_NONE },
    { "member, also for the elements", ATB_A },
    { "elements", ATB_E },
    { "member, elements discard", ATB_W },
    { "member, typedef'd array", ATB_T },
    { "member, structs", ATB_B },
    { "member trim", ATB_R },
    { "member trim, typedef'd array", ATB_S },
    { "trim in the typedef", ATB_Y },
    { "sequence element, typedef'd array", ATB_Q },
    { "union case, typedef'd array", ATB_UA },
    { "union case, elements", ATB_UE }
  };
  static const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
  struct dds_cdrstream_desc rdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rdesc, &CA(ArR_desc)), DDS_RETCODE_OK);
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    CA(ArW) w;
    CA(SW) wq[2];
    CA(ArR) x;
    CA(SA) xq[2];
    array_tc_samples (&w, wq, &x, xq, tests[i].atb);
    for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
    {
      for (int big_endian = 0; big_endian <= 1; big_endian++)
      {
        tprintf ("%s xcdr%d big_endian %d\n", tests[i].what, versions[v] == XCDR1 ? 1 : 2, big_endian);
        CA(ArR) r;
        memset (&r, 0, sizeof (r));
        CU_ASSERT_EQ_FATAL (contain_normalize (&CA(ArW_desc), &rdesc, &w, versions[v], big_endian, &r, NULL, 0), DDS_STREAM_NORMALIZE_SUCCESS);
        array_tc_check (&r, &x);
        dds_stream_free_sample (&r, &dds_cdrstream_default_allocator, rdesc.ops.ops);
      }
    }
  }
  dds_cdrstream_desc_fini (&rdesc, &dds_cdrstream_default_allocator);

  /* Without try-construct, an element that is too long discards the sample */
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rdesc, &CA(DiR_desc)), DDS_RETCODE_OK);
  CA(DiW) dw = { .g = 7 };
  array_tc_set2 (dw.d, "d0", "abcdefg");
  for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
  {
    CA(DiR) r;
    memset (&r, 0, sizeof (r));
    CU_ASSERT_EQ (contain_normalize (&CA(DiW_desc), &rdesc, &dw, versions[v], false, &r, NULL, 0), DDS_STREAM_NORMALIZE_DISCARD);
  }
  dds_cdrstream_desc_fini (&rdesc, &dds_cdrstream_default_allocator);
}

#undef CA

#undef CT_END
#undef CT_CASE
#undef CT_EXT
#undef CT_SUBDEF
#undef CT_DEF
#undef CT_IN_BAD
#undef CT_SEQ
#undef CT

#undef KEY_USE_REGULAR
#undef KL

CU_Test (ddsc_cdrstream, tryconstruct_mutable_discard)
{
  char fitting[9] = "Ab!?", oversized[9] = "Ab!?xyz";
  uint16_t values[] = { 17, 258, 4660, 57005, 48879 };
  dds_sequence_uint16 seq3 = { 5, 3, values, false }, seq5 = { 5, 5, values, false };
  const struct {
    CdrStreamTryconstruct_mutable_wide sample;
    enum dds_stream_normalize_result expected;
  } tests[] = {
    { { &fitting, &seq3, 0xc0dec0de }, DDS_STREAM_NORMALIZE_SUCCESS },
    { { &oversized, &seq3, 0xc0dec0de }, DDS_STREAM_NORMALIZE_DISCARD },
    { { &fitting, &seq5, 0xc0dec0de }, DDS_STREAM_NORMALIZE_DISCARD }
  };
  const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
  struct dds_cdrstream_desc writer, reader;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&writer, &CdrStreamTryconstruct_mutable_wide_desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&reader, &CdrStreamTryconstruct_mutable_narrow_desc), DDS_RETCODE_OK);
  for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
  {
    for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
    {
      dds_ostream_t os;
      dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, versions[v]);
      CU_ASSERT_FATAL (dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &tests[i].sample, &writer));
      uint32_t size;
      CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, os.m_index, false, versions[v], &writer, false, &size), DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ_FATAL (size, os.m_index);
      CU_ASSERT_EQ (dds_stream_normalize (os.m_buffer, os.m_index, false, versions[v], &reader, false, &size), tests[i].expected);
      dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
    }
  }
  dds_cdrstream_desc_fini (&reader, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&writer, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, tryconstruct_normalize_idempotent)
{
  /* Normalizing data that normalize produced must succeed and leave every
     byte as it is, also where it constructed values with TRIM, USE_DEFAULT
     or by dropping unknown bits. Data from either byte order and in either
     encoding version, normalized once more in native byte order. The wide
     strings are cut in the middle of a surrogate pair, once with the high
     and once with the low half at the cut, and the one that gets its default
     starts with a surrogate pair. */
  static char q1[][9] = { "a", "abcdefgh", "c" };
  static wchar_t q3[][9] = { L"abc\U0001F600", L"x" };
  static CdrStreamTryconstructIdem_ew e2[] = { CdrStreamTryconstructIdem_EWB, CdrStreamTryconstructIdem_EWC };
  static CdrStreamTryconstructIdem_bmw b2[] = { CdrStreamTryconstructIdem_W0 | CdrStreamTryconstructIdem_W2 };
  static int32_t q2[] = { 1, 2, 3 };
  const CdrStreamTryconstructIdem_tw w = {
    .s1 = "abcdef", .s2 = "abcdef", .w1 = L"ab\U0001F600", .w2 = L"\U0001F600abc",
    .e1 = CdrStreamTryconstructIdem_EWC,
    .e2 = { ._length = 2, ._maximum = 2, ._buffer = e2 },
    .e3 = { CdrStreamTryconstructIdem_EWC, CdrStreamTryconstructIdem_EWB },
    .b1 = CdrStreamTryconstructIdem_W1 | CdrStreamTryconstructIdem_W2,
    .b2 = { ._length = 1, ._maximum = 1, ._buffer = b2 },
    .q1 = { ._length = 3, ._maximum = 3, ._buffer = q1 },
    .q2 = { ._length = 3, ._maximum = 3, ._buffer = q2 },
    .q3 = { ._length = 2, ._maximum = 2, ._buffer = q3 },
    .v = { ._d = 1, ._u.c = CdrStreamTryconstructIdem_EWC }
  };
  struct dds_cdrstream_desc wdesc, rdesc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&wdesc, &CdrStreamTryconstructIdem_tw_desc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rdesc, &CdrStreamTryconstructIdem_t_desc), DDS_RETCODE_OK);
  static const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
  for (size_t v = 0; v < sizeof (versions) / sizeof (versions[0]); v++)
  {
    for (int big_endian = 0; big_endian <= 1; big_endian++)
    {
      tprintf ("xcdr%d big_endian %d\n", versions[v] == XCDR1 ? 1 : 2, big_endian);
      dds_ostream_t os;
      if (big_endian)
      {
        dds_ostreamBE_t osbe;
        dds_ostreamBE_init (&osbe, &dds_cdrstream_default_allocator, 0, versions[v]);
        CU_ASSERT_FATAL (dds_stream_write_sampleBE (&osbe, &dds_cdrstream_default_allocator, &w, &wdesc));
        os = osbe.x;
      }
      else
      {
        dds_ostreamLE_t osle;
        dds_ostreamLE_init (&osle, &dds_cdrstream_default_allocator, 0, versions[v]);
        CU_ASSERT_FATAL (dds_stream_write_sampleLE (&osle, &dds_cdrstream_default_allocator, &w, &wdesc));
        os = osle.x;
      }
      const bool bswap = big_endian == (DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN);
      uint32_t size1, size2;
      CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, os.m_index, bswap, versions[v], &rdesc, false, &size1), DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ_FATAL (size1, os.m_index);
      unsigned char * const once = ddsrt_memdup (os.m_buffer, size1);
      CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, size1, false, versions[v], &rdesc, false, &size2), DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ_FATAL (size2, size1);
      CU_ASSERT_EQ (memcmp (os.m_buffer, once, size1), 0);

      /* Check that the values were indeed constructed */
      dds_istream_t is;
      dds_istream_init_well_formed (&is, size2, os.m_buffer, versions[v]);
      CdrStreamTryconstructIdem_t r;
      memset (&r, 0, sizeof (r));
      dds_stream_read_sample (&is, &r, &dds_cdrstream_default_allocator, &rdesc);
      CU_ASSERT_EQ (is.m_index, size2);
      CU_ASSERT_STREQ (r.s1, "abc");
      CU_ASSERT_STREQ (r.s2, "");
      CU_ASSERT_EQ (wcscmp (r.w1, L"ab"), 0);
      CU_ASSERT_EQ (wcscmp (r.w2, L""), 0);
      CU_ASSERT_EQ (r.e1, CdrStreamTryconstructIdem_EA);
      CU_ASSERT_EQ_FATAL (r.e2._length, 2);
      CU_ASSERT_EQ (r.e2._buffer[0], CdrStreamTryconstructIdem_EB);
      CU_ASSERT_EQ (r.e2._buffer[1], CdrStreamTryconstructIdem_EA);
      CU_ASSERT_EQ (r.e3[0], CdrStreamTryconstructIdem_EA);
      CU_ASSERT_EQ (r.e3[1], CdrStreamTryconstructIdem_EB);
      CU_ASSERT_EQ (r.b1, CdrStreamTryconstructIdem_B1);
      CU_ASSERT_EQ_FATAL (r.b2._length, 1);
      CU_ASSERT_EQ (r.b2._buffer[0], CdrStreamTryconstructIdem_B0);
      CU_ASSERT_EQ_FATAL (r.q1._length, 2);
      CU_ASSERT_STREQ (r.q1._buffer[0], "a");
      CU_ASSERT_STREQ (r.q1._buffer[1], "abc");
      CU_ASSERT_EQ (r.q2._length, 0);
      CU_ASSERT_EQ_FATAL (r.q3._length, 2);
      CU_ASSERT_EQ (wcscmp (r.q3._buffer[0], L"abc"), 0);
      CU_ASSERT_EQ (wcscmp (r.q3._buffer[1], L"x"), 0);
      CU_ASSERT_EQ (r.v._d, 1);
      CU_ASSERT_EQ (r.v._u.c, CdrStreamTryconstructIdem_EA);
      dds_stream_free_sample (&r, &dds_cdrstream_default_allocator, rdesc.ops.ops);

      ddsrt_free (once);
      dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
    }
  }
  dds_cdrstream_desc_fini (&rdesc, &dds_cdrstream_default_allocator);
  dds_cdrstream_desc_fini (&wdesc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, normalize_to_istream)
{
  const struct test {
    enum dds_stream_normalize_result expected;
    uint32_t xcdr2size;
    const uint8_t *xcdr2;
  } tests[] = {
    { DDS_STREAM_NORMALIZE_SUCCESS, CDR(32,0, 32,0, 32,0, STR('1','a')) },
    { DDS_STREAM_NORMALIZE_ERROR, CDR(32,2, 32,0, 32,0, STR('1','b')) },
    { DDS_STREAM_NORMALIZE_DISCARD, CDR(32,0, 32,2, 32,0, STR('1','c')) },
  };

  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamTryconstruct_t1_desc);
  assert (desc.ops.ops);

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    struct test const * const test = &tests[i];
    unsigned char * const xcdr2 = ddsrt_memdup (test->xcdr2, test->xcdr2size);
    uint32_t act_size = UINT32_MAX;
    dds_istream_t is = normalize_to_istream_poison_stream ();

    const enum dds_stream_normalize_result norm_res =
      dds_stream_normalize_to_istream (&is, xcdr2, test->xcdr2size, false, XCDR2, &desc, false, &act_size);
    CU_ASSERT_EQ_FATAL (norm_res, test->expected);
    if (test->expected == DDS_STREAM_NORMALIZE_SUCCESS)
    {
      CU_ASSERT_EQ_FATAL (act_size, test->xcdr2size);
      assert_normalize_to_istream_t1_xcdr (&is, xcdr2, test->xcdr2size, &desc);
    }
    else
    {
      CU_ASSERT_EQ_FATAL (act_size, 0);
      assert_normalize_to_istream_empty_stream (&is, XCDR2);
    }
    ddsrt_free (xcdr2);
  }

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, normalize_xcdr2_data_to_istream)
{
  const struct test {
    enum dds_stream_normalize_result expected;
    uint32_t xcdr2size;
    const uint8_t *xcdr2;
  } tests[] = {
    { DDS_STREAM_NORMALIZE_SUCCESS, CDR(32,0, 32,0, 32,0, STR('1','a')) },
    { DDS_STREAM_NORMALIZE_ERROR, CDR(32,2, 32,0, 32,0, STR('1','b')) },
    { DDS_STREAM_NORMALIZE_DISCARD, CDR(32,0, 32,2, 32,0, STR('1','c')) },
  };
  const uint32_t fragment_offset = 4;
  const uint32_t suffix_size = 3;

  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    struct test const * const test = &tests[i];
    const uint32_t buf_size = fragment_offset + test->xcdr2size + suffix_size;
    unsigned char * const buf = ddsrt_calloc (1, buf_size);
    memcpy (buf + fragment_offset, test->xcdr2, test->xcdr2size);
    uint32_t off = fragment_offset;
    dds_istream_t is = normalize_to_istream_poison_stream ();

    const enum dds_stream_normalize_result norm_res =
      dds_stream_normalize_xcdr2_data_to_istream (&is, (char *) buf, &off, buf_size, false, CdrStreamTryconstruct_t1_desc.m_ops);
    CU_ASSERT_EQ_FATAL (norm_res, test->expected);
    if (test->expected == DDS_STREAM_NORMALIZE_SUCCESS)
    {
      struct dds_cdrstream_desc desc;
      dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamTryconstruct_t1_desc);
      assert (desc.ops.ops);

      CU_ASSERT_EQ_FATAL (off, fragment_offset + test->xcdr2size);
      assert_normalize_to_istream_t1_xcdr (&is, buf + fragment_offset, test->xcdr2size, &desc);
      dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
    }
    else
    {
      CU_ASSERT_EQ_FATAL (off, fragment_offset);
      assert_normalize_to_istream_empty_stream (&is, XCDR2);
    }
    ddsrt_free (buf);
  }
}

static bool eq_seq_seq_unsigned_long (const dds_sequence_sequence_dds_sequence_unsigned_long *a, const dds_sequence_sequence_dds_sequence_unsigned_long *b)
{
  if (a->_length != b->_length)
    return false;
  for (uint32_t i = 0; i < a->_length; i++)
  {
    if (a->_buffer[i]._length != b->_buffer[i]._length)
      return false;
    if (a->_buffer[i]._length > 0 && memcmp (a->_buffer[i]._buffer, b->_buffer[i]._buffer, a->_buffer[i]._length) != 0)
      return false;
  }
  return true;
}

static bool eq_CdrStreamTryconstruct_t7 (const void *va, const void *vb)
{
  const CdrStreamTryconstruct_t7 *a = va;
  const CdrStreamTryconstruct_t7 *b = vb;
  if (!eq_seq_seq_unsigned_long (&a->f1, &b->f1)) return false;
  if (!eq_seq_seq_unsigned_long (&a->f2, &b->f2)) return false;
  if (!eq_seq_seq_unsigned_long (&a->f3, &b->f3)) return false;
  if (!eq_seq_seq_unsigned_long (&a->f4, &b->f4)) return false;
  if (!eq_seq_seq_unsigned_long (&a->f5, &b->f5)) return false;
  if (!eq_seq_seq_unsigned_long (&a->f6, &b->f6)) return false;
  if (!eq_seq_seq_unsigned_long (&a->f7, &b->f7)) return false;
  if (!eq_seq_seq_unsigned_long (&a->f8, &b->f8)) return false;
  if (!eq_seq_seq_unsigned_long (&a->f9, &b->f9)) return false;
  if (strcmp (a->f10, b->f10) != 0) return false;
  return true;
}

static void init_CdrStreamTryconstruct_t7 (struct CdrStreamTryconstruct_t7 *a, unsigned char **cdr, uint32_t *cdrsize, uint32_t fidx, uint32_t n0, uint32_t n1, bool xcdr2)
{
  assert (n0 <= 9 && n1 <= 9);
  memset (a, 0, sizeof (*a));
  dds_sequence_sequence_dds_sequence_unsigned_long *x = NULL;
  switch (fidx) {
    case 0: x = &a->f1; break;
    case 1: x = &a->f2; break;
    case 2: x = &a->f3; break;
    case 3: x = &a->f4; break;
    case 4: x = &a->f5; break;
    case 5: x = &a->f6; break;
    case 6: x = &a->f7; break;
    case 7: x = &a->f8; break;
    case 8: x = &a->f9; break;
    default: abort ();
  }
  assert (x);
  x->_length = x->_maximum = n0;
  x->_release = true;
  x->_buffer = dds_alloc (n0 * sizeof (*x->_buffer));
  for (uint32_t i = 0; i < n0; i++)
  {
    dds_sequence_unsigned_long * const y = &x->_buffer[i];
    y->_length = y->_maximum = n1;
    y->_release = true;
    y->_buffer = dds_alloc (n1 * sizeof (*y->_buffer));
    for (uint32_t j = 0; j < n1; j++)
      y->_buffer[j] = ((j + 1) << 24) | ((j + 1) << 16) | ((j + 1) << 8) | (j + 1);
  }
  a->f10 = dds_alloc (6);
  snprintf (a->f10, 6, "%1"PRIu32"_%1"PRIu32"_%1"PRIu32, fidx, n0, n1);

  if (cdr)
  {
    const uint32_t y_cdrsize = /* prim seq: no dhr */ 0u + /* nelem */ 4u + /* content */ n1 * 4u;
    const uint32_t x_cdrsize = (xcdr2 ? /* dhdr */ 4u : 0u) + /* nelem */ 4u + /* content */ n0 * y_cdrsize;
    *cdrsize = /* 8 * dhr + empty seq */ 8u * (xcdr2 ? 8u : 4u) + x_cdrsize + /* f10 */ 10u;
    *cdr = ddsrt_calloc ((*cdrsize + sizeof (uint32_t) - 1) / sizeof (uint32_t), sizeof (uint32_t));
    uint32_t *d = (uint32_t *) *cdr;
    for (uint32_t i = 0; i < fidx; i++)
    {
      if (xcdr2)
        *d++ = 4; /* dhdr */
      *d++ = 0; /* nelem */
    }
    if (xcdr2)
      *d++ = x_cdrsize - 4 /* dhdr */;
    *d++ = n0;
    for (uint32_t i = 0; i < n0; i++)
    {
      *d++ = n1;
      for (uint32_t j = 0; j < n1; j++)
        *d++ = x->_buffer[i]._buffer[j];
    }
    for (uint32_t i = fidx + 1; i < 9; i++)
    {
      if (xcdr2)
        *d++ = 4; /* dhdr */
      *d++ = 0; /* nelem */
    }
    *d++ = (uint32_t) (strlen (a->f10) + 1);
    memcpy (d, a->f10, strlen (a->f10) + 1);
  }
}

CU_Test (ddsc_cdrstream, tryconstruct_nested_seq)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamTryconstruct_t7_desc);
  assert (desc.ops.ops);
  for (int xcdri = 1; xcdri <= 2; xcdri++)
  {
    const uint32_t xcdrv = (xcdri == 1) ? XCDR1 : XCDR2;
    for (uint32_t fidx = 0; fidx < 9; fidx++)
    {
      const enum { DISCARD, TRIM, DEF } tc0 = fidx / 3, tc1 = fidx % 3;
      for (uint32_t n0 = 1; n0 <= 4; n0++)
      {
        for (uint32_t n1 = 0; n1 <= 4; n1++)
        {
          /* An inner sequence that is too long with DISCARD cannot be
             constructed. An outer sequence with USE_DEFAULT contains that, an
             outer sequence with TRIM does not, because it only trims. */
          const bool inner_fails = (tc1 == DISCARD && n1 > 3);
          const uint32_t n0cmp = (n0 <= 3 && !inner_fails) ? n0 : (tc0 == TRIM) ? 3 : 0;
          const uint32_t n1cmp = (n1 <= 3) ? n1 : (tc1 == TRIM) ? 3 : 0;
          struct CdrStreamTryconstruct_t7 a;
          unsigned char *cdr;
          uint32_t cdrsize;
          init_CdrStreamTryconstruct_t7 (&a, &cdr, &cdrsize, fidx, n0, n1, xcdrv == XCDR2);
          if (n0 <= 3 && n1 <= 3)
          {
            dds_ostream_t os;
            dds_ostream_init (&os, &dds_cdrstream_default_allocator, 0, xcdrv);
            const bool wres = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &a, &desc);
            CU_ASSERT_FATAL (wres);
            CU_ASSERT_MEMEQ_FATAL (os.m_buffer, os.m_index, cdr, cdrsize);
            dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
          }

          uint32_t act_size;
          const enum dds_stream_normalize_result norm_res =
            dds_stream_normalize (cdr, cdrsize, false, xcdrv, &desc, false, &act_size);

          if ((tc0 == DISCARD && n0 > 3) || (inner_fails && tc0 != DEF))
          {
            CU_ASSERT_EQ_FATAL (norm_res, DDS_STREAM_NORMALIZE_DISCARD);
          }
          else
          {
            CU_ASSERT_EQ_FATAL (norm_res, DDS_STREAM_NORMALIZE_SUCCESS);
            CU_ASSERT_EQ_FATAL (cdrsize, act_size);

            struct CdrStreamTryconstruct_t7 acmp;
            init_CdrStreamTryconstruct_t7 (&acmp, NULL, NULL, fidx, n0cmp, n1cmp, xcdrv == XCDR2);
            snprintf (acmp.f10, strlen (acmp.f10) + 1, "%"PRIu32"_%"PRIu32"_%"PRIu32, fidx, n0, n1);

            struct CdrStreamTryconstruct_t7 ard = {0};
            dds_istream_t is;
            dds_istream_init_well_formed (&is, act_size, cdr, xcdrv);
            dds_stream_read (&is, (char *) &ard, &dds_cdrstream_default_allocator, desc.ops.ops);

            CU_ASSERT_FATAL (eq_CdrStreamTryconstruct_t7 (&ard, &acmp));
            dds_stream_free_sample (&ard, &dds_cdrstream_default_allocator, desc.ops.ops);
            dds_stream_free_sample (&acmp, &dds_cdrstream_default_allocator, desc.ops.ops);
          }

          dds_stream_free_sample (&a, &dds_cdrstream_default_allocator, desc.ops.ops);
          ddsrt_free (cdr);
        }
      }
    }
  }
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}
#undef E2a
#undef E1a
#undef ena2
#undef X_ERROR
#undef X_DISCARD
#undef X
#undef D

static bool eq_CdrStreamSignedUnion_t1 (const CdrStreamSignedUnion_t1 *a, const CdrStreamSignedUnion_t1 *b)
{
  if (a->_d != b->_d)
    return false;
  switch (a->_d)
  {
    case INT8_MIN: return a->_u.f1 == b->_u.f1;
    case -1: return a->_u.f2 == b->_u.f2;
    case 1: return a->_u.f3 == b->_u.f3;
    case INT8_MAX: return a->_u.f4 == b->_u.f4;
  }
  return false;
}

static bool eq_CdrStreamSignedUnion_t2 (const CdrStreamSignedUnion_t2 *a, const CdrStreamSignedUnion_t2 *b)
{
  if (a->_d != b->_d)
    return false;
  switch (a->_d)
  {
    case INT16_MIN: return a->_u.f1 == b->_u.f1;
    case -1: return a->_u.f2 == b->_u.f2;
    case 1: return a->_u.f3 == b->_u.f3;
    case INT16_MAX: return a->_u.f4 == b->_u.f4;
  }
  return false;
}

static bool eq_CdrStreamSignedUnion_t3 (const CdrStreamSignedUnion_t3 *a, const CdrStreamSignedUnion_t3 *b)
{
  if (a->_d != b->_d)
    return false;
  switch (a->_d)
  {
    case INT32_MIN: return a->_u.f1 == b->_u.f1;
    case -1: return a->_u.f2 == b->_u.f2;
    case 1: return a->_u.f3 == b->_u.f3;
    case INT32_MAX: return a->_u.f4 == b->_u.f4;
  }
  return false;
}

static bool eq_CdrStreamSignedUnion_t4 (const CdrStreamSignedUnion_t4 *a, const CdrStreamSignedUnion_t4 *b)
{
  return eq_CdrStreamSignedUnion_t1 (&a->f1, &b->f1)
    && eq_CdrStreamSignedUnion_t2 (&a->f2, &b->f2)
    && eq_CdrStreamSignedUnion_t3 (&a->f3, &b->f3);
}

CU_Test (ddsc_cdrstream, signed_union_discriminators)
{
  static const CdrStreamSignedUnion_t4 tests[] = {
    {
      .f1 = { ._d = INT8_MIN, ._u = { .f1 = 'a' } },
      .f2 = { ._d = INT16_MIN, ._u = { .f1 = 'b' } },
      .f3 = { ._d = INT32_MIN, ._u = { .f1 = 'c' } }
    },
    {
      .f1 = { ._d = -1, ._u = { .f2 = -123 } },
      .f2 = { ._d = -1, ._u = { .f2 = -234 } },
      .f3 = { ._d = -1, ._u = { .f2 = -345 } }
    },
    {
      .f1 = { ._d = 1, ._u = { .f3 = 12345 } },
      .f2 = { ._d = 1, ._u = { .f3 = 23456 } },
      .f3 = { ._d = 1, ._u = { .f3 = 34567 } }
    },
    {
      .f1 = { ._d = INT8_MAX, ._u = { .f4 = 1.25f } },
      .f2 = { ._d = INT16_MAX, ._u = { .f4 = 2.25f } },
      .f3 = { ._d = INT32_MAX, ._u = { .f4 = 3.25f } }
    }
  };

  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamSignedUnion_t4_desc);
  for (uint32_t xcdrv = XCDR1; xcdrv <= XCDR2; xcdrv++)
  {
    for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
    {
      dds_ostream_t os = { .m_xcdr_version = xcdrv };
      const bool wres = dds_stream_write_sample (&os, &dds_cdrstream_default_allocator, &tests[i], &desc);
      CU_ASSERT_FATAL (wres);

      void *cdr_copy = ddsrt_memdup (os.m_buffer, os.m_index);
      uint32_t act_size;
      const enum dds_stream_normalize_result nres = dds_stream_normalize (cdr_copy, os.m_index, false, xcdrv, &desc, false, &act_size);
      CU_ASSERT_EQ_FATAL (nres, DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ_FATAL (act_size, os.m_index);
      ddsrt_free (cdr_copy);

      CdrStreamSignedUnion_t4 sample_rd;
      memset (&sample_rd, 0, sizeof (sample_rd));
      dds_istream_t is = { .m_buffer = os.m_buffer, .m_index = 0, .m_size = os.m_index, .m_xcdr_version = xcdrv };
      dds_stream_read_sample (&is, &sample_rd, &dds_cdrstream_default_allocator, &desc);
      CU_ASSERT_FATAL (eq_CdrStreamSignedUnion_t4 (&tests[i], &sample_rd));
      dds_ostream_fini (&os, &dds_cdrstream_default_allocator);
    }
  }
  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

// Keep a compact hand-written descriptor for this recursion-limit stress test
// instead of depending on generated test fixtures for:
//
// module CdrStreamRecursive {
//   @final struct t0 {
//     sequence<t0> f1;
//   };
// };
typedef struct dds_sequence_CdrStreamRecursive_t0 {
  uint32_t _maximum;
  uint32_t _length;
  struct CdrStreamRecursive_t0 *_buffer;
  bool _release;
} dds_sequence_CdrStreamRecursive_t0;

typedef struct CdrStreamRecursive_t0 {
  dds_sequence_CdrStreamRecursive_t0 f1;
} CdrStreamRecursive_t0;

static const uint32_t CdrStreamRecursive_t0_ops [] =
{
  /* t0 */
  DDS_OP_ADR | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_STU, offsetof (CdrStreamRecursive_t0, f1), sizeof (CdrStreamRecursive_t0), (4u << 16u) + 0u /* t0 */,
  DDS_OP_RTS
};

static const uint32_t CdrStreamRecursiveAppendable_t0_ops [] =
{
  /* t0 */
  DDS_OP_DLC,
  DDS_OP_ADR | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_STU, offsetof (CdrStreamRecursive_t0, f1), sizeof (CdrStreamRecursive_t0), (4u << 16u) + 65535u /* t0 */,
  DDS_OP_RTS
};

const dds_topic_descriptor_t CdrStreamRecursive_t0_desc =
{
  .m_size = sizeof (CdrStreamRecursive_t0),
  .m_align = dds_alignof (CdrStreamRecursive_t0),
  .m_flagset = 0u,
  .m_nkeys = 0u,
  .m_typename = "CdrStreamRecursive::t0",
  .m_keys = NULL,
  .m_nops = sizeof (CdrStreamRecursive_t0_ops) / sizeof (CdrStreamRecursive_t0_ops[0]),
  .m_ops = CdrStreamRecursive_t0_ops,
  .m_meta = ""
};

const dds_topic_descriptor_t CdrStreamRecursiveAppendable_t0_desc =
{
  .m_size = sizeof (CdrStreamRecursive_t0),
  .m_align = dds_alignof (CdrStreamRecursive_t0),
  .m_flagset = 0u,
  .m_nkeys = 0u,
  .m_typename = "CdrStreamRecursiveAppendable::t0",
  .m_keys = NULL,
  .m_nops = sizeof (CdrStreamRecursiveAppendable_t0_ops) / sizeof (CdrStreamRecursiveAppendable_t0_ops[0]),
  .m_ops = CdrStreamRecursiveAppendable_t0_ops,
  .m_meta = ""
};

static void init_recursive_appendable_t0_cdr (uint32_t *cdr, uint32_t n)
{
  uint32_t i = 0;
  for (uint32_t level = 0; level < n; level++)
  {
    const uint32_t child_size = (n - level - 1u) * 3u * sizeof (uint32_t);
    const uint32_t seq_size = sizeof (uint32_t) + child_size;
    cdr[i++] = seq_size + sizeof (uint32_t);
    cdr[i++] = seq_size;
    cdr[i++] = (level + 1u < n) ? 1u : 0u;
  }
}

CU_Test (ddsc_cdrstream, recursion_limit_t0)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamRecursive_t0_desc);
  assert (desc.ops.ops);

  const uint32_t n = 128 * 1024;
  const uint32_t cdrsize = n * sizeof (uint32_t);
  uint32_t *cdr = ddsrt_malloc (cdrsize);
  uint32_t i = 0;
  while (i < n - 1)
    cdr[i++] = 1;
  cdr[i++] = 0;

  uint32_t act_size;
  const enum dds_stream_normalize_result norm_res =
    dds_stream_normalize (cdr, cdrsize, false, XCDR1, &desc, false, &act_size);
  CU_ASSERT_EQ_FATAL (norm_res, DDS_STREAM_NORMALIZE_ERROR);
  ddsrt_free (cdr);

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

CU_Test (ddsc_cdrstream, recursion_limit_appendable_t0)
{
  struct dds_cdrstream_desc desc;
  dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamRecursiveAppendable_t0_desc);
  assert (desc.ops.ops);

  {
    const uint32_t n = 2;
    const uint32_t cdrsize = n * 3u * sizeof (uint32_t);
    uint32_t cdr[2 * 3] = { 0 };
    init_recursive_appendable_t0_cdr (cdr, n);

    uint32_t act_size;
    const enum dds_stream_normalize_result norm_res =
      dds_stream_normalize (cdr, cdrsize, false, XCDR2, &desc, false, &act_size);
    CU_ASSERT_EQ_FATAL (norm_res, DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ_FATAL (act_size, cdrsize);
  }

  {
    const uint32_t n = 128 * 1024;
    const uint32_t cdrsize = n * 3u * sizeof (uint32_t);
    uint32_t *cdr = ddsrt_malloc (cdrsize);
    init_recursive_appendable_t0_cdr (cdr, n);

    uint32_t act_size;
    const enum dds_stream_normalize_result norm_res =
      dds_stream_normalize (cdr, cdrsize, false, XCDR2, &desc, false, &act_size);
    CU_ASSERT_EQ_FATAL (norm_res, DDS_STREAM_NORMALIZE_ERROR);
    ddsrt_free (cdr);
  }

  dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
}

/* The writer type has no case for discriminator value 3, so it serializes an
   appendable union holding that value as only a DHEADER and discriminator. A
   reader type that selects a case for 3 constructs it with its default value
   (XTypes 1.3, Table 19), as it would for a mutable union. */
static void check_union_omitted_case_key (const struct dds_cdrstream_desc *rd_desc, const void *expected, const void *cdr, uint32_t size, bool key_only)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  dds_ostream_t exp_os, act_os;
  dds_ostreamBE_t exp_osbe, act_osbe;
  dds_ostream_init (&exp_os, a, 0, XCDR2);
  dds_ostream_init (&act_os, a, 0, XCDR2);
  dds_ostreamBE_init (&exp_osbe, a, 0, XCDR2);
  dds_ostreamBE_init (&act_osbe, a, 0, XCDR2);
  dds_istream_t is;
  if (key_only)
  {
    CU_ASSERT_FATAL (dds_stream_write_key (&exp_os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, expected, rd_desc));
    CU_ASSERT_FATAL (dds_stream_write_keyBE (&exp_osbe, DDS_CDR_KEY_SERIALIZATION_KEYHASH, a, expected, rd_desc));
    dds_istream_init_well_formed (&is, size, cdr, XCDR2);
    CU_ASSERT_FATAL (dds_stream_extract_key_from_key (&is, &act_os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, rd_desc));
    dds_istream_init_well_formed (&is, size, cdr, XCDR2);
    CU_ASSERT_FATAL (dds_stream_extract_keyBE_from_key (&is, &act_osbe, DDS_CDR_KEY_SERIALIZATION_KEYHASH, a, rd_desc));
  }
  else
  {
    CU_ASSERT_FATAL (dds_stream_write_key (&exp_os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, expected, rd_desc));
    CU_ASSERT_FATAL (dds_stream_write_keyBE (&exp_osbe, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, expected, rd_desc));
    dds_istream_init_well_formed (&is, size, cdr, XCDR2);
    CU_ASSERT_FATAL (dds_stream_extract_key_from_data (&is, &act_os, a, rd_desc));
    dds_istream_init_well_formed (&is, size, cdr, XCDR2);
    CU_ASSERT_FATAL (dds_stream_extract_keyBE_from_data (&is, &act_osbe, a, rd_desc));
  }
  CU_ASSERT_MEMEQ (act_os.m_buffer, act_os.m_index, exp_os.m_buffer, exp_os.m_index);
  CU_ASSERT_MEMEQ (act_osbe.x.m_buffer, act_osbe.x.m_index, exp_osbe.x.m_buffer, exp_osbe.x.m_index);
  dds_ostream_fini (&exp_os, a);
  dds_ostream_fini (&act_os, a);
  dds_ostreamBE_fini (&exp_osbe, a);
  dds_ostreamBE_fini (&act_osbe, a);
}

static void check_union_omitted_case_print (const struct dds_cdrstream_desc *rd_desc, const void *cdr, uint32_t size, bool key_only)
{
  char buf[100];
  dds_istream_t is;
  dds_istream_init_well_formed (&is, size, cdr, XCDR2);
  if (key_only)
    (void) dds_stream_print_key (&is, rd_desc, buf, sizeof (buf));
  else
    (void) dds_stream_print_sample (&is, rd_desc, buf, sizeof (buf));
  tprintf ("%s: %s\n", key_only ? "key" : "sample", buf);
  CU_ASSERT_EQ (is.m_index, size);
  CU_ASSERT_NEQ (strstr (buf, "<1>3:}"), NULL);
}

CU_Test (ddsc_cdrstream, appendable_union_omitted_case)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  const CdrStreamUnionCase_WrKey wr_sample = { .k = { ._d = 3 }, .guard = 0x11223344 };
  const CdrStreamUnionCase_RdKey rd_expected = { .k = { ._d = 3, ._u.b = 0 }, .guard = 0x11223344 };
  const CdrStreamUnionCase_RdDefKey rddef_expected = { .k = { ._d = 3, ._u.b = 0 }, .guard = 0x11223344 };
  const struct {
    const dds_topic_descriptor_t *desc;
    const void *expected;
  } readers[] = {
    { &CdrStreamUnionCase_RdKey_desc, &rd_expected },
    { &CdrStreamUnionCase_RdDefKey_desc, &rddef_expected },
    { &CdrStreamUnionCase_RdStr_desc, NULL }
  };
  struct dds_cdrstream_desc wr_desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&wr_desc, &CdrStreamUnionCase_WrKey_desc), DDS_RETCODE_OK);
  for (size_t i = 0; i < sizeof (readers) / sizeof (readers[0]); i++)
  {
    tprintf ("reader %s\n", readers[i].desc->m_typename);
    struct dds_cdrstream_desc rd_desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rd_desc, readers[i].desc), DDS_RETCODE_OK);
    const bool keyed = readers[i].expected != NULL;
    for (int key_only = 0; key_only <= (keyed ? 1 : 0); key_only++)
    {
      dds_ostream_t os;
      dds_ostream_init (&os, a, 0, XCDR2);
      if (key_only)
        CU_ASSERT_FATAL (dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, (const char *) &wr_sample, &wr_desc));
      else
        CU_ASSERT_FATAL (dds_stream_write_sample (&os, a, &wr_sample, &wr_desc));
      uint32_t size;
      CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, os.m_index, false, XCDR2, &rd_desc, key_only, &size), DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ_FATAL (size, os.m_index);

      /* Start from a sample holding a different value in the selected case
         (or an allocated string) to check that reading replaces it. */
      dds_istream_t is;
      dds_istream_init_well_formed (&is, size, os.m_buffer, XCDR2);
      if (readers[i].desc == &CdrStreamUnionCase_RdStr_desc)
      {
        CdrStreamUnionCase_RdStr s = { .k = { ._d = 3, ._u.s = dds_string_dup ("stale") }, .guard = 0 };
        dds_stream_read_sample (&is, &s, a, &rd_desc);
        CU_ASSERT_EQ (s.k._d, 3);
        CU_ASSERT_FATAL (s.k._u.s != NULL);
        CU_ASSERT_STREQ (s.k._u.s, "");
        CU_ASSERT_EQ (s.guard, 0x11223344);
        dds_stream_free_sample (&s, a, rd_desc.ops.ops);
      }
      else
      {
        /* RdKey and RdDefKey have the same layout */
        CdrStreamUnionCase_RdKey s = { .k = { ._d = 3, ._u.b = 0xdeadbeef }, .guard = 0 };
        if (key_only)
          CU_ASSERT_FATAL (dds_stream_read_key (&is, (char *) &s, a, &rd_desc));
        else
          dds_stream_read_sample (&is, &s, a, &rd_desc);
        CU_ASSERT_EQ (s.k._d, 3);
        CU_ASSERT_EQ (s.k._u.b, 0);
        CU_ASSERT_EQ (s.guard, key_only ? 0 : 0x11223344);
      }
      CU_ASSERT_EQ (is.m_index, size);

      check_union_omitted_case_print (&rd_desc, os.m_buffer, size, key_only);
      if (keyed)
        check_union_omitted_case_key (&rd_desc, readers[i].expected, os.m_buffer, size, key_only);
      dds_ostream_fini (&os, a);
    }
    dds_cdrstream_desc_fini (&rd_desc, a);
  }
  dds_cdrstream_desc_fini (&wr_desc, a);
}

#define D(n) (&CdrStreamUnionCase_ ## n ## _desc)
CU_Test (ddsc_cdrstream, appendable_union_omitted_case_normalize)
{
  const struct {
    const dds_topic_descriptor_t *desc;
    enum dds_cdr_enc_version version;
    bool valid;
    uint32_t cdrsize;
    const uint8_t *cdr;
  } tests[] = {
    // An appendable union may end after a discriminator that selects a case
    { D(RdKey), XCDR2, true, CDR(DHDR(DHDR(8,3), PAD3, 32,7)) },
    { D(RdKey), XCDR2, true, CDR(DHDR(DHDR(8,3))) },
    // but not with a partial case
    { D(RdKey), XCDR2, false, CDR(DHDR(DHDR(8,3, 8,0))) },
    { D(RdKey), XCDR2, false, CDR(DHDR(DHDR(8,3, PAD3, 16,0))) },
    // RdKey supports XCDR2 only, as XCDR1 has no DHEADER that delimits the
    // nested appendable union, and so XCDR1 data for it are invalid
    { D(RdKey), XCDR1, false, CDR(8,3) },
    { D(RdKey), XCDR1, false, CDR(8,3, PAD3, 32,7) },
    // A final union never omits a selected case, also not at the end of a
    // DHEADER of an appendable struct
    { D(FinalTop), XCDR2, false, CDR(8,3) },
    { D(FinalTop), XCDR2, true, CDR(8,2) },
    { D(FinalFirst), XCDR2, false, CDR(DHDR(8,3)) },
    { D(FinalFirst), XCDR2, true, CDR(DHDR(8,3, PAD3, 32,5)) },
    { D(FinalFirst), XCDR2, true, CDR(DHDR(8,2)) },
    // nor when nested in an appendable union that ends there
    { D(Nested), XCDR2, false, CDR(DHDR(8,2, 8,3), PAD2, 32,7) },
    { D(Nested), XCDR2, true, CDR(DHDR(8,2, 8,3, PAD2, 32,5), 32,7) },
    // Omitted cases of an outer and an inner appendable union
    { D(Nested), XCDR2, true, CDR(DHDR(8,1, PAD3, DHDR(8,3)), PAD3, 32,7) },
    { D(Nested), XCDR2, true, CDR(DHDR(8,2), PAD3, 32,7) },
    { D(Nested), XCDR2, true, CDR(DHDR(8,3), PAD3, 32,7) }
  };
  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    uint32_t act_size;
    tprintf ("running test %"PRIu32" for type %s\n", i, tests[i].desc->m_typename);
    run_test_normalize (tests[i].desc, tests[i].cdr, tests[i].cdrsize, tests[i].version, tests[i].valid, DDS_STREAM_NORMALIZE_FLAG_NONE, &act_size);
    if (tests[i].valid)
      CU_ASSERT_EQ_FATAL (tests[i].cdrsize, act_size);
  }
}
#undef D

CU_Test (ddsc_cdrstream, appendable_union_omitted_nested_case)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamUnionCase_Nested_desc), DDS_RETCODE_OK);
  const struct {
    uint32_t cdrsize;
    const uint8_t *cdr;
    CdrStreamUnionCase_Nested expected;
  } tests[] = {
    { CDR(DHDR(8,1, PAD3, DHDR(8,3)), PAD3, 32,7), { .o = { ._d = 1, ._u.u = { ._d = 3, ._u.b = 0 } }, .guard = 7 } },
    { CDR(DHDR(8,2), PAD3, 32,7), { .o = { ._d = 2, ._u.f = { ._d = 0 } }, .guard = 7 } },
    { CDR(DHDR(8,3), PAD3, 32,7), { .o = { ._d = 3, ._u.d = { ._d = 0 } }, .guard = 7 } }
  };
  for (uint32_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("running test %"PRIu32"\n", i);
    void *cdr = ddsrt_memdup (tests[i].cdr, tests[i].cdrsize);
    uint32_t size;
    CU_ASSERT_EQ_FATAL (dds_stream_normalize (cdr, tests[i].cdrsize, false, XCDR2, &desc, false, &size), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ_FATAL (size, tests[i].cdrsize);
    CdrStreamUnionCase_Nested s;
    memset (&s, 0, sizeof (s));
    s.o._d = 1;
    s.o._u.u = (CdrStreamUnionCase_RdU) { ._d = 3, ._u.b = 0xdeadbeef };
    dds_istream_t is;
    dds_istream_init_well_formed (&is, size, cdr, XCDR2);
    dds_stream_read_sample (&is, &s, a, &desc);
    CU_ASSERT_EQ (is.m_index, size);
    const CdrStreamUnionCase_Nested *exp = &tests[i].expected;
    CU_ASSERT_EQ (s.o._d, exp->o._d);
    switch (exp->o._d)
    {
      case 1: CU_ASSERT_EQ (s.o._u.u._d, exp->o._u.u._d); CU_ASSERT_EQ (s.o._u.u._u.b, exp->o._u.u._u.b); break;
      case 2: CU_ASSERT_EQ (s.o._u.f._d, exp->o._u.f._d); break;
      case 3: CU_ASSERT_EQ (s.o._u.d._d, exp->o._u.d._d); break;
    }
    CU_ASSERT_EQ (s.guard, exp->guard);
    char buf[100];
    dds_istream_init_well_formed (&is, size, cdr, XCDR2);
    (void) dds_stream_print_sample (&is, &desc, buf, sizeof (buf));
    tprintf ("sample: %s\n", buf);
    CU_ASSERT_EQ (is.m_index, size);
    ddsrt_free (cdr);
  }
  dds_cdrstream_desc_fini (&desc, a);
}

/* Normalizes CDR, which a writer of type WR_TDESC serialized, with reader
   type RD_TDESC in XCDR1, and on success reads it into RD_SAMPLE and prints
   it */
static enum dds_stream_normalize_result normalize_read_xcdr1 (const dds_topic_descriptor_t *rd_tdesc, void *cdr, uint32_t cdrsize, void *rd_sample)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc rd_desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rd_desc, rd_tdesc), DDS_RETCODE_OK);
  uint32_t size;
  const enum dds_stream_normalize_result res = dds_stream_normalize (cdr, cdrsize, false, XCDR1, &rd_desc, false, &size);
  if (res == DDS_STREAM_NORMALIZE_SUCCESS)
  {
    CU_ASSERT_EQ (size, cdrsize);
    dds_istream_t is;
    dds_istream_init_well_formed (&is, size, cdr, XCDR1);
    dds_stream_read_sample (&is, rd_sample, a, &rd_desc);
    CU_ASSERT_EQ (is.m_index, size);
    char buf[100];
    dds_istream_init_well_formed (&is, size, cdr, XCDR1);
    (void) dds_stream_print_sample (&is, &rd_desc, buf, sizeof (buf));
    tprintf ("sample: %s\n", buf);
    CU_ASSERT_EQ (is.m_index, size);
  }
  dds_cdrstream_desc_fini (&rd_desc, a);
  return res;
}

/* Serializes WR_SAMPLE of type WR_TDESC in XCDR1 and passes it to
   normalize_read_xcdr1 */
static enum dds_stream_normalize_result write_normalize_read_xcdr1 (const dds_topic_descriptor_t *wr_tdesc, const void *wr_sample, const dds_topic_descriptor_t *rd_tdesc, void *rd_sample)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc wr_desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&wr_desc, wr_tdesc), DDS_RETCODE_OK);
  dds_ostream_t os;
  dds_ostream_init (&os, a, 0, XCDR1);
  CU_ASSERT_FATAL (dds_stream_write_sample (&os, a, wr_sample, &wr_desc));
  const enum dds_stream_normalize_result res = normalize_read_xcdr1 (rd_tdesc, os.m_buffer, os.m_index, rd_sample);
  dds_ostream_fini (&os, a);
  dds_cdrstream_desc_fini (&wr_desc, a);
  return res;
}

/* XCDR1 has no DHEADER, but where a type supports XCDR1, something else
   bounds an appendable union exactly. A reader can therefore recognise in
   XCDR1 too that a writer sent no case, and give the case it selects its
   default value (XTypes 1.3, Table 19). */
#define D(n) (&CdrStreamUnionCaseXcdr1_ ## n ## _desc)
CU_Test (ddsc_cdrstream, union_omitted_case_xcdr1)
{
  const uint32_t xcdr12 = DDS_DATA_REPRESENTATION_FLAG_XCDR1 | DDS_DATA_REPRESENTATION_FLAG_XCDR2;
  CU_ASSERT_EQ (dds_stream_supported_data_representations (D(R)->m_ops), xcdr12);
  CU_ASSERT_EQ (dds_stream_supported_data_representations (D(FOR)->m_ops), xcdr12);
  CU_ASSERT_EQ (dds_stream_supported_data_representations (D(MR)->m_ops), xcdr12);
  // Without such a bound, the union makes a type XCDR2 only
  CU_ASSERT_EQ (dds_stream_supported_data_representations (D(FT)->m_ops), DDS_DATA_REPRESENTATION_FLAG_XCDR2);
  CU_ASSERT_EQ (dds_stream_supported_data_representations (D(AT)->m_ops), DDS_DATA_REPRESENTATION_FLAG_XCDR2);

  // Start from a different value in the case, to check that reading
  // replaces it.

  // Top-level union: the end of the data bounds it
  {
    const CdrStreamUnionCaseXcdr1_W w = { ._d = 3 };
    CdrStreamUnionCaseXcdr1_R r = { ._d = 3, ._u.c = 0xdeadbeef };
    CU_ASSERT_EQ_FATAL (write_normalize_read_xcdr1 (D(W), &w, D(R), &r), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (r._d, 3);
    CU_ASSERT_EQ (r._u.c, 0);
  }

  // Optional member: the length in its member header bounds it
  {
    CdrStreamUnionCaseXcdr1_W wu = { ._d = 3 };
    const CdrStreamUnionCaseXcdr1_FOW w = { .g = 5, .u = &wu, .h = 7 };
    CdrStreamUnionCaseXcdr1_R ru = { ._d = 3, ._u.c = 0xdeadbeef };
    CdrStreamUnionCaseXcdr1_FOR r = { .g = 0, .u = &ru, .h = 0 };
    CU_ASSERT_EQ_FATAL (write_normalize_read_xcdr1 (D(FOW), &w, D(FOR), &r), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (r.g, 5);
    CU_ASSERT_FATAL (r.u == &ru);
    CU_ASSERT_EQ (r.u->_d, 3);
    CU_ASSERT_EQ (r.u->_u.c, 0);
    CU_ASSERT_EQ (r.h, 7);
  }

  // Member of a mutable struct: the parameter length bounds it
  {
    const CdrStreamUnionCaseXcdr1_MW w = { .u = { ._d = 3 }, .g = 7 };
    CdrStreamUnionCaseXcdr1_MR r = { .u = { ._d = 3, ._u.c = 0xdeadbeef }, .g = 0 };
    CU_ASSERT_EQ_FATAL (write_normalize_read_xcdr1 (D(MW), &w, D(MR), &r), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (r.u._d, 3);
    CU_ASSERT_EQ (r.u._u.c, 0);
    CU_ASSERT_EQ (r.g, 7);
  }

  // Some writers pad the length of an XCDR1 member header to a multiple of 4.
  // After an octet discriminator, the padding leaves 3 bytes for the case.
  // A reader requires the exact length: a 4-byte case does not fit, so the
  // sample is invalid, as it would be with a partial case.
  {
    const struct { uint32_t size; const uint8_t *cdr; } t = { CDR(32,5, PHDR(1, 4), 8,3, 8,0x55, PAD2, 32,7) };
    CdrStreamUnionCaseXcdr1_R ru = { ._d = 3, ._u.c = 0xdeadbeef };
    CdrStreamUnionCaseXcdr1_FOR r = { .g = 0, .u = &ru, .h = 0 };
    void *buf = ddsrt_memdup (t.cdr, t.size);
    CU_ASSERT_EQ (normalize_read_xcdr1 (D(FOR), buf, t.size, &r), DDS_STREAM_NORMALIZE_ERROR);
    ddsrt_free (buf);
  }
  // An octet case does fit, and the reader takes the first padding byte as
  // its value. Nothing in the data distinguishes it from a case value.
  {
    const struct { uint32_t size; const uint8_t *cdr; } t = { CDR(32,5, PHDR(1, 4), 8,3, 8,0x55, PAD2, 32,7) };
    CdrStreamUnionCaseXcdr1_R8 ru = { ._d = 3, ._u.c = 0 };
    CdrStreamUnionCaseXcdr1_FOR8 r = { .g = 0, .u = &ru, .h = 0 };
    void *buf = ddsrt_memdup (t.cdr, t.size);
    CU_ASSERT_EQ_FATAL (normalize_read_xcdr1 (D(FOR8), buf, t.size, &r), DDS_STREAM_NORMALIZE_SUCCESS);
    ddsrt_free (buf);
    CU_ASSERT_EQ (r.g, 5);
    CU_ASSERT_FATAL (r.u == &ru);
    CU_ASSERT_EQ (r.u->_d, 3);
    CU_ASSERT_EQ (r.u->_u.c, 0x55);
    CU_ASSERT_EQ (r.h, 7);
  }
}
#undef D

/* Write a sample in which the case struct lacks key member b, and normalize
   it with the type that has b. */
static enum dds_stream_normalize_result normalize_union_key_arm (const dds_topic_descriptor_t *wr_tdesc, const void *wr_sample, const dds_topic_descriptor_t *rd_tdesc, enum dds_cdr_enc_version version, void *rd_sample)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc wr_desc, rd_desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&wr_desc, wr_tdesc), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&rd_desc, rd_tdesc), DDS_RETCODE_OK);
  dds_ostream_t os;
  dds_ostream_init (&os, a, 0, version);
  CU_ASSERT_FATAL (dds_stream_write_sample (&os, a, wr_sample, &wr_desc));
  uint32_t size;
  const enum dds_stream_normalize_result res = dds_stream_normalize (os.m_buffer, os.m_index, false, version, &rd_desc, false, &size);
  if (res == DDS_STREAM_NORMALIZE_SUCCESS)
  {
    CU_ASSERT_EQ (size, os.m_index);
    dds_istream_t is;
    dds_istream_init_well_formed (&is, size, os.m_buffer, version);
    dds_stream_read_sample (&is, rd_sample, a, &rd_desc);
    CU_ASSERT_EQ (is.m_index, size);
  }
  dds_ostream_fini (&os, a);
  dds_cdrstream_desc_fini (&rd_desc, a);
  dds_cdrstream_desc_fini (&wr_desc, a);
  return res;
}

CU_Test (ddsc_cdrstream, key_union_member_arms_stay_in_key)
{
  static const enum dds_cdr_enc_version versions[] = { XCDR1, XCDR2 };
  for (size_t i = 0; i < sizeof (versions) / sizeof (versions[0]); i++)
  {
    tprintf ("XCDR%d\n", versions[i] == XCDR1 ? 1 : 2);

    /* The non-key discriminator of a union that is a key member does not
       exclude its case from the key, and the topic key of the struct then
       requires b. */
    const CdrStreamUnionKeyArm_SShort s_short = { .u = { ._d = 1, ._u.e = { .a = 13 } }, .guard = 0x11223344 };
    CdrStreamUnionKeyArm_S s;
    memset (&s, 0, sizeof (s));
    CU_ASSERT_NEQ (normalize_union_key_arm (&CdrStreamUnionKeyArm_SShort_desc, &s_short, &CdrStreamUnionKeyArm_S_desc, versions[i], &s), DDS_STREAM_NORMALIZE_SUCCESS);

    /* A union topic whose discriminator is not a key has no key: b is
       ordinary data there, and a reader gets its default value. */
    const CdrStreamUnionKeyArm_TopicShort t_short = { ._d = 1, ._u.e = { .a = 13 } };
    CdrStreamUnionKeyArm_Topic t = { ._d = 1, ._u.e = { .a = 0, .b = 0x55667788 } };
    CU_ASSERT_EQ_FATAL (normalize_union_key_arm (&CdrStreamUnionKeyArm_TopicShort_desc, &t_short, &CdrStreamUnionKeyArm_Topic_desc, versions[i], &t), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (t._d, 1);
    CU_ASSERT_EQ (t._u.e.a, 13);
    CU_ASSERT_EQ (t._u.e.b, 0);
  }
}

CU_Test (ddsc_cdrstream, key_union_member_appendable_arms_stay_in_key)
{
  /* The appendable case struct of the writer ends before b. In a key member
     of a struct the key then lacks b, in a union topic b gets its default. */
  const CdrStreamUnionKeyArmAppendable_SShort s_short = { .u = { ._d = 1, ._u.e = { .a = 13 } }, .guard = 0x11223344 };
  CdrStreamUnionKeyArmAppendable_S s;
  memset (&s, 0, sizeof (s));
  CU_ASSERT_NEQ (normalize_union_key_arm (&CdrStreamUnionKeyArmAppendable_SShort_desc, &s_short, &CdrStreamUnionKeyArmAppendable_S_desc, XCDR2, &s), DDS_STREAM_NORMALIZE_SUCCESS);

  const CdrStreamUnionKeyArmAppendable_FinalTopicShort ft_short = { ._d = 1, ._u.e = { .a = 13 } };
  CdrStreamUnionKeyArmAppendable_FinalTopic ft = { ._d = 1, ._u.e = { .a = 0, .b = 0x55667788 } };
  CU_ASSERT_EQ_FATAL (normalize_union_key_arm (&CdrStreamUnionKeyArmAppendable_FinalTopicShort_desc, &ft_short, &CdrStreamUnionKeyArmAppendable_FinalTopic_desc, XCDR2, &ft), DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ (ft._d, 1);
  CU_ASSERT_EQ (ft._u.e.a, 13);
  CU_ASSERT_EQ (ft._u.e.b, 0);

  const CdrStreamUnionKeyArmAppendable_MutableTopicShort mt_short = { ._d = 1, ._u.e = { .a = 13 } };
  CdrStreamUnionKeyArmAppendable_MutableTopic mt = { ._d = 1, ._u.e = { .a = 0, .b = 0x55667788 } };
  CU_ASSERT_EQ_FATAL (normalize_union_key_arm (&CdrStreamUnionKeyArmAppendable_MutableTopicShort_desc, &mt_short, &CdrStreamUnionKeyArmAppendable_MutableTopic_desc, XCDR2, &mt), DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ (mt._d, 1);
  CU_ASSERT_EQ (mt._u.e.a, 13);
  CU_ASSERT_EQ (mt._u.e.b, 0);
}

/* Returns whether the descriptor validation accepts the ops of TOPIC_DESC
   after setting the try-construct bits selected by TC_MASK to TC in the one
   instruction with opcode OP, type TYPE and, unless it is 0, subtype
   SUBTYPE */
static dds_return_t tc_validate_patched_ops (const dds_topic_descriptor_t *topic_desc, uint32_t op, uint32_t type, uint32_t subtype, uint32_t tc_mask, uint32_t tc)
{
  uint32_t *ops = ddsrt_memdup (topic_desc->m_ops, topic_desc->m_nops * sizeof (*ops));
  uint32_t n = 0;
  for (uint32_t i = 0; i < topic_desc->m_nops; i++)
  {
    if (DDS_OP (ops[i]) == op && DDS_OP_TYPE (ops[i]) == type && (subtype == 0 || DDS_OP_SUBTYPE (ops[i]) == subtype))
    {
      ops[i] = (ops[i] & ~tc_mask) | tc;
      n++;
    }
  }
  CU_ASSERT_EQ_FATAL (n, 1);
  dds_topic_descriptor_t patched = *topic_desc;
  patched.m_ops = ops;
  struct dds_cdrstream_desc desc;
  const dds_return_t ret = dds_cdrstream_desc_from_topic_desc (&desc, &patched);
  if (ret == DDS_RETCODE_OK)
    dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  ddsrt_free (ops);
  return ret;
}

CU_Test (ddsc_cdrstream, tryconstruct_ops_validation)
{
  const uint32_t subtype_tc = DDS_OP_FLAG_SUBTYPE_TC_DEF | DDS_OP_FLAG_SUBTYPE_TC_TRIM;
  const uint32_t type_tc = DDS_OP_FLAG_TYPE_TC_DEF | DDS_OP_FLAG_TYPE_TC_TRIM;
  const struct {
    const char *what;
    const dds_topic_descriptor_t *desc;
    uint32_t op, type, subtype, tc_mask, tc;
    dds_return_t ret;
  } tests[] = {
    /* A discriminator cannot be trimmed (XTypes 1.3 Table 11). Neither idlc
       nor the type builder emits TRIM for it. DEF|TRIM (reject) is what idlc
       emits for a final enum. */
    { "enum discriminator, discard", &CdrStreamTryconstructOps_t_desc, DDS_OP_ADR, DDS_OP_VAL_UNI, DDS_OP_VAL_ENU, subtype_tc, 0, DDS_RETCODE_OK },
    { "enum discriminator, use_default", &CdrStreamTryconstructOps_t_desc, DDS_OP_ADR, DDS_OP_VAL_UNI, DDS_OP_VAL_ENU, subtype_tc, DDS_OP_FLAG_SUBTYPE_TC_DEF, DDS_RETCODE_OK },
    { "enum discriminator, reject", &CdrStreamTryconstructOps_t_desc, DDS_OP_ADR, DDS_OP_VAL_UNI, DDS_OP_VAL_ENU, subtype_tc, subtype_tc, DDS_RETCODE_OK },
    { "enum discriminator, trim", &CdrStreamTryconstructOps_t_desc, DDS_OP_ADR, DDS_OP_VAL_UNI, DDS_OP_VAL_ENU, subtype_tc, DDS_OP_FLAG_SUBTYPE_TC_TRIM, DDS_RETCODE_BAD_PARAMETER },
    { "long discriminator, trim", &CdrStreamTryconstructOps_t_desc, DDS_OP_ADR, DDS_OP_VAL_UNI, DDS_OP_VAL_4BY, subtype_tc, DDS_OP_FLAG_SUBTYPE_TC_TRIM, DDS_RETCODE_BAD_PARAMETER },
    { "mutable union discriminator, trim", &CdrStreamTryconstructOps_um_desc, DDS_OP_ADR, DDS_OP_VAL_UNI, DDS_OP_VAL_ENU, subtype_tc, DDS_OP_FLAG_SUBTYPE_TC_TRIM, DDS_RETCODE_BAD_PARAMETER },
    { "bitmask discriminator, discard", &CdrStreamTryconstructBmMask_td_desc, DDS_OP_ADR, DDS_OP_VAL_UNI, DDS_OP_VAL_BMK, subtype_tc, 0, DDS_RETCODE_OK },
    { "bitmask discriminator, trim", &CdrStreamTryconstructBmMask_td_desc, DDS_OP_ADR, DDS_OP_VAL_UNI, DDS_OP_VAL_BMK, subtype_tc, DDS_OP_FLAG_SUBTYPE_TC_TRIM, DDS_RETCODE_BAD_PARAMETER },
    /* An enum value has no length either. DEF|TRIM (reject) is what idlc
       emits for final enums. */
    { "enum, use_default", &CdrStreamTryconstructOps_t2_desc, DDS_OP_ADR, DDS_OP_VAL_ENU, 0, type_tc, DDS_OP_FLAG_TYPE_TC_DEF, DDS_RETCODE_OK },
    { "enum, reject", &CdrStreamTryconstructOps_t2_desc, DDS_OP_ADR, DDS_OP_VAL_ENU, 0, type_tc, type_tc, DDS_RETCODE_OK },
    { "enum, trim", &CdrStreamTryconstructOps_t2_desc, DDS_OP_ADR, DDS_OP_VAL_ENU, 0, type_tc, DDS_OP_FLAG_TYPE_TC_TRIM, DDS_RETCODE_BAD_PARAMETER },
    { "enum sequence element, reject", &CdrStreamTryconstructOps_t2_desc, DDS_OP_ADR, DDS_OP_VAL_SEQ, DDS_OP_VAL_ENU, subtype_tc, subtype_tc, DDS_RETCODE_OK },
    { "enum sequence element, trim", &CdrStreamTryconstructOps_t2_desc, DDS_OP_ADR, DDS_OP_VAL_SEQ, DDS_OP_VAL_ENU, subtype_tc, DDS_OP_FLAG_SUBTYPE_TC_TRIM, DDS_RETCODE_BAD_PARAMETER },
    { "enum array element, use_default", &CdrStreamTryconstructOps_t2_desc, DDS_OP_ADR, DDS_OP_VAL_ARR, DDS_OP_VAL_ENU, subtype_tc, DDS_OP_FLAG_SUBTYPE_TC_DEF, DDS_RETCODE_OK },
    { "enum array element, trim", &CdrStreamTryconstructOps_t2_desc, DDS_OP_ADR, DDS_OP_VAL_ARR, DDS_OP_VAL_ENU, subtype_tc, DDS_OP_FLAG_SUBTYPE_TC_TRIM, DDS_RETCODE_BAD_PARAMETER },
    { "enum union case, use_default", &CdrStreamTryconstructOps_t2_desc, DDS_OP_JEQ4, DDS_OP_VAL_ENU, 0, type_tc, DDS_OP_FLAG_TYPE_TC_DEF, DDS_RETCODE_OK },
    { "enum union case, trim", &CdrStreamTryconstructOps_t2_desc, DDS_OP_JEQ4, DDS_OP_VAL_ENU, 0, type_tc, DDS_OP_FLAG_TYPE_TC_TRIM, DDS_RETCODE_BAD_PARAMETER },
    /* An unbounded sequence is never too long, so TRIM has no effect on it */
    { "unbounded sequence, trim", &CdrStreamTryconstructOps_t2_desc, DDS_OP_ADR, DDS_OP_VAL_SEQ, DDS_OP_VAL_4BY, type_tc, DDS_OP_FLAG_TYPE_TC_TRIM, DDS_RETCODE_BAD_PARAMETER },
    { "unbounded sequence, reject", &CdrStreamTryconstructOps_t2_desc, DDS_OP_ADR, DDS_OP_VAL_SEQ, DDS_OP_VAL_4BY, type_tc, type_tc, DDS_RETCODE_BAD_PARAMETER },
    /* What older descriptors and the bitmask rules use stays valid */
    { "bounded sequence, trim", &CdrStreamTryconstructOps_t2_desc, DDS_OP_ADR, DDS_OP_VAL_BSQ, DDS_OP_VAL_4BY, type_tc, DDS_OP_FLAG_TYPE_TC_TRIM, DDS_RETCODE_OK },
    { "bounded string array element, trim", &CdrStreamTryconstructOps_t2_desc, DDS_OP_ADR, DDS_OP_VAL_ARR, DDS_OP_VAL_BST, subtype_tc, DDS_OP_FLAG_SUBTYPE_TC_TRIM, DDS_RETCODE_OK },
    { "bitmask, trim", &CdrStreamTryconstructOps_t2_desc, DDS_OP_ADR, DDS_OP_VAL_BMK, 0, type_tc, DDS_OP_FLAG_TYPE_TC_TRIM, DDS_RETCODE_OK },
    /* A struct member, union case, array, unbounded sequence or struct
       element has no length either, and REJECT only exists for enums. Only
       USE_DEFAULT is added to DISCARD. */
    { "struct member, use_default", &CdrStreamTryconstructContain_OutR_desc, DDS_OP_ADR, DDS_OP_VAL_EXT, 0, type_tc, DDS_OP_FLAG_TYPE_TC_DEF, DDS_RETCODE_OK },
    { "struct member, trim", &CdrStreamTryconstructContain_OutR_desc, DDS_OP_ADR, DDS_OP_VAL_EXT, 0, type_tc, DDS_OP_FLAG_TYPE_TC_TRIM, DDS_RETCODE_BAD_PARAMETER },
    { "struct member, reject", &CdrStreamTryconstructContain_OutR_desc, DDS_OP_ADR, DDS_OP_VAL_EXT, 0, type_tc, type_tc, DDS_RETCODE_BAD_PARAMETER },
    { "struct union case, use_default", &CdrStreamTryconstructContain_UR_desc, DDS_OP_JEQ4, DDS_OP_VAL_STU, 0, type_tc, DDS_OP_FLAG_TYPE_TC_DEF, DDS_RETCODE_OK },
    { "struct union case, trim", &CdrStreamTryconstructContain_UR_desc, DDS_OP_JEQ4, DDS_OP_VAL_STU, 0, type_tc, DDS_OP_FLAG_TYPE_TC_TRIM, DDS_RETCODE_BAD_PARAMETER },
    { "struct union case, reject", &CdrStreamTryconstructContain_UR_desc, DDS_OP_JEQ4, DDS_OP_VAL_STU, 0, type_tc, type_tc, DDS_RETCODE_BAD_PARAMETER },
    { "array, use_default", &CdrStreamTryconstructContain_VR_desc, DDS_OP_ADR, DDS_OP_VAL_ARR, DDS_OP_VAL_STU, type_tc, DDS_OP_FLAG_TYPE_TC_DEF, DDS_RETCODE_OK },
    { "array, trim", &CdrStreamTryconstructContain_VR_desc, DDS_OP_ADR, DDS_OP_VAL_ARR, DDS_OP_VAL_STU, type_tc, DDS_OP_FLAG_TYPE_TC_TRIM, DDS_RETCODE_BAD_PARAMETER },
    { "leaf array, trim", &CdrStreamTryconstructOps_t2_desc, DDS_OP_ADR, DDS_OP_VAL_ARR, DDS_OP_VAL_BST, type_tc, DDS_OP_FLAG_TYPE_TC_TRIM, DDS_RETCODE_BAD_PARAMETER },
    { "unbounded sequence, use_default", &CdrStreamTryconstructOps_t2_desc, DDS_OP_ADR, DDS_OP_VAL_SEQ, DDS_OP_VAL_4BY, type_tc, DDS_OP_FLAG_TYPE_TC_DEF, DDS_RETCODE_OK },
    { "struct sequence element, use_default", &CdrStreamTryconstructContain_VR_desc, DDS_OP_ADR, DDS_OP_VAL_SEQ, DDS_OP_VAL_STU, subtype_tc, DDS_OP_FLAG_SUBTYPE_TC_DEF, DDS_RETCODE_OK },
    { "struct sequence element, trim", &CdrStreamTryconstructContain_VR_desc, DDS_OP_ADR, DDS_OP_VAL_SEQ, DDS_OP_VAL_STU, subtype_tc, DDS_OP_FLAG_SUBTYPE_TC_TRIM, DDS_RETCODE_BAD_PARAMETER },
    { "struct sequence element, reject", &CdrStreamTryconstructContain_VR_desc, DDS_OP_ADR, DDS_OP_VAL_SEQ, DDS_OP_VAL_STU, subtype_tc, subtype_tc, DDS_RETCODE_BAD_PARAMETER },
    { "struct array element, use_default", &CdrStreamTryconstructContain_VR_desc, DDS_OP_ADR, DDS_OP_VAL_ARR, DDS_OP_VAL_STU, subtype_tc, DDS_OP_FLAG_SUBTYPE_TC_DEF, DDS_RETCODE_OK },
    { "struct array element, trim", &CdrStreamTryconstructContain_VR_desc, DDS_OP_ADR, DDS_OP_VAL_ARR, DDS_OP_VAL_STU, subtype_tc, DDS_OP_FLAG_SUBTYPE_TC_TRIM, DDS_RETCODE_BAD_PARAMETER }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("%s\n", tests[i].what);
    CU_ASSERT_EQ (tc_validate_patched_ops (tests[i].desc, tests[i].op, tests[i].type, tests[i].subtype, tests[i].tc_mask, tests[i].tc), tests[i].ret);
  }
}

/* Arrays whose element type is an array, as an array of a typedef'd array in
   IDL (typedef long I2[2]; struct S { I2 x1[3]; }). An alias is serialized as
   the type it names (XTypes 1.3 7.4.3.5), and an array is not a primitive
   type, so in XCDR2 the outer array has a DHEADER, and so has every inner
   array whose own elements are not primitive. The ops have one ARR per array
   type: the outer one has subtype ARR and its element program is the ARR of
   the inner array, at offset 0. XCDR1 has no DHEADERs, and the bytes are those
   of a single array of all elements. */
typedef int32_t nested_I2[2];
typedef uint8_t nested_O2[2];
typedef int64_t nested_L2[2];
typedef char nested_S2[2][5];
typedef char nested_S9[2][9];
typedef char *nested_P2[2];

#define NESTED_NOPS(ops) ((uint32_t) (sizeof (ops) / sizeof ((ops)[0])))

typedef struct nested_aoa_i { nested_I2 x1[3]; } nested_aoa_i;
static const uint32_t nested_aoa_i_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ARR, offsetof (nested_aoa_i, x1), 3u, (9u << 16) + 5u, sizeof (nested_I2),
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN, 0u, 2u,
  DDS_OP_RTS,
  DDS_OP_RTS
};
static const uint32_t nested_aoa_i_flat_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN, offsetof (nested_aoa_i, x1), 6u,
  DDS_OP_RTS
};

typedef struct nested_aoa_s { nested_S2 x1[3]; } nested_aoa_s;
static const uint32_t nested_aoa_s_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ARR, offsetof (nested_aoa_s, x1), 3u, (11u << 16) + 5u, sizeof (nested_S2),
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_BST, 0u, 2u, 0u, 5u,
  DDS_OP_RTS,
  DDS_OP_RTS
};
static const uint32_t nested_aoa_s_flat_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_BST, offsetof (nested_aoa_s, x1), 6u, 0u, 5u,
  DDS_OP_RTS
};

typedef struct nested_aoa_str { nested_P2 x1[3]; } nested_aoa_str;
static const uint32_t nested_aoa_str_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ARR, offsetof (nested_aoa_str, x1), 3u, (9u << 16) + 5u, sizeof (nested_P2),
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_STR, 0u, 2u,
  DDS_OP_RTS,
  DDS_OP_RTS
};
static const uint32_t nested_aoa_str_flat_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_STR, offsetof (nested_aoa_str, x1), 6u,
  DDS_OP_RTS
};

/* 8-byte elements after a char: XCDR1 aligns them to 8, XCDR2 to 4 */
typedef struct nested_align { char c; nested_L2 x[2]; } nested_align;
static const uint32_t nested_align_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_1BY | DDS_OP_FLAG_SGN, offsetof (nested_align, c),
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ARR, offsetof (nested_align, x), 2u, (9u << 16) + 5u, sizeof (nested_L2),
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_8BY | DDS_OP_FLAG_SGN, 0u, 2u,
  DDS_OP_RTS,
  DDS_OP_RTS
};
static const uint32_t nested_align_flat_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_1BY | DDS_OP_FLAG_SGN, offsetof (nested_align, c),
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_8BY | DDS_OP_FLAG_SGN, offsetof (nested_align, x), 4u,
  DDS_OP_RTS
};

/* An optional member after a nested one in a final struct: in XCDR1 its
   member header takes the member id from the member id table, which refers
   to the op of the member by its index, and the nested ops shift that index */
typedef struct nested_opt { nested_I2 x[3]; int32_t *z; } nested_opt;
static const uint32_t nested_opt_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ARR, offsetof (nested_opt, x), 3u, (9u << 16) + 5u, sizeof (nested_I2),
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN, 0u, 2u,
  DDS_OP_RTS,
  DDS_OP_ADR | DDS_OP_FLAG_OPT | DDS_OP_FLAG_EXT | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN, offsetof (nested_opt, z),
  DDS_OP_RTS,
  DDS_OP_MID | 9, 1u,
  DDS_OP_RTS
};
static const uint32_t nested_opt_flat_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN, offsetof (nested_opt, x), 6u,
  DDS_OP_ADR | DDS_OP_FLAG_OPT | DDS_OP_FLAG_EXT | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN, offsetof (nested_opt, z),
  DDS_OP_RTS,
  DDS_OP_MID | 3, 1u,
  DDS_OP_RTS
};

/* In a mutable struct, the DHEADER of the outer array doubles as the length
   of the member in XCDR2, length code 5 in its EMHEADER */
typedef struct nested_mut { int32_t a; nested_I2 x[3]; } nested_mut;
static const uint32_t nested_mut_ops[] = {
  DDS_OP_PLC,
  DDS_OP_PLM | 5, 0u,
  DDS_OP_PLM | 6, 1u,
  DDS_OP_RTS,
  DDS_OP_ADR | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN, offsetof (nested_mut, a),
  DDS_OP_RTS,
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ARR, offsetof (nested_mut, x), 3u, (9u << 16) + 5u, sizeof (nested_I2),
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN, 0u, 2u,
  DDS_OP_RTS,
  DDS_OP_RTS
};
static const uint32_t nested_mut_flat_ops[] = {
  DDS_OP_PLC,
  DDS_OP_PLM | 5, 0u,
  DDS_OP_PLM | 6, 1u,
  DDS_OP_RTS,
  DDS_OP_ADR | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN, offsetof (nested_mut, a),
  DDS_OP_RTS,
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN, offsetof (nested_mut, x), 6u,
  DDS_OP_RTS
};

#define NESTED_I32(v) (v),0,0,0
#define NESTED_I32BE(v) 0,0,0,(v)
#define NESTED_I64(v) (v),0,0,0,0,0,0,0

static const uint8_t nested_aoa_i_xcdr1[] = { NESTED_I32(1), NESTED_I32(2), NESTED_I32(3), NESTED_I32(4), NESTED_I32(5), NESTED_I32(6) };
static const uint8_t nested_aoa_i_xcdr1_be[] = { NESTED_I32BE(1), NESTED_I32BE(2), NESTED_I32BE(3), NESTED_I32BE(4), NESTED_I32BE(5), NESTED_I32BE(6) };
static const uint8_t nested_aoa_i_xcdr2[] = { NESTED_I32(0x18), NESTED_I32(1), NESTED_I32(2), NESTED_I32(3), NESTED_I32(4), NESTED_I32(5), NESTED_I32(6) };
static const uint8_t nested_aoa_i_xcdr2_be[] = { NESTED_I32BE(0x18), NESTED_I32BE(1), NESTED_I32BE(2), NESTED_I32BE(3), NESTED_I32BE(4), NESTED_I32BE(5), NESTED_I32BE(6) };

#define NESTED_AOA_S_XCDR1(I32) \
  I32(2), 'a',0, 0,0, I32(3), 'b','b',0, 0, \
  I32(4), 'c','c','c',0, I32(5), 'd','d','d','d',0, 0,0,0, \
  I32(2), 'e',0, 0,0, I32(2), 'f',0
#define NESTED_AOA_S_XCDR2(I32) \
  I32(0x3e), \
  I32(0x0f), I32(2), 'a',0, 0,0, I32(3), 'b','b',0, 0, \
  I32(0x11), I32(4), 'c','c','c',0, I32(5), 'd','d','d','d',0, 0,0,0, \
  I32(0x0e), I32(2), 'e',0, 0,0, I32(2), 'f',0
static const uint8_t nested_aoa_s_xcdr1[] = { NESTED_AOA_S_XCDR1 (NESTED_I32) };
static const uint8_t nested_aoa_s_xcdr1_be[] = { NESTED_AOA_S_XCDR1 (NESTED_I32BE) };
static const uint8_t nested_aoa_s_xcdr2[] = { NESTED_AOA_S_XCDR2 (NESTED_I32) };
static const uint8_t nested_aoa_s_xcdr2_be[] = { NESTED_AOA_S_XCDR2 (NESTED_I32BE) };
#undef NESTED_AOA_S_XCDR1
#undef NESTED_AOA_S_XCDR2

static const uint8_t nested_aoa_str_xcdr1[] = {
  NESTED_I32(2), 'a',0, 0,0, NESTED_I32(3), 'b','b',0, 0,
  NESTED_I32(4), 'c','c','c',0, NESTED_I32(5), 'd','d','d','d',0, 0,0,0,
  NESTED_I32(1), 0, 0,0,0, NESTED_I32(2), 'f',0
};
static const uint8_t nested_aoa_str_xcdr2[] = {
  NESTED_I32(0x3e),
  NESTED_I32(0x0f), NESTED_I32(2), 'a',0, 0,0, NESTED_I32(3), 'b','b',0, 0,
  NESTED_I32(0x11), NESTED_I32(4), 'c','c','c',0, NESTED_I32(5), 'd','d','d','d',0, 0,0,0,
  NESTED_I32(0x0e), NESTED_I32(1), 0, 0,0,0, NESTED_I32(2), 'f',0
};
static const uint8_t nested_align_xcdr1[] = { 'c',0,0,0, 0,0,0,0, NESTED_I64(1), NESTED_I64(2), NESTED_I64(3), NESTED_I64(4) };
static const uint8_t nested_align_xcdr2[] = { 'c',0,0,0, NESTED_I32(0x20), NESTED_I64(1), NESTED_I64(2), NESTED_I64(3), NESTED_I64(4) };
/* XCDR1: an extended parameter header (PID_EXTENDED, must understand) with
   member id 1 and length 4 */
static const uint8_t nested_opt_xcdr1[] = {
  NESTED_I32(1), NESTED_I32(2), NESTED_I32(3), NESTED_I32(4), NESTED_I32(5), NESTED_I32(6),
  0x01,0x7f,8,0, NESTED_I32(1), NESTED_I32(4), NESTED_I32(99)
};
static const uint8_t nested_opt_xcdr2[] = {
  NESTED_I32(0x18), NESTED_I32(1), NESTED_I32(2), NESTED_I32(3), NESTED_I32(4), NESTED_I32(5), NESTED_I32(6),
  1,0,0,0, NESTED_I32(99)
};
static const uint8_t nested_mut_xcdr1[] = {
  0x01,0x7f,8,0, NESTED_I32(0), NESTED_I32(4), NESTED_I32(7),
  0x01,0x7f,8,0, NESTED_I32(1), NESTED_I32(0x18), NESTED_I32(1), NESTED_I32(2), NESTED_I32(3), NESTED_I32(4), NESTED_I32(5), NESTED_I32(6),
  0x02,0x7f,0,0
};
static const uint8_t nested_mut_xcdr2[] = {
  NESTED_I32(0x28),
  0,0,0,0x20, NESTED_I32(7),
  1,0,0,0x50, NESTED_I32(0x18), NESTED_I32(1), NESTED_I32(2), NESTED_I32(3), NESTED_I32(4), NESTED_I32(5), NESTED_I32(6)
};

struct nested_arr_bytes {
  const uint8_t *le, *be; // be may be null
  uint32_t size;
};
#define NESTED_BYTES(n) { n, NULL, (uint32_t) sizeof (n) }
#define NESTED_BYTES_BE(n) { n, n##_be, (uint32_t) sizeof (n) }

struct nested_arr_case {
  const char *what;
  const uint32_t *ops, *flat_ops;
  uint32_t nops, flat_nops;
  uint32_t size;
  const void *sample;
  struct nested_arr_bytes xcdr1, xcdr2;
  const char *print1, *print2; // print2 null: the same as print1
};

static void nested_arr_desc_init (struct dds_cdrstream_desc *desc, const uint32_t *ops, uint32_t nops, uint32_t size, const dds_key_descriptor_t *keys, uint32_t nkeys)
{
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_init_with_nops (desc, &dds_cdrstream_default_allocator, size, 8, 0, ops, nops, keys, nkeys), DDS_RETCODE_OK);
}

/* Writes SAMPLE with DESC in native byte order, returns the bytes in OS */
static void nested_arr_write (dds_ostream_t *os, const struct dds_cdrstream_desc *desc, const void *sample, enum dds_cdr_enc_version xcdr_version)
{
  dds_ostream_init (os, &dds_cdrstream_default_allocator, 0, xcdr_version);
  CU_ASSERT_FATAL (dds_stream_write_sample (os, &dds_cdrstream_default_allocator, sample, desc));
}

static void nested_arr_check_case (const struct nested_arr_case *c)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc, flat_desc;
  nested_arr_desc_init (&desc, c->ops, c->nops, c->size, NULL, 0);
  if (c->flat_ops)
    nested_arr_desc_init (&flat_desc, c->flat_ops, c->flat_nops, c->size, NULL, 0);
  for (int v = 1; v <= 2; v++)
  {
    const enum dds_cdr_enc_version xcdr_version = (v == 1) ? XCDR1 : XCDR2;
    const struct nested_arr_bytes *exp = (v == 1) ? &c->xcdr1 : &c->xcdr2;
    tprintf ("%s xcdr%d\n", c->what, v);

    dds_ostreamLE_t osle;
    dds_ostreamLE_init (&osle, a, 0, xcdr_version);
    CU_ASSERT_FATAL (dds_stream_write_sampleLE (&osle, a, c->sample, &desc));
    CU_ASSERT_MEMEQ (osle.x.m_buffer, osle.x.m_index, exp->le, exp->size);
    dds_ostreamLE_fini (&osle, a);

    dds_ostream_t os;
    nested_arr_write (&os, &desc, c->sample, xcdr_version);
    CU_ASSERT_EQ (os.m_index, exp->size);
    CU_ASSERT_EQ (dds_stream_getsize_sample (c->sample, &desc, xcdr_version), exp->size);
#if DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN
    CU_ASSERT_MEMEQ (os.m_buffer, os.m_index, exp->le, exp->size);
#endif

    /* Big-endian, then normalized to native byte order */
    dds_ostreamBE_t osbe;
    dds_ostreamBE_init (&osbe, a, 0, xcdr_version);
    CU_ASSERT_FATAL (dds_stream_write_sampleBE (&osbe, a, c->sample, &desc));
    CU_ASSERT_EQ (osbe.x.m_index, exp->size);
    if (exp->be)
      CU_ASSERT_MEMEQ (osbe.x.m_buffer, osbe.x.m_index, exp->be, exp->size);
    uint32_t act_size;
    CU_ASSERT_EQ (dds_stream_normalize (osbe.x.m_buffer, osbe.x.m_index, DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN, xcdr_version, &desc, false, &act_size), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (act_size, exp->size);
    CU_ASSERT_MEMEQ (osbe.x.m_buffer, act_size, os.m_buffer, os.m_index);
    dds_ostreamBE_fini (&osbe, a);

    /* XCDR1 has no DHEADERs: the same as a single array of all elements */
    if (v == 1 && c->flat_ops)
    {
      dds_ostream_t osf;
      nested_arr_write (&osf, &flat_desc, c->sample, xcdr_version);
      CU_ASSERT_MEMEQ (osf.m_buffer, osf.m_index, os.m_buffer, os.m_index);
      dds_ostream_fini (&osf, a);
    }

    CU_ASSERT_EQ (dds_stream_normalize (os.m_buffer, os.m_index, false, xcdr_version, &desc, false, &act_size), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (act_size, os.m_index);

    /* Reading into an empty sample and again into the filled one gives the
       written values, which writing them again shows */
    void *sample = ddsrt_calloc (1, c->size);
    for (int i = 0; i < 2; i++)
    {
      dds_istream_t is;
      dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, xcdr_version);
      dds_stream_read_sample (&is, sample, a, &desc);
      CU_ASSERT_EQ (is.m_index, os.m_index);
      dds_ostream_t os2;
      nested_arr_write (&os2, &desc, sample, xcdr_version);
      CU_ASSERT_MEMEQ (os2.m_buffer, os2.m_index, os.m_buffer, os.m_index);
      dds_ostream_fini (&os2, a);
    }
    dds_stream_free_sample (sample, a, desc.ops.ops);
    ddsrt_free (sample);

    dds_istream_t is;
    dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, xcdr_version);
    char buf[1024];
    (void) dds_stream_print_sample (&is, &desc, buf, sizeof (buf));
    tprintf ("print: %s\n", buf);
    CU_ASSERT_STREQ (buf, (v == 2 && c->print2) ? c->print2 : c->print1);
    dds_ostream_fini (&os, a);
  }
  if (c->flat_ops)
    dds_cdrstream_desc_fini (&flat_desc, a);
  dds_cdrstream_desc_fini (&desc, a);
}

CU_Test (ddsc_cdrstream, nested_array_bytes)
{
  static const nested_aoa_i aoa_i = { { { 1, 2 }, { 3, 4 }, { 5, 6 } } };
  static const nested_aoa_s aoa_s = { { { "a", "bb" }, { "ccc", "dddd" }, { "e", "f" } } };
  static const nested_aoa_str aoa_str = { { { "a", "bb" }, { "ccc", "dddd" }, { "", "f" } } };
  static const nested_align align = { 'c', { { 1, 2 }, { 3, 4 } } };
  static int32_t z = 99;
  static const nested_opt opt = { { { 1, 2 }, { 3, 4 }, { 5, 6 } }, &z };
  static const nested_mut mut = { 7, { { 1, 2 }, { 3, 4 }, { 5, 6 } } };
#define C(n) nested_##n##_ops, nested_##n##_flat_ops, NESTED_NOPS (nested_##n##_ops), NESTED_NOPS (nested_##n##_flat_ops), (uint32_t) sizeof (n), &n
  static const struct nested_arr_case cases[] = {
    { "aoa_i", C(aoa_i), NESTED_BYTES_BE (nested_aoa_i_xcdr1), NESTED_BYTES_BE (nested_aoa_i_xcdr2), "{{{1,2},{3,4},{5,6}}}" },
    { "aoa_s", C(aoa_s), NESTED_BYTES_BE (nested_aoa_s_xcdr1), NESTED_BYTES_BE (nested_aoa_s_xcdr2), "{{{\"a\",\"bb\"},{\"ccc\",\"dddd\"},{\"e\",\"f\"}}}" },
    { "aoa_str", C(aoa_str), NESTED_BYTES (nested_aoa_str_xcdr1), NESTED_BYTES (nested_aoa_str_xcdr2), "{{{\"a\",\"bb\"},{\"ccc\",\"dddd\"},{\"\",\"f\"}}}" },
    { "align", C(align), NESTED_BYTES (nested_align_xcdr1), NESTED_BYTES (nested_align_xcdr2), "{99,{{1,2},{3,4}}}" },
    { "opt", C(opt), NESTED_BYTES (nested_opt_xcdr1), NESTED_BYTES (nested_opt_xcdr2), "{{{1,2},{3,4},{5,6}},99}" },
    { "mut", C(mut), NESTED_BYTES (nested_mut_xcdr1), NESTED_BYTES (nested_mut_xcdr2), "{{7}{{{1,2},{3,4},{5,6}}}}", "{pl:40,lc:2,m:0,{7},lc:5,m:1,{{{1,2},{3,4},{5,6}}}}" }
  };
#undef C
  for (size_t i = 0; i < sizeof (cases) / sizeof (cases[0]); i++)
    nested_arr_check_case (&cases[i]);
}

/* The XCDR2 payloads RTI Connext 7.7.0 wrote for aoa_i and aoa_s, with their
   encapsulation header (DELIMITED_CDR2_LE, aoa_s with 2 padding bytes) */
static const uint8_t nested_connext_aoa_i[] = {
  0x00,0x07,0x00,0x00, 0x18,0x00,0x00,0x00, 0x01,0x00,0x00,0x00, 0x02,0x00,0x00,0x00,
  0x03,0x00,0x00,0x00, 0x04,0x00,0x00,0x00, 0x05,0x00,0x00,0x00, 0x06,0x00,0x00,0x00
};
static const uint8_t nested_connext_aoa_s[] = {
  0x00,0x07,0x00,0x02, 0x3e,0x00,0x00,0x00, 0x0f,0x00,0x00,0x00, 0x02,0x00,0x00,0x00,
  0x61,0x00,0x00,0x00, 0x03,0x00,0x00,0x00, 0x62,0x62,0x00,0x00, 0x11,0x00,0x00,0x00,
  0x04,0x00,0x00,0x00, 0x63,0x63,0x63,0x00, 0x05,0x00,0x00,0x00, 0x64,0x64,0x64,0x64,
  0x00,0x00,0x00,0x00, 0x0e,0x00,0x00,0x00, 0x02,0x00,0x00,0x00, 0x65,0x00,0x00,0x00,
  0x02,0x00,0x00,0x00, 0x66,0x00,0x00,0x00
};

CU_Test (ddsc_cdrstream, nested_array_connext_payload)
{
  static const nested_aoa_i aoa_i = { { { 1, 2 }, { 3, 4 }, { 5, 6 } } };
  static const nested_aoa_s aoa_s = { { { "a", "bb" }, { "ccc", "dddd" }, { "e", "f" } } };
  static const struct {
    const char *what;
    const uint32_t *ops;
    uint32_t nops, size;
    const void *sample;
    const uint8_t *payload;
    uint32_t payload_size;
  } tests[] = {
    { "aoa_i", nested_aoa_i_ops, NESTED_NOPS (nested_aoa_i_ops), (uint32_t) sizeof (aoa_i), &aoa_i, nested_connext_aoa_i, (uint32_t) sizeof (nested_connext_aoa_i) },
    { "aoa_s", nested_aoa_s_ops, NESTED_NOPS (nested_aoa_s_ops), (uint32_t) sizeof (aoa_s), &aoa_s, nested_connext_aoa_s, (uint32_t) sizeof (nested_connext_aoa_s) }
  };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("%s\n", tests[i].what);
    struct dds_cdrstream_desc desc;
    nested_arr_desc_init (&desc, tests[i].ops, tests[i].nops, tests[i].size, NULL, 0);
    const uint32_t padding = tests[i].payload[3] & 3;
    const uint32_t size = tests[i].payload_size - 4 - padding;
    ALIGNED_CDR_BUFFER (cdr, 128);
    CU_ASSERT_FATAL (size <= sizeof (cdr.data));
    memcpy (cdr.data, tests[i].payload + 4, size);

    /* Cyclone writes the same bytes */
    dds_ostreamLE_t osle;
    dds_ostreamLE_init (&osle, a, 0, XCDR2);
    CU_ASSERT_FATAL (dds_stream_write_sampleLE (&osle, a, tests[i].sample, &desc));
    CU_ASSERT_MEMEQ (osle.x.m_buffer, osle.x.m_index, cdr.data, size);
    dds_ostreamLE_fini (&osle, a);

    /* and reads them as the values Connext wrote */
    uint32_t act_size;
    CU_ASSERT_EQ_FATAL (dds_stream_normalize (cdr.data, size, DDSRT_ENDIAN != DDSRT_LITTLE_ENDIAN, XCDR2, &desc, false, &act_size), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (act_size, size);
    void *sample = ddsrt_calloc (1, tests[i].size);
    dds_istream_t is;
    dds_istream_init_well_formed (&is, act_size, cdr.data, XCDR2);
    dds_stream_read_sample (&is, sample, a, &desc);
    CU_ASSERT_EQ (is.m_index, act_size);
    CU_ASSERT_MEMEQ (sample, tests[i].size, tests[i].sample, tests[i].size);
    dds_stream_free_sample (sample, a, desc.ops.ops);
    ddsrt_free (sample);
    dds_cdrstream_desc_fini (&desc, a);
  }
}

/* A key array of arrays: FLAG_KEY is on the ADR of the outer and of the inner
   array, and the KOF refers to the outer one. In XCDR2, and so in the key hash,
   the outer array has a DHEADER. An array of arrays in the key makes it take
   the paths that walk the type (DDS_TOPIC_KEY_ARRAY_NONPRIM). */
typedef struct nested_key_o { int32_t v; nested_O2 k[2]; } nested_key_o;
static const uint32_t nested_key_o_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN, offsetof (nested_key_o, v),
  DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ARR, offsetof (nested_key_o, k), 2u, (9u << 16) + 5u, sizeof (nested_O2),
  DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_1BY, 0u, 2u,
  DDS_OP_RTS,
  DDS_OP_RTS,
  DDS_OP_KOF | 1, 2u
};
typedef struct nested_key_i { int32_t v; nested_I2 k[2]; } nested_key_i;
static const uint32_t nested_key_i_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN, offsetof (nested_key_i, v),
  DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ARR, offsetof (nested_key_i, k), 2u, (9u << 16) + 5u, sizeof (nested_I2),
  DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN, 0u, 2u,
  DDS_OP_RTS,
  DDS_OP_RTS,
  DDS_OP_KOF | 1, 2u
};
static const dds_key_descriptor_t nested_key_keys[] = { { "k", 12, 0 } };

static const uint8_t nested_key_o_xcdr1[] = { 1, 2, 3, 4 };
static const uint8_t nested_key_o_xcdr2[] = { NESTED_I32(4), 1, 2, 3, 4 };
static const uint8_t nested_key_o_keyhash[] = { NESTED_I32BE(4), 1, 2, 3, 4 };
static const uint8_t nested_key_i_xcdr1[] = { NESTED_I32(1), NESTED_I32(2), NESTED_I32(3), NESTED_I32(4) };
static const uint8_t nested_key_i_xcdr2[] = { NESTED_I32(0x10), NESTED_I32(1), NESTED_I32(2), NESTED_I32(3), NESTED_I32(4) };
static const uint8_t nested_key_i_keyhash[] = { NESTED_I32BE(0x10), NESTED_I32BE(1), NESTED_I32BE(2), NESTED_I32BE(3), NESTED_I32BE(4) };

CU_Test (ddsc_cdrstream, nested_array_key)
{
  static const nested_key_o key_o = { 7, { { 1, 2 }, { 3, 4 } } };
  static const nested_key_i key_i = { 7, { { 1, 2 }, { 3, 4 } } };
  static const struct {
    const char *what;
    const uint32_t *ops;
    uint32_t nops, size;
    const void *sample;
    size_t key_offset, key_size; // of k in the sample
    struct nested_arr_bytes xcdr1, xcdr2, keyhash; // the key, LE, and the key hash input
    uint32_t flags_set, flags_clear;
  } tests[] = {
    /* 8 bytes in XCDR2 still fit in a key hash */
    { "O2 k[2]", nested_key_o_ops, NESTED_NOPS (nested_key_o_ops), (uint32_t) sizeof (key_o), &key_o, offsetof (nested_key_o, k), sizeof (key_o.k),
      NESTED_BYTES (nested_key_o_xcdr1), NESTED_BYTES (nested_key_o_xcdr2), NESTED_BYTES (nested_key_o_keyhash),
      DDS_TOPIC_KEY_ARRAY_NONPRIM | DDS_TOPIC_FIXED_KEY | DDS_TOPIC_FIXED_KEY_XCDR2 | DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH, 0 },
    /* 16 bytes in XCDR1 do, but 20 in XCDR2 don't, so the key hash is an MD5
       hash and an XCDR2 key needs an allocated buffer */
    { "I2 k[2]", nested_key_i_ops, NESTED_NOPS (nested_key_i_ops), (uint32_t) sizeof (key_i), &key_i, offsetof (nested_key_i, k), sizeof (key_i.k),
      NESTED_BYTES (nested_key_i_xcdr1), NESTED_BYTES (nested_key_i_xcdr2), NESTED_BYTES (nested_key_i_keyhash),
      DDS_TOPIC_KEY_ARRAY_NONPRIM | DDS_TOPIC_FIXED_KEY, DDS_TOPIC_FIXED_KEY_XCDR2 | DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH }
  };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    struct dds_cdrstream_desc desc;
    nested_arr_desc_init (&desc, tests[i].ops, tests[i].nops, tests[i].size, nested_key_keys, 1);
    tprintf ("%s: flags %"PRIx32"\n", tests[i].what, desc.flagset);
    CU_ASSERT_EQ (desc.flagset & tests[i].flags_set, tests[i].flags_set);
    CU_ASSERT_EQ (desc.flagset & tests[i].flags_clear, 0);
    /* The KOF refers to the outer array */
    CU_ASSERT_EQ_FATAL (desc.keys.nkeys, 1);
    CU_ASSERT_EQ (desc.ops.ops[desc.keys.keys[0].ops_offs], DDS_OP_KOF | 1);
    CU_ASSERT_EQ (desc.ops.ops[desc.keys.keys[0].ops_offs + 1], 2);

    for (int v = 1; v <= 2; v++)
    {
      const enum dds_cdr_enc_version xcdr_version = (v == 1) ? XCDR1 : XCDR2;
      const struct nested_arr_bytes *exp = (v == 1) ? &tests[i].xcdr1 : &tests[i].xcdr2;
      tprintf ("%s xcdr%d\n", tests[i].what, v);
      dds_ostream_t os;
      nested_arr_write (&os, &desc, tests[i].sample, xcdr_version);

      /* The key from the data, from the sample and its size */
      dds_istream_t is;
      dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, xcdr_version);
      dds_ostream_t osk;
      dds_ostream_init (&osk, a, 0, xcdr_version);
      CU_ASSERT_FATAL (dds_stream_extract_key_from_data (&is, &osk, a, &desc));
      CU_ASSERT_EQ (osk.m_index, exp->size);
#if DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN
      CU_ASSERT_MEMEQ (osk.m_buffer, osk.m_index, exp->le, exp->size);
#endif
      dds_ostream_t osk2;
      dds_ostream_init (&osk2, a, 0, xcdr_version);
      CU_ASSERT_FATAL (dds_stream_write_key (&osk2, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, tests[i].sample, &desc));
      CU_ASSERT_MEMEQ (osk2.m_buffer, osk2.m_index, osk.m_buffer, osk.m_index);
      dds_ostream_fini (&osk2, a);
      CU_ASSERT_EQ (dds_stream_getsize_key (tests[i].sample, &desc, xcdr_version), exp->size);

      uint32_t act_size;
      CU_ASSERT_EQ (dds_stream_normalize (osk.m_buffer, osk.m_index, false, xcdr_version, &desc, true, &act_size), DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ (act_size, osk.m_index);

      /* Reading the key */
      void *sample = ddsrt_calloc (1, tests[i].size);
      dds_istream_init_well_formed (&is, osk.m_index, osk.m_buffer, xcdr_version);
      CU_ASSERT (dds_stream_read_key (&is, sample, a, &desc));
      CU_ASSERT_MEMEQ ((char *) sample + tests[i].key_offset, tests[i].key_size, (const char *) tests[i].sample + tests[i].key_offset, tests[i].key_size);
      dds_stream_free_sample (sample, a, desc.ops.ops);
      ddsrt_free (sample);

      /* From a key to an XCDR2 key */
      dds_istream_init_well_formed (&is, osk.m_index, osk.m_buffer, xcdr_version);
      dds_ostream_t os2;
      dds_ostream_init (&os2, a, 0, XCDR2);
      CU_ASSERT (dds_stream_extract_key_from_key (&is, &os2, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, &desc));
      CU_ASSERT_EQ (os2.m_index, tests[i].xcdr2.size);
#if DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN
      CU_ASSERT_MEMEQ (os2.m_buffer, os2.m_index, tests[i].xcdr2.le, tests[i].xcdr2.size);
#endif
      dds_ostream_fini (&os2, a);

      /* The key hash input, from a key and from the sample */
      dds_istream_init_well_formed (&is, osk.m_index, osk.m_buffer, xcdr_version);
      dds_ostreamBE_t osbe;
      dds_ostreamBE_init (&osbe, a, 0, XCDR2);
      CU_ASSERT (dds_stream_extract_keyBE_from_key (&is, &osbe, DDS_CDR_KEY_SERIALIZATION_KEYHASH, a, &desc));
      CU_ASSERT_MEMEQ (osbe.x.m_buffer, osbe.x.m_index, tests[i].keyhash.le, tests[i].keyhash.size);
      dds_ostreamBE_fini (&osbe, a);
      dds_ostreamBE_init (&osbe, a, 0, XCDR2);
      CU_ASSERT (dds_stream_write_keyBE (&osbe, DDS_CDR_KEY_SERIALIZATION_KEYHASH, a, tests[i].sample, &desc));
      CU_ASSERT_MEMEQ (osbe.x.m_buffer, osbe.x.m_index, tests[i].keyhash.le, tests[i].keyhash.size);
      dds_ostreamBE_fini (&osbe, a);

      char buf[256];
      dds_istream_init_well_formed (&is, osk.m_index, osk.m_buffer, xcdr_version);
      (void) dds_stream_print_key (&is, &desc, buf, sizeof (buf));
      tprintf ("print: %s\n", buf);
      dds_ostream_fini (&osk, a);
      dds_ostream_fini (&os, a);
    }

    /* A key hash that holds the key gives it back */
    if (desc.flagset & DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH)
    {
      unsigned char keyhash[DDS_FIXED_KEY_MAX_SIZE] = { 0 };
      memcpy (keyhash, tests[i].keyhash.le, tests[i].keyhash.size);
      void *sample = ddsrt_calloc (1, tests[i].size);
      CU_ASSERT (dds_stream_read_keyhash (keyhash, sample, a, &desc, DDS_STREAM_NORMALIZE_FLAG_NONE));
      CU_ASSERT_MEMEQ ((char *) sample + tests[i].key_offset, tests[i].key_size, (const char *) tests[i].sample + tests[i].key_offset, tests[i].key_size);
      dds_stream_free_sample (sample, a, desc.ops.ops);
      ddsrt_free (sample);
    }
    dds_cdrstream_desc_fini (&desc, a);
  }
}

/* Extracting a key that follows arrays of arrays from the data skips them,
   with the key list of the descriptor rather than by reading the sample */
typedef struct nested_skip { nested_S2 s[3]; nested_I2 x[3]; int32_t id; } nested_skip;
static const uint32_t nested_skip_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ARR, offsetof (nested_skip, s), 3u, (11u << 16) + 5u, sizeof (nested_S2),
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_BST, 0u, 2u, 0u, 5u,
  DDS_OP_RTS,
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ARR, offsetof (nested_skip, x), 3u, (9u << 16) + 5u, sizeof (nested_I2),
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN, 0u, 2u,
  DDS_OP_RTS,
  DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN, offsetof (nested_skip, id),
  DDS_OP_RTS,
  DDS_OP_KOF | 1, 20u
};
static const dds_key_descriptor_t nested_skip_keys[] = { { "id", 23, 0 } };

CU_Test (ddsc_cdrstream, nested_array_skip)
{
  static const nested_skip sample = { { { "a", "bb" }, { "ccc", "dddd" }, { "e", "f" } }, { { 1, 2 }, { 3, 4 }, { 5, 6 } }, 42 };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc desc;
  nested_arr_desc_init (&desc, nested_skip_ops, NESTED_NOPS (nested_skip_ops), sizeof (sample), nested_skip_keys, 1);
  CU_ASSERT_EQ (desc.flagset & (DDS_TOPIC_KEY_APPENDABLE | DDS_TOPIC_KEY_MUTABLE | DDS_TOPIC_KEY_SEQUENCE | DDS_TOPIC_KEY_ARRAY_NONPRIM | DDS_TOPIC_KEY_UNION), 0);
  for (int v = 1; v <= 2; v++)
  {
    const enum dds_cdr_enc_version xcdr_version = (v == 1) ? XCDR1 : XCDR2;
    dds_ostream_t os;
    nested_arr_write (&os, &desc, &sample, xcdr_version);
    dds_istream_t is;
    dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, xcdr_version);
    dds_ostream_t osk;
    dds_ostream_init (&osk, a, 0, xcdr_version);
    CU_ASSERT (dds_stream_extract_key_from_data (&is, &osk, a, &desc));
    CU_ASSERT_EQ (is.m_index, os.m_index);
    int32_t id;
    CU_ASSERT_EQ_FATAL (osk.m_index, sizeof (id));
    memcpy (&id, osk.m_buffer, sizeof (id));
    CU_ASSERT_EQ (id, 42);
    dds_ostream_fini (&osk, a);
    dds_ostream_fini (&os, a);
  }
  dds_cdrstream_desc_fini (&desc, a);
}

/* Try-construct per level of an array of arrays of strings: the mode of the
   member on the outer ARR as TYPE_TC, that of the outer array's elements on
   the inner ARR as TYPE_TC, and that of the inner array's elements on the
   inner ARR as SUBTYPE_TC. A string too long for the reader in x1[1][0] then
   discards the sample, or gives the value at that level its default. */
typedef struct nested_tcw { nested_S9 x1[3]; } nested_tcw;
static const uint32_t nested_tcw_ops[] = {
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ARR, offsetof (nested_tcw, x1), 3u, (11u << 16) + 5u, sizeof (nested_S9),
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_BST, 0u, 2u, 0u, 9u,
  DDS_OP_RTS,
  DDS_OP_RTS
};
typedef struct nested_tcow { nested_S9 (*x1)[3]; } nested_tcow;
static const uint32_t nested_tcow_ops[] = {
  DDS_OP_ADR | DDS_OP_FLAG_OPT | DDS_OP_FLAG_EXT | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ARR, offsetof (nested_tcow, x1), 3u, (11u << 16) + 5u, sizeof (nested_S9),
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_BST, 0u, 2u, 0u, 9u,
  DDS_OP_RTS,
  DDS_OP_RTS,
  DDS_OP_MID | 0, 0u,
  DDS_OP_RTS
};
typedef struct nested_tcor { nested_S2 (*x1)[3]; } nested_tcor;

#define NESTED_TC_OPS(outer_, inner_) { \
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ARR | (outer_), offsetof (nested_aoa_s, x1), 3u, (11u << 16) + 5u, sizeof (nested_S2), \
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_BST | (inner_), 0u, 2u, 0u, 5u, \
  DDS_OP_RTS, \
  DDS_OP_RTS }
#define NESTED_TC_OPT_OPS(outer_, inner_) { \
  DDS_OP_ADR | DDS_OP_FLAG_OPT | DDS_OP_FLAG_EXT | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ARR | (outer_), offsetof (nested_tcor, x1), 3u, (11u << 16) + 5u, sizeof (nested_S2), \
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_BST | (inner_), 0u, 2u, 0u, 5u, \
  DDS_OP_RTS, \
  DDS_OP_RTS, \
  DDS_OP_MID | 0, 0u, \
  DDS_OP_RTS }

static void nested_tc_check_strings (const nested_S2 *r, const char *exp[3][2])
{
  for (int i = 0; i < 3; i++)
    for (int j = 0; j < 2; j++)
      CU_ASSERT_STREQ (r[i][j], exp[i][j]);
}

CU_Test (ddsc_cdrstream, nested_array_tryconstruct)
{
  static const uint32_t ops_discard[] = NESTED_TC_OPS (0, 0);
  static const uint32_t ops_inner_def[] = NESTED_TC_OPS (0, DDS_OP_FLAG_TYPE_TC_DEF);
  static const uint32_t ops_elem_def[] = NESTED_TC_OPS (0, DDS_OP_FLAG_SUBTYPE_TC_DEF);
  static const uint32_t ops_elem_trim[] = NESTED_TC_OPS (0, DDS_OP_FLAG_SUBTYPE_TC_TRIM);
  static const uint32_t ops_member_def[] = NESTED_TC_OPS (DDS_OP_FLAG_TYPE_TC_DEF, 0);
  static const uint32_t ops_member_inner_def[] = NESTED_TC_OPS (DDS_OP_FLAG_TYPE_TC_DEF, DDS_OP_FLAG_TYPE_TC_DEF);
  static const uint32_t ops_opt_def[] = NESTED_TC_OPT_OPS (DDS_OP_FLAG_TYPE_TC_DEF, 0);
  static const char *r_inner_def[3][2] = { { "a", "b" }, { "", "" }, { "e", "f" } };
  static const char *r_elem_def[3][2] = { { "a", "b" }, { "", "d" }, { "e", "f" } };
  static const char *r_elem_trim[3][2] = { { "a", "b" }, { "tool", "d" }, { "e", "f" } };
  static const char *r_member_def[3][2] = { { "", "" }, { "", "" }, { "", "" } };
  static nested_S9 w_x1[3] = { { "a", "b" }, { "toolong", "d" }, { "e", "f" } };
  static const nested_tcw w = { { { "a", "b" }, { "toolong", "d" }, { "e", "f" } } };
  static const nested_tcow wopt = { &w_x1 };
  static const struct {
    const char *what;
    const uint32_t *wops, *rops;
    uint32_t wnops, rnops, wsize, rsize;
    const void *w;
    enum dds_stream_normalize_result res;
    const char *(*exp)[2]; // the strings that are read, null for an absent optional member
  } tests[] = {
#define T(w_, r_) nested_##w_##_ops, r_, NESTED_NOPS (nested_##w_##_ops), NESTED_NOPS (r_)
    { "discard", T(tcw, ops_discard), sizeof (nested_tcw), sizeof (nested_aoa_s), &w, DDS_STREAM_NORMALIZE_DISCARD, NULL },
    { "outer elements use_default", T(tcw, ops_inner_def), sizeof (nested_tcw), sizeof (nested_aoa_s), &w, DDS_STREAM_NORMALIZE_SUCCESS, r_inner_def },
    { "inner elements use_default", T(tcw, ops_elem_def), sizeof (nested_tcw), sizeof (nested_aoa_s), &w, DDS_STREAM_NORMALIZE_SUCCESS, r_elem_def },
    { "inner elements trim", T(tcw, ops_elem_trim), sizeof (nested_tcw), sizeof (nested_aoa_s), &w, DDS_STREAM_NORMALIZE_SUCCESS, r_elem_trim },
    { "member use_default", T(tcw, ops_member_def), sizeof (nested_tcw), sizeof (nested_aoa_s), &w, DDS_STREAM_NORMALIZE_SUCCESS, r_member_def },
    { "member and outer elements use_default", T(tcw, ops_member_inner_def), sizeof (nested_tcw), sizeof (nested_aoa_s), &w, DDS_STREAM_NORMALIZE_SUCCESS, r_inner_def },
    { "optional member use_default", T(tcow, ops_opt_def), sizeof (nested_tcow), sizeof (nested_tcor), &wopt, DDS_STREAM_NORMALIZE_SUCCESS, NULL }
#undef T
  };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    struct dds_cdrstream_desc wdesc, rdesc;
    nested_arr_desc_init (&wdesc, tests[i].wops, tests[i].wnops, tests[i].wsize, NULL, 0);
    nested_arr_desc_init (&rdesc, tests[i].rops, tests[i].rnops, tests[i].rsize, NULL, 0);
    for (int v = 1; v <= 2; v++)
    {
      const enum dds_cdr_enc_version xcdr_version = (v == 1) ? XCDR1 : XCDR2;
      for (int big_endian = 0; big_endian <= 1; big_endian++)
      {
        tprintf ("%s xcdr%d big_endian %d\n", tests[i].what, v, big_endian);
        dds_ostream_t os;
        if (big_endian)
        {
          dds_ostreamBE_t osbe;
          dds_ostreamBE_init (&osbe, a, 0, xcdr_version);
          CU_ASSERT_FATAL (dds_stream_write_sampleBE (&osbe, a, tests[i].w, &wdesc));
          os = osbe.x;
        }
        else
        {
          nested_arr_write (&os, &wdesc, tests[i].w, xcdr_version);
        }
        const bool bswap = big_endian && DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN;
        uint32_t size;
        contain_check_counts (true);
        const enum dds_stream_normalize_result res = dds_stream_normalize (os.m_buffer, os.m_index, bswap, xcdr_version, &rdesc, false, &size);
        CU_ASSERT_EQ (res, tests[i].res);
        if (res == DDS_STREAM_NORMALIZE_SUCCESS)
        {
          void *r = ddsrt_calloc (1, tests[i].rsize);
          dds_istream_t is;
          dds_istream_init_well_formed (&is, size, os.m_buffer, xcdr_version);
          dds_stream_read_sample (&is, r, a, &rdesc);
          CU_ASSERT_EQ (is.m_index, size);
          contain_check_counts (false);
          if (tests[i].exp)
            nested_tc_check_strings (((const nested_aoa_s *) r)->x1, tests[i].exp);
          else
            CU_ASSERT (((const nested_tcor *) r)->x1 == NULL);
          dds_stream_free_sample (r, a, rdesc.ops.ops);
          ddsrt_free (r);
        }
        dds_ostream_fini (&os, a);
      }
    }
    dds_cdrstream_desc_fini (&rdesc, a);
    dds_cdrstream_desc_fini (&wdesc, a);
  }
}

/* The descriptor validation rejects what has no meaning for an array of
   arrays or a sequence of arrays: SUBTYPE_TC, because the element has an op
   of its own for its try-construct mode, and a key array of arrays whose
   inner array is not marked as key, because the key would then consist of
   the DHEADER of the outer array alone. A key array of sequences without the
   flag on the sequence remains valid, because idlc has generated such ops. */
#define NESTED_SEQ_OPS(flags_) { \
  DDS_OP_ADR | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_ARR | (flags_), 0u, sizeof (nested_I2), (8u << 16) + 4u, \
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN, 0u, 2u, \
  DDS_OP_RTS, \
  DDS_OP_RTS }
#define NESTED_BSQ_OPS(flags_) { \
  DDS_OP_ADR | DDS_OP_TYPE_BSQ | DDS_OP_SUBTYPE_ARR | (flags_), 0u, sizeof (nested_I2), 4u, (9u << 16) + 5u, \
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN, 0u, 2u, \
  DDS_OP_RTS, \
  DDS_OP_RTS }
#define NESTED_KEY_OPS(inner_) { \
  DDS_OP_ADR | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN, offsetof (nested_key_o, v), \
  DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_ARR, offsetof (nested_key_o, k), 2u, (9u << 16) + 5u, sizeof (nested_O2), \
  DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_1BY | (inner_), 0u, 2u, \
  DDS_OP_RTS, \
  DDS_OP_RTS, \
  DDS_OP_KOF | 1, 2u }
typedef struct nested_key_q { dds_sequence_t z[2]; } nested_key_q;
#define NESTED_KEY_SEQ_OPS(inner_) { \
  DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_SEQ, offsetof (nested_key_q, z), 2u, (8u << 16) + 5u, sizeof (dds_sequence_t), \
  DDS_OP_ADR | DDS_OP_TYPE_SEQ | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN | (inner_), 0u, \
  DDS_OP_RTS, \
  DDS_OP_RTS, \
  DDS_OP_KOF | 1, 0u }

CU_Test (ddsc_cdrstream, nested_array_ops_validation)
{
  static const uint32_t arr_discard[] = NESTED_TC_OPS (0, 0);
  static const uint32_t arr_subtype_def[] = NESTED_TC_OPS (DDS_OP_FLAG_SUBTYPE_TC_DEF, 0);
  static const uint32_t arr_subtype_trim[] = NESTED_TC_OPS (DDS_OP_FLAG_SUBTYPE_TC_TRIM, 0);
  static const uint32_t arr_subtype_reject[] = NESTED_TC_OPS (DDS_OP_FLAG_SUBTYPE_TC_DEF | DDS_OP_FLAG_SUBTYPE_TC_TRIM, 0);
  static const uint32_t arr_levels[] = NESTED_TC_OPS (DDS_OP_FLAG_TYPE_TC_DEF, DDS_OP_FLAG_TYPE_TC_DEF | DDS_OP_FLAG_SUBTYPE_TC_TRIM);
  static const uint32_t seq_discard[] = NESTED_SEQ_OPS (0);
  static const uint32_t seq_use_default[] = NESTED_SEQ_OPS (DDS_OP_FLAG_TYPE_TC_DEF);
  static const uint32_t seq_subtype_def[] = NESTED_SEQ_OPS (DDS_OP_FLAG_SUBTYPE_TC_DEF);
  static const uint32_t bsq_trim[] = NESTED_BSQ_OPS (DDS_OP_FLAG_TYPE_TC_TRIM);
  static const uint32_t bsq_subtype_trim[] = NESTED_BSQ_OPS (DDS_OP_FLAG_SUBTYPE_TC_TRIM);
  static const uint32_t key_inner_key[] = NESTED_KEY_OPS (DDS_OP_FLAG_KEY);
  static const uint32_t key_inner_nokey[] = NESTED_KEY_OPS (0);
  static const uint32_t key_seq_inner_key[] = NESTED_KEY_SEQ_OPS (DDS_OP_FLAG_KEY);
  static const uint32_t key_seq_inner_nokey[] = NESTED_KEY_SEQ_OPS (0);
  static const dds_key_descriptor_t key_seq_keys[] = { { "z", 9, 0 } };
  static const struct {
    const char *what;
    const uint32_t *ops;
    uint32_t nops, size;
    const dds_key_descriptor_t *keys;
    uint32_t nkeys;
    dds_return_t ret;
  } tests[] = {
#define O(ops_, size_) ops_, NESTED_NOPS (ops_), (uint32_t) sizeof (size_)
    { "array of arrays", O(arr_discard, nested_aoa_s), NULL, 0, DDS_RETCODE_OK },
    { "array of arrays, subtype use_default", O(arr_subtype_def, nested_aoa_s), NULL, 0, DDS_RETCODE_BAD_PARAMETER },
    { "array of arrays, subtype trim", O(arr_subtype_trim, nested_aoa_s), NULL, 0, DDS_RETCODE_BAD_PARAMETER },
    { "array of arrays, subtype reject", O(arr_subtype_reject, nested_aoa_s), NULL, 0, DDS_RETCODE_BAD_PARAMETER },
    { "array of arrays, mode per level", O(arr_levels, nested_aoa_s), NULL, 0, DDS_RETCODE_OK },
    { "sequence of arrays", O(seq_discard, dds_sequence_t), NULL, 0, DDS_RETCODE_OK },
    { "sequence of arrays, use_default", O(seq_use_default, dds_sequence_t), NULL, 0, DDS_RETCODE_OK },
    { "sequence of arrays, subtype use_default", O(seq_subtype_def, dds_sequence_t), NULL, 0, DDS_RETCODE_BAD_PARAMETER },
    { "bounded sequence of arrays, trim", O(bsq_trim, dds_sequence_t), NULL, 0, DDS_RETCODE_OK },
    { "bounded sequence of arrays, subtype trim", O(bsq_subtype_trim, dds_sequence_t), NULL, 0, DDS_RETCODE_BAD_PARAMETER },
    { "key array of arrays", O(key_inner_key, nested_key_o), nested_key_keys, 1, DDS_RETCODE_OK },
    { "key array of arrays, inner array not key", O(key_inner_nokey, nested_key_o), nested_key_keys, 1, DDS_RETCODE_BAD_PARAMETER },
    { "key array of sequences", O(key_seq_inner_key, nested_key_q), key_seq_keys, 1, DDS_RETCODE_OK },
    { "key array of sequences, sequence not key", O(key_seq_inner_nokey, nested_key_q), key_seq_keys, 1, DDS_RETCODE_OK }
#undef O
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("%s\n", tests[i].what);
    struct dds_cdrstream_desc desc;
    const dds_return_t ret = dds_cdrstream_desc_init_with_nops (&desc, &dds_cdrstream_default_allocator, tests[i].size, 8, 0, tests[i].ops, tests[i].nops, tests[i].keys, tests[i].nkeys);
    CU_ASSERT_EQ (ret, tests[i].ret);
    if (ret == DDS_RETCODE_OK)
      dds_cdrstream_desc_fini (&desc, &dds_cdrstream_default_allocator);
  }
}

#undef NESTED_KEY_SEQ_OPS
#undef NESTED_KEY_OPS
#undef NESTED_BSQ_OPS
#undef NESTED_SEQ_OPS
#undef NESTED_TC_OPT_OPS
#undef NESTED_TC_OPS
/* idlc generates the ops written by hand above for the same types in IDL,
   with the same key descriptors, so its output has the bytes they check */
CU_Test (ddsc_cdrstream, nested_array_idlc_ops)
{
  static const struct {
    const dds_topic_descriptor_t *desc;
    const uint32_t *ops;
    uint32_t nops;
    const dds_key_descriptor_t *keys;
  } tests[] = {
#define T(n, k) { &CdrStreamNestedArrays_##n##_desc, nested_##n##_ops, NESTED_NOPS (nested_##n##_ops), k }
    T (aoa_i, NULL), T (aoa_s, NULL), T (aoa_str, NULL), T (align, NULL),
    T (opt, NULL), T (mut, NULL), T (key_o, nested_key_keys), T (key_i, nested_key_keys),
    T (skip, nested_skip_keys)
#undef T
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("%s\n", tests[i].desc->m_typename);
    CU_ASSERT_EQ_FATAL (tests[i].desc->m_nops, tests[i].nops);
    CU_ASSERT_MEMEQ (tests[i].desc->m_ops, tests[i].nops * sizeof (uint32_t), tests[i].ops, tests[i].nops * sizeof (uint32_t));
    CU_ASSERT_EQ_FATAL (tests[i].desc->m_nkeys, tests[i].keys ? 1u : 0u);
    if (tests[i].keys)
    {
      CU_ASSERT_STREQ (tests[i].desc->m_keys[0].m_name, tests[i].keys[0].m_name);
      CU_ASSERT_EQ (tests[i].desc->m_keys[0].m_offset, tests[i].keys[0].m_offset);
      CU_ASSERT_EQ (tests[i].desc->m_keys[0].m_idx, tests[i].keys[0].m_idx);
    }
  }
}

/* With -f legacy-flat-typedef-arrays, idlc flattens an array of typedef'd
   arrays into one array of the innermost elements, as Cyclone DDS 11.1 and
   earlier do: the ops of the types of TypeBuilderLegacyArrays.idl are those
   written by hand above for the flattened form, and those of the
   multi-dimensional array with the same layout. The XCDR1 bytes are those of
   the nested form, the XCDR2 bytes those of Cyclone DDS 11.1, which leave
   out the DHEADERs of the levels. */
static const uint8_t legacy_aoa_i_xcdr2[] = { NESTED_I32(1), NESTED_I32(2), NESTED_I32(3), NESTED_I32(4), NESTED_I32(5), NESTED_I32(6) };
static const uint8_t legacy_aoa_s_xcdr2[] = {
  NESTED_I32(0x32),
  NESTED_I32(2), 'a',0, 0,0, NESTED_I32(3), 'b','b',0, 0,
  NESTED_I32(4), 'c','c','c',0, NESTED_I32(5), 'd','d','d','d',0, 0,0,0,
  NESTED_I32(2), 'e',0, 0,0, NESTED_I32(2), 'f',0
};
static const uint8_t legacy_aoa_str_xcdr2[] = {
  NESTED_I32(0x32),
  NESTED_I32(2), 'a',0, 0,0, NESTED_I32(3), 'b','b',0, 0,
  NESTED_I32(4), 'c','c','c',0, NESTED_I32(5), 'd','d','d','d',0, 0,0,0,
  NESTED_I32(1), 0, 0,0,0, NESTED_I32(2), 'f',0
};
static const uint8_t legacy_align_xcdr2[] = { 'c',0,0,0, NESTED_I64(1), NESTED_I64(2), NESTED_I64(3), NESTED_I64(4) };
static const uint8_t legacy_opt_xcdr2[] = {
  NESTED_I32(1), NESTED_I32(2), NESTED_I32(3), NESTED_I32(4), NESTED_I32(5), NESTED_I32(6),
  1,0,0,0, NESTED_I32(99)
};
/* length code 4 rather than 5: the length of the member is not a DHEADER */
static const uint8_t legacy_mut_xcdr2[] = {
  NESTED_I32(0x28),
  0,0,0,0x20, NESTED_I32(7),
  1,0,0,0x40, NESTED_I32(0x18), NESTED_I32(1), NESTED_I32(2), NESTED_I32(3), NESTED_I32(4), NESTED_I32(5), NESTED_I32(6)
};
static const uint8_t legacy_key_o_key_xcdr2[] = { 1, 2, 3, 4 };

CU_Test (ddsc_cdrstream, legacy_flat_typedef_arrays)
{
  static const TypeBuilderLegacyArrays_aoa_i aoa_i = { { { 1, 2 }, { 3, 4 }, { 5, 6 } } };
  static const TypeBuilderLegacyArrays_aoa_s aoa_s = { { { "a", "bb" }, { "ccc", "dddd" }, { "e", "f" } } };
  static const TypeBuilderLegacyArrays_aoa_str aoa_str = { { { "a", "bb" }, { "ccc", "dddd" }, { "", "f" } } };
  static const TypeBuilderLegacyArrays_align align = { 'c', { { 1, 2 }, { 3, 4 } } };
  static int32_t z = 99;
  static const TypeBuilderLegacyArrays_opt opt = { { { 1, 2 }, { 3, 4 }, { 5, 6 } }, &z };
  static const TypeBuilderLegacyArrays_mut mut = { 7, { { 1, 2 }, { 3, 4 }, { 5, 6 } } };
  static const TypeBuilderLegacyArrays_key_o key_o = { 7, { { 1, 2 }, { 3, 4 } } };
  static const struct {
    const dds_topic_descriptor_t *desc;
    const uint32_t *flat_ops;
    uint32_t flat_nops;
    const void *sample;
    struct nested_arr_bytes xcdr1, xcdr2;
  } tests[] = {
#define T(n) &TypeBuilderLegacyArrays_##n##_desc, nested_##n##_flat_ops, NESTED_NOPS (nested_##n##_flat_ops), &n
    { T (aoa_i), NESTED_BYTES (nested_aoa_i_xcdr1), NESTED_BYTES (legacy_aoa_i_xcdr2) },
    { T (aoa_s), NESTED_BYTES (nested_aoa_s_xcdr1), NESTED_BYTES (legacy_aoa_s_xcdr2) },
    { T (aoa_str), NESTED_BYTES (nested_aoa_str_xcdr1), NESTED_BYTES (legacy_aoa_str_xcdr2) },
    { T (align), NESTED_BYTES (nested_align_xcdr1), NESTED_BYTES (legacy_align_xcdr2) },
    { T (opt), NESTED_BYTES (nested_opt_xcdr1), NESTED_BYTES (legacy_opt_xcdr2) },
    { T (mut), NESTED_BYTES (nested_mut_xcdr1), NESTED_BYTES (legacy_mut_xcdr2) }
#undef T
  };
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    const dds_topic_descriptor_t *td = tests[i].desc;
    tprintf ("%s\n", td->m_typename);
    CU_ASSERT_EQ_FATAL (td->m_nops, tests[i].flat_nops);
    CU_ASSERT_MEMEQ (td->m_ops, td->m_nops * sizeof (uint32_t), tests[i].flat_ops, tests[i].flat_nops * sizeof (uint32_t));
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, td), DDS_RETCODE_OK);
    for (int v = 1; v <= 2; v++)
    {
      const enum dds_cdr_enc_version xcdr_version = (v == 1) ? XCDR1 : XCDR2;
      const struct nested_arr_bytes *exp = (v == 1) ? &tests[i].xcdr1 : &tests[i].xcdr2;
      dds_ostreamLE_t osle;
      dds_ostreamLE_init (&osle, a, 0, xcdr_version);
      CU_ASSERT_FATAL (dds_stream_write_sampleLE (&osle, a, tests[i].sample, &desc));
      CU_ASSERT_MEMEQ (osle.x.m_buffer, osle.x.m_index, exp->le, exp->size);
      dds_ostreamLE_fini (&osle, a);

      /* the bytes are valid for these ops, and reading them gives the sample */
      dds_ostream_t os;
      nested_arr_write (&os, &desc, tests[i].sample, xcdr_version);
      uint32_t act_size;
      CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, os.m_index, false, xcdr_version, &desc, false, &act_size), DDS_STREAM_NORMALIZE_SUCCESS);
      CU_ASSERT_EQ (act_size, os.m_index);
      void *sample = ddsrt_calloc (1, td->m_size);
      dds_istream_t is;
      dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, xcdr_version);
      dds_stream_read_sample (&is, sample, a, &desc);
      dds_ostream_t os2;
      nested_arr_write (&os2, &desc, sample, xcdr_version);
      CU_ASSERT_MEMEQ (os2.m_buffer, os2.m_index, os.m_buffer, os.m_index);
      dds_ostream_fini (&os2, a);
      dds_stream_free_sample (sample, a, desc.ops.ops);
      ddsrt_free (sample);
      dds_ostream_fini (&os, a);
    }
    dds_cdrstream_desc_fini (&desc, a);
  }

  /* the multi-dimensional arrays with the same layout */
  CU_ASSERT_EQ_FATAL (TypeBuilderLegacyArrays_md_i_desc.m_nops, TypeBuilderLegacyArrays_aoa_i_desc.m_nops);
  CU_ASSERT_MEMEQ (TypeBuilderLegacyArrays_md_i_desc.m_ops, TypeBuilderLegacyArrays_md_i_desc.m_nops * sizeof (uint32_t),
                   TypeBuilderLegacyArrays_aoa_i_desc.m_ops, TypeBuilderLegacyArrays_aoa_i_desc.m_nops * sizeof (uint32_t));
  CU_ASSERT_EQ_FATAL (TypeBuilderLegacyArrays_md_s_desc.m_nops, TypeBuilderLegacyArrays_aoa_s_desc.m_nops);
  CU_ASSERT_MEMEQ (TypeBuilderLegacyArrays_md_s_desc.m_ops, TypeBuilderLegacyArrays_md_s_desc.m_nops * sizeof (uint32_t),
                   TypeBuilderLegacyArrays_aoa_s_desc.m_ops, TypeBuilderLegacyArrays_aoa_s_desc.m_nops * sizeof (uint32_t));

  /* A key that is an array of typedef'd arrays is one array of primitives,
     as in Cyclone DDS 11.1: it fits in the key hash without a DHEADER, and
     the KOF refers to the array */
  static const uint32_t key_i_ops[] = {
    DDS_OP_ADR | DDS_OP_TYPE_4BY | DDS_OP_FLAG_SGN, offsetof (TypeBuilderLegacyArrays_key_i, v),
    DDS_OP_ADR | DDS_OP_FLAG_KEY | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_4BY | DDS_OP_FLAG_SGN, offsetof (TypeBuilderLegacyArrays_key_i, k), 4u,
    DDS_OP_RTS,
    DDS_OP_KOF | 1, 2u
  };
  CU_ASSERT_EQ_FATAL (TypeBuilderLegacyArrays_key_i_desc.m_nops, NESTED_NOPS (key_i_ops));
  CU_ASSERT_MEMEQ (TypeBuilderLegacyArrays_key_i_desc.m_ops, sizeof (key_i_ops), key_i_ops, sizeof (key_i_ops));
  CU_ASSERT_EQ (TypeBuilderLegacyArrays_key_i_desc.m_keys[0].m_offset, 6);
  const dds_topic_descriptor_t *key_tds[] = { &TypeBuilderLegacyArrays_key_o_desc, &TypeBuilderLegacyArrays_key_i_desc };
  for (size_t i = 0; i < sizeof (key_tds) / sizeof (key_tds[0]); i++)
  {
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, key_tds[i]), DDS_RETCODE_OK);
    const uint32_t flags = DDS_TOPIC_FIXED_KEY | DDS_TOPIC_FIXED_KEY_XCDR2 | DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH;
    tprintf ("%s: flags %"PRIx32"\n", key_tds[i]->m_typename, desc.flagset);
    CU_ASSERT_EQ (desc.flagset & flags, flags);
    CU_ASSERT_EQ (desc.flagset & DDS_TOPIC_KEY_ARRAY_NONPRIM, 0);
    dds_cdrstream_desc_fini (&desc, a);
  }
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &TypeBuilderLegacyArrays_key_o_desc), DDS_RETCODE_OK);
  dds_ostream_t os;
  nested_arr_write (&os, &desc, &key_o, XCDR2);
  dds_istream_t is;
  dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, XCDR2);
  dds_ostream_t osk;
  dds_ostream_init (&osk, a, 0, XCDR2);
  CU_ASSERT_FATAL (dds_stream_extract_key_from_data (&is, &osk, a, &desc));
  CU_ASSERT_MEMEQ (osk.m_buffer, osk.m_index, legacy_key_o_key_xcdr2, sizeof (legacy_key_o_key_xcdr2));
  dds_ostream_fini (&osk, a);
  dds_ostream_fini (&os, a);
  dds_cdrstream_desc_fini (&desc, a);
}

#undef NESTED_BYTES_BE
#undef NESTED_BYTES
#undef NESTED_I64
#undef NESTED_I32BE
#undef NESTED_I32
#undef NESTED_NOPS

/* A sequence of a typedef'd array of anonymous sequences: the element size of
   the inner array in the generated descriptor is that of the struct idlc
   generates for the anonymous sequence in the typedef. It used to name a
   sequence type that was not generated, so the C code did not compile. */
CU_Test (ddsc_cdrstream, sequence_of_typedef_array_of_sequences)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  int32_t v0[] = { 1 }, v1[] = { 2, 3 }, v3[] = { 4, 5, 6 };
  CdrStreamNestedArrays_q2 elems[2] = {
    { { ._maximum = 1, ._length = 1, ._buffer = v0 }, { ._maximum = 2, ._length = 2, ._buffer = v1 } },
    { { ._maximum = 0, ._length = 0, ._buffer = NULL }, { ._maximum = 3, ._length = 3, ._buffer = v3 } }
  };
  const CdrStreamNestedArrays_sq sample = { .y = { ._maximum = 2, ._length = 2, ._buffer = elems } };
  /* The ARR op of the inner array, with its element size */
  CU_ASSERT_EQ (CdrStreamNestedArrays_sq_desc.m_ops[4], DDS_OP_ADR | DDS_OP_TYPE_ARR | DDS_OP_SUBTYPE_SEQ);
  CU_ASSERT_EQ (CdrStreamNestedArrays_sq_desc.m_ops[6], 2);
  CU_ASSERT_EQ (CdrStreamNestedArrays_sq_desc.m_ops[8], sizeof (dds_sequence_t));

  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamNestedArrays_sq_desc), DDS_RETCODE_OK);
  for (int v = 1; v <= 2; v++)
  {
    const enum dds_cdr_enc_version xcdr_version = (v == 1) ? XCDR1 : XCDR2;
    dds_ostream_t os;
    dds_ostream_init (&os, a, 0, xcdr_version);
    CU_ASSERT_FATAL (dds_stream_write_sample (&os, a, &sample, &desc));
    uint32_t act_size;
    CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, os.m_index, false, xcdr_version, &desc, false, &act_size), DDS_STREAM_NORMALIZE_SUCCESS);
    CU_ASSERT_EQ (act_size, os.m_index);

    CdrStreamNestedArrays_sq r;
    memset (&r, 0, sizeof (r));
    dds_istream_t is;
    dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, xcdr_version);
    dds_stream_read_sample (&is, &r, a, &desc);
    CU_ASSERT_EQ (is.m_index, os.m_index);
    CU_ASSERT_EQ_FATAL (r.y._length, sample.y._length);
    for (uint32_t i = 0; i < r.y._length; i++)
    {
      for (uint32_t j = 0; j < 2; j++)
      {
        CU_ASSERT_EQ_FATAL (r.y._buffer[i][j]._length, sample.y._buffer[i][j]._length);
        if (sample.y._buffer[i][j]._length > 0)
          CU_ASSERT_MEMEQ (r.y._buffer[i][j]._buffer, r.y._buffer[i][j]._length * sizeof (int32_t),
                           sample.y._buffer[i][j]._buffer, sample.y._buffer[i][j]._length * sizeof (int32_t));
      }
    }
    dds_stream_free_sample (&r, a, desc.ops.ops);
    dds_ostream_fini (&os, a);
  }
  dds_cdrstream_desc_fini (&desc, a);
}

/* Writes SAMPLE of the type of DESC in XCDR version VERSION, validates the
   result, reads it into OUT and checks that writing that gives the same
   bytes; also for the key if the type has one */
static void xcdr1_delimit_roundtrip (const struct dds_cdrstream_desc *desc, enum dds_cdr_enc_version version, const void *sample, void *out)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  dds_ostream_t os, os1;
  dds_ostream_init (&os, a, 0, version);
  CU_ASSERT_FATAL (dds_stream_write_sample (&os, a, sample, desc));
  CU_ASSERT_EQ (dds_stream_getsize_sample (sample, desc, version), os.m_index);
  uint32_t actual;
  CU_ASSERT_EQ_FATAL (dds_stream_normalize (os.m_buffer, os.m_index, false, version, desc, false, &actual), DDS_STREAM_NORMALIZE_SUCCESS);
  CU_ASSERT_EQ (actual, os.m_index);
  dds_istream_t is;
  dds_istream_init_well_formed (&is, os.m_index, os.m_buffer, version);
  dds_stream_read_sample (&is, out, a, desc);
  CU_ASSERT_EQ (is.m_index, os.m_index);
  dds_ostream_init (&os1, a, 0, version);
  CU_ASSERT_FATAL (dds_stream_write_sample (&os1, a, out, desc));
  CU_ASSERT_MEMEQ (os1.m_buffer, os1.m_index, os.m_buffer, os.m_index);
  dds_ostream_fini (&os1, a);
  dds_ostream_fini (&os, a);
  if (desc->keys.nkeys > 0)
  {
    dds_ostream_init (&os, a, 0, version);
    CU_ASSERT_FATAL (dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, sample, desc));
    CU_ASSERT_EQ (dds_stream_getsize_key (sample, desc, version), os.m_index);
    CU_ASSERT_EQ (dds_stream_normalize (os.m_buffer, os.m_index, false, version, desc, true, &actual), DDS_STREAM_NORMALIZE_SUCCESS);
    dds_ostream_fini (&os, a);
  }
}

/* Writes SAMPLE of the type of DESC, which the serializer cannot encode in
   XCDR1, and checks that writing it and its key in XCDR1, and computing
   their sizes, fail, and that validating XCDR1 data for it fails, using the
   XCDR1 that a writer that does not check gives. If FINAL_KEY, the key is
   only the int32 k of a final struct, and validating a key of it in XCDR1
   fails as well. */
static void xcdr1_delimit_refused (const struct dds_cdrstream_desc *desc, const void *sample, bool final_key)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  dds_ostream_t os;
  dds_ostream_init (&os, a, 0, XCDR1);
  CU_ASSERT (!dds_stream_write_sample (&os, a, sample, desc));
  dds_ostream_fini (&os, a);
  CU_ASSERT_EQ (dds_stream_getsize_sample (sample, desc, XCDR1), SIZE_MAX);
  dds_ostream_init (&os, a, 0, XCDR1);
  CU_ASSERT_FATAL (dds_stream_write_with_byte_order (&os, a, &desc->member_ids, sample, desc->ops.ops, DDSRT_BOSEL_NATIVE) != NULL);
  uint32_t actual;
  CU_ASSERT_EQ (dds_stream_normalize (os.m_buffer, os.m_index, false, XCDR1, desc, false, &actual), DDS_STREAM_NORMALIZE_ERROR);
  dds_ostream_fini (&os, a);
  if (desc->keys.nkeys > 0)
  {
    dds_ostream_init (&os, a, 0, XCDR1);
    CU_ASSERT (!dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, a, sample, desc));
    dds_ostream_fini (&os, a);
    CU_ASSERT_EQ (dds_stream_getsize_key (sample, desc, XCDR1), SIZE_MAX);
    /* the key hash is the same in either representation */
    dds_ostreamBE_t osbe;
    dds_ostreamBE_init (&osbe, a, 0, XCDR1);
    CU_ASSERT (dds_stream_write_keyBE (&osbe, DDS_CDR_KEY_SERIALIZATION_KEYHASH, a, sample, desc));
    dds_ostreamBE_fini (&osbe, a);
  }
  if (final_key)
  {
    int32_t key = *(const int32_t *) sample;
    CU_ASSERT_EQ (dds_stream_normalize (&key, sizeof (key), false, XCDR1, desc, true, &actual), DDS_STREAM_NORMALIZE_ERROR);
  }
}

/* A descriptor without metadata, as idlc -f cdrstream-desc generates, has
   no record of whether the type can be in XCDR1, and then its instructions
   decide */
static void xcdr1_delimit_refused_without_metadata (const struct dds_cdrstream_desc *desc, const void *sample)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  struct dds_cdrstream_desc bare = *desc;
  bare.member_ids = (struct dds_cdrstream_desc_mid_table) { .op0 = NULL };
  dds_ostream_t os;
  dds_ostream_init (&os, a, 0, XCDR1);
  CU_ASSERT (!dds_stream_write_sample (&os, a, sample, &bare));
  dds_ostream_fini (&os, a);
  CU_ASSERT_EQ (dds_stream_getsize_sample (sample, &bare, XCDR1), SIZE_MAX);
  dds_ostream_init (&os, a, 0, XCDR1);
  CU_ASSERT_FATAL (dds_stream_write_with_byte_order (&os, a, &desc->member_ids, sample, desc->ops.ops, DDSRT_BOSEL_NATIVE) != NULL);
  uint32_t actual;
  CU_ASSERT_EQ (dds_stream_normalize (os.m_buffer, os.m_index, false, XCDR1, &bare, false, &actual), DDS_STREAM_NORMALIZE_ERROR);
  dds_ostream_fini (&os, a);
}

/* XCDR1 has no header that delimits an appendable struct or union, and so
   the serializer cannot encode a type in XCDR1 if nothing else delimits
   each appendable value in it (see dds_stream_supported_data_representations).
   Validating XCDR1 data for such a type took an appendable value as running
   to the next bound, which can be the end of the data, so that the members
   after it got their default values. That data cannot come from a writer
   that follows the type, and now validating refuses it, as writing a sample
   or a key and computing its size in XCDR1 do. Types in which something
   delimits every appendable value are unaffected, in XCDR1 and in XCDR2. */
#define D(n) (&CdrStreamXcdr1Delimit_ ## n ## _desc)
CU_Test (ddsc_cdrstream, xcdr1_undelimited_appendable)
{
  const struct dds_cdrstream_allocator *a = &dds_cdrstream_default_allocator;
  static const struct {
    const dds_topic_descriptor_t *td;
    bool xcdr1; /* whether the serializer can encode it in XCDR1 */
    bool final_key; /* see xcdr1_delimit_refused */
  } tests[] = {
    { D(Member), false, true },
    { D(Tail), false, true },
    { D(Seq), false, true },
    { D(Arr), false, true },
    { D(InCase), false, true },
    { D(InUnion), false, true },
    { D(InAppendable), false, false },
    { D(MutableSeq), false, false },
    { D(OptionalSeq), false, true },
    { D(Top), true, false },
    { D(InMutable), true, false },
    { D(Optional), true, false },
    { D(Derived), true, false },
    { D(MutableUnion), true, false }
  };
  for (size_t i = 0; i < sizeof (tests) / sizeof (tests[0]); i++)
  {
    tprintf ("%s\n", tests[i].td->m_typename);
    const uint32_t supported = dds_stream_supported_data_representations (tests[i].td->m_ops);
    CU_ASSERT_EQ ((supported & DDS_DATA_REPRESENTATION_FLAG_XCDR1) != 0, tests[i].xcdr1);
    CU_ASSERT_NEQ (supported & DDS_DATA_REPRESENTATION_FLAG_XCDR2, 0);
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, tests[i].td), DDS_RETCODE_OK);
    CU_ASSERT_EQ ((bool) desc.member_ids.xcdr1_unsupported, !tests[i].xcdr1);
    /* the default value suffices for all these types */
    void *sample = ddsrt_calloc (1, desc.size);
    void *out = ddsrt_calloc (1, desc.size);
    xcdr1_delimit_roundtrip (&desc, XCDR2, sample, out);
    dds_stream_free_sample (out, a, desc.ops.ops);
    memset (out, 0, desc.size);
    if (tests[i].xcdr1)
    {
      xcdr1_delimit_roundtrip (&desc, XCDR1, sample, out);
      dds_stream_free_sample (out, a, desc.ops.ops);
    }
    else
    {
      xcdr1_delimit_refused (&desc, sample, tests[i].final_key);
      xcdr1_delimit_refused_without_metadata (&desc, sample);
    }
    ddsrt_free (out);
    ddsrt_free (sample);
    dds_cdrstream_desc_fini (&desc, a);
  }

  /* A member after an appendable member, which XCDR1 does not delimit in
     Member, got its default value; XCDR1 delimits it in InMutable, Optional
     and Derived */
  {
    const CdrStreamXcdr1Delimit_Member s = { .k = 1, .a = { .a1 = 2, .a2 = 3 }, .after = 4 };
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, D(Member)), DDS_RETCODE_OK);
    CdrStreamXcdr1Delimit_Member r;
    memset (&r, 0, sizeof (r));
    xcdr1_delimit_roundtrip (&desc, XCDR2, &s, &r);
    CU_ASSERT_EQ (r.after, 4);
    xcdr1_delimit_refused (&desc, &s, true);
    dds_cdrstream_desc_fini (&desc, a);
  }
  {
    const CdrStreamXcdr1Delimit_InMutable s = { .k = 1, .a = { .a1 = 2, .a2 = 3 }, .after = 4 };
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, D(InMutable)), DDS_RETCODE_OK);
    for (enum dds_cdr_enc_version v = XCDR1; v <= XCDR2; v++)
    {
      CdrStreamXcdr1Delimit_InMutable r;
      memset (&r, 0, sizeof (r));
      xcdr1_delimit_roundtrip (&desc, v, &s, &r);
      CU_ASSERT_EQ (r.a.a2, 3);
      CU_ASSERT_EQ (r.after, 4);
    }
    dds_cdrstream_desc_fini (&desc, a);
  }
  {
    CdrStreamXcdr1Delimit_A av = { .a1 = 2, .a2 = 3 };
    const CdrStreamXcdr1Delimit_Optional s = { .k = 1, .a = &av, .after = 4 };
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, D(Optional)), DDS_RETCODE_OK);
    for (enum dds_cdr_enc_version v = XCDR1; v <= XCDR2; v++)
    {
      CdrStreamXcdr1Delimit_Optional r;
      memset (&r, 0, sizeof (r));
      xcdr1_delimit_roundtrip (&desc, v, &s, &r);
      CU_ASSERT_FATAL (r.a != NULL);
      CU_ASSERT_EQ (r.a->a2, 3);
      CU_ASSERT_EQ (r.after, 4);
      dds_stream_free_sample (&r, a, desc.ops.ops);
    }
    dds_cdrstream_desc_fini (&desc, a);
  }
  {
    const CdrStreamXcdr1Delimit_Derived s = { .parent = { .a1 = 2, .a2 = 3 }, .after = 4 };
    struct dds_cdrstream_desc desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, D(Derived)), DDS_RETCODE_OK);
    for (enum dds_cdr_enc_version v = XCDR1; v <= XCDR2; v++)
    {
      CdrStreamXcdr1Delimit_Derived r;
      memset (&r, 0, sizeof (r));
      xcdr1_delimit_roundtrip (&desc, v, &s, &r);
      CU_ASSERT_EQ (r.parent.a2, 3);
      CU_ASSERT_EQ (r.after, 4);
    }
    dds_cdrstream_desc_fini (&desc, a);
  }
}
#undef D
