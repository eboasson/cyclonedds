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
#include <wchar.h>

#include "dds/dds.h"
#include "dds/ddsc/dds_opcodes.h"
#include "dds/ddsc/dds_public_dynamic_type.h"
#include "dds/cdr/dds_cdrstream.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/environ.h"
#include "dds__cdrstream.h"
#include "test_common.h"
#include "CdrStreamStorage.h"

/* Writing a sample refuses one of which reading allocates more storage than
   the storage budget of a sample of its size. Writing does not check all
   that reading does, but it counts the storage as reading does, and these
   tests check that the serializer, computing the serialized size and
   normalizing the serialized data agree on the storage budget for many
   samples of types that reading has no other objections to, and that
   dds_write and the other operations that write a sample or a key refuse
   what readers would drop for the storage it takes and deliver what they
   would not. */

static const struct dds_cdrstream_allocator *alloc = &dds_cdrstream_default_allocator;

/* What reading counts for an allocation besides its size */
#define ALLOCATION_COST 16u

static uint64_t budget (uint32_t size)
{
  return DDS_STREAM_SAMPLE_STORAGE_BASE + (uint64_t) DDS_STREAM_SAMPLE_STORAGE_FACTOR * size;
}

/* A sample generator that follows the serializer instructions, so that it
   handles any type, also those that have no C mapping */
struct gen {
  uint64_t state;
  uint32_t scale;  /* the most elements of a sequence that is not nested in a sequence */
  uint32_t seqdepth;
};

static uint32_t gen_rand (struct gen *g)
{
  /* splitmix64 */
  uint64_t z = (g->state += 0x9e3779b97f4a7c15u);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9u;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebu;
  return (uint32_t) ((z ^ (z >> 31)) >> 32);
}

/* The length of a sequence: small if it is nested in another sequence, to
   keep the size of the sample in check, and otherwise usually a fraction
   between a half and all of the scale, which is how the size of the sample
   grows. The latter is the same fraction for every scale. */
static uint32_t gen_seq_length (struct gen *g, uint32_t bound)
{
  uint32_t n;
  if (g->seqdepth > 0)
    n = gen_rand (g) % 4;
  else
  {
    const uint32_t r1 = gen_rand (g), r2 = gen_rand (g);
    if (r1 % 4 == 0)
      n = r2 % 4;
    else
      n = g->scale / 2 + (uint32_t) (((uint64_t) r2 * (g->scale - g->scale / 2 + 1)) >> 32);
  }
  if (n > g->scale)
    n = g->scale;
  return (bound > 0 && n > bound) ? bound : n;
}

static void gen_string (struct gen *g, char *dst, uint32_t maxlen)
{
  uint32_t len = gen_rand (g) % 9;
  if (len > maxlen)
    len = maxlen;
  for (uint32_t i = 0; i < len; i++)
    dst[i] = (char) ('a' + gen_rand (g) % 26);
  dst[len] = 0;
}

static char *gen_new_string (struct gen *g)
{
  char *s = ddsrt_malloc (9);
  gen_string (g, s, 8);
  return s;
}

/* A wide string of at most MAXUNITS UTF-16 code units, some of them
   characters outside the basic multilingual plane where wchar_t can hold
   them */
static void gen_wstring (struct gen *g, wchar_t *dst, uint32_t maxunits)
{
  uint32_t n = gen_rand (g) % 9, units = 0, i = 0;
  while (i < n)
  {
    const bool wide = sizeof (wchar_t) == 4 && gen_rand (g) % 4 == 0;
    if (units + (wide ? 2 : 1) > maxunits)
      break;
    dst[i++] = wide ? (wchar_t) (0x1f600 + gen_rand (g) % 64) : (wchar_t) ('a' + gen_rand (g) % 26);
    units += wide ? 2 : 1;
  }
  dst[i] = 0;
}

static wchar_t *gen_new_wstring (struct gen *g)
{
  wchar_t *s = ddsrt_malloc (9 * sizeof (*s));
  gen_wstring (g, s, 8);
  return s;
}

static wchar_t gen_wchar (struct gen *g)
{
  return (wchar_t) ('a' + gen_rand (g) % 26);
}

static void gen_bytes (struct gen *g, void *dst, size_t n)
{
  unsigned char *p = dst;
  for (size_t i = 0; i < n; i++)
    p[i] = (unsigned char) gen_rand (g);
}

static uint64_t gen_bitmask (struct gen *g, const uint32_t *bits_hl)
{
  const uint64_t bits = ((uint64_t) bits_hl[0] << 32) | bits_hl[1];
  return ((uint64_t) gen_rand (g) << 32 | gen_rand (g)) & bits;
}

static void store_bitmask (void *dst, uint32_t size, uint64_t v)
{
  switch (size)
  {
    case 1: *(uint8_t *) dst = (uint8_t) v; break;
    case 2: *(uint16_t *) dst = (uint16_t) v; break;
    case 4: *(uint32_t *) dst = (uint32_t) v; break;
    case 8: *(uint64_t *) dst = v; break;
    default: CU_FAIL_FATAL ("bitmask size");
  }
}

static uint32_t prim_size (enum dds_stream_typecode t)
{
  switch (t)
  {
    case DDS_SOP_VAL_BLN: case DDS_SOP_VAL_1BY: return 1;
    case DDS_SOP_VAL_2BY: return 2;
    case DDS_SOP_VAL_4BY: return 4;
    case DDS_SOP_VAL_8BY: return 8;
    case DDS_SOP_VAL_16BY: return 16;
    default: CU_FAIL_FATAL ("not a primitive"); return 0;
  }
}

static void gen_prim (struct gen *g, void *dst, enum dds_stream_typecode t)
{
  if (t == DDS_SOP_VAL_BLN)
    *(uint8_t *) dst = gen_rand (g) & 1;
  else
    gen_bytes (g, dst, prim_size (t));
}

static void gen_members (struct gen *g, char *data, const uint32_t *ops);

/* The size in memory of an element of the collection with instructions OPS,
   with ELEMS the instructions following the length or bound */
static uint32_t elem_size (const uint32_t *ops, const uint32_t *elems, bool seq)
{
  const uint32_t insn = ops[0];
  switch (DDS_OP_SUBTYPE (insn))
  {
    case DDS_SOP_VAL_BLN: case DDS_SOP_VAL_1BY: case DDS_SOP_VAL_2BY: case DDS_SOP_VAL_4BY: case DDS_SOP_VAL_8BY: case DDS_SOP_VAL_16BY:
      return prim_size (DDS_OP_SUBTYPE (insn));
    case DDS_SOP_VAL_ENU: return 4;
    case DDS_SOP_VAL_BMK: return DDS_OP_TYPE_SZ (insn);
    case DDS_SOP_VAL_STR: return sizeof (char *);
    case DDS_SOP_VAL_WSTR: return sizeof (wchar_t *);
    case DDS_SOP_VAL_WCHAR: return sizeof (wchar_t);
    case DDS_SOP_VAL_BST: return seq ? elems[0] : elems[1];
    case DDS_SOP_VAL_BWSTR: return (seq ? elems[0] : elems[1]) * (uint32_t) sizeof (wchar_t);
    default: return seq ? elems[0] : elems[1];
  }
}

/* Fills NUM elements at DST of the collection with instructions OPS, of
   which ELEMS are the instructions following the length or bound,
   returning the instructions after the collection */
static const uint32_t *gen_elements (struct gen *g, char *dst, const uint32_t *ops, const uint32_t *elems, uint32_t num, bool seq)
{
  const uint32_t insn = ops[0];
  const enum dds_stream_typecode subtype = DDS_OP_SUBTYPE (insn);
  const uint32_t esize = elem_size (ops, elems, seq);
  switch (subtype)
  {
    case DDS_SOP_VAL_BLN: case DDS_SOP_VAL_1BY: case DDS_SOP_VAL_2BY: case DDS_SOP_VAL_4BY: case DDS_SOP_VAL_8BY: case DDS_SOP_VAL_16BY:
      for (uint32_t i = 0; i < num; i++)
        gen_prim (g, dst + i * esize, subtype);
      return elems;
    case DDS_SOP_VAL_ENU:
      for (uint32_t i = 0; i < num; i++)
        ((uint32_t *) dst)[i] = gen_rand (g) % (elems[0] + 1);
      return elems + 1;
    case DDS_SOP_VAL_BMK:
      for (uint32_t i = 0; i < num; i++)
        store_bitmask (dst + i * esize, esize, gen_bitmask (g, elems));
      return elems + 2;
    case DDS_SOP_VAL_STR:
      for (uint32_t i = 0; i < num; i++)
        ((char **) dst)[i] = gen_new_string (g);
      return elems;
    case DDS_SOP_VAL_WSTR:
      for (uint32_t i = 0; i < num; i++)
        ((wchar_t **) dst)[i] = gen_new_wstring (g);
      return elems;
    case DDS_SOP_VAL_WCHAR:
      for (uint32_t i = 0; i < num; i++)
        ((wchar_t *) dst)[i] = gen_wchar (g);
      return elems;
    case DDS_SOP_VAL_BST:
      for (uint32_t i = 0; i < num; i++)
        gen_string (g, dst + i * esize, esize - 1);
      return elems + (seq ? 1 : 2);
    case DDS_SOP_VAL_BWSTR: {
      const uint32_t bound = esize / (uint32_t) sizeof (wchar_t);
      for (uint32_t i = 0; i < num; i++)
        gen_wstring (g, (wchar_t *) (dst + i * esize), bound - 1);
      return elems + (seq ? 1 : 2);
    }
    case DDS_SOP_VAL_SEQ: case DDS_SOP_VAL_BSQ: case DDS_SOP_VAL_ARR: case DDS_SOP_VAL_UNI: case DDS_SOP_VAL_STU: {
      /* sequence: element size, then jump/subroutine; array: jump/subroutine,
         then element size */
      const uint32_t jmpjsr = seq ? elems[1] : elems[0];
      const uint32_t *jsr_ops = ops + DDS_OP_ADR_JSR (jmpjsr);
      for (uint32_t i = 0; i < num; i++)
        gen_members (g, dst + i * esize, jsr_ops);
      const uint32_t jmp = DDS_OP_ADR_JMP (jmpjsr);
      return jmp ? ops + jmp : elems + 2;
    }
    case DDS_SOP_VAL_EXT:
      break;
  }
  CU_FAIL_FATAL ("unsupported collection");
  return NULL;
}

static const uint32_t *gen_seq (struct gen *g, dds_sequence_t *seq, const uint32_t *ops)
{
  const bool bounded = DDS_OP_TYPE (ops[0]) == DDS_SOP_VAL_BSQ;
  const uint32_t *elems = ops + 2 + (bounded ? 1 : 0);
  const uint32_t num = gen_seq_length (g, bounded ? ops[2] : 0);
  const uint32_t esize = elem_size (ops, elems, true);
  seq->_length = seq->_maximum = num;
  seq->_release = true;
  seq->_buffer = (num == 0) ? NULL : ddsrt_calloc (num, esize > 0 ? esize : 1);
  /* What follows a sequence that is not nested in another does not depend
     on its length, so that the samples for a larger scale only have longer
     sequences, with the same elements and more */
  const uint64_t state = g->state;
  if (g->seqdepth == 0)
    g->state ^= 0x5851f42d4c957f2du;
  g->seqdepth++;
  const uint32_t *next = gen_elements (g, (char *) seq->_buffer, ops, elems, num, true);
  g->seqdepth--;
  if (g->seqdepth == 0)
  {
    g->state = state;
    (void) gen_rand (g);
  }
  return next;
}

/* Allocates an external value of SIZE bytes at ADDR, returning it */
static char *gen_external (char *addr, uint32_t size)
{
  char *p = ddsrt_calloc (1, size > 0 ? size : 1);
  *(char **) addr = p;
  return p;
}

static void gen_case_value (struct gen *g, char *baseaddr, const uint32_t *jeq_op)
{
  const enum dds_stream_typecode valtype = DDS_JEQ_TYPE (jeq_op[0]);
  char *valaddr = baseaddr + jeq_op[2];
  const uint32_t *jsr_ops = jeq_op + DDS_OP_ADR_JSR (jeq_op[0]);
  /* external strings are pointers in the union as all strings are */
  if ((jeq_op[0] & DDS_OP_FLAG_EXT) && valtype != DDS_SOP_VAL_STR && valtype != DDS_SOP_VAL_WSTR)
  {
    uint32_t size;
    switch (valtype)
    {
      case DDS_SOP_VAL_SEQ: case DDS_SOP_VAL_BSQ: case DDS_SOP_VAL_STU: case DDS_SOP_VAL_UNI: size = jeq_op[3]; break;
      case DDS_SOP_VAL_BLN: case DDS_SOP_VAL_1BY: case DDS_SOP_VAL_2BY: case DDS_SOP_VAL_4BY: case DDS_SOP_VAL_8BY: case DDS_SOP_VAL_16BY:
        size = prim_size (valtype); break;
      case DDS_SOP_VAL_ENU: size = 4; break;
      case DDS_SOP_VAL_WCHAR: size = sizeof (wchar_t); break;
      default: CU_FAIL_FATAL ("unsupported external case"); size = 0; break;
    }
    valaddr = gen_external (valaddr, size);
  }
  switch (valtype)
  {
    case DDS_SOP_VAL_BLN: case DDS_SOP_VAL_1BY: case DDS_SOP_VAL_2BY: case DDS_SOP_VAL_4BY: case DDS_SOP_VAL_8BY: case DDS_SOP_VAL_16BY:
      gen_prim (g, valaddr, valtype);
      break;
    case DDS_SOP_VAL_ENU:
      *(uint32_t *) valaddr = gen_rand (g) % (jeq_op[3] + 1);
      break;
    case DDS_SOP_VAL_STR:
      *(char **) valaddr = gen_new_string (g);
      break;
    case DDS_SOP_VAL_WSTR:
      *(wchar_t **) valaddr = gen_new_wstring (g);
      break;
    case DDS_SOP_VAL_WCHAR:
      *(wchar_t *) valaddr = gen_wchar (g);
      break;
    case DDS_SOP_VAL_STU: case DDS_SOP_VAL_UNI:
      gen_members (g, valaddr, jsr_ops);
      break;
    case DDS_SOP_VAL_SEQ: case DDS_SOP_VAL_BSQ: case DDS_SOP_VAL_ARR: case DDS_SOP_VAL_BST: case DDS_SOP_VAL_BWSTR: case DDS_SOP_VAL_BMK:
      /* the case refers to an ADR instruction at offset 0 that describes
         the value */
      gen_members (g, valaddr, jsr_ops);
      break;
    case DDS_SOP_VAL_EXT:
      CU_FAIL_FATAL ("unsupported case");
      break;
  }
}

static const uint32_t *gen_uni (struct gen *g, char *discaddr, char *baseaddr, const uint32_t *ops)
{
  const uint32_t insn = ops[0];
  const uint32_t numcases = ops[2];
  const uint32_t *jeq_op = ops + DDS_OP_ADR_JSR (ops[3]);
  const bool has_default = insn & DDS_OP_FLAG_DEF;
  const uint32_t *cases[64];
  CU_ASSERT_FATAL (numcases <= 64);
  for (uint32_t i = 0; i < numcases; i++)
  {
    cases[i] = jeq_op;
    jeq_op += (DDS_OP (jeq_op[0]) == DDS_OP_JEQ) ? 3 : 4;
  }
  /* usually a case with a label, sometimes another value, which selects
     the default case if there is one */
  const uint32_t *sel = NULL;
  uint32_t disc;
  const uint32_t nlabeled = numcases - (has_default ? 1 : 0);
  if (nlabeled == 0 || (DDS_OP_SUBTYPE (insn) != DDS_SOP_VAL_ENU && gen_rand (g) % 5 == 0))
  {
    disc = 100 + gen_rand (g) % 100;
    if (has_default)
      sel = cases[numcases - 1];
  }
  else
  {
    sel = cases[gen_rand (g) % nlabeled];
    disc = sel[1];
  }
  switch (DDS_OP_SUBTYPE (insn))
  {
    case DDS_SOP_VAL_BLN: case DDS_SOP_VAL_1BY: *(uint8_t *) discaddr = (uint8_t) disc; break;
    case DDS_SOP_VAL_2BY: *(uint16_t *) discaddr = (uint16_t) disc; break;
    case DDS_SOP_VAL_4BY: case DDS_SOP_VAL_ENU: *(uint32_t *) discaddr = disc; break;
    default: CU_FAIL_FATAL ("unsupported discriminator"); break;
  }
  if (sel)
    gen_case_value (g, baseaddr, sel);
  return ops + DDS_OP_ADR_JMP (ops[3]);
}

/* The size of the value of member OPS if it is external or optional */
static uint32_t adr_pointee_size (const uint32_t *ops)
{
  const uint32_t insn = ops[0];
  switch (DDS_OP_TYPE (insn))
  {
    case DDS_SOP_VAL_BLN: case DDS_SOP_VAL_1BY: case DDS_SOP_VAL_2BY: case DDS_SOP_VAL_4BY: case DDS_SOP_VAL_8BY: case DDS_SOP_VAL_16BY:
      return prim_size (DDS_OP_TYPE (insn));
    case DDS_SOP_VAL_ENU: return 4;
    case DDS_SOP_VAL_BMK: return DDS_OP_TYPE_SZ (insn);
    case DDS_SOP_VAL_WCHAR: return sizeof (wchar_t);
    case DDS_SOP_VAL_BST: return ops[2];
    case DDS_SOP_VAL_BWSTR: return ops[2] * (uint32_t) sizeof (wchar_t);
    case DDS_SOP_VAL_SEQ: case DDS_SOP_VAL_BSQ: return sizeof (dds_sequence_t);
    case DDS_SOP_VAL_ARR: return ops[2] * elem_size (ops, ops + 3, false);
    case DDS_SOP_VAL_EXT: return ops[3];
    default: CU_FAIL_FATAL ("unsupported external member"); return 0;
  }
}

/* The instructions following member OPS */
static const uint32_t *adr_skip (const uint32_t *ops)
{
  switch (DDS_OP_TYPE (ops[0]))
  {
    case DDS_SOP_VAL_BLN: case DDS_SOP_VAL_1BY: case DDS_SOP_VAL_2BY: case DDS_SOP_VAL_4BY: case DDS_SOP_VAL_8BY: case DDS_SOP_VAL_16BY:
    case DDS_SOP_VAL_STR: case DDS_SOP_VAL_WSTR: case DDS_SOP_VAL_WCHAR:
      return ops + 2;
    case DDS_SOP_VAL_BST: case DDS_SOP_VAL_BWSTR: case DDS_SOP_VAL_ENU:
      return ops + 3;
    case DDS_SOP_VAL_BMK:
      return ops + 4;
    case DDS_SOP_VAL_SEQ: case DDS_SOP_VAL_BSQ: case DDS_SOP_VAL_ARR: {
      /* generating no elements finds the end of the instructions */
      struct gen g0 = { .state = 0, .scale = 0, .seqdepth = 0 };
      const bool seq = DDS_OP_TYPE (ops[0]) != DDS_SOP_VAL_ARR;
      const uint32_t *elems = ops + (seq ? 2 + (DDS_OP_TYPE (ops[0]) == DDS_SOP_VAL_BSQ ? 1 : 0) : 3);
      return gen_elements (&g0, NULL, ops, elems, 0, seq);
    }
    case DDS_SOP_VAL_UNI:
      return ops + DDS_OP_ADR_JMP (ops[3]);
    case DDS_SOP_VAL_EXT:
      return ops + (DDS_OP_ADR_JMP (ops[2]) ? DDS_OP_ADR_JMP (ops[2]) : 3);
    default:
      CU_FAIL_FATAL ("unsupported member");
      return NULL;
  }
}

static const uint32_t *gen_adr (struct gen *g, char *data, const uint32_t *ops)
{
  const uint32_t insn = ops[0];
  const enum dds_stream_typecode type = DDS_OP_TYPE (insn);
  char *addr = data + ops[1];
  /* strings are pointers anyway, other optional and external members point
     to their values */
  if (insn & DDS_OP_FLAG_OPT)
  {
    if (gen_rand (g) % 2 == 0)
    {
      *(void **) addr = NULL;
      return adr_skip (ops);
    }
  }
  if ((insn & (DDS_OP_FLAG_OPT | DDS_OP_FLAG_EXT)) && type != DDS_SOP_VAL_STR && type != DDS_SOP_VAL_WSTR)
    addr = gen_external (addr, adr_pointee_size (ops));
  switch (type)
  {
    case DDS_SOP_VAL_BLN: case DDS_SOP_VAL_1BY: case DDS_SOP_VAL_2BY: case DDS_SOP_VAL_4BY: case DDS_SOP_VAL_8BY: case DDS_SOP_VAL_16BY:
      gen_prim (g, addr, type);
      return ops + 2;
    case DDS_SOP_VAL_ENU:
      *(uint32_t *) addr = gen_rand (g) % (ops[2] + 1);
      return ops + 3;
    case DDS_SOP_VAL_BMK:
      store_bitmask (addr, DDS_OP_TYPE_SZ (insn), gen_bitmask (g, ops + 2));
      return ops + 4;
    case DDS_SOP_VAL_STR:
      *(char **) addr = gen_new_string (g);
      return ops + 2;
    case DDS_SOP_VAL_WSTR:
      *(wchar_t **) addr = gen_new_wstring (g);
      return ops + 2;
    case DDS_SOP_VAL_WCHAR:
      *(wchar_t *) addr = gen_wchar (g);
      return ops + 2;
    case DDS_SOP_VAL_BST:
      gen_string (g, addr, ops[2] - 1);
      return ops + 3;
    case DDS_SOP_VAL_BWSTR:
      gen_wstring (g, (wchar_t *) addr, ops[2] - 1);
      return ops + 3;
    case DDS_SOP_VAL_SEQ: case DDS_SOP_VAL_BSQ:
      return gen_seq (g, (dds_sequence_t *) addr, ops);
    case DDS_SOP_VAL_ARR:
      return gen_elements (g, addr, ops, ops + 3, ops[2], false);
    case DDS_SOP_VAL_UNI:
      return gen_uni (g, addr, data, ops);
    case DDS_SOP_VAL_EXT:
      gen_members (g, addr, ops + DDS_OP_ADR_JSR (ops[2]));
      return adr_skip (ops);
    case DDS_SOP_VAL_STU:
      break;
  }
  CU_FAIL_FATAL ("unsupported member");
  return NULL;
}

static void gen_plc (struct gen *g, char *data, const uint32_t *ops)
{
  if (DDS_OP (ops[0]) == DDS_OP_ADR && DDS_OP_TYPE (ops[0]) == DDS_SOP_VAL_UNI)
  {
    (void) gen_adr (g, data, ops);
    return;
  }
  for (; ops[0] != DDS_OP_RTS; ops += 2)
  {
    CU_ASSERT_FATAL (DDS_OP (ops[0]) == DDS_OP_PLM);
    const uint32_t *plm_ops = ops + DDS_OP_ADR_PLM (ops[0]);
    if (DDS_PLM_FLAGS (ops[0]) & DDS_OP_FLAG_BASE)
      gen_plc (g, data, plm_ops + 1);
    else
      gen_members (g, data, plm_ops);
  }
}

static void gen_members (struct gen *g, char *data, const uint32_t *ops)
{
  while (ops[0] != DDS_OP_RTS)
  {
    switch (DDS_OP (ops[0]))
    {
      case DDS_OP_ADR:
        ops = gen_adr (g, data, ops);
        break;
      case DDS_OP_JSR:
        gen_members (g, data, ops + DDS_OP_JUMP (ops[0]));
        ops++;
        break;
      case DDS_OP_DLC:
        ops++;
        break;
      case DDS_OP_PLC:
        gen_plc (g, data, ops + 1);
        return;
      default:
        CU_FAIL_FATAL ("unsupported instruction");
        return;
    }
  }
}

static void *gen_sample (const struct dds_cdrstream_desc *desc, uint64_t seed, uint32_t scale)
{
  struct gen g = { .state = seed, .scale = scale, .seqdepth = 0 };
  void *sample = ddsrt_calloc (1, desc->size);
  gen_members (&g, sample, desc->ops.ops);
  return sample;
}

/* The verdicts on a sample of serializing it, of computing its serialized
   size and of normalizing what the serializer without any limit writes, for
   the sample and for its key */
struct verdicts {
  bool write, getsize, normalize;
  bool write_key, getsize_key, normalize_key;
  uint32_t size;
};

static bool normalize_copy (const unsigned char *buf, uint32_t size, enum dds_cdr_enc_version xv, const struct dds_cdrstream_desc *desc, bool key)
{
  unsigned char *copy = ddsrt_malloc (size > 0 ? size : 1);
  memcpy (copy, buf, size);
  uint32_t actsize;
  const enum dds_stream_normalize_result res = dds_stream_normalize (copy, size, false, xv, desc, key, &actsize);
  ddsrt_free (copy);
  CU_ASSERT_FATAL (res != DDS_STREAM_NORMALIZE_DISCARD);
  return res == DDS_STREAM_NORMALIZE_SUCCESS;
}

static struct verdicts verdicts (const struct dds_cdrstream_desc *desc, const void *sample, enum dds_cdr_enc_version xv, bool keyed)
{
  struct verdicts v;
  memset (&v, 0, sizeof (v));
  dds_ostream_t os;

  dds_ostream_init (&os, alloc, 0, xv);
  v.write = dds_stream_write_sample (&os, alloc, sample, desc);
  const uint32_t written = os.m_index;
  dds_ostream_fini (&os, alloc);

  const size_t getsize = dds_stream_getsize_sample (sample, desc, xv);
  v.getsize = (getsize != SIZE_MAX);

  dds_ostream_init (&os, alloc, 0, xv);
  CU_ASSERT_FATAL (dds_stream_write_with_mid (&os, alloc, &desc->member_ids, sample, desc->ops.ops) != NULL);
  v.size = os.m_index;
  v.normalize = normalize_copy (os.m_buffer, os.m_index, xv, desc, false);
  dds_ostream_fini (&os, alloc);
  if (v.write)
    CU_ASSERT_EQ (written, v.size);
  if (v.getsize)
    CU_ASSERT_EQ (getsize, v.size);

  if (keyed)
  {
    dds_ostream_init (&os, alloc, 0, xv);
    v.write_key = dds_stream_write_key (&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, alloc, sample, desc);
    dds_ostream_fini (&os, alloc);
    v.getsize_key = (dds_stream_getsize_key (sample, desc, xv) != SIZE_MAX);
    dds_ostream_init (&os, alloc, 0, xv);
    CU_ASSERT_FATAL (dds_stream_write_key_without_budget (&os, alloc, sample, desc));
    v.normalize_key = normalize_copy (os.m_buffer, os.m_index, xv, desc, true);
    dds_ostream_fini (&os, alloc);
  }
  return v;
}

struct probe_stats {
  uint32_t probes, refused, refused_key;
};

/* Checks that the verdicts on the sample of seed SEED and scale SCALE agree,
   returning whether readers accept it, or if KEY, its key, and setting
   SAMPLE_OK to whether they accept the sample */
static bool probe (const struct dds_cdrstream_desc *desc, enum dds_cdr_enc_version xv, bool keyed, uint64_t seed, uint32_t scale, bool key, bool *sample_ok, struct probe_stats *stats)
{
  void *sample = gen_sample (desc, seed, scale);
  const struct verdicts v = verdicts (desc, sample, xv, keyed);
  dds_stream_free_sample (sample, alloc, desc->ops.ops);
  ddsrt_free (sample);
  if (v.write != v.normalize || v.getsize != v.normalize || (keyed && (v.write_key != v.normalize_key || v.getsize_key != v.normalize_key)))
  {
    tprintf ("seed %"PRIu64" scale %"PRIu32" size %"PRIu32": write %d getsize %d normalize %d key: write %d getsize %d normalize %d\n",
             seed, scale, v.size, v.write, v.getsize, v.normalize, v.write_key, v.getsize_key, v.normalize_key);
    CU_FAIL ("writer and reader disagree");
  }
  stats->probes++;
  if (!v.normalize)
    stats->refused++;
  if (keyed && !v.normalize_key)
    stats->refused_key++;
  *sample_ok = v.normalize;
  return key ? v.normalize_key : v.normalize;
}

/* For samples of the type with descriptor DESC with sequences of growing
   length, checks that the verdicts agree, and where readers start refusing
   them or their keys, that they agree on both sides of that point */
static void differential (const struct dds_cdrstream_desc *desc, enum dds_cdr_enc_version xv, bool keyed, uint32_t nseeds, uint32_t max_scale, struct probe_stats *stats)
{
  for (uint64_t seed = 1; seed <= nseeds; seed++)
  {
    for (int key = 0; key <= (keyed ? 1 : 0); key++)
    {
      bool sample_ok;
      if (!probe (desc, xv, keyed, seed, 0, key, &sample_ok, stats))
        continue;
      /* a key is refused long after its sample, if at all, except in types
         made for it */
      uint32_t ok = 0, bad = 0;
      for (uint32_t scale = 1; scale <= max_scale && bad == 0 && sample_ok; scale *= 2)
      {
        if (probe (desc, xv, keyed, seed, scale, key, &sample_ok, stats))
          ok = scale;
        else
          bad = scale;
      }
      while (bad > ok + 1)
      {
        const uint32_t mid = ok + (bad - ok) / 2;
        if (probe (desc, xv, keyed, seed, mid, key, &sample_ok, stats))
          ok = mid;
        else
          bad = mid;
      }
    }
  }
}

#define XCDR1 1u
#define XCDR2 2u

struct differential_type {
  const dds_topic_descriptor_t *td;
  bool keyed;
  /* The data representations to check: XCDR1 is not a data representation
     of a type with an appendable type nested in it other than in a member
     of a mutable type, which writers and readers of such a type refuse, and
     normalizing does not read such data correctly either */
  uint32_t xcdr;
  /* The data representations in which the samples reach the budget, and in
     which their keys do */
  uint32_t refusals, key_refusals;
  uint32_t nseeds, max_scale;
};

static void differential_td (const struct differential_type *t)
{
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, t->td), DDS_RETCODE_OK);
  static const enum dds_cdr_enc_version xvs[] = { DDSI_RTPS_CDR_ENC_VERSION_1, DDSI_RTPS_CDR_ENC_VERSION_2 };
  for (uint32_t i = 0; i < sizeof (xvs) / sizeof (xvs[0]); i++)
  {
    const enum dds_cdr_enc_version xv = xvs[i];
    const uint32_t bit = 1u << i;
    if (!(t->xcdr & bit))
      continue;
    struct probe_stats stats = { 0, 0, 0 };
    differential (&desc, xv, t->keyed, t->nseeds, t->max_scale, &stats);
    tprintf ("%s XCDR%"PRIu32": %"PRIu32" samples, %"PRIu32" refused, %"PRIu32" keys refused\n", t->td->m_typename, i + 1, stats.probes, stats.refused, stats.refused_key);
    /* every seed gives a sample that readers accept, and then samples on
       either side of the points where they no longer do */
    CU_ASSERT_GEQ (stats.probes, t->nseeds);
    CU_ASSERT_EQ (stats.refused > 0, (t->refusals & bit) != 0);
    CU_ASSERT_EQ (stats.refused_key > 0, (t->key_refusals & bit) != 0);
  }
  dds_cdrstream_desc_fini (&desc, alloc);
}

/* For these types, writing refuses a sample exactly when normalizing its
   serialized form does, in XCDR1 and XCDR2, for types of all
   extensibilities and samples on both sides of the budget, as does
   computing its serialized size, and the same holds for writing a key.
   The samples of WKS reach the budget for a key long before that for a
   sample, and those of SeqStr and SeqMS never reach it. */
CU_Test (ddsc_cdrstream_write_storage, differential, .timeout = 300)
{
  const struct differential_type types[] = {
    { &CdrStreamStorage_WF_desc, true, XCDR1 | XCDR2, XCDR1 | XCDR2, 0, 6, 1u << 15 },
    { &CdrStreamStorage_WFD_desc, true, XCDR1 | XCDR2, XCDR1 | XCDR2, 0, 6, 1u << 15 },
    { &CdrStreamStorage_WA_desc, true, XCDR2, XCDR2, 0, 6, 1u << 15 },
    { &CdrStreamStorage_WAD_desc, true, XCDR2, XCDR2, 0, 6, 1u << 15 },
    { &CdrStreamStorage_WM_desc, true, XCDR1 | XCDR2, XCDR2, 0, 6, 1u << 15 },
    { &CdrStreamStorage_WMD_desc, true, XCDR1 | XCDR2, XCDR1 | XCDR2, 0, 6, 1u << 15 },
    { &CdrStreamStorage_WKS_desc, true, XCDR1 | XCDR2, 0, XCDR1 | XCDR2, 3, 1u << 15 },
    { &CdrStreamStorage_SeqStr_desc, false, XCDR1 | XCDR2, 0, 0, 2, 1u << 12 },
    { &CdrStreamStorage_SeqMS_desc, false, XCDR1 | XCDR2, 0, 0, 2, 1u << 12 }
  };
  for (size_t i = 0; i < sizeof (types) / sizeof (types[0]); i++)
    differential_td (&types[i]);
}

/* Elements without bytes in the serialized form count as at least 16 bytes,
   which writing must count as reading does: sequences of empty structs, of
   appendable empty structs, of structs with an external empty struct, of
   structs with an optional empty struct, which in XCDR1 is the same as an
   absent one, and of sequences of empty structs. These types have no C
   mapping. The DHEADER of an appendable struct in XCDR2, the flag of an
   optional member and the length of a sequence add more to the budget than
   reading the element takes. */
enum empty_kind { EK_EMPTY, EK_APPENDABLE, EK_EXTERNAL, EK_OPTIONAL, EK_SEQUENCE };

static dds_dynamic_type_t dyn_struct (dds_entity_t pp, const char *name, enum dds_dynamic_type_extensibility ext)
{
  dds_dynamic_type_t t = dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_STRUCTURE, .name = name });
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_set_extensibility (&t, ext), DDS_RETCODE_OK);
  return t;
}

static dds_dynamic_type_t dyn_seq (dds_entity_t pp, const char *name, dds_dynamic_type_t elem)
{
  return dds_dynamic_type_create (pp, (dds_dynamic_type_descriptor_t) { .kind = DDS_DYNAMIC_SEQUENCE, .name = name, .element_type = DDS_DYNAMIC_TYPE_SPEC (elem) });
}

static void differential_empty (dds_entity_t pp, enum dds_dynamic_type_extensibility ext, enum empty_kind kind, uint32_t xcdr, uint32_t refusals, uint32_t max_scale)
{
  dds_dynamic_type_t e0 = dyn_struct (pp, "E0", DDS_DYNAMIC_TYPE_EXT_FINAL);
  dds_dynamic_type_t elem;
  switch (kind)
  {
    case EK_EMPTY:
      elem = dds_dynamic_type_ref (&e0);
      break;
    case EK_APPENDABLE:
      elem = dyn_struct (pp, "A0", DDS_DYNAMIC_TYPE_EXT_APPENDABLE);
      break;
    case EK_EXTERNAL:
      elem = dyn_struct (pp, "ZX", DDS_DYNAMIC_TYPE_EXT_FINAL);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&elem, DDS_DYNAMIC_MEMBER_ID (dds_dynamic_type_ref (&e0), "e", 0)), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_external (&elem, 0, true), DDS_RETCODE_OK);
      break;
    case EK_OPTIONAL:
      elem = dyn_struct (pp, "ZO", DDS_DYNAMIC_TYPE_EXT_FINAL);
      CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&elem, DDS_DYNAMIC_MEMBER_ID (dds_dynamic_type_ref (&e0), "e", 0)), DDS_RETCODE_OK);
      CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_optional (&elem, 0, true), DDS_RETCODE_OK);
      break;
    case EK_SEQUENCE:
    default:
      elem = dyn_seq (pp, "SE0", dds_dynamic_type_ref (&e0));
      break;
  }
  dds_dynamic_type_t top = dyn_struct (pp, "Z", ext);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&top, DDS_DYNAMIC_MEMBER_ID_PRIM (DDS_DYNAMIC_INT32, "id", 0)), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_member_set_key (&top, 0, true), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_add_member (&top, DDS_DYNAMIC_MEMBER_ID (dyn_seq (pp, "S", elem), "s", 1)), DDS_RETCODE_OK);
  dds_typeinfo_t *ti;
  CU_ASSERT_EQ_FATAL (dds_dynamic_type_register (&top, &ti), DDS_RETCODE_OK);
  dds_topic_descriptor_t *td;
  CU_ASSERT_EQ_FATAL (dds_create_topic_descriptor (DDS_FIND_SCOPE_LOCAL_DOMAIN, pp, ti, 0, &td), DDS_RETCODE_OK);
  tprintf ("extensibility %d kind %d\n", (int) ext, (int) kind);
  const struct differential_type t = { td, true, xcdr, refusals, 0, 2, max_scale };
  differential_td (&t);
  dds_delete_topic_descriptor (td);
  dds_free_typeinfo (ti);
  dds_dynamic_type_unref (&top);
  dds_dynamic_type_unref (&e0);
}

CU_Test (ddsc_cdrstream_write_storage, differential_empty_elements, .timeout = 300)
{
  const dds_entity_t pp = dds_create_participant (DDS_DOMAIN_DEFAULT, NULL, NULL);
  CU_ASSERT_GT_FATAL (pp, 0);
  const enum dds_dynamic_type_extensibility exts[] = { DDS_DYNAMIC_TYPE_EXT_FINAL, DDS_DYNAMIC_TYPE_EXT_APPENDABLE, DDS_DYNAMIC_TYPE_EXT_MUTABLE };
  for (size_t i = 0; i < sizeof (exts) / sizeof (exts[0]); i++)
  {
    differential_empty (pp, exts[i], EK_EMPTY, XCDR1 | XCDR2, XCDR1 | XCDR2, 1u << 21);
    differential_empty (pp, exts[i], EK_APPENDABLE, XCDR2, 0, 1u << 12);
    differential_empty (pp, exts[i], EK_EXTERNAL, XCDR1 | XCDR2, XCDR1 | XCDR2, 1u << 21);
    differential_empty (pp, exts[i], EK_OPTIONAL, XCDR1 | XCDR2, 0, 1u << 12);
    differential_empty (pp, exts[i], EK_SEQUENCE, XCDR1 | XCDR2, 0, 1u << 12);
  }
  dds_delete (pp);
}

/* The smallest number of elements N for which a sample that takes FIXED + N
   × PER bytes of storage in reading, serialized in SIZE_FIXED + N × SIZE_PER
   bytes, exceeds the budget */
static uint32_t first_over_budget (uint64_t fixed, uint64_t per, uint32_t size_fixed, uint32_t size_per)
{
  uint32_t n = 0;
  while (fixed + n * per <= budget (size_fixed + n * size_per))
    n++;
  return n;
}

/* A sample of KeyBStr with N elements in its key, serialized in 8 + 8 N
   bytes, of an instance identified by ID */
static CdrStreamStorage_KeyBStr *make_keybstr (uint32_t n, uint32_t id)
{
  CdrStreamStorage_KeyBStr *s = ddsrt_calloc (1, sizeof (*s));
  s->k._length = s->k._maximum = n;
  s->k._release = true;
  s->k._buffer = ddsrt_calloc (n, sizeof (*s->k._buffer));
  for (uint32_t i = 0; i < n; i++)
    memcpy (s->k._buffer[i], "abc", 4);
  if (n > 0)
  {
    s->k._buffer[0][0] = (char) ('a' + (id / 26) % 26);
    s->k._buffer[0][1] = (char) ('a' + id % 26);
  }
  s->v = (int32_t) id;
  return s;
}

static void free_keybstr (CdrStreamStorage_KeyBStr *s)
{
  CdrStreamStorage_KeyBStr_free (s, DDS_FREE_ALL);
}

/* The number of elements of the key of KeyBStr for which the sample and
   the key no longer fit in the budget, in data representation XV */
static uint32_t keybstr_flip (enum dds_cdr_enc_version xv)
{
  /* A buffer of N bounded strings of 4096 bytes, and in the serialized
     form the length, N strings of 3 characters and an int32, in XCDR2 with
     a DHEADER for the sequence */
  const uint32_t dh = (xv == DDSI_RTPS_CDR_ENC_VERSION_2) ? 4 : 0;
  const uint32_t n = first_over_budget (ALLOCATION_COST, sizeof (char[4096]), 8 + dh, 8);
  CU_ASSERT_EQ_FATAL (first_over_budget (ALLOCATION_COST, sizeof (char[4096]), 4 + dh, 8), n);
  struct dds_cdrstream_desc desc;
  CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, &CdrStreamStorage_KeyBStr_desc), DDS_RETCODE_OK);
  CdrStreamStorage_KeyBStr *s = make_keybstr (n - 1, 0);
  CU_ASSERT_EQ_FATAL (dds_stream_getsize_sample ((const char *) s, &desc, xv), 8 + dh + 8 * (size_t) (n - 1));
  CU_ASSERT_EQ_FATAL (dds_stream_getsize_key ((const char *) s, &desc, xv), 4 + dh + 8 * (size_t) (n - 1));
  free_keybstr (s);
  s = make_keybstr (n, 0);
  CU_ASSERT_EQ (dds_stream_getsize_sample ((const char *) s, &desc, xv), SIZE_MAX);
  CU_ASSERT_EQ (dds_stream_getsize_key ((const char *) s, &desc, xv), SIZE_MAX);
  free_keybstr (s);
  dds_cdrstream_desc_fini (&desc, alloc);
  return n;
}

#define DDS_DOMAINID_PUB 0
#define DDS_DOMAINID_SUB 1
#define DDS_CONFIG "${CYCLONEDDS_URI}${CYCLONEDDS_URI:+,}<Discovery><ExternalDomainId>0</ExternalDomainId></Discovery>"

struct peers {
  dds_entity_t dom_pub, dom_sub, pp_pub, pp_sub;
  dds_entity_t wr, rd_local, rd_remote;
};

static void peers_init (struct peers *p, const dds_topic_descriptor_t *td, dds_data_representation_id_t repr)
{
  char *conf_pub = ddsrt_expand_envvars (DDS_CONFIG, DDS_DOMAINID_PUB);
  char *conf_sub = ddsrt_expand_envvars (DDS_CONFIG, DDS_DOMAINID_SUB);
  p->dom_pub = dds_create_domain (DDS_DOMAINID_PUB, conf_pub);
  CU_ASSERT_GT_FATAL (p->dom_pub, 0);
  p->dom_sub = dds_create_domain (DDS_DOMAINID_SUB, conf_sub);
  CU_ASSERT_GT_FATAL (p->dom_sub, 0);
  ddsrt_free (conf_pub);
  ddsrt_free (conf_sub);
  p->pp_pub = dds_create_participant (DDS_DOMAINID_PUB, NULL, NULL);
  CU_ASSERT_GT_FATAL (p->pp_pub, 0);
  p->pp_sub = dds_create_participant (DDS_DOMAINID_SUB, NULL, NULL);
  CU_ASSERT_GT_FATAL (p->pp_sub, 0);
  char name[100];
  create_unique_topic_name ("ddsc_cdrstream_write_storage", name, sizeof (name));
  const dds_entity_t tp_pub = dds_create_topic (p->pp_pub, td, name, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp_pub, 0);
  const dds_entity_t tp_sub = dds_create_topic (p->pp_sub, td, name, NULL, NULL);
  CU_ASSERT_GT_FATAL (tp_sub, 0);
  dds_qos_t *qos = dds_create_qos ();
  dds_qset_reliability (qos, DDS_RELIABILITY_RELIABLE, DDS_SECS (10));
  dds_qset_history (qos, DDS_HISTORY_KEEP_ALL, 0);
  dds_qset_writer_data_lifecycle (qos, false);
  dds_qset_data_representation (qos, 1, (dds_data_representation_id_t[]) { repr });
  p->wr = dds_create_writer (p->pp_pub, tp_pub, qos, NULL);
  CU_ASSERT_GT_FATAL (p->wr, 0);
  p->rd_local = dds_create_reader (p->pp_pub, tp_pub, qos, NULL);
  CU_ASSERT_GT_FATAL (p->rd_local, 0);
  p->rd_remote = dds_create_reader (p->pp_sub, tp_sub, qos, NULL);
  CU_ASSERT_GT_FATAL (p->rd_remote, 0);
  dds_delete_qos (qos);
  sync_reader_writer (p->pp_sub, p->rd_remote, p->pp_pub, p->wr);
  /* the writer matching the local reader satisfies sync_reader_writer, and
     the writer does not send samples written before it matches the remote
     reader to that reader */
  dds_publication_matched_status_t pm;
  const dds_time_t tend = dds_time () + DDS_SECS (10);
  dds_return_t rc;
  while ((rc = dds_get_publication_matched_status (p->wr, &pm)) == DDS_RETCODE_OK && pm.current_count < 2 && dds_time () < tend)
    dds_sleepfor (DDS_MSECS (10));
  CU_ASSERT_EQ_FATAL (rc, DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (pm.current_count, 2);
}

static void peers_fini (struct peers *p)
{
  dds_delete (p->dom_sub);
  dds_delete (p->dom_pub);
}

/* Takes everything from RD, calling CHECK for each sample with valid data
   and returning their number */
static uint32_t take_all (dds_entity_t rd, void (*check) (const void *sample, void *arg), void *arg)
{
  uint32_t n_valid = 0;
  void *raw[1] = { NULL };
  dds_sample_info_t si;
  int32_t n;
  while ((n = dds_take (rd, raw, &si, 1, 1)) > 0)
  {
    if (si.valid_data)
    {
      check (raw[0], arg);
      n_valid++;
    }
    CU_ASSERT_EQ_FATAL (dds_return_loan (rd, raw, n), DDS_RETCODE_OK);
  }
  CU_ASSERT_EQ_FATAL (n, 0);
  return n_valid;
}

static void check_keybstr (const void *sample, void *arg)
{
  const CdrStreamStorage_KeyBStr *s = sample;
  const uint32_t *n = arg;
  CU_ASSERT_EQ (s->k._length, *n);
}

/* Every operation that writes a sample refuses one that readers would drop
   for the storage reading it takes, also from a loan, while local and
   remote readers get the largest that fits, in either data representation */
CU_Test (ddsc_cdrstream_write_storage, write, .timeout = 60)
{
  for (int xv = 0; xv < 2; xv++)
  {
    const uint32_t flip = keybstr_flip (xv ? DDSI_RTPS_CDR_ENC_VERSION_2 : DDSI_RTPS_CDR_ENC_VERSION_1);
    struct peers p;
    peers_init (&p, &CdrStreamStorage_KeyBStr_desc, xv ? DDS_DATA_REPRESENTATION_XCDR2 : DDS_DATA_REPRESENTATION_XCDR1);
    enum op { OP_WRITE, OP_WRITE_TS, OP_WRITEDISPOSE, OP_WRITEDISPOSE_TS, OP_LOAN };
    static const char *opnames[] = { "write", "write_ts", "writedispose", "writedispose_ts", "loan" };
    uint32_t n_sent = 0, id = 0;
    for (int op = OP_WRITE; op <= OP_LOAN; op++)
    {
      for (uint32_t n = flip - 1; n <= flip; n++)
      {
        tprintf ("XCDR%d %s %"PRIu32" elements\n", xv + 1, opnames[op], n);
        CdrStreamStorage_KeyBStr *s = make_keybstr (n, id++);
        void *sample = s;
        if (op == OP_LOAN)
        {
          CU_ASSERT_EQ_FATAL (dds_request_loan (p.wr, &sample), DDS_RETCODE_OK);
          memcpy (sample, s, sizeof (*s));
          ddsrt_free (s);
          s = NULL;
        }
        dds_return_t ret = DDS_RETCODE_ERROR;
        switch (op)
        {
          case OP_WRITE: case OP_LOAN: ret = dds_write (p.wr, sample); break;
          case OP_WRITE_TS: ret = dds_write_ts (p.wr, sample, dds_time ()); break;
          case OP_WRITEDISPOSE: ret = dds_writedispose (p.wr, sample); break;
          case OP_WRITEDISPOSE_TS: ret = dds_writedispose_ts (p.wr, sample, dds_time ()); break;
        }
        CU_ASSERT_EQ (ret, (n < flip) ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
        if (ret == DDS_RETCODE_OK)
          n_sent++;
        /* writing takes over the loan, also if it fails, but not the
           contents */
        if (s)
          free_keybstr (s);
      }
    }
    CU_ASSERT_EQ_FATAL (dds_wait_for_acks (p.wr, DDS_SECS (10)), DDS_RETCODE_OK);
    uint32_t n_expected = flip - 1;
    CU_ASSERT_EQ (take_all (p.rd_local, check_keybstr, &n_expected), n_sent);
    CU_ASSERT_EQ (take_all (p.rd_remote, check_keybstr, &n_expected), n_sent);
    peers_fini (&p);
  }
}

/* Disposing and unregistering refuse a key that readers would drop for the
   storage reading it takes on its own, also for an instance handle, while
   identifying the instance locally works for any key */
CU_Test (ddsc_cdrstream_write_storage, dispose_unregister, .timeout = 60)
{
  const uint32_t flip = keybstr_flip (DDSI_RTPS_CDR_ENC_VERSION_2);
  struct peers p;
  peers_init (&p, &CdrStreamStorage_KeyBStr_desc, DDS_DATA_REPRESENTATION_XCDR2);
  enum op { OP_DISPOSE, OP_DISPOSE_TS, OP_DISPOSE_IH, OP_UNREGISTER, OP_UNREGISTER_TS, OP_UNREGISTER_IH };
  static const char *opnames[] = { "dispose", "dispose_ts", "dispose_ih", "unregister", "unregister_ts", "unregister_ih" };
  uint32_t id = 0;
  for (int op = OP_DISPOSE; op <= OP_UNREGISTER_IH; op++)
  {
    for (uint32_t n = flip - 1; n <= flip; n++)
    {
      tprintf ("%s %"PRIu32" elements\n", opnames[op], n);
      CdrStreamStorage_KeyBStr *s = make_keybstr (n, id++);
      dds_instance_handle_t ih;
      CU_ASSERT_EQ_FATAL (dds_register_instance (p.wr, &ih, s), DDS_RETCODE_OK);
      CU_ASSERT_EQ (dds_lookup_instance (p.wr, s), ih);
      /* the readers know the instance if the sample fits */
      CU_ASSERT_EQ (dds_write (p.wr, s), (n < flip) ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
      dds_return_t ret = DDS_RETCODE_ERROR;
      switch (op)
      {
        case OP_DISPOSE: ret = dds_dispose (p.wr, s); break;
        case OP_DISPOSE_TS: ret = dds_dispose_ts (p.wr, s, dds_time ()); break;
        case OP_DISPOSE_IH: ret = dds_dispose_ih (p.wr, ih); break;
        case OP_UNREGISTER: ret = dds_unregister_instance (p.wr, s); break;
        case OP_UNREGISTER_TS: ret = dds_unregister_instance_ts (p.wr, s, dds_time ()); break;
        case OP_UNREGISTER_IH: ret = dds_unregister_instance_ih (p.wr, ih); break;
      }
      CU_ASSERT_EQ (ret, (n < flip) ? DDS_RETCODE_OK : DDS_RETCODE_BAD_PARAMETER);
      free_keybstr (s);
    }
  }
  CU_ASSERT_EQ_FATAL (dds_wait_for_acks (p.wr, DDS_SECS (10)), DDS_RETCODE_OK);
  /* the readers have six instances, of which three disposed and three
     without writers */
  for (int k = 0; k < 2; k++)
  {
    const dds_entity_t rd = k ? p.rd_remote : p.rd_local;
    void *raw[100] = { NULL };
    dds_sample_info_t si[100];
    const int32_t n = dds_read (rd, raw, si, 100, 100);
    CU_ASSERT_GT_FATAL (n, 0);
    uint32_t n_valid = 0, n_disposed = 0, n_no_writers = 0;
    dds_instance_handle_t last = DDS_HANDLE_NIL;
    for (int32_t i = 0; i < n; i++)
    {
      if (si[i].valid_data)
      {
        CU_ASSERT_EQ (((const CdrStreamStorage_KeyBStr *) raw[i])->k._length, flip - 1);
        n_valid++;
      }
      if (si[i].instance_handle != last)
      {
        last = si[i].instance_handle;
        if (si[i].instance_state == DDS_NOT_ALIVE_DISPOSED_INSTANCE_STATE)
          n_disposed++;
        else if (si[i].instance_state == DDS_NOT_ALIVE_NO_WRITERS_INSTANCE_STATE)
          n_no_writers++;
      }
    }
    CU_ASSERT_EQ (n_valid, 6);
    CU_ASSERT_EQ (n_disposed, 3);
    CU_ASSERT_EQ (n_no_writers, 3);
    CU_ASSERT_EQ_FATAL (dds_return_loan (rd, raw, n), DDS_RETCODE_OK);
  }
  peers_fini (&p);
}

static void check_wks (const void *sample, void *arg)
{
  const CdrStreamStorage_WKS *s = sample;
  const uint32_t *n = arg;
  CU_ASSERT_EQ (s->k._length, *n);
}

/* A sample of which the key alone would exceed the budget for a key of its
   size, though the sample is within the budget for its own size, can be
   written, because readers take the key from the data, and local and remote
   readers get it and can look up its instance. Disposing it or
   unregistering it, which readers read as a key on its own, is refused,
   but writing and disposing it in one operation is fine. */
CU_Test (ddsc_cdrstream_write_storage, key_of_sample, .timeout = 60)
{
  /* in XCDR2 a key of a byte per element, and in the sample also a string
     of no characters: aligned, at least 9 bytes */
  const uint32_t n = first_over_budget (ALLOCATION_COST, sizeof (CdrStreamStorage_WKE), 4, 1);
  CU_ASSERT_FATAL (ALLOCATION_COST + (uint64_t) n * sizeof (CdrStreamStorage_WKE) <= budget (4 + 9 * n + 4));
  struct peers p;
  peers_init (&p, &CdrStreamStorage_WKS_desc, DDS_DATA_REPRESENTATION_XCDR2);
  CdrStreamStorage_WKS s = { .k = { ._length = n, ._maximum = n, ._buffer = ddsrt_calloc (n, sizeof (CdrStreamStorage_WKE)) }, .v = 1 };
  CdrStreamStorage_WKS s1 = { .k = { ._length = n - 1, ._maximum = n - 1, ._buffer = s.k._buffer }, .v = 2 };
  CU_ASSERT_EQ (dds_write (p.wr, &s), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dispose (p.wr, &s), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_unregister_instance (p.wr, &s), DDS_RETCODE_BAD_PARAMETER);
  CU_ASSERT_EQ (dds_writedispose (p.wr, &s), DDS_RETCODE_OK);
  CU_ASSERT_EQ (dds_dispose (p.wr, &s1), DDS_RETCODE_OK);
  CU_ASSERT_EQ_FATAL (dds_wait_for_acks (p.wr, DDS_SECS (10)), DDS_RETCODE_OK);
  for (int k = 0; k < 2; k++)
  {
    const dds_entity_t rd = k ? p.rd_remote : p.rd_local;
    const dds_instance_handle_t ih = dds_lookup_instance (rd, &s);
    CU_ASSERT_NEQ (ih, DDS_HANDLE_NIL);
    CU_ASSERT_EQ (take_all (rd, check_wks, (void *) &n), 2);
  }
  ddsrt_free (s.k._buffer);
  peers_fini (&p);
}

static void *make_big (const dds_topic_descriptor_t *td, uint32_t octets, uint32_t num, uint32_t elem_size, bool uni, uint32_t marked)
{
  /* WBig, WBigUS and their wire versions have the same layout up to the
     buffer of the second sequence */
  CdrStreamStorage_WBig *s = ddsrt_malloc (td->m_size);
  memset (s, 0, td->m_size);
  s->o._length = s->o._maximum = octets;
  s->o._buffer = ddsrt_calloc (octets, 1);
  CU_ASSERT_FATAL (s->o._buffer != NULL);
  s->s._length = s->s._maximum = num;
  char *buf = ddsrt_calloc (num, elem_size);
  CU_ASSERT_FATAL (buf != NULL);
  /* empty strings, or the small case of the union with 0, except for
     element MARKED, which is "a" or the small case with 1 */
  for (uint32_t i = 0; i < num; i++)
  {
    char *elem = buf + (size_t) i * elem_size;
    if (uni)
    {
      CdrStreamStorage_WBigUWire *u = (CdrStreamStorage_WBigUWire *) elem;
      u->_d = 2;
      u->_u.i = (i == marked) ? 1 : 0;
    }
    else if (i == marked)
    {
      elem[0] = 'a';
    }
  }
  s->s._buffer = (void *) buf;
  return s;
}

static void free_big (void *sample)
{
  CdrStreamStorage_WBig *s = sample;
  ddsrt_free (s->o._buffer);
  ddsrt_free (s->s._buffer);
  ddsrt_free (s);
}

/* Serializing a sequence of which the buffer takes more than 4 GiB in
   memory writes each element, also past the first 4 GiB, where computing
   the address of an element in 32 bits wrapped around to the start of the
   buffer. Readers refuse such a sequence whatever the budget, which writing
   does not check: it is within the budget of the sample, as the sequence
   of octets makes that large enough. The elements take 256 MiB in memory
   and the one that is different is the first past 4 GiB. */
CU_Test (ddsc_cdrstream_write_storage, seq_buffer_over_4gb, .timeout = 120)
{
  if (sizeof (size_t) < 8)
  {
    tprintf ("needs 64-bit addresses\n");
    return;
  }
  const struct {
    const dds_topic_descriptor_t *td, *wire;
    uint32_t elem_size, wire_elem_size;
    bool uni;
  } types[] = {
    { &CdrStreamStorage_WBig_desc, &CdrStreamStorage_WBigWire_desc, (uint32_t) sizeof (((CdrStreamStorage_WBig *) 0)->s._buffer[0]), (uint32_t) sizeof (((CdrStreamStorage_WBigWire *) 0)->s._buffer[0]), false },
    { &CdrStreamStorage_WBigUS_desc, &CdrStreamStorage_WBigUSWire_desc, (uint32_t) sizeof (CdrStreamStorage_WBigU), (uint32_t) sizeof (CdrStreamStorage_WBigUWire), true }
  };
  const uint32_t octets = 72u << 20;
  for (size_t t = 0; t < sizeof (types) / sizeof (types[0]); t++)
  {
    struct dds_cdrstream_desc desc, wire_desc;
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&desc, types[t].td), DDS_RETCODE_OK);
    CU_ASSERT_EQ_FATAL (dds_cdrstream_desc_from_topic_desc (&wire_desc, types[t].wire), DDS_RETCODE_OK);
    /* the first element that starts at or past 4 GiB */
    const uint32_t marked = (uint32_t) ((UINT32_MAX + (uint64_t) types[t].elem_size) / types[t].elem_size);
    const uint32_t n = marked + 1;
    for (int xv = 0; xv < 2; xv++)
    {
      const enum dds_cdr_enc_version xcdrv = xv ? DDSI_RTPS_CDR_ENC_VERSION_2 : DDSI_RTPS_CDR_ENC_VERSION_1;
      tprintf ("%s XCDR%d %"PRIu32" elements\n", types[t].td->m_typename, xv + 1, n);
      /* the serialized form, from a type with small elements */
      void *wire = make_big (types[t].wire, octets, n, types[t].wire_elem_size, types[t].uni, marked);
      dds_ostream_t os;
      dds_ostream_init (&os, alloc, 0, xcdrv);
      CU_ASSERT_FATAL (dds_stream_write_sample (&os, alloc, wire, &wire_desc));
      const uint32_t size = os.m_index;
      free_big (wire);
      /* within the budget, but readers refuse it */
      CU_ASSERT_FATAL (octets + 2 * ALLOCATION_COST + (uint64_t) n * types[t].elem_size <= budget (size));
      CU_ASSERT (!normalize_copy (os.m_buffer, os.m_index, xcdrv, &desc, false));

      void *sample = make_big (types[t].td, octets, n, types[t].elem_size, types[t].uni, marked);
      dds_ostream_t os1;
      dds_ostream_init (&os1, alloc, 0, xcdrv);
      CU_ASSERT_FATAL (dds_stream_write_sample (&os1, alloc, sample, &desc));
      CU_ASSERT_EQ_FATAL (os1.m_index, size);
      CU_ASSERT_EQ (memcmp (os1.m_buffer, os.m_buffer, size), 0);
      dds_ostream_fini (&os1, alloc);
      CU_ASSERT_EQ (dds_stream_getsize_sample (sample, &desc, xcdrv), size);
      dds_ostream_init (&os1, alloc, 0, xcdrv);
      CU_ASSERT_FATAL (dds_stream_write_with_mid (&os1, alloc, &desc.member_ids, sample, desc.ops.ops) != NULL);
      CU_ASSERT_EQ_FATAL (os1.m_index, size);
      CU_ASSERT_EQ (memcmp (os1.m_buffer, os.m_buffer, size), 0);
      dds_ostream_fini (&os1, alloc);
      dds_ostream_fini (&os, alloc);
      free_big (sample);
    }
    dds_cdrstream_desc_fini (&wire_desc, alloc);
    dds_cdrstream_desc_fini (&desc, alloc);
  }
}
