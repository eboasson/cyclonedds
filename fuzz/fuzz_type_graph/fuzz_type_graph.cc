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

#include "fuzz_type_graph.pb.h"

#include <src/libfuzzer/libfuzzer_macro.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

extern "C" {
#include "dds/dds.h"
#include "dds/cdr/dds_cdrstream.h"
#include "dds/ddsrt/endian.h"
#include "dds/ddsrt/heap.h"
#include "dds/ddsrt/string.h"
#include "dds/ddsi/ddsi_domaingv.h"
#include "dds/ddsi/ddsi_entity.h"
#include "dds/ddsi/ddsi_entity_index.h"
#include "dds/ddsi/ddsi_iid.h"
#include "dds/ddsi/ddsi_init.h"
#include "dds/ddsi/ddsi_typebuilder.h"
#include "dds/ddsi/ddsi_typelib.h"
#include "dds/ddsi/ddsi_typewrap.h"
#include "dds/ddsi/ddsi_xt_typemap.h"
#include "ddsi__thread.h"
#include "ddsi__typelib.h"
#include "ddsi__typewrap.h"
#include "ddsi__xt_impl.h"

// From dds__qos.h, which is C only
dds_return_t dds_ensure_valid_data_representation(dds_qos_t *qos, uint32_t allowed_data_representations,
  dds_data_type_properties_t data_type_props, dds_entity_kind_t entitykind);
}

namespace {

constexpr uint32_t kMaxTypes = 24;
constexpr uint32_t kMaxMembers = 8;
constexpr uint32_t kMaxValues = 8;
constexpr uint32_t kMaxActions = 8;
constexpr uint32_t kMaxMutations = 8;
constexpr uint32_t kMaxCollectionExercises = 16;
constexpr uint32_t kUseExternalTypeRefFlag = 0x40u;
constexpr uint32_t kLargeBoundFlag = 0x10u;
constexpr uint32_t kTypeBuiltinAnnotationFlag = 0x80u;
constexpr uint32_t kTypeCustomAnnotationFlag = 0x100u;
constexpr uint32_t kMemberBuiltinAnnotationFlag = 0x200u;
constexpr uint32_t kMemberCustomAnnotationFlag = 0x400u;
// Type flag of strings, sequences and maps: unbounded. Type flag of arrays and
// member flag of array wrappers: a second dimension. Type flag of unions: the
// discriminator is a key.
constexpr uint32_t kTypeVariantFlag = 0x800u;
// Member flag of sequence and map wrappers: unbounded.
constexpr uint32_t kMemberUnboundedFlag = 0x1000u;
constexpr uint32_t kRawRootSelectorMask = 0x0fu;
constexpr int kActionRoundtripTypeInfoTypeMap = fuzz_type_graph::ACTION_ROUNDTRIP_TYPEINFO_TYPEMAP;
constexpr int kActionImportTypeInfoTypeMap = fuzz_type_graph::ACTION_IMPORT_TYPEINFO_TYPEMAP;
constexpr int kActionRoundtripGeneratedTypeInfoTypeMap = fuzz_type_graph::ACTION_ROUNDTRIP_GENERATED_TYPEINFO_TYPEMAP;
constexpr int kActionAssignability = fuzz_type_graph::ACTION_ASSIGNABILITY;
constexpr int kActionExerciseCollections = fuzz_type_graph::ACTION_EXERCISE_COLLECTIONS;
constexpr int kActionInstallOrder = fuzz_type_graph::ACTION_INSTALL_ORDER;
constexpr int kActionTypeBuilder = fuzz_type_graph::ACTION_TYPEBUILDER;

struct OwnedType {
  ddsi_type type;
  std::vector<xt_struct_member> struct_members;
  std::vector<xt_union_member> union_members;
  std::vector<std::vector<int32_t>> union_labels;
  std::vector<xt_bitfield> bitfields;
  std::vector<xt_enum_literal> enum_literals;
  std::vector<xt_bitflag> bitflags;
  std::vector<DDS_XTypes_LBound> bounds;
  DDS_XTypes_AppliedVerbatimAnnotation type_verbatim{};
  DDS_XTypes_AppliedBuiltinTypeAnnotations type_builtin{};
  DDS_XTypes_AppliedAnnotation type_custom{};
  DDS_XTypes_AppliedAnnotationSeq type_custom_seq{};
  DDS_XTypes_AppliedBuiltinMemberAnnotations member_builtin{};
  DDS_XTypes_AnnotationParameterValue member_min{};
  DDS_XTypes_AnnotationParameterValue member_max{};
  DDS_XTypes_AppliedAnnotation member_custom{};
  DDS_XTypes_AppliedAnnotationSeq member_custom_seq{};
  std::array<char, 64> type_verbatim_text{};
  std::array<char, 16> member_unit{};
  std::array<char, 32> member_hash_id{};
  bool annotations_initialized = false;
};

struct SccPairSet {
  std::vector<DDS_XTypes_TypeIdentifierTypeObjectPair> pairs;
  uint32_t seq_length = 0;
};

struct SerializedTypeInfoTypeMap {
  unsigned char *typeinfo = nullptr;
  uint32_t typeinfo_size = 0;
  unsigned char *typemap = nullptr;
  uint32_t typemap_size = 0;
};

static void fini_serialized_typeinfo_typemap(SerializedTypeInfoTypeMap &serialized);

static ddsi_cfgst *g_cfgst;

static void null_log_sink(void *varg, const dds_log_data_t *msg)
{
  (void) varg;
  (void) msg;
}

static uint32_t bounded_count(int n, uint32_t max)
{
  return std::min<uint32_t>(static_cast<uint32_t>(std::max(n, 0)), max);
}

static uint32_t bounded_index(uint32_t x, uint32_t n)
{
  return n == 0 ? 0 : x % n;
}

static bool is_hash_type(uint8_t kind)
{
  return kind == DDS_XTypes_TK_STRUCTURE || kind == DDS_XTypes_TK_UNION ||
    kind == DDS_XTypes_TK_ALIAS || kind == DDS_XTypes_TK_ENUM ||
    kind == DDS_XTypes_TK_BITMASK || kind == DDS_XTypes_TK_BITSET;
}

static bool is_collection_type(const ddsi_type *type)
{
  return type != nullptr && (type->xt._d == DDS_XTypes_TK_SEQUENCE ||
    type->xt._d == DDS_XTypes_TK_ARRAY || type->xt._d == DDS_XTypes_TK_MAP);
}

static DDS_XTypes_StructTypeFlag valid_aggregate_flags(uint32_t flags)
{
  static const DDS_XTypes_StructTypeFlag extensibility[] = {
    DDS_XTypes_IS_FINAL,
    DDS_XTypes_IS_APPENDABLE,
    DDS_XTypes_IS_MUTABLE
  };
  DDS_XTypes_StructTypeFlag out = extensibility[flags % 3u];
  if (flags & 0x10u)
    out |= DDS_XTypes_IS_NESTED;
  if (flags & 0x20u)
    out |= DDS_XTypes_IS_AUTOID_HASH;
  return out;
}

static DDS_XTypes_EnumTypeFlag valid_enum_flags(uint32_t flags)
{
  return (flags & 1u) ? DDS_XTypes_IS_APPENDABLE : DDS_XTypes_IS_FINAL;
}

static uint16_t valid_try_construct(uint32_t flags)
{
  uint16_t tc = static_cast<uint16_t>(flags & (DDS_XTypes_TRY_CONSTRUCT1 | DDS_XTypes_TRY_CONSTRUCT2));
  return tc == 0 ? DDS_XTypes_TRY_CONSTRUCT1 : tc;
}

static DDS_XTypes_StructMemberFlag valid_struct_member_flags(uint32_t flags)
{
  DDS_XTypes_StructMemberFlag out = valid_try_construct(flags);
  if (flags & 0x04u)
    out |= DDS_XTypes_IS_EXTERNAL;
  if (flags & 0x08u)
    out |= DDS_XTypes_IS_OPTIONAL;
  if (flags & 0x10u)
    out |= DDS_XTypes_IS_MUST_UNDERSTAND;
  if (flags & 0x20u)
    out |= DDS_XTypes_IS_KEY;
  if ((out & DDS_XTypes_IS_KEY) != 0)
    out &= static_cast<DDS_XTypes_StructMemberFlag>(~DDS_XTypes_IS_OPTIONAL);
  return out;
}

static DDS_XTypes_UnionMemberFlag valid_union_member_flags(uint32_t flags)
{
  DDS_XTypes_UnionMemberFlag out = valid_try_construct(flags);
  if (flags & 0x04u)
    out |= DDS_XTypes_IS_EXTERNAL;
  if (flags & 0x08u)
    out |= DDS_XTypes_IS_DEFAULT;
  return out;
}

static DDS_XTypes_CollectionElementFlag valid_collection_flags(uint32_t flags)
{
  DDS_XTypes_CollectionElementFlag out = valid_try_construct(flags);
  if (flags & 0x04u)
    out |= DDS_XTypes_IS_EXTERNAL;
  return out;
}

static DDS_XTypes_LBound valid_bound(uint32_t bound)
{
  if ((bound & kLargeBoundFlag) != 0)
    return 256u + (bound % 4096u);
  return 1u + (bound % 16u);
}

static DDS_XTypes_LBound valid_bound(uint32_t bound, bool unbounded)
{
  return unbounded ? 0 : valid_bound(bound);
}

static void set_array_bounds(OwnedType &slot, uint32_t bound, bool two_dimensions)
{
  slot.bounds.push_back(valid_bound(bound));
  if (two_dimensions)
    slot.bounds.push_back(1u + ((bound >> 8) % 8u));
  slot.type.xt._u.array.bounds._maximum = static_cast<uint32_t>(slot.bounds.size());
  slot.type.xt._u.array.bounds._length = static_cast<uint32_t>(slot.bounds.size());
  slot.type.xt._u.array.bounds._buffer = slot.bounds.data();
  slot.type.xt._u.array.bounds._release = false;
}

static void set_string_typeid(DDS_XTypes_TypeIdentifier &type_id, uint8_t kind, DDS_XTypes_LBound bound)
{
  if (kind == DDS_XTypes_TK_STRING8)
  {
    if (bound <= UINT8_MAX)
    {
      type_id._d = DDS_XTypes_TI_STRING8_SMALL;
      type_id._u.string_sdefn.bound = static_cast<DDS_XTypes_SBound>(bound);
    }
    else
    {
      type_id._d = DDS_XTypes_TI_STRING8_LARGE;
      type_id._u.string_ldefn.bound = bound;
    }
  }
  else
  {
    if (bound <= UINT8_MAX)
    {
      type_id._d = DDS_XTypes_TI_STRING16_SMALL;
      type_id._u.string_sdefn.bound = static_cast<DDS_XTypes_SBound>(bound);
    }
    else
    {
      type_id._d = DDS_XTypes_TI_STRING16_LARGE;
      type_id._u.string_ldefn.bound = bound;
    }
  }
}

static DDS_XTypes_BitBound valid_enum_bit_bound(uint32_t bit_bound)
{
  return static_cast<DDS_XTypes_BitBound>(1u + (bit_bound % 32u));
}

static DDS_XTypes_BitBound valid_bitmask_bit_bound(uint32_t bit_bound)
{
  return static_cast<DDS_XTypes_BitBound>(1u + (bit_bound % 64u));
}

static uint8_t primitive_kind(uint32_t flags)
{
  static const uint8_t primitives[] = {
    DDS_XTypes_TK_BOOLEAN,
    DDS_XTypes_TK_INT8,
    DDS_XTypes_TK_INT16,
    DDS_XTypes_TK_INT32,
    DDS_XTypes_TK_INT64,
    DDS_XTypes_TK_UINT8,
    DDS_XTypes_TK_UINT16,
    DDS_XTypes_TK_UINT32,
    DDS_XTypes_TK_UINT64,
    DDS_XTypes_TK_FLOAT32,
    DDS_XTypes_TK_FLOAT64,
    DDS_XTypes_TK_CHAR8,
    DDS_XTypes_TK_CHAR16,
    DDS_XTypes_TK_BYTE,
    DDS_XTypes_TK_FLOAT128
  };
  return primitives[flags % (sizeof(primitives) / sizeof(primitives[0]))];
}

static uint8_t normalized_kind(int proto_kind)
{
  switch (proto_kind)
  {
    case 1: return DDS_XTypes_TK_STRUCTURE;
    case 2: return DDS_XTypes_TK_UNION;
    case 3: return DDS_XTypes_TK_ALIAS;
    case 4: return DDS_XTypes_TK_ENUM;
    case 5: return DDS_XTypes_TK_BITMASK;
    case 6: return DDS_XTypes_TK_SEQUENCE;
    case 7: return DDS_XTypes_TK_ARRAY;
    case 8: return DDS_XTypes_TK_MAP;
    case 9: return DDS_XTypes_TK_BITSET;
    case 10: return DDS_XTypes_TK_STRING8;
    default: return DDS_XTypes_TK_INT32;
  }
}

static void set_hash_id(ddsi_type &type, uint32_t index)
{
  type.xt.kind = DDSI_TYPEID_KIND_COMPLETE;
  type.xt.id.x._d = DDS_XTypes_EK_COMPLETE;
  for (size_t n = 0; n < sizeof(type.xt.id.x._u.equivalence_hash); n++)
    type.xt.id.x._u.equivalence_hash[n] = static_cast<uint8_t>(index * 31u + n);
}

static void set_type_name(xt_type_detail &detail, const char *prefix, uint32_t index)
{
  char name[64];
  (void) snprintf(name, sizeof(name), "%s%u", prefix, index);
  ddsrt_strlcpy(detail.type_name, name, sizeof(detail.type_name));
}

static void set_member_name(xt_member_detail &detail, const char *prefix, uint32_t type_index, uint32_t member_index)
{
  char name[64];
  (void) snprintf(name, sizeof(name), "%s%u_%u", prefix, type_index, member_index);
  ddsrt_strlcpy(detail.name, name, sizeof(detail.name));
  ddsi_xt_get_namehash(detail.name_hash, detail.name);
}

static void set_hash_typeid(DDS_XTypes_TypeIdentifier &type_id, uint32_t index)
{
  type_id._d = DDS_XTypes_EK_COMPLETE;
  for (size_t n = 0; n < sizeof(type_id._u.equivalence_hash); n++)
    type_id._u.equivalence_hash[n] = static_cast<uint8_t>(0x80u + index * 17u + n);
}

static void set_annotation_value(DDS_XTypes_AnnotationParameterValue &value, int32_t v)
{
  value._d = DDS_XTypes_TK_INT32;
  value._u.int32_value = v;
}

static void init_annotation_storage(OwnedType &slot, uint32_t index)
{
  if (slot.annotations_initialized)
    return;

  (void) snprintf(slot.type_verbatim_text.data(), slot.type_verbatim_text.size(), "fuzz-type-%u", index);
  ddsrt_strlcpy(slot.type_verbatim.placement, "declaration", sizeof(slot.type_verbatim.placement));
  ddsrt_strlcpy(slot.type_verbatim.language, "text", sizeof(slot.type_verbatim.language));
  slot.type_verbatim.text = slot.type_verbatim_text.data();
  slot.type_builtin.verbatim = &slot.type_verbatim;

  set_hash_typeid(slot.type_custom.annotation_typeid, index);
  slot.type_custom.param_seq = nullptr;
  slot.type_custom_seq._maximum = 1;
  slot.type_custom_seq._length = 1;
  slot.type_custom_seq._buffer = &slot.type_custom;
  slot.type_custom_seq._release = false;

  (void) snprintf(slot.member_unit.data(), slot.member_unit.size(), "u%u", index);
  (void) snprintf(slot.member_hash_id.data(), slot.member_hash_id.size(), "h%u", index);
  set_annotation_value(slot.member_min, -static_cast<int32_t>(index + 1));
  set_annotation_value(slot.member_max, static_cast<int32_t>(index + 1));
  slot.member_builtin.unit = slot.member_unit.data();
  slot.member_builtin.min = &slot.member_min;
  slot.member_builtin.max = &slot.member_max;
  slot.member_builtin.hash_id = slot.member_hash_id.data();

  set_hash_typeid(slot.member_custom.annotation_typeid, index + 31u);
  slot.member_custom.param_seq = nullptr;
  slot.member_custom_seq._maximum = 1;
  slot.member_custom_seq._length = 1;
  slot.member_custom_seq._buffer = &slot.member_custom;
  slot.member_custom_seq._release = false;

  slot.annotations_initialized = true;
}

static void attach_type_annotations(OwnedType &slot, xt_applied_type_annotations &annotations, uint32_t flags, uint32_t index)
{
  if ((flags & (kTypeBuiltinAnnotationFlag | kTypeCustomAnnotationFlag)) == 0)
    return;

  init_annotation_storage(slot, index);
  if ((flags & kTypeBuiltinAnnotationFlag) != 0)
    annotations.ann_builtin = &slot.type_builtin;
  if ((flags & kTypeCustomAnnotationFlag) != 0)
    annotations.ann_custom = &slot.type_custom_seq;
}

static void attach_type_annotations(OwnedType &slot, xt_type_detail &detail, uint32_t flags, uint32_t index)
{
  attach_type_annotations(slot, detail.annotations, flags, index);
}

static void attach_member_annotations(OwnedType &slot, xt_applied_member_annotations &annotations, uint32_t flags, uint32_t index)
{
  if ((flags & (kMemberBuiltinAnnotationFlag | kMemberCustomAnnotationFlag)) == 0)
    return;

  init_annotation_storage(slot, index);
  if ((flags & kMemberBuiltinAnnotationFlag) != 0)
    annotations.ann_builtin = &slot.member_builtin;
  if ((flags & kMemberCustomAnnotationFlag) != 0)
    annotations.ann_custom = &slot.member_custom_seq;
}

static void attach_member_annotations(OwnedType &slot, xt_member_detail &detail, uint32_t flags, uint32_t index)
{
  attach_member_annotations(slot, detail.annotations, flags, index);
}

class Runtime {
public:
  explicit Runtime(bool allow_recursive_types)
  {
    ddsi_iid_init();
    // The thread states outlive the inputs: initializing them gives this
    // thread a slot with a cleanup handler that only goes away when the
    // thread terminates, and libFuzzer stops checking for leaks when an
    // input leaves memory allocated
    static bool thread_states_initialized = false;
    if (!thread_states_initialized)
    {
      ddsi_thread_states_init();
      thread_states_initialized = true;
    }

    thrst_ = ddsi_lookup_thread_state();
    assert(thrst_->state == DDSI_THREAD_STATE_LAZILY_CREATED);
    thrst_->state = DDSI_THREAD_STATE_ALIVE;

    memset(&gv_, 0, sizeof(gv_));
    ddsrt_atomic_stvoidp(&thrst_->gv, &gv_);
    ddsi_config_init_default(&gv_.config);
    gv_.config.transport_selector = DDSI_TRANS_NONE;
    gv_.config.allow_recursive_types = allow_recursive_types;
    ddsi_config_domain_init(&gv_, g_cfgst);
    dds_set_log_sink(null_log_sink, nullptr);
    dds_set_trace_sink(null_log_sink, nullptr);

    ddsi_init(&gv_, nullptr);
  }

  ~Runtime()
  {
    ddsi_fini(&gv_);
    ddsi_config_domain_fini(&gv_, g_cfgst);
    ddsrt_atomic_stvoidp(&thrst_->gv, nullptr);
    thrst_->state = DDSI_THREAD_STATE_LAZILY_CREATED;
    ddsi_iid_fini();
  }

  ddsi_domaingv *gv()
  {
    return &gv_;
  }

private:
  ddsi_domaingv gv_;
  ddsi_thread_state *thrst_ = nullptr;
};

class TypeGraph {
public:
  TypeGraph(ddsi_domaingv *gv, const fuzz_type_graph::FuzzMsg &msg)
    : gv_(gv)
  {
    const uint32_t n_types = bounded_count(msg.types_size(), kMaxTypes);
    if (n_types == 0)
      return;

    init_builtin(int32_type_, DDS_XTypes_TK_INT32);
    init_builtin(uint32_type_, DDS_XTypes_TK_UINT32);
    types_.resize(n_types);
    for (uint32_t n = 0; n < n_types; n++)
    {
      memset(&types_[n].type, 0, sizeof(types_[n].type));
      types_[n].type.gv = gv_;
      types_[n].type.refc = 1;
      types_[n].type.state = DDSI_TYPE_PARTIAL_RESOLVED;
      set_hash_id(types_[n].type, n + 1);
    }

    for (uint32_t n = 0; n < n_types; n++)
      build_type(n, msg.types(static_cast<int>(n)));

    root_ = select_root(msg.root(), n_types);
  }

  ddsi_type *root() const
  {
    return root_;
  }

  bool root_is_dds_top_level() const
  {
    return is_dds_top_level_type(root_);
  }

  static bool dds_top_level_type(const ddsi_type *type)
  {
    return is_dds_top_level_type(type);
  }

  std::vector<OwnedType> &types()
  {
    return types_;
  }

  std::vector<ddsi_type *> collection_types()
  {
    std::vector<ddsi_type *> out;
    for (OwnedType &slot : types_)
    {
      if (is_collection_type(&slot.type))
        out.push_back(&slot.type);
    }
    for (const std::unique_ptr<OwnedType> &wrapper : wrappers_)
    {
      if (is_collection_type(&wrapper->type))
        out.push_back(&wrapper->type);
    }
    return out;
  }

  ddsi_type *typeinfo_root(uint32_t selector)
  {
    if (((selector >> 16) & 3u) == 0 && is_dds_top_level_type(root_))
      return root_;

    std::vector<ddsi_type *> candidates;
    for (OwnedType &slot : types_)
    {
      if (is_dds_top_level_type(&slot.type) && contains_collection_dependency(&slot.type))
        candidates.push_back(&slot.type);
    }
    if (candidates.empty())
      return root_;
    return candidates[bounded_index(selector >> 18, static_cast<uint32_t>(candidates.size()))];
  }

  ddsi_type *type_at(uint32_t root, uint32_t offset)
  {
    if (types_.empty())
      return nullptr;
    return &types_[bounded_index(root + offset, static_cast<uint32_t>(types_.size()))].type;
  }

  ddsi_type *int32_type()
  {
    return &int32_type_;
  }

  dds_return_t validate() const
  {
    return validate(root_);
  }

  dds_return_t validate(const ddsi_type *type) const
  {
    if (type == nullptr)
      return DDS_RETCODE_BAD_PARAMETER;
    return ddsi_xt_validate(gv_, type);
  }

  void apply_graph_mutations(const fuzz_type_graph::FuzzMsg &msg)
  {
    const uint32_t n = bounded_count(msg.mutations_size(), kMaxMutations);
    for (uint32_t i = 0; i < n; i++)
    {
      const fuzz_type_graph::Mutation &mutation = msg.mutations(static_cast<int>(i));
      if (types_.empty())
        return;
      OwnedType &slot = types_[bounded_index(mutation.target(), static_cast<uint32_t>(types_.size()))];
      switch (static_cast<int>(mutation.kind()))
      {
        case 1:
          mutate_bad_type_flags(slot);
          break;
        case 2:
          mutate_bad_member_flags(slot);
          break;
        case 3:
          mutate_duplicate_member_id(slot);
          break;
        case 4:
          mutate_drop_indirection(slot);
          break;
        case 5:
          mutate_duplicate_enum_value(slot);
          break;
        case 6:
          mutate_bad_bitmask_position(slot);
          break;
        case fuzz_type_graph::MUTATION_EMPTY_ENUM_OR_BITMASK:
          mutate_empty_enum_or_bitmask(slot);
          break;
        case fuzz_type_graph::MUTATION_DUPLICATE_NAME_HASH:
          mutate_duplicate_name_hash(slot);
          break;
        case fuzz_type_graph::MUTATION_DUPLICATE_UNION_LABEL:
          mutate_duplicate_union_label(slot);
          break;
        case fuzz_type_graph::MUTATION_BAD_ARRAY_BOUND_SEQ:
          mutate_bad_array_bound_seq(slot);
          break;
        case fuzz_type_graph::MUTATION_BAD_BITSET_FIELD:
          mutate_bad_bitset_field(slot);
          break;
        case fuzz_type_graph::MUTATION_BAD_MAP_KEY:
          mutate_bad_map_key(slot);
          break;
        case fuzz_type_graph::MUTATION_BAD_COLLECTION_HEADER:
          mutate_bad_collection_header(slot);
          break;
        default:
          break;
      }
    }
  }

private:
  static bool contains_collection_dependency(const ddsi_type *type, uint32_t depth = 0)
  {
    if (type == nullptr || depth > kMaxTypes)
      return false;
    if (is_collection_type(type))
      return true;

    switch (type->xt._d)
    {
      case DDS_XTypes_TK_ALIAS:
        return contains_collection_dependency(type->xt._u.alias.related_type, depth + 1);
      case DDS_XTypes_TK_STRUCTURE:
        if (contains_collection_dependency(type->xt._u.structure.base_type, depth + 1))
          return true;
        for (uint32_t n = 0; n < type->xt._u.structure.members.length; n++)
          if (contains_collection_dependency(type->xt._u.structure.members.seq[n].type, depth + 1))
            return true;
        return false;
      case DDS_XTypes_TK_UNION:
        if (contains_collection_dependency(type->xt._u.union_type.disc_type, depth + 1))
          return true;
        for (uint32_t n = 0; n < type->xt._u.union_type.members.length; n++)
          if (contains_collection_dependency(type->xt._u.union_type.members.seq[n].type, depth + 1))
            return true;
        return false;
      default:
        return false;
    }
  }

  static void init_builtin(ddsi_type &type, uint8_t kind)
  {
    memset(&type, 0, sizeof(type));
    type.refc = 1;
    type.state = DDSI_TYPE_RESOLVED;
    type.xt._d = kind;
    type.xt.id.x._d = kind;
    type.xt.kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE;
  }

  ddsi_type *resolve_ref(uint32_t index)
  {
    if (types_.empty())
      return &int32_type_;
    return &types_[bounded_index(index, static_cast<uint32_t>(types_.size()))].type;
  }

  ddsi_type *resolve_acyclic_ref(uint32_t index, uint32_t owner_index)
  {
    if (owner_index == 0 || types_.empty())
      return &int32_type_;
    const uint32_t bounded = bounded_index(index, owner_index);
    return &types_[bounded].type;
  }

  std::unique_ptr<OwnedType> make_collection_wrapper(uint32_t wrap, ddsi_type *element, uint32_t flags, uint32_t bound, uint32_t index)
  {
    if (wrap == 0)
      return nullptr;
    std::unique_ptr<OwnedType> owned(new OwnedType());
    memset(&owned->type, 0, sizeof(owned->type));
    owned->type.gv = gv_;
    owned->type.refc = 1;
    owned->type.state = DDSI_TYPE_RESOLVED;
    owned->type.xt.kind = DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE;
    owned->type.xt.id.x._d = DDS_XTypes_TK_NONE;
    if (wrap == fuzz_type_graph::REF_ARRAY)
    {
      owned->type.xt._d = DDS_XTypes_TK_ARRAY;
      owned->type.xt._u.array.c.ek = DDS_XTypes_EK_COMPLETE;
      owned->type.xt._u.array.c.element_type = element;
      owned->type.xt._u.array.c.element_flags = valid_collection_flags(flags);
      set_array_bounds(*owned, bound, (flags & kTypeVariantFlag) != 0);
      set_type_name(owned->type.xt._u.array.c.detail, "FuzzArray", index);
      attach_type_annotations(*owned, owned->type.xt._u.array.c.detail, flags, index);
      attach_member_annotations(*owned, owned->type.xt._u.array.c.element_annotations, flags, index);
    }
    else if (wrap == fuzz_type_graph::REF_MAP)
    {
      owned->type.xt._d = DDS_XTypes_TK_MAP;
      owned->type.xt._u.map.c.ek = DDS_XTypes_EK_COMPLETE;
      owned->type.xt._u.map.key_type = &uint32_type_;
      owned->type.xt._u.map.c.element_type = element;
      owned->type.xt._u.map.key_flags = valid_collection_flags(flags >> 3);
      owned->type.xt._u.map.c.element_flags = valid_collection_flags(flags);
      owned->type.xt._u.map.bound = valid_bound(bound, (flags & kMemberUnboundedFlag) != 0);
      set_type_name(owned->type.xt._u.map.c.detail, "FuzzMap", index);
      attach_type_annotations(*owned, owned->type.xt._u.map.c.detail, flags, index);
      attach_member_annotations(*owned, owned->type.xt._u.map.c.element_annotations, flags, index);
      attach_member_annotations(*owned, owned->type.xt._u.map.key_annotations, flags >> 3, index);
    }
    else
    {
      owned->type.xt._d = DDS_XTypes_TK_SEQUENCE;
      owned->type.xt._u.seq.c.ek = DDS_XTypes_EK_COMPLETE;
      owned->type.xt._u.seq.c.element_type = element;
      owned->type.xt._u.seq.c.element_flags = valid_collection_flags(flags);
      owned->type.xt._u.seq.bound = valid_bound(bound, (flags & kMemberUnboundedFlag) != 0);
      set_type_name(owned->type.xt._u.seq.c.detail, "FuzzSeq", index);
      attach_type_annotations(*owned, owned->type.xt._u.seq.c.detail, flags, index);
      attach_member_annotations(*owned, owned->type.xt._u.seq.c.element_annotations, flags, index);
    }
    return owned;
  }

  ddsi_type *member_ref(const fuzz_type_graph::Member &member, uint32_t owner_index, uint32_t member_index)
  {
    const uint32_t wrap = static_cast<uint32_t>(member.wrap()) % 4u;
    ddsi_type *type = wrap == 0 ? resolve_acyclic_ref(member.type(), owner_index) : resolve_ref(member.type());
    std::unique_ptr<OwnedType> wrapper = make_collection_wrapper(wrap, type, member.flags(), member.id() + member_index, owner_index * kMaxMembers + member_index);
    if (wrapper == nullptr)
      return type;
    ddsi_type *wrapped = &wrapper->type;
    wrappers_.push_back(std::move(wrapper));
    return wrapped;
  }

  static bool is_dds_top_level_type(const ddsi_type *type)
  {
    for (uint32_t depth = 0; type != nullptr && depth <= kMaxTypes; depth++)
    {
      if (type->xt._d != DDS_XTypes_TK_ALIAS)
        return type->xt._d == DDS_XTypes_TK_STRUCTURE || type->xt._d == DDS_XTypes_TK_UNION;
      type = type->xt._u.alias.related_type;
    }
    return false;
  }

  ddsi_type *select_root(uint32_t selector, uint32_t n_types)
  {
    ddsi_type *raw = &types_[bounded_index(selector, n_types)].type;
    if (((selector >> 8) & kRawRootSelectorMask) == 0)
      return raw;

    uint32_t n_top_level = 0;
    for (const OwnedType &slot : types_)
    {
      if (is_dds_top_level_type(&slot.type))
        n_top_level++;
    }
    if (n_top_level == 0)
      return raw;

    uint32_t selected = bounded_index(selector >> 12, n_top_level);
    for (OwnedType &slot : types_)
    {
      if (!is_dds_top_level_type(&slot.type))
        continue;
      if (selected-- == 0)
        return &slot.type;
    }
    return raw;
  }

  void build_type(uint32_t index, const fuzz_type_graph::Type &model)
  {
    OwnedType &slot = types_[index];
    ddsi_type &type = slot.type;
    uint8_t kind = normalized_kind(static_cast<int>(model.kind()));
    if (kind == DDS_XTypes_TK_INT32)
      kind = primitive_kind(model.flags());
    type.xt._d = kind;

    switch (kind)
    {
      case DDS_XTypes_TK_BOOLEAN:
      case DDS_XTypes_TK_INT8:
      case DDS_XTypes_TK_INT16:
      case DDS_XTypes_TK_INT32:
      case DDS_XTypes_TK_INT64:
      case DDS_XTypes_TK_UINT8:
      case DDS_XTypes_TK_UINT16:
      case DDS_XTypes_TK_UINT32:
      case DDS_XTypes_TK_UINT64:
      case DDS_XTypes_TK_FLOAT32:
      case DDS_XTypes_TK_FLOAT64:
      case DDS_XTypes_TK_CHAR8:
      case DDS_XTypes_TK_CHAR16:
      case DDS_XTypes_TK_BYTE:
      case DDS_XTypes_TK_FLOAT128:
        type.xt.id.x._d = kind;
        type.xt.kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE;
        break;
      case DDS_XTypes_TK_STRING8:
      case DDS_XTypes_TK_STRING16:
      {
        const DDS_XTypes_LBound bound = valid_bound(model.bound(), (model.flags() & kTypeVariantFlag) != 0);
        if ((model.flags() & 1u) != 0)
        {
          type.xt._d = DDS_XTypes_TK_STRING16;
          type.xt._u.str16.bound = bound;
        }
        else
        {
          type.xt._d = DDS_XTypes_TK_STRING8;
          type.xt._u.str8.bound = bound;
        }
        memset(&type.xt.id.x, 0, sizeof(type.xt.id.x));
        set_string_typeid(type.xt.id.x, type.xt._d, bound);
        type.xt.kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE;
        break;
      }
      case DDS_XTypes_TK_STRUCTURE:
        build_struct(index, model, slot);
        break;
      case DDS_XTypes_TK_UNION:
        build_union(index, model, slot);
        break;
      case DDS_XTypes_TK_ALIAS:
        type.xt._u.alias.flags = 0;
        type.xt._u.alias.related_flags = 0;
        type.xt._u.alias.related_type = resolve_acyclic_ref(model.related_type(), index);
        set_type_name(type.xt._u.alias.detail, "FuzzAlias", index);
        attach_type_annotations(slot, type.xt._u.alias.detail, model.flags(), index);
        break;
      case DDS_XTypes_TK_ENUM:
        build_enum(index, model, slot);
        break;
      case DDS_XTypes_TK_BITMASK:
        build_bitmask(index, model, slot);
        break;
      case DDS_XTypes_TK_BITSET:
        build_bitset(index, model, slot);
        break;
      case DDS_XTypes_TK_SEQUENCE:
        type.xt.kind = DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE;
        type.xt._u.seq.c.ek = DDS_XTypes_EK_COMPLETE;
        type.xt._u.seq.c.element_type = resolve_acyclic_ref(model.related_type(), index);
        type.xt._u.seq.c.element_flags = valid_collection_flags(model.flags());
        type.xt._u.seq.bound = valid_bound(model.bound(), (model.flags() & kTypeVariantFlag) != 0);
        set_type_name(type.xt._u.seq.c.detail, "FuzzSeq", index);
        attach_type_annotations(slot, type.xt._u.seq.c.detail, model.flags(), index);
        attach_member_annotations(slot, type.xt._u.seq.c.element_annotations, model.flags(), index);
        break;
      case DDS_XTypes_TK_ARRAY:
        type.xt.kind = DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE;
        type.xt._u.array.c.ek = DDS_XTypes_EK_COMPLETE;
        type.xt._u.array.c.element_type = resolve_acyclic_ref(model.related_type(), index);
        type.xt._u.array.c.element_flags = valid_collection_flags(model.flags());
        set_array_bounds(slot, model.bound(), (model.flags() & kTypeVariantFlag) != 0);
        set_type_name(type.xt._u.array.c.detail, "FuzzArray", index);
        attach_type_annotations(slot, type.xt._u.array.c.detail, model.flags(), index);
        attach_member_annotations(slot, type.xt._u.array.c.element_annotations, model.flags(), index);
        break;
      case DDS_XTypes_TK_MAP:
        type.xt.kind = DDSI_TYPEID_KIND_PLAIN_COLLECTION_COMPLETE;
        type.xt._u.map.c.ek = DDS_XTypes_EK_COMPLETE;
        type.xt._u.map.key_type =
          (model.flags() & kUseExternalTypeRefFlag) != 0 ?
          resolve_acyclic_ref(model.key_type(), index) : &uint32_type_;
        type.xt._u.map.c.element_type = resolve_acyclic_ref(model.related_type(), index);
        type.xt._u.map.key_flags = valid_collection_flags(model.flags());
        type.xt._u.map.c.element_flags = valid_collection_flags(model.flags() >> 3);
        type.xt._u.map.bound = valid_bound(model.bound(), (model.flags() & kTypeVariantFlag) != 0);
        set_type_name(type.xt._u.map.c.detail, "FuzzMap", index);
        attach_type_annotations(slot, type.xt._u.map.c.detail, model.flags(), index);
        attach_member_annotations(slot, type.xt._u.map.c.element_annotations, model.flags(), index);
        attach_member_annotations(slot, type.xt._u.map.key_annotations, model.flags() >> 3, index);
        break;
      default:
        type.xt._d = DDS_XTypes_TK_INT32;
        type.xt.id.x._d = DDS_XTypes_TK_INT32;
        type.xt.kind = DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE;
        break;
    }
  }

  void build_struct(uint32_t index, const fuzz_type_graph::Type &model, OwnedType &slot)
  {
    ddsi_type &type = slot.type;
    type.xt._u.structure.flags = valid_aggregate_flags(model.flags());
    if ((model.flags() & kUseExternalTypeRefFlag) != 0)
      type.xt._u.structure.base_type = resolve_acyclic_ref(model.base_type(), index);
    set_type_name(type.xt._u.structure.detail, "FuzzStruct", index);
    attach_type_annotations(slot, type.xt._u.structure.detail, model.flags(), index);
    const uint32_t n_members = bounded_count(model.members_size(), kMaxMembers);
    slot.struct_members.resize(n_members);
    for (uint32_t n = 0; n < n_members; n++)
    {
      const fuzz_type_graph::Member &src = model.members(static_cast<int>(n));
      xt_struct_member &dst = slot.struct_members[n];
      memset(&dst, 0, sizeof(dst));
      dst.id = src.id() % 0x0fffffffu;
      dst.flags = valid_struct_member_flags(src.flags());
      dst.type = member_ref(src, index, n);
      set_member_name(dst.detail, "m", index, n);
      attach_member_annotations(slot, dst.detail, src.flags(), index);
    }
    type.xt._u.structure.members.length = n_members;
    type.xt._u.structure.members.seq = slot.struct_members.data();
  }

  void build_union(uint32_t index, const fuzz_type_graph::Type &model, OwnedType &slot)
  {
    ddsi_type &type = slot.type;
    type.xt._u.union_type.flags = valid_aggregate_flags(model.flags());
    type.xt._u.union_type.disc_type =
      (model.flags() & kUseExternalTypeRefFlag) != 0 ?
      resolve_acyclic_ref(model.discriminator_type(), index) : &int32_type_;
    type.xt._u.union_type.disc_flags = DDS_XTypes_TRY_CONSTRUCT1;
    if ((model.flags() & kTypeVariantFlag) != 0)
      type.xt._u.union_type.disc_flags |= DDS_XTypes_IS_KEY;
    set_type_name(type.xt._u.union_type.detail, "FuzzUnion", index);
    attach_type_annotations(slot, type.xt._u.union_type.detail, model.flags(), index);
    attach_type_annotations(slot, type.xt._u.union_type.disc_annotations, model.flags(), index);
    const uint32_t n_members = bounded_count(model.members_size(), kMaxMembers);
    slot.union_members.resize(n_members);
    slot.union_labels.resize(n_members);
    bool has_default = false;
    for (uint32_t n = 0; n < n_members; n++)
    {
      const fuzz_type_graph::Member &src = model.members(static_cast<int>(n));
      xt_union_member &dst = slot.union_members[n];
      memset(&dst, 0, sizeof(dst));
      dst.id = src.id() % 0x0fffffffu;
      dst.flags = valid_union_member_flags(src.flags());
      if ((dst.flags & DDS_XTypes_IS_DEFAULT) != 0)
      {
        if (has_default)
          dst.flags &= static_cast<DDS_XTypes_UnionMemberFlag>(~DDS_XTypes_IS_DEFAULT);
        has_default = true;
      }
      dst.type = member_ref(src, index, n);
      const uint32_t n_labels = std::max<uint32_t>(1, bounded_count(src.labels_size(), kMaxValues));
      slot.union_labels[n].resize(n_labels);
      for (uint32_t i = 0; i < n_labels; i++)
        slot.union_labels[n][i] = i < static_cast<uint32_t>(src.labels_size()) ? src.labels(static_cast<int>(i)).value() : static_cast<int32_t>(n);
      dst.label_seq._maximum = n_labels;
      dst.label_seq._length = n_labels;
      dst.label_seq._buffer = slot.union_labels[n].data();
      dst.label_seq._release = false;
      set_member_name(dst.detail, "u", index, n);
      attach_member_annotations(slot, dst.detail, src.flags(), index);
    }
    type.xt._u.union_type.members.length = n_members;
    type.xt._u.union_type.members.seq = slot.union_members.data();
  }

  void build_enum(uint32_t index, const fuzz_type_graph::Type &model, OwnedType &slot)
  {
    ddsi_type &type = slot.type;
    type.xt._u.enum_type.flags = valid_enum_flags(model.flags());
    type.xt._u.enum_type.bit_bound = valid_enum_bit_bound(model.bit_bound());
    set_type_name(type.xt._u.enum_type.detail, "FuzzEnum", index);
    attach_type_annotations(slot, type.xt._u.enum_type.detail, model.flags(), index);
    const uint32_t n_literals = std::max<uint32_t>(1, bounded_count(model.values_size(), kMaxValues));
    slot.enum_literals.resize(n_literals);
    for (uint32_t n = 0; n < n_literals; n++)
    {
      xt_enum_literal &literal = slot.enum_literals[n];
      memset(&literal, 0, sizeof(literal));
      literal.value = n < static_cast<uint32_t>(model.values_size()) ? model.values(static_cast<int>(n)).value() : static_cast<int32_t>(n);
      literal.flags = 0;
      set_member_name(literal.detail, "e", index, n);
      attach_member_annotations(slot, literal.detail, model.flags() >> n, index);
    }
    type.xt._u.enum_type.literals.length = n_literals;
    type.xt._u.enum_type.literals.seq = slot.enum_literals.data();
  }

  void build_bitmask(uint32_t index, const fuzz_type_graph::Type &model, OwnedType &slot)
  {
    ddsi_type &type = slot.type;
    type.xt._u.bitmask.flags = valid_enum_flags(model.flags());
    type.xt._u.bitmask.bit_bound = valid_bitmask_bit_bound(model.bit_bound());
    set_type_name(type.xt._u.bitmask.detail, "FuzzBitmask", index);
    attach_type_annotations(slot, type.xt._u.bitmask.detail, model.flags(), index);
    const uint32_t n_flags = std::max<uint32_t>(1, bounded_count(model.values_size(), kMaxValues));
    slot.bitflags.resize(n_flags);
    for (uint32_t n = 0; n < n_flags; n++)
    {
      xt_bitflag &flag = slot.bitflags[n];
      memset(&flag, 0, sizeof(flag));
      uint32_t position = n < static_cast<uint32_t>(model.values_size()) ? static_cast<uint32_t>(model.values(static_cast<int>(n)).value()) : n;
      flag.position = static_cast<uint16_t>(position % type.xt._u.bitmask.bit_bound);
      flag.flags = 0;
      set_member_name(flag.detail, "b", index, n);
      attach_member_annotations(slot, flag.detail, model.flags() >> n, index);
    }
    type.xt._u.bitmask.bitflags.length = n_flags;
    type.xt._u.bitmask.bitflags.seq = slot.bitflags.data();
  }

  static DDS_XTypes_TypeKind valid_bitfield_holder_type(uint32_t selector)
  {
    static const DDS_XTypes_TypeKind holders[] = {
      DDS_XTypes_TK_UINT8,
      DDS_XTypes_TK_UINT16,
      DDS_XTypes_TK_UINT32,
      DDS_XTypes_TK_UINT64
    };
    return holders[selector % (sizeof(holders) / sizeof(holders[0]))];
  }

  void build_bitset(uint32_t index, const fuzz_type_graph::Type &model, OwnedType &slot)
  {
    ddsi_type &type = slot.type;
    type.xt._u.bitset.flags = 0;
    set_type_name(type.xt._u.bitset.detail, "FuzzBitset", index);
    attach_type_annotations(slot, type.xt._u.bitset.detail, model.flags(), index);
    const uint32_t n_fields = std::max<uint32_t>(1, bounded_count(model.values_size(), kMaxValues));
    slot.bitfields.resize(n_fields);
    uint16_t position = 0;
    for (uint32_t n = 0; n < n_fields; n++)
    {
      xt_bitfield &field = slot.bitfields[n];
      memset(&field, 0, sizeof(field));
      const uint32_t value =
        n < static_cast<uint32_t>(model.values_size()) ? static_cast<uint32_t>(model.values(static_cast<int>(n)).value()) : n;
      field.position = static_cast<uint16_t>(position + (value & 1u));
      field.flags = 0;
      field.bitcount = static_cast<uint8_t>(1u + ((value >> 1) % 8u));
      field.holder_type = valid_bitfield_holder_type(value >> 4);
      position = static_cast<uint16_t>(field.position + field.bitcount);
      set_member_name(field.detail, "bf", index, n);
      attach_member_annotations(slot, field.detail, model.flags() >> n, index);
    }
    type.xt._u.bitset.fields.length = n_fields;
    type.xt._u.bitset.fields.seq = slot.bitfields.data();
  }

  static void mutate_bad_type_flags(OwnedType &slot)
  {
    switch (slot.type.xt._d)
    {
      case DDS_XTypes_TK_STRUCTURE:
        slot.type.xt._u.structure.flags |= 0x8000u;
        break;
      case DDS_XTypes_TK_UNION:
        slot.type.xt._u.union_type.flags |= 0x8000u;
        break;
      case DDS_XTypes_TK_ENUM:
        slot.type.xt._u.enum_type.flags |= 0x8000u;
        break;
      case DDS_XTypes_TK_BITMASK:
        slot.type.xt._u.bitmask.flags |= 0x8000u;
        break;
      case DDS_XTypes_TK_BITSET:
        slot.type.xt._u.bitset.flags |= 0x8000u;
        break;
      case DDS_XTypes_TK_ALIAS:
        slot.type.xt._u.alias.flags |= 0x8000u;
        break;
      case DDS_XTypes_TK_SEQUENCE:
        slot.type.xt._u.seq.c.flags |= 0x8000u;
        break;
      case DDS_XTypes_TK_ARRAY:
        slot.type.xt._u.array.c.flags |= 0x8000u;
        break;
      case DDS_XTypes_TK_MAP:
        slot.type.xt._u.map.c.flags |= 0x8000u;
        break;
      default:
        break;
    }
  }

  static void mutate_bad_member_flags(OwnedType &slot)
  {
    if (slot.type.xt._d == DDS_XTypes_TK_STRUCTURE && slot.type.xt._u.structure.members.length > 0)
      slot.type.xt._u.structure.members.seq[0].flags |= 0x8000u;
    else if (slot.type.xt._d == DDS_XTypes_TK_UNION && slot.type.xt._u.union_type.members.length > 0)
      slot.type.xt._u.union_type.members.seq[0].flags |= 0x8000u;
    else if (slot.type.xt._d == DDS_XTypes_TK_SEQUENCE)
      slot.type.xt._u.seq.c.element_flags |= 0x8000u;
    else if (slot.type.xt._d == DDS_XTypes_TK_ARRAY)
      slot.type.xt._u.array.c.element_flags |= 0x8000u;
    else if (slot.type.xt._d == DDS_XTypes_TK_MAP)
      slot.type.xt._u.map.c.element_flags |= 0x8000u;
    else if (slot.type.xt._d == DDS_XTypes_TK_BITSET && slot.type.xt._u.bitset.fields.length > 0)
      slot.type.xt._u.bitset.fields.seq[0].flags |= 0x8000u;
  }

  static void mutate_duplicate_member_id(OwnedType &slot)
  {
    if (slot.type.xt._d == DDS_XTypes_TK_STRUCTURE && slot.type.xt._u.structure.members.length > 1)
      slot.type.xt._u.structure.members.seq[1].id = slot.type.xt._u.structure.members.seq[0].id;
    else if (slot.type.xt._d == DDS_XTypes_TK_UNION && slot.type.xt._u.union_type.members.length > 1)
      slot.type.xt._u.union_type.members.seq[1].id = slot.type.xt._u.union_type.members.seq[0].id;
  }

  static void mutate_drop_indirection(OwnedType &slot)
  {
    if (slot.type.xt._d != DDS_XTypes_TK_STRUCTURE || slot.type.xt._u.structure.members.length == 0)
      return;
    xt_struct_member &member = slot.type.xt._u.structure.members.seq[0];
    member.flags &= static_cast<DDS_XTypes_StructMemberFlag>(~(DDS_XTypes_IS_EXTERNAL | DDS_XTypes_IS_OPTIONAL));
    if (member.type && member.type->xt._d == DDS_XTypes_TK_SEQUENCE)
      member.type = member.type->xt._u.seq.c.element_type;
    else if (member.type && member.type->xt._d == DDS_XTypes_TK_ARRAY)
      member.type = member.type->xt._u.array.c.element_type;
  }

  static void mutate_duplicate_enum_value(OwnedType &slot)
  {
    if (slot.type.xt._d == DDS_XTypes_TK_ENUM && slot.type.xt._u.enum_type.literals.length > 1)
      slot.type.xt._u.enum_type.literals.seq[1].value = slot.type.xt._u.enum_type.literals.seq[0].value;
  }

  static void mutate_bad_bitmask_position(OwnedType &slot)
  {
    if (slot.type.xt._d == DDS_XTypes_TK_BITMASK && slot.type.xt._u.bitmask.bitflags.length > 0)
      slot.type.xt._u.bitmask.bitflags.seq[0].position = slot.type.xt._u.bitmask.bit_bound;
  }

  static void mutate_empty_enum_or_bitmask(OwnedType &slot)
  {
    if (slot.type.xt._d == DDS_XTypes_TK_ENUM)
      slot.type.xt._u.enum_type.literals.length = 0;
    else if (slot.type.xt._d == DDS_XTypes_TK_BITMASK)
      slot.type.xt._u.bitmask.bitflags.length = 0;
  }

  static void duplicate_name_hash(xt_member_detail &dst, const xt_member_detail &src)
  {
    memcpy(dst.name_hash, src.name_hash, sizeof(dst.name_hash));
  }

  static void mutate_duplicate_name_hash(OwnedType &slot)
  {
    switch (slot.type.xt._d)
    {
      case DDS_XTypes_TK_STRUCTURE:
        if (slot.type.xt._u.structure.members.length > 1)
          duplicate_name_hash(slot.type.xt._u.structure.members.seq[1].detail, slot.type.xt._u.structure.members.seq[0].detail);
        break;
      case DDS_XTypes_TK_UNION:
        if (slot.type.xt._u.union_type.members.length > 1)
          duplicate_name_hash(slot.type.xt._u.union_type.members.seq[1].detail, slot.type.xt._u.union_type.members.seq[0].detail);
        break;
      case DDS_XTypes_TK_ENUM:
        if (slot.type.xt._u.enum_type.literals.length > 1)
          duplicate_name_hash(slot.type.xt._u.enum_type.literals.seq[1].detail, slot.type.xt._u.enum_type.literals.seq[0].detail);
        break;
      case DDS_XTypes_TK_BITMASK:
        if (slot.type.xt._u.bitmask.bitflags.length > 1)
          duplicate_name_hash(slot.type.xt._u.bitmask.bitflags.seq[1].detail, slot.type.xt._u.bitmask.bitflags.seq[0].detail);
        break;
      case DDS_XTypes_TK_BITSET:
        if (slot.type.xt._u.bitset.fields.length > 1)
          duplicate_name_hash(slot.type.xt._u.bitset.fields.seq[1].detail, slot.type.xt._u.bitset.fields.seq[0].detail);
        break;
      default:
        break;
    }
  }

  static void mutate_duplicate_union_label(OwnedType &slot)
  {
    if (slot.type.xt._d == DDS_XTypes_TK_UNION &&
        slot.type.xt._u.union_type.members.length > 1 &&
        slot.type.xt._u.union_type.members.seq[0].label_seq._length > 0 &&
        slot.type.xt._u.union_type.members.seq[1].label_seq._length > 0)
      slot.type.xt._u.union_type.members.seq[1].label_seq._buffer[0] =
        slot.type.xt._u.union_type.members.seq[0].label_seq._buffer[0];
  }

  static void mutate_bad_array_bound_seq(OwnedType &slot)
  {
    if (slot.type.xt._d == DDS_XTypes_TK_ARRAY)
      slot.type.xt._u.array.bounds._length = 0;
  }

  static void mutate_bad_bitset_field(OwnedType &slot)
  {
    if (slot.type.xt._d == DDS_XTypes_TK_BITSET && slot.type.xt._u.bitset.fields.length > 0)
    {
      slot.type.xt._u.bitset.fields.seq[0].bitcount = 0;
      slot.type.xt._u.bitset.fields.seq[0].holder_type = DDS_XTypes_TK_STRING8;
      if (slot.type.xt._u.bitset.fields.length > 1)
        slot.type.xt._u.bitset.fields.seq[1].position = slot.type.xt._u.bitset.fields.seq[0].position;
    }
  }

  static void mutate_bad_map_key(OwnedType &slot)
  {
    if (slot.type.xt._d == DDS_XTypes_TK_MAP)
    {
      slot.type.xt._u.map.key_flags |= DDS_XTypes_IS_KEY;
      slot.type.xt._u.map.key_type = &slot.type;
    }
  }

  static void mutate_bad_collection_header(OwnedType &slot)
  {
    switch (slot.type.xt._d)
    {
      case DDS_XTypes_TK_SEQUENCE:
        slot.type.xt._u.seq.c.flags |= 0x8000u;
        break;
      case DDS_XTypes_TK_ARRAY:
        slot.type.xt._u.array.c.flags |= 0x8000u;
        break;
      case DDS_XTypes_TK_MAP:
        slot.type.xt._u.map.c.flags |= 0x8000u;
        break;
      default:
        break;
    }
  }

  ddsi_domaingv *gv_;
  std::vector<OwnedType> types_;
  std::vector<std::unique_ptr<OwnedType>> wrappers_;
  ddsi_type int32_type_;
  ddsi_type uint32_type_;
  ddsi_type *root_ = nullptr;
};

static void mutate_stale_typeobject_hash(DDS_XTypes_TypeObject &type_object)
{
  if (type_object._d == DDS_XTypes_EK_COMPLETE)
  {
    switch (type_object._u.complete._d)
    {
      case DDS_XTypes_TK_STRUCTURE:
        type_object._u.complete._u.struct_type.header.detail.type_name[0] ^= 1;
        break;
      case DDS_XTypes_TK_UNION:
        type_object._u.complete._u.union_type.header.detail.type_name[0] ^= 1;
        break;
      case DDS_XTypes_TK_ALIAS:
        type_object._u.complete._u.alias_type.header.detail.type_name[0] ^= 1;
        break;
      case DDS_XTypes_TK_ENUM:
        if (type_object._u.complete._u.enumerated_type.literal_seq._length > 0)
          type_object._u.complete._u.enumerated_type.literal_seq._buffer[0].common.value ^= 1;
        break;
      case DDS_XTypes_TK_BITMASK:
        type_object._u.complete._u.bitmask_type.header.common.bit_bound ^= 1;
        break;
      case DDS_XTypes_TK_BITSET:
        type_object._u.complete._u.bitset_type.bitset_flags ^= 0x8000u;
        break;
      default:
        break;
    }
  }
  else if (type_object._d == DDS_XTypes_EK_MINIMAL)
  {
    switch (type_object._u.minimal._d)
    {
      case DDS_XTypes_TK_STRUCTURE:
        if (type_object._u.minimal._u.struct_type.member_seq._length > 0)
          type_object._u.minimal._u.struct_type.member_seq._buffer[0].detail.name_hash[0] ^= 1;
        break;
      case DDS_XTypes_TK_UNION:
        if (type_object._u.minimal._u.union_type.member_seq._length > 0)
          type_object._u.minimal._u.union_type.member_seq._buffer[0].detail.name_hash[0] ^= 1;
        break;
      case DDS_XTypes_TK_ENUM:
        if (type_object._u.minimal._u.enumerated_type.literal_seq._length > 0)
          type_object._u.minimal._u.enumerated_type.literal_seq._buffer[0].common.value ^= 1;
        break;
      case DDS_XTypes_TK_BITMASK:
        type_object._u.minimal._u.bitmask_type.header.common.bit_bound ^= 1;
        break;
      case DDS_XTypes_TK_BITSET:
        type_object._u.minimal._u.bitset_type.bitset_flags ^= 0x8000u;
        break;
      default:
        break;
    }
  }
}

static bool typeobject_mutation(int kind)
{
  switch (kind)
  {
    case fuzz_type_graph::MUTATION_STALE_TYPEOBJECT_HASH:
    case fuzz_type_graph::MUTATION_EMPTY_ENUM_OR_BITMASK:
    case fuzz_type_graph::MUTATION_DUPLICATE_NAME_HASH:
    case fuzz_type_graph::MUTATION_DUPLICATE_UNION_LABEL:
    case fuzz_type_graph::MUTATION_BAD_ARRAY_BOUND_SEQ:
    case fuzz_type_graph::MUTATION_BAD_BITSET_FIELD:
    case fuzz_type_graph::MUTATION_BAD_MAP_KEY:
    case fuzz_type_graph::MUTATION_BAD_COLLECTION_HEADER:
      return true;
    default:
      return false;
  }
}

static void mutate_empty_enum_or_bitmask(DDS_XTypes_TypeObject &type_object)
{
  if (type_object._d == DDS_XTypes_EK_COMPLETE)
  {
    if (type_object._u.complete._d == DDS_XTypes_TK_ENUM)
      type_object._u.complete._u.enumerated_type.literal_seq._length = 0;
    else if (type_object._u.complete._d == DDS_XTypes_TK_BITMASK)
      type_object._u.complete._u.bitmask_type.flag_seq._length = 0;
  }
  else if (type_object._d == DDS_XTypes_EK_MINIMAL)
  {
    if (type_object._u.minimal._d == DDS_XTypes_TK_ENUM)
      type_object._u.minimal._u.enumerated_type.literal_seq._length = 0;
    else if (type_object._u.minimal._d == DDS_XTypes_TK_BITMASK)
      type_object._u.minimal._u.bitmask_type.flag_seq._length = 0;
  }
}

static void mutate_duplicate_name_hash(DDS_XTypes_TypeObject &type_object)
{
  if (type_object._d == DDS_XTypes_EK_COMPLETE)
  {
    switch (type_object._u.complete._d)
    {
      case DDS_XTypes_TK_STRUCTURE:
        if (type_object._u.complete._u.struct_type.member_seq._length > 1)
          ddsrt_strlcpy(type_object._u.complete._u.struct_type.member_seq._buffer[1].detail.name,
            type_object._u.complete._u.struct_type.member_seq._buffer[0].detail.name,
            sizeof(type_object._u.complete._u.struct_type.member_seq._buffer[1].detail.name));
        break;
      case DDS_XTypes_TK_UNION:
        if (type_object._u.complete._u.union_type.member_seq._length > 1)
          ddsrt_strlcpy(type_object._u.complete._u.union_type.member_seq._buffer[1].detail.name,
            type_object._u.complete._u.union_type.member_seq._buffer[0].detail.name,
            sizeof(type_object._u.complete._u.union_type.member_seq._buffer[1].detail.name));
        break;
      case DDS_XTypes_TK_ENUM:
        if (type_object._u.complete._u.enumerated_type.literal_seq._length > 1)
          ddsrt_strlcpy(type_object._u.complete._u.enumerated_type.literal_seq._buffer[1].detail.name,
            type_object._u.complete._u.enumerated_type.literal_seq._buffer[0].detail.name,
            sizeof(type_object._u.complete._u.enumerated_type.literal_seq._buffer[1].detail.name));
        break;
      case DDS_XTypes_TK_BITMASK:
        if (type_object._u.complete._u.bitmask_type.flag_seq._length > 1)
          ddsrt_strlcpy(type_object._u.complete._u.bitmask_type.flag_seq._buffer[1].detail.name,
            type_object._u.complete._u.bitmask_type.flag_seq._buffer[0].detail.name,
            sizeof(type_object._u.complete._u.bitmask_type.flag_seq._buffer[1].detail.name));
        break;
      case DDS_XTypes_TK_BITSET:
        if (type_object._u.complete._u.bitset_type.field_seq._length > 1)
          ddsrt_strlcpy(type_object._u.complete._u.bitset_type.field_seq._buffer[1].detail.name,
            type_object._u.complete._u.bitset_type.field_seq._buffer[0].detail.name,
            sizeof(type_object._u.complete._u.bitset_type.field_seq._buffer[1].detail.name));
        break;
      default:
        break;
    }
  }
  else if (type_object._d == DDS_XTypes_EK_MINIMAL)
  {
    switch (type_object._u.minimal._d)
    {
      case DDS_XTypes_TK_STRUCTURE:
        if (type_object._u.minimal._u.struct_type.member_seq._length > 1)
          memcpy(type_object._u.minimal._u.struct_type.member_seq._buffer[1].detail.name_hash,
            type_object._u.minimal._u.struct_type.member_seq._buffer[0].detail.name_hash,
            sizeof(type_object._u.minimal._u.struct_type.member_seq._buffer[1].detail.name_hash));
        break;
      case DDS_XTypes_TK_UNION:
        if (type_object._u.minimal._u.union_type.member_seq._length > 1)
          memcpy(type_object._u.minimal._u.union_type.member_seq._buffer[1].detail.name_hash,
            type_object._u.minimal._u.union_type.member_seq._buffer[0].detail.name_hash,
            sizeof(type_object._u.minimal._u.union_type.member_seq._buffer[1].detail.name_hash));
        break;
      case DDS_XTypes_TK_ENUM:
        if (type_object._u.minimal._u.enumerated_type.literal_seq._length > 1)
          memcpy(type_object._u.minimal._u.enumerated_type.literal_seq._buffer[1].detail.name_hash,
            type_object._u.minimal._u.enumerated_type.literal_seq._buffer[0].detail.name_hash,
            sizeof(type_object._u.minimal._u.enumerated_type.literal_seq._buffer[1].detail.name_hash));
        break;
      case DDS_XTypes_TK_BITMASK:
        if (type_object._u.minimal._u.bitmask_type.flag_seq._length > 1)
          memcpy(type_object._u.minimal._u.bitmask_type.flag_seq._buffer[1].detail.name_hash,
            type_object._u.minimal._u.bitmask_type.flag_seq._buffer[0].detail.name_hash,
            sizeof(type_object._u.minimal._u.bitmask_type.flag_seq._buffer[1].detail.name_hash));
        break;
      case DDS_XTypes_TK_BITSET:
        if (type_object._u.minimal._u.bitset_type.field_seq._length > 1)
          memcpy(type_object._u.minimal._u.bitset_type.field_seq._buffer[1].name_hash,
            type_object._u.minimal._u.bitset_type.field_seq._buffer[0].name_hash,
            sizeof(type_object._u.minimal._u.bitset_type.field_seq._buffer[1].name_hash));
        break;
      default:
        break;
    }
  }
}

static void mutate_duplicate_union_label(DDS_XTypes_TypeObject &type_object)
{
  if (type_object._d == DDS_XTypes_EK_COMPLETE && type_object._u.complete._d == DDS_XTypes_TK_UNION &&
      type_object._u.complete._u.union_type.member_seq._length > 1 &&
      type_object._u.complete._u.union_type.member_seq._buffer[0].common.label_seq._length > 0 &&
      type_object._u.complete._u.union_type.member_seq._buffer[1].common.label_seq._length > 0)
    type_object._u.complete._u.union_type.member_seq._buffer[1].common.label_seq._buffer[0] =
      type_object._u.complete._u.union_type.member_seq._buffer[0].common.label_seq._buffer[0];
  else if (type_object._d == DDS_XTypes_EK_MINIMAL && type_object._u.minimal._d == DDS_XTypes_TK_UNION &&
      type_object._u.minimal._u.union_type.member_seq._length > 1 &&
      type_object._u.minimal._u.union_type.member_seq._buffer[0].common.label_seq._length > 0 &&
      type_object._u.minimal._u.union_type.member_seq._buffer[1].common.label_seq._length > 0)
    type_object._u.minimal._u.union_type.member_seq._buffer[1].common.label_seq._buffer[0] =
      type_object._u.minimal._u.union_type.member_seq._buffer[0].common.label_seq._buffer[0];
}

static void mutate_bad_array_bound_seq(DDS_XTypes_TypeObject &type_object)
{
  if (type_object._d == DDS_XTypes_EK_COMPLETE && type_object._u.complete._d == DDS_XTypes_TK_ARRAY)
    type_object._u.complete._u.array_type.header.common.bound_seq._length = 0;
  else if (type_object._d == DDS_XTypes_EK_MINIMAL && type_object._u.minimal._d == DDS_XTypes_TK_ARRAY)
    type_object._u.minimal._u.array_type.header.common.bound_seq._length = 0;
}

static void mutate_bad_bitset_field(DDS_XTypes_TypeObject &type_object)
{
  if (type_object._d == DDS_XTypes_EK_COMPLETE && type_object._u.complete._d == DDS_XTypes_TK_BITSET &&
      type_object._u.complete._u.bitset_type.field_seq._length > 0)
  {
    auto &field = type_object._u.complete._u.bitset_type.field_seq._buffer[0].common;
    field.bitcount = 0;
    field.holder_type = DDS_XTypes_TK_STRING8;
    if (type_object._u.complete._u.bitset_type.field_seq._length > 1)
      type_object._u.complete._u.bitset_type.field_seq._buffer[1].common.position = field.position;
  }
  else if (type_object._d == DDS_XTypes_EK_MINIMAL && type_object._u.minimal._d == DDS_XTypes_TK_BITSET &&
      type_object._u.minimal._u.bitset_type.field_seq._length > 0)
  {
    auto &field = type_object._u.minimal._u.bitset_type.field_seq._buffer[0].common;
    field.bitcount = 0;
    field.holder_type = DDS_XTypes_TK_STRING8;
    if (type_object._u.minimal._u.bitset_type.field_seq._length > 1)
      type_object._u.minimal._u.bitset_type.field_seq._buffer[1].common.position = field.position;
  }
}

static void mutate_bad_map_key(DDS_XTypes_TypeObject &type_object)
{
  if (type_object._d == DDS_XTypes_EK_COMPLETE && type_object._u.complete._d == DDS_XTypes_TK_MAP)
    type_object._u.complete._u.map_type.key.common.element_flags |= DDS_XTypes_IS_KEY;
  else if (type_object._d == DDS_XTypes_EK_MINIMAL && type_object._u.minimal._d == DDS_XTypes_TK_MAP)
    type_object._u.minimal._u.map_type.key.common.element_flags |= DDS_XTypes_IS_KEY;
}

static void mutate_bad_collection_header(DDS_XTypes_TypeObject &type_object)
{
  if (type_object._d == DDS_XTypes_EK_COMPLETE)
  {
    switch (type_object._u.complete._d)
    {
      case DDS_XTypes_TK_SEQUENCE:
        type_object._u.complete._u.sequence_type.collection_flag |= 0x8000u;
        break;
      case DDS_XTypes_TK_ARRAY:
        type_object._u.complete._u.array_type.collection_flag |= 0x8000u;
        break;
      case DDS_XTypes_TK_MAP:
        type_object._u.complete._u.map_type.collection_flag |= 0x8000u;
        break;
      default:
        break;
    }
  }
  else if (type_object._d == DDS_XTypes_EK_MINIMAL)
  {
    switch (type_object._u.minimal._d)
    {
      case DDS_XTypes_TK_SEQUENCE:
        type_object._u.minimal._u.sequence_type.collection_flag |= 0x8000u;
        break;
      case DDS_XTypes_TK_ARRAY:
        type_object._u.minimal._u.array_type.collection_flag |= 0x8000u;
        break;
      case DDS_XTypes_TK_MAP:
        type_object._u.minimal._u.map_type.collection_flag |= 0x8000u;
        break;
      default:
        break;
    }
  }
}

static bool mutate_typeid_hash(DDS_XTypes_TypeIdentifier &type_id)
{
  if (type_id._d == DDS_XTypes_EK_MINIMAL || type_id._d == DDS_XTypes_EK_COMPLETE)
  {
    type_id._u.equivalence_hash[0] ^= 0x80;
    return true;
  }
  if (type_id._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
  {
    type_id._u.sc_component_id.sc_component_id._u.hash[0] ^= 0x80;
    return true;
  }
  return false;
}

static bool mutate_collection_bound(DDS_XTypes_TypeIdentifier &type_id)
{
  switch (type_id._d)
  {
    case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL:
      type_id._u.seq_sdefn.bound++;
      return true;
    case DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE:
      type_id._u.seq_ldefn.bound++;
      return true;
    case DDS_XTypes_TI_PLAIN_ARRAY_SMALL:
      if (type_id._u.array_sdefn.array_bound_seq._length > 0)
      {
        type_id._u.array_sdefn.array_bound_seq._buffer[0]++;
        return true;
      }
      return false;
    case DDS_XTypes_TI_PLAIN_ARRAY_LARGE:
      if (type_id._u.array_ldefn.array_bound_seq._length > 0)
      {
        type_id._u.array_ldefn.array_bound_seq._buffer[0]++;
        return true;
      }
      return false;
    case DDS_XTypes_TI_PLAIN_MAP_SMALL:
      type_id._u.map_sdefn.bound++;
      return true;
    case DDS_XTypes_TI_PLAIN_MAP_LARGE:
      type_id._u.map_ldefn.bound++;
      return true;
    default:
      return false;
  }
}

static bool mutate_collection_header(DDS_XTypes_TypeIdentifier &type_id)
{
  switch (type_id._d)
  {
    case DDS_XTypes_TI_PLAIN_SEQUENCE_SMALL:
      type_id._u.seq_sdefn.header.element_flags |= DDS_XTypes_IS_KEY;
      return true;
    case DDS_XTypes_TI_PLAIN_SEQUENCE_LARGE:
      type_id._u.seq_ldefn.header.element_flags |= DDS_XTypes_IS_KEY;
      return true;
    case DDS_XTypes_TI_PLAIN_ARRAY_SMALL:
      type_id._u.array_sdefn.header.element_flags |= DDS_XTypes_IS_KEY;
      return true;
    case DDS_XTypes_TI_PLAIN_ARRAY_LARGE:
      type_id._u.array_ldefn.header.element_flags |= DDS_XTypes_IS_KEY;
      return true;
    case DDS_XTypes_TI_PLAIN_MAP_SMALL:
      type_id._u.map_sdefn.header.element_flags |= DDS_XTypes_IS_KEY;
      return true;
    case DDS_XTypes_TI_PLAIN_MAP_LARGE:
      type_id._u.map_ldefn.header.element_flags |= DDS_XTypes_IS_KEY;
      return true;
    default:
      return false;
  }
}

static bool mutate_map_key(DDS_XTypes_TypeIdentifier &type_id)
{
  switch (type_id._d)
  {
    case DDS_XTypes_TI_PLAIN_MAP_SMALL:
      type_id._u.map_sdefn.key_flags |= DDS_XTypes_IS_KEY;
      return true;
    case DDS_XTypes_TI_PLAIN_MAP_LARGE:
      type_id._u.map_ldefn.key_flags |= DDS_XTypes_IS_KEY;
      return true;
    default:
      return false;
  }
}

static bool mutate_collection_typeid(DDS_XTypes_TypeIdentifier &type_id, int kind)
{
  switch (kind)
  {
    case fuzz_type_graph::MUTATION_BAD_MAP_KEY:
      return mutate_map_key(type_id);
    case fuzz_type_graph::MUTATION_BAD_COLLECTION_HEADER:
      return mutate_collection_header(type_id);
    case fuzz_type_graph::MUTATION_STALE_COLLECTION_TYPEID:
      return mutate_typeid_hash(type_id) || mutate_collection_bound(type_id);
    default:
      return false;
  }
}

static bool mutate_collection_typeids_in_typeobject(DDS_XTypes_TypeObject &type_object, int kind)
{
  if (type_object._d == DDS_XTypes_EK_COMPLETE)
  {
    switch (type_object._u.complete._d)
    {
      case DDS_XTypes_TK_ALIAS:
        return mutate_collection_typeid(type_object._u.complete._u.alias_type.body.common.related_type, kind);
      case DDS_XTypes_TK_STRUCTURE:
        if (mutate_collection_typeid(type_object._u.complete._u.struct_type.header.base_type, kind))
          return true;
        for (uint32_t n = 0; n < type_object._u.complete._u.struct_type.member_seq._length; n++)
          if (mutate_collection_typeid(type_object._u.complete._u.struct_type.member_seq._buffer[n].common.member_type_id, kind))
            return true;
        return false;
      case DDS_XTypes_TK_UNION:
        if (mutate_collection_typeid(type_object._u.complete._u.union_type.discriminator.common.type_id, kind))
          return true;
        for (uint32_t n = 0; n < type_object._u.complete._u.union_type.member_seq._length; n++)
          if (mutate_collection_typeid(type_object._u.complete._u.union_type.member_seq._buffer[n].common.type_id, kind))
            return true;
        return false;
      case DDS_XTypes_TK_SEQUENCE:
        return mutate_collection_typeid(type_object._u.complete._u.sequence_type.element.common.type, kind);
      case DDS_XTypes_TK_ARRAY:
        return mutate_collection_typeid(type_object._u.complete._u.array_type.element.common.type, kind);
      case DDS_XTypes_TK_MAP:
        return mutate_collection_typeid(type_object._u.complete._u.map_type.key.common.type, kind) ||
          mutate_collection_typeid(type_object._u.complete._u.map_type.element.common.type, kind);
      default:
        return false;
    }
  }
  if (type_object._d == DDS_XTypes_EK_MINIMAL)
  {
    switch (type_object._u.minimal._d)
    {
      case DDS_XTypes_TK_ALIAS:
        return mutate_collection_typeid(type_object._u.minimal._u.alias_type.body.common.related_type, kind);
      case DDS_XTypes_TK_STRUCTURE:
        if (mutate_collection_typeid(type_object._u.minimal._u.struct_type.header.base_type, kind))
          return true;
        for (uint32_t n = 0; n < type_object._u.minimal._u.struct_type.member_seq._length; n++)
          if (mutate_collection_typeid(type_object._u.minimal._u.struct_type.member_seq._buffer[n].common.member_type_id, kind))
            return true;
        return false;
      case DDS_XTypes_TK_UNION:
        if (mutate_collection_typeid(type_object._u.minimal._u.union_type.discriminator.common.type_id, kind))
          return true;
        for (uint32_t n = 0; n < type_object._u.minimal._u.union_type.member_seq._length; n++)
          if (mutate_collection_typeid(type_object._u.minimal._u.union_type.member_seq._buffer[n].common.type_id, kind))
            return true;
        return false;
      case DDS_XTypes_TK_SEQUENCE:
        return mutate_collection_typeid(type_object._u.minimal._u.sequence_type.element.common.type, kind);
      case DDS_XTypes_TK_ARRAY:
        return mutate_collection_typeid(type_object._u.minimal._u.array_type.element.common.type, kind);
      case DDS_XTypes_TK_MAP:
        return mutate_collection_typeid(type_object._u.minimal._u.map_type.key.common.type, kind) ||
          mutate_collection_typeid(type_object._u.minimal._u.map_type.element.common.type, kind);
      default:
        return false;
    }
  }
  return false;
}

static void mutate_typeobject(DDS_XTypes_TypeObject &type_object, int kind)
{
  switch (kind)
  {
    case fuzz_type_graph::MUTATION_STALE_TYPEOBJECT_HASH:
      mutate_stale_typeobject_hash(type_object);
      break;
    case fuzz_type_graph::MUTATION_EMPTY_ENUM_OR_BITMASK:
      mutate_empty_enum_or_bitmask(type_object);
      break;
    case fuzz_type_graph::MUTATION_DUPLICATE_NAME_HASH:
      mutate_duplicate_name_hash(type_object);
      break;
    case fuzz_type_graph::MUTATION_DUPLICATE_UNION_LABEL:
      mutate_duplicate_union_label(type_object);
      break;
    case fuzz_type_graph::MUTATION_BAD_ARRAY_BOUND_SEQ:
      mutate_bad_array_bound_seq(type_object);
      break;
    case fuzz_type_graph::MUTATION_BAD_BITSET_FIELD:
      mutate_bad_bitset_field(type_object);
      break;
    case fuzz_type_graph::MUTATION_BAD_MAP_KEY:
      mutate_bad_map_key(type_object);
      mutate_collection_typeids_in_typeobject(type_object, kind);
      break;
    case fuzz_type_graph::MUTATION_BAD_COLLECTION_HEADER:
      mutate_bad_collection_header(type_object);
      mutate_collection_typeids_in_typeobject(type_object, kind);
      break;
    default:
      break;
  }
}

static void apply_typeobject_mutations(DDS_XTypes_TypeObject &type_object, const fuzz_type_graph::FuzzMsg &msg)
{
  const uint32_t n = bounded_count(msg.mutations_size(), kMaxMutations);
  for (uint32_t i = 0; i < n; i++)
  {
    const int kind = static_cast<int>(msg.mutations(static_cast<int>(i)).kind());
    if (typeobject_mutation(kind))
      mutate_typeobject(type_object, kind);
  }
}

static bool same_scc_component(const DDS_XTypes_TypeIdentifier &a, const DDS_XTypes_TypeIdentifier &b)
{
  return a._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT &&
    b._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT &&
    ddsi_type_scc_id_same_component_impl(&a._u.sc_component_id, &b._u.sc_component_id);
}

static SccPairSet make_scc_pairs(TypeGraph &graph, DDS_XTypes_TypeIdentifier &root_id, ddsi_typeid_kind_t kind)
{
  SccPairSet out;
  out.pairs.reserve(graph.types().size());
  for (OwnedType &slot : graph.types())
  {
    if (!is_hash_type(slot.type.xt._d))
      continue;
    DDS_XTypes_TypeIdentifier type_id;
    memset(&type_id, 0, sizeof(type_id));
    ddsi_xt_get_typeid_impl(&slot.type.xt, &type_id, kind);
    if (!same_scc_component(type_id, root_id))
    {
      ddsi_typeid_fini_impl(&type_id);
      continue;
    }
    DDS_XTypes_TypeIdentifierTypeObjectPair pair;
    memset(&pair, 0, sizeof(pair));
    pair.type_identifier = type_id;
    ddsi_xt_get_typeobject_kind_impl(&slot.type.xt, &pair.type_object, kind);
    out.pairs.push_back(pair);
  }
  out.seq_length = static_cast<uint32_t>(out.pairs.size());
  return out;
}

static void apply_scc_mutations(SccPairSet &pairs, const fuzz_type_graph::FuzzMsg &msg)
{
  if (pairs.pairs.empty())
    return;
  const uint32_t n = bounded_count(msg.mutations_size(), kMaxMutations);
  for (uint32_t i = 0; i < n; i++)
  {
    const fuzz_type_graph::Mutation &mutation = msg.mutations(static_cast<int>(i));
    DDS_XTypes_TypeIdentifierTypeObjectPair &target =
      pairs.pairs[bounded_index(mutation.target(), static_cast<uint32_t>(pairs.pairs.size()))];
    switch (static_cast<int>(mutation.kind()))
    {
      case fuzz_type_graph::MUTATION_STALE_TYPEOBJECT_HASH:
      case fuzz_type_graph::MUTATION_EMPTY_ENUM_OR_BITMASK:
      case fuzz_type_graph::MUTATION_DUPLICATE_NAME_HASH:
      case fuzz_type_graph::MUTATION_DUPLICATE_UNION_LABEL:
      case fuzz_type_graph::MUTATION_BAD_ARRAY_BOUND_SEQ:
      case fuzz_type_graph::MUTATION_BAD_BITSET_FIELD:
      case fuzz_type_graph::MUTATION_BAD_MAP_KEY:
      case fuzz_type_graph::MUTATION_BAD_COLLECTION_HEADER:
        mutate_typeobject(target.type_object, static_cast<int>(mutation.kind()));
        break;
      case fuzz_type_graph::MUTATION_STALE_COLLECTION_TYPEID:
        (void) mutate_typeid_hash(target.type_identifier);
        (void) mutate_collection_typeids_in_typeobject(target.type_object, static_cast<int>(mutation.kind()));
        break;
      case 8:
        if (target.type_identifier._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
          target.type_identifier._u.sc_component_id.scc_index =
            target.type_identifier._u.sc_component_id.scc_length + 1;
        break;
      case 9:
        if (target.type_identifier._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
          target.type_identifier._u.sc_component_id.scc_length =
            target.type_identifier._u.sc_component_id.scc_length + 1;
        break;
      case 10:
        if (target.type_identifier._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
          target.type_identifier._u.sc_component_id.sc_component_id._u.hash[0] ^= 0x80;
        break;
      case 11:
        if (!pairs.pairs.empty())
        {
          DDS_XTypes_TypeIdentifierTypeObjectPair duplicate;
          memset(&duplicate, 0, sizeof(duplicate));
          duplicate.type_identifier = pairs.pairs[0].type_identifier;
          duplicate.type_object._d = pairs.pairs[0].type_object._d;
          pairs.pairs.push_back(duplicate);
          pairs.seq_length = static_cast<uint32_t>(pairs.pairs.size());
        }
        break;
      case 12:
        if (pairs.seq_length > 0)
          pairs.seq_length--;
        break;
      case 13:
        if (target.type_identifier._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
          target.type_identifier._u.sc_component_id.sc_component_id._d =
            target.type_identifier._u.sc_component_id.sc_component_id._d == DDS_XTypes_EK_COMPLETE ?
            DDS_XTypes_EK_MINIMAL : DDS_XTypes_EK_COMPLETE;
        break;
      default:
        break;
    }
  }
}

static void fini_typeobject_pairs(std::vector<DDS_XTypes_TypeIdentifierTypeObjectPair> &pairs)
{
  for (DDS_XTypes_TypeIdentifierTypeObjectPair &pair : pairs)
  {
    ddsi_typeid_fini_impl(&pair.type_identifier);
    ddsi_typeobj_fini_impl(&pair.type_object);
  }
}

static void replace_typeid(DDS_XTypes_TypeIdentifier &dst, const DDS_XTypes_TypeIdentifier &src)
{
  if (&dst == &src)
    return;
  ddsi_typeid_fini_impl(&dst);
  memset(&dst, 0, sizeof(dst));
  ddsi_typeid_copy_impl(&dst, &src);
}

static void set_typeid_none(DDS_XTypes_TypeIdentifier &type_id)
{
  ddsi_typeid_fini_impl(&type_id);
  memset(&type_id, 0, sizeof(type_id));
  type_id._d = DDS_XTypes_TK_NONE;
}

static void mutate_scc_typeid(DDS_XTypes_TypeIdentifier &type_id, int mutation_kind)
{
  if (type_id._d != DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
    return;

  switch (mutation_kind)
  {
    case fuzz_type_graph::MUTATION_SCC_BAD_INDEX:
      type_id._u.sc_component_id.scc_index = type_id._u.sc_component_id.scc_length + 1;
      break;
    case fuzz_type_graph::MUTATION_SCC_BAD_LENGTH:
      type_id._u.sc_component_id.scc_length = type_id._u.sc_component_id.scc_length + 1;
      break;
    case fuzz_type_graph::MUTATION_SCC_BAD_HASH:
      type_id._u.sc_component_id.sc_component_id._u.hash[0] ^= 0x80;
      break;
    case fuzz_type_graph::MUTATION_SCC_WRONG_EQUIV_KIND:
      type_id._u.sc_component_id.sc_component_id._d =
        type_id._u.sc_component_id.sc_component_id._d == DDS_XTypes_EK_COMPLETE ?
        DDS_XTypes_EK_MINIMAL : DDS_XTypes_EK_COMPLETE;
      break;
    default:
      break;
  }
}

static DDS_XTypes_TypeIdentifier *select_typeinfo_typeid(
  DDS_XTypes_TypeIdentifierWithDependencies &typeinfo,
  uint32_t target)
{
  const uint32_t n_typeids = typeinfo.dependent_typeids._length + 1;
  const uint32_t idx = bounded_index(target, n_typeids);
  if (idx == 0)
    return &typeinfo.typeid_with_size.type_id;
  return &typeinfo.dependent_typeids._buffer[idx - 1].type_id;
}

static DDS_XTypes_TypeIdentifier *select_typeinfo_typeid(ddsi_typeinfo_t *type_info, uint32_t target)
{
  if (type_info == nullptr)
    return nullptr;
  return (target & 1u) == 0 ?
    select_typeinfo_typeid(type_info->x.complete, target >> 1) :
    select_typeinfo_typeid(type_info->x.minimal, target >> 1);
}

static DDS_XTypes_TypeIdentifierTypeObjectPair *select_typemap_typeobj_pair(ddsi_typemap_t *type_map, uint32_t target)
{
  if (type_map == nullptr)
    return nullptr;
  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *seqs[] = {
    &type_map->x.identifier_object_pair_complete,
    &type_map->x.identifier_object_pair_minimal
  };
  const uint32_t total = seqs[0]->_length + seqs[1]->_length;
  if (total == 0)
    return nullptr;

  uint32_t idx = bounded_index(target, total);
  for (dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair *seq : seqs)
  {
    if (idx < seq->_length)
      return &seq->_buffer[idx];
    idx -= seq->_length;
  }
  return nullptr;
}

static DDS_XTypes_TypeIdentifier *select_typemap_pair_typeid(ddsi_typemap_t *type_map, uint32_t target)
{
  if (type_map == nullptr || type_map->x.identifier_complete_minimal._length == 0)
    return nullptr;

  dds_sequence_DDS_XTypes_TypeIdentifierPair &seq = type_map->x.identifier_complete_minimal;
  DDS_XTypes_TypeIdentifierPair &pair =
    seq._buffer[bounded_index(target >> 1, seq._length)];
  return (target & 1u) == 0 ? &pair.type_identifier1 : &pair.type_identifier2;
}

static void duplicate_typemap_typeid(ddsi_typemap_t *type_map, uint32_t target)
{
  if (type_map == nullptr)
    return;

  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair &complete = type_map->x.identifier_object_pair_complete;
  if (complete._length > 1)
  {
    const uint32_t dst = 1u + bounded_index(target, complete._length - 1u);
    replace_typeid(complete._buffer[dst].type_identifier, complete._buffer[0].type_identifier);
    return;
  }

  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair &minimal = type_map->x.identifier_object_pair_minimal;
  if (minimal._length > 1)
  {
    const uint32_t dst = 1u + bounded_index(target, minimal._length - 1u);
    replace_typeid(minimal._buffer[dst].type_identifier, minimal._buffer[0].type_identifier);
  }
}

static void duplicate_typeinfo_typeid(ddsi_typeinfo_t *type_info, uint32_t target)
{
  if (type_info == nullptr)
    return;

  DDS_XTypes_TypeIdentifierWithDependencies &half =
    (target & 1u) == 0 ? type_info->x.complete : type_info->x.minimal;
  if (half.dependent_typeids._length == 0)
    return;
  DDS_XTypes_TypeIdentifier &dst =
    half.dependent_typeids._buffer[bounded_index(target >> 1, half.dependent_typeids._length)].type_id;
  replace_typeid(dst, half.typeid_with_size.type_id);
}

static void invalidate_typeinfo_dependent_count(ddsi_typeinfo_t *type_info, uint32_t target)
{
  if (type_info == nullptr)
    return;
  DDS_XTypes_TypeIdentifierWithDependencies &half =
    (target & 1u) == 0 ? type_info->x.complete : type_info->x.minimal;
  half.dependent_typeid_count =
    half.dependent_typeids._length > 0 ? static_cast<int32_t>(half.dependent_typeids._length - 1u) : -2;
}

/* A dependent_typeid_count of -1 means the list may be incomplete, even if
   it is not empty; anything below -1 is invalid */
static void set_typeinfo_negative_count(ddsi_typeinfo_t *type_info, uint32_t target, uint32_t arg)
{
  if (type_info == nullptr)
    return;
  DDS_XTypes_TypeIdentifierWithDependencies &half =
    (target & 1u) == 0 ? type_info->x.complete : type_info->x.minimal;
  half.dependent_typeid_count = (arg & 1u) == 0 ? -1 : -2 - static_cast<int32_t>((arg >> 1) & 0x3fffffffu);
}

static bool copy_typeobject(DDS_XTypes_TypeObject &dst, const DDS_XTypes_TypeObject &src)
{
  dds_ostream_t os = { nullptr, 0, 0, DDSI_RTPS_CDR_ENC_VERSION_2 };
  if (!dds_stream_write_sample(&os, &dds_cdrstream_default_allocator, &src, &DDS_XTypes_TypeObject_cdrstream_desc))
  {
    dds_ostream_fini(&os, &dds_cdrstream_default_allocator);
    return false;
  }
  dds_istream_t is = { os.m_buffer, os.m_index, 0, DDSI_RTPS_CDR_ENC_VERSION_2 };
  memset(&dst, 0, sizeof(dst));
  dds_stream_read(&is, reinterpret_cast<char *>(&dst), &dds_cdrstream_default_allocator, DDS_XTypes_TypeObject_desc.m_ops);
  dds_ostream_fini(&os, &dds_cdrstream_default_allocator);
  return true;
}

/* Appends a copy of an SCC pair keyed by the SCCIdentifier (scc_index 0) of
   its component, which importers must skip */
static void add_scc_identifier_pair(ddsi_typemap_t *type_map, uint32_t target)
{
  if (type_map == nullptr)
    return;
  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair &seq =
    (target & 1u) == 0 ? type_map->x.identifier_object_pair_complete : type_map->x.identifier_object_pair_minimal;
  uint32_t src = UINT32_MAX;
  for (uint32_t n = 0, k = target >> 1; n < seq._length; n++)
  {
    if (seq._buffer[n].type_identifier._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
    {
      src = n;
      if (k-- == 0)
        break;
    }
  }
  if (src == UINT32_MAX || seq._length >= kMaxTypes * 2)
    return;
  DDS_XTypes_TypeIdentifierTypeObjectPair *buf = static_cast<DDS_XTypes_TypeIdentifierTypeObjectPair *>(
    ddsrt_realloc(seq._buffer, (seq._length + 1) * sizeof(*seq._buffer)));
  if (buf == nullptr)
    return;
  seq._buffer = buf;
  seq._maximum = seq._length + 1;
  DDS_XTypes_TypeIdentifierTypeObjectPair &pair = seq._buffer[seq._length];
  memset(&pair, 0, sizeof(pair));
  if (!copy_typeobject(pair.type_object, seq._buffer[src].type_object))
    return;
  pair.type_identifier = seq._buffer[src].type_identifier;
  pair.type_identifier._u.sc_component_id.scc_index = 0;
  seq._length++;
}

/* Makes the topic type the SCCIdentifier (scc_index 0) of its component,
   which identifies no type, so that importers must refuse it */
static void use_scc_identifier_root(ddsi_typeinfo_t *type_info, uint32_t target)
{
  if (type_info == nullptr)
    return;
  DDS_XTypes_TypeIdentifier &id =
    ((target & 1u) == 0 ? type_info->x.complete : type_info->x.minimal).typeid_with_size.type_id;
  if (id._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
    id._u.sc_component_id.scc_index = 0;
}

/* Replaces a dependency that is a member of a strongly connected component
   by the SCCIdentifier (scc_index 0) of the component, with the size of the
   TypeObjectSeq of its members in the type map as the size, which is how
   Cyclone announces it; 0 if the type map doesn't have all members */
static void use_scc_identifier_dep(ddsi_typeinfo_t *type_info, const ddsi_typemap_t *type_map, uint32_t target)
{
  if (type_info == nullptr || type_map == nullptr)
    return;
  const bool complete = (target & 1u) == 0;
  DDS_XTypes_TypeIdentifierWithDependencies &half = complete ? type_info->x.complete : type_info->x.minimal;
  const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair &pairs =
    complete ? type_map->x.identifier_object_pair_complete : type_map->x.identifier_object_pair_minimal;
  DDS_XTypes_TypeIdentifierWithSize *dep = nullptr;
  for (uint32_t n = 0, k = target >> 1; n < half.dependent_typeids._length; n++)
  {
    DDS_XTypes_TypeIdentifierWithSize &cand = half.dependent_typeids._buffer[n];
    if (cand.type_id._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT && cand.type_id._u.sc_component_id.scc_index != 0)
    {
      dep = &cand;
      if (k-- == 0)
        break;
    }
  }
  if (dep == nullptr)
    return;
  const DDS_XTypes_StronglyConnectedComponentId &scc_id = dep->type_id._u.sc_component_id;
  uint32_t size = 0;
  if (scc_id.scc_length > 0 && static_cast<uint32_t>(scc_id.scc_length) <= kMaxTypes)
  {
    const uint32_t len = static_cast<uint32_t>(scc_id.scc_length);
    std::vector<const DDS_XTypes_TypeObject *> objs(len, nullptr);
    uint32_t nseen = 0;
    for (uint32_t n = 0; n < pairs._length; n++)
    {
      const DDS_XTypes_TypeIdentifier &id = pairs._buffer[n].type_identifier;
      if (id._d != DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT ||
          !ddsi_type_scc_id_same_component_impl(&id._u.sc_component_id, &scc_id) ||
          id._u.sc_component_id.scc_index < 1 || static_cast<uint32_t>(id._u.sc_component_id.scc_index) > len ||
          objs[static_cast<uint32_t>(id._u.sc_component_id.scc_index) - 1] != nullptr)
        continue;
      objs[static_cast<uint32_t>(id._u.sc_component_id.scc_index) - 1] = &pairs._buffer[n].type_object;
      nseen++;
    }
    if (nseen == len)
    {
      dds_ostreamLE_t os;
      if (ddsi_typeobj_seq_serializeLE(&os, &dds_cdrstream_default_allocator, objs.data(), len))
        size = os.x.m_index;
      dds_ostreamLE_fini(&os, &dds_cdrstream_default_allocator);
    }
  }
  dep->type_id._u.sc_component_id.scc_index = 0;
  dep->typeobject_serialized_size = size;
}

static void apply_typeinfo_typemap_mutations(ddsi_typeinfo_t *type_info, ddsi_typemap_t *type_map, const fuzz_type_graph::FuzzMsg &msg)
{
  const uint32_t n = bounded_count(msg.mutations_size(), kMaxMutations);
  for (uint32_t i = 0; i < n; i++)
  {
    const fuzz_type_graph::Mutation &mutation = msg.mutations(static_cast<int>(i));
    const int kind = static_cast<int>(mutation.kind());
    const uint32_t target = mutation.target();

    DDS_XTypes_TypeIdentifierTypeObjectPair *typeobj_pair = select_typemap_typeobj_pair(type_map, target);
    DDS_XTypes_TypeIdentifier *mapping_typeid = select_typemap_pair_typeid(type_map, target);
    DDS_XTypes_TypeIdentifier *typeinfo_typeid = select_typeinfo_typeid(type_info, target);

    switch (kind)
    {
      case fuzz_type_graph::MUTATION_STALE_TYPEOBJECT_HASH:
      case fuzz_type_graph::MUTATION_EMPTY_ENUM_OR_BITMASK:
      case fuzz_type_graph::MUTATION_DUPLICATE_NAME_HASH:
      case fuzz_type_graph::MUTATION_DUPLICATE_UNION_LABEL:
      case fuzz_type_graph::MUTATION_BAD_ARRAY_BOUND_SEQ:
      case fuzz_type_graph::MUTATION_BAD_BITSET_FIELD:
      case fuzz_type_graph::MUTATION_BAD_MAP_KEY:
      case fuzz_type_graph::MUTATION_BAD_COLLECTION_HEADER:
        if (typeobj_pair != nullptr)
          mutate_typeobject(typeobj_pair->type_object, kind);
        if (mapping_typeid != nullptr)
          (void) mutate_collection_typeid(*mapping_typeid, kind);
        if (typeinfo_typeid != nullptr)
          (void) mutate_collection_typeid(*typeinfo_typeid, kind);
        break;
      case fuzz_type_graph::MUTATION_STALE_COLLECTION_TYPEID:
        if (typeobj_pair != nullptr)
        {
          if (!mutate_collection_typeid(typeobj_pair->type_identifier, kind))
            (void) mutate_typeid_hash(typeobj_pair->type_identifier);
          (void) mutate_collection_typeids_in_typeobject(typeobj_pair->type_object, kind);
        }
        if (mapping_typeid != nullptr)
          (void) mutate_collection_typeid(*mapping_typeid, kind);
        if (typeinfo_typeid != nullptr)
          (void) mutate_collection_typeid(*typeinfo_typeid, kind);
        break;
      case fuzz_type_graph::MUTATION_SCC_BAD_INDEX:
      case fuzz_type_graph::MUTATION_SCC_BAD_LENGTH:
      case fuzz_type_graph::MUTATION_SCC_BAD_HASH:
      case fuzz_type_graph::MUTATION_SCC_WRONG_EQUIV_KIND:
        if (typeobj_pair != nullptr)
          mutate_scc_typeid(typeobj_pair->type_identifier, kind);
        if (mapping_typeid != nullptr)
          mutate_scc_typeid(*mapping_typeid, kind);
        if (typeinfo_typeid != nullptr)
          mutate_scc_typeid(*typeinfo_typeid, kind);
        break;
      case fuzz_type_graph::MUTATION_SCC_DUPLICATE_SLOT:
        duplicate_typemap_typeid(type_map, target);
        duplicate_typeinfo_typeid(type_info, target);
        break;
      case fuzz_type_graph::MUTATION_SCC_DROP_SLOT:
        if (typeobj_pair != nullptr)
          set_typeid_none(typeobj_pair->type_identifier);
        invalidate_typeinfo_dependent_count(type_info, target);
        break;
      case fuzz_type_graph::MUTATION_TYPEINFO_NEGATIVE_COUNT:
        set_typeinfo_negative_count(type_info, target, mutation.arg());
        break;
      case fuzz_type_graph::MUTATION_SCC_IDENTIFIER_PAIR:
        add_scc_identifier_pair(type_map, target);
        break;
      case fuzz_type_graph::MUTATION_SCC_IDENTIFIER_ROOT:
        use_scc_identifier_root(type_info, target);
        break;
      case fuzz_type_graph::MUTATION_SCC_IDENTIFIER_DEP:
        use_scc_identifier_dep(type_info, type_map, target);
        break;
      default:
        break;
    }
  }
}

struct GeneratedTypeInfoTypeMap {
  ddsi_typeinfo_t type_info;
  ddsi_typemap_t type_map;
};

static bool type_vector_contains(const std::vector<ddsi_type *> &types, const ddsi_type *type)
{
  return std::find(types.begin(), types.end(), type) != types.end();
}

template<typename Visit>
static void for_each_type_dependency(const ddsi_type *type, Visit visit)
{
  switch (type->xt._d)
  {
    case DDS_XTypes_TK_ALIAS:
      visit(type->xt._u.alias.related_type);
      break;
    case DDS_XTypes_TK_STRUCTURE:
      if (type->xt._u.structure.base_type != nullptr)
        visit(type->xt._u.structure.base_type);
      for (uint32_t n = 0; n < type->xt._u.structure.members.length; n++)
        visit(type->xt._u.structure.members.seq[n].type);
      break;
    case DDS_XTypes_TK_UNION:
      visit(type->xt._u.union_type.disc_type);
      for (uint32_t n = 0; n < type->xt._u.union_type.members.length; n++)
        visit(type->xt._u.union_type.members.seq[n].type);
      break;
    case DDS_XTypes_TK_SEQUENCE:
      visit(type->xt._u.seq.c.element_type);
      break;
    case DDS_XTypes_TK_ARRAY:
      visit(type->xt._u.array.c.element_type);
      break;
    case DDS_XTypes_TK_MAP:
      visit(type->xt._u.map.key_type);
      visit(type->xt._u.map.c.element_type);
      break;
    default:
      break;
  }
}

static void collect_hash_type_closure(ddsi_type *type, std::vector<ddsi_type *> &out)
{
  if (type == nullptr)
    return;

  if (is_hash_type(type->xt._d))
  {
    if (type_vector_contains(out, type))
      return;
    out.push_back(type);
  }

  for_each_type_dependency(type, [&](ddsi_type *child) { collect_hash_type_closure(child, out); });
}

static dds_return_t serialized_typeobject_size(const DDS_XTypes_TypeObject &type_object, uint32_t *size)
{
  dds_ostreamLE_t os;
  memset(&os, 0, sizeof(os));
  os.x.m_xcdr_version = DDSI_RTPS_CDR_ENC_VERSION_2;
  if (!dds_stream_write_sampleLE(&os, &dds_cdrstream_default_allocator, &type_object, &DDS_XTypes_TypeObject_cdrstream_desc))
  {
    dds_ostreamLE_fini(&os, &dds_cdrstream_default_allocator);
    *size = 0;
    return DDS_RETCODE_BAD_PARAMETER;
  }
  *size = os.x.m_index;
  dds_ostreamLE_fini(&os, &dds_cdrstream_default_allocator);
  return DDS_RETCODE_OK;
}

static dds_return_t serialize_xcdr2(
  const void *sample,
  const struct dds_cdrstream_desc *desc,
  unsigned char **data,
  uint32_t *size)
{
  *data = nullptr;
  *size = 0;

  dds_ostreamLE_t os;
  memset(&os, 0, sizeof(os));
  os.x.m_xcdr_version = DDSI_RTPS_CDR_ENC_VERSION_2;
  if (!dds_stream_write_sampleLE(&os, &dds_cdrstream_default_allocator, sample, desc))
  {
    dds_ostreamLE_fini(&os, &dds_cdrstream_default_allocator);
    return DDS_RETCODE_BAD_PARAMETER;
  }

  *data = reinterpret_cast<unsigned char *>(os.x.m_buffer);
  *size = os.x.m_index;
  return DDS_RETCODE_OK;
}

static dds_return_t fill_typeid_with_size(DDS_XTypes_TypeIdentifierWithSize &dst, const ddsi_type *type, ddsi_typeid_kind_t kind)
{
  DDS_XTypes_TypeObject type_object;
  memset(&type_object, 0, sizeof(type_object));
  ddsi_xt_get_typeid_impl(&type->xt, &dst.type_id, kind);
  ddsi_xt_get_typeobject_kind_impl(&type->xt, &type_object, kind);
  dds_return_t ret = serialized_typeobject_size(type_object, &dst.typeobject_serialized_size);
  if (ret != DDS_RETCODE_OK)
  {
    ddsi_typeid_fini_impl(&dst.type_id);
    memset(&dst, 0, sizeof(dst));
  }
  ddsi_typeobj_fini_impl(&type_object);
  return ret;
}

static void fill_typeobject_pair(DDS_XTypes_TypeIdentifierTypeObjectPair &pair, const ddsi_type *type, ddsi_typeid_kind_t kind)
{
  ddsi_xt_get_typeid_impl(&type->xt, &pair.type_identifier, kind);
  ddsi_xt_get_typeobject_kind_impl(&type->xt, &pair.type_object, kind);
}

static dds_return_t init_typeinfo_half(DDS_XTypes_TypeIdentifierWithDependencies &half, uint32_t max_deps)
{
  half.dependent_typeid_count = 0;
  half.dependent_typeids._release = true;
  half.dependent_typeids._maximum = max_deps;
  half.dependent_typeids._length = 0;
  half.dependent_typeids._buffer = max_deps == 0 ? nullptr :
    static_cast<DDS_XTypes_TypeIdentifierWithSize *>(ddsrt_calloc(max_deps, sizeof(*half.dependent_typeids._buffer)));
  return max_deps == 0 || half.dependent_typeids._buffer != nullptr ? DDS_RETCODE_OK : DDS_RETCODE_OUT_OF_RESOURCES;
}

static bool typeinfo_half_contains(
  const DDS_XTypes_TypeIdentifierWithDependencies &half,
  const DDS_XTypes_TypeIdentifier &type_id)
{
  if (ddsi_typeid_compare_impl(&half.typeid_with_size.type_id, &type_id) == 0)
    return true;
  for (uint32_t n = 0; n < half.dependent_typeids._length; n++)
  {
    if (ddsi_typeid_compare_impl(&half.dependent_typeids._buffer[n].type_id, &type_id) == 0)
      return true;
  }
  return false;
}

static dds_return_t append_typeinfo_dep(
  DDS_XTypes_TypeIdentifierWithDependencies &half,
  const ddsi_type *type,
  ddsi_typeid_kind_t kind)
{
  DDS_XTypes_TypeIdentifierWithSize candidate;
  memset(&candidate, 0, sizeof(candidate));
  dds_return_t ret = fill_typeid_with_size(candidate, type, kind);
  if (ret != DDS_RETCODE_OK)
    return ret;

  if (typeinfo_half_contains(half, candidate.type_id))
  {
    ddsi_typeid_fini_impl(&candidate.type_id);
    return DDS_RETCODE_OK;
  }
  if (half.dependent_typeids._length >= half.dependent_typeids._maximum)
  {
    ddsi_typeid_fini_impl(&candidate.type_id);
    return DDS_RETCODE_OUT_OF_RESOURCES;
  }

  half.dependent_typeids._buffer[half.dependent_typeids._length++] = candidate;
  half.dependent_typeid_count = static_cast<int32_t>(half.dependent_typeids._length);
  return DDS_RETCODE_OK;
}

static void fini_generated_typeinfo_typemap(GeneratedTypeInfoTypeMap &generated)
{
  ddsi_typeinfo_fini(&generated.type_info);
  ddsi_typemap_fini(&generated.type_map);
  memset(&generated, 0, sizeof(generated));
}

static bool serialize_typeinfo_typemap(
  const ddsi_typeinfo_t *type_info,
  const ddsi_typemap_t *type_map,
  SerializedTypeInfoTypeMap &serialized)
{
  memset(&serialized, 0, sizeof(serialized));
  if (serialize_xcdr2(&type_info->x, &DDS_XTypes_TypeInformation_cdrstream_desc, &serialized.typeinfo, &serialized.typeinfo_size) != DDS_RETCODE_OK ||
      serialize_xcdr2(&type_map->x, &DDS_XTypes_TypeMapping_cdrstream_desc, &serialized.typemap, &serialized.typemap_size) != DDS_RETCODE_OK)
  {
    fini_serialized_typeinfo_typemap(serialized);
    return false;
  }
  return true;
}

static bool build_direct_typeinfo_typemap(TypeGraph &graph, ddsi_type *root, GeneratedTypeInfoTypeMap &generated)
{
  memset(&generated, 0, sizeof(generated));
  if (root == nullptr || !TypeGraph::dds_top_level_type(root) || graph.validate(root) != DDS_RETCODE_OK)
    return false;

  std::vector<ddsi_type *> closure;
  collect_hash_type_closure(root, closure);
  if (closure.empty())
    return false;

  const uint32_t n_pairs = static_cast<uint32_t>(closure.size());
  const uint32_t n_deps = n_pairs - 1u;
  dds_return_t ret = init_typeinfo_half(generated.type_info.x.minimal, n_deps);
  if (ret == DDS_RETCODE_OK)
    ret = init_typeinfo_half(generated.type_info.x.complete, n_deps);
  if (ret != DDS_RETCODE_OK)
    goto err;

  generated.type_map.x.identifier_object_pair_minimal._release = true;
  generated.type_map.x.identifier_object_pair_minimal._maximum = n_pairs;
  generated.type_map.x.identifier_object_pair_minimal._length = n_pairs;
  generated.type_map.x.identifier_object_pair_minimal._buffer =
    static_cast<DDS_XTypes_TypeIdentifierTypeObjectPair *>(ddsrt_calloc(n_pairs, sizeof(*generated.type_map.x.identifier_object_pair_minimal._buffer)));

  generated.type_map.x.identifier_object_pair_complete._release = true;
  generated.type_map.x.identifier_object_pair_complete._maximum = n_pairs;
  generated.type_map.x.identifier_object_pair_complete._length = n_pairs;
  generated.type_map.x.identifier_object_pair_complete._buffer =
    static_cast<DDS_XTypes_TypeIdentifierTypeObjectPair *>(ddsrt_calloc(n_pairs, sizeof(*generated.type_map.x.identifier_object_pair_complete._buffer)));

  generated.type_map.x.identifier_complete_minimal._release = true;
  generated.type_map.x.identifier_complete_minimal._maximum = n_pairs;
  generated.type_map.x.identifier_complete_minimal._length = n_pairs;
  generated.type_map.x.identifier_complete_minimal._buffer =
    static_cast<DDS_XTypes_TypeIdentifierPair *>(ddsrt_calloc(n_pairs, sizeof(*generated.type_map.x.identifier_complete_minimal._buffer)));

  if (generated.type_map.x.identifier_object_pair_minimal._buffer == nullptr ||
      generated.type_map.x.identifier_object_pair_complete._buffer == nullptr ||
      generated.type_map.x.identifier_complete_minimal._buffer == nullptr)
    goto err;

  if (fill_typeid_with_size(generated.type_info.x.minimal.typeid_with_size, closure[0], DDSI_TYPEID_KIND_MINIMAL) != DDS_RETCODE_OK ||
      fill_typeid_with_size(generated.type_info.x.complete.typeid_with_size, closure[0], DDSI_TYPEID_KIND_COMPLETE) != DDS_RETCODE_OK)
    goto err;

  for (uint32_t n = 0; n < n_pairs; n++)
  {
    DDS_XTypes_TypeIdentifierTypeObjectPair &minimal = generated.type_map.x.identifier_object_pair_minimal._buffer[n];
    DDS_XTypes_TypeIdentifierTypeObjectPair &complete = generated.type_map.x.identifier_object_pair_complete._buffer[n];
    DDS_XTypes_TypeIdentifierPair &mapping = generated.type_map.x.identifier_complete_minimal._buffer[n];

    fill_typeobject_pair(minimal, closure[n], DDSI_TYPEID_KIND_MINIMAL);
    fill_typeobject_pair(complete, closure[n], DDSI_TYPEID_KIND_COMPLETE);
    ddsi_typeid_copy_impl(&mapping.type_identifier1, &complete.type_identifier);
    ddsi_typeid_copy_impl(&mapping.type_identifier2, &minimal.type_identifier);

    if (n > 0 &&
        (append_typeinfo_dep(generated.type_info.x.minimal, closure[n], DDSI_TYPEID_KIND_MINIMAL) != DDS_RETCODE_OK ||
         append_typeinfo_dep(generated.type_info.x.complete, closure[n], DDSI_TYPEID_KIND_COMPLETE) != DDS_RETCODE_OK))
      goto err;
  }

  return true;

err:
  fini_generated_typeinfo_typemap(generated);
  return false;
}

static bool build_direct_typeinfo_typemap(TypeGraph &graph, GeneratedTypeInfoTypeMap &generated, uint32_t selector)
{
  return build_direct_typeinfo_typemap(graph, graph.typeinfo_root(selector), generated);
}

static void exercise_typeid_accessors(const ddsi_typeid_t *type_id)
{
  if (type_id == nullptr)
    return;

  (void) ddsi_typeid_kind(type_id);
  (void) ddsi_typeid_hash(type_id);
  (void) ddsi_typeid_is_none(type_id);
  (void) ddsi_typeid_is_hash(type_id);
  (void) ddsi_typeid_is_minimal(type_id);
  (void) ddsi_typeid_is_complete(type_id);
  (void) ddsi_typeid_is_fully_descriptive(type_id);

  struct ddsi_typeid_str str;
  (void) ddsi_make_typeid_str(&str, type_id);

  unsigned char *serialized = nullptr;
  uint32_t serialized_size = 0;
  ddsi_typeid_ser(type_id, &serialized, &serialized_size);
  ddsrt_free(serialized);

  ddsi_typeid_t copy;
  memset(&copy, 0, sizeof(copy));
  ddsi_typeid_copy(&copy, type_id);
  (void) ddsi_typeid_compare(type_id, &copy);
  (void) ddsi_typeid_compare_assignability_check(type_id, &copy);
  ddsi_typeid_fini(&copy);

  ddsi_typeid_t copy_to;
  memset(&copy_to, 0, sizeof(copy_to));
  ddsi_typeid_copy_to_impl(&copy_to.x, type_id);
  ddsi_typeid_fini(&copy_to);

  ddsi_typeid_t *dup = ddsi_typeid_dup(type_id);
  if (dup != nullptr)
  {
    (void) ddsi_typeid_compare(type_id, dup);
    ddsi_typeid_fini(dup);
    ddsrt_free(dup);
  }

  ddsi_typeid_t *dup_from = ddsi_typeid_dup_from_impl(&type_id->x);
  if (dup_from != nullptr)
  {
    (void) ddsi_typeid_compare(type_id, dup_from);
    ddsi_typeid_fini(dup_from);
    ddsrt_free(dup_from);
  }

  if (ddsi_typeid_is_hash(type_id))
  {
    DDS_XTypes_EquivalenceHash hash;
    ddsi_typeid_get_equivalence_hash(type_id, &hash);
    if (type_id->x._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
      (void) ddsi_type_scc_id_component_hash_impl(&type_id->x._u.sc_component_id);
  }
}

static void exercise_typeobj_accessors(const DDS_XTypes_TypeObject &type_object)
{
  if (type_object._d != DDS_XTypes_EK_MINIMAL && type_object._d != DDS_XTypes_EK_COMPLETE)
    return;

  ddsi_typeid_t type_id;
  memset(&type_id, 0, sizeof(type_id));
  if (ddsi_typeobj_get_hash_id(&type_object, &type_id) == DDS_RETCODE_OK)
  {
    exercise_typeid_accessors(&type_id);
    ddsi_typeid_fini(&type_id);
  }
}

static void exercise_imported_type_accessors(ddsi_domaingv *gv, ddsi_type *type)
{
  if (type == nullptr)
    return;

  (void) ddsi_type_get_gv(type);
  (void) ddsi_type_get_kind(type);
  (void) ddsi_type_resolved(gv, type, DDSI_TYPE_IGNORE_DEPS);
  (void) ddsi_type_resolved(gv, type, DDSI_TYPE_INCLUDE_DEPS);
  exercise_typeid_accessors(&type->xt.id);

  ddsi_type *lookup = ddsi_type_lookup(gv, &type->xt.id);
  (void) lookup;

  if (!is_hash_type(type->xt._d))
    return;

  ddsi_typeobj_t *type_object = ddsi_type_get_typeobj(gv, type);
  if (type_object != nullptr)
  {
    exercise_typeobj_accessors(type_object->x);
    ddsi_typeobj_fini(type_object);
    ddsrt_free(type_object);
  }
}

static void import_typeobject_pair(Runtime &runtime, const DDS_XTypes_TypeIdentifier &type_id, const DDS_XTypes_TypeObject &type_object)
{
  ddsi_type *type = nullptr;
  ddsrt_mutex_lock(&runtime.gv()->typelib_lock);
  dds_return_t ret = ddsi_type_ref_id_locked_impl(runtime.gv(), &type, &type_id);
  if (ret == DDS_RETCODE_OK && type != nullptr)
    (void) ddsi_type_add_typeobj(runtime.gv(), type, &type_object);
  ddsrt_mutex_unlock(&runtime.gv()->typelib_lock);
  if (type != nullptr)
  {
    exercise_imported_type_accessors(runtime.gv(), type);
    ddsi_type_unref(runtime.gv(), type);
  }
}

static void apply_collection_typeid_mutations(DDS_XTypes_TypeIdentifier &type_id, const fuzz_type_graph::FuzzMsg &msg)
{
  const uint32_t n = bounded_count(msg.mutations_size(), kMaxMutations);
  for (uint32_t i = 0; i < n; i++)
  {
    const int kind = static_cast<int>(msg.mutations(static_cast<int>(i)).kind());
    if (kind == fuzz_type_graph::MUTATION_BAD_MAP_KEY ||
        kind == fuzz_type_graph::MUTATION_BAD_COLLECTION_HEADER ||
        kind == fuzz_type_graph::MUTATION_STALE_COLLECTION_TYPEID)
      (void) mutate_collection_typeid(type_id, kind);
  }
}

static void exercise_plain_collection_typeid(
  Runtime &runtime,
  ddsi_type *type,
  ddsi_typeid_kind_t kind,
  const fuzz_type_graph::FuzzMsg &msg)
{
  ddsi_typeid_t type_id;
  memset(&type_id, 0, sizeof(type_id));
  ddsi_xt_get_typeid_impl(&type->xt, &type_id.x, kind);
  exercise_typeid_accessors(&type_id);
  apply_collection_typeid_mutations(type_id.x, msg);

  ddsi_type *imported = nullptr;
  ddsrt_mutex_lock(&runtime.gv()->typelib_lock);
  dds_return_t ret = ddsi_type_ref_id_locked_impl(runtime.gv(), &imported, &type_id.x);
  ddsrt_mutex_unlock(&runtime.gv()->typelib_lock);
  if (ret == DDS_RETCODE_OK && imported != nullptr)
  {
    exercise_imported_type_accessors(runtime.gv(), imported);
    ddsi_type_unref(runtime.gv(), imported);
  }
  ddsi_typeid_fini(&type_id);
}

struct CollectionShape {
  ddsi_type *type = nullptr;
  ddsi_typeid_kind_t kind;
  DDS_XTypes_CollectionElementFlag element_flags = 0;
  DDS_XTypes_CollectionElementFlag key_flags = 0;
};

static bool make_hash_identified_collection(ddsi_type *type, ddsi_typeid_kind_t kind, CollectionShape &shape)
{
  if (!is_collection_type(type))
    return false;

  shape.type = type;
  shape.kind = type->xt.kind;
  type->xt.kind = kind == DDSI_TYPEID_KIND_MINIMAL ? DDSI_TYPEID_KIND_MINIMAL : DDSI_TYPEID_KIND_COMPLETE;
  switch (type->xt._d)
  {
    case DDS_XTypes_TK_SEQUENCE:
      shape.element_flags = type->xt._u.seq.c.element_flags;
      type->xt._u.seq.c.element_flags |= DDS_XTypes_IS_KEY;
      return true;
    case DDS_XTypes_TK_ARRAY:
      shape.element_flags = type->xt._u.array.c.element_flags;
      type->xt._u.array.c.element_flags |= DDS_XTypes_IS_KEY;
      return true;
    case DDS_XTypes_TK_MAP:
      shape.element_flags = type->xt._u.map.c.element_flags;
      shape.key_flags = type->xt._u.map.key_flags;
      type->xt._u.map.c.element_flags |= DDS_XTypes_IS_KEY;
      type->xt._u.map.key_flags |= DDS_XTypes_IS_KEY;
      return true;
    default:
      return false;
  }
}

static void restore_collection_shape(const CollectionShape &shape)
{
  if (shape.type == nullptr)
    return;

  shape.type->xt.kind = shape.kind;
  switch (shape.type->xt._d)
  {
    case DDS_XTypes_TK_SEQUENCE:
      shape.type->xt._u.seq.c.element_flags = shape.element_flags;
      break;
    case DDS_XTypes_TK_ARRAY:
      shape.type->xt._u.array.c.element_flags = shape.element_flags;
      break;
    case DDS_XTypes_TK_MAP:
      shape.type->xt._u.map.c.element_flags = shape.element_flags;
      shape.type->xt._u.map.key_flags = shape.key_flags;
      break;
    default:
      break;
  }
}

static void exercise_collection_typeobject(
  Runtime &runtime,
  ddsi_type *type,
  ddsi_typeid_kind_t kind,
  const fuzz_type_graph::FuzzMsg &msg)
{
  CollectionShape shape;
  if (!make_hash_identified_collection(type, kind, shape))
    return;

  ddsi_typeid_t type_id;
  DDS_XTypes_TypeObject type_object;
  memset(&type_id, 0, sizeof(type_id));
  memset(&type_object, 0, sizeof(type_object));
  ddsi_xt_get_typeid_impl(&type->xt, &type_id.x, kind);
  ddsi_xt_get_typeobject_kind_impl(&type->xt, &type_object, kind);
  restore_collection_shape(shape);

  exercise_typeid_accessors(&type_id);
  exercise_typeobj_accessors(type_object);
  apply_typeobject_mutations(type_object, msg);
  apply_collection_typeid_mutations(type_id.x, msg);
  import_typeobject_pair(runtime, type_id.x, type_object);

  ddsi_typeobj_fini_impl(&type_object);
  ddsi_typeid_fini(&type_id);
}

static void exercise_collection_typeobjects(Runtime &runtime, TypeGraph &graph, const fuzz_type_graph::FuzzMsg &msg, uint32_t selector)
{
  std::vector<ddsi_type *> collections = graph.collection_types();
  if (collections.empty())
    return;

  const uint32_t limit = std::min<uint32_t>(static_cast<uint32_t>(collections.size()), kMaxCollectionExercises);
  const uint32_t start = bounded_index(selector, static_cast<uint32_t>(collections.size()));
  for (uint32_t n = 0; n < limit; n++)
  {
    ddsi_type *type = collections[bounded_index(start + n, static_cast<uint32_t>(collections.size()))];
    if (graph.validate(type) != DDS_RETCODE_OK)
      continue;
    exercise_plain_collection_typeid(runtime, type, DDSI_TYPEID_KIND_MINIMAL, msg);
    exercise_plain_collection_typeid(runtime, type, DDSI_TYPEID_KIND_COMPLETE, msg);
    exercise_collection_typeobject(runtime, type, DDSI_TYPEID_KIND_MINIMAL, msg);
    exercise_collection_typeobject(runtime, type, DDSI_TYPEID_KIND_COMPLETE, msg);
  }
}

struct ImportedTypePair {
  ddsi_type_pair pair{};
};

static void unref_imported_type_pair(ddsi_domaingv *gv, ImportedTypePair &imported)
{
  if (imported.pair.minimal != nullptr)
    ddsi_type_unref(gv, imported.pair.minimal);
  if (imported.pair.complete != nullptr)
    ddsi_type_unref(gv, imported.pair.complete);
  imported.pair.minimal = nullptr;
  imported.pair.complete = nullptr;
}

static void exercise_type_pair_accessors(ddsi_domaingv *gv, ddsi_type_pair *pair)
{
  if (pair == nullptr)
    return;

  const ddsi_typeid_t *minimal_id = ddsi_type_pair_minimal_id(pair);
  const ddsi_typeid_t *complete_id = ddsi_type_pair_complete_id(pair);
  exercise_typeid_accessors(minimal_id);
  exercise_typeid_accessors(complete_id);

  ddsi_type_pair *id_pair = ddsi_type_pair_init(minimal_id, complete_id);
  if (id_pair != nullptr)
  {
    (void) ddsi_type_pair_minimal_id(id_pair);
    (void) ddsi_type_pair_complete_id(id_pair);
    ddsi_type_pair_free(id_pair);
  }

  ddsi_typeinfo_t *type_info = ddsi_type_pair_get_typeinfo(gv, pair);
  if (type_info != nullptr)
    ddsi_typeinfo_free(type_info);
}

static bool import_generated_type_pair(ddsi_domaingv *gv, TypeGraph &graph, ddsi_type *root, ImportedTypePair &imported)
{
  memset(&imported, 0, sizeof(imported));

  GeneratedTypeInfoTypeMap generated;
  if (!build_direct_typeinfo_typemap(graph, root, generated))
    return false;

  dds_return_t ret = ddsi_type_add(gv, &imported.pair.minimal, &imported.pair.complete, &generated.type_info, &generated.type_map);
  fini_generated_typeinfo_typemap(generated);
  if (ret != DDS_RETCODE_OK || imported.pair.minimal == nullptr || imported.pair.complete == nullptr)
  {
    unref_imported_type_pair(gv, imported);
    return false;
  }

  exercise_imported_type_accessors(gv, imported.pair.minimal);
  exercise_imported_type_accessors(gv, imported.pair.complete);
  exercise_type_pair_accessors(gv, &imported.pair);
  return true;
}

static dds_return_t add_typeinfo_typemap_retaining_complete(
  ddsi_domaingv *gv,
  ddsi_typeinfo_t *type_info,
  ddsi_typemap_t *type_map,
  ddsi_type **type_complete_out)
{
  *type_complete_out = nullptr;
  if (type_info == nullptr || type_map == nullptr)
    return DDS_RETCODE_BAD_PARAMETER;

  ddsi_type *type_minimal = nullptr;
  ddsi_type *type_complete = nullptr;
  dds_return_t ret = ddsi_type_add(gv, &type_minimal, &type_complete, type_info, type_map);
  if (type_minimal != nullptr)
  {
    exercise_imported_type_accessors(gv, type_minimal);
    ddsi_type_unref(gv, type_minimal);
  }
  if (ret == DDS_RETCODE_OK && type_complete != nullptr)
  {
    exercise_imported_type_accessors(gv, type_complete);
    *type_complete_out = type_complete;
  }
  else if (type_complete != nullptr)
  {
    exercise_imported_type_accessors(gv, type_complete);
    ddsi_type_unref(gv, type_complete);
  }
  return ret;
}

static void add_typeinfo_typemap(ddsi_domaingv *gv, ddsi_typeinfo_t *type_info, ddsi_typemap_t *type_map)
{
  if (type_info == nullptr || type_map == nullptr)
    return;

  ddsi_type *type_minimal = nullptr;
  ddsi_type *type_complete = nullptr;
  (void) ddsi_type_add(gv, &type_minimal, &type_complete, type_info, type_map);
  if (type_minimal != nullptr)
  {
    exercise_imported_type_accessors(gv, type_minimal);
    ddsi_type_unref(gv, type_minimal);
  }
  if (type_complete != nullptr)
  {
    exercise_imported_type_accessors(gv, type_complete);
    ddsi_type_unref(gv, type_complete);
  }
}

static void add_typeinfo_typemap_to_new_runtime(bool allow_recursive_types, ddsi_typeinfo_t *type_info, ddsi_typemap_t *type_map)
{
  Runtime sink(allow_recursive_types);
  add_typeinfo_typemap(sink.gv(), type_info, type_map);
}

static void exercise_typeinfo_typemap_accessors(ddsi_typeinfo_t *type_info, ddsi_typemap_t *type_map)
{
  if (type_info == nullptr || type_map == nullptr)
    return;

  (void) ddsi_typeinfo_present(type_info);
  (void) ddsi_typeinfo_valid(type_info);
  (void) ddsi_typemap_equal(type_map, type_map);

  ddsi_typeinfo_t *dup = ddsi_typeinfo_dup(type_info);
  if (dup != nullptr)
  {
    (void) ddsi_typeinfo_equal(type_info, dup, DDSI_TYPE_INCLUDE_DEPS);
    ddsi_typeinfo_free(dup);
  }

  ddsi_typeid_t *complete_id = ddsi_typeinfo_typeid(type_info, DDSI_TYPEID_KIND_COMPLETE);
  if (complete_id != nullptr)
  {
    (void) ddsi_typemap_get_type_name(type_map, complete_id);
    ddsi_typeid_fini(complete_id);
    ddsrt_free(complete_id);
  }
}

static void import_typeobject(
  Runtime &runtime,
  TypeGraph &graph,
  ddsi_type *root,
  ddsi_typeid_kind_t kind,
  const fuzz_type_graph::FuzzMsg &msg,
  bool mutate)
{
  if (root == nullptr || !is_hash_type(root->xt._d))
    return;

  DDS_XTypes_TypeIdentifier type_id;
  memset(&type_id, 0, sizeof(type_id));
  ddsi_xt_get_typeid_impl(&root->xt, &type_id, kind);

  if (type_id._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
  {
    SccPairSet pairs = make_scc_pairs(graph, type_id, kind);
    if (mutate)
      apply_scc_mutations(pairs, msg);
    if (!pairs.pairs.empty() && pairs.seq_length > 0)
    {
      dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair pairseq;
      memset(&pairseq, 0, sizeof(pairseq));
      pairseq._maximum = static_cast<uint32_t>(pairs.pairs.size());
      pairseq._length = std::min<uint32_t>(pairs.seq_length, static_cast<uint32_t>(pairs.pairs.size()));
      pairseq._buffer = pairs.pairs.data();
      pairseq._release = false;

      bool complete = false;
      std::vector<ddsi_type *> refs;
      ddsrt_mutex_lock(&runtime.gv()->typelib_lock);
      for (uint32_t n = 0; n < pairseq._length; n++)
      {
        ddsi_type *type = nullptr;
        dds_return_t ret = ddsi_type_ref_id_locked_impl(runtime.gv(), &type, &pairseq._buffer[n].type_identifier);
        if (ret == DDS_RETCODE_OK && type != nullptr)
          refs.push_back(type);
      }
      if (!refs.empty())
      {
        dds_return_t ret = ddsi_type_add_scc_typeobjs_locked(runtime.gv(), &pairseq, &pairs.pairs[0].type_identifier, true, &complete);
        if (ret == DDS_RETCODE_OK && complete)
        {
          bool complete_again = false;
          (void) ddsi_type_add_scc_typeobjs_locked(runtime.gv(), &pairseq, &pairs.pairs[0].type_identifier, true, &complete_again);
        }
      }
      ddsrt_mutex_unlock(&runtime.gv()->typelib_lock);
      for (ddsi_type *type : refs)
      {
        exercise_imported_type_accessors(runtime.gv(), type);
        ddsi_type_unref(runtime.gv(), type);
      }
    }
    fini_typeobject_pairs(pairs.pairs);
  }
  else
  {
    DDS_XTypes_TypeObject type_object;
    memset(&type_object, 0, sizeof(type_object));
    ddsi_xt_get_typeobject_kind_impl(&root->xt, &type_object, kind);
    if (mutate)
      apply_typeobject_mutations(type_object, msg);

    import_typeobject_pair(runtime, type_id, type_object);
    ddsi_typeobj_fini_impl(&type_object);
  }
  ddsi_typeid_fini_impl(&type_id);
}

static void import_typeobject(Runtime &runtime, TypeGraph &graph, ddsi_typeid_kind_t kind, const fuzz_type_graph::FuzzMsg &msg)
{
  import_typeobject(runtime, graph, graph.root(), kind, msg, true);
}

static void import_all_typeobjects(Runtime &runtime, TypeGraph &graph, ddsi_typeid_kind_t kind, const fuzz_type_graph::FuzzMsg &msg)
{
  for (OwnedType &slot : graph.types())
    import_typeobject(runtime, graph, &slot.type, kind, msg, false);
}

static void fini_serialized_typeinfo_typemap(SerializedTypeInfoTypeMap &serialized)
{
  ddsrt_free(serialized.typeinfo);
  ddsrt_free(serialized.typemap);
  serialized.typeinfo = nullptr;
  serialized.typemap = nullptr;
  serialized.typeinfo_size = 0;
  serialized.typemap_size = 0;
}

static bool can_export_typeinfo(const ddsi_type *type)
{
  return type != nullptr && type->xt.kind == DDSI_TYPEID_KIND_COMPLETE && is_hash_type(type->xt._d);
}

static bool export_typeinfo_typemap(Runtime &source, TypeGraph &graph, ddsi_type *selected_root,
                                    const fuzz_type_graph::FuzzMsg &msg, SerializedTypeInfoTypeMap &serialized)
{
  if (!can_export_typeinfo(selected_root) || graph.validate(selected_root) != DDS_RETCODE_OK)
    return false;

  import_all_typeobjects(source, graph, DDSI_TYPEID_KIND_COMPLETE, msg);
  import_all_typeobjects(source, graph, DDSI_TYPEID_KIND_MINIMAL, msg);

  DDS_XTypes_TypeIdentifier root_id;
  memset(&root_id, 0, sizeof(root_id));
  ddsi_xt_get_typeid_impl(&selected_root->xt, &root_id, DDSI_TYPEID_KIND_COMPLETE);

  ddsi_type *root = nullptr;
  ddsrt_mutex_lock(&source.gv()->typelib_lock);
  dds_return_t ret = ddsi_type_ref_id_locked_impl(source.gv(), &root, &root_id);
  ddsrt_mutex_unlock(&source.gv()->typelib_lock);
  ddsi_typeid_fini_impl(&root_id);

  if (ret != DDS_RETCODE_OK || root == nullptr)
    return false;

  if (!ddsi_type_resolved(source.gv(), root, DDSI_TYPE_INCLUDE_DEPS))
  {
    ddsi_type_unref(source.gv(), root);
    root = nullptr;

    GeneratedTypeInfoTypeMap generated;
    if (!build_direct_typeinfo_typemap(graph, selected_root, generated))
      return false;

    ret = add_typeinfo_typemap_retaining_complete(source.gv(), &generated.type_info, &generated.type_map, &root);
    fini_generated_typeinfo_typemap(generated);

    if (ret != DDS_RETCODE_OK || root == nullptr)
      return false;
    if (!ddsi_type_resolved(source.gv(), root, DDSI_TYPE_INCLUDE_DEPS))
    {
      ddsi_type_unref(source.gv(), root);
      return false;
    }
  }

  ret = ddsi_type_get_typeinfo_ser(source.gv(), root, &serialized.typeinfo, &serialized.typeinfo_size);
  if (ret == DDS_RETCODE_OK)
    ret = ddsi_type_get_typemap_ser(source.gv(), root, &serialized.typemap, &serialized.typemap_size);
  ddsi_type_unref(source.gv(), root);

  if (ret != DDS_RETCODE_OK)
  {
    fini_serialized_typeinfo_typemap(serialized);
    return false;
  }
  return true;
}

static void check_install_order(bool condition, const char *property, uint32_t index)
{
  if (!condition)
  {
    std::fprintf(stderr, "type install order: %s (pair %u)\n", property, index);
    std::abort();
  }
}

struct InstallNode {
  std::vector<uint32_t> dependencies;
  std::vector<DDS_XTypes_MemberId> member_ids;
  // A struct inherits its base's IDs; an alias exposes its target's IDs.
  uint32_t inherited_from = UINT32_MAX;
  bool invalid_leaf = false;
};

static std::vector<ddsi_type_state> expected_install_states(const std::vector<InstallNode> &nodes,
                                                           const std::vector<bool> &installed)
{
  std::vector<ddsi_type_state> states(nodes.size(), DDSI_TYPE_UNRESOLVED);
  std::vector<std::vector<DDS_XTypes_MemberId>> visible_ids(nodes.size());
  // Dependencies precede their dependents in this model. Recompute from the
  // installed declarations so a missed notification in the receiver is visible.
  for (size_t i = 0; i < nodes.size(); i++)
  {
    if (!installed[i])
      continue;
    const InstallNode &node = nodes[i];
    bool invalid = node.invalid_leaf;
    bool ready = true;
    for (uint32_t dep : node.dependencies)
    {
      assert(dep < i);
      invalid |= states[dep] == DDSI_TYPE_INVALID;
      ready &= states[dep] == DDSI_TYPE_RESOLVED;
    }

    // A missing base (or intervening alias) ends the visible ancestry. A
    // missing field type does not hide a conflict in the IDs already visible.
    auto &ids = visible_ids[i];
    if (node.inherited_from != UINT32_MAX)
      ids = visible_ids[node.inherited_from];
    ids.insert(ids.end(), node.member_ids.begin(), node.member_ids.end());
    std::sort(ids.begin(), ids.end());
    invalid |= std::adjacent_find(ids.begin(), ids.end()) != ids.end();
    if (invalid)
      states[i] = DDSI_TYPE_INVALID;
    else
      states[i] = ready ? DDSI_TYPE_RESOLVED : DDSI_TYPE_PARTIAL_RESOLVED;
  }
  return states;
}

static bool run_install_order(
  bool allow_recursive_types,
  const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair &pairs,
  const std::vector<uint32_t> &order,
  std::vector<ddsi_type_state> &states,
  const std::vector<InstallNode> &model)
{
  Runtime receiver(allow_recursive_types);
  ddsi_domaingv *gv = receiver.gv();
  std::vector<ddsi_type *> held;
  assert(model.empty() || model.size() == pairs._length);
  std::vector<bool> installed(model.size());
  states.assign(pairs._length, DDSI_TYPE_UNRESOLVED);
  ddsrt_mutex_lock(&gv->typelib_lock);
  // Keep every ID observable even before its definition or any parent arrives.
  bool comparable = true;
  for (uint32_t i = 0; i < pairs._length; i++)
  {
    ddsi_type *type = nullptr;
    const dds_return_t ret = ddsi_type_ref_id_locked_impl(gv, &type, &pairs._buffer[i].type_identifier);
    if (ret == DDS_RETCODE_OUT_OF_RESOURCES)
    {
      comparable = false;
      break;
    }
    check_install_order(ret == DDS_RETCODE_OK && type != nullptr, "could not retain type ID", i);
    held.push_back(type);
  }
  bool retry_pending = false;
  for (size_t step = 0; comparable && step < order.size(); step++)
  {
    const uint32_t i = order[step];
    const DDS_XTypes_TypeIdentifierTypeObjectPair &pair = pairs._buffer[i];
    dds_return_t ret;
    if (pair.type_identifier._d == DDS_XTypes_TI_STRONGLY_CONNECTED_COMPONENT)
    {
      bool complete = false;
      ret = ddsi_type_add_scc_typeobjs_locked(gv, &pairs, &pair.type_identifier, true, &complete);
    }
    else
      ret = ddsi_type_add_typeobj(gv, held[i], &pair.type_object);
    if (ret == DDS_RETCODE_OUT_OF_RESOURCES)
    {
      comparable = false;
      break;
    }

    for (uint32_t n = 0; n < pairs._length; n++)
    {
      if (states[n] == DDSI_TYPE_RESOLVED || states[n] == DDSI_TYPE_INVALID)
        check_install_order(held[n]->state == states[n], "terminal state changed", n);
      states[n] = held[n]->state;
    }

    // Inspect the stored fields independently of the dependency index, including
    // plain collection records whose element or key may be waiting on a definition.
    retry_pending = false;
    ddsrt_avl_iter_t iter;
    for (void *node = ddsrt_avl_iter_first(ddsi_get_typelib_treedef(), &gv->typelib, &iter);
         node != nullptr; node = ddsrt_avl_iter_next(&iter))
    {
      const auto *type = static_cast<const ddsi_type *>(node);
      if (type->retry_validation)
        retry_pending = true;
      if (type->state == DDSI_TYPE_RESOLVED)
      {
        check_install_order(ddsi_xt_has_definition(&type->xt), "published type has no definition", i);
        for_each_type_dependency(type, [i](const ddsi_type *child) {
          check_install_order(child != nullptr && child->state == DDSI_TYPE_RESOLVED,
                              "published type has an unresolved dependency", i);
        });
      }
    }
    if (model.empty())
      check_install_order(ret == DDS_RETCODE_OK, "receiver rejected an exported definition", i);
    else
    {
      if (retry_pending)
        break;
      installed[i] = true;
      const auto expected = expected_install_states(model, installed);
      // An error is returned for an invalid definition being installed. A valid
      // dependency that reveals an error in an earlier dependent still succeeds.
      const auto expected_ret = (expected[i] == DDSI_TYPE_INVALID) ? DDS_RETCODE_BAD_PARAMETER : DDS_RETCODE_OK;
      if (ret != expected_ret)
      {
        std::fprintf(stderr, "step %zu: installing pair %u returned %d, expected %d\n", step + 1, i, ret, expected_ret);
        std::abort();
      }
      for (uint32_t n = 0; n < pairs._length; n++)
      {
        if (states[n] != expected[n])
        {
          std::fprintf(stderr, "step %zu: after installing pair %u, pair %u has state %d, expected %d\n",
                       step + 1, i, n, states[n], expected[n]);
          std::abort();
        }
      }
    }
  }
  for (ddsi_type *type : held)
    ddsi_type_unref_locked(gv, type);
  ddsrt_mutex_unlock(&gv->typelib_lock);
  // Validation of a dependent can request a retry without changing the return
  // code for the type just installed. Such a run has no final disposition yet.
  return comparable && !retry_pending;
}

static void compare_install_orders(
  bool allow_recursive_types,
  const dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair &exported,
  uint32_t selector, const std::vector<InstallNode> &model = {})
{
  if (exported._length == 0 || exported._length > kMaxTypes)
    return;

  // Distinct complete types can have the same minimal ID. Keep one pair per
  // ID, and one installation step per verified strongly connected component.
  std::vector<DDS_XTypes_TypeIdentifierTypeObjectPair> unique;
  std::vector<uint32_t> order;
  for (uint32_t i = 0; i < exported._length; i++)
  {
    const auto &pair = exported._buffer[i];
    if (std::any_of(unique.begin(), unique.end(), [&](const DDS_XTypes_TypeIdentifierTypeObjectPair &p) {
          return ddsi_typeid_compare_impl(&p.type_identifier, &pair.type_identifier) == 0;
        }))
      continue;
    if (std::none_of(order.begin(), order.end(), [&](uint32_t n) {
          return same_scc_component(unique[n].type_identifier, pair.type_identifier);
        }))
      order.push_back(static_cast<uint32_t>(unique.size()));
    unique.push_back(pair);
  }
  dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair pairs{};
  pairs._length = pairs._maximum = static_cast<uint32_t>(unique.size());
  pairs._buffer = unique.data(); // Borrowed TypeObjects live through both runs.

  // Each digit selects one of the remaining units. For small graphs, successive
  // selector values enumerate every permutation, starting with the exported order.
  for (uint32_t i = 0; i + 1 < order.size(); i++)
  {
    const uint32_t remaining = static_cast<uint32_t>(order.size()) - i;
    std::swap(order[i], order[i + selector % remaining]);
    selector /= remaining;
  }
  std::vector<ddsi_type_state> forward, reverse;
  if (!run_install_order(allow_recursive_types, pairs, order, forward, model))
    return;
  std::reverse(order.begin(), order.end());
  if (!run_install_order(allow_recursive_types, pairs, order, reverse, model))
    return;
  for (uint32_t i = 0; i < pairs._length; i++)
  {
    check_install_order(forward[i] == reverse[i], "final state depends on installation order", i);
    if (model.empty())
      check_install_order(forward[i] == DDSI_TYPE_RESOLVED, "exported definition failed to resolve", i);
  }
}

struct InstallGraph {
  std::vector<InstallNode> nodes;
  std::vector<DDS_XTypes_TypeIdentifierTypeObjectPair> pairs;

  InstallGraph() = default;
  ~InstallGraph() { fini_typeobject_pairs(pairs); }
  InstallGraph(const InstallGraph &) = delete;
  InstallGraph &operator=(const InstallGraph &) = delete;
};

static bool make_install_node(TypeGraph &graph, const OwnedType &slot,
                              const std::unordered_map<const ddsi_type *, uint32_t> &indices, InstallNode &node)
{
  if (slot.annotations_initialized)
    return false;
  const ddsi_type *type = &slot.type;
  const ddsi_type *inherited_from = nullptr;
  switch (type->xt._d)
  {
    case DDS_XTypes_TK_STRUCTURE:
    {
      const auto &structure = type->xt._u.structure;
      inherited_from = structure.base_type;
      if (inherited_from != nullptr)
      {
        const ddsi_type *base = inherited_from;
        while (base->xt._d == DDS_XTypes_TK_ALIAS)
          base = base->xt._u.alias.related_type;
        if (base->xt._d != DDS_XTypes_TK_STRUCTURE || base->xt._u.structure.flags != structure.flags)
          return false;
      }
      for (uint32_t n = 0; n < structure.members.length; n++)
      {
        const auto &member = structure.members.seq[n];
        if (member.flags != DDS_XTypes_TRY_CONSTRUCT1)
          return false;
        node.member_ids.push_back(member.id);
      }
      break;
    }
    case DDS_XTypes_TK_ALIAS:
      inherited_from = type->xt._u.alias.related_type;
      break;
    case DDS_XTypes_TK_ENUM:
    case DDS_XTypes_TK_BITMASK:
    case DDS_XTypes_TK_BITSET:
    {
      // These declarations have no type dependencies. Classify them in
      // isolation, before either receiver exists.
      const dds_return_t ret = graph.validate(type);
      if (ret != DDS_RETCODE_OK && ret != DDS_RETCODE_BAD_PARAMETER)
        return false;
      node.invalid_leaf = ret == DDS_RETCODE_BAD_PARAMETER;
      break;
    }
    default:
      return false;
  }

  // A wrapped or otherwise unmodelled reference excludes its owner as well.
  bool supported = true;
  for_each_type_dependency(type, [&](const ddsi_type *child) {
    if (child->xt.kind != DDSI_TYPEID_KIND_FULLY_DESCRIPTIVE)
    {
      const auto dep = indices.find(child);
      if (dep == indices.end())
        supported = false;
      else
      {
        node.dependencies.push_back(dep->second);
        if (child == inherited_from)
          node.inherited_from = dep->second;
      }
    }
  });
  return supported;
}

static bool build_install_graph(TypeGraph &graph, const ddsi_type *root, ddsi_typeid_kind_t kind, InstallGraph &model)
{
  if (root == nullptr)
    return false;
  // TypeGraph's direct member, base and alias references always point to
  // earlier declarations. Include other users of a shared dependency and
  // unrelated controls, even when the selected root does not reach them.
  std::unordered_map<const ddsi_type *, uint32_t> indices;
  for (const OwnedType &slot : graph.types())
  {
    InstallNode node;
    if (!make_install_node(graph, slot, indices, node))
    {
      if (&slot.type == root)
        return false;
      continue;
    }
    const ddsi_type *type = &slot.type;
    // In particular, two aliases of the same target may share one minimal
    // identifier. Both source references then denote one receiver record.
    DDS_XTypes_TypeIdentifier id{};
    ddsi_xt_get_typeid_impl(&type->xt, &id, kind);
    const auto found = std::find_if(model.pairs.begin(), model.pairs.end(), [&](const DDS_XTypes_TypeIdentifierTypeObjectPair &pair) {
      return ddsi_typeid_compare_impl(&pair.type_identifier, &id) == 0;
    });
    indices.emplace(type, static_cast<uint32_t>(found - model.pairs.begin()));
    if (found != model.pairs.end())
    {
      ddsi_typeid_fini_impl(&id);
      continue;
    }
    model.nodes.push_back(std::move(node));
    model.pairs.emplace_back();
    model.pairs.back().type_identifier = id;
    ddsi_xt_get_typeobject_kind_impl(&type->xt, &model.pairs.back().type_object, kind);
  }
  return indices.find(root) != indices.end();
}

static void exercise_install_order(const fuzz_type_graph::FuzzMsg &msg, const fuzz_type_graph::ActionEntry &entry)
{
  const auto kind = (entry.flags() & 1u) ? DDSI_TYPEID_KIND_MINIMAL : DDSI_TYPEID_KIND_COMPLETE;
  SerializedTypeInfoTypeMap serialized;
  InstallGraph model;
  bool modelled;
  {
    Runtime source(msg.allow_recursive_types());
    TypeGraph graph(source.gv(), msg);
    ddsi_type *root = graph.typeinfo_root(msg.root());
    modelled = build_install_graph(graph, root, kind, model);
    if (!modelled && !export_typeinfo_typemap(source, graph, root, msg, serialized))
      return;
  }
  if (modelled)
  {
    dds_sequence_DDS_XTypes_TypeIdentifierTypeObjectPair pairs{};
    pairs._length = pairs._maximum = static_cast<uint32_t>(model.pairs.size());
    pairs._buffer = model.pairs.data();
    compare_install_orders(msg.allow_recursive_types(), pairs, entry.target(), model.nodes);
    return;
  }
  ddsi_typemap_t *map = ddsi_typemap_deser(serialized.typemap, serialized.typemap_size);
  fini_serialized_typeinfo_typemap(serialized);
  if (map != nullptr)
  {
    const auto &exported = (kind == DDSI_TYPEID_KIND_MINIMAL) ? map->x.identifier_object_pair_minimal : map->x.identifier_object_pair_complete;
    compare_install_orders(msg.allow_recursive_types(), exported, entry.target());
    ddsi_typemap_fini(map);
    ddsrt_free(map);
  }
}

static dds_type_consistency_enforcement_qospolicy_t type_consistency(uint32_t flags)
{
  dds_type_consistency_enforcement_qospolicy_t tce;
  memset(&tce, 0, sizeof(tce));
  tce.kind = (flags & 0x01u) != 0 ?
    DDS_TYPE_CONSISTENCY_DISALLOW_TYPE_COERCION :
    DDS_TYPE_CONSISTENCY_ALLOW_TYPE_COERCION;
  tce.ignore_sequence_bounds = (flags & 0x02u) == 0;
  tce.ignore_string_bounds = (flags & 0x04u) == 0;
  tce.ignore_member_names = (flags & 0x08u) != 0;
  tce.prevent_type_widening = (flags & 0x10u) != 0;
  tce.force_type_validation = (flags & 0x20u) != 0;
  return tce;
}

static enum ddsi_strong_assignability strong_assignability(uint32_t flags)
{
  return (flags & 0x800u) != 0 ? DDSI_STRONG_ASSIGNABILITY_STRICT : DDSI_STRONG_ASSIGNABILITY_RELAXED;
}

static uint32_t assignability_resolved_kind(uint32_t selector)
{
  switch (selector & 3u)
  {
    case 1:
      return DDS_XTypes_EK_MINIMAL;
    case 2:
      return DDS_XTypes_EK_COMPLETE;
    default:
      return DDS_XTypes_EK_BOTH;
  }
}

static void run_assignability(Runtime &runtime, TypeGraph &graph, uint32_t root, uint32_t target, uint32_t peer, uint32_t flags)
{
  ddsi_type *rd_type = graph.type_at(root, target);
  ddsi_type *wr_type = graph.type_at(root, peer);
  if (graph.validate(rd_type) != DDS_RETCODE_OK || graph.validate(wr_type) != DDS_RETCODE_OK)
    return;

  dds_type_consistency_enforcement_qospolicy_t tce = type_consistency(flags);
  // bits 6 to 9 select the resolved kinds, bit 10 the assignability rules
  const ddsi_assignability_rules rules = (flags & 0x400u) != 0 ?
    DDSI_ASSIGNABILITY_RULES_XTYPES_1_4_BETA1 :
    DDSI_ASSIGNABILITY_RULES_XTYPES_1_3;
  rd_type->gv->config.assignability_rules = rules;
  runtime.gv()->config.assignability_rules = rules;
  ddsi_non_assignability_reason reason;
  (void) ddsi_xt_is_assignable_from(rd_type->gv, &rd_type->xt, &wr_type->xt, &tce, strong_assignability(flags), &reason, 0);

  ImportedTypePair rd_pair{};
  ImportedTypePair wr_pair{};
  if (import_generated_type_pair(runtime.gv(), graph, rd_type, rd_pair) &&
      import_generated_type_pair(runtime.gv(), graph, wr_type, wr_pair))
  {
    (void) ddsi_is_assignable_from(
      runtime.gv(),
      &rd_pair.pair,
      assignability_resolved_kind(flags >> 6),
      &wr_pair.pair,
      assignability_resolved_kind(flags >> 8),
      &tce,
      strong_assignability(flags));
  }
  unref_imported_type_pair(runtime.gv(), wr_pair);
  unref_imported_type_pair(runtime.gv(), rd_pair);
}

static void roundtrip_typeinfo_typemap(const fuzz_type_graph::FuzzMsg &msg)
{
  SerializedTypeInfoTypeMap serialized;
  {
    Runtime source(msg.allow_recursive_types());
    TypeGraph graph(source.gv(), msg);
    if (!export_typeinfo_typemap(source, graph, graph.typeinfo_root(msg.root()), msg, serialized))
      return;
  }

  ddsi_typeinfo_t *type_info = ddsi_typeinfo_deser(serialized.typeinfo, serialized.typeinfo_size);
  ddsi_typemap_t *type_map = ddsi_typemap_deser(serialized.typemap, serialized.typemap_size);
  fini_serialized_typeinfo_typemap(serialized);

  apply_typeinfo_typemap_mutations(type_info, type_map, msg);

  if (type_info != nullptr && type_map != nullptr)
    add_typeinfo_typemap_to_new_runtime(msg.allow_recursive_types(), type_info, type_map);

  if (type_info != nullptr)
    ddsi_typeinfo_free(type_info);
  if (type_map != nullptr)
  {
    ddsi_typemap_fini(type_map);
    ddsrt_free(type_map);
  }
}

static void roundtrip_generated_typeinfo_typemap(const fuzz_type_graph::FuzzMsg &msg)
{
  Runtime source(msg.allow_recursive_types());
  TypeGraph graph(source.gv(), msg);
  GeneratedTypeInfoTypeMap generated;
  if (!build_direct_typeinfo_typemap(graph, generated, msg.root()))
    return;

  exercise_typeinfo_typemap_accessors(&generated.type_info, &generated.type_map);
  apply_typeinfo_typemap_mutations(&generated.type_info, &generated.type_map, msg);

  SerializedTypeInfoTypeMap serialized;
  if (!serialize_typeinfo_typemap(&generated.type_info, &generated.type_map, serialized))
  {
    fini_generated_typeinfo_typemap(generated);
    return;
  }
  fini_generated_typeinfo_typemap(generated);

  ddsi_typeinfo_t *type_info = ddsi_typeinfo_deser(serialized.typeinfo, serialized.typeinfo_size);
  ddsi_typemap_t *type_map = ddsi_typemap_deser(serialized.typemap, serialized.typemap_size);
  fini_serialized_typeinfo_typemap(serialized);

  exercise_typeinfo_typemap_accessors(type_info, type_map);
  if (type_info != nullptr && type_map != nullptr)
    add_typeinfo_typemap(source.gv(), type_info, type_map);

  if (type_info != nullptr)
    ddsi_typeinfo_free(type_info);
  if (type_map != nullptr)
  {
    ddsi_typemap_fini(type_map);
    ddsrt_free(type_map);
  }
}

static void import_direct_typeinfo_typemap(const fuzz_type_graph::FuzzMsg &msg)
{
  Runtime source(msg.allow_recursive_types());
  TypeGraph graph(source.gv(), msg);
  GeneratedTypeInfoTypeMap generated;
  if (!build_direct_typeinfo_typemap(graph, generated, msg.root()))
    return;

  exercise_typeinfo_typemap_accessors(&generated.type_info, &generated.type_map);
  apply_typeinfo_typemap_mutations(&generated.type_info, &generated.type_map, msg);
  add_typeinfo_typemap(source.gv(), &generated.type_info, &generated.type_map);
  fini_generated_typeinfo_typemap(generated);
}

// The type builder turns a resolved type from the type library into a topic
// descriptor, so everything it produces must be acceptable to topic creation
// and usable by the serializer. These checks abort on anything that cannot be
// explained by the type, so that libFuzzer reports it.

constexpr uint32_t kMaxTypeBuilderSampleSize = 64u * 1024u;
constexpr size_t kMaxTypeBuilderData = 64u * 1024u;
constexpr size_t kTypeBuilderPrintBuffer = 1024u;

struct TypeBuilderStats {
  uint64_t actions = 0;
  uint64_t no_root = 0;
  uint64_t invalid_root = 0;
  uint64_t not_imported = 0;
  uint64_t not_resolved = 0;
  uint64_t built = 0;
  uint64_t unsupported = 0;
  uint64_t bad_parameter = 0;
  uint64_t array_of_arrays = 0;
  uint64_t too_large = 0;
  uint64_t data_normalized[2] = {0, 0};
  uint64_t data_discarded[2] = {0, 0};
  uint64_t key_normalized[2] = {0, 0};
  uint64_t unsupported_normalized[2] = {0, 0};
  uint64_t read_into_filled = 0;
  uint64_t other_representation = 0;
  uint64_t xcdr1_normalize_differs = 0;
};

static TypeBuilderStats g_tb_stats;

static void print_typebuilder_stats()
{
  const TypeBuilderStats &s = g_tb_stats;
  std::fprintf(stderr,
    "type builder: %llu actions, %llu without root, %llu invalid, %llu not imported, %llu unresolved, "
    "%llu built (%llu with arrays of arrays, %llu too large for samples), %llu unsupported, %llu bad parameter; "
    "data normalized XCDR1 %llu XCDR2 %llu, discarded XCDR1 %llu XCDR2 %llu; "
    "keys normalized XCDR1 %llu XCDR2 %llu; normalized in an unsupported representation XCDR1 %llu XCDR2 %llu; "
    "read into a filled sample %llu, through the other representation %llu; "
    "XCDR1 normalization differs between builds %llu\n",
    (unsigned long long) s.actions, (unsigned long long) s.no_root, (unsigned long long) s.invalid_root,
    (unsigned long long) s.not_imported, (unsigned long long) s.not_resolved, (unsigned long long) s.built,
    (unsigned long long) s.array_of_arrays, (unsigned long long) s.too_large, (unsigned long long) s.unsupported,
    (unsigned long long) s.bad_parameter, (unsigned long long) s.data_normalized[0], (unsigned long long) s.data_normalized[1],
    (unsigned long long) s.data_discarded[0], (unsigned long long) s.data_discarded[1],
    (unsigned long long) s.key_normalized[0], (unsigned long long) s.key_normalized[1],
    (unsigned long long) s.unsupported_normalized[0], (unsigned long long) s.unsupported_normalized[1],
    (unsigned long long) s.read_into_filled, (unsigned long long) s.other_representation,
    (unsigned long long) s.xcdr1_normalize_differs);
}

// FUZZ_TYPE_GRAPH_STATS=1 prints the counters at exit, =2 also the outcome
// of every type builder action (useful when writing seeds).
static int typebuilder_verbosity()
{
  static int verbosity = -1;
  if (verbosity < 0)
  {
    const char *env = std::getenv("FUZZ_TYPE_GRAPH_STATS");
    verbosity = env != nullptr ? std::atoi(env) : 0;
    if (verbosity > 0)
      std::atexit(print_typebuilder_stats);
  }
  return verbosity;
}

[[noreturn]] static void typebuilder_failure(const char *what)
{
  std::fprintf(stderr, "type builder: %s\n", what);
  std::abort();
}

static void typebuilder_check(bool condition, const char *what)
{
  if (!condition)
    typebuilder_failure(what);
}

using ByteVec = std::vector<unsigned char>;

static const dds_cdrstream_allocator *tb_allocator()
{
  return &dds_cdrstream_default_allocator;
}

static int xcdr_index(enum dds_cdr_enc_version version)
{
  return version == DDSI_RTPS_CDR_ENC_VERSION_1 ? 0 : 1;
}

static uint32_t xcdr_flag(enum dds_cdr_enc_version version)
{
  return version == DDSI_RTPS_CDR_ENC_VERSION_1 ? DDS_DATA_REPRESENTATION_FLAG_XCDR1 : DDS_DATA_REPRESENTATION_FLAG_XCDR2;
}

// The serializer wants a buffer even for empty data
static unsigned char *buffer_of(ByteVec &data)
{
  static unsigned char empty;
  return data.empty() ? &empty : data.data();
}

static const unsigned char *buffer_of(const ByteVec &data)
{
  static const unsigned char empty = 0;
  return data.empty() ? &empty : data.data();
}

static ByteVec ostream_bytes(const dds_ostream_t &os)
{
  return os.m_index == 0 ? ByteVec() : ByteVec(os.m_buffer, os.m_buffer + os.m_index);
}

class BuiltDescriptor {
public:
  BuiltDescriptor() = default;
  BuiltDescriptor(const BuiltDescriptor &) = delete;
  BuiltDescriptor &operator=(const BuiltDescriptor &) = delete;
  ~BuiltDescriptor()
  {
    if (cdr_initialized)
      dds_cdrstream_desc_fini(&cdr, tb_allocator());
    if (built)
      ddsi_topic_descriptor_fini(&desc);
  }

  dds_topic_descriptor_t desc{};
  bool built = false;
  dds_cdrstream_desc cdr{};
  bool cdr_initialized = false;
  uint32_t supported = 0;
  uint32_t keysz_xcdr1 = 0;
};

static const ddsi_type *unalias_type(const ddsi_type *type)
{
  for (uint32_t depth = 0; type != nullptr && type->xt._d == DDS_XTypes_TK_ALIAS && depth <= kMaxTypes; depth++)
    type = type->xt._u.alias.related_type;
  return type;
}

// The legacy flag only changes the ops for an array of which the elements
// are (an alias of) an array.
static bool has_array_of_arrays(const ddsi_type *type, std::vector<const ddsi_type *> &seen)
{
  if (type == nullptr || std::find(seen.begin(), seen.end(), type) != seen.end())
    return false;
  seen.push_back(type);
  if (type->xt._d == DDS_XTypes_TK_ARRAY)
  {
    const ddsi_type *element = unalias_type(type->xt._u.array.c.element_type);
    if (element != nullptr && element->xt._d == DDS_XTypes_TK_ARRAY)
      return true;
  }
  bool found = false;
  for_each_type_dependency(type, [&](const ddsi_type *child) {
    if (!found)
      found = has_array_of_arrays(child, seen);
  });
  return found;
}

static enum dds_cdr_type_extensibility expected_extensibility(const ddsi_type *type)
{
  const uint16_t flags = type->xt._d == DDS_XTypes_TK_STRUCTURE ? type->xt._u.structure.flags : type->xt._u.union_type.flags;
  if (flags & DDS_XTypes_IS_MUTABLE)
    return DDS_CDR_TYPE_EXT_MUTABLE;
  if (flags & DDS_XTypes_IS_APPENDABLE)
    return DDS_CDR_TYPE_EXT_APPENDABLE;
  return DDS_CDR_TYPE_EXT_FINAL;
}

// What dds_create_topic and the default sertype check before they use a
// descriptor, plus the consistency of what the type builder fills in.
static void check_descriptor(BuiltDescriptor &b, const ddsi_type *type)
{
  const dds_topic_descriptor_t &d = b.desc;
  const ddsi_type *unaliased = unalias_type(type);
  typebuilder_check(d.m_typename != nullptr && unaliased != nullptr, "missing type name");
  typebuilder_check(std::strcmp(d.m_typename, unaliased->xt._d == DDS_XTypes_TK_STRUCTURE ?
    unaliased->xt._u.structure.detail.type_name : unaliased->xt._u.union_type.detail.type_name) == 0, "wrong type name");
  typebuilder_check(d.m_size > 0, "zero size");
  typebuilder_check(d.m_align == 1 || d.m_align == 2 || d.m_align == 4 || d.m_align == 8 || d.m_align == 16, "invalid alignment");
  typebuilder_check(d.m_size % d.m_align == 0, "size not a multiple of the alignment");
  typebuilder_check((d.m_flagset & ~(DDS_TOPIC_XTYPES_METADATA | DDS_TOPIC_KEY_NO_ALLOC)) == 0, "unexpected descriptor flags");
  typebuilder_check((d.m_flagset & DDS_TOPIC_XTYPES_METADATA) != 0, "no type information");
  typebuilder_check(d.type_information.data != nullptr && d.type_information.sz > 0 &&
    d.type_mapping.data != nullptr && d.type_mapping.sz > 0, "empty type information or mapping");
  typebuilder_check(d.m_nops > 0 && d.m_ops != nullptr, "no ops");

  ddsi_typeinfo_t *type_info = ddsi_typeinfo_deser(d.type_information.data, d.type_information.sz);
  typebuilder_check(type_info != nullptr, "type information does not deserialize");
  const ddsi_typeid_t *complete_id = ddsi_typeinfo_complete_typeid(type_info);
  typebuilder_check(complete_id != nullptr && ddsi_typeid_compare(complete_id, &type->xt.id) == 0, "type information is for another type");
  ddsi_typeinfo_free(type_info);

  std::vector<bool> idx_seen(d.m_nkeys, false);
  for (uint32_t k = 0; k < d.m_nkeys; k++)
  {
    const dds_key_descriptor_t &key = d.m_keys[k];
    typebuilder_check(key.m_name != nullptr && key.m_name[0] != '\0', "key without name");
    typebuilder_check(key.m_offset < d.m_nops && DDS_OP(d.m_ops[key.m_offset]) == DDS_OP_KOF, "key offset does not point to a KOF");
    typebuilder_check(key.m_idx < d.m_nkeys && !idx_seen[key.m_idx], "key indices not a permutation");
    idx_seen[key.m_idx] = true;
    for (uint32_t j = 0; j < k; j++)
      typebuilder_check(std::strcmp(d.m_keys[j].m_name, key.m_name) != 0, "duplicate key name");
  }

  enum dds_cdr_type_extensibility ext;
  typebuilder_check(dds_stream_extensibility(d.m_ops, &ext), "no top-level extensibility");
  typebuilder_check(ext == expected_extensibility(unaliased), "wrong top-level extensibility");

  b.supported = dds_stream_supported_data_representations(d.m_ops);
  typebuilder_check((b.supported & DDS_DATA_REPRESENTATION_FLAG_XCDR2) != 0, "XCDR2 not supported");

  const dds_data_type_properties_t props = dds_stream_data_types(d.m_ops);
  // A key made up of empty structs has no key fields
  typebuilder_check(d.m_nkeys == 0 || (props & DDS_DATA_TYPE_CONTAINS_KEY) != 0, "keys and data type properties disagree");

  // As dds_create_topic does without a data representation QoS: it chooses
  // representations that the type supports
  {
    dds_qos_t *qos = dds_create_qos();
    typebuilder_check(dds_ensure_valid_data_representation(qos, DDS_DATA_REPRESENTATION_RESTRICT_DEFAULT & b.supported, props, DDS_KIND_TOPIC) == DDS_RETCODE_OK,
      "no valid data representation QoS");
    uint32_t n_ids = 0;
    dds_data_representation_id_t *ids = nullptr;
    typebuilder_check(dds_qget_data_representation(qos, &n_ids, &ids) && n_ids > 0, "no data representation chosen");
    for (uint32_t n = 0; n < n_ids; n++)
      typebuilder_check(ids[n] < 32 && ((1u << ids[n]) & b.supported) != 0, "unsupported data representation chosen");
    dds_free(ids);
    dds_delete_qos(qos);
  }

  typebuilder_check(dds_cdrstream_desc_from_topic_desc(&b.cdr, &d) == DDS_RETCODE_OK, "ops refused by the serializer");
  b.cdr_initialized = true;
  typebuilder_check(b.cdr.size == d.m_size && b.cdr.align == d.m_align && b.cdr.keys.nkeys == d.m_nkeys, "serializer descriptor differs");
  typebuilder_check(dds_stream_countops(d.m_ops, d.m_nkeys, d.m_keys) <= d.m_nops, "ops beyond m_nops");

  // As the default sertype does. If the sample can be copied, the serialized
  // form is the sample up to at most the tail padding.
  b.cdr.opt_size_xcdr1 = (b.supported & DDS_DATA_REPRESENTATION_FLAG_XCDR1) ? dds_stream_check_optimize(&b.cdr, DDSI_RTPS_CDR_ENC_VERSION_1) : 0;
  b.cdr.opt_size_xcdr2 = dds_stream_check_optimize(&b.cdr, DDSI_RTPS_CDR_ENC_VERSION_2);
  for (const size_t opt_size : { b.cdr.opt_size_xcdr1, b.cdr.opt_size_xcdr2 })
    typebuilder_check(opt_size == 0 || (opt_size <= b.cdr.size && b.cdr.size - opt_size < b.cdr.align), "copied size does not cover the sample");

  uint32_t keysz_xcdr2;
  typebuilder_check(dds_stream_descriptor_flags(&b.cdr, d.m_flagset, &b.keysz_xcdr1, &keysz_xcdr2) == b.cdr.flagset, "descriptor flags not reproducible");
}

static bool same_descriptor(const dds_topic_descriptor_t &a, const dds_topic_descriptor_t &b, bool compare_ops)
{
  if (a.m_size != b.m_size || a.m_align != b.m_align || a.m_flagset != b.m_flagset ||
      std::strcmp(a.m_typename, b.m_typename) != 0 || a.m_nkeys != b.m_nkeys ||
      a.type_information.sz != b.type_information.sz || a.type_mapping.sz != b.type_mapping.sz ||
      std::memcmp(a.type_information.data, b.type_information.data, a.type_information.sz) != 0 ||
      std::memcmp(a.type_mapping.data, b.type_mapping.data, a.type_mapping.sz) != 0)
    return false;
  for (uint32_t k = 0; k < a.m_nkeys; k++)
  {
    if (std::strcmp(a.m_keys[k].m_name, b.m_keys[k].m_name) != 0 || a.m_keys[k].m_idx != b.m_keys[k].m_idx)
      return false;
    if (compare_ops && a.m_keys[k].m_offset != b.m_keys[k].m_offset)
      return false;
  }
  if (compare_ops && (a.m_nops != b.m_nops || std::memcmp(a.m_ops, b.m_ops, a.m_nops * sizeof(*a.m_ops)) != 0))
    return false;
  return true;
}

constexpr uint64_t kSizeBoundLimit = uint64_t(1) << 40;
constexpr uint32_t kSizeBoundMaxDepth = 1000;

static uint64_t size_bound_add(uint64_t a, uint64_t b)
{
  return std::min(a + b, kSizeBoundLimit);
}

static uint64_t size_bound_mul(uint64_t a, uint64_t b)
{
  return (b != 0 && a > kSizeBoundLimit / b) ? kSizeBoundLimit : a * b;
}

// An upper bound of the size of the C representation of a type, in which
// every item gets the largest padding there can be. Validation excludes
// inline recursion, so the depth limit only guards against surprises.
static uint64_t inline_size_bound(const ddsi_type *type, uint32_t depth)
{
  constexpr uint64_t kPadding = 16, kPointer = 8, kSequence = 32, kLeaf = 16;
  if (type == nullptr || depth > kSizeBoundMaxDepth)
    return kSizeBoundLimit;
  switch (type->xt._d)
  {
    case DDS_XTypes_TK_ALIAS:
      return inline_size_bound(type->xt._u.alias.related_type, depth + 1);
    case DDS_XTypes_TK_STRING8:
      return type->xt._u.str8.bound == 0 ? kPointer : uint64_t(type->xt._u.str8.bound) + 1;
    case DDS_XTypes_TK_STRING16:
      return type->xt._u.str16.bound == 0 ? kPointer : (uint64_t(type->xt._u.str16.bound) + 1) * 4;
    case DDS_XTypes_TK_SEQUENCE:
    case DDS_XTypes_TK_MAP:
      return kSequence;
    case DDS_XTypes_TK_ARRAY:
    {
      uint64_t size = inline_size_bound(type->xt._u.array.c.element_type, depth + 1);
      for (uint32_t n = 0; n < type->xt._u.array.bounds._length; n++)
        size = size_bound_mul(size, type->xt._u.array.bounds._buffer[n]);
      return size;
    }
    case DDS_XTypes_TK_STRUCTURE:
    {
      uint64_t size = kPadding;
      if (type->xt._u.structure.base_type != nullptr)
        size = size_bound_add(size, inline_size_bound(type->xt._u.structure.base_type, depth + 1) + kPadding);
      for (uint32_t n = 0; n < type->xt._u.structure.members.length; n++)
      {
        const xt_struct_member &m = type->xt._u.structure.members.seq[n];
        const bool indirect = (m.flags & (DDS_XTypes_IS_EXTERNAL | DDS_XTypes_IS_OPTIONAL)) != 0;
        size = size_bound_add(size, (indirect ? kPointer : inline_size_bound(m.type, depth + 1)) + kPadding);
      }
      return size;
    }
    case DDS_XTypes_TK_UNION:
    {
      uint64_t largest = 0;
      for (uint32_t n = 0; n < type->xt._u.union_type.members.length; n++)
      {
        const xt_union_member &m = type->xt._u.union_type.members.seq[n];
        largest = std::max(largest, (m.flags & DDS_XTypes_IS_EXTERNAL) ? kPointer : inline_size_bound(m.type, depth + 1));
      }
      return size_bound_add(inline_size_bound(type->xt._u.union_type.disc_type, depth + 1) + 2 * kPadding, largest);
    }
    default:
      return kLeaf;
  }
}

// Failures that the type explains: unsupported constructs (maps, bitsets,
// keys of unsupported types, negative labels of 64-bit discriminators,
// recursion through external array elements, types too large for the
// offsets in the ops) give UNSUPPORTED, and a sample that does not fit in
// 32 bits gives BAD_PARAMETER. Anything else is a bug.
static bool expected_build_failure(dds_return_t ret, const ddsi_type *type)
{
  if (ret == DDS_RETCODE_UNSUPPORTED)
  {
    g_tb_stats.unsupported++;
    return true;
  }
  if (ret == DDS_RETCODE_BAD_PARAMETER)
  {
    g_tb_stats.bad_parameter++;
    return inline_size_bound(type, 0) > UINT32_MAX;
  }
  return false;
}

static void tb_read_sample_into(const dds_cdrstream_desc &desc, void *sample, const ByteVec &data, enum dds_cdr_enc_version version)
{
  dds_istream_t is;
  dds_istream_init_well_formed(&is, static_cast<uint32_t>(data.size()), buffer_of(data), version);
  dds_stream_read_sample(&is, sample, tb_allocator(), &desc);
  dds_istream_fini(&is);
}

static void *tb_read_sample(const dds_cdrstream_desc &desc, const ByteVec &data, enum dds_cdr_enc_version version)
{
  void *sample = ddsrt_calloc(1, desc.size);
  tb_read_sample_into(desc, sample, data, version);
  return sample;
}

static void *tb_read_key(const dds_cdrstream_desc &desc, const ByteVec &data, enum dds_cdr_enc_version version)
{
  void *sample = ddsrt_calloc(1, desc.size);
  dds_istream_t is;
  dds_istream_init_well_formed(&is, static_cast<uint32_t>(data.size()), buffer_of(data), version);
  typebuilder_check(dds_stream_read_key(&is, static_cast<char *>(sample), tb_allocator(), &desc), "reading a normalized key failed");
  dds_istream_fini(&is);
  return sample;
}

static void tb_free_sample(const dds_cdrstream_desc &desc, void *sample)
{
  dds_stream_free_sample(sample, tb_allocator(), desc.ops.ops);
  ddsrt_free(sample);
}

static ByteVec tb_write_sample(const dds_cdrstream_desc &desc, const void *sample, enum dds_cdr_enc_version version)
{
  dds_ostream_t os;
  dds_ostream_init(&os, tb_allocator(), 0, version);
  typebuilder_check(dds_stream_write_sample(&os, tb_allocator(), sample, &desc), "writing a sample that was read failed");
  ByteVec out = ostream_bytes(os);
  dds_ostream_fini(&os, tb_allocator());
  return out;
}

static ByteVec tb_write_key(const dds_cdrstream_desc &desc, const void *sample, enum dds_cdr_key_serialization_kind kind, enum dds_cdr_enc_version version)
{
  dds_ostream_t os;
  dds_ostream_init(&os, tb_allocator(), 0, version);
  typebuilder_check(dds_stream_write_key(&os, kind, tb_allocator(), static_cast<const char *>(sample), &desc), "writing a key failed");
  ByteVec out = ostream_bytes(os);
  dds_ostream_fini(&os, tb_allocator());
  return out;
}

static enum dds_stream_normalize_result tb_normalize(const dds_cdrstream_desc &desc, ByteVec &data, bool bswap,
  enum dds_cdr_enc_version version, bool just_key)
{
  uint32_t actual_size = 0;
  const enum dds_stream_normalize_result res =
    dds_stream_normalize(buffer_of(data), static_cast<uint32_t>(data.size()), bswap, version, &desc, just_key, &actual_size);
  if (res == DDS_STREAM_NORMALIZE_SUCCESS)
  {
    typebuilder_check(actual_size <= data.size(), "normalized size beyond the input");
    data.resize(actual_size);
  }
  return res;
}

// Serializer output must be accepted by the serializer, in full.
static void check_normalizes(const dds_cdrstream_desc &desc, const ByteVec &data, bool bswap, enum dds_cdr_enc_version version,
  bool just_key, const ByteVec &expected, const char *what)
{
  ByteVec copy = data;
  typebuilder_check(tb_normalize(desc, copy, bswap, version, just_key) == DDS_STREAM_NORMALIZE_SUCCESS, what);
  typebuilder_check(copy == expected, what);
}

static void print_data(const dds_cdrstream_desc &desc, const ByteVec &data, enum dds_cdr_enc_version version, bool just_key)
{
  char buf[kTypeBuilderPrintBuffer];
  dds_istream_t is;
  dds_istream_init_well_formed(&is, static_cast<uint32_t>(data.size()), buffer_of(data), version);
  if (just_key)
    (void) dds_stream_print_key(&is, &desc, buf, sizeof(buf));
  else
    (void) dds_stream_print_sample(&is, &desc, buf, sizeof(buf));
  dds_istream_fini(&is);
}

static constexpr bool kNativeLittleEndian = (DDSRT_ENDIAN == DDSRT_LITTLE_ENDIAN);

static void check_keys_of_sample(const dds_cdrstream_desc &desc, const ByteVec &data, const void *sample, enum dds_cdr_enc_version version)
{
  // Key from the serialized data and key from the sample, in the
  // representation of the data and in XCDR2 as a serdata keeps it
  dds_istream_t is;
  ByteVec key2;
  for (enum dds_cdr_enc_version out_version : { version, DDSI_RTPS_CDR_ENC_VERSION_2 })
  {
    dds_ostream_t os;
    dds_ostream_init(&os, tb_allocator(), 0, out_version);
    dds_istream_init_well_formed(&is, static_cast<uint32_t>(data.size()), buffer_of(data), version);
    typebuilder_check(dds_stream_extract_key_from_data(&is, &os, tb_allocator(), &desc), "extracting the key from normalized data failed");
    dds_istream_fini(&is);
    ByteVec extracted = ostream_bytes(os);
    dds_ostream_fini(&os, tb_allocator());
    typebuilder_check(extracted == tb_write_key(desc, sample, DDS_CDR_KEY_SERIALIZATION_SAMPLE, out_version),
      "key extracted from data differs from key written from the sample");
    typebuilder_check(dds_stream_getsize_key(static_cast<const char *>(sample), &desc, out_version) == extracted.size(),
      "getsize of the key differs from the size written");
    if (out_version == DDSI_RTPS_CDR_ENC_VERSION_2)
      key2 = extracted;
  }
  if (desc.keys.nkeys == 0)
    return;

  // The XCDR2 key is valid key data, and converting it to a key once more
  // changes nothing
  check_normalizes(desc, key2, false, DDSI_RTPS_CDR_ENC_VERSION_2, true, key2, "extracted key does not normalize");
  print_data(desc, key2, DDSI_RTPS_CDR_ENC_VERSION_2, true);
  {
    dds_ostream_t os;
    dds_ostream_init(&os, tb_allocator(), 0, DDSI_RTPS_CDR_ENC_VERSION_2);
    dds_istream_init_well_formed(&is, static_cast<uint32_t>(key2.size()), buffer_of(key2), DDSI_RTPS_CDR_ENC_VERSION_2);
    typebuilder_check(dds_stream_extract_key_from_key(&is, &os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, tb_allocator(), &desc), "key from key failed");
    dds_istream_fini(&is);
    typebuilder_check(ostream_bytes(os) == key2, "key from key changes the key");
    dds_ostream_fini(&os, tb_allocator());
  }

  // The key hash input computed from the key, as a serdata does, and from
  // the sample
  ByteVec keyhash;
  {
    dds_ostreamBE_t os;
    dds_ostreamBE_init(&os, tb_allocator(), 0, DDSI_RTPS_CDR_ENC_VERSION_2);
    dds_istream_init_well_formed(&is, static_cast<uint32_t>(key2.size()), buffer_of(key2), DDSI_RTPS_CDR_ENC_VERSION_2);
    typebuilder_check(dds_stream_extract_keyBE_from_key(&is, &os, DDS_CDR_KEY_SERIALIZATION_KEYHASH, tb_allocator(), &desc), "key hash from key failed");
    dds_istream_fini(&is);
    keyhash = ostream_bytes(os.x);
    dds_ostreamBE_fini(&os, tb_allocator());
  }
  {
    dds_ostreamBE_t os;
    dds_ostreamBE_init(&os, tb_allocator(), 0, DDSI_RTPS_CDR_ENC_VERSION_2);
    typebuilder_check(dds_stream_write_keyBE(&os, DDS_CDR_KEY_SERIALIZATION_KEYHASH, tb_allocator(), static_cast<const char *>(sample), &desc), "key hash from sample failed");
    typebuilder_check(ostream_bytes(os.x) == keyhash, "key hash from key differs from key hash from sample");
    dds_ostreamBE_fini(&os, tb_allocator());
  }
  if (desc.flagset & DDS_TOPIC_FIXED_KEY_XCDR2_KEYHASH)
  {
    // A key hash that is the key-holder itself must give the key back
    typebuilder_check(keyhash.size() <= DDS_FIXED_KEY_MAX_SIZE, "fixed-size key hash too long");
    unsigned char padded[DDS_FIXED_KEY_MAX_SIZE] = {0};
    if (!keyhash.empty())
      std::memcpy(padded, keyhash.data(), keyhash.size());
    void *key_sample = ddsrt_calloc(1, desc.size);
    typebuilder_check(dds_stream_read_keyhash(padded, key_sample, tb_allocator(), &desc, 0), "reading a computed key hash failed");
    typebuilder_check(tb_write_key(desc, key_sample, DDS_CDR_KEY_SERIALIZATION_SAMPLE, DDSI_RTPS_CDR_ENC_VERSION_2) == key2,
      "key read from the key hash differs");
    tb_free_sample(desc, key_sample);
  }
}

// The descriptor without the memcpy fast paths
static dds_cdrstream_desc plain_desc(const dds_cdrstream_desc &desc)
{
  dds_cdrstream_desc plain = desc;
  plain.opt_size_xcdr1 = plain.opt_size_xcdr2 = 0;
  return plain;
}

// A reader that reuses its samples reads into one that holds another
// value, which must give what reading into an empty sample gives. The other
// value is the all-zero sample, if that can be written and read.
static void check_read_into_filled_sample(const dds_cdrstream_desc &plain, const ByteVec &data, const ByteVec &plain_out,
  enum dds_cdr_enc_version version)
{
  ByteVec zero_data;
  {
    // An all-zero sample holds no memory
    void *zero = ddsrt_calloc(1, plain.size);
    dds_ostream_t os;
    dds_ostream_init(&os, tb_allocator(), 0, version);
    const bool ok = dds_stream_write_sample(&os, tb_allocator(), zero, &plain);
    zero_data = ostream_bytes(os);
    dds_ostream_fini(&os, tb_allocator());
    ddsrt_free(zero);
    if (!ok || tb_normalize(plain, zero_data, false, version, false) != DDS_STREAM_NORMALIZE_SUCCESS)
      return;
  }
  g_tb_stats.read_into_filled++;
  void *sample = tb_read_sample(plain, zero_data, version);
  const ByteVec zero_out = tb_write_sample(plain, sample, version);
  tb_read_sample_into(plain, sample, data, version);
  typebuilder_check(tb_write_sample(plain, sample, version) == plain_out, "reading into a filled sample differs from reading into an empty one");
  tb_read_sample_into(plain, sample, zero_data, version);
  typebuilder_check(tb_write_sample(plain, sample, version) == zero_out, "reading into a filled sample differs from reading into an empty one");
  tb_free_sample(plain, sample);
}

// XCDR1 data written as XCDR2 and read back gives the same XCDR1. The other
// way round only XCDR1 is stable: XCDR1 cannot tell an absent optional
// member from a present one that serializes to nothing.
static void check_other_representation(const dds_cdrstream_desc &plain, const void *sample, const ByteVec &plain_out,
  enum dds_cdr_enc_version version, uint32_t supported)
{
  const enum dds_cdr_enc_version other = version == DDSI_RTPS_CDR_ENC_VERSION_1 ? DDSI_RTPS_CDR_ENC_VERSION_2 : DDSI_RTPS_CDR_ENC_VERSION_1;
  if ((supported & xcdr_flag(other)) == 0)
    return;
  g_tb_stats.other_representation++;
  const ByteVec other_out = tb_write_sample(plain, sample, other);
  check_normalizes(plain, other_out, false, other, false, other_out, "data written in the other representation does not normalize");
  void *copy = tb_read_sample(plain, other_out, other);
  if (version == DDSI_RTPS_CDR_ENC_VERSION_1)
    typebuilder_check(tb_write_sample(plain, copy, version) == plain_out, "XCDR1 data changes in a round trip through XCDR2");
  else
    typebuilder_check(tb_write_sample(plain, copy, other) == other_out, "XCDR1 written from XCDR2 data does not round trip");
  tb_free_sample(plain, copy);
}

// Data that normalized: read, write, normalize again, read and write again.
static void check_normalized_data(const dds_cdrstream_desc &desc, const ByteVec &data, enum dds_cdr_enc_version version, uint32_t supported)
{
  print_data(desc, data, version, false);
  void *sample = tb_read_sample(desc, data, version);
  const ByteVec out = tb_write_sample(desc, sample, version);

  const size_t size = dds_stream_getsize_sample(static_cast<const char *>(sample), &desc, version);
  typebuilder_check(size == out.size(), "getsize differs from the size written");

  // Copying the sample also copies the padding between members, so the
  // memcpy fast paths must write the same values, not the same bytes
  const dds_cdrstream_desc plain = plain_desc(desc);
  const ByteVec plain_out = tb_write_sample(plain, sample, version);
  if (plain_out != out)
  {
    typebuilder_check((version == DDSI_RTPS_CDR_ENC_VERSION_1 ? desc.opt_size_xcdr1 : desc.opt_size_xcdr2) != 0 && plain_out.size() == out.size(),
      "write differs without the memcpy fast path");
    void *copy = tb_read_sample(plain, out, version);
    typebuilder_check(tb_write_sample(plain, copy, version) == plain_out, "optimized write differs");
    tb_free_sample(plain, copy);
  }
  check_read_into_filled_sample(plain, data, plain_out, version);
  check_other_representation(plain, sample, plain_out, version, supported);

  // Big-endian output normalizes to the native output
  {
    dds_ostreamBE_t os;
    dds_ostreamBE_init(&os, tb_allocator(), 0, version);
    typebuilder_check(dds_stream_write_sampleBE(&os, tb_allocator(), sample, &desc), "big-endian write failed");
    check_normalizes(desc, ostream_bytes(os.x), kNativeLittleEndian, version, false, plain_out, "big-endian output does not normalize to the native output");
    dds_ostreamBE_fini(&os, tb_allocator());
  }

  check_normalizes(desc, out, false, version, false, out, "written data does not normalize");
  void *sample2 = tb_read_sample(desc, out, version);
  typebuilder_check(tb_write_sample(desc, sample2, version) == out, "write after read after write differs");
  tb_free_sample(desc, sample2);

  check_keys_of_sample(desc, data, sample, version);
  tb_free_sample(desc, sample);
}

// Key data that normalized: read the key, write it, and the same again.
static void check_normalized_key(const dds_cdrstream_desc &desc, const ByteVec &data, enum dds_cdr_enc_version version)
{
  print_data(desc, data, version, true);
  void *sample = tb_read_key(desc, data, version);
  const ByteVec out = tb_write_key(desc, sample, DDS_CDR_KEY_SERIALIZATION_SAMPLE, version);
  check_normalizes(desc, out, false, version, true, out, "written key does not normalize");
  void *sample2 = tb_read_key(desc, out, version);
  typebuilder_check(tb_write_key(desc, sample2, DDS_CDR_KEY_SERIALIZATION_SAMPLE, version) == out, "key write after read after write differs");
  tb_free_sample(desc, sample2);

  dds_ostream_t os;
  dds_ostream_init(&os, tb_allocator(), 0, version);
  dds_istream_t is;
  dds_istream_init_well_formed(&is, static_cast<uint32_t>(data.size()), buffer_of(data), version);
  typebuilder_check(dds_stream_extract_key_from_key(&is, &os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, tb_allocator(), &desc), "key from key failed");
  dds_istream_fini(&is);
  typebuilder_check(ostream_bytes(os) == out, "key from key differs from writing the key that was read");
  dds_ostream_fini(&os, tb_allocator());
  tb_free_sample(desc, sample);
}

// The memory layout and the XCDR1 bytes do not depend on whether arrays of
// arrays are nested, so a sample read with one descriptor can be written
// with the other.
static void check_xcdr1_across_builds(const dds_cdrstream_desc &def_opt, const dds_cdrstream_desc &legacy_opt, const ByteVec &data)
{
  // The memcpy fast paths of the two need not be the same
  const dds_cdrstream_desc def = plain_desc(def_opt), legacy = plain_desc(legacy_opt);
  const enum dds_cdr_enc_version v1 = DDSI_RTPS_CDR_ENC_VERSION_1;
  void *sample = tb_read_sample(def, data, v1);
  const ByteVec out = tb_write_sample(def, sample, v1);
  typebuilder_check(tb_write_sample(legacy, sample, v1) == out, "XCDR1 differs between default and legacy builds");
  typebuilder_check(tb_write_key(legacy, sample, DDS_CDR_KEY_SERIALIZATION_SAMPLE, v1) ==
    tb_write_key(def, sample, DDS_CDR_KEY_SERIALIZATION_SAMPLE, v1), "XCDR1 key differs between default and legacy builds");
  tb_free_sample(def, sample);

  check_normalizes(legacy, out, false, v1, false, out, "XCDR1 data of the default build does not normalize with the legacy build");
  void *legacy_sample = tb_read_sample(legacy, out, v1);
  typebuilder_check(tb_write_sample(def, legacy_sample, v1) == out, "XCDR1 read with the legacy build differs when written with the default build");
  tb_free_sample(legacy, legacy_sample);
}

// The receive path normalizes data in the representation its header gives,
// whether the type supports it or not. What normalizes must be safe to use;
// there is nothing to compare it with.
static void exercise_unsupported_representation(const dds_cdrstream_desc &desc, const ByteVec &payload, bool bswap,
  enum dds_cdr_enc_version version)
{
  for (const bool just_key : { false, true })
  {
    ByteVec data = payload;
    if (tb_normalize(desc, data, bswap, version, just_key) != DDS_STREAM_NORMALIZE_SUCCESS)
      continue;
    g_tb_stats.unsupported_normalized[xcdr_index(version)]++;
    print_data(desc, data, version, just_key);
    void *sample = ddsrt_calloc(1, desc.size);
    dds_istream_t is;
    dds_istream_init_well_formed(&is, static_cast<uint32_t>(data.size()), buffer_of(data), version);
    if (just_key)
      (void) dds_stream_read_key(&is, static_cast<char *>(sample), tb_allocator(), &desc);
    else
      dds_stream_read_sample(&is, sample, tb_allocator(), &desc);
    dds_istream_fini(&is);
    dds_ostream_t os;
    dds_ostream_init(&os, tb_allocator(), 0, version);
    if (just_key)
      (void) dds_stream_write_key(&os, DDS_CDR_KEY_SERIALIZATION_SAMPLE, tb_allocator(), static_cast<const char *>(sample), &desc);
    else
      (void) dds_stream_write_sample(&os, tb_allocator(), sample, &desc);
    dds_ostream_fini(&os, tb_allocator());
    tb_free_sample(desc, sample);
    if (!just_key)
    {
      dds_ostream_init(&os, tb_allocator(), 0, DDSI_RTPS_CDR_ENC_VERSION_2);
      dds_istream_init_well_formed(&is, static_cast<uint32_t>(data.size()), buffer_of(data), version);
      (void) dds_stream_extract_key_from_data(&is, &os, tb_allocator(), &desc);
      dds_istream_fini(&is);
      dds_ostream_fini(&os, tb_allocator());
    }
  }
}

static bool has_lenient_try_construct(const ddsi_type *type, std::vector<const ddsi_type *> &seen)
{
  if (type == nullptr || std::find(seen.begin(), seen.end(), type) != seen.end())
    return false;
  seen.push_back(type);
  bool found = false;
  switch (type->xt._d)
  {
    case DDS_XTypes_TK_STRUCTURE:
      for (uint32_t n = 0; n < type->xt._u.structure.members.length; n++)
        found = found || (type->xt._u.structure.members.seq[n].flags & DDS_XTypes_TRY_CONSTRUCT2) != 0;
      break;
    case DDS_XTypes_TK_UNION:
      found = (type->xt._u.union_type.disc_flags & DDS_XTypes_TRY_CONSTRUCT2) != 0;
      for (uint32_t n = 0; n < type->xt._u.union_type.members.length; n++)
        found = found || (type->xt._u.union_type.members.seq[n].flags & DDS_XTypes_TRY_CONSTRUCT2) != 0;
      break;
    case DDS_XTypes_TK_SEQUENCE:
      found = (type->xt._u.seq.c.element_flags & DDS_XTypes_TRY_CONSTRUCT2) != 0;
      break;
    case DDS_XTypes_TK_ARRAY:
      found = (type->xt._u.array.c.element_flags & DDS_XTypes_TRY_CONSTRUCT2) != 0;
      break;
    case DDS_XTypes_TK_MAP:
      found = ((type->xt._u.map.c.element_flags | type->xt._u.map.key_flags) & DDS_XTypes_TRY_CONSTRUCT2) != 0;
      break;
    default:
      break;
  }
  for_each_type_dependency(type, [&](const ddsi_type *child) {
    if (!found)
      found = has_lenient_try_construct(child, seen);
  });
  return found;
}

static void exercise_typebuilder_data(const BuiltDescriptor &def, const BuiltDescriptor *legacy, bool lenient, const std::string &input)
{
  // An encapsulation header as in RTPS selects the version and byte order
  if (input.size() < 4 || input.size() > kMaxTypeBuilderData)
    return;
  const unsigned char *bytes = reinterpret_cast<const unsigned char *>(input.data());
  const unsigned id = bytes[1] & 0x0fu;
  const enum dds_cdr_enc_version version = id >= 6 ? DDSI_RTPS_CDR_ENC_VERSION_2 : DDSI_RTPS_CDR_ENC_VERSION_1;
  const bool bswap = ((id & 1u) != 0) != kNativeLittleEndian;
  const uint32_t padding = bytes[3] & DDS_CDR_HDR_PADDING_MASK;
  if (input.size() - 4 < padding)
    return;
  const ByteVec payload(bytes + 4, bytes + input.size() - padding);
  if ((def.supported & xcdr_flag(version)) == 0)
  {
    exercise_unsupported_representation(def.cdr, payload, bswap, version);
    return;
  }

  for (const bool just_key : { false, true })
  {
    ByteVec data = payload;
    const enum dds_stream_normalize_result res = tb_normalize(def.cdr, data, bswap, version, just_key);

    if (legacy != nullptr && version == DDSI_RTPS_CDR_ENC_VERSION_1)
    {
      // Try-construct other than DISCARD can differ between the nested and
      // flattened forms
      ByteVec legacy_data = payload;
      if (tb_normalize(legacy->cdr, legacy_data, bswap, version, just_key) != res ||
          (res == DDS_STREAM_NORMALIZE_SUCCESS && legacy_data != data))
      {
        typebuilder_check(lenient, "XCDR1 normalization differs between default and legacy builds");
        g_tb_stats.xcdr1_normalize_differs++;
      }
    }

    if (res == DDS_STREAM_NORMALIZE_DISCARD && !just_key)
      g_tb_stats.data_discarded[xcdr_index(version)]++;
    if (res != DDS_STREAM_NORMALIZE_SUCCESS)
      continue;
    // Normalizing changes the byte order and fills in try-construct values,
    // after which there is nothing left to change
    check_normalizes(def.cdr, data, false, version, just_key, data, "normalizing normalized data changes it");
    (just_key ? g_tb_stats.key_normalized : g_tb_stats.data_normalized)[xcdr_index(version)]++;
    if (just_key)
      check_normalized_key(def.cdr, data, version);
    else
    {
      check_normalized_data(def.cdr, data, version, def.supported);
      if (legacy != nullptr && version == DDSI_RTPS_CDR_ENC_VERSION_1)
        check_xcdr1_across_builds(def.cdr, legacy->cdr, data);
    }
  }

  // With nested arrays the legacy build has XCDR2 of its own
  if (legacy != nullptr && version == DDSI_RTPS_CDR_ENC_VERSION_2)
  {
    for (const bool just_key : { false, true })
    {
      ByteVec data = payload;
      if (tb_normalize(legacy->cdr, data, bswap, version, just_key) != DDS_STREAM_NORMALIZE_SUCCESS)
        continue;
      check_normalizes(legacy->cdr, data, false, version, just_key, data, "normalizing normalized data changes it");
      if (just_key)
        check_normalized_key(legacy->cdr, data, version);
      else
        check_normalized_data(legacy->cdr, data, version, legacy->supported);
    }
  }
}

static ddsi_type *typebuilder_root(TypeGraph &graph, uint32_t target)
{
  if (target == 0 && graph.root_is_dds_top_level())
    return graph.root();
  std::vector<ddsi_type *> candidates;
  for (OwnedType &slot : graph.types())
  {
    if (TypeGraph::dds_top_level_type(&slot.type))
      candidates.push_back(&slot.type);
  }
  if (candidates.empty())
    return nullptr;
  return candidates[bounded_index(target, static_cast<uint32_t>(candidates.size()))];
}

static void exercise_typebuilder(Runtime &runtime, TypeGraph &graph, const fuzz_type_graph::ActionEntry &entry)
{
  const int verbosity = typebuilder_verbosity();
  g_tb_stats.actions++;
  ddsi_type *root = typebuilder_root(graph, entry.target());
  if (root == nullptr)
  {
    g_tb_stats.no_root++;
    return;
  }
  if (graph.validate(root) != DDS_RETCODE_OK)
  {
    g_tb_stats.invalid_root++;
    if (verbosity > 1)
      std::fprintf(stderr, "type builder: root does not validate\n");
    return;
  }

  // The type builder works on types in the type library
  GeneratedTypeInfoTypeMap generated;
  if (!build_direct_typeinfo_typemap(graph, root, generated))
  {
    g_tb_stats.not_imported++;
    if (verbosity > 1)
      std::fprintf(stderr, "type builder: no type information for the root\n");
    return;
  }
  ddsi_domaingv *gv = runtime.gv();
  ddsi_type_pair pair{};
  const dds_return_t add_ret = ddsi_type_add(gv, &pair.minimal, &pair.complete, &generated.type_info, &generated.type_map);
  fini_generated_typeinfo_typemap(generated);
  if (add_ret != DDS_RETCODE_OK || pair.minimal == nullptr || pair.complete == nullptr)
  {
    g_tb_stats.not_imported++;
    if (verbosity > 1)
      std::fprintf(stderr, "type builder: adding the root to the type library failed: %d\n", add_ret);
    if (pair.minimal != nullptr)
      ddsi_type_unref(gv, pair.minimal);
    if (pair.complete != nullptr)
      ddsi_type_unref(gv, pair.complete);
    return;
  }
  ddsi_type *type = pair.complete;
  if (!ddsi_type_resolved(gv, type, DDSI_TYPE_INCLUDE_DEPS))
  {
    g_tb_stats.not_resolved++;
    ddsi_type_unref(gv, pair.minimal);
    ddsi_type_unref(gv, type);
    return;
  }

  {
    // Unknown flags and minimal types are refused before anything is built
    dds_topic_descriptor_t unused{};
    const uint32_t unknown_flag = 1u << (1u + entry.flags() % 31u);
    static_assert((DDS_TOPIC_DESCRIPTOR_FLAGS_MASK & ~1u) == 0, "update the unknown flag");
    typebuilder_check(ddsi_topic_descriptor_from_type_with_flags(gv, &unused, type, unknown_flag) == DDS_RETCODE_BAD_PARAMETER,
      "unknown flag accepted");
    typebuilder_check(ddsi_topic_descriptor_from_type(gv, &unused, pair.minimal) == DDS_RETCODE_BAD_PARAMETER,
      "minimal type accepted");
  }

  BuiltDescriptor def, legacy;
  const dds_return_t ret_def = ddsi_topic_descriptor_from_type(gv, &def.desc, type);
  def.built = ret_def == DDS_RETCODE_OK;
  const dds_return_t ret_legacy = ddsi_topic_descriptor_from_type_with_flags(gv, &legacy.desc, type, DDS_TOPIC_DESCRIPTOR_LEGACY_FLAT_TYPEDEF_ARRAYS);
  legacy.built = ret_legacy == DDS_RETCODE_OK;
  if (verbosity > 1)
    std::fprintf(stderr, "type builder: %s: default %d legacy %d\n",
      unalias_type(type)->xt._d == DDS_XTypes_TK_STRUCTURE ? "struct" : "union", ret_def, ret_legacy);

  if (!def.built || !legacy.built)
  {
    typebuilder_check(def.built == legacy.built, "only one of the default and legacy builds failed");
    typebuilder_check(ret_def == ret_legacy, "default and legacy builds fail differently");
    typebuilder_check(expected_build_failure(ret_def, type), "unexpected type builder error");
    ddsi_type_unref(gv, pair.minimal);
    ddsi_type_unref(gv, type);
    return;
  }

  g_tb_stats.built++;
  {
    BuiltDescriptor again;
    again.built = ddsi_topic_descriptor_from_type(gv, &again.desc, type) == DDS_RETCODE_OK;
    typebuilder_check(again.built && same_descriptor(def.desc, again.desc, true), "building a type twice gives different descriptors");
  }
  check_descriptor(def, type);
  check_descriptor(legacy, type);

  std::vector<const ddsi_type *> seen;
  const bool array_of_arrays = has_array_of_arrays(type, seen);
  if (array_of_arrays)
    g_tb_stats.array_of_arrays++;
  typebuilder_check(same_descriptor(def.desc, legacy.desc, !array_of_arrays),
    array_of_arrays ? "legacy build differs in more than the ops" : "legacy build differs without arrays of arrays");
  typebuilder_check((def.supported & DDS_DATA_REPRESENTATION_FLAG_XCDR1) == (legacy.supported & DDS_DATA_REPRESENTATION_FLAG_XCDR1),
    "XCDR1 support differs between default and legacy builds");
  typebuilder_check(def.keysz_xcdr1 == legacy.keysz_xcdr1, "XCDR1 key size differs between default and legacy builds");
  typebuilder_check(def.cdr.opt_size_xcdr1 == legacy.cdr.opt_size_xcdr1, "XCDR1 copy size differs between default and legacy builds");

  if (def.desc.m_size > kMaxTypeBuilderSampleSize)
    g_tb_stats.too_large++;
  else
  {
    seen.clear();
    exercise_typebuilder_data(def, array_of_arrays ? &legacy : nullptr, has_lenient_try_construct(type, seen), entry.data());
  }

  ddsi_type_unref(gv, pair.minimal);
  ddsi_type_unref(gv, type);
}

static void run_action(
  Runtime &runtime,
  TypeGraph &graph,
  int action,
  uint32_t target,
  uint32_t peer,
  uint32_t flags,
  const fuzz_type_graph::FuzzMsg &msg)
{
  switch (action)
  {
    case 0:
    {
      TypeGraph validation_graph(runtime.gv(), msg);
      validation_graph.apply_graph_mutations(msg);
      (void) validation_graph.validate();
      break;
    }
    case 1:
      if (graph.validate() == DDS_RETCODE_OK)
        import_typeobject(runtime, graph, DDSI_TYPEID_KIND_COMPLETE, msg);
      break;
    case 2:
      if (graph.validate() == DDS_RETCODE_OK)
        import_typeobject(runtime, graph, DDSI_TYPEID_KIND_MINIMAL, msg);
      break;
    case kActionAssignability:
      run_assignability(runtime, graph, msg.root(), target, peer, flags);
      break;
    case kActionExerciseCollections:
      exercise_collection_typeobjects(runtime, graph, msg, target ^ flags);
      break;
    default:
      break;
  }
}

static void run_action(Runtime &runtime, TypeGraph &graph, const fuzz_type_graph::ActionEntry &entry, const fuzz_type_graph::FuzzMsg &msg)
{
  if (static_cast<int>(entry.action()) == kActionTypeBuilder)
  {
    exercise_typebuilder(runtime, graph, entry);
    return;
  }
  run_action(runtime, graph, static_cast<int>(entry.action()), entry.target(), entry.peer(), entry.flags(), msg);
}

} // namespace

DEFINE_PROTO_FUZZER(const fuzz_type_graph::FuzzMsg &message)
{
  const uint32_t n_actions = bounded_count(message.actions_size(), kMaxActions);
  if (n_actions == 0)
  {
    import_direct_typeinfo_typemap(message);
    roundtrip_generated_typeinfo_typemap(message);
    roundtrip_typeinfo_typemap(message);

    Runtime runtime(message.allow_recursive_types());
    TypeGraph graph(runtime.gv(), message);
    if (graph.root() == nullptr)
      return;

    exercise_collection_typeobjects(runtime, graph, message, message.root());
    run_action(runtime, graph, 0, 0, 0, 0, message);
    run_action(runtime, graph, 1, 0, 0, 0, message);
    run_action(runtime, graph, kActionAssignability, 0, 0, 0, message);
    exercise_typebuilder(runtime, graph, fuzz_type_graph::ActionEntry());
    return;
  }

  bool run_regular_actions = false;
  for (uint32_t n = 0; n < n_actions; n++)
  {
    const fuzz_type_graph::ActionEntry &entry = message.actions(static_cast<int>(n));
    const int action = static_cast<int>(entry.action());
    if (action == kActionRoundtripTypeInfoTypeMap)
      roundtrip_typeinfo_typemap(message);
    else if (action == kActionImportTypeInfoTypeMap)
      import_direct_typeinfo_typemap(message);
    else if (action == kActionRoundtripGeneratedTypeInfoTypeMap)
      roundtrip_generated_typeinfo_typemap(message);
    else if (action == kActionInstallOrder)
      exercise_install_order(message, entry);
    else
      run_regular_actions = true;
  }
  if (!run_regular_actions)
    return;

  Runtime runtime(message.allow_recursive_types());
  TypeGraph graph(runtime.gv(), message);
  if (graph.root() == nullptr)
    return;

  for (uint32_t n = 0; n < n_actions; n++)
  {
    const fuzz_type_graph::ActionEntry &entry = message.actions(static_cast<int>(n));
    const int action = static_cast<int>(entry.action());
    if (action != kActionRoundtripTypeInfoTypeMap &&
        action != kActionImportTypeInfoTypeMap &&
        action != kActionRoundtripGeneratedTypeInfoTypeMap &&
        action != kActionInstallOrder)
      run_action(runtime, graph, entry, message);
  }
}
