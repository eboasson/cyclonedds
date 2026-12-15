#
# Copyright(c) 2026 ZettaScale Technology and others
#
# This program and the accompanying materials are made available under the
# terms of the Eclipse Public License v. 2.0 which is available at
# http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
# v. 1.0 which is available at
# http://www.eclipse.org/org/documents/edl-v10.php.
#
# SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause
#

set(types inner.xml topic.xml)
foreach(ext mutable appendable)
  set(name "nested_key_${ext}")
  set(ext_arg -E XMLTYPE_EXTENSIBILITY=${ext})

  xmltype_case(${name}_bare_control     ${ext_arg} -e present.xml ${types} NestedKey::Bare     present.xml)
  xmltype_case(${name}_explicit_control ${ext_arg} -e present.xml ${types} NestedKey::Explicit present.xml)
  xmltype_case(${name}_omitted_control  ${ext_arg} -e omitted.xml ${types} NestedKey::Omitted  omitted.xml)

  # A bare key in y can be absent while the key in x must be preserved.
  xmltype_case(${name}_bare_to_omitted ${ext_arg} -e omitted.xml   ${types} NestedKey::Bare/NestedKey::Omitted present.xml)
  xmltype_case(${name}_omitted_to_bare ${ext_arg} -e defaulted.xml ${types} NestedKey::Omitted/NestedKey::Bare omitted.xml)

  # A must-understand member of the writer requires a counterpart in the
  # reader. One of the reader must have one in the writer with the XTypes
  # 1.3 rules, the default. With the 1.4 Beta 1 rules it may be missing:
  # nothing arrives that the reader could fail to understand, and it gets
  # the default.
  xmltype_case(${name}_explicit_to_omitted ${ext_arg} -q type-consistency ${types} NestedKey::Explicit/NestedKey::Omitted)
  xmltype_case(${name}_omitted_to_explicit ${ext_arg} -q type-consistency ${types} NestedKey::Omitted/NestedKey::Explicit)
  xmltype_case(${name}_omitted_to_explicit_1_4 XTYPES_1_4_BETA1 ${ext_arg} -e defaulted.xml ${types} NestedKey::Omitted/NestedKey::Explicit omitted.xml)
endforeach()

set(ext_arg -E XMLTYPE_EXTENSIBILITY=mutable)
xmltype_expect_failure(wrong_sample "sample differs"
  ${ext_arg} -e present.xml ${types} NestedKey::Omitted/NestedKey::Bare omitted.xml)
xmltype_expect_failure(wrong_policy "unexpected incompatible QoS"
  ${ext_arg} -q 11 ${types} NestedKey::Explicit/NestedKey::Omitted)
xmltype_expect_failure(unexpected_match "endpoints matched, expected incompatible QoS policy 24"
  ${ext_arg} -q 24 ${types} NestedKey::Bare)
xmltype_expect_failure(unexpected_rejection "unexpected incompatible QoS"
  ${ext_arg} -e omitted.xml ${types} NestedKey::Explicit/NestedKey::Omitted present.xml)
xmltype_expect_failure(unknown_expected_member "member k not found"
  ${ext_arg} -e present.xml ${types} NestedKey::Omitted omitted.xml)
xmltype_expect_failure(unset_extensibility "set XMLTYPE_EXTENSIBILITY"
  -E XMLTYPE_EXTENSIBILITY= -e present.xml ${types} NestedKey::Bare present.xml)
