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

# A must-understand member concerns a reader that receives a member it does
# not know (XTypes 1.4 Beta 1). The reader must know every must-understand
# member of the writer, also an optional one unless the types are mutable.
# Then the flag in the data makes the reader drop just the samples that
# contain it. A must-understand member of the reader may be missing in the
# writer, and gets its default value. Each case runs with the struct as the
# topic type, as a member of a struct, and as a union case.
#
# Run them with ctest --test-dir build -R '^xmltype_must_understand_'.
function(must_understand_positions name)
  xmltype_case(must_understand_${name}_topic ${ARGN})
  list(TRANSFORM ARGN REPLACE "^topic-" "nested-" OUTPUT_VARIABLE nested_args)
  list(TRANSFORM nested_args REPLACE "^MustUnderstand::([A-Za-z]+)/MustUnderstand::([A-Za-z]+)$" "MustUnderstand::NestedW/MustUnderstand::NestedR")
  xmltype_case(must_understand_${name}_nested ${nested_args})
  list(TRANSFORM ARGN REPLACE "^topic-" "case-" OUTPUT_VARIABLE case_args)
  list(TRANSFORM case_args REPLACE "^MustUnderstand::([A-Za-z]+)/MustUnderstand::([A-Za-z]+)$" "MustUnderstand::CaseW/MustUnderstand::CaseR")
  # XCDR1 has no representation for an appendable union case
  if("EX=appendable" IN_LIST ARGN)
    list(PREPEND case_args XCDR 2)
  endif()
  xmltype_case(must_understand_${name}_case ${case_args})
endfunction()

foreach(ext appendable mutable)
  set(vars -E EX=${ext})
  # A writer-only must-understand member is refused.
  must_understand_positions(${ext}_writer_only ${vars} RE=A WE=AB
    -q type-consistency types.xml MustUnderstand::AB/MustUnderstand::A)
  # A reader-only one gets its default value.
  must_understand_positions(${ext}_reader_only ${vars} RE=AB WE=A
    -e topic-a0.xml types.xml MustUnderstand::A/MustUnderstand::AB topic-a.xml)
endforeach()

# A writer-only optional must-understand member: an appendable reader could
# not tell whether the writer sent it, so the types do not match.
must_understand_positions(appendable_writer_only_optional -E EX=appendable RE=A WE=AOptB
  -q type-consistency types.xml MustUnderstand::AOptB/MustUnderstand::A)
# A mutable reader drops the samples in which it is present and receives the
# others.
must_understand_positions(mutable_writer_only_optional -E EX=mutable RE=A WE=AOptB
  -d topic-ab.xml -e topic-a.xml types.xml MustUnderstand::AOptB/MustUnderstand::A topic-a.xml)
