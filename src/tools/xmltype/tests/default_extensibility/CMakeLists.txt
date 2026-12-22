#
# Copyright(c) 2026 ZettaScale Technology and others
#
# This program and the accompanying materials are made available under the
# terms of the Eclipse Public License v. 2.0 which is available at
# http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
# v. 1.0 which is available at http://www.eclipse.org/org/documents/edl-v10.php.
#
# SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause
#

# -x sets the extensibility of the types without one, as in idlc: final by
# default. An enum cannot be mutable, so it is appendable only with
# appendable.
foreach(case :final:IS_FINAL:IS_FINAL final:final:IS_FINAL:IS_FINAL
             appendable:appendable:IS_APPENDABLE:IS_APPENDABLE mutable:mutable:IS_MUTABLE:IS_FINAL)
  string(REPLACE ":" ";" case "${case}")
  list(GET case 0 ext)
  list(GET case 1 name)
  list(GET case 2 struct_flag)
  list(GET case 3 enum_flag)
  set(opt "")
  if(ext)
    set(opt -x ${ext})
  else()
    set(name default)
  endif()
  xmltype_expect_output(default_extensibility_${name}_struct
    "STRUCTURE typename=DefaultExt::S typeflags={${struct_flag}}"
    ${opt} types.xml DefaultExt::S sample.xml)
  xmltype_expect_output(default_extensibility_${name}_enum
    "ENUM typename=DefaultExt::E bit_bound=32 typeflags={${enum_flag}}"
    ${opt} types.xml DefaultExt::S sample.xml)
endforeach()

# The XCDR version is -r: -x no longer takes one.
xmltype_expect_usage_error(default_extensibility_invalid "bogus is not a valid extensibility"
  -x bogus types.xml DefaultExt::S sample.xml)
xmltype_expect_usage_error(default_extensibility_xcdr_version "2 is not a valid extensibility"
  -x 2 types.xml DefaultExt::S sample.xml)
xmltype_expect_usage_error(xcdr_version_invalid "3 is not a valid setting for XCDR version"
  -r 3 types.xml DefaultExt::S sample.xml)
