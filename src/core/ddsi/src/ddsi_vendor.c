// Copyright(c) 2019 to 2021 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include <string.h>

#include "dds/ddsi/ddsi_plist.h"
#include "ddsi__vendor.h"

extern inline bool ddsi_vendor_equals (ddsi_vendorid_t a, ddsi_vendorid_t b);
extern inline bool ddsi_vendor_is_rti (ddsi_vendorid_t vendor);
extern inline bool ddsi_vendor_is_rti_micro (ddsi_vendorid_t vendor);
extern inline bool ddsi_vendor_is_twinoaks (ddsi_vendorid_t vendor);
extern inline bool ddsi_vendor_is_eprosima (ddsi_vendorid_t vendor);
extern inline bool ddsi_vendor_is_adlink (ddsi_vendorid_t vendor);
extern inline bool ddsi_vendor_is_opensplice (ddsi_vendorid_t vendor);
extern inline bool ddsi_vendor_is_cloud (ddsi_vendorid_t vendor);
extern inline bool ddsi_vendor_is_eclipse (ddsi_vendorid_t vendor);
extern inline bool ddsi_vendor_is_eclipse_or_opensplice (ddsi_vendorid_t vendor);
extern inline bool ddsi_vendor_is_eclipse_or_adlink (ddsi_vendorid_t vendor);
extern inline uint32_t ddsi_vendor_mask_bit (ddsi_vendorid_t vendor);
extern inline bool ddsi_vendor_in_mask (ddsi_vendorid_t vendor, uint32_t mask);

/* Vendors that use the relaxed interpretation of strong assignability from
   some product version on. Earlier versions, versions that are unknown and
   vendors that are not listed are assumed to be strict, as XTypes 1.3
   requires. In interoperability tests, RTI Connext 7.7.0 accepted pairs
   that only the relaxed interpretation accepts; it is assumed that all of
   7.x and later versions do the same. There are no entries (yet) for
   TwinOaks CoreDX, of which 6.14.1 applies XTypes 1.3 7.2.4.3 literally,
   eProsima Fast DDS or others. RTI Connext Micro has a vendor id of its
   own. */
static const struct {
  ddsi_vendorid_t vendor;
  ddsi_version_t first_relaxed;
} relaxed_assignability_from[] = {
  { DDSI_VENDORID_INIT (RTI), { 7, 0, 0 } }
};

static bool version_at_least (const ddsi_version_t *v, const ddsi_version_t *ref)
{
  if (v->major != ref->major)
    return v->major > ref->major;
  if (v->minor != ref->minor)
    return v->minor > ref->minor;
  return v->patch >= ref->patch;
}

bool ddsi_vendor_relaxed_assignability (enum ddsi_boolean_default setting, ddsi_vendorid_t vendor, bool relaxed_flag, const struct ddsi_version *product_version)
{
  if (setting == DDSI_BOOLDEF_TRUE)
    return false;
  /* Cyclone DDS says which one it uses, which depends on its configuration
     as well as on its version; versions up to 11.1 do not say, and are
     strict */
  if (ddsi_vendor_is_eclipse (vendor))
    return relaxed_flag;
  if (setting == DDSI_BOOLDEF_FALSE)
    return true;
  if (product_version == NULL)
    return false;
  for (size_t i = 0; i < sizeof (relaxed_assignability_from) / sizeof (relaxed_assignability_from[0]); i++)
  {
    if (ddsi_vendor_equals (vendor, relaxed_assignability_from[i].vendor))
      return version_at_least (product_version, &relaxed_assignability_from[i].first_relaxed);
  }
  return false;
}
