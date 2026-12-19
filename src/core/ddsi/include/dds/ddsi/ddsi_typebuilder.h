// Copyright(c) 2022 ZettaScale Technology
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#ifndef DDSI_TYPEBUILDER_H
#define DDSI_TYPEBUILDER_H

#include "dds/features.h"

#include <stdbool.h>
#include <stdint.h>
#include "dds/dds.h"
#include "dds/ddsi/ddsi_typelib.h"

#if defined (__cplusplus)
extern "C" {
#endif

#ifdef DDS_HAS_TYPELIB

/** @component dynamic_types */
DDS_EXPORT dds_return_t ddsi_topic_descriptor_from_type (struct ddsi_domaingv *gv, dds_topic_descriptor_t *desc, const struct ddsi_type *type);

/**
 * @brief Builds a topic descriptor from a resolved complete type, as
 * @ref ddsi_topic_descriptor_from_type does, with flags
 * @component dynamic_types
 *
 * @param[in] gv domain
 * @param[out] desc descriptor to initialize, free with @ref ddsi_topic_descriptor_fini
 * @param[in] type resolved complete type, including its dependencies
 * @param[in] flags a combination of the DDS_TOPIC_DESCRIPTOR_ flags of @ref dds_create_topic_descriptor_with_flags
 *
 * @retval DDS_RETCODE_OK the descriptor is initialized
 * @retval DDS_RETCODE_BAD_PARAMETER unknown flags, or the type is not a resolved complete type
 * @retval DDS_RETCODE_UNSUPPORTED the type uses a feature the descriptor builder does not support
 * @retval other the error with which @ref dds_cdrstream_desc_init refuses the descriptor,
 *         as for a type without a finite default value or one of which a value needs
 *         too much storage, so that creating a topic accepts every descriptor this builds
 * @retval DDS_RETCODE_OUT_OF_RESOURCES allocation failed
 */
DDS_EXPORT dds_return_t ddsi_topic_descriptor_from_type_with_flags (struct ddsi_domaingv *gv, dds_topic_descriptor_t *desc, const struct ddsi_type *type, uint32_t flags);

/** @component dynamic_types */
DDS_EXPORT void ddsi_topic_descriptor_fini (dds_topic_descriptor_t *desc);

#endif /* DDS_HAS_TYPELIB */

#if defined (__cplusplus)
}
#endif

#endif /* DDSI_TYPEBUILDER_H */
