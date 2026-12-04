// Copyright(c) 2025 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#include "CUnit/Test.h"
#include "tcp_test.h"

/* The TCP listener sets address reuse options, so another domain can bind
   next to one that leaked. Binding without them fails while it holds the port. */
static bool port_is_free (uint32_t port)
{
  struct sockaddr_in addr = {
    .sin_family = AF_INET, .sin_addr.s_addr = htonl (INADDR_ANY), .sin_port = htons ((uint16_t) port)
  };
  ddsrt_socket_t sock;
  CU_ASSERT_EQ_FATAL (ddsrt_socket (&sock, AF_INET, SOCK_STREAM, 0), DDS_RETCODE_OK);
  const bool free = ddsrt_bind (sock, (struct sockaddr *) &addr, sizeof (addr)) == DDS_RETCODE_OK &&
    ddsrt_listen (sock, 1) == DDS_RETCODE_OK;
  CU_ASSERT_EQ (ddsrt_close (sock), DDS_RETCODE_OK);
  return free;
}

CU_Test (ddsc_tcp, release_listener_on_init_failure)
{
  ddsrt_socket_t socket;
  uint32_t port;
  tcp_test_bind_loopback_socket (&socket, &port);
  CU_ASSERT_EQ_FATAL (ddsrt_close (socket), DDS_RETCODE_OK);
  /* Partition addresses are validated after the listener is bound. A port is invalid here. */
  const char *bad_partition =
    "<Partitioning><NetworkPartitions><NetworkPartition name='bad' address='127.0.0.1:42'/>"
    "</NetworkPartitions></Partitioning>";
  CU_ASSERT_LT_FATAL (tcp_test_create_isolated_domain (0, (int) port, "2 s", bad_partition), 0);
  CU_ASSERT (port_is_free (port));
  dds_entity_t domain = tcp_test_create_isolated_domain (0, (int) port, "2 s", "");
  CU_ASSERT_GT_FATAL (domain, 0);
  CU_ASSERT_EQ (dds_delete (domain), DDS_RETCODE_OK);
}
