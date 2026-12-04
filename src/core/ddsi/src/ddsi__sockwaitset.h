// Copyright(c) 2006 to 2019 ZettaScale Technology and others
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License v. 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Eclipse Distribution License
// v. 1.0 which is available at
// http://www.eclipse.org/org/documents/edl-v10.php.
//
// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause

#ifndef DDSI__SOCKWAITSET_H
#define DDSI__SOCKWAITSET_H

#include "dds/ddsi/ddsi_sockwaitset.h"
#include "dds/ddsrt/sockets.h"
#include "dds/ddsrt/time.h"

#if defined (__cplusplus)
extern "C" {
#endif

struct ddsi_tran_conn;

/* Whether fd can be stored in an fd_set. Winsock limits the number of
   entries in the set independently of the values of the socket handles. */
static inline bool ddsi_socket_is_selectable (ddsrt_socket_t fd)
{
#if defined (_WIN32)
  return fd != DDSRT_INVALID_SOCKET;
#elif LWIP_SOCKET && defined (LWIP_SOCKET_OFFSET)
  return fd >= LWIP_SOCKET_OFFSET && fd - LWIP_SOCKET_OFFSET < FD_SETSIZE;
#else
  return fd >= 0 && fd < FD_SETSIZE;
#endif
}

/**
 * @brief Allocates a new connection waitset.
 * @component socket_waitset
 *
 * The waitset is thread-safe in that multiple threads may add and remove
 * connections from the wait set or trigger it. However only a single thread
 * may process events from the wait set using the Wait and NextEvent functions
 * in a single handling loop.
 *
 * Each registration holds a reference to its connection. Removing it does
 * not release that reference: the receiving thread does so when it next
 * waits, after it has finished with the connections of the previous wait.
 *
 * @return struct ddsi_sock_waitset*
 */
struct ddsi_sock_waitset * ddsi_sock_waitset_new (void);

/**
 * @brief Frees the waitset
 * @component socket_waitset
 *
 * Releases the references of all registrations, including removed ones
 * that no wait has released yet. Their transport factories must still
 * exist. No thread may be using the waitset.
 *
 * @param ws    The socket waitset
 */
void ddsi_sock_waitset_free (struct ddsi_sock_waitset * ws);

/**
 * @brief Triggers the waitset
 * @component socket_waitset
 *
 * Wakes the receive thread from any thread. A trigger issued before the
 * next wait remains pending. Multiple triggers may share one wakeup.
 * Shared state updates preceding the trigger are visible to the receiver
 * after it processes the wakeup.
 *
 * @param ws    The socket waitset
 */
void ddsi_sock_waitset_trigger (struct ddsi_sock_waitset * ws);

/**
 * @component socket_waitset
 *
 * A connection may be associated with only one waitset at any time.
 * Failure to comply with this restriction results in undefined behaviour.
 *
 * A new registration takes a reference to the connection. Adding a
 * connection that is already registered changes nothing.
 *
 * @param ws    The socket waitset
 * @param conn  Connection
 * @returns Returns < 0 on error, 0 if already present, 1 if added
 */
int ddsi_sock_waitset_add (struct ddsi_sock_waitset * ws, struct ddsi_tran_conn * conn);

/** @brief Pause or resume readiness notifications while keeping an existing
 * registration. Called by the receiver between dispatches for that connection.
 * @component socket_waitset */
bool ddsi_sock_waitset_set_read_enabled (struct ddsi_sock_waitset *ws, struct ddsi_tran_conn *conn, bool enabled);

/**
 * @brief Waits until some of the connections in WS have data to be read.
 * @component socket_waitset
 *
 * Returns a new wait set context if one or more connections have data to read.
 * However, the return may be spurious (NULL) (i.e., no events)
 *
 * If a context is returned it must be enumerated before ddsi_sock_waitset_wait
 * may be called again.
 *
 * Shared state updates preceding ddsi_sock_waitset_trigger are visible
 * following ddsi_sock_waitset_wait.
 *
 * @param ws The socket waitset
 * @return struct ddsi_sock_waitset_ctx*
 */
struct ddsi_sock_waitset_ctx * ddsi_sock_waitset_wait (struct ddsi_sock_waitset * ws);

/** @brief As ddsi_sock_waitset_wait, with a monotonic deadline. An expired wait can return no events.
 * @component socket_waitset */
struct ddsi_sock_waitset_ctx *ddsi_sock_waitset_wait_until (struct ddsi_sock_waitset *ws, ddsrt_mtime_t deadline);

/**
 * @component socket_waitset
 *
 * Returns a nonnegative registration index for the next triggered connection
 * in ctx, or -1 if the set of available events has been exhausted.
 *
 * Following a call to ddsi_sock_waitset_wait on waitset that returned a context,
 * one MUST enumerate all available events before ddsi_sock_waitset_wait may be
 * called again.
 *
 * If the return value is >= 0, *conn contains the connection on which data is
 * available. It remains valid until the next wait on this waitset, even if
 * it is removed meanwhile, because the registration's reference is only
 * released then.
 *
 * @param ctx   Socket waitset context
 * @param conn  Connection
 * @return int
 */
int ddsi_sock_waitset_next_event (struct ddsi_sock_waitset_ctx * ctx, struct ddsi_tran_conn ** conn);

/**
 * @brief Remove connection
 * @component socket_waitset
 *
 * Callable from any thread. Stops reporting events for the connection and
 * wakes the receiving thread, which releases the registration's reference
 * when it next waits. Removing a connection that is not registered changes
 * nothing.
 *
 * @param ws    The socket waitset
 * @param conn  Connection
 */
void ddsi_sock_waitset_remove (struct ddsi_sock_waitset * ws, struct ddsi_tran_conn * conn);

#if defined (__cplusplus)
}
#endif
#endif /* DDSI__SOCKWAITSET_H */
