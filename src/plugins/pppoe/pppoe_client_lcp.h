/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_pppoe_client_lcp_h
#define included_pppoe_client_lcp_h

#include <vppinfra/clib.h>
#include <vppinfra/format.h>

#define PPPOE_LCP_PROTOCOL 0xc021
#define PPPOE_LCP_MRU 1492

/* The negotiation subset of RFC 1661: both directions must be acknowledged
 * independently. The enclosing discovery process owns state and timers.
 */
typedef enum
{
  PPPOE_LCP_DOWN,
  PPPOE_LCP_REQ_SENT,
  PPPOE_LCP_ACK_RCVD,
  PPPOE_LCP_ACK_SENT,
  PPPOE_LCP_OPENED,
  PPPOE_LCP_FAILED,
} pppoe_lcp_state_t;

typedef struct
{
  pppoe_lcp_state_t state;
  u8 id;
  u8 attempts;
  u8 local_acked;
  u8 peer_acked;
  u8 request_sent;
  u8 auth_supported;
  u16 peer_auth;
  u16 local_mru;
  u16 peer_mru;
  u32 peer_magic;
  u16 rejected_protocol;
  u8 echo_id;
  u8 echo_pending;
  u8 echo_missed;
  u32 echo_interval;
  u32 echo_failures;
  f64 echo_deadline;
  f64 deadline;
} pppoe_lcp_t;

/* The callback copies payload synchronously. Return nonzero on success. */
typedef int (*pppoe_lcp_send_fn) (void *ctx, const u8 *data, u16 length);

void pppoe_lcp_start (pppoe_lcp_t *lcp);
void pppoe_lcp_tick (pppoe_lcp_t *lcp, f64 now, pppoe_lcp_send_fn send,
                     void *ctx);
void pppoe_lcp_input (pppoe_lcp_t *lcp, const u8 *data, u16 len,
                      f64 now, pppoe_lcp_send_fn send, void *ctx);
u8 *format_pppoe_lcp_state (u8 *s, va_list *args);

#endif
