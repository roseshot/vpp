/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_pppoe_client_lcp_h
#define included_pppoe_client_lcp_h

#include <vppinfra/clib.h>
#include <vppinfra/format.h>

#define PPPOE_LCP_PROTOCOL 0xc021
#define PPPOE_LCP_MRU 1492
/* RFC 2516: PPPoE Length includes the two-byte PPP Protocol field. */
#define PPPOE_LCP_MAX_MRU (0xffffU - 2)
#define PPPOE_PPP_DEFAULT_MRU 1500

/* The negotiation subset of RFC 1661: both directions must be acknowledged
 * independently. The enclosing discovery process owns state and timers.
 */
#include <pppoe/pppoe_client_fsm.h>

typedef pppoe_fsm_state_t pppoe_lcp_state_t;
#define PPPOE_LCP_DOWN PPPOE_FSM_DOWN
#define PPPOE_LCP_REQ_SENT PPPOE_FSM_REQ_SENT
#define PPPOE_LCP_ACK_RCVD PPPOE_FSM_ACK_RCVD
#define PPPOE_LCP_ACK_SENT PPPOE_FSM_ACK_SENT
#define PPPOE_LCP_OPENED PPPOE_FSM_OPENED
#define PPPOE_LCP_FAILED PPPOE_FSM_FAILED

typedef struct
{
  pppoe_lcp_state_t state;
  pppoe_fsm_limits_t limits;
  u8 id;
  u8 code_reject_id;
  u8 terminate_id;
  u8 terminate_sent;
  u8 attempts;
  u16 configure_changes;
  u16 rejected_codes;
  u8 request_sent;
  u8 auth_supported;
  u8 request_mru;
  u8 request_magic;
  u8 nak_count;
  u16 peer_auth;
  u16 max_mru; /* discovery-confirmed PPP information limit */
  u16 local_mru;
  u16 peer_mru;
  u16 probe_size;
  u16 tx_mru_cap; /* RFC 4638 path limit, retained until new session */
  u8 probe_done;
  u8 probe_attempts;
  u8 probe_id;
  u8 probe_pending;
  f64 probe_deadline;
  u32 local_magic;
  u32 peer_magic;
  u32 magic_seed;
  u32 last_magic_nak;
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

/* RFC 1661 sections 5 and 6.1: default PPP MRU, bounded by discovery. */
static_always_inline u16
pppoe_lcp_default_mru (const pppoe_lcp_t *lcp)
{
  return clib_min (lcp->max_mru, PPPOE_PPP_DEFAULT_MRU);
}

/* Codes 1-7 are sent as if no options had been negotiated. */
static_always_inline u16
pppoe_lcp_packet_limit (const pppoe_lcp_t *lcp, u8 code, u8 transmit)
{
  u16 limit = code >= 1 && code <= 7 ? pppoe_lcp_default_mru (lcp) :
                (transmit ? lcp->peer_mru : lcp->local_mru);
  return transmit && lcp->tx_mru_cap ? clib_min (limit, lcp->tx_mru_cap) :
                                      limit;
}

static_always_inline int
pppoe_lcp_probe_ready (const pppoe_lcp_t *lcp)
{
  return lcp->peer_mru <= PPPOE_LCP_MRU ||
         (lcp->tx_mru_cap && lcp->tx_mru_cap <= PPPOE_LCP_MRU) ||
         !lcp->echo_interval || lcp->probe_done;
}

static_always_inline u16
pppoe_lcp_tx_mru (const pppoe_lcp_t *lcp)
{
  return lcp->tx_mru_cap ? clib_min (lcp->peer_mru, lcp->tx_mru_cap) :
                          lcp->peer_mru;
}

void pppoe_lcp_start (pppoe_lcp_t *lcp);
void pppoe_lcp_close (pppoe_lcp_t *lcp, f64 now, pppoe_lcp_send_fn send,
                      void *ctx);
void pppoe_lcp_tick (pppoe_lcp_t *lcp, f64 now, pppoe_lcp_send_fn send,
                     void *ctx);
void pppoe_lcp_input (pppoe_lcp_t *lcp, const u8 *data, u16 len,
                      f64 now, pppoe_lcp_send_fn send, void *ctx);
u8 *format_pppoe_lcp_state (u8 *s, va_list *args);

#endif
