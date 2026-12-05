/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_pppoe_client_ncp_h
#define included_pppoe_client_ncp_h

#include <pppoe/pppoe_client_auth.h>

#define PPPOE_IPCP_PROTOCOL 0x8021
#define PPPOE_IPV6CP_PROTOCOL 0x8057

#include <pppoe/pppoe_client_fsm.h>

typedef pppoe_fsm_state_t pppoe_ncp_state_t;
#define PPPOE_NCP_DOWN PPPOE_FSM_DOWN
#define PPPOE_NCP_REQ_SENT PPPOE_FSM_REQ_SENT
#define PPPOE_NCP_ACK_RCVD PPPOE_FSM_ACK_RCVD
#define PPPOE_NCP_ACK_SENT PPPOE_FSM_ACK_SENT
#define PPPOE_NCP_OPENED PPPOE_FSM_OPENED
#define PPPOE_NCP_FAILED PPPOE_FSM_FAILED

/* A peer-terminated NCP is unavailable after its Ack window, but may
 * negotiate again while LCP and the other family remain open. */
static_always_inline int
pppoe_ncp_unavailable (pppoe_ncp_state_t state)
{
  return state == PPPOE_NCP_FAILED || state == PPPOE_FSM_STOPPED;
}

typedef struct
{
  pppoe_ncp_state_t state;
  pppoe_fsm_limits_t limits;
  u8 nak_count;
  u16 protocol;
  u16 peer_mru;
  u8 id;
  u8 code_reject_id;
  u8 attempts;
  u16 configure_changes;
  u8 request_sent;
  u8 dns_mask;
  u8 dns[2][4];
  u8 iid_missing_nak;
  u8 last_iid_nak[8];
  /* IPv4 address (4 bytes) or IPv6 interface identifier (8 bytes). */
  u8 local[8];
  u8 peer[8];
  f64 deadline;
} pppoe_ncp_t;

void pppoe_ncp_reset (pppoe_ncp_t *ncp);
void pppoe_ncp_start (pppoe_ncp_t *ncp, u16 protocol, const u8 mac[6]);
void pppoe_ncp_tick (pppoe_ncp_t *ncp, f64 now, pppoe_auth_send_fn send,
                     void *ctx);
void pppoe_ncp_input (pppoe_ncp_t *ncp, const u8 *data, u16 len,
                      f64 now, pppoe_auth_send_fn send, void *ctx);
u8 *format_pppoe_ncp_state (u8 *s, va_list *args);

#endif
