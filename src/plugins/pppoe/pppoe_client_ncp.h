/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_pppoe_client_ncp_h
#define included_pppoe_client_ncp_h

#include <pppoe/pppoe_client_auth.h>

#define PPPOE_IPCP_PROTOCOL 0x8021
#define PPPOE_IPV6CP_PROTOCOL 0x8057

typedef enum
{
  PPPOE_NCP_DOWN,
  PPPOE_NCP_REQ_SENT,
  PPPOE_NCP_ACK_RCVD,
  PPPOE_NCP_ACK_SENT,
  PPPOE_NCP_OPENED,
  PPPOE_NCP_FAILED,
} pppoe_ncp_state_t;

typedef struct
{
  pppoe_ncp_state_t state;
  u16 protocol;
  u8 id;
  u8 attempts;
  u8 request_sent;
  u8 local_acked;
  u8 peer_acked;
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
