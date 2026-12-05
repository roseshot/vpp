/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_pppoe_client_auth_h
#define included_pppoe_client_auth_h

#include <vlib/vlib.h>

#define PPPOE_PAP_PROTOCOL 0xc023
#define PPPOE_CHAP_PROTOCOL 0xc223
#define PPPOE_AUTH_ALLOW_PAP  (1 << 0)
#define PPPOE_AUTH_ALLOW_CHAP (1 << 1)

typedef enum
{
  PPPOE_AUTH_DOWN,
  PPPOE_AUTH_PAP_WAIT,
  PPPOE_AUTH_CHAP_CHALLENGE,
  PPPOE_AUTH_CHAP_RESULT,
  PPPOE_AUTH_COMPLETE,
  PPPOE_AUTH_FAILED,
} pppoe_auth_state_t;

typedef struct
{
  u8 *username;
  u8 *secret;
  pppoe_auth_state_t state;
  u16 protocol;
  u8 id;
  u8 attempts;
  u8 sent;
  u8 rechallenge_pending;
  f64 deadline;
} pppoe_auth_t;

typedef int (*pppoe_auth_send_fn) (void *ctx, u16 protocol,
                                   const u8 *data, u16 len);

void pppoe_auth_reset (pppoe_auth_t *auth);
void pppoe_auth_free (pppoe_auth_t *auth);
void pppoe_auth_start (pppoe_auth_t *auth, u16 protocol, f64 now);
void pppoe_auth_tick (pppoe_auth_t *auth, f64 now,
                      pppoe_auth_send_fn send, void *ctx);
void pppoe_auth_input (pppoe_auth_t *auth, u16 protocol, const u8 *data,
                       u16 len, f64 now, pppoe_auth_send_fn send, void *ctx);
u8 *format_pppoe_auth_state (u8 *s, va_list *args);

#endif
