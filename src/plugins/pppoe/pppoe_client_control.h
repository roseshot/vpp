/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <vlib/vlib.h>
#include <pppoe/pppoe_client_fsm.h>

typedef struct
{
  u8 *name;                     /* borrowed input vector */
  u8 mac[6];
  u8 mac_set;
} pppoe_client_ac_t;

typedef struct
{
  u8 *username;                 /* borrowed input vectors */
  u8 *password;
  u8 *service_name;
  u16 max_payload; /* zero selects the RFC 2516 default */
  pppoe_client_ac_t ac;
  u32 echo_interval;
  u32 echo_failures;
  pppoe_fsm_limits_t limits;
  u8 default_route;
} pppoe_client_config_t;

#define PPPOE_CLIENT_CONFIG_DEFAULTS                                            \
  { .echo_interval = 10, .echo_failures = 3,                                      \
    .limits = PPPOE_FSM_LIMITS_DEFAULTS }

/* Main-thread control interface. Configuration is copied on success.
 * Dial selectors override the configured selector for this connection only.
 * CLI and future binary API handlers should call these entry points.
 */
clib_error_t *pppoe_client_configure (vlib_main_t *vm, u32 sw_if_index, u32 instance,
                                      const pppoe_client_config_t *cfg,
                                      u8 is_del);
clib_error_t *pppoe_client_discover (vlib_main_t *vm, u32 sw_if_index, u32 instance,
                                     u8 stop);
clib_error_t *pppoe_client_dial (vlib_main_t *vm, u32 sw_if_index, u32 instance,
                                 const pppoe_client_ac_t *ac);
clib_error_t *pppoe_client_disconnect (vlib_main_t *vm, u32 sw_if_index, u32 instance);
void pppoe_client_show (vlib_main_t *vm, u32 sw_if_index, u32 instance, u8 verbose);
void pppoe_client_show_discovery (vlib_main_t *vm, u32 sw_if_index, u32 instance);
void pppoe_client_show_statistics (vlib_main_t *vm, u32 sw_if_index, u32 instance);

/* Read-only snapshot valid only for the duration of the synchronous callback.
 * No credentials are exposed. The enum is an explicit external mapping.
 */
typedef enum
{
  PPPOE_STATUS_CONFIGURED,
  PPPOE_STATUS_WAIT_PADO,
  PPPOE_STATUS_WAIT_PADS,
  PPPOE_STATUS_SESSION,
  PPPOE_STATUS_OFFER,
  PPPOE_STATUS_NO_OFFER,
  PPPOE_STATUS_OFFER_EXPIRED,
} pppoe_client_status_state_t;

typedef enum
{
  PPPOE_REASON_NONE,
  PPPOE_REASON_OPERATOR,
  PPPOE_REASON_PADT,
  PPPOE_REASON_PEER_TERMINATE,
  PPPOE_REASON_ACCESS_DOWN,
  PPPOE_REASON_ACCESS_CHANGED,
  PPPOE_REASON_DISCOVERY_ERROR,
  PPPOE_REASON_DISCOVERY_TIMEOUT,
  PPPOE_REASON_LCP_FAILURE,
  PPPOE_REASON_AUTH_FAILURE,
  PPPOE_REASON_NCP_FAILURE,
  PPPOE_REASON_NETWORK_FAILURE,
  PPPOE_REASON_MTU_CHANGED,
} pppoe_client_reason_t;

typedef struct
{
  u32 sw_if_index, instance, network_sw_if_index;
  pppoe_client_status_state_t state;
  u8 configured, runtime, dial, authentication_configured, default_route;
  u32 echo_interval, echo_failures;
  pppoe_client_ac_t configured_ac, requested_ac, selected_ac;
  u16 session_id, local_mru, peer_mru;
  const u8 *service_name;
  u16 requested_payload, advertised_payload, max_mru, last_error_tag;
  u64 discovery_errors;
  pppoe_fsm_limits_t limits;
  u32 local_magic, peer_magic;
  u8 dns[2][4];
  u8 closing;
  pppoe_client_reason_t last_reason;
  u8 lcp_opened, auth_complete, ip4_up, ip6_up;
  u8 local_ip4[4], peer_ip4[4], local_ip6[16];
  u64 padi_tx, pado_rx, padr_tx, pads_rx, padt_tx, padt_rx, ppp_tx, ppp_rx;
} pppoe_client_status_t;

/* Main-thread, nonblocking API event publication. */
void pppoe_client_api_event (const pppoe_client_status_t *status);

typedef void (*pppoe_client_status_cb_t) (const pppoe_client_status_t *status,
                                         void *ctx);
void pppoe_client_walk (vlib_main_t *vm, u32 sw_if_index, u32 instance,
                        pppoe_client_status_cb_t cb, void *ctx);

typedef void (*pppoe_client_offer_cb_t) (u32 sw_if_index, u32 instance,
                                        const u8 *mac, const u8 *name,
                                        u8 expired, void *ctx);
void pppoe_client_offer_walk (vlib_main_t *vm, u32 sw_if_index, u32 instance,
                              pppoe_client_offer_cb_t cb, void *ctx);
