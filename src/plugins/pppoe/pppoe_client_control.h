/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <vlib/vlib.h>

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
  pppoe_client_ac_t ac;
  u32 echo_interval;
  u32 echo_failures;
  u8 default_route;
} pppoe_client_config_t;

#define PPPOE_CLIENT_CONFIG_DEFAULTS { .echo_interval = 10, .echo_failures = 3 }

/* Main-thread control interface. Configuration is copied on success.
 * Dial selectors override the configured selector for this connection only.
 * CLI and future binary API handlers should call these entry points.
 */
clib_error_t *pppoe_client_configure (vlib_main_t *vm, u32 sw_if_index,
                                      const pppoe_client_config_t *cfg,
                                      u8 is_del);
clib_error_t *pppoe_client_discover (vlib_main_t *vm, u32 sw_if_index,
                                     u8 stop);
clib_error_t *pppoe_client_dial (vlib_main_t *vm, u32 sw_if_index,
                                 const pppoe_client_ac_t *ac);
clib_error_t *pppoe_client_disconnect (vlib_main_t *vm, u32 sw_if_index);
void pppoe_client_show (vlib_main_t *vm, u32 sw_if_index, u8 verbose);
void pppoe_client_show_discovery (vlib_main_t *vm, u32 sw_if_index);
void pppoe_client_show_statistics (vlib_main_t *vm, u32 sw_if_index);
