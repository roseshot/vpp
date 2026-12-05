/* SPDX-License-Identifier: Apache-2.0 */
#include <pppoe/pppoe_client_control.h>
#include <vnet/interface/cli_types.h>
#include <vnet/ethernet/cli_types.h>

static pppoe_client_ac_t
client_cli_ac (cli_ctx_t *ctx)
{
  pppoe_client_ac_t ac = { 0 };
  cli_value_t *v = cli_get (ctx, "ac-name");
  if (v)
    ac.name = v->str;
  v = cli_get (ctx, "ac-mac");
  if (v)
    {
      ac.mac_set = 1;
      clib_memcpy_fast (ac.mac, v->prefix.addr, 6);
    }
  return ac;
}

static clib_error_t *
client_config_command (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoe_client_config_t cfg = PPPOE_CLIENT_CONFIG_DEFAULTS;
  cli_value_t *user = cli_get (ctx, "username");
  cli_value_t *password = cli_get (ctx, "password");
  cfg.username = user ? user->str : 0;
  cfg.password = password ? password->str : 0;
  cfg.ac = client_cli_ac (ctx);
  cli_value_t *service = cli_get (ctx, "service-name");
  cfg.service_name = service ? service->str : 0;
  cfg.max_payload = cli_u64 (ctx, "max-payload", 0);
  cfg.default_route = cli_flag (ctx, "default-route");
  cfg.echo_interval = cli_u64 (ctx, "echo-interval", cfg.echo_interval);
  cfg.echo_failures = cli_u64 (ctx, "echo-failures", cfg.echo_failures);
  cfg.limits.restart_time = cli_u64 (ctx, "restart-time", cfg.limits.restart_time);
  cfg.limits.max_configure =
    cli_u64 (ctx, "max-configure", cfg.limits.max_configure);
  cfg.limits.max_terminate =
    cli_u64 (ctx, "max-terminate", cfg.limits.max_terminate);
  cfg.limits.max_failure =
    cli_u64 (ctx, "max-failure", cfg.limits.max_failure);
  u8 del = cli_flag (ctx, "del");
  clib_error_t *error;
  if (del && (user || password || service || cfg.max_payload ||
              cfg.ac.name || cfg.ac.mac_set ||
              cfg.default_route || cli_get (ctx, "echo-interval") ||
              cli_get (ctx, "echo-failures") || cli_get (ctx, "restart-time") ||
              cli_get (ctx, "max-configure") || cli_get (ctx, "max-terminate") ||
              cli_get (ctx, "max-failure")))
    error = clib_error_return (0, "del does not accept configuration options");
  else
    error = pppoe_client_configure (vm, cli_index (ctx, "interface"),
                                    cli_u64 (ctx, "instance", 0),
                                    &cfg, del);

  /* The parser owns this vector. Erase our access to the secret before it
   * frees the context. CLI transport/history may still contain the input.
   */
  if (password)
    {
      volatile u8 *secret = password->str;
      for (uword i = 0; i < vec_len (password->str); i++)
        secret[i] = 0;
    }
  return error;
}

static clib_error_t *
client_discover_command (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return pppoe_client_discover (vm, cli_index (ctx, "interface"),
                                    cli_u64 (ctx, "instance", 0),
                                cli_flag (ctx, "stop"));
}

static clib_error_t *
client_dial_command (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoe_client_ac_t ac = client_cli_ac (ctx);
  return pppoe_client_dial (vm, cli_index (ctx, "interface"),
                                    cli_u64 (ctx, "instance", 0),
                           ac.name || ac.mac_set ? &ac : 0);
}

static clib_error_t *
client_disconnect_command (vlib_main_t *vm, cli_ctx_t *ctx)
{
  return pppoe_client_disconnect (vm, cli_index (ctx, "interface"),
                                  cli_u64 (ctx, "instance", 0));
}

static clib_error_t *
client_show_command (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoe_client_show (vm, cli_index (ctx, "interface"),
                     cli_u64 (ctx, "instance", ~0U),
                     cli_flag (ctx, "verbose"));
  return 0;
}

static clib_error_t *
client_show_discovery_command (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoe_client_show_discovery (vm, cli_index (ctx, "interface"),
                                 cli_u64 (ctx, "instance", ~0U));
  return 0;
}

static clib_error_t *
client_show_statistics_command (vlib_main_t *vm, cli_ctx_t *ctx)
{
  pppoe_client_show_statistics (vm, cli_index (ctx, "interface"),
                                 cli_u64 (ctx, "instance", ~0U));
  return 0;
}

VLIB_CLI_COMMAND (pppoe_client_config_command, static) = {
  .path = "set pppoe client",
  .short_help = "Configure or delete a PPPoE client",
  .args = CLI_ARGS (
    CLI_KEYWORD ("interface", cli_type_sw_interface),
                    CLI_OPT_KEYWORD ("instance", cli_type_u32, .max = 0xfffffffe),
    CLI_FLAG ("del"),
    CLI_OPT_KEYWORD ("username", cli_type_string, .requires = "password"),
    CLI_OPT_KEYWORD ("password", cli_type_string, .requires = "username"),
    CLI_OPT_KEYWORD ("ac-name", cli_type_string),
    CLI_OPT_KEYWORD ("ac-mac", cli_type_mac_address),
    CLI_OPT_KEYWORD ("service-name", cli_type_string),
    CLI_OPT_KEYWORD ("max-payload", cli_type_u32, .min = 1492, .max = 2000,
                     .help = "PPP payload; access MTU must be at least payload + 8"),
    CLI_FLAG ("default-route"),
    CLI_OPT_KEYWORD ("echo-interval", cli_type_u32, .max = 3600,
                     .help = "Seconds between probes; zero disables keepalive and MRU path test"),
    CLI_OPT_KEYWORD ("echo-failures", cli_type_u32, .min = 1, .max = 255),
    CLI_OPT_KEYWORD ("restart-time", cli_type_u32, .min = 1, .max = 60),
    CLI_OPT_KEYWORD ("max-configure", cli_type_u32, .min = 1, .max = 255),
    CLI_OPT_KEYWORD ("max-terminate", cli_type_u32, .min = 1, .max = 255),
    CLI_OPT_KEYWORD ("max-failure", cli_type_u32, .min = 1, .max = 255)),
  .handler = client_config_command,
};

VLIB_CLI_COMMAND (pppoe_client_discover_command, static) = {
  .path = "pppoe client discover",
  .short_help = "Probe for a PPPoE access concentrator without dialing",
  .args = CLI_ARGS (CLI_KEYWORD ("interface", cli_type_sw_interface),
                    CLI_OPT_KEYWORD ("instance", cli_type_u32, .max = 0xfffffffe),
                    CLI_FLAG ("stop")),
  .handler = client_discover_command,
};

VLIB_CLI_COMMAND (pppoe_client_dial_command, static) = {
  .path = "pppoe client dial",
  .short_help = "Dial a PPPoE client, optionally overriding AC selection",
  .args = CLI_ARGS (CLI_KEYWORD ("interface", cli_type_sw_interface),
                    CLI_OPT_KEYWORD ("instance", cli_type_u32, .max = 0xfffffffe),
                    CLI_OPT_KEYWORD ("ac-name", cli_type_string),
                    CLI_OPT_KEYWORD ("ac-mac", cli_type_mac_address)),
  .handler = client_dial_command,
};

VLIB_CLI_COMMAND (pppoe_client_disconnect_command, static) = {
  .path = "pppoe client disconnect",
  .short_help = "Disconnect PPPoE while retaining configuration",
  .args = CLI_ARGS (CLI_KEYWORD ("interface", cli_type_sw_interface),
                    CLI_OPT_KEYWORD ("instance", cli_type_u32, .max = 0xfffffffe)),
  .handler = client_disconnect_command,
};

VLIB_CLI_COMMAND (show_pppoe_client_command, static) = {
  .path = "show pppoe client",
  .short_help = "Show PPPoE client configuration and connection state",
  .args = CLI_ARGS (CLI_OPT_KEYWORD ("interface", cli_type_sw_interface),
                    CLI_OPT_KEYWORD ("instance", cli_type_u32, .max = 0xfffffffe),
                    CLI_FLAG ("verbose")),
  .handler = client_show_command,
};

VLIB_CLI_COMMAND (show_pppoe_client_discovery, static) = {
  .path = "show pppoe client discovery",
  .short_help = "Show discovered PPPoE access concentrators",
  .args = CLI_ARGS (CLI_OPT_KEYWORD ("interface", cli_type_sw_interface),
                    CLI_OPT_KEYWORD ("instance", cli_type_u32, .max = 0xfffffffe)),
  .handler = client_show_discovery_command,
};

VLIB_CLI_COMMAND (show_pppoe_client_statistics, static) = {
  .path = "show pppoe client statistics",
  .short_help = "Show control packet counters for active probes and dials",
  .args = CLI_ARGS (CLI_OPT_KEYWORD ("interface", cli_type_sw_interface),
                    CLI_OPT_KEYWORD ("instance", cli_type_u32, .max = 0xfffffffe)),
  .handler = client_show_statistics_command,
};
