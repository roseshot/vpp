/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_pppoe_client_fsm_h
#define included_pppoe_client_fsm_h

#include <vppinfra/clib.h>

/* RFC 1661 section 4.1, negotiation and termination transitions.
 * The session owner handles lower-layer availability and final teardown.
 * Protocol handlers validate packets and perform the corresponding actions.
 */
typedef enum
{
  PPPOE_FSM_DOWN,
  PPPOE_FSM_REQ_SENT,
  PPPOE_FSM_ACK_RCVD,
  PPPOE_FSM_ACK_SENT,
  PPPOE_FSM_OPENED,
  PPPOE_FSM_FAILED,
  PPPOE_FSM_CLOSING,
  PPPOE_FSM_STOPPING,
  PPPOE_FSM_CLOSED,
  PPPOE_FSM_STOPPED,
} pppoe_fsm_state_t;

typedef enum
{
  PPPOE_FSM_RCR_GOOD,
  PPPOE_FSM_RCR_BAD,
  PPPOE_FSM_RCA,
  PPPOE_FSM_RCN,
  PPPOE_FSM_TO_MORE,
  PPPOE_FSM_TO_EXPIRED,
  PPPOE_FSM_CLOSE,
  PPPOE_FSM_RTR,
  PPPOE_FSM_RTA,
} pppoe_fsm_event_t;

#define PPPOE_FSM_MAX_CONFIGURE 10
#define PPPOE_FSM_MAX_TERMINATE 2
#define PPPOE_FSM_MAX_FAILURE 5
#define PPPOE_FSM_RESTART_TIME 3

typedef struct
{
  u16 restart_time;
  u8 max_configure;
  u8 max_terminate;
  u8 max_failure;
} pppoe_fsm_limits_t;

#define PPPOE_FSM_LIMITS_DEFAULTS                                                \
  { .restart_time = PPPOE_FSM_RESTART_TIME,                                      \
    .max_configure = PPPOE_FSM_MAX_CONFIGURE,                                    \
    .max_terminate = PPPOE_FSM_MAX_TERMINATE,                                    \
    .max_failure = PPPOE_FSM_MAX_FAILURE }

/* Shared RFC 1661 irc action: successful Configure replies initialize
 * the restart counter independently of the bounded negotiation budget. */
static_always_inline void
pppoe_fsm_irc (u8 *attempts)
{
  *attempts = 0;
}

static_always_inline int
pppoe_fsm_local_acked (pppoe_fsm_state_t state)
{
  return state == PPPOE_FSM_ACK_RCVD || state == PPPOE_FSM_OPENED;
}

static_always_inline int
pppoe_fsm_peer_acked (pppoe_fsm_state_t state)
{
  return state == PPPOE_FSM_ACK_SENT || state == PPPOE_FSM_OPENED;
}

static_always_inline int
pppoe_fsm_terminating (pppoe_fsm_state_t state)
{
  return state == PPPOE_FSM_CLOSING || state == PPPOE_FSM_STOPPING;
}

static_always_inline int
pppoe_fsm_terminated (pppoe_fsm_state_t state)
{
  return state == PPPOE_FSM_CLOSED || state == PPPOE_FSM_STOPPED;
}

static_always_inline pppoe_fsm_state_t
pppoe_fsm_event (pppoe_fsm_state_t state, pppoe_fsm_event_t event)
{
  if (event == PPPOE_FSM_CLOSE && state != PPPOE_FSM_DOWN &&
      !pppoe_fsm_terminating (state) && !pppoe_fsm_terminated (state))
    return PPPOE_FSM_CLOSING;

  if (pppoe_fsm_terminating (state))
    {
      if (event == PPPOE_FSM_TO_EXPIRED || event == PPPOE_FSM_RTA)
        return state == PPPOE_FSM_CLOSING ? PPPOE_FSM_CLOSED :
                                            PPPOE_FSM_STOPPED;
      return state;
    }
  if (state == PPPOE_FSM_DOWN || state == PPPOE_FSM_FAILED ||
      pppoe_fsm_terminated (state))
    return state;

  switch (event)
    {
    case PPPOE_FSM_RCR_GOOD:
      return state == PPPOE_FSM_ACK_RCVD ? PPPOE_FSM_OPENED :
                                          PPPOE_FSM_ACK_SENT;
    case PPPOE_FSM_RCR_BAD:
      return state == PPPOE_FSM_ACK_RCVD ? PPPOE_FSM_ACK_RCVD :
                                          PPPOE_FSM_REQ_SENT;
    case PPPOE_FSM_RCA:
      if (state == PPPOE_FSM_REQ_SENT)
        return PPPOE_FSM_ACK_RCVD;
      if (state == PPPOE_FSM_ACK_SENT)
        return PPPOE_FSM_OPENED;
      /* Callers discard out-of-sequence responses before dispatch. */
      return state;
    case PPPOE_FSM_RCN:
    case PPPOE_FSM_TO_MORE:
      return state == PPPOE_FSM_ACK_SENT ? state : PPPOE_FSM_REQ_SENT;
    case PPPOE_FSM_TO_EXPIRED:
      return PPPOE_FSM_FAILED;
    case PPPOE_FSM_RTR:
      if (state == PPPOE_FSM_OPENED)
        return PPPOE_FSM_STOPPING;
      return PPPOE_FSM_REQ_SENT;
    case PPPOE_FSM_RTA:
      if (state == PPPOE_FSM_ACK_RCVD)
        return PPPOE_FSM_REQ_SENT;
      return state;
    case PPPOE_FSM_CLOSE:
      return state;
    }
  return state;
}

#endif
