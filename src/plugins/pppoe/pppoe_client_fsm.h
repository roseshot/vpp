/* SPDX-License-Identifier: Apache-2.0 */
#ifndef included_pppoe_client_fsm_h
#define included_pppoe_client_fsm_h

#include <vppinfra/clib.h>

/* RFC 1661 section 4.1, active negotiation portion.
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
} pppoe_fsm_state_t;

typedef enum
{
  PPPOE_FSM_RCR_GOOD,
  PPPOE_FSM_RCR_BAD,
  PPPOE_FSM_RCA,
  PPPOE_FSM_RCN,
  PPPOE_FSM_TO_MORE,
  PPPOE_FSM_TO_EXPIRED,
} pppoe_fsm_event_t;

#define PPPOE_FSM_MAX_CONFIGURE 10
#define PPPOE_FSM_RESTART_TIME 3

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

static_always_inline pppoe_fsm_state_t
pppoe_fsm_event (pppoe_fsm_state_t state, pppoe_fsm_event_t event)
{
  if (state == PPPOE_FSM_DOWN || state == PPPOE_FSM_FAILED)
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
    }
  return state;
}

#endif
