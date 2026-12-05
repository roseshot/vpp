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
  PPPOE_FSM_RUC,
  PPPOE_FSM_RXJ_GOOD,
  PPPOE_FSM_RXJ_BAD,
  PPPOE_FSM_RXR,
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

typedef enum
{
  PPPOE_FSM_ACT_NONE = 0,
  PPPOE_FSM_ACT_IRC = 1 << 0,
  PPPOE_FSM_ACT_ZRC = 1 << 1,
  PPPOE_FSM_ACT_SCR = 1 << 2,
  PPPOE_FSM_ACT_SCA = 1 << 3,
  PPPOE_FSM_ACT_SCN = 1 << 4,
  PPPOE_FSM_ACT_STR = 1 << 5,
  PPPOE_FSM_ACT_STA = 1 << 6,
  PPPOE_FSM_ACT_TLU = 1 << 7,
  PPPOE_FSM_ACT_TLD = 1 << 8,
  PPPOE_FSM_ACT_TLF = 1 << 9,
  PPPOE_FSM_ACT_SCJ = 1 << 10,
  PPPOE_FSM_ACT_SER = 1 << 11,
} pppoe_fsm_action_t;

typedef struct
{
  pppoe_fsm_state_t state;
  u16 actions;
} pppoe_fsm_transition_t;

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

/* RFC 1661 section 4.1, active negotiation states 6-9.
 * Invalid events and lower-layer/admin states are handled by the owner.
 * The table describes actions; packet validation and emission stay in
 * the protocol-specific handlers. */
static_always_inline pppoe_fsm_transition_t
pppoe_fsm_transition (pppoe_fsm_state_t state, pppoe_fsm_event_t event)
{
#define T(s, a) { PPPOE_FSM_##s, a }
#define A(a) PPPOE_FSM_ACT_##a
  static const pppoe_fsm_transition_t active[][4] = {
    [PPPOE_FSM_RCR_GOOD] = {
      T (ACK_SENT, A (SCA)), T (OPENED, A (SCA) | A (TLU)),
      T (ACK_SENT, A (SCA)), T (ACK_SENT, A (TLD) | A (SCR) | A (SCA)) },
    [PPPOE_FSM_RCR_BAD] = {
      T (REQ_SENT, A (SCN)), T (ACK_RCVD, A (SCN)),
      T (REQ_SENT, A (SCN)), T (REQ_SENT, A (TLD) | A (SCR) | A (SCN)) },
    [PPPOE_FSM_RCA] = {
      T (ACK_RCVD, A (IRC)), T (REQ_SENT, A (SCR)),
      T (OPENED, A (IRC) | A (TLU)), T (REQ_SENT, A (TLD) | A (SCR)) },
    [PPPOE_FSM_RCN] = {
      T (REQ_SENT, A (IRC) | A (SCR)), T (REQ_SENT, A (SCR)),
      T (ACK_SENT, A (IRC) | A (SCR)), T (REQ_SENT, A (TLD) | A (SCR)) },
    [PPPOE_FSM_TO_MORE] = {
      T (REQ_SENT, A (SCR)), T (REQ_SENT, A (SCR)),
      T (ACK_SENT, A (SCR)), T (OPENED, A (NONE)) },
    [PPPOE_FSM_TO_EXPIRED] = {
      T (STOPPED, A (TLF)), T (STOPPED, A (TLF)),
      T (STOPPED, A (TLF)), T (OPENED, A (NONE)) },
    [PPPOE_FSM_CLOSE] = {
      T (CLOSING, A (IRC) | A (STR)), T (CLOSING, A (IRC) | A (STR)),
      T (CLOSING, A (IRC) | A (STR)),
      T (CLOSING, A (TLD) | A (IRC) | A (STR)) },
    [PPPOE_FSM_RTR] = {
      T (REQ_SENT, A (STA)), T (REQ_SENT, A (STA)),
      T (REQ_SENT, A (STA)), T (STOPPING, A (TLD) | A (ZRC) | A (STA)) },
    [PPPOE_FSM_RTA] = {
      T (REQ_SENT, A (NONE)), T (REQ_SENT, A (NONE)),
      T (ACK_SENT, A (NONE)), T (REQ_SENT, A (TLD) | A (SCR)) },
    [PPPOE_FSM_RUC] = {
      T (REQ_SENT, A (SCJ)), T (ACK_RCVD, A (SCJ)),
      T (ACK_SENT, A (SCJ)), T (OPENED, A (SCJ)) },
    [PPPOE_FSM_RXJ_GOOD] = {
      T (REQ_SENT, A (NONE)), T (REQ_SENT, A (NONE)),
      T (ACK_SENT, A (NONE)), T (OPENED, A (NONE)) },
    [PPPOE_FSM_RXJ_BAD] = {
      T (STOPPED, A (TLF)), T (STOPPED, A (TLF)),
      T (STOPPED, A (TLF)), T (STOPPING, A (TLD) | A (IRC) | A (STR)) },
    [PPPOE_FSM_RXR] = {
      T (REQ_SENT, A (NONE)), T (ACK_RCVD, A (NONE)),
      T (ACK_SENT, A (NONE)), T (OPENED, A (SER)) },
  };
  if (state >= PPPOE_FSM_REQ_SENT && state <= PPPOE_FSM_OPENED)
    return active[event][state - PPPOE_FSM_REQ_SENT];
  if (pppoe_fsm_terminating (state))
    {
      if (event == PPPOE_FSM_TO_EXPIRED || event == PPPOE_FSM_RTA ||
          event == PPPOE_FSM_RXJ_BAD)
        return (pppoe_fsm_transition_t) {
          state == PPPOE_FSM_CLOSING ? PPPOE_FSM_CLOSED : PPPOE_FSM_STOPPED,
          A (TLF) };
      if (event == PPPOE_FSM_RTR)
        return (pppoe_fsm_transition_t) { state, A (STA) };
      if (event == PPPOE_FSM_RUC)
        return (pppoe_fsm_transition_t) { state, A (SCJ) };
    }
  if (state == PPPOE_FSM_STOPPED || state == PPPOE_FSM_CLOSED)
    {
      if (state == PPPOE_FSM_STOPPED && event == PPPOE_FSM_RCR_GOOD)
        return (pppoe_fsm_transition_t) T (ACK_SENT, A (IRC) | A (SCR) | A (SCA));
      if (state == PPPOE_FSM_STOPPED && event == PPPOE_FSM_RCR_BAD)
        return (pppoe_fsm_transition_t) T (REQ_SENT, A (IRC) | A (SCR) | A (SCN));
      if (event == PPPOE_FSM_RTR || event == PPPOE_FSM_RCA ||
          event == PPPOE_FSM_RCN)
        return (pppoe_fsm_transition_t) { state, A (STA) };
      if (event == PPPOE_FSM_RUC)
        return (pppoe_fsm_transition_t) { state, A (SCJ) };
    }
  if (event == PPPOE_FSM_CLOSE && state == PPPOE_FSM_FAILED)
    return (pppoe_fsm_transition_t) T (CLOSING, A (IRC) | A (STR));
  return (pppoe_fsm_transition_t) { state, A (NONE) };
#undef A
#undef T
}

static_always_inline pppoe_fsm_state_t
pppoe_fsm_event (pppoe_fsm_state_t state, pppoe_fsm_event_t event)
{
  return pppoe_fsm_transition (state, event).state;
}

/* Shared counter action executor. Counts represent transmissions used;
 * IRC restores the budget, while ZRC exhausts it. */
static_always_inline pppoe_fsm_state_t
pppoe_fsm_apply (pppoe_fsm_state_t state, pppoe_fsm_event_t event,
                 u8 *attempts, u8 maximum)
{
  pppoe_fsm_transition_t t = pppoe_fsm_transition (state, event);
  if (t.actions & PPPOE_FSM_ACT_IRC)
    *attempts = 0;
  if (t.actions & PPPOE_FSM_ACT_ZRC)
    *attempts = maximum;
  return t.state;
}

/* Common configure actions. SCR schedules a new request on the process
 * thread. Timer-driven retransmissions retain their identifier. */
static_always_inline pppoe_fsm_state_t
pppoe_fsm_configure_event (pppoe_fsm_state_t state, pppoe_fsm_event_t event,
                           u8 *attempts, u8 maximum, u8 *id,
                           u8 *request_sent, f64 *deadline, f64 now)
{
  pppoe_fsm_transition_t t = pppoe_fsm_transition (state, event);
  state = pppoe_fsm_apply (state, event, attempts, maximum);
  if (t.actions & PPPOE_FSM_ACT_SCR)
    {
      *request_sent = 0;
      (*id)++;
      *deadline = now;
    }
  return state;
}

#endif
