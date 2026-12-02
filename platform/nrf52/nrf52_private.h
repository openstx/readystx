/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - nRF52 platform internals shared by nrf52_port.c
 *        and nrf52_timer.c.
 *
 * Not part of the public platform surface.
 */

#ifndef READYSTX_PLATFORM_NRF52_PRIVATE_H_
#define READYSTX_PLATFORM_NRF52_PRIVATE_H_

#include <stdbool.h>
#include <stdint.h>

#include "nrf52_bridge.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Radio clock: the dedicated TIMER at RSTX_TIMER_BASE_ADDR (devicetree
 * chosen node "readystx,timer"), 32-bit timer mode, prescaler 0 (16
 * MHz), extended in software to the 64-bit counter the port declares
 * (nrf52_bridge.h), started at port init and STOPPED across `SLEEP`, the
 * one interval the port releases the HF crystal for. The instance
 * carries six CC channels on both supported parts (timer3 or timer4). CC
 * allocation: one capture CC per event, so no capture can clobber
 * another and none needs to be detected:
 *
 *   CC0 SCHEDULE - compare, consumed by PPI (COMPARE[0] -> TXEN/RXEN)
 *   CC1 NOW      - software capture backing time_now
 *   CC2 ADDRESS  - PPI capture of RADIO EVENTS_ADDRESS (the PTA
 *                  anchor: end of the access address, one PHY-header
 *                  octet of airtime before the spec PTA - the port
 *                  adds that structural constant when reporting
 *                  t_rx, see nrf52_port.c)
 *   CC3 END      - PPI capture of RADIO EVENTS_END
 *   CC4 BRIDGE   - PPI capture from a compare on the always-on
 *                  32.768 kHz counter, which is how the radio clock is
 *                  pinned against a reference the released HF crystal
 *                  cannot move
 *   CC5 DEADLINE - compare, software only: a reception's detection
 *                  deadline and then its frame deadline, which are
 *                  never armed together (nrf52_port.c)
 *
 * The TIMER interrupt serves two events, each only while it is wanted:
 * COMPARE[SCHEDULE] while an armed operation waits for it - TX/RX starts
 * are pure PPI hardware, and the interrupt records the instant the route
 * started the radio's ramp-up (rstx_nrf52_timer_schedule_irq) - and
 * COMPARE[DEADLINE] while a receive deadline is armed. Completion is
 * observed through the RADIO ISR, and the periodic reading that keeps
 * the software extension within one TIMER period and arms a target
 * deferred past the compare's range runs on a kernel k_timer
 * (nrf52_timer.c).
 *
 * Radio time is the counter PLUS an offset, and the offset is what the
 * bridge maintains. Everything below speaks radio time; the raw
 * register value never leaves nrf52_timer.c.
 */
/** CC channel of the schedule compare, which PPI routes to TXEN or RXEN. */
#define RSTX_NRF52_CC_SCHEDULE 0U
/** CC channel of the software capture behind the current radio time. */
#define RSTX_NRF52_CC_NOW      1U
/** CC channel of the PPI capture of RADIO EVENTS_ADDRESS. */
#define RSTX_NRF52_CC_ADDRESS  2U
/** CC channel of the PPI capture of RADIO EVENTS_END. */
#define RSTX_NRF52_CC_END      3U
/** CC channel of the PPI capture from a compare on the always-on counter. */
#define RSTX_NRF52_CC_BRIDGE   4U
/** CC channel of the receive deadline compare, software only. */
#define RSTX_NRF52_CC_DEADLINE 5U

/**
 * @brief Configure and start the radio clock and its periodic reading.
 *
 * Configure and start the 32-bit 16 MHz radio clock and the reading
 * that extends it (port init: the bridge stops and resumes it
 * afterwards, never re-initializes). A second call clears the counter
 * and restarts the reading. Port init calls this once, after every
 * allocation that can fail, so a failed init has not called it and the
 * one retried after it does.
 */
void rstx_nrf52_timer_start(void);

/**
 * @brief Current radio time.
 *
 * Current radio time: the CC[NOW] capture-then-read, extended to 64
 * bits, plus the bridge's offset.
 *
 * @return The radio time now, in radio ticks.
 */
uint64_t rstx_nrf52_timer_now(void);

/**
 * @brief Whether radio time is lost.
 *
 * Checks radio time against the always-on counter
 * (rstx_nrf52_timer_wrap_missed) and returns whether it has lost a TIMER
 * wrap since boot.
 *
 * @return True where radio time is lost.
 */
bool rstx_nrf52_timer_lost(void);

/**
 * @brief Take the next check's base as the RAL leaves SLEEP.
 *
 * Takes the base from the clocks now, the bridge having moved the
 * offset; a loss already declared stands.
 */
void rstx_nrf52_timer_check_base(void);

/**
 * @brief Hand a loss of radio time just declared to the RAL.
 *
 * Records it for the port's work item, which replays what the radio
 * recorded and then ends an operation not yet started through the RAL
 * (rstx_ral_port_on_time_lost), outside any RAL call, or a listening
 * scan with no frame locked; no frame is locked from then on. Callable
 * with interrupts locked.
 */
void rstx_nrf52_port_time_lost(void);

/**
 * @brief The always-on counter's tick.
 *
 * The always-on counter's tick on the view its RTC COUNTER register and
 * the TIMER's captures are on: the kernel driver's reading, stepped back
 * a tick where the register read after it shows the driver reporting the
 * next tick early (rstx_nrf52_rtc_tick).
 *
 * @return The tick the RTC COUNTER register and the TIMER's captures are on.
 */
uint64_t rstx_nrf52_lf_now(void);

/** rstx_nrf52_timer_arm_schedule's return for a target it deferred. */
#define RSTX_NRF52_TIMER_DEFERRED 1

/**
 * @brief Arm CC[SCHEDULE] at an absolute radio-time target.
 *
 * Arm CC[SCHEDULE] at an absolute radio-time target using the
 * park / clear / guard / write / __DMB / re-check procedure, the
 * re-check reading the counter after the write as well as the event,
 * since a target the counter reached before the write landed never
 * fires. A target half the TIMER's period or more ahead is deferred
 * instead - the compare stays parked and the periodic reading writes it
 * once it is in range, or concludes the operation unstarted where it
 * finds the target due - and the caller then leaves the start route and
 * the compare's interrupt off, which the reading enables behind its
 * write (rstx_nrf52_port_route_on). Returns 0 when the compare is armed,
 * RSTX_NRF52_TIMER_DEFERRED when the target is deferred, -1 when the
 * target was missed.
 *
 * @param target The radio time the compare is to fire at.
 * @return 0 when armed, RSTX_NRF52_TIMER_DEFERRED when deferred, -1 when
 *         missed.
 */
int rstx_nrf52_timer_arm_schedule(uint64_t target);

/**
 * @brief Park CC[SCHEDULE] and drop a deferred target.
 *
 * Move CC[SCHEDULE] out of reach so a cancelled compare cannot fire,
 * and drop a deferred target with it.
 */
void rstx_nrf52_timer_park_schedule(void);

/**
 * @brief Record that the armed operation's deferred target was found due.
 *
 * From the periodic reading (nrf52_timer.c): the armed operation's
 * deferred target was found due, so no compare will start it. Records
 * the outcome for the work item, which concludes the operation
 * unstarted.
 */
void rstx_nrf52_port_unstarted(void);

/**
 * @brief Enable the start route and the compare's interrupt behind a deferred
 *        target's write.
 *
 * From the periodic reading (nrf52_timer.c), interrupts locked: the
 * armed operation's deferred target has been written into the compare,
 * so the start route and the compare's interrupt the arm left off are
 * enabled now, behind the write. Returns true where the compare is
 * found fired behind the enable with the radio still DISABLED: the edge
 * passed with nothing routed, both are off again and the event taken,
 * and the reading parks the compare and concludes the operation
 * unstarted.
 *
 * @return True where the compare fired behind the enable with the radio still
 *         DISABLED.
 */
bool rstx_nrf52_port_route_on(void);

/**
 * @brief Whether COMPARE[SCHEDULE] has fired since the last arm.
 *
 * Whether COMPARE[SCHEDULE] has fired since the last arm. The event
 * register stays latched (arm/park clear it), so an edge that pulsed
 * while the TXEN/RXEN PPI route was still disabled - and was therefore
 * dropped, PPI forwards edges only - remains observable and the arm
 * path can detect the missed start (see nrf52_port.c).
 *
 * @return True while the COMPARE[SCHEDULE] event is latched.
 */
bool rstx_nrf52_timer_schedule_fired(void);

/**
 * @brief Enable or disable the COMPARE[SCHEDULE] interrupt.
 *
 * The COMPARE[SCHEDULE] interrupt, which the port enables while an
 * armed operation waits for its compare: the compare is where the PPI
 * route starts the radio's ramp-up, so its interrupt is the port's
 * record of that instant.
 *
 * @param on True to enable the interrupt, false to disable it.
 */
void rstx_nrf52_timer_schedule_irq(bool on);

/**
 * @brief Take the COMPARE[SCHEDULE] interrupt's record of a start.
 *
 * From that interrupt: whether COMPARE[SCHEDULE] fired with its
 * interrupt enabled; clears the event and disables the interrupt when it
 * did, so the record is one per arm. A parked compare the counter
 * reached latches its event with the interrupt off, and the interrupt
 * the deadline compare raises does not read it as a start.
 *
 * @return True where COMPARE[SCHEDULE] fired with its interrupt enabled.
 */
bool rstx_nrf52_timer_schedule_take(void);

/** rstx_nrf52_timer_arm_deadline's return for a deadline already due. */
#define RSTX_NRF52_TIMER_REACHED 2

/**
 * @brief Arm CC[DEADLINE] for a receive deadline.
 *
 * Arm CC[DEADLINE] for a receive deadline `dt` radio ticks after the
 * radio time `from` the caller computed it at, interrupts locked, with
 * the schedule compare's discipline: parked and its event cleared first,
 * then written, __DMB, the event re-checked and the counter read again
 * after the write. Exact to the radio tick: the compare fires at the
 * deadline, and nothing of the kernel's timeout list lies on its path.
 * Returns 0 when the compare is armed and its interrupt enabled;
 * RSTX_NRF52_TIMER_DEFERRED where the deadline lies half the TIMER's
 * period or more ahead, which the periodic reading writes once it is in
 * range; and RSTX_NRF52_TIMER_REACHED where the counter reached the
 * deadline before the write held, returned only once the counter has
 * reached it (rstx_nrf52_timer_reached), so the caller reports the
 * deadline expired then and never before it falls, or where a deadline
 * that far ahead meets radio time lost, which can no longer place it.
 * Called only with an
 * operation armed, which no arm accepts while the bridge is open
 * (rstx_nrf52_timer_arm_schedule).
 *
 * @param from The radio time the caller computed the deadline at.
 * @param dt The deadline's distance from @p from, in radio ticks.
 * @return 0 when armed, RSTX_NRF52_TIMER_DEFERRED when deferred,
 *         RSTX_NRF52_TIMER_REACHED when reached.
 */
int rstx_nrf52_timer_arm_deadline(uint64_t from, struct rstx_nrf52_ticks dt);

/**
 * @brief Park CC[DEADLINE] and drop a deferred deadline.
 *
 * Move CC[DEADLINE] out of reach, its interrupt off and its event
 * cleared, and drop a deadline waiting beyond the arm range.
 */
void rstx_nrf52_timer_park_deadline(void);

/**
 * @brief Take the COMPARE[DEADLINE] interrupt's record of an expiry.
 *
 * From the TIMER interrupt: whether COMPARE[DEADLINE] fired with its
 * interrupt enabled; clears the event and disables the interrupt when it
 * did, so the record is one per arm.
 *
 * @return True where COMPARE[DEADLINE] fired with its interrupt enabled.
 */
bool rstx_nrf52_timer_deadline_take(void);

/**
 * @brief Record a receive deadline the timer reports expired off its
 *        compare.
 *
 * From nrf52_timer.c, at two sites: the periodic reading wrote a deferred
 * deadline and found it reached before the write held, or the check that
 * declared radio time lost found one deferred, which can no longer be
 * placed. Records the expiry for the work item, as the deadline
 * compare's interrupt does.
 */
void rstx_nrf52_port_deadline(void);

/** The radio-clock TIMER's interrupt line, derived from its base
 * address as on every nRF52 peripheral. */
#define RSTX_NRF52_TIMER_IRQN \
	((unsigned int)(((uint32_t)(RSTX_TIMER_BASE_ADDR) - 0x40000000U) >> 12))

/**
 * @brief Read a capture register as radio time.
 *
 * Read a capture register (RSTX_NRF52_CC_ADDRESS / _END) as radio
 * time: extended against a reading taken after it, so a capture must be
 * read within one TIMER period of the event it records.
 *
 * @param cc The CC channel, RSTX_NRF52_CC_ADDRESS or RSTX_NRF52_CC_END.
 * @return The capture's radio time.
 */
uint64_t rstx_nrf52_timer_cc_get(uint8_t cc);

/**
 * @brief Address of the radio-clock TIMER's COMPARE[SCHEDULE] event register, a
 *        PPI event endpoint.
 *
 * PPI endpoint register addresses on the radio-clock TIMER.
 *
 * @return The event register's address.
 */
uint32_t rstx_nrf52_timer_schedule_event_addr(void);
/**
 * @brief Address of a radio-clock TIMER capture task register, a PPI task
 *        endpoint.
 *
 * @param cc The CC channel whose CAPTURE task is addressed.
 * @return The task register's address.
 */
uint32_t rstx_nrf52_timer_capture_task_addr(uint8_t cc);

/**
 * @brief Open a bridged interval and stop the TIMER.
 *
 * The bridge across a released HF crystal, which is `SLEEP`.
 *
 * Between open and close the TIMER is STOPPED, so radio time is served
 * from the always-on counter instead - coarse, one low-frequency tick,
 * and an underestimate, which is what keeps it monotonic across the
 * correction. Open and close both take the low-frequency tick a compare
 * fired at, with CC[BRIDGE] holding the TIMER value that compare
 * captured at the same edge; the caller's job is to pin them in
 * hardware, to have the crystal running at open and again at close, and
 * to RESUME the TIMER before the closing pin so that the capture reads a
 * counting clock. Where it resumes from is immaterial: the correction
 * assumes nothing about what the counter did in between.
 *
 * Closing recomputes the offset every later read is served through.
 * Nothing else may touch the schedule compare while an interval is
 * open: its target is expressed in a radio time the correction is
 * about to move, which is why the caller parks it before opening and
 * arms it again afterwards.
 *
 * @param lf_tick The low-frequency tick the opening pin's compare fired at.
 */
void rstx_nrf52_timer_bridge_open(uint64_t lf_tick);
/**
 * @brief Restart the stopped TIMER ahead of the closing pin, without clearing
 *        it.
 */
void rstx_nrf52_timer_bridge_resume(void);
/**
 * @brief The TIMER's raw 32-bit counter, unextended.
 *
 * A wall clock for a wait the port bounds while the radio clock is
 * bridged: the counter runs from rstx_nrf52_timer_bridge_resume() on,
 * and a difference of two readings is the radio ticks between them
 * modulo 2^32.
 *
 * @return The counter, captured through CC[NOW].
 */
uint32_t rstx_nrf52_timer_raw(void);
/**
 * @brief Close a bridged interval and recompute the offset.
 *
 * Returns what the correction moved the offset by, in signed radio
 * ticks: the interval less what the TIMER counted between the two
 * captures, from the opening capture to its stop and from its restart
 * to the closing capture.
 *
 * @param lf_tick The low-frequency tick the closing pin's compare fired at.
 * @return What the correction moved the offset by, in signed radio ticks.
 */
int64_t rstx_nrf52_timer_bridge_close(uint64_t lf_tick);
/**
 * @brief Trigger the CC[BRIDGE] capture from software, the fallback for a pin
 *        whose compare never arrived.
 */
void rstx_nrf52_timer_bridge_capture(void);

/**
 * @brief Route the radio events to the debug pins the board names.
 *
 * Debug-pin routing (CONFIG_READYSTX_DEBUG_GPIO, nrf52_debug_pins.c):
 * attach GPIOTE pin tasks to the FORK slots of the port's four PPI
 * channels and dedicated event channels, all at init time - pure
 * hardware afterwards, on-air neutral by construction. Returns 0 on
 * success, -1 when a GPIOTE or PPI allocation fails (the caller must
 * fail the port init: a partial pin set is worse than none).
 */
#if defined(CONFIG_READYSTX_DEBUG_GPIO)
int rstx_nrf52_debug_pins_init(uint8_t ch_txen, uint8_t ch_rxen,
			       uint8_t ch_addr_capture, uint8_t ch_end_capture);

/**
 * @brief Mark the RADIO block's power state on the power debug pin.
 *
 * Mark the RADIO block's power state on the pin the board named
 * power-gpios, high while powered. A board that named no such pin
 * compiles this away, which is the same rule every other pin here
 * follows: the devicetree decides what exists.
 *
 * Software-driven and therefore NOT a timing reference. What a capture
 * reads is the interval, against the txen or rxen edge beside it,
 * which is hardware.
 */
void rstx_nrf52_debug_power_mark(bool powered);
#else
/**
 * @brief Stand-in when CONFIG_READYSTX_DEBUG_GPIO is off: routes nothing.
 *
 * @param ch_txen The port's PPI channel that starts TXEN from the schedule
 *                compare.
 * @param ch_rxen The port's PPI channel that starts RXEN from the schedule
 *                compare.
 * @param ch_addr_capture The port's PPI channel that captures RADIO
 *                        EVENTS_ADDRESS into CC[ADDRESS].
 * @param ch_end_capture The port's PPI channel that captures RADIO EVENTS_END
 *                       into CC[END].
 * @return 0.
 */
static inline int rstx_nrf52_debug_pins_init(uint8_t ch_txen, uint8_t ch_rxen,
					     uint8_t ch_addr_capture,
					     uint8_t ch_end_capture)
{
	(void)ch_txen;
	(void)ch_rxen;
	(void)ch_addr_capture;
	(void)ch_end_capture;
	return 0;
}

/**
 * @brief Stand-in when CONFIG_READYSTX_DEBUG_GPIO is off: marks nothing.
 *
 * @param powered Whether the RADIO block is powered; ignored.
 */
static inline void rstx_nrf52_debug_power_mark(bool powered)
{
	(void)powered;
}
#endif

/** The always-on counter's compare channels the port takes: the
 * crystal bridge's pin and Core's wake alarm. */
#define RSTX_NRF52_RTC_CHANNELS_TAKEN 2

/** The always-on RTC's count rate, the 32.768 kHz low-frequency clock. */
#define RSTX_NRF52_RTC_HZ 32768

/** How long one step of waiting for the crystal to start busy-waits, in
 * microseconds, between fetches of the request's result. */
#define RSTX_NRF52_HFXO_POLL_STEP_US 10U

/** How many times the bridge's pin sets its compare before it gives up. */
#define RSTX_NRF52_BRIDGE_PIN_TRIES 8
/** How many polls of the compare's arrival one try of the pin allows. */
#define RSTX_NRF52_BRIDGE_PIN_SPINS 400

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_PLATFORM_NRF52_PRIVATE_H_ */
