/*
 * ReadySTX - nRF52 platform internals shared by nrf52_port.c and
 * nrf52_timer.c. Not part of the public platform surface.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef READYSTX_PLATFORM_NRF52_PRIVATE_H_
#define READYSTX_PLATFORM_NRF52_PRIVATE_H_

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Radio clock: the dedicated TIMER at RSTX_TIMER_BASE_ADDR (devicetree
 * chosen node "readystx,timer"), 32-bit timer mode, prescaler 0
 * (16 MHz), extended in software to the 64-bit counter the port
 * declares (nrf52_bridge.h), started at port init and STOPPED across
 * `SLEEP`, the one interval the port releases the HF crystal for. The
 * instance carries six CC channels on both supported parts (timer3 or
 * timer4). CC allocation: one capture CC per event, so no capture can
 * clobber another and none needs to be detected:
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
 *
 * The TIMER interrupt serves one event, COMPARE[SCHEDULE], and only
 * while an armed operation waits for it: TX/RX starts are pure PPI
 * hardware, and the interrupt records the instant the route started
 * the radio's ramp-up (rstx_nrf52_timer_schedule_irq). Completion is
 * observed through the RADIO ISR, the RX detection deadline runs on a
 * kernel k_timer (see nrf52_port.c), and so does the periodic reading
 * that keeps the software extension within one TIMER period and arms a
 * target deferred past the compare's range (nrf52_timer.c).
 *
 * Radio time is the counter PLUS an offset, and the offset is what the
 * bridge maintains. Everything below speaks radio time; the raw
 * register value never leaves nrf52_timer.c.
 */
#define RSTX_NRF52_CC_SCHEDULE 0U
#define RSTX_NRF52_CC_NOW      1U
#define RSTX_NRF52_CC_ADDRESS  2U
#define RSTX_NRF52_CC_END      3U
#define RSTX_NRF52_CC_BRIDGE   4U

/* Configure and start the 32-bit 16 MHz radio clock and the reading
 * that extends it (port init only: the bridge stops and resumes it
 * afterwards, never re-initializes). */
void rstx_nrf52_timer_start(void);

/* Current radio time: the CC[NOW] capture-then-read, extended to 64
 * bits, plus the bridge's offset. */
uint64_t rstx_nrf52_timer_now(void);

/*
 * Arm CC[SCHEDULE] at an absolute radio-time target using the
 * park / clear / guard / write / __DMB / re-check procedure, the
 * re-check reading the counter after the write as well as the event,
 * since a target the counter reached before the write landed never
 * fires. A target half the TIMER's period or more ahead is deferred
 * instead - the compare stays parked and the periodic reading arms it
 * once it is in range - and that is a success. Returns 0 on success,
 * -1 when the target was missed.
 */
int rstx_nrf52_timer_arm_schedule(uint64_t target);

/* Move CC[SCHEDULE] out of reach so a cancelled compare cannot fire,
 * and drop a deferred target with it. */
void rstx_nrf52_timer_park_schedule(void);

/*
 * Whether COMPARE[SCHEDULE] has fired since the last arm. The event
 * register stays latched (arm/park clear it), so an edge that pulsed
 * while the TXEN/RXEN PPI route was still disabled - and was therefore
 * dropped, PPI forwards edges only - remains observable and the arm
 * path can detect the missed start (see nrf52_port.c).
 */
bool rstx_nrf52_timer_schedule_fired(void);

/*
 * The COMPARE[SCHEDULE] interrupt, which the port enables while an
 * armed operation waits for its compare: the compare is where the PPI
 * route starts the radio's ramp-up, so its interrupt is the port's
 * record of that instant.
 */
void rstx_nrf52_timer_schedule_irq(bool on);

/* From that interrupt: whether COMPARE[SCHEDULE] fired; clears the event
 * and disables the interrupt when it did, so the record is one per
 * arm. */
bool rstx_nrf52_timer_schedule_take(void);

/* The radio-clock TIMER's interrupt line, derived from its base
 * address as on every nRF52 peripheral. */
#define RSTX_NRF52_TIMER_IRQN \
	((unsigned int)(((uint32_t)(RSTX_TIMER_BASE_ADDR) - 0x40000000U) >> 12))

/* Read a capture register (RSTX_NRF52_CC_ADDRESS / _END) as radio
 * time: extended against a reading taken after it, so a capture must be
 * read within one TIMER period of the event it records. */
uint64_t rstx_nrf52_timer_cc_get(uint8_t cc);

/* PPI endpoint register addresses on the radio-clock TIMER. */
uint32_t rstx_nrf52_timer_schedule_event_addr(void);
uint32_t rstx_nrf52_timer_capture_task_addr(uint8_t cc);

/*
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
 */
void rstx_nrf52_timer_bridge_open(uint64_t lf_tick);
void rstx_nrf52_timer_bridge_resume(void);
/* Returns what the correction moved the offset by, in signed radio
 * ticks: the interval less what the restarted TIMER counted before the
 * closing pin. */
int64_t rstx_nrf52_timer_bridge_close(uint64_t lf_tick);
void rstx_nrf52_timer_bridge_capture(void);

/*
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

/*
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

static inline void rstx_nrf52_debug_power_mark(bool powered)
{
	(void)powered;
}
#endif

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_PLATFORM_NRF52_PRIVATE_H_ */
