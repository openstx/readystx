/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - Core Execution Service (core-execution-service.md)
 *
 * Timer-free event-driven state machine: Core owns the RAL event sink
 * and keeps a FIFO schedule of entries. At most one RAL command
 * is outstanding; when the head action is ready, its RAL command is
 * submitted with the absolute radio-time target computed at intake,
 * which is the PTA's position and not the slot's start:
 * tref_radio + (start_tuc + coreTxOffset) * coreTuSize. The RAL end
 * event closes the Core action and triggers submission of the next
 * one. Skips consume TUC but no RAL command and complete at intake.
 */

#include <string.h>

#include <readystx/os.h>

#include "core_private.h"

#ifdef CONFIG_READYSTX_CORE_TIMING_DIAG
/* Implementation diagnostics outside the primitive surface: the one
 * ReadySTX log module registration, under the opt-in so the default
 * build stays log-free. */
RSTX_LOG_MODULE_REGISTER(readystx_core, CONFIG_READYSTX_LOG_LEVEL);
#endif

/* ------------------------------------------------------------------ */
/* Event emission and synchronous RAL captures                         */
/* ------------------------------------------------------------------ */

void rstx_core_emit(struct rstx_core *core, const struct rstx_core_event *event)
{
	if (core->event_cb != NULL) {
		core->event_cb(core, event, core->user_data);
	}
}

int rstx_core_radio_now(struct rstx_core *core, rstx_ral_instant_t *now)
{
	struct rstx_ral_event evt;

	rstx_core_cap_arm(core, RSTX_RAL_EVT_TIME_INSTANT_NOW_END);
	(void)rstx_ral_time_instant_now(core->ral);
	if (!rstx_core_cap_take(core, &evt) ||
	    evt.time_instant_now_end.command_status != RSTX_RAL_SUCCESS) {
		return -EIO;
	}
	*now = evt.time_instant_now_end.instant;
	return 0;
}

/*
 * A pair's radio reading is taken inside the system tick it is paired
 * with. The interrupt lock keeps the two reads together and does not
 * stop the system clock, so a tick can turn between them, and a reading
 * paired with the tick after its own errs by a whole tick the other way
 * from every other pair. So system time is read on both sides of the
 * radio reading - the first side, without an exact ratio, read until the
 * tick turns, so the reading is taken at the start of its tick - and the
 * pair is kept only where both name the same tick,
 * read again where they do not, and RSTX_CORE_PAIR_ATTEMPTS attempts left
 * no reading unpaired on the nRF52840 probe image this binding measured
 * them on. A pair whose readings disagree on every attempt is not read,
 * which every caller answers as it answers a reading the RAL refuses.
 */
int rstx_core_time_pair(struct rstx_core *core,
			rstx_system_instant_t *sys_now,
			rstx_ral_instant_t *radio_now)
{
	rstx_os_irq_key_t key = rstx_os_irq_lock();
	int err = -EAGAIN;

	for (unsigned int i = 0u; i < RSTX_CORE_PAIR_ATTEMPTS; i++) {
		rstx_system_instant_t before =
			core->port->system_time_now(core->port);

		/* Without an exact ratio the pair's radio reading is its
		 * tick's anchor (rstx_core_sys_tick_anchor), so the reading
		 * is taken as the tick turns: system time is read until it
		 * names the next tick, which is then the tick both sides of
		 * the reading name. An exact ratio anchors the tick's start
		 * whatever the reading, and waits for nothing. */
		if (core->rad_per_sys == 0) {
			for (unsigned int p = 0u;
			     p < RSTX_CORE_PAIR_EDGE_POLLS; p++) {
				rstx_system_instant_t turn =
					core->port->system_time_now(core->port);

				if (turn != before) {
					before = turn;
					break;
				}
			}
		}
		if (rstx_core_radio_now(core, radio_now) != 0) {
			err = -EIO;
			break;
		}
		*sys_now = core->port->system_time_now(core->port);
		if (*sys_now == before) {
			err = 0;
			break;
		}
	}
	rstx_os_irq_unlock(key);
	return err;
}

bool rstx_core_ral_asleep(struct rstx_core *core)
{
	struct rstx_ral_event evt;

	rstx_core_cap_arm(core, RSTX_RAL_EVT_STATE_GET_END);
	(void)rstx_ral_state_get(core->ral);
	return rstx_core_cap_take(core, &evt) &&
	       evt.state_get_end.ral_state == RSTX_RAL_STATE_SLEEP;
}

/**
 * @brief No retained reception is of the latest timeframe and sleep.
 *
 * Every reception retained so far took place before a timeframe Core
 * has just accepted, or before the interval in SLEEP the RAL has just
 * entered, so a synchronization from it is refused.
 *
 * @param core The Core instance.
 */
static void expired_superseded(struct rstx_core *core)
{
	for (uint8_t i = 0; i < RSTX_CORE_EXPIRED_CAP; i++) {
		core->expired[i].latest = false;
	}
}

/**
 * @brief The RAL has entered SLEEP: TREF is no longer paired.
 *
 * A pairing holds only until the RAL next enters SLEEP
 * (core-overview.md, Radio time), and a reception taken before the
 * interval in SLEEP starts is no longer one a synchronization takes.
 * Called from the RAL's own end event, through this sink for a client's
 * sleep and where Core issues its own.
 *
 * @param core The Core instance.
 */
static void sleep_observed(struct rstx_core *core)
{
	core->tref_paired = false;
	expired_superseded(core);
	rstx_core_grid_now_drop(core);
}

void rstx_core_pairing_record(struct rstx_core *core,
			      rstx_system_instant_t sys_now,
			      rstx_ral_instant_t radio_now)
{
	core->pair_sys = sys_now;
	core->pair_anchor = rstx_core_sys_tick_anchor(core, sys_now,
						      radio_now);
	core->pair_valid = true;
	core->tref_paired = true;
	/* Radio time read before the pairing is read against a grid
	 * the pairing may have moved. */
	rstx_core_grid_now_drop(core);
}

/*
 * The pairing after a sleep. Core captures the radio time that
 * corresponds to TREF from the system time elapsed since TREF, read at
 * a (system, radio) pair taken while the RAL is not in SLEEP, and every
 * radio instant it holds that it derived from TREF - each queued entry's
 * target, interval end and sleep window, each timeframe's start, the
 * latest skip's end, the end of the latest cancelled remainder and the
 * pending sleep window's start and end - is derived from that pairing
 * from then on, the most recent one, so each moves by what TREF's
 * radio time moved by. A retained reception's timestamp does not move: a
 * reception taken before the sleep is not synchronized from, and one
 * taken after the wake was taken after this pairing. The capture takes
 * as TREF's radio time the value to which the pair Core holds
 * extrapolates TREF's system time, to the radio tick (rstx_core_tref_correct), which is as accurate as the two
 * pairs' system time ticks allow. Called after a wake or
 * before an action is submitted; a call while the RAL is in SLEEP - an
 * intake asking about a grid instant, or a submission whose wake the RAL
 * refused - fails at the read the RAL refuses and pairs nothing.
 */
int rstx_core_tref_pair(struct rstx_core *core)
{
	rstx_system_instant_t sys_now;
	rstx_ral_instant_t radio_now;

	if (core->tref_paired) {
		return 0;
	}
	if (rstx_core_time_pair(core, &sys_now, &radio_now) != 0) {
		return -EIO;
	}
	if (core->tref_valid) {
		(void)rstx_core_tref_correct(core, sys_now, radio_now);
	}
	rstx_core_pairing_record(core, sys_now, radio_now);
	return 0;
}

uint64_t rstx_core_tref_correct(struct rstx_core *core,
				rstx_system_instant_t sys_now,
				rstx_ral_instant_t radio_now)
{
	rstx_ral_instant_t now_tref;
	uint64_t delta;

	rstx_ral_instant_t anchor = rstx_core_sys_tick_anchor(core, sys_now,
							      radio_now);

	/* The system time elapsed since TREF, TREF's system time taken as
	 * the pair Core holds extrapolates it at the nominal ratio: TREF's
	 * radio time less that pair's, converted, to the radio tick rather
	 * than rounded to the tick TREF reports and taking up the previous
	 * capture's rounding, so a capture adds no fraction of a tick to
	 * the grid. That pair is the previous capture's own - the wake's -
	 * or a Set's or a synchronization's, so where each capture's
	 * reading lies in its tick cancels against
	 * the next and TREF stays, capture after capture, within a system
	 * tick and a radio tick of where the system time the captures
	 * spanned puts it. Without a pairing, from TREF's system instant. */
	if (core->pair_valid) {
		now_tref = rstx_core_mask_radio(core, core->tref_radio +
				(anchor - core->pair_anchor) -
				(uint64_t)rstx_core_capture_rad(core,
					(int64_t)(sys_now - core->pair_sys),
					&core->pairing_rem));
	} else {
		/* From TREF's system instant, the later radio tick at a
		 * half, as a Set extrapolates it. */
		now_tref = rstx_core_mask_radio(core, anchor +
				(uint64_t)rstx_core_sys_to_rad_later(core,
					(int64_t)(core->tref_sys - sys_now)));
	}
	delta = rstx_core_mask_radio(core, now_tref - core->tref_radio);
	core->tref_radio = now_tref;
	rstx_core_retarget_queued(core, delta, 0, false);
	if (core->skip_pending) {
		core->last_skip_end_radio = rstx_core_mask_radio(core,
				core->last_skip_end_radio + delta);
	}
	if (core->remainder_pending) {
		core->remainder_end_radio = rstx_core_mask_radio(core,
				core->remainder_end_radio + delta);
	}
	return delta;
}

int rstx_core_ral_awake(struct rstx_core *core)
{
	struct rstx_ral_event evt;

	if (!rstx_core_ral_asleep(core)) {
		return 0;
	}
	rstx_core_cap_arm(core, RSTX_RAL_EVT_STATE_WAKEUP_END);
	(void)rstx_ral_state_wakeup(core->ral);
	if (!rstx_core_cap_take(core, &evt) ||
	    evt.state_wakeup_end.command_status != RSTX_RAL_SUCCESS) {
		return -EIO;
	}
	/* TREF is paired again after the wake. */
	(void)rstx_core_tref_pair(core);
	return 0;
}

/* ------------------------------------------------------------------ */
/* The schedule, the retention ring and handles                       */
/* ------------------------------------------------------------------ */

/**
 * @brief Whether a command handle is still carried by an entry.
 *
 * A handle is in use while an active command or a retained reception
 * carries it: an upcoming action slot whose action has not concluded,
 * or a retained expired entry (relevant once the 16-bit counter wraps).
 * A timeframe start and a skip carry none.
 *
 * @param core The Core instance.
 * @param handle The handle asked about.
 * @return True where an active command or a retained reception carries it.
 */
static bool handle_in_use(struct rstx_core *core, rstx_core_handle_t handle)
{
	for (uint8_t i = 0; i < core->up_count; i++) {
		const struct rstx_core_entry *entry = rstx_core_up_at(core, i);

		if ((entry->kind == RSTX_CORE_ENTRY_TX ||
		     entry->kind == RSTX_CORE_ENTRY_RX) &&
		    !entry->concluded && entry->handle == handle) {
			return true;
		}
	}
	for (uint8_t i = 0; i < RSTX_CORE_EXPIRED_CAP; i++) {
		if (core->expired[i].valid && core->expired[i].handle == handle) {
			return true;
		}
	}
	return false;
}

/**
 * @brief Allocate the next free command handle.
 *
 * Monotonically increasing, skipping the reserved 0xFFFF and any value
 * still held by a retained entry. Terminates: at most
 * RSTX_CORE_UPCOMING_CAP + RSTX_CORE_EXPIRED_CAP of the 65535 valid
 * values can be in use.
 *
 * @param core The Core instance.
 * @return A handle that is not RSTX_CORE_HANDLE_INVALID and that no entry
 *         carries.
 */
static rstx_core_handle_t handle_alloc(struct rstx_core *core)
{
	rstx_core_handle_t handle;

	do {
		handle = core->next_handle;
		core->next_handle = (rstx_core_handle_t)(handle + 1u);
		/*
		 * One guard per rule, and the reserved value's is here:
		 * the allocator steps over RSTX_CORE_HANDLE_INVALID and
		 * over a value another entry still answers for, and
		 * neither may be left to the other. `handle_in_use`
		 * holds the second.
		 */
	} while (handle == RSTX_CORE_HANDLE_INVALID ||
		 handle_in_use(core, handle));
	return handle;
}

/**
 * @brief Append an entry to the upcoming schedule.
 *
 * Takes the free slot `up_order` names first, at the position past the
 * last occupied one, so appending moves no entry.
 *
 * @param core The Core instance.
 * @return The new entry at the tail of the schedule, for the caller to
 *         fill.
 */
static struct rstx_core_entry *up_push(struct rstx_core *core)
{
	core->up_count++;
	return rstx_core_up_at(core, (uint8_t)(core->up_count - 1u));
}

/**
 * @brief Find the first open action entry of the upcoming schedule.
 *
 * Logical index (0 = head) of the first OPEN action entry, or -1.
 * Timeframe start markers and concluded slots ahead of it stay in the
 * schedule: an entry retires only when it has run to completion, which for
 * a concluded slot is the end of its TU interval and not the close of
 * its lifecycle.
 *
 * @param core The Core instance.
 * @return Its logical index (0 = head), or -1 where there is none.
 */
static int up_first_action(struct rstx_core *core)
{
	for (uint8_t i = 0; i < core->up_count; i++) {
		const struct rstx_core_entry *entry = rstx_core_up_at(core, i);

		if (entry->kind != RSTX_CORE_ENTRY_TIMEFRAME &&
		    !entry->concluded) {
			return i;
		}
	}
	return -1;
}

/**
 * @brief Remove an entry from the upcoming schedule.
 *
 * The positions behind it move up one and its slot becomes the free
 * slot filled next: `up_order`'s octets move, and no entry does. The
 * entries at positions below idx keep theirs, and every entry keeps its
 * slot.
 *
 * @param core The Core instance.
 * @param idx Logical index of the entry (0 = head).
 */
static void up_remove_at(struct rstx_core *core, uint8_t idx)
{
	uint8_t slot = core->up_order[idx];

	for (uint8_t i = idx; (uint8_t)(i + 1u) < core->up_count; i++) {
		core->up_order[i] = core->up_order[i + 1u];
	}
	core->up_count--;
	core->up_order[core->up_count] = slot;
}

/**
 * @brief Record a cancelled slot's remainder as the latest skip.
 *
 * A cancelled slot's remainder is a skip slot (core-overview.md), so it
 * holds the configuration freeze until its TU interval has ended as an
 * accepted skip does: its end is recorded as the latest skip's where it
 * ends later than the one recorded. The two ends are ordered in radio
 * time, where each is the grid instant itself, the difference taken in
 * the counter's wraparound period that the difference of their
 * system-time expressions names (`rstx_core_radio_diff_near`): the two
 * expressions can come from pairings a whole timeframe apart, and the
 * two clocks' relative drift over that distance is what ordering them
 * in system time would carry.
 *
 * The remainder of a slot whose operation the RAL took ends where the
 * slot the RAL was given ends, which a later TREF does not move, while
 * every skip accepted on the grid moves with it; so the two are kept
 * apart, each the latest of its kind, and the freeze holds until the
 * later of them.
 *
 * @param core The Core instance.
 * @param done The cancelled slot's entry.
 */
static void record_cancelled_remainder(struct rstx_core *core,
				       const struct rstx_core_entry *done)
{
	const bool off = done->off_grid;
	bool *pending = off ? &core->remainder_pending : &core->skip_pending;
	rstx_system_instant_t *end_sys = off ? &core->remainder_end_sys :
					       &core->last_skip_end_sys;
	rstx_ral_instant_t *end_radio = off ? &core->remainder_end_radio :
					      &core->last_skip_end_radio;

	if (*pending &&
	    rstx_core_radio_diff_near(core, *end_radio, done->end_radio,
				      (int64_t)(done->end_sys -
						*end_sys)) <= 0) {
		return;
	}
	*end_sys = done->end_sys;
	*end_radio = done->end_radio;
	*pending = true;
}

/**
 * @brief Close a slot's lifecycle without retiring its entry.
 *
 * Close a slot's lifecycle without retiring its entry: the handle it
 * carries is no longer an active command's and the CorePacket is no
 * longer in use, but the entry goes on counting against the capacity
 * until the TU interval the slot was allocated has ended, a cancelled
 * slot's included, whose remainder is a skip. The handle stays on the
 * entry and nothing reads it there: it is no longer an active command's,
 * so a new command may be given it while the entry still counts
 * (handle_in_use).
 *
 * @param core The Core instance.
 * @param idx Logical index of the entry (0 = head).
 */
static void up_conclude(struct rstx_core *core, uint8_t idx)
{
	struct rstx_core_entry *entry = rstx_core_up_at(core, idx);

	entry->concluded = true;
	entry->submitted = false;
	entry->packet = NULL;
}

static void grid_now_take(struct rstx_core *core);
static bool grid_instant_future(struct rstx_core *core,
				rstx_system_instant_t end_sys,
				rstx_ral_instant_t end_radio);

/**
 * @brief Whether the TU interval an entry was allocated has ended.
 *
 * Has the TU interval the entry was allocated ended? Its end is a grid
 * instant, asked about at an intake as every grid instant is
 * (`grid_instant_future`): against the radio time the RAL serves, in
 * the wraparound period the system-time distance names, so an end left
 * periods behind is behind while that period is the right one
 * (grid_instant_future states the horizon), and while the RAL is in SLEEP
 * in system time, where an end within a system tick is taken as not
 * ended and the RAL is not woken for it.
 *
 * @param core The Core instance.
 * @param entry The upcoming entry.
 * @return True where its end is established to have passed.
 */
static bool up_ended(struct rstx_core *core,
		     const struct rstx_core_entry *entry)
{
	grid_now_take(core);
	return !grid_instant_future(core, entry->end_sys, entry->end_radio);
}

/**
 * @brief Retire the upcoming entries that have run to completion.
 *
 * Retire the entries that have run to completion, at a scheduling
 * command's intake. A concluded slot - a skip, or an action slot whose
 * lifecycle has closed, a cancelled one included - leaves once the TU
 * interval it was allocated has ended. A timeframe start leaves once a later timeframe
 * has been scheduled, its own interval has ended and no action of its
 * timeframe is still open - which is what the skip-only timeframes a
 * discovery scan runs need, since nothing else ever concludes in them.
 * Core sets no timer for it, so the instant is reached by holding the
 * entry until an intake finds it passed rather than by waking at a TU
 * boundary, and an entry whose end that intake cannot establish to have
 * passed stands, so the request is judged against the entries that
 * stand (`up_ended`).
 *
 * @param core The Core instance.
 */
static void up_retire(struct rstx_core *core)
{
	uint8_t i = 0;

	while (i < core->up_count) {
		const struct rstx_core_entry *entry = rstx_core_up_at(core, i);

		if (entry->kind != RSTX_CORE_ENTRY_TIMEFRAME &&
		    entry->concluded && up_ended(core, entry)) {
			up_remove_at(core, i);
		} else {
			i++;
		}
	}
	i = 0;
	while (i < core->up_count) {
		const struct rstx_core_entry *marker = rstx_core_up_at(core, i);
		bool open = false;

		if (marker->kind != RSTX_CORE_ENTRY_TIMEFRAME ||
		    !marker->superseded ||
		    !up_ended(core, marker)) {
			i++;
			continue;
		}
		for (uint8_t k = (uint8_t)(i + 1u); k < core->up_count; k++) {
			const struct rstx_core_entry *slot =
				rstx_core_up_at(core, k);

			if (slot->kind == RSTX_CORE_ENTRY_TIMEFRAME) {
				break;
			}
			if (!slot->concluded) {
				open = true;
				break;
			}
		}
		if (open) {
			i++;
		} else {
			up_remove_at(core, i);
		}
	}
}

void rstx_core_retarget_queued(struct rstx_core *core, uint64_t delta_radio,
			       int64_t delta_sys, bool grid_move)
{
	if (core->sleep_pending) {
		core->sleep_s_sys += (rstx_system_instant_t)delta_sys;
		core->sleep_s_radio = rstx_core_mask_radio(core,
				core->sleep_s_radio + delta_radio);
		core->sleep_e_sys += (rstx_system_instant_t)delta_sys;
		core->sleep_e_radio = rstx_core_mask_radio(core,
				core->sleep_e_radio + delta_radio);
	}
	for (uint8_t i = 0; i < core->up_count; i++) {
		struct rstx_core_entry *entry = rstx_core_up_at(core, i);

		/* Where a timeframe starts on this grid moves with the
		 * grid whether or not a slot's own operation can. */
		entry->tf_tref_radio = rstx_core_mask_radio(core,
				entry->tf_tref_radio + delta_radio);
		/* The slot whose operation is submitted stays wholly on the
		 * grid it was armed on, its target and the end of the
		 * interval it was allocated alike, since the RAL runs it
		 * there - and so does that end once the action has
		 * concluded, through every later move of the grid until the
		 * entry retires, whether the action concluded before the
		 * first move or after: the slot ran where it was armed
		 * (`off_grid`, marked at the submission). A correction of
		 * the radio counter alone moves a concluded slot's end as it
		 * moves every radio instant. */
		if (entry->submitted) {
			continue;
		}
		if (grid_move && entry->off_grid) {
			continue;
		}
		/* Every other entry's interval is a grid interval and moves
		 * with the grid: markers, queued slots and concluded ones
		 * whose interval had not ended at the move alike
		 * (rstx_core_grid_settle). */
		entry->end_radio = rstx_core_mask_radio(core,
				entry->end_radio + delta_radio);
		entry->end_sys += (rstx_system_instant_t)delta_sys;
		if (entry->kind == RSTX_CORE_ENTRY_TIMEFRAME) {
			entry->tf_tref_sys += (rstx_system_instant_t)delta_sys;
		}
		if (entry->has_sleep) {
			entry->sleep_s_sys += (rstx_system_instant_t)delta_sys;
			entry->sleep_s_radio = rstx_core_mask_radio(core,
					entry->sleep_s_radio + delta_radio);
			entry->sleep_e_sys += (rstx_system_instant_t)delta_sys;
			entry->sleep_e_radio = rstx_core_mask_radio(core,
					entry->sleep_e_radio + delta_radio);
		}
		if (entry->kind != RSTX_CORE_ENTRY_TIMEFRAME &&
		    !entry->concluded) {
			entry->target_radio = rstx_core_mask_radio(core,
					entry->target_radio + delta_radio);
		}
	}
}

struct rstx_core_expired *rstx_core_expired_find(struct rstx_core *core,
						 rstx_core_handle_t handle)
{
	for (uint8_t i = 0; i < RSTX_CORE_EXPIRED_CAP; i++) {
		if (core->expired[i].valid && core->expired[i].handle == handle) {
			return &core->expired[i];
		}
	}
	return NULL;
}

/**
 * @brief The system-time expression of an instant on the timeframe grid.
 *
 * The instant a slot beginning at `start_tuc` of the open timeframe
 * begins, in system time: TREF's own expression, which the pair Core
 * held when TREF was established or last advanced gave, plus the slot's
 * offset floored.
 *
 * It is not exact, and what reads it does not need it to be. Where the
 * binding declares an integer ratio TREF is the tick that contains it,
 * so the value is never later than the slot's start and at most two
 * floors earlier; on the frequency quotient TREF is the nearest tick,
 * so the value lies between half a tick after the slot's start and a
 * tick and a half before it, at the nominal ratio, and the two clocks'
 * relative drift over the distance from the pairing TREF was placed
 * with moves it further. The comparisons that read it take from it only
 * the radio counter's period, and answer against the radio time the RAL
 * serves, where the grid instant is exact (`grid_instant_future`),
 * unless the RAL is in SLEEP, and the wake instant that reads it is
 * reached only through a pairing
 * taken again on the wake, which keeps TREF's radio time where the grid
 * placed it, and is taken a tick earlier on the frequency quotient
 * (sleep_wake_instant).
 *
 * The quotient path splits `ticks` at the radio frequency before it
 * scales them, so no intermediate leaves 64 bits unless the instant
 * itself would - the remainder's product is a remainder times a
 * frequency, both below 2^32, and the quotient's product is a part of
 * the instant - whatever interval a 64-bit counter carries.
 *
 * @param core The Core instance.
 * @param ticks Radio ticks from TREF.
 * @param rem Where non-NULL, receives the part of a system tick the
 *        floor drops, in the units `tref_sys_frac` holds.
 * @return The instant in system time.
 */
static rstx_system_instant_t grid_sys_rem(const struct rstx_core *core,
					  uint64_t ticks, uint64_t *rem)
{
	/* From TREF's system time with the part of a tick the advances
	 * that placed it at the nominal ratio left (`tref_sys_frac`). */
	return rstx_core_nominal_sys(core, core->tref_sys,
				     core->tref_sys_frac, ticks, rem);
}

/**
 * @brief The system-time expression of an instant on the timeframe grid.
 *
 * As grid_sys_rem() gives it, the part of a tick left over dropped.
 *
 * @param core The Core instance.
 * @param ticks Radio ticks from TREF.
 * @return The instant in system time.
 */
static rstx_system_instant_t grid_sys(const struct rstx_core *core,
				      uint64_t ticks)
{
	return grid_sys_rem(core, ticks, NULL);
}

/**
 * @brief A slot's start in system time.
 *
 * @param core The Core instance.
 * @param start_tuc The slot's starting TUC.
 * @return The start as grid_sys() gives it.
 */
static rstx_system_instant_t slot_start_sys(const struct rstx_core *core,
					    uint32_t start_tuc)
{
	return grid_sys(core, (uint64_t)start_tuc * core->tu_size);
}

/**
 * @brief A slot's start in radio time.
 *
 * The same instant in the clock it is exact in, which is what a sleep
 * window's end is taken in beside the floor above: the wake instant is
 * measured against it in radio time.
 *
 * @param core The Core instance.
 * @param start_tuc The slot's starting TUC.
 * @return The start, masked to the counter width.
 */
static rstx_ral_instant_t slot_start_radio(const struct rstx_core *core,
					   uint32_t start_tuc)
{
	return rstx_core_mask_radio(core, (uint64_t)core->tref_radio +
				    (uint64_t)start_tuc * core->tu_size);
}

/**
 * @brief An unsubmitted action's expected PTA in system time.
 *
 * The end of the slot's interval in system time, which moves with the
 * grid while the action is not submitted, less the distance from the
 * PTA to that end, `coreTxOffset` counted: the system instant the
 * action's radio target denotes at the nominal ratio, which places it
 * within the conversion's two ticks and the two clocks' relative drift
 * over the distance from the pairing its timeframe was placed with, in
 * whichever period of the radio counter that target lies. It names that
 * period and arms a hold's first release (`range_hold`), and nothing it
 * decides is decided without the RAL's radio time read beside it. Taken
 * modulo 2^64 as a radio difference is, and read as a signed distance.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @return The PTA in system time.
 */
static rstx_system_instant_t entry_target_sys(const struct rstx_core *core,
					      const struct rstx_core_entry *entry)
{
	uint64_t to_end = ((uint64_t)entry->duration_tu -
			   (uint32_t)(entry->pta_tuc - entry->start_tuc)) *
			  core->tu_size;

	return entry->end_sys - (rstx_system_instant_t)
		rstx_core_rad_to_sys(core, (int64_t)to_end);
}

/**
 * @brief Read the instant a grid instant is compared with.
 *
 * TREF is paired first - a pairing after a sleep the client took moves
 * every radio instant Core derived from TREF (rstx_core_tref_pair) - and
 * the RAL's radio time is read; system time is read in every case. A
 * RAL in SLEEP is not woken for it: it refuses the read there
 * (ral-time-service.md), and a pairing or a reading the RAL refuses
 * leaves the instant unmeasured.
 * Read once per intake, at its first question, and shared by the rest
 * (`grid_now_taken`); taken before the caller reads any grid instant,
 * since the pairing moves them.
 *
 * @param core The Core instance.
 */
static void grid_now_take(struct rstx_core *core)
{
	bool measured;
	rstx_ral_instant_t radio = 0u;

	if (core->grid_now_taken) {
		return;
	}
	measured = rstx_core_tref_pair(core) == 0 &&
		   rstx_core_radio_now(core, &radio) == 0;
	core->grid_now_measured = measured;
	core->grid_now_radio = radio;
	core->grid_now_sys = rstx_core_system_now(core);
	core->grid_now_taken = true;
}

/**
 * @brief Whether a grid instant is still ahead.
 *
 * Is a grid instant still ahead - the end of the timeframe scheduled
 * last, which says whether a timeframe is active, the end of an
 * upcoming entry, which says whether it has run to completion, the end
 * of the latest skip, which says whether a skip is still a future slot,
 * or the start of a timeframe scheduled behind the running one, which
 * says whether TREF refers to it yet?
 *
 * Where the RAL is awake the question is answered against the radio
 * time it serves, where `end_radio` is exact: it is the grid instant
 * itself rather than a conversion of one, and the radio clock is the
 * one the grid runs on, whatever its rate against the system clock. The
 * difference is taken in the counter's wraparound period that the
 * system-time distance from now to the instant names
 * (`rstx_core_radio_diff_near`), so an instant left behind by a client
 * that waited any number of periods before asking reads as behind: a
 * difference over the counter's width alone is defined only within half
 * its period. Taken that way, an instant whose system-time distance lies
 * beyond half a period has that distance's sign, and the radio decides
 * every instant nearer. The period named is the right one while the
 * system-time expression of the instant, converted at the nominal
 * ratio, lies within half a period of the instant, which on the 32-bit
 * counter the nRF52 port declares holds for 12.9 days from the last
 * correspondence TREF was placed through; a counter of the
 * full 64 bits has no other period.
 *
 * While the RAL is in SLEEP the RAL refuses the radio time read, and the
 * grid's radio instants are placed again from system time when TREF is
 * next paired, so the question is answered in system time
 * at the nominal ratio, the difference taken across `SystemInstant`'s
 * wraparound as a signed 64-bit quantity, which is right while the two
 * lie within half the binding's range of each other. A SystemInstant
 * denotes the start of its tick and the instant's expression is itself a
 * floor that can sit a tick low, so a difference of a tick or less
 * settles nothing, and inside it the instant is taken as still ahead
 * without waking the RAL for it. The same holds where the pairing or the
 * reading fails.
 *
 * @param core The Core instance, whose intake's instant grid_now_take()
 *        has read.
 * @param end_sys The instant in system time.
 * @param end_radio The same instant in radio time.
 * @return True where the instant is ahead of now, or cannot be established to
 *         have passed.
 */
static bool grid_instant_future(struct rstx_core *core,
				rstx_system_instant_t end_sys,
				rstx_ral_instant_t end_radio)
{
	int64_t dsys = (int64_t)(end_sys - core->grid_now_sys);

	if (core->grid_now_measured) {
		return rstx_core_radio_diff_near(core, core->grid_now_radio,
						 end_radio, dsys) > 0;
	}
	return dsys >= -1;
}

/*
 * TREF as the Overview defines it: the start of the current timeframe. A
 * timeframe scheduled while another runs is placed on the grid from the
 * start Core computed for it at the acceptance, and TREF refers to that
 * start once the timeframe begins and not before, so the current
 * timeframe is the latest one whose start has been reached: each start
 * marker keeps its timeframe's TREF and the markers stand in the order
 * the timeframes were scheduled. A start is judged as every grid instant
 * is, against the radio time the RAL serves, and where the RAL is in
 * SLEEP in system time, taken as not yet reached within a tick of it
 * (`grid_instant_future`). Where no timeframe has begun
 * the earliest scheduled one is the current one, its start being the
 * TREF a Set or a synchronization established; where none is scheduled,
 * that TREF is the one Core holds. A timeframe TREF no longer referred to
 * when a Set or a synchronization succeeded is never the current one
 * again, however that TREF places the starts after it
 * (`rstx_core_grid_settle` marks it off the grid). Answers the start
 * marker of the current timeframe, or NULL where there is none, and the
 * TREF in both clocks.
 */
struct rstx_core_entry *rstx_core_tref_current(struct rstx_core *core,
					       rstx_ral_instant_t *radio,
					       rstx_system_instant_t *sys)
{
	struct rstx_core_entry *current = NULL;

	for (uint8_t i = 0; i < core->up_count; i++) {
		struct rstx_core_entry *marker = rstx_core_up_at(core, i);

		if (marker->kind != RSTX_CORE_ENTRY_TIMEFRAME ||
		    marker->off_grid) {
			continue;
		}
		if (current != NULL) {
			grid_now_take(core);
			if (grid_instant_future(core, marker->tf_tref_sys,
						marker->tf_tref_radio)) {
				break;
			}
		}
		current = marker;
	}
	if (current == NULL) {
		*radio = core->tref_radio;
		*sys = core->tref_sys;
	} else {
		*radio = current->tf_tref_radio;
		*sys = current->tf_tref_sys;
	}
	return current;
}

/*
 * Does the schedule hold a future slot - the bound the Configuration
 * Service states its write window by, "while no future slots are
 * scheduled"?
 *
 * The two kinds of slot stop being future at different instants,
 * because Core keeps different things about them.
 *
 * An ACTION slot is future until the lifecycle of the command that
 * scheduled it closes, and the schedule is the record: `up_first_action`
 * finds the first entry that is not concluded, so the question needs no
 * clock at all. That covers the instant a start comparison cannot - a
 * slot accepted and not yet submitted, where a write still reaches the
 * channel `hop_channel` selects and the window `submit_entry` arms. It
 * is not the instant `coreUpcomingScheduleCapacity` counts to, which
 * holds a concluded action's entry until its interval has ended:
 * nothing Core does for a concluded action reads an attribute any more,
 * and the action's own end event, which is all a timer-free client is
 * woken by, is where the client writes from.
 *
 * A SKIP has no lifecycle to close, and the remainder of a cancelled
 * action slot is a skip; so a skip is future until the end of the TU
 * interval it took, and that is a grid instant compared with now as
 * every grid instant is (`grid_instant_future`). Its entry is no
 * record of that: it leaves only at an intake that finds its interval
 * ended, and the freeze is asked at any instant, so the end is kept
 * apart from the entries. Only the latest skip's end is kept, since
 * slots are allocated in order and no earlier skip ends later; the
 * remainder of a slot the RAL took is kept beside it, since a new
 * TREF moves the one and not the other.
 */
bool rstx_core_schedule_has_future_slot(struct rstx_core *core)
{
	if (up_first_action(core) >= 0) {
		return true;
	}
	if (!core->skip_pending && !core->remainder_pending) {
		return false;
	}
	grid_now_take(core);
	return (core->skip_pending &&
		grid_instant_future(core, core->last_skip_end_sys,
				    core->last_skip_end_radio)) ||
	       (core->remainder_pending &&
		grid_instant_future(core, core->remainder_end_sys,
				    core->remainder_end_radio));
}

/**
 * @brief Whether the TU interval of the most recently scheduled
 *        timeframe has not yet ended.
 *
 * The interval ends at TREF plus the span the timeframe was scheduled
 * with, compared as every grid instant is.
 *
 * @param core The Core instance.
 * @return True until that end has passed.
 */
static bool tf_interval_future(struct rstx_core *core)
{
	grid_now_take(core);
	return grid_instant_future(core, grid_sys(core, core->tf_span_ticks),
				   rstx_core_mask_radio(core,
					core->tref_radio + core->tf_span_ticks));
}

/*
 * The most recently scheduled timeframe is active until it is fully
 * allocated with slots and its TU interval has ended. The allocation
 * comes first because TREF is not updated for the upcoming timeframe
 * unless the current one is fully allocated: a timeframe left partly
 * allocated is still the one slots are added to once its interval has
 * ended, so a skip over its rest is accepted and completes at its
 * intake, and no timeframe is scheduled behind it until it is. The end
 * is TREF plus the span the timeframe was scheduled with, compared the
 * way a skip's end is, because it is the same kind of instant: a grid
 * instant a command asks about at an instant of its own. A timeframe
 * that was no longer active when a `CORE_Tref_Set_Command` or a
 * `CORE_Tref_Sync_Command` succeeded stays ended, although the TREF
 * that command established moves its interval (rstx_core_grid_settle).
 */
bool rstx_core_timeframe_active(struct rstx_core *core)
{
	if (!core->tf_open || core->tf_ended) {
		return false;
	}
	if (core->tf_alloc_tuc < core->tf_duration_tu) {
		return true;
	}
	return tf_interval_future(core);
}

/*
 * A new TREF moves the grid, and a slot that has run to completion is
 * not on it any more: it ran where it ran. So before the move, the
 * timeframe that is no longer active is marked ended, which it stays
 * until the next timeframe is accepted, however the move places its
 * interval; every timeframe before the current one keeps the end it ran
 * to, so its start marker retires as it would have, and is never the
 * current one again, although the move can place the starts behind it
 * ahead of now (`rstx_core_tref_current`); the end of the latest skip, once it has passed, stops
 * holding the configuration freeze rather than moving ahead of now with
 * the grid; the sleep window pending for the action scheduled next, and each
 * window a queued entry carries for it, once its last permitted skip has
 * ended, is given up rather than moved
 * to an interval no skip holds, which is the window a passed W gives up
 * at dispatch; and an entry whose slot has run to completion keeps the end
 * it ran to through the move (`off_grid`), so the next intake retires
 * it, rather than taking an interval ahead of now that no slot of its
 * will run in. What has not yet run moves.
 *
 * Whether an instant has passed is asked at the pair the command read,
 * so settling reads no time of its own and leaves the command's instant
 * as it found it: a command that has already taken its instant, as a
 * Set asking which timeframe is current does, asks at that one, and a
 * pair that was not read now is no radio reading, so
 * the question is answered in system time (`grid_instant_future`).
 */
void rstx_core_grid_settle(struct rstx_core *core,
			   rstx_system_instant_t sys_now,
			   rstx_ral_instant_t radio_now, bool measured)
{
	const bool seeded = !core->grid_now_taken;
	const struct rstx_core_entry *current;
	rstx_ral_instant_t radio;
	rstx_system_instant_t sys;
	bool before;

	if (!core->tref_valid) {
		return;
	}
	if (seeded) {
		core->grid_now_measured = measured;
		core->grid_now_radio = radio_now;
		core->grid_now_sys = sys_now;
		core->grid_now_taken = true;
	}
	if (core->tf_open && !rstx_core_timeframe_active(core)) {
		core->tf_ended = true;
	}
	if (core->skip_pending &&
	    !grid_instant_future(core, core->last_skip_end_sys,
				 core->last_skip_end_radio)) {
		core->skip_pending = false;
	}
	if (core->sleep_pending &&
	    !grid_instant_future(core, core->sleep_e_sys,
				 core->sleep_e_radio)) {
		core->sleep_pending = false;
	}
	current = rstx_core_tref_current(core, &radio, &sys);
	before = current != NULL;
	for (uint8_t i = 0; i < core->up_count; i++) {
		struct rstx_core_entry *entry = rstx_core_up_at(core, i);

		if (entry == current) {
			before = false;
		}
		if (entry->kind == RSTX_CORE_ENTRY_TIMEFRAME) {
			if (before) {
				entry->off_grid = true;
			}
		} else if (entry->concluded && up_ended(core, entry)) {
			entry->off_grid = true;
		}
		if (entry->has_sleep && !entry->submitted &&
		    !grid_instant_future(core, entry->sleep_e_sys,
					 entry->sleep_e_radio)) {
			entry->has_sleep = false;
		}
	}
	if (seeded) {
		rstx_core_grid_now_drop(core);
	}
}

/**
 * The header time fields a reception carried. They travel together
 * because Tref_Sync consumes them together: the TUC places the frame
 * inside its timeframe and the TFC says which timeframe that was.
 */
struct rx_time_fields {
	bool has_tuc;      /**< Whether the header carried a TUC. */
	bool has_tfc;      /**< Whether the header carried a TFC. */
	bool has_aux_sec;  /**< Whether the header carried `Aux Sec`. */
	uint32_t tuc;      /**< The TUC the header carried. */
	uint64_t tfc;      /**< The TFC the header carried. */
	/** `Aux Sec`, which the reception's end event
	 * carries. */
	uint8_t aux_sec[RSTX_CORE_HDR_AUX_SEC_LEN];
	/** The source the header announced, which travels with the time
	 * fields because a relay consumes them together: the counter
	 * says which timeframe the frame belongs to and the address says
	 * whose frame it is, and a relay airs both.
	 * `RSTX_CORE_ADDR_MODE_NONE` where the header announced no
	 * source. */
	enum rstx_core_addr_mode src_addr_mode;
	uint64_t src_addr; /**< The source address the header announced. */
};

/**
 * @brief Retain a closed reception as an expired entry.
 *
 * Retain a closed RX action, evicting the oldest entry, with whether it
 * ended SUCCESS and the time fields its end event carries, which a
 * reception that did not end SUCCESS carries none of: the synchronization
 * refuses such a reception for its end, and a SUCCESS one whose header
 * carries no TUC for that. A reception is of the most
 * recently scheduled timeframe where no timeframe was accepted after its
 * own while it was pending.
 *
 * @param core The Core instance.
 * @param done The reception's upcoming entry.
 * @param t_rx The radio instant the frame was received at.
 * @param time The header time fields the reception carried.
 * @param succeeded Whether the reception ended SUCCESS.
 */
static void retain_rx(struct rstx_core *core,
		      const struct rstx_core_entry *done,
		      rstx_ral_instant_t t_rx,
		      const struct rx_time_fields *time, bool succeeded)
{
	struct rstx_core_expired *ex = &core->expired[core->ex_next];
	/* The reception's PTA, which the RAL places inside the window
	 * Core asked for, at its distance into that window, and the
	 * window's start at its distance before the end of the slot's
	 * interval, whose system instant the entry holds: the system
	 * instant the timestamp denotes at the nominal ratio, within a
	 * tick or two and the two clocks' relative drift over the distance
	 * from the pairing the slot was placed with, in the period of the
	 * radio counter it was taken in wherever the window is shorter
	 * than the period, which a synchronization from the reception
	 * takes it for.
	 * The distance into the window is masked to the counter's
	 * width, and its difference from the end is read as a signed
	 * distance. */
	uint64_t into = rstx_core_mask_radio(core, t_rx -
			rstx_core_mask_radio(core, done->target_radio -
					     done->rx_early));
	uint64_t to_end = ((uint64_t)done->duration_tu -
			   (uint32_t)(done->pta_tuc - done->start_tuc)) *
			  core->tu_size;

	core->ex_next = (uint8_t)((core->ex_next + 1u) % RSTX_CORE_EXPIRED_CAP);
	ex->valid = true;
	ex->handle = done->handle;
	ex->t_rx = t_rx;
	ex->t_rx_sys = done->end_sys + (rstx_system_instant_t)
		rstx_core_rad_to_sys(core,
				     (int64_t)(into - done->rx_early - to_end));
	ex->has_tuc = time->has_tuc;
	ex->tuc = time->tuc;
	ex->has_tfc = time->has_tfc;
	ex->tfc = time->tfc;
	ex->succeeded = succeeded;
	/* The action's own timeframe, not whichever one is standing now:
	 * the next timeframe may already have been accepted while this
	 * reception was pending. */
	ex->latest = done->tf_gen == core->tf_gen;
}

/* ------------------------------------------------------------------ */
/* Core header build/parse */
/* ------------------------------------------------------------------ */

/**
 * @brief Octets an address of the given mode occupies on air.
 *
 * Octets an address of the given mode occupies on air.
 *
 * @param mode The addressing mode.
 * @return 2 for a short address, 8 for an extended one, 0 otherwise.
 */
static uint16_t addr_mode_len(enum rstx_core_addr_mode mode)
{
	switch (mode) {
	case RSTX_CORE_ADDR_MODE_SHORT:
		return RSTX_CORE_HDR_SHORT_ADDR_LEN;
	case RSTX_CORE_ADDR_MODE_EXTENDED:
		return RSTX_CORE_HDR_EXT_ADDR_LEN;
	default:
		return 0;
	}
}

/**
 * @brief Store a value little-endian into an RSDU.
 *
 * Little-endian store of `len` octets of `value`, returning the next
 * offset, so a caller writes fields in the order the diagram has
 * them without repeating the shift arithmetic per field.
 *
 * @param rsdu The RSDU written.
 * @param off Offset of the first octet.
 * @param value The value stored.
 * @param len Octets stored.
 * @return The offset after the stored octets.
 */
static uint16_t put_le(uint8_t *rsdu, uint16_t off, uint64_t value,
		       uint16_t len)
{
	uint16_t i;

	for (i = 0; i < len; i++) {
		rsdu[off + i] = (uint8_t)((value >> (8u * i)) & 0xffu); /* bare: shift 8u, mask 0xffu */
	}
	return (uint16_t)(off + len);
}

/**
 * Where each optional field of a Core header lies, and the header's size
 * `H`, read off its Frame Control field alone: the fields in the order
 * the Frame format section draws them, each present as its bit or its
 * addressing mode says (core-overview.md, Frame Control (FC) field). One
 * walk serves the header a
 * reception received and the one its `frame_control` describes, so the
 * two cannot disagree about where a field lies or where the payload
 * begins. An offset of 0 is a field the header does not carry: the Frame
 * Control field is always present and always first.
 */
struct hdr_layout {
	enum rstx_core_addr_mode dst; /**< Destination addressing mode. */
	enum rstx_core_addr_mode src; /**< Source addressing mode. */
	uint16_t dst_pan_off; /**< Offset of `Dst PAN`. */
	uint16_t src_off;     /**< Offset of the source address. */
	uint16_t tfc_off;     /**< Offset of the TFC. */
	uint16_t tuc_off;     /**< Offset of the TUC. */
	uint16_t aux_off;     /**< Offset of `Aux Sec`. */
	uint16_t size;        /**< The header's size `H`. */
};

/**
 * @brief Lay out a Core header from its Frame Control field.
 *
 * @param fc The Frame Control field.
 * @param lay Set to the header's layout.
 */
static void hdr_walk(uint16_t fc, struct hdr_layout *lay)
{
	enum rstx_core_addr_mode dst = (enum rstx_core_addr_mode)
		((fc >> RSTX_CORE_HDR_FC_DST_MODE_SHIFT) &
		 RSTX_CORE_HDR_FC_MODE_MASK);
	enum rstx_core_addr_mode src = (enum rstx_core_addr_mode)
		((fc >> RSTX_CORE_HDR_FC_SRC_MODE_SHIFT) &
		 RSTX_CORE_HDR_FC_MODE_MASK);
	uint16_t hdr = RSTX_CORE_HDR_SIZE_MIN;
	uint16_t dst_pan_off = 0;
	uint16_t src_off = 0;
	uint16_t tfc_off = 0;
	uint16_t tuc_off = 0;
	uint16_t aux_off = 0;

	if (dst != RSTX_CORE_ADDR_MODE_NONE) {
		dst_pan_off = hdr;
		hdr = (uint16_t)(hdr + RSTX_CORE_HDR_PAN_ID_LEN + addr_mode_len(dst));
	}
	if ((fc & RSTX_CORE_HDR_FC_BIT_PANID_COMPRESSION) != 0u) {
		hdr = (uint16_t)(hdr + RSTX_CORE_HDR_PAN_ID_LEN);
	}
	if (src != RSTX_CORE_ADDR_MODE_NONE) {
		src_off = hdr;
		hdr = (uint16_t)(hdr + addr_mode_len(src));
	}
	if ((fc & RSTX_CORE_HDR_FC_BIT_TFC) != 0u) {
		tfc_off = hdr;
		hdr = (uint16_t)(hdr + RSTX_CORE_HDR_TFC_LEN);
	}
	if ((fc & RSTX_CORE_HDR_FC_BIT_TUC) != 0u) {
		tuc_off = hdr;
		hdr = (uint16_t)(hdr + RSTX_CORE_HDR_TUC_LEN);
	}
	/* `Aux Sec` is present iff `Aux Sec Present` says so. */
	if ((fc & RSTX_CORE_HDR_FC_BIT_AUX_SEC) != 0u) {
		aux_off = hdr;
		hdr = (uint16_t)(hdr + RSTX_CORE_HDR_AUX_SEC_LEN);
	}
	*lay = (struct hdr_layout){
		.dst = dst,
		.src = src,
		.dst_pan_off = dst_pan_off,
		.src_off = src_off,
		.tfc_off = tfc_off,
		.tuc_off = tuc_off,
		.aux_off = aux_off,
		.size = hdr,
	};
}

/**
 * @brief Whether a transmission's header carries `Src PAN`.
 *
 * Whether a transmission's header carries `Src PAN`, which is what the
 * PAN ID Compression bit says: set, and the field present, iff neither
 * addressing mode is NONE and the destination PAN is this node's own
 * (core-overview.md, "PAN ID Compression field").
 *
 * @param core The Core instance.
 * @param params The transmission's parameters.
 * @return True where the PAN ID Compression bit is set.
 */
static bool tx_src_pan(const struct rstx_core *core,
		       const struct rstx_core_tx_params *params)
{
	return params->dst_addr_mode != RSTX_CORE_ADDR_MODE_NONE &&
	       params->src_addr_mode != RSTX_CORE_ADDR_MODE_NONE &&
	       params->dst_pan_id == core->pan_id;
}

/**
 * @brief Whether a transmission's frame carries `Aux Sec`.
 *
 * Whether a transmission's frame carries `Aux Sec`: a protected frame
 * where `aux_sec_present` asks for it, and no other.
 *
 * @param core The Core instance.
 * @param params The transmission's parameters.
 * @return True for a protected frame that asks for the field.
 */
static bool tx_aux_sec(const struct rstx_core *core,
		       const struct rstx_core_tx_params *params)
{
	return core->security_enabled && params->aux_sec_present;
}

/**
 * @brief Size of the Core header a transmission takes.
 *
 * Size of the Core header a transmission with these parameters takes,
 * computed the same way the writer lays it out so the two cannot
 * disagree about where the payload begins. Protection takes no shape of
 * its own: a protected frame is whatever these parameters lay out, and
 * the partition's authenticated region is this size whatever it is.
 *
 * @param core The Core instance.
 * @param params The transmission's parameters.
 * @return The header size `H` in octets.
 */
static uint16_t tx_header_size(const struct rstx_core *core,
			       const struct rstx_core_tx_params *params)
{
	enum rstx_core_addr_mode dst = params->dst_addr_mode;
	enum rstx_core_addr_mode src = params->src_addr_mode;
	uint16_t len = RSTX_CORE_HDR_SIZE_MIN;

	if (dst != RSTX_CORE_ADDR_MODE_NONE) {
		len = (uint16_t)(len + RSTX_CORE_HDR_PAN_ID_LEN + addr_mode_len(dst));
	}
	if (tx_src_pan(core, params)) {
		len = (uint16_t)(len + RSTX_CORE_HDR_PAN_ID_LEN);
	}
	len = (uint16_t)(len + addr_mode_len(src));
	/* Each time field where the command asks for it, and a protected
	 * frame's `Aux Sec` where it asks for that. */
	if (params->tfc_present) {
		len = (uint16_t)(len + RSTX_CORE_HDR_TFC_LEN);
	}
	if (params->tuc_present) {
		len = (uint16_t)(len + RSTX_CORE_HDR_TUC_LEN);
	}
	if (tx_aux_sec(core, params)) {
		len = (uint16_t)(len + RSTX_CORE_HDR_AUX_SEC_LEN);
	}
	return len;
}

/**
 * @brief The IV seed a protected transmission is sealed under.
 *
 * The IV seed a protected transmission is sealed under and carries in
 * `Aux Sec` where it asks for the field: the supplied `aux_sec` where it
 * is given, and otherwise the one Core holds, which every such
 * transmission it accepted holds, having drawn one at the acceptance
 * where it needed one.
 *
 * @param core The Core instance.
 * @param params The transmission's parameters.
 * @return The supplied `aux_sec`, or the seed Core holds.
 */
static const uint8_t *tx_seed(const struct rstx_core *core,
			      const struct rstx_core_tx_params *params)
{
	return params->has_aux_sec ? params->aux_sec : core->seed;
}

/**
 * @brief Write `Aux Sec`: the IV seed used for the frame.
 *
 * What `Aux Sec` carries: the IV seed used for the frame.
 *
 * @param seed The IV seed.
 * @param at Where the field starts in the RSDU.
 */
static void put_aux_sec(const uint8_t *seed, uint8_t *at)
{
	memcpy(at, seed, RSTX_CORE_HDR_AUX_SEC_LEN);
}

/**
 * @brief Write a transmission's Core header and payload into its RSDU.
 *
 * Write the Core header `tx_header_size` measured, and the payload
 * behind it, into the RSDU whose partition the transmit procedure has
 * just declared (step 5).
 *
 * @param core The Core instance.
 * @param entry The transmission's upcoming entry.
 * @param params The transmission's parameters.
 */
static void tx_build_header(struct rstx_core *core,
			    struct rstx_core_entry *entry,
			    const struct rstx_core_tx_params *params)
{
	struct rstx_ral_packet_buffer *pb = entry->packet->pb;
	uint8_t *rsdu = pb->rsdu;
	uint16_t data_len = entry->packet->data_len;
	uint16_t hdr = tx_header_size(core, params);
	enum rstx_core_addr_mode dst = params->dst_addr_mode;
	enum rstx_core_addr_mode src = params->src_addr_mode;
	bool src_pan = tx_src_pan(core, params);
	bool aux = tx_aux_sec(core, params);
	uint16_t fc = RSTX_CORE_HDR_FC_TYPE_OPENSTX |
		      (uint16_t)((uint16_t)dst <<
				 RSTX_CORE_HDR_FC_DST_MODE_SHIFT) |
		      (uint16_t)((uint16_t)src <<
				 RSTX_CORE_HDR_FC_SRC_MODE_SHIFT);
	uint16_t off;

	if (src_pan) {
		fc |= RSTX_CORE_HDR_FC_BIT_PANID_COMPRESSION;
	}
	/* `TFC Present` and `TUC Present` as the command asks: a field the
	 * command leaves absent is absent for the transmission, and Core
	 * omits it with its bit. */
	if (params->tfc_present) {
		fc |= RSTX_CORE_HDR_FC_BIT_TFC;
	}
	if (params->tuc_present) {
		fc |= RSTX_CORE_HDR_FC_BIT_TUC;
	}
	/* `Security Enabled` says the frame is protected, and Core sets it
	 * exactly while `coreSecurityEnabled` is TRUE; `Aux Sec Present`
	 * announces the field. */
	if (core->security_enabled) {
		fc |= RSTX_CORE_HDR_FC_BIT_SECURITY;
	}
	if (aux) {
		fc |= RSTX_CORE_HDR_FC_BIT_AUX_SEC;
	}
	/* A payload left behind another header - the largest one it was
	 * staged behind, a previous reception's or a transmission's of a
	 * different width - is moved behind this one. */
	if (entry->packet->data != rsdu + hdr) {
		memmove(rsdu + hdr, entry->packet->data, data_len);
		entry->packet->data = rsdu + hdr;
	}
	off = put_le(rsdu, 0, fc, RSTX_CORE_HDR_SIZE_MIN);
	if (dst != RSTX_CORE_ADDR_MODE_NONE) {
		off = put_le(rsdu, off, params->dst_pan_id, RSTX_CORE_HDR_PAN_ID_LEN);
		off = put_le(rsdu, off, params->dst_addr, addr_mode_len(dst));
	}
	if (src_pan) {
		off = put_le(rsdu, off, core->pan_id, RSTX_CORE_HDR_PAN_ID_LEN);
	}
	if (src != RSTX_CORE_ADDR_MODE_NONE) {
		/* `src_addr` where it is given and the mode is SHORT, and
		 * otherwise the attribute the mode names; a request
		 * giving `src_addr` with an EXTENDED mode was rejected at
		 * its intake. */
		off = put_le(rsdu, off,
			     src == RSTX_CORE_ADDR_MODE_SHORT ?
			     (params->has_src_addr ? params->src_addr :
			      core->short_address) :
			     core->extended_address,
			     addr_mode_len(src));
	}
	/* The drafted field order puts the timeframe counter ahead of the
	 * TUC, and the counter is the SLOT's rather than whichever one is
	 * standing now: a timeframe accepted while this slot is still
	 * queued advances the counter, and the frame must carry the
	 * number of the timeframe it was placed in - which is also what
	 * the channel is selected from, so the two agree by construction.
	 * A later change of the TFC rewrites none of a protected frame's
	 * header; an unprotected frame's TFC is numbered again before its
	 * command is issued (tx_renumber). */
	if (params->tfc_present) {
		off = put_le(rsdu, off, entry->tfc, RSTX_CORE_HDR_TFC_LEN);
	}
	if (params->tuc_present) {
		off = put_le(rsdu, off, entry->pta_tuc, RSTX_CORE_HDR_TUC_LEN);
	}
	if (aux) {
		/* The seed the nonce was fixed with at the acceptance,
		 * which leads the nonce's octets: a seed drawn since,
		 * for another command, is not this frame's. */
		put_aux_sec(entry->nonce, rsdu + off);
	}
	/* `rsdu_length` is not written here: the declaration that precedes
	 * this write set it to `H + data_len`, the frame check sequence
	 * being the RAL's to compute behind the RSDU. */
}

/**
 * @brief The region a Core header lies in.
 *
 * The region a Core header lies in: `BUFFER_REGION_AUTHENTICATED` where
 * the partition authenticates it, `BUFFER_REGION_UNSECURED` otherwise
 * (slot_regions_try). Core declares one of the two and leaves the other
 * empty, so both start at the RSDU's first octet and a header offset is
 * an offset into whichever it is; naming it is how Core states what
 * protection those octets require.
 *
 * @param pb The PacketBuffer whose partition is read.
 * @return BUFFER_REGION_AUTHENTICATED where the partition authenticates the
 *         header, otherwise BUFFER_REGION_UNSECURED.
 */
static enum rstx_ral_buffer_region hdr_region(
	const struct rstx_ral_packet_buffer *pb)
{
	return pb->rsdu_region_authenticated_size != 0U ?
	       RSTX_RAL_BUFFER_REGION_AUTHENTICATED :
	       RSTX_RAL_BUFFER_REGION_UNSECURED;
}

/**
 * @brief Octets of a Core partition ahead of `BUFFER_REGION_ENCRYPTED`.
 *
 * The octets of a Core partition ahead of `BUFFER_REGION_ENCRYPTED`.
 *
 * @param pb The PacketBuffer whose partition is read.
 * @return The unsecured and authenticated sizes together.
 */
static uint16_t hdr_clear(const struct rstx_ral_packet_buffer *pb)
{
	return (uint16_t)(pb->rsdu_region_unsecured_size +
			  pb->rsdu_region_authenticated_size);
}

/**
 * @brief Make a received RSDU readable before it is parsed.
 *
 * Make a received RSDU readable before anything parses it: the receive
 * procedure's `RAL_Buffer_Ensure_Available_Command` over `from = 0` to
 * `to = rsdu_length`, the header parsed only once it succeeded.
 *
 * On a tightly coupled buffer the octets belong to the radio until
 * Ensure_Available fetches them (ral-buffer-manager-service.md), and
 * Core is the only layer that can ask, since the upper layer never
 * touches a PacketBuffer. The length is the one the reception delivered,
 * which it left in the buffer's `rsdu_length`, and not the capacity the
 * partition was declared at, the last region of which the reception
 * ended with the frame. The span is requested as one command per region
 * it crosses, the header's region first, each naming its region and
 * addressed inside it, which is how a client states what protection the
 * octets carry, and a reception that concluded SUCCESS left
 * `BUFFER_REGION_ENCRYPTED` deciphered and verified. A request the RAL
 * refuses fails the request over the whole span. A GPPB moves no
 * octets, so on this tree's platforms the request is a validated no-op.
 *
 * @param core The Core instance.
 * @param pb The reception's PacketBuffer.
 * @param rsdu_length The RSDU length the reception delivered.
 * @return 0 where every `RAL_Buffer_Ensure_Available_Command` succeeded,
 *         nonzero otherwise.
 */
static int rx_make_readable(struct rstx_core *core,
			    struct rstx_ral_packet_buffer *pb,
			    uint16_t rsdu_length)
{
	uint16_t clear = hdr_clear(pb);
	/* What the regions hold of this frame: the whole RSDU, which
	 * carries no frame check sequence. */
	const uint16_t extent = rsdu_length;

	if (clear > extent) {
		clear = extent;
	}
	if (rstx_ral_buffer_ensure_available(core->ral, pb, hdr_region(pb),
					     0, clear) != 0) {
		return -1;
	}
	if (extent <= clear) {
		return 0;
	}
	return rstx_ral_buffer_ensure_available(
		core->ral, pb, RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0,
		(uint16_t)(extent - clear));
}

/**
 * @brief Whether a Frame Control field describes a malformed header.
 *
 * The receive procedure's malformed header, read off the Frame Control
 * field alone: a frame type other than the OpenSTX one, another
 * version, a reserved bit set, an addressing mode of value 1, and `PAN
 * ID Compression` beside a NONE mode. One function judges the field a
 * reception received and the `frame_control` a protected reception is
 * given, so a header Core refuses on air is one it declares no
 * partition for.
 *
 * @param fc The Frame Control field.
 * @return 0 where the field describes a header of the format, a negative
 *         code naming the check that refused it otherwise.
 */
static int fc_format(uint16_t fc)
{
	uint16_t dst_bits;
	uint16_t src_bits;
	enum rstx_core_addr_mode dst;
	enum rstx_core_addr_mode src;

	/*
	 * A frame this Core does not implement is refused rather than
	 * read: a frame type that is not the OpenSTX one, a version from
	 * a later revision of the format, and a reserved bit that
	 * something else has given a meaning. Like every refusal of the
	 * walk it concludes the reception ERROR_RX_FAILED; the codes
	 * returned name which check refused and nothing more. Telling
	 * two networks running this format apart is addressing rather
	 * than format, and is the destination PAN comparison below the
	 * length bound.
	 */
	if ((fc & RSTX_CORE_HDR_FC_TYPE_MASK) !=
	    RSTX_CORE_HDR_FC_TYPE_OPENSTX ||
	    (fc & (RSTX_CORE_HDR_FC_VERSION_MASK |
		   RSTX_CORE_HDR_FC_RESERVED_MASK)) != 0u) {
		return -EPROTO;
	}
	dst_bits = (fc >> RSTX_CORE_HDR_FC_DST_MODE_SHIFT) &
		   RSTX_CORE_HDR_FC_MODE_MASK;
	src_bits = (fc >> RSTX_CORE_HDR_FC_SRC_MODE_SHIFT) &
		   RSTX_CORE_HDR_FC_MODE_MASK;
	/* Value 1 of the two-bit encoding names no address width, so a
	 * frame using it is one this Core cannot lay out. */
	if (dst_bits == RSTX_CORE_HDR_FC_MODE_RESERVED ||
	    src_bits == RSTX_CORE_HDR_FC_MODE_RESERVED) {
		return -EIO;
	}
	dst = (enum rstx_core_addr_mode)dst_bits;
	src = (enum rstx_core_addr_mode)src_bits;
	/* PAN ID Compression says `Src PAN` is present, and it is set only
	 * where neither mode is NONE; set beside a NONE mode it describes a
	 * frame the format does not define. */
	if ((fc & RSTX_CORE_HDR_FC_BIT_PANID_COMPRESSION) != 0u &&
	    (dst == RSTX_CORE_ADDR_MODE_NONE ||
	     src == RSTX_CORE_ADDR_MODE_NONE)) {
		return -EIO;
	}
	return 0;
}

/**
 * @brief Parse a received Core header and point the CorePacket at its payload.
 *
 * Points core_packet data/data_len at the payload region on success.
 *
 * @param core The Core instance.
 * @param packet The reception's CorePacket.
 * @param time Set to the header time fields the frame carries.
 * @param rsdu_length The RSDU length the reception delivered.
 * @param secured Whether the reception's partition is protected.
 * @return 0 where the header is admitted, a negative code naming the check that
 *         refused it otherwise.
 */
static int rx_parse(const struct rstx_core *core,
		    struct rstx_core_packet *packet,
		    struct rx_time_fields *time,
		    uint16_t rsdu_length, bool secured)
{
	struct rstx_ral_packet_buffer *pb = packet->pb;
	uint8_t *rsdu = pb->rsdu;
	/* The header and the payload, which are the whole RSDU: it carries
	 * no frame check sequence, so no octet of it is the RAL's alone. */
	uint16_t len = rsdu_length;
	uint16_t hdr;
	enum rstx_core_addr_mode src;
	uint16_t fc;
	uint16_t i;
	int fmt;
	/* Where the fields read below lie, an offset of 0 being a field the
	 * frame does not carry (hdr_walk). */
	struct hdr_layout lay;

	if (len < RSTX_CORE_HDR_SIZE_MIN) {
		return -EIO;
	}
	fc = (uint16_t)rsdu[0] | (uint16_t)((uint16_t)rsdu[1] << 8); /* bare: shift 8 */
	fmt = fc_format(fc);
	if (fmt != 0) {
		return fmt;
	}
	hdr_walk(fc, &lay);
	hdr = lay.size;
	src = lay.src;
	/*
	 * The whole header is measured before any field of it is read,
	 * so this is the one bound the walk needs: a frame shorter than
	 * what its own Frame Control field announces is refused here,
	 * and nothing behind the field list is ever read out of it.
	 * Checking per field instead would leave every check backed by
	 * this one and none of them deciding anything. `len` being
	 * `rsdu_length`, it is the receive procedure's
	 * `rsdu_length < H`.
	 */
	if (len < hdr) {
		return -EIO;
	}
	if (lay.tfc_off != 0u) {
		time->tfc = 0;
		for (i = 0; i < RSTX_CORE_HDR_TFC_LEN; i++) {
			time->tfc |= (uint64_t)rsdu[lay.tfc_off + i] << (8u * i); /* bare: shift 8u */
		}
		time->has_tfc = true;
	}
	if (lay.tuc_off != 0u) {
		time->tuc = 0;
		for (i = 0; i < RSTX_CORE_HDR_TUC_LEN; i++) {
			time->tuc |= (uint32_t)rsdu[lay.tuc_off + i] << (8u * i); /* bare: shift 8u */
		}
		time->has_tuc = true;
	}
	/*
	 * `Security Enabled` says whether the frame is protected, and it has
	 * to say what this reception's partition does: while
	 * `coreSecurityEnabled` is FALSE Core refuses a frame whose bit is
	 * set, and while it is TRUE Core accepts only protected frames,
	 * which a frame the cipher verified and whose bit is clear is not.
	 * The header of a protected reception is authenticated, so the bit a
	 * verified frame carries is the one its sender wrote.
	 */
	if (((fc & RSTX_CORE_HDR_FC_BIT_SECURITY) != 0u) != secured) {
		return -EPROTO;
	}
	/*
	 * The membership rule: a frame whose destination PAN is neither
	 * `corePanId` nor the broadcast PAN is refused, whatever
	 * `corePanId` holds - a Core still at its broadcast default
	 * refuses a frame addressed to a specific PAN. A frame carrying no
	 * destination is not reached, which keeps a flood that addresses
	 * nobody admitted. Evaluated below the length bound, so it reads
	 * no octet a shorter frame does not carry.
	 */
	if (lay.dst_pan_off != 0u) {
		uint16_t dst_pan = (uint16_t)rsdu[lay.dst_pan_off] |
				   (uint16_t)((uint16_t)rsdu[lay.dst_pan_off + 1]
					      << 8); /* bare: shift 8 */

		if (dst_pan != core->pan_id &&
		    dst_pan != RSTX_CORE_PAN_ID_BROADCAST) {
			return -EXDEV;
		}
	}
	if (lay.aux_off != 0u) {
		memcpy(time->aux_sec, rsdu + lay.aux_off,
		       RSTX_CORE_HDR_AUX_SEC_LEN);
		time->has_aux_sec = true;
	}
	/* The originator's identity, read here because this is the walk
	 * that located the field and the layer above has no other route
	 * to it. Read below the length bound, like every other field. */
	time->src_addr_mode = src;
	if (lay.src_off != 0u) {
		time->src_addr = 0;
		for (i = 0; i < addr_mode_len(src); i++) {
			time->src_addr |= (uint64_t)rsdu[lay.src_off + i] <<
					  (8u * i); /* bare: shift 8u */
		}
	}
	/*
	 * A payload longer than the CorePacket was created to hold is
	 * refused: an unprotected reception is declared at the largest
	 * RSDU the PacketBuffer accepts, which has room for the largest
	 * header, so a frame with a shorter header can carry more payload
	 * octets than `max_data_len`. Compared as a sum, so the bound judges
	 * nothing the length bound above has not already admitted.
	 */
	if ((uint32_t)len > (uint32_t)hdr + packet->max_data_len) {
		return -EMSGSIZE;
	}
	/* The octet that follows the header, and `rsdu_length - H` of
	 * them. */
	packet->data = rsdu + hdr;
	packet->data_len = (uint16_t)(len - hdr);
	return 0;
}

/**
 * @brief Load a little-endian field of a received header.
 *
 * Little-endian load of `len` octets at `off` of a received header.
 *
 * @param rsdu The received RSDU.
 * @param off Offset of the field's first octet.
 * @param len Octets of the field.
 * @return The field's value.
 */
static uint32_t hdr_get_le(const uint8_t *rsdu, uint16_t off, uint16_t len)
{
	uint32_t value = 0u;

	for (uint16_t i = 0; i < len; i++) {
		value |= (uint32_t)rsdu[off + i] << (8u * i); /* bare: shift 8u */
	}
	return value;
}

/**
 * @brief The TUC a reception holds its frame to.
 *
 * The TUC a reception holds its frame to, `TUC_slot + coreTxOffset`,
 * which the intake admitted only where the three octets of the field and
 * of the nonce carry it whole.
 *
 * @param entry The reception's upcoming entry.
 * @return `TUC_slot + coreTxOffset`.
 */
static uint32_t rx_own_tuc(const struct rstx_core_entry *entry)
{
	return entry->pta_tuc;
}

/**
 * @brief Build the nonce a protected reception commits.
 *
 * The nonce a protected reception commits, built from the values the
 * receive procedure names, in the layout of the Nonce table: the TFC of
 * the timeframe and the TUC of the frame, `TUC_slot + coreTxOffset`,
 * where Core holds a TFC as `rx_own_time` was last read for the entry,
 * and otherwise those the frame carries; the IV seed and the short
 * source address the frame carries, and otherwise `aux_sec` and
 * `src_addr`. `lay` is the header the reception's `frame_control`
 * describes, which the frame's own Frame Control field was found equal
 * to, so every field lies where the walk puts it; where every value
 * comes from Core and the command, `rsdu` is not read and may be NULL.
 * An EXTENDED source is not a short source address, so a frame carrying
 * one takes `src_addr` as one without a source does. Returns false where
 * a value the nonce needs is neither in the frame nor available to Core,
 * which refuses the frame.
 *
 * @param entry The reception's upcoming entry.
 * @param rsdu The received RSDU, or NULL where no value comes from the frame.
 * @param lay The header the reception's `frame_control` describes.
 * @param nonce Set to the nonce.
 * @return False where a value the nonce needs is neither in the frame nor
 *         available to Core.
 */
static bool rx_nonce(const struct rstx_core_entry *entry, const uint8_t *rsdu,
		     const struct hdr_layout *lay,
		     uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN])
{
	const uint8_t *seed;
	uint16_t src;

	if (lay->aux_off != 0u) {
		seed = rsdu + lay->aux_off;
	} else if (entry->rx_has_aux_sec) {
		seed = entry->rx_aux_sec;
	} else {
		return false;
	}
	if (lay->src == RSTX_CORE_ADDR_MODE_SHORT) {
		src = (uint16_t)hdr_get_le(rsdu, lay->src_off,
					   RSTX_CORE_HDR_SHORT_ADDR_LEN);
	} else if (entry->rx_has_src_addr) {
		src = entry->rx_src_addr;
	} else {
		return false;
	}
	if (entry->rx_own_time) {
		rstx_core_nonce_build(seed, src, (uint32_t)entry->tfc,
				      rx_own_tuc(entry), nonce);
		return true;
	}
	if (lay->tfc_off == 0u || lay->tuc_off == 0u) {
		return false;
	}
	rstx_core_nonce_build(seed, src,
			      hdr_get_le(rsdu, lay->tfc_off,
					 RSTX_CORE_HDR_TFC_LEN),
			      hdr_get_le(rsdu, lay->tuc_off,
					 RSTX_CORE_HDR_TUC_LEN),
			      nonce);
	return true;
}

/**
 * @brief Whether a protected reception's header passes the header check.
 *
 * The header check a protected reception holds its frame to: the
 * frame's Frame Control field is `frame_control`, and where Core holds
 * a TFC, a TFC or TUC the frame carries is Core's own, as `rx_own_time`
 * and `tfc` were last read for the entry. `lay` is the header
 * `frame_control` describes, so a field the check reads lies where the
 * walk puts it once the first comparison has passed.
 *
 * @param entry The reception's upcoming entry.
 * @param rsdu The received RSDU.
 * @param lay The header the reception's `frame_control` describes.
 * @return True where the frame's Frame Control field and time fields are the
 *         ones held.
 */
static bool rx_header_admitted(const struct rstx_core_entry *entry,
			       const uint8_t *rsdu,
			       const struct hdr_layout *lay)
{
	if (hdr_get_le(rsdu, 0, RSTX_CORE_HDR_SIZE_MIN) !=
	    entry->frame_control) {
		return false;
	}
	if (!entry->rx_own_time) {
		return true;
	}
	if (lay->tfc_off != 0u &&
	    hdr_get_le(rsdu, lay->tfc_off, RSTX_CORE_HDR_TFC_LEN) !=
	    (uint32_t)entry->tfc) {
		return false;
	}
	if (lay->tuc_off != 0u &&
	    hdr_get_le(rsdu, lay->tuc_off, RSTX_CORE_HDR_TUC_LEN) !=
	    rx_own_tuc(entry)) {
		return false;
	}
	return true;
}

/* ------------------------------------------------------------------ */
/* RAL submission and dispatch                                         */
/* ------------------------------------------------------------------ */

/**
 * @brief Emit a transmission's end event.
 *
 * @param core The Core instance.
 * @param handle The command's handle.
 * @param status The transmission's outcome.
 */
static void emit_tx_end(struct rstx_core *core, rstx_core_handle_t handle,
			enum rstx_core_status status)
{
	struct rstx_core_event evt = { .id = RSTX_CORE_EVT_SCHEDULE_TX_END };

	evt.schedule_tx_end.command_handle = handle;
	evt.schedule_tx_end.command_status = status;
	rstx_core_emit(core, &evt);
}

/**
 * @brief Emit a reception's end event.
 *
 * @param core The Core instance.
 * @param handle The command's handle.
 * @param status The reception's outcome.
 * @param packet The CorePacket delivered.
 * @param time The header time fields the frame carried, or NULL where none was
 *             delivered.
 */
static void emit_rx_end(struct rstx_core *core, rstx_core_handle_t handle,
			enum rstx_core_status status,
			struct rstx_core_packet *packet,
			const struct rx_time_fields *time)
{
	struct rstx_core_event evt = { .id = RSTX_CORE_EVT_SCHEDULE_RX_END };

	evt.schedule_rx_end.command_handle = handle;
	evt.schedule_rx_end.command_status = status;
	evt.schedule_rx_end.core_packet = packet;
	if (time != NULL) {
		evt.schedule_rx_end.src_addr_mode = time->src_addr_mode;
		evt.schedule_rx_end.src_addr = time->src_addr;
		/* `Aux Sec` the received header held, present only on a
		 * SUCCESS whose header carried it. */
		if (status == RSTX_CORE_SUCCESS && time->has_aux_sec) {
			memcpy(evt.schedule_rx_end.aux_sec, time->aux_sec,
			       RSTX_CORE_HDR_AUX_SEC_LEN);
			evt.schedule_rx_end.has_aux_sec = true;
		}
	}
	rstx_core_emit(core, &evt);
}

/**
 * @brief The interval the RAL requires a transmit command to precede its
 *        `tx_at`.
 *
 * The interval by which the RAL requires `RAL_Tx_Schedule_Command` to
 * precede its `tx_at`: `radioSchedulingLead` increased by
 * `phyTxRmarkerOffset`, both as Core read them last: the lead when it
 * was initialised, the offset, a calibration the layer above may write,
 * also before it judges or submits each action
 * (rstx_core_calibration_refresh).
 *
 * @param core The Core instance.
 * @return `radioSchedulingLead` plus `phyTxRmarkerOffset`, in radio ticks.
 */
static uint64_t core_tx_lead(const struct rstx_core *core)
{
	return (uint64_t)core->sched_lead + (uint64_t)core->tx_rmarker;
}

/**
 * @brief The room the next slot's action needs ahead of its own PTA.
 *
 * The room the next slot's action needs ahead of its own PTA, which a
 * discovery window's scan tail reserves. A following reception opens
 * one `coreRxGuard` before its PTA and its command has to precede that
 * by the RAL's schedule lead; a following transmission's command has
 * to precede its PTA by the lead the RAL's transmit intake requires,
 * which the transmit calibration lengthens (`core_tx_lead`). The slot
 * does not know which follows it, so it reserves the larger, and past
 * it the interval the binding declares no shorter than the longest from
 * a conclusion to the RAL's processing of the command Core issues there.
 *
 * @param core The Core instance.
 * @param tx_lead The lead the RAL's transmit intake requires, in radio ticks.
 * @return The room in radio ticks: the larger of the two actions' leads, plus
 *         the binding's issue path.
 */
static uint64_t rx_next_arm(const struct rstx_core *core, uint64_t tx_lead)
{
	uint64_t rx_arm = (uint64_t)core->rx_guard +
			  (uint64_t)core->sched_lead;

	return ((uint64_t)tx_lead > rx_arm ? (uint64_t)tx_lead : rx_arm) +
	       (uint64_t)core->port->issue_path_ticks;
}

static bool ral_airtime_read(struct rstx_core *core, uint16_t rsdu_length,
			     bool protected_frame, uint64_t *duration);

/**
 * @brief The on-air duration of a received PPDU after its PTA, for the largest
 *        frame a buffer accepts.
 *
 * The on-air duration of the part of a received PPDU that follows the
 * PTA, for the largest frame a PacketBuffer accepts whose `room` behind
 * the RAL's `bufferSpaceMargin` is given: an RSDU of that room, no more
 * than `rsduMaxLength`, and while security is on no more than
 * `rsduMaxLength` less the MIC (rstx_core_rx_rsdu_bound) with the MIC
 * behind it, as RAL_Time_Airtime_Command answers it for the
 * configuration in effect, which is rounded up to a whole number of
 * ticks and so no shorter than the frame is on air, whatever the
 * airtime of one octet. A CorePacket's room is `L + max_data_len`, so
 * the figure is the CorePacket's own, for the largest header its frames
 * carry. Increased by `phyRxRmarkerOffset`, it is the frame half of
 * what a reception's window holds past its late edge, `h`
 * (rx_late_hold).
 *
 * @param core The Core instance.
 * @param room The octets the PacketBuffer holds behind the RAL's
 *             `bufferSpaceMargin`.
 * @param air Set to the duration in radio ticks where the RAL answered.
 * @return False where the RAL did not answer SUCCESS.
 */
static bool rx_frame_air(struct rstx_core *core, uint32_t room,
			 uint64_t *air)
{
	uint32_t octets = rstx_core_rx_rsdu_bound(core, room);

	if (octets > core->rsdu_max_length) {
		octets = core->rsdu_max_length;
	}
	return ral_airtime_read(core, (uint16_t)octets, core->security_enabled,
				air);
}

static bool ral_attr_read(struct rstx_core *core,
			  enum rstx_ral_conf_attr attribute,
			  rstx_ral_conf_value_t *value);
static bool ral_attr_read_wide(struct rstx_core *core,
			       enum rstx_ral_conf_attr attribute,
			       uint64_t *value);

/**
 * @brief Read the RAL's calibration-dependent quantities again.
 *
 * `phyTxRmarkerOffset`, `phyRxRmarkerOffset`, and `phyDetectionInterval`,
 * which includes the stored `phyRxRmarkerOffset`, are calibrations the
 * layer above may write after Core is initialised, so Core reads them
 * again on each pass
 * of its dispatch, before it judges an action's sleep window and range
 * and submits it, the RAL having no command outstanding there, where it
 * follows a moved sleep window, and where rstx_core_scan_blind_ticks()
 * answers. A read the RAL refuses - it is refused while
 * the RAL is ACTIVE, as a write of either offset is - leaves the value
 * read last, which is then current: it was read at the dispatch pass that
 * submitted the command that made the RAL ACTIVE.
 *
 * @param core The Core instance.
 */
void rstx_core_calibration_refresh(struct rstx_core *core)
{
	rstx_ral_conf_value_t v;
	uint64_t wide;

	if (ral_attr_read_wide(core, RSTX_RAL_ATTR_PHY_DETECTION_INTERVAL,
			       &wide)) {
		core->rx_detect = wide;
	}
	if (ral_attr_read(core, RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET, &v)) {
		core->rx_rmarker = v;
	}
	if (ral_attr_read(core, RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET, &v)) {
		core->tx_rmarker = v;
	}
}

/**
 * @brief What a reception holds past its window's late edge.
 *
 * What a reception holds past its window's late edge: the conclusion of
 * an empty window, which is the platform's detection interval, or the
 * whole of the largest frame the window can deliver and the
 * `phyRxRmarkerOffset` by which a reception that receives a frame ends
 * after the frame's end on air, whichever is longer. A discovery
 * window's late edge is placed so this falls inside the slot, and a
 * guarded window's drift term is held so it does: the reception a slot
 * contains runs to the later of the two.
 *
 * @param core The Core instance.
 * @param frame_air The largest frame's airtime past its PTA (rx_frame_air).
 * @return The longer of the detection interval and the largest frame's airtime
 *         increased by the receive offset, in radio ticks.
 */
static uint64_t rx_late_hold(const struct rstx_core *core, uint64_t frame_air)
{
	uint64_t detect = core->rx_detect;
	uint64_t air = frame_air + (uint64_t)core->rx_rmarker;

	return air > detect ? air : detect;
}

/**
 * @brief The room a discovery window's late edge leaves before the end of its
 *        slot.
 *
 * The room a discovery window's late edge leaves before the end of the
 * slot it was allocated in: what the window holds past that edge
 * (rx_late_hold) and the room the next slot's action needs
 * (rx_next_arm). Core's alone - what an upper layer needs is the
 * stretch this leaves uncovered BETWEEN two windows, which is
 * rstx_core_scan_blind_ticks() and is not this number.
 *
 * @param core The Core instance.
 * @param tx_lead The lead the RAL's transmit intake requires, in radio ticks.
 * @param frame_air The largest frame's airtime past its PTA (rx_frame_air).
 * @return The room in radio ticks.
 */
static uint64_t rx_late_reserve(const struct rstx_core *core,
				uint64_t tx_lead, uint64_t frame_air)
{
	return rx_late_hold(core, frame_air) + rx_next_arm(core, tx_lead);
}

/**
 * @brief Whether a slot's receive window is a discovery window.
 *
 * The width of the receive window a slot gets, decided by the slot's
 * intent and duration alone, so the query a layer above reads and the
 * submission compute it from the same function rather than from the
 * same arithmetic written twice.
 *
 * Guarded (expected transmission) RX: the floor before the expected
 * PTA, and the floor plus the drift term after it. Discovery RX (asked
 * for by the client): a detection window opening one guard before the
 * slot's expected PTA and closing `tail` ticks before slot end, so the
 * RAL's detection deadline (rx_max_at + the platform's detection
 * interval) stops the radio listening to an EMPTY slot no later than
 * the slot boundary and the next queued action still clears the RAL
 * schedule lead, the issue path behind that stop counted. Both edges
 * hang off the PTA, which `coreTxOffset` displaces from the slot start,
 * so the tail holds the deadline inside the slot only while that offset
 * stays within the next slot's room (rx_next_arm) - past that the
 * latest instant that keeps it inside caps the window, where that cap
 * is earlier and still follows the PTA. The wider form is used only
 * where it IS wider than the guarded one (slot > tail + guard); a
 * discovery slot at or under that bound keeps the guarded form.
 *
 * Core never uses scan = true: the RAL's "listen indefinitely"
 * semantics have no bound, and a timer-free Core can only bound the
 * operation through a deadline it supplies itself.
 *
 * @param core The Core instance.
 * @param discovery Whether the client asked for discovery.
 * @param slot_ticks The slot's duration in radio ticks.
 * @param tx_lead The lead the RAL's transmit intake requires, in radio ticks.
 * @param frame_air The largest frame's airtime past its PTA (rx_frame_air).
 * @return True where discovery was asked for and the slot is long enough to
 *         hold a discovery window.
 */
static bool rx_discovery_window(const struct rstx_core *core, bool discovery,
				uint64_t slot_ticks, uint64_t tx_lead,
				uint64_t frame_air)
{
	uint64_t reserve = rx_late_reserve(core, tx_lead, frame_air);

	return discovery &&
	       slot_ticks > reserve + (uint64_t)core->rx_guard;
}

/**
 * @brief The width of the receive window a slot gets.
 *
 * @param core The Core instance.
 * @param discovery Whether the client asked for discovery.
 * @param slot_ticks The slot's duration in radio ticks.
 * @param drift The drift term of a guarded window, in radio ticks.
 * @param tx_lead The lead the RAL's transmit intake requires, in radio ticks.
 * @param frame_air The largest frame's airtime past its PTA (rx_frame_air).
 * @return The window's width past its expected PTA, in radio ticks.
 */
static uint64_t rx_window_span(const struct rstx_core *core, bool discovery,
			       uint64_t slot_ticks, uint64_t drift,
			       uint64_t tx_lead, uint64_t frame_air)
{
	uint64_t off, hold, span;

	if (!rx_discovery_window(core, discovery, slot_ticks, tx_lead,
				 frame_air)) {
		return (uint64_t)core->rx_guard + drift;
	}
	off = (uint64_t)core->tx_offset_tu * core->tu_size;
	hold = rx_late_hold(core, frame_air);
	span = slot_ticks - rx_late_reserve(core, tx_lead, frame_air);
	/*
	 * Both edges hang off the slot's expected PTA, which the offset
	 * displaces from the slot start, so the window is the slot's WIDTH
	 * and not its extent - and what the window holds past its late
	 * edge, an empty window's conclusion or the largest frame it can
	 * deliver (rx_late_hold), would leave the slot once the offset
	 * passes the part of the tail that is not that hold. The latest
	 * instant that keeps it inside is the cap.
	 *
	 * The cap is not floored at the guarded width, and that is a
	 * decision rather than an omission. Flooring it restores the
	 * property that a slot asking for discovery never takes a worse
	 * late edge than one that does not - and it does so by putting
	 * the empty window's conclusion back outside the slot, which is
	 * what the cap exists to prevent and what the next slot's arm is
	 * sized against. Between a window narrower than the guarded one
	 * and a window that concludes inside the next slot, this binding
	 * takes the first: the cost is late-side coverage in a band no
	 * shipped configuration reaches, where the other costs every
	 * following action its arm.
	 */
	if (off + hold < slot_ticks && slot_ticks - off - hold < span) {
		span = slot_ticks - off - hold;
	}
	return span;
}

/*
 * What consecutive discovery windows of one duration leave uncovered
 * between them, which is the quantity a protocol steps its grid by.
 *
 * Measured rather than summed, from the same span this Core places the
 * window with, because the two ends of the stretch belong to different
 * arithmetic and a sum written out here would be a second statement of
 * it. The window covers `coreRxGuard` before the slot's expected PTA to
 * `span` after it; the slot holds `slot_ticks`; what is left is the
 * difference, and it is the whole of what a repeating window misses,
 * since one window's slot ends where the next one's begins once the
 * grid step between them is taken out.
 *
 * The offset is why this is not the late reserve. The PTA sits
 * `coreTxOffset` past the slot's own start, so an offset larger than
 * the guard leaves the head of every slot uncovered as well as its
 * tail, and one smaller than the guard carries the window's early edge
 * out of the slot and covers more than the slot holds. Both show up
 * here as the same subtraction, and neither is visible to a layer that
 * can read only the reserve: a step derived from the reserve alone is
 * short by the head wherever the offset exceeds the guard, which is a
 * blind phase that stays blind for the reason the step exists to
 * prevent.
 *
 * The guarded form is answered too: where the slot is too short for
 * the discovery form the span is the guard, the covered width is two
 * guards, and the stretch is the rest of the slot. The drift term is
 * passed as zero because it belongs to an action and not to a
 * duration, so what this reports there is the stretch before any late
 * edge has widened.
 */
uint64_t rstx_core_scan_blind_ticks(struct rstx_core *core,
				    uint32_t slot_tu, uint16_t max_data_len)
{
	uint64_t slot_ticks = (uint64_t)slot_tu * core->tu_size;
	uint64_t frame_air;
	uint64_t tx_lead;
	uint64_t covered;

	/* A Core whose initialisation failed reads nothing from the RAL and
	 * holds no TU, so it answers 0. */
	if (rstx_core_unprocessed(core)) {
		return 0u;
	}
	rstx_core_calibration_refresh(core);
	/* A RAL that does not answer the largest frame's airtime leaves
	 * every reception into such a CorePacket unscheduled
	 * (submit_entry), so no window covers any of the slot. */
	if (!rx_frame_air(core, rstx_core_packet_room(max_data_len),
			  &frame_air)) {
		return slot_ticks;
	}
	tx_lead = core_tx_lead(core);
	covered = (uint64_t)core->rx_guard +
		  rx_window_span(core, true, slot_ticks, 0u, tx_lead,
				 frame_air);
	return slot_ticks > covered ? slot_ticks - covered : 0u;
}

/*
 * The action lead: the room the next slot's action needs ahead of its
 * own PTA, as the discovery tail and the late drift share reserve it
 * (rx_next_arm). Core issues that action's RAL command no earlier than
 * the lifecycle of the previous slot's closes, so this is how far ahead
 * of its expected PTA a slot's action may conclude and leave it its
 * command.
 */
uint64_t rstx_core_action_lead(const struct rstx_core *core)
{
	return rx_next_arm(core, core_tx_lead(core));
}


/**
 * @brief How long ago the reference was confirmed, in system time, at an
 *        action's expected instant.
 *
 * How long ago the reference was confirmed, measured in SYSTEM time to
 * the instant an action `ahead` radio ticks past TREF is expected at.
 *
 * System time is the clock the interval is measured on because it is
 * the one that keeps running while the radio sleeps, and the interval
 * between two receptions usually contains a sleep. The RATE it is
 * scaled by is a separate figure, the pairwise clock-rate bound
 * rstx_core_system_time_accuracy_set() sets, and it bounds the
 * deviation between the clocks of TWO devices, because what a window
 * absorbs is the offset between two devices.
 *
 * An instance that has never synchronized reads zero rather than
 * unbounded, so its windows are the floor to each side - which is the
 * width every guarded window had before this term existed. That is the
 * right answer rather than a degenerate one: such an instance has no
 * reference to measure an interval from, and the alternative of reading
 * it as unbounded makes every receive of a node that has only ever set
 * its own TREF dwell the whole slot. rstx-bcast's timesync role is
 * exactly that node, and it receives.
 *
 * @param core The Core instance.
 * @param ahead_ticks Radio ticks past TREF at which the action is expected.
 * @return The interval in system ticks, 0 for an instance that has never
 *         synchronized.
 */
static uint64_t rx_elapsed_sys(const struct rstx_core *core,
			       int64_t ahead_ticks)
{
	int64_t d;

	/*
	 * The interval ends at the ACTION'S OWN expected PTA, so
	 * `ahead_ticks` is the entry's own target measured against the
	 * standing reference rather than its TUC read off that
	 * reference: a slot queued while a later timeframe was admitted
	 * carries the TUC of the timeframe it belongs to, and reading
	 * that TUC from the standing TREF would place it a whole
	 * timeframe further ahead than it is. The term is signed for
	 * the same reason - such an entry's PTA lies BEHIND the
	 * standing reference.
	 *
	 * The split between the two domains is what keeps both halves
	 * defined. The confirmation age is a system-time quantity
	 * because a radio difference is undefined past half the
	 * wraparound period and the age is bounded by nothing so short;
	 * the offset is a radio difference because the entry retains
	 * `target_radio` and a synchronization moves it with the grid,
	 * and the caller takes it in the period of the counter that the
	 * PTA's system instant names, so an offset of half a period or
	 * more keeps its sign.
	 */

	if (!core->confirm_valid) {
		return 0u;
	}
	d = (int64_t)(core->tref_sys - core->confirm_sys) +
	    rstx_core_rad_to_sys(core, ahead_ticks);
	return d <= 0 ? 0u : (uint64_t)d;
}

/**
 * @brief The drift term for an interval since the reference was confirmed.
 *
 * The drift term: the pairwise bound on two devices' clock rates times
 * the interval since the reference was last confirmed, in radio ticks
 * and rounded up.
 *
 * This is the part of a receive window's width that GROWS, which is why
 * it is computed here rather than carried in the guard: a node that
 * re-anchored one timeframe ago and one that has missed a whole resync
 * threshold need windows an order of magnitude apart, and a constant
 * covering both charges the first for the second. What the guard is
 * left holding is the part that does not grow.
 *
 * @param core The Core instance.
 * @param elapsed_sys The interval in system ticks.
 * @return The term in radio ticks, rounded up and bounded by the widest guard
 *         the radio counter admits.
 */
static uint64_t rx_drift_ticks(const struct rstx_core *core,
			       uint64_t elapsed_sys)
{
	uint64_t max_w = rstx_core_rx_guard_max(core);
	uint64_t ppb = core->sys_accuracy_ppb;
	uint64_t rad;
	uint64_t rad_hi;
	uint64_t rad_lo;
	uint64_t term;
	uint64_t part;

	if (ppb == 0u || elapsed_sys == 0u) {
		return 0u;
	}
	rad = rstx_core_age_radio(core, elapsed_sys);
	/* The term is the ceiling of rad * ppb / 10^9, taken a billion
	 * radio ticks at a time - rad_hi whole billions times the bound
	 * exactly, the remainder times the bound's whole billions exactly,
	 * and the remainder times the bound's remainder, under 10^18,
	 * rounded up - so a product wider than 64 bits gives the term it
	 * divides down to and only a TERM past the counter's bound is
	 * held there. Each part is checked against that bound before it is
	 * added, and two parts within it sum without wrapping. */
	rad_hi = rad / RSTX_CORE_PPB_ONE;
	rad_lo = rad % RSTX_CORE_PPB_ONE;
	if (rad_hi != 0u && ppb > max_w / rad_hi) {
		return max_w;
	}
	term = rad_hi * ppb;
	part = ppb / RSTX_CORE_PPB_ONE;
	if (rad_lo != 0u && part > max_w / rad_lo) {
		return max_w;
	}
	term += rad_lo * part;
	if (term > max_w) {
		return max_w;
	}
	term += (rad_lo * (ppb % RSTX_CORE_PPB_ONE) + (RSTX_CORE_PPB_ONE - 1ull)) /
		RSTX_CORE_PPB_ONE;
	return term > max_w ? max_w : term;
}

/**
 * @brief The drift a submitted receive action's window is widened by.
 *
 * The drift a submitted receive action's window is widened by: the
 * interval since the reference was last confirmed, ending at the action's
 * own expected PTA - the entry's PTA TUC past TREF - because the
 * deviation that decides whether a frame is inside the window is the one
 * in force when the frame arrives. The callee's own note covers the one
 * entry that reads wide, a slot left from a passed timeframe. The term is
 * bounded here by the widest guard the radio counter admits
 * (rx_drift_ticks), and each edge then by the slot and, on the late side,
 * by the next slot's arm, which submit_entry keeps the reception clear
 * of; the offset, the guard and the longer of the frame with the receive
 * offset behind it and the detection interval are what the layer above
 * sizes the slot for.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @param slot_ticks The slot's duration in radio ticks.
 * @param frame_air The largest frame's airtime past its PTA (rx_frame_air).
 * @return The term in radio ticks, 0 where the window takes none.
 */
static uint64_t rx_action_drift(const struct rstx_core *core,
				const struct rstx_core_entry *entry,
				uint64_t slot_ticks, uint64_t frame_air)
{
	if (rx_discovery_window(core, entry->discovery, slot_ticks,
				core_tx_lead(core), frame_air)) {
		/*
		 * A discovery window is sized from the SLOT rather than
		 * from the guard - `slot - tail`, capped where the offset
		 * would carry its conclusion out of the slot - so a drift
		 * term added to it would spend the reserve the tail keeps
		 * for the next window's early half rather than buying
		 * coverage the window does not have. That is the reason,
		 * and not that the window is wide: the cap can leave it
		 * narrower than the guarded form.
		 */
		return 0u;
	}
	/* The distance from TREF to the PTA in the period of the radio
	 * counter the PTA lies in, which its system instant names: a
	 * signed difference over the counter alone reads a PTA half a
	 * period or more past TREF as lying before it. */
	return rx_drift_ticks(core,
			      rx_elapsed_sys(core,
				      rstx_core_radio_diff_near(core,
					      core->tref_radio,
					      entry->target_radio,
					      (int64_t)(entry_target_sys(core,
							entry) -
							core->tref_sys))));
}

/**
 * @brief One reading of system time and of the RAL's radio time.
 *
 * The radio time Core reads when it would issue an action's command,
 * with the system time read just before it: the one reading both the
 * early edge's limit (rx_early_term) and the command's range
 * (range_hold) are measured against, taken by whichever measures first.
 */
struct issue_now {
	bool taken;			/**< Whether the reading was taken. */
	int err;			/**< 0 where the RAL answered the radio time. */
	rstx_system_instant_t sys;	/**< The system time read. */
	rstx_ral_instant_t radio;	/**< The radio time read, where answered. */
};

/**
 * @brief Read, once, the instant an action's command is measured against.
 *
 * @param core The Core instance.
 * @param now The reading; taken here unless it was already.
 */
static void issue_now_take(struct rstx_core *core, struct issue_now *now)
{
	if (now->taken) {
		return;
	}
	now->sys = rstx_core_system_now(core);
	now->err = rstx_core_radio_now(core, &now->radio);
	now->taken = true;
}

/**
 * @brief The part of the drift term a guarded window's early edge takes.
 *
 * The part of the deviation term a guarded window's early edge takes:
 * the same term the late edge takes, limited so that `rx_min_at` is no
 * earlier than `radioSchedulingLead` after the RAL processes
 * `RAL_Rx_Schedule_Command`. Core cannot read that instant, only its
 * own sample of radio time before the command, so the edge stays the
 * binding's `issue_path_ticks` further past the lead after that sample,
 * no shorter than the longest the path from a conclusion to the RAL's
 * own sample takes.
 * The command of a reception queued behind another action is issued at
 * that action's conclusion, which leaves it one guard, the lead and
 * that path (rx_next_arm) - a discovery window's tail and a guarded
 * window's drift term keep them clear, where the slot the layer above
 * sized leaves them - and not the term, so an early edge the RAL could
 * not arm in time is shortened to the one it can rather than refused. A
 * discovery window takes no term (`drift` is zero for it), and where
 * the RAL answers no instant the edge stays at the guard.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @param drift The drift term the late edge takes, in radio ticks.
 * @param now The reading the command is measured against, taken here
 *        where the term is not zero.
 * @return The term in radio ticks, limited so the RAL can still arm the early
 *         edge.
 */
static uint64_t rx_early_term(struct rstx_core *core,
			      const struct rstx_core_entry *entry,
			      uint64_t drift, struct issue_now *now)
{
	int64_t ahead;
	uint64_t floor;

	if (drift == 0u) {
		return 0u;
	}
	issue_now_take(core, now);
	if (now->err != 0) {
		return 0u;
	}
	/* The distance in the period the slot's system instant names, as
	 * range_hold takes it: over the counter's width alone a target
	 * half a period or more ahead, which the hold releases from, reads
	 * as past and would leave the edge at the guard. */
	ahead = rstx_core_radio_diff_near(core, now->radio,
			entry->target_radio,
			(int64_t)(entry_target_sys(core, entry) - now->sys));
	floor = (uint64_t)core->rx_guard + (uint64_t)core->sched_lead +
		(uint64_t)core->port->issue_path_ticks;
	if (ahead <= 0 || (uint64_t)ahead <= floor) {
		return 0u;
	}
	return (uint64_t)ahead - floor < drift ? (uint64_t)ahead - floor :
						 drift;
}

/**
 * @brief How far the drift term may carry a guarded window's early edge.
 *
 * How far the drift term may carry each edge of a guarded window before
 * the reception it bounds leaves its slot, and on the late side before
 * its conclusion takes the arm of the action after it. The operation a
 * receive slot contains runs from the start on air of a PPDU whose PTA
 * is at `rx_min_at` - the RAL listens ahead of `rx_min_at` for its
 * headers, which the PHY airs for `phyPrePtaDuration` - to the later of
 * `phyRxRmarkerOffset` past the end of the largest frame whose PTA is at
 * `rx_max_at` and the detection deadline one detection interval past
 * it. So the early edge has what the offset leaves ahead of the guard
 * and those headers, and the late edge what the slot leaves past the
 * offset, the guard, the longer of that frame's airtime increased by
 * the receive offset and the detection interval
 * (rx_late_hold), and the part of the next slot's arm (rx_next_arm) that
 * slot's own offset does not cover: the next action's command is issued
 * at this reception's conclusion, and an arm the term took would be a
 * refusal of an action whose frame is on time. The reserve is Core's arm
 * and the binding's issue path in it, and not what the layer above takes
 * inside the conclusion's end event before it requests that action,
 * which that layer bounds and sizes its slot past: the term may spend
 * that part of the slot as it spends any other. A slot the layer above
 * sized too short for the guard and that hold leaves the term nothing;
 * the guard itself is the attribute the layer above wrote and is not
 * narrowed.
 *
 * @param core The Core instance.
 * @return The room in radio ticks, 0 where the offset leaves none.
 */
static uint64_t rx_drift_room_early(const struct rstx_core *core)
{
	uint64_t off = (uint64_t)core->tx_offset_tu * core->tu_size;
	uint64_t held = (uint64_t)core->rx_guard + core->pre_pta_air;

	return off > held ? off - held : 0u;
}

/**
 * @brief How far the drift term may carry a guarded window's late edge.
 *
 * @param core The Core instance.
 * @param slot_ticks The slot's duration in radio ticks.
 * @param frame_air The largest frame's airtime past its PTA (rx_frame_air).
 * @return The room in radio ticks, 0 where the slot leaves none.
 */
static uint64_t rx_drift_room_late(const struct rstx_core *core,
				   uint64_t slot_ticks, uint64_t frame_air)
{
	uint64_t off = (uint64_t)core->tx_offset_tu * core->tu_size;
	uint64_t arm = rx_next_arm(core, core_tx_lead(core));
	uint64_t held = off +
			(uint64_t)core->rx_guard + rx_late_hold(core, frame_air);

	held += arm > off ? arm - off : 0u;
	return slot_ticks > held ? slot_ticks - held : 0u;
}

/** Every other bit, the fields of one bit popcount32 adds in pairs. */
#define RSTX_CORE_POPCOUNT_M1 0x55555555u
/** Every other pair of bits, the fields of two bits it adds in pairs. */
#define RSTX_CORE_POPCOUNT_M2 0x33333333u
/** The low nibble of every octet, the fields of four bits it adds. */
#define RSTX_CORE_POPCOUNT_M4 0x0f0f0f0fu
/** One in every octet, whose product sums the octets' counts into the top
 * octet. */
#define RSTX_CORE_POPCOUNT_H01 0x01010101u

/**
 * @brief The number of set bits of a 32-bit value.
 *
 * The number of set bits of a 32-bit value, by adding adjacent fields of
 * one, two and four bits and summing the four octet counts with a
 * multiply: a fixed dozen operations in portable C rather than a loop
 * over the bits.
 *
 * @param w The value.
 * @return The count of set bits.
 */
static uint32_t popcount32(uint32_t w)
{
	w = w - ((w >> 1) & RSTX_CORE_POPCOUNT_M1);
	w = (w & RSTX_CORE_POPCOUNT_M2) + ((w >> 2) & RSTX_CORE_POPCOUNT_M2); /* bare: shift 2 */
	w = (w + (w >> 4)) & RSTX_CORE_POPCOUNT_M4; /* bare: shift 4 */
	return (w * RSTX_CORE_POPCOUNT_H01) >> 24; /* bare: shift 24 */
}

/** The first and last shift of the 32-bit finalizer of MurmurHash3 that
 * channel selection mixes with. */
#define RSTX_CORE_HOP_FMIX_SHIFT_OUTER 16
/** The middle shift of the MurmurHash3 finalizer channel selection mixes
 * with. */
#define RSTX_CORE_HOP_FMIX_SHIFT_INNER 13
/** The first multiplier of the MurmurHash3 finalizer channel selection
 * mixes with. */
#define RSTX_CORE_HOP_FMIX_C1 0x85ebca6bu
/** The second multiplier of the MurmurHash3 finalizer channel selection
 * mixes with. */
#define RSTX_CORE_HOP_FMIX_C2 0xc2b2ae35u
/** The multiplier `corePanId` is spread by before it is mixed, 2^32
 * divided by the golden ratio. */
#define RSTX_CORE_HOP_PAN_FACTOR 0x9e3779b9u

/**
 * @brief The xor-shift-multiply finalizer.
 *
 * The xor-shift-multiply finalizer: five integer operations with full
 * avalanche, so every input bit reaches every output bit. That is the
 * whole of the mixing the channel index needs, and it is a published
 * construction rather than an invented one - it is the finalizer of
 * MurmurHash3_x86_32 (Austin Appleby, public domain) and the same five
 * steps appear as SplitMix32's.
 *
 * It is named that way round on purpose. "MurmurHash3" also names two
 * 128-bit variants that deliberately differ between 32- and 64-bit
 * hosts, and nothing of that reaches here: this reads no bytes, so it
 * has no endianness, and it is unsigned 32-bit arithmetic throughout,
 * which C defines exactly - the products wrap modulo 2^32 and the
 * shifts are of an unsigned by less than its width. There is no variant
 * of these five lines to diverge from.
 *
 * @param h The value to mix.
 * @return The mixed value.
 */
static uint32_t fmix32(uint32_t h)
{
	h ^= h >> RSTX_CORE_HOP_FMIX_SHIFT_OUTER;
	h *= RSTX_CORE_HOP_FMIX_C1;
	h ^= h >> RSTX_CORE_HOP_FMIX_SHIFT_INNER;
	h *= RSTX_CORE_HOP_FMIX_C2;
	h ^= h >> RSTX_CORE_HOP_FMIX_SHIFT_OUTER;
	return h;
}

/**
 * @brief The channel an action runs on, selected from the channel map.
 *
 * The channel this action runs on, selected from the map by a mixing
 * function of the network's identifier, the number of the timeframe the
 * slot is scheduled in - the TFC a transmission's header carries, a
 * reception's taken at its submission - and the slot's own start TUC.
 *
 * Neither time input is a slot ORDINAL and that is the point: Core
 * allocates slots by TU rather than by index, so it has no ordinal to
 * offer, while both of these are quantities it already holds for every
 * action. Two nodes placing their slots on one grid therefore compute
 * the same channel for the same slot without exchanging anything about
 * the sequence.
 *
 * The MIXING is what makes it a sequence rather than an arithmetic
 * accident. Taking the two quantities modulo the map's size directly
 * steps between slots by the slot duration modulo that size, so a
 * layout whose slot duration the size divides puts a whole timeframe on
 * one channel, as three channels over a 66 TU slot would. Mixing
 * removes the dependency instead of leaving a deployment to choose its
 * map against its slot duration.
 *
 * It is a mixer and not a secret: every input is public - the counter
 * is in the clear in every header - so what this buys is decorrelation
 * rather than concealment.
 *
 * The identifier is read live and the counter is the entry's own, and
 * the asymmetry is deliberate. `corePanId` cannot move underneath an
 * accepted action, because the Configuration Service refuses every
 * write while an action slot is upcoming and holds that refusal over an
 * accepted action until the lifecycle of the command that scheduled it
 * closes - which covers the instant between an action's acceptance and
 * this very submission, and is what makes the live read safe; the
 * counter can move, a timeframe being acceptable as soon as the current
 * one is allocated.
 *
 * The map is a SET: bit n means channel n, and the selected member is
 * its k-th set bit in ascending channel number. That is found on the
 * map's two 32-bit halves: each half's members are counted by a
 * population count, the half holding the k-th member is taken, its
 * lowest set bit is cleared until the member is the lowest one left,
 * and the member's number is the count of the clear bits below it. On
 * a 32-bit core a variable shift of a 64-bit value is a dozen
 * instructions, and none is taken here: the cost is a fixed sequence
 * and at most one clearing per member of one half, whatever the map's
 * width.
 *
 * The index is taken from the mixed value the way Bluetooth's Channel
 * Selection Algorithm #2 takes its `remappingIndex` - a multiply and a
 * shift rather than a modulo (Core Specification 6.3, Vol 6 Part B,
 * 4.5.8.3.4). Same distribution, one multiply instead of a division,
 * and it is a construction a standard already specifies rather than one
 * chosen here.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @return The channel number.
 */
static uint32_t hop_channel(const struct rstx_core *core,
			    const struct rstx_core_entry *entry)
{
	uint32_t lo = (uint32_t)core->channel_map;
	uint32_t hi = (uint32_t)(core->channel_map >> 32); /* bare: shift 32 */
	uint32_t n_lo = popcount32(lo);
	uint32_t n = n_lo + popcount32(hi);
	uint32_t h;
	uint32_t k;
	uint32_t half;
	uint32_t base;

	h = fmix32((uint32_t)core->pan_id * RSTX_CORE_HOP_PAN_FACTOR);
	h = fmix32(h ^ (uint32_t)entry->tfc);
	h = fmix32(h ^ entry->start_tuc);
	/* Callers check for an empty map, so n is at least one here and
	 * the product cannot select past the last member. */
	k = (uint32_t)(((uint64_t)n * h) >> 32); /* bare: shift 32 */
	if (k < n_lo) {
		half = lo;
		base = 0u;
	} else {
		half = hi;
		base = 32u; /* bare: offset 32u */
		k -= n_lo;
	}
	for (; k > 0u; k--) {
		half &= half - 1u;
	}
	return base + popcount32((half & (0u - half)) - 1u);
}

/**
 * @brief Declare the partition of the frame a transmission is about to send.
 *
 * Step 4 of the transmit procedure: declare the partition of the frame
 * this transmission is about to send, at
 * `rsdu_length = H + data_len`, before anything of it is written.
 * The length is the frame's and not the buffer's capacity, because the
 * declared length fixes where the third region ends and every
 * region-relative address is translated through the partition standing
 * at the time, so a declaration left at the capacity would answer a
 * client for octets the frame does not reach. The longest RSDU it
 * accepts is what a RECEPTION declares, at its submission, for the
 * opposite reason: there the length is the reception's to discover.
 * Returns 0, or nonzero where the declaration failed, which concludes
 * the action.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @param hdr The Core header's size `H`.
 * @return 0, or nonzero where the declaration failed.
 */
static int tx_declare(struct rstx_core *core, struct rstx_core_entry *entry,
		      uint16_t hdr)
{
	uint32_t rsdu_length = (uint32_t)hdr + entry->packet->data_len;
	bool secured;

	/* A `data_len` past the `max_data_len` the CorePacket was created
	 * with counts octets the CorePacket does not hold, so the
	 * declaration fails and Core declares no partition. Within it,
	 * `H + data_len` is no more than `L + max_data_len`, which the
	 * create held to `rsduMaxLength`, so `rsdu_length` carries it. */
	if (entry->packet->data_len > entry->packet->max_data_len) {
		return -1;
	}
	if (!rstx_core_regions_declare_tx(core, entry->packet->pb,
					  (uint16_t)rsdu_length, hdr,
					  &secured)) {
		return -1;
	}
	entry->secured = secured;
	return 0;
}

/**
 * @brief Report the frame a transmission's header was written into as touched.
 *
 * Step 5's report: the RSDU the header was just written into is touched
 * over `from = 0` to `to = H + data_len`, at acceptance, as one command
 * per region the span crosses, each naming its region and addressed
 * inside it, the header's region first. Core continues only once every
 * marking has succeeded: returns 0, or nonzero where the RAL refused one,
 * which fails the marking of the whole span and concludes the action.
 *
 * A transmission adopts the content of every range nobody reported as
 * modified (ral-execution-service.md's reuse rule), and the upper layer
 * exchanges data only through the CorePacket, so Core is the only layer
 * that can report what changed. It cannot know which octets the layer
 * above wrote, so it reports the whole frame content, split at the
 * partition's own boundary: naming the region is how a client states what
 * protection the octets require, and an unsplit range would claim the
 * encrypted ones need none. Nothing of the frame is written afterwards
 * but an unprotected frame's TFC, which tx_renumber reports itself. A
 * GPPB answers as a validated no-op.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @return 0, or nonzero where the RAL refused a marking.
 */
static int tx_mark(struct rstx_core *core, struct rstx_core_entry *entry)
{
	struct rstx_ral_packet_buffer *pb = entry->packet->pb;
	uint16_t clear = hdr_clear(pb);
	/* The frame content, which is the whole RSDU: it carries no frame
	 * check sequence. */
	uint16_t extent = pb->rsdu_length;
	int ret;

	if (clear > extent) {
		clear = extent;
	}
	ret = rstx_ral_buffer_mark_touched(core->ral, pb, hdr_region(pb),
					   0, clear);
	if (ret != 0) {
		return ret;
	}
	if (extent > clear) {
		ret = rstx_ral_buffer_mark_touched(
			core->ral, pb, RSTX_RAL_BUFFER_REGION_ENCRYPTED, 0,
			(uint16_t)(extent - clear));
		if (ret != 0) {
			return ret;
		}
	}
	return 0;
}

/**
 * @brief Put the radio on an action's channel.
 *
 * Put the radio on this action's channel, at the one instant a client
 * has: the RAL is `IDLE` here, because Core holds at most one command
 * outstanding and this one is not yet submitted, or in `SLEEP` after a
 * refused wake, which admits the write, so the write is served and the
 * next operation armed is the one that carries it.
 *
 * The outcome is checked, and a refused write fails the action rather
 * than airing it on whatever channel the radio was left on. The only
 * refusal reachable is `INVALID_VALUE` - a channel the bound PHY does
 * not have - so it is a configuration error rather than a transient,
 * and it is the action's: every action the selection puts on that
 * member is refused, and an action on any other member writes its own
 * channel and is armed there. Returns 0 when the action may proceed.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @return 0 when the action may proceed, nonzero where the RAL refused the
 *         channel.
 */
static int hop_apply(struct rstx_core *core, struct rstx_core_entry *entry)
{
	struct rstx_ral_event evt;

	if (core->channel_map == 0u) {
		/* No hopping: the channel is whichever the RAL
		 * holds. */
		return 0;
	}
	rstx_core_cap_arm(core, RSTX_RAL_EVT_CONF_SET_END);
	(void)rstx_ral_conf_set(core->ral,
				RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO,
				(rstx_ral_conf_value_t)hop_channel(core, entry));
	if (!rstx_core_cap_take(core, &evt) ||
	    evt.conf_set_end.command_status != RSTX_RAL_SUCCESS) {
		return -1;
	}
	return 0;
}

/**
 * @brief The TFC of the timeframe an action is scheduled in, as Core numbers
 *        it now.
 *
 * The TFC of the timeframe an action is scheduled in, as Core numbers
 * that timeframe now: the TFC of the most recently scheduled timeframe
 * less the timeframes scheduled since the action's own, modulo 2^32.
 * A synchronization sets the TFC of the frame's timeframe, the most
 * recently scheduled one, and the timeframes before it are numbered back
 * from it, so an action queued across one takes the number it gives
 * wherever the number is read.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @return The TFC, modulo 2^32.
 */
static uint64_t entry_timeframe_tfc(const struct rstx_core *core,
				    const struct rstx_core_entry *entry)
{
	return (core->tf_counter - (uint64_t)(uint32_t)(core->tf_gen -
							entry->tf_gen)) &
	       (RSTX_CORE_TFC_LIMIT - 1u);
}

/**
 * @brief Number an unprotected transmission's TFC as the timeframe it is sent
 *        in, before its command is issued.
 *
 * The TFC of a frame is the number of the timeframe in which it is sent,
 * and a synchronization accepted after the frame sets the number of that
 * timeframe. An unprotected frame's header is the caller's to rewrite
 * until its RSDU is committed with its command, so before the command is
 * issued Core takes the TFC of the frame's timeframe as it numbers that
 * timeframe now, writes it into the `TFC` field where the header carries
 * one, and reports those octets touched in the header's region. The
 * channel is selected from the same number. A protected frame's header
 * and nonce are fixed at its acceptance and are not renumbered, and an
 * unprotected frame whose command is issued is the RAL's and keeps the
 * number it was committed with. Returns
 * 0, or nonzero where the RAL refused the report, which concludes the
 * action as a refused submission does.
 *
 * @param core The Core instance.
 * @param entry The transmission's schedule entry.
 * @return 0, or nonzero where the RAL refused the report.
 */
static int tx_renumber(struct rstx_core *core, struct rstx_core_entry *entry)
{
	struct rstx_ral_packet_buffer *pb = entry->packet->pb;
	uint64_t tfc = entry_timeframe_tfc(core, entry);
	struct hdr_layout lay;
	uint16_t fc;

	if (tfc == entry->tfc) {
		return 0;
	}
	entry->tfc = tfc;
	fc = (uint16_t)pb->rsdu[0] | (uint16_t)((uint16_t)pb->rsdu[1] << 8); /* bare: shift 8 */
	hdr_walk(fc, &lay);
	if (lay.tfc_off == 0u) {
		return 0;
	}
	(void)put_le(pb->rsdu, lay.tfc_off, tfc, RSTX_CORE_HDR_TFC_LEN);
	return rstx_ral_buffer_mark_touched(core->ral, pb, hdr_region(pb),
					    lay.tfc_off,
					    (uint16_t)(lay.tfc_off +
						       RSTX_CORE_HDR_TFC_LEN));
}

/**
 * @brief Mark an action as the one whose RAL command is outstanding, or undo
 *        the mark.
 *
 * Mark `entry` as the action whose RAL command is outstanding, or undo
 * the mark for a command the RAL refused. The mark is taken before the
 * command is issued because the RAL may close the lifecycle before the
 * command returns - a protected transmission it accepts with no nonce
 * ends ERROR_NONCE_REQUIRED once its ACCEPTED status has been delivered,
 * and one it cannot seal ERROR_ENCRYPTION_FAILED - and that end event
 * concludes the action as any other end event does. Only a refused
 * command leaves the action unsubmitted, for the refused submission to
 * conclude.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @param submitted True to take the mark, false to undo it for a refused
 *                  command.
 */
static void submit_mark(struct rstx_core *core, struct rstx_core_entry *entry,
			bool submitted)
{
	entry->submitted = submitted;
	/* A slot whose command the RAL took runs on the grid it was armed
	 * on, so its interval's end stays there through every later move,
	 * whether the move finds its action running or concluded; a
	 * refused command ran nothing. */
	entry->off_grid = submitted;
	core->ral_busy = submitted;
}

static int range_hold(struct rstx_core *core, struct rstx_core_entry *entry,
		      uint64_t reach, struct issue_now *now);

/**
 * @brief Submit an action's RAL command.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @return 0, 1 where the action is held until the RAL can tell its radio
 *         time ahead, or -1 where it could not be submitted and concludes.
 */
static int submit_entry(struct rstx_core *core, struct rstx_core_entry *entry)
{
	bool secured;
	int hold;

	/* A RAL in SLEEP is woken before anything is submitted to it
	 * (transmit step 6 and receive step 2). A wake it refuses leaves it
	 * in SLEEP, where it refuses the pairing read below, and that
	 * refusal concludes the action with no scheduling command issued. */
	(void)rstx_core_ral_awake(core);
	/*
	 * A protected reception's partition is the header the
	 * `frame_control` it was given describes, and a malformed one
	 * describes no header Core would admit: its declaration fails, so
	 * the reception concludes ERROR_RX_FAILED unscheduled. Judged once
	 * the wake is issued, as receive step 2 wakes the RAL before step 3
	 * declares, and before the channel write and the pairing this
	 * function makes, so the refusal writes no channel and declares
	 * nothing; a wake, and the pairing that follows it or that the
	 * sleep hold made, precede it. A reception given no parameters is
	 * judged as the `frame_control` 0 it reads as, and an unprotected
	 * one's partition does not read it.
	 */
	if (entry->kind == RSTX_CORE_ENTRY_RX && core->security_enabled &&
	    fc_format(entry->frame_control) != 0) {
		return -1;
	}
	/* A reception's channel is selected from the TFC of its timeframe
	 * as Core numbers that timeframe now, and a nonce committed with
	 * the command is built from the same; where the nonce is built
	 * and the header checked later, the hold and the TFC are read
	 * again there (on_rx_data, on_rx_end). An unprotected
	 * transmission's TFC is numbered the same way, in its header and
	 * for its channel, and a protected one keeps the TFC it was
	 * accepted with. */
	if (entry->kind == RSTX_CORE_ENTRY_RX) {
		entry->tfc = entry_timeframe_tfc(core, entry);
	} else if (!entry->secured && tx_renumber(core, entry) != 0) {
		return -1;
	}
	if (hop_apply(core, entry) != 0) {
		return -1;
	}
	/* The action's RAL command carries radio time derived from TREF, so
	 * TREF is paired since the RAL last left SLEEP before it is issued,
	 * and the action's instants are those of the most recent pairing,
	 * computed at its acceptance or since. Where Core cannot make that
	 * pairing it issues no radio time, and the action concludes with
	 * nothing submitted. */
	if (rstx_core_tref_pair(core) != 0) {
		return -1;
	}
	if (entry->kind == RSTX_CORE_ENTRY_TX) {
		struct rstx_ral_packet_buffer *pb = entry->packet->pb;
		struct rstx_ral_tx_params params = {
			.packet = pb,
			.tx_at = entry->target_radio,
			.packet_implicit_commit = true,
			.nonce_implicit_commit = true,
		};

		/*
		 * Core supplies the nonce it fixed at the frame's acceptance
		 * as the `nonce` parameter and commits it with the command,
		 * copied into memory Core leaves unchanged until the
		 * transmission's end event. Concurrent relays of one frame in
		 * the same slot therefore supply identical nonces and air
		 * identical protected octets.
		 */
		if (entry->secured) {
			memcpy(core->op_nonce, entry->nonce,
			       RSTX_RAL_CRYPTO_NONCE_LEN);
			params.nonce = core->op_nonce;
		}
		struct issue_now now = { .taken = false };

		hold = range_hold(core, entry, 0u, &now);
		if (hold != 0) {
			return hold;
		}
		submit_mark(core, entry, true);
		if (rstx_ral_tx_schedule(core->ral, &params) != 0) {
			submit_mark(core, entry, false);
			return -1;
		}
		return 0;
	}

	/*
	 * Before it issues `RAL_Rx_Schedule_Command`, Core declares the
	 * partition of the CorePacket's PacketBuffer: the unsecured one
	 * at the largest RSDU the buffer accepts, or while protection is
	 * on the header `frame_control` describes authenticated and
	 * `H + max_data_len` in all. Per action rather than left
	 * standing from the create: a transmission from the same
	 * CorePacket declares its own frame, so the partition a reception
	 * needs is not the one it would find. A declaration the RAL
	 * refuses fails the reception, which is not scheduled.
	 */
	struct hdr_layout expect;
	uint16_t rx_rsdu_length;
	uint64_t frame_timeout;

	hdr_walk(entry->frame_control, &expect);
	if (!rstx_core_regions_declare_rx(core, entry->packet, expect.size,
					  &secured, &rx_rsdu_length)) {
		return -1;
	}
	/*
	 * The `frame_timeout` is the on-air duration past the PTA of the
	 * largest PPDU the declaration accepts - an RSDU of the
	 * `rsdu_length` just declared, the MIC where the declaration is
	 * protected, and the FCS - which is what RAL_Time_Airtime_Command
	 * answers for that length, asked once the declaration has
	 * succeeded. A RAL that does not answer it SUCCESS leaves the
	 * reception without one, and the reception is not scheduled, as a
	 * declaration the RAL refuses is not.
	 */
	if (!ral_airtime_read(core, rx_rsdu_length, secured,
			      &frame_timeout)) {
		return -1;
	}

	/*
	 * `h` counts the largest frame the CorePacket accepts as the RAL
	 * answers its airtime, asked as `frame_timeout` is; a RAL that
	 * does not answer it leaves the window without its late bound, and
	 * the reception is not scheduled either.
	 */
	uint64_t frame_air;

	if (!rx_frame_air(core, rstx_core_buffer_room(core, entry->packet->pb),
			  &frame_air)) {
		return -1;
	}

	uint64_t slot_ticks = (uint64_t)entry->duration_tu * core->tu_size;
	uint64_t drift = rx_action_drift(core, entry, slot_ticks, frame_air);
	uint64_t late_room = rx_drift_room_late(core, slot_ticks, frame_air);
	uint64_t rx_span = rx_window_span(core, entry->discovery, slot_ticks,
					  drift < late_room ? drift : late_room,
					  core_tx_lead(core), frame_air);
	/*
	 * The early edge takes the same deviation term as the late edge,
	 * because the offset the window absorbs has no sign: a peer whose
	 * clock ran fast since the reference was confirmed transmits early
	 * by as much as one whose clock ran slow transmits late. The term
	 * is limited where the RAL could not arm the edge in time
	 * (rx_early_term), and each edge where it would leave the slot,
	 * the late edge also where its conclusion would take the next
	 * slot's arm.
	 */
	struct issue_now now = { .taken = false };
	uint64_t early = rx_early_term(core, entry, drift, &now);
	uint64_t early_room = rx_drift_room_early(core);
	uint64_t rx_early = (uint64_t)core->rx_guard +
			    (early < early_room ? early : early_room);

	/*
	 * A window that spans one wraparound period of the radio counter or
	 * more is not issued: the RAL reads the window from `rx_min_at` to
	 * the first instant at or after it carrying `rx_max_at`, so such a
	 * window would be armed a whole number of periods shorter. The
	 * reception is not scheduled, as one whose declaration fails is not.
	 */
	if (rx_span > core->radio_mask ||
	    rx_early > core->radio_mask - rx_span) {
		return -1;
	}
	struct rstx_ral_rx_params params = {
		/* The PacketBuffer of the action's own CorePacket, which is
		 * what the receive procedure says the `packet` parameter
		 * should be. */
		.packet = entry->packet->pb,
		.rx_min_at = rstx_core_mask_radio(core, entry->target_radio -
				rx_early),
		.rx_max_at = rstx_core_mask_radio(core,
				entry->target_radio + rx_span),
		/* The airtime the RAL answered above, for every reception
		 * whatever its window: a frame whose PTA is at `rx_max_at` is
		 * then received complete. */
		.frame_timeout = frame_timeout,
		.scan = false,
		.rsdu_trigger_count = 0,
	};
	/* The header's last octet: the one trigger index a protected
	 * reception requests. The RAL copies the set during the call. */
	uint16_t header_last;

	/*
	 * A protected reception's nonce is the receive procedure's: Core's
	 * own TFC and TUC where it holds a TFC and otherwise those the frame
	 * carries, the frame's seed and short source address and otherwise
	 * the command's `aux_sec` and `src_addr`. Where every value is known
	 * before the frame arrives - Core holds a TFC, and `frame_control`
	 * announces neither `Aux Sec` nor a short source address, whose
	 * values the command gives - Core builds it now into its nonce area
	 * and commits it with the command, requesting no data event, and
	 * checks the header once the RAL reports SUCCESS. Otherwise the
	 * reception requests the header's last octet, `H - 1`, as its
	 * trigger index and references Core's nonce area, and at the data
	 * event for that octet Core reads and checks the header, builds the
	 * nonce and commits it (`on_rx_data`). A reception needs no seed of
	 * this node's. An unprotected reception supplies no nonce and
	 * requests no trigger index: nothing of its frame is read before it
	 * concludes.
	 */
	entry->rx_early = rx_early;
	entry->secured = secured;
	entry->refused = false;
	entry->rx_own_time = secured && core->tfc_held;
	entry->rx_implicit = false;
	if (secured) {
		params.nonce = core->op_nonce;
		entry->rx_implicit = entry->rx_own_time &&
				     expect.aux_off == 0u &&
				     expect.src != RSTX_CORE_ADDR_MODE_SHORT &&
				     rx_nonce(entry, NULL, &expect,
					      core->op_nonce);
		params.nonce_implicit_commit = entry->rx_implicit;
		if (!entry->rx_implicit) {
			header_last = (uint16_t)(hdr_clear(entry->packet->pb) -
						 1u);
			params.rsdu_trigger_indexes = &header_last;
			params.rsdu_trigger_count = 1;
		}
	}
	hold = range_hold(core, entry, rx_early, &now);
	if (hold != 0) {
		return hold;
	}
	submit_mark(core, entry, true);
	if (rstx_ral_rx_schedule(core->ral, &params) != 0) {
		submit_mark(core, entry, false);
		return -1;
	}
	return 0;
}

/*
 * Taking a skip's permission to sleep the radio. The windows of permitted
 * skips accepted since the previous action are held for the action
 * scheduled next, each in turn (sleep_window); before that action is
 * submitted, Core sends the RAL to SLEEP once a window has begun and
 * wakes it at that window's W, the latest system tick that still leaves the action's
 * RAL command its target: the window's end or the instant the command
 * reaches back to (a transmission's lead, a reception's early edge),
 * whichever is earlier, less `wakeupDuration`, `radioSchedulingLead`
 * and the delivery the binding declares for its alarm
 * (sleep_wake_instant). The only instants Core can act at are its
 * commands and the RAL's events, so the two in between - the window's
 * start and W - come from the wake alarm the binding offers on the
 * system clock, which runs while the radio sleeps. A window too short to
 * sleep and wake in, one whose W has passed, or one whose wake alarm the
 * binding refuses to arm is not slept, Core arming W before it sleeps
 * the radio; a RAL a client slept that Core finds in SLEEP once the
 * window has begun is held to W as Core's own sleep is, and woken there
 * without CORE_Wakeup_Event, which marks only a sleep Core took during
 * the skip.
 */
enum {
	SLEEP_NONE = 0,
	SLEEP_WAIT_START = 1,
	SLEEP_ASLEEP = 2,
	/* The window's radio woken for a skip without the permission, its
	 * action still held to W. */
	SLEEP_WOKEN = 3,
	/* No window: the action is held until its target is in range. */
	SLEEP_WAIT_RANGE = 4,
};

static void dispatch(struct rstx_core *core);
static void sleep_windows_drop(struct rstx_core *core, int idx);

/**
 * @brief Conclude an action whose submission the RAL refused.
 *
 * A submission the RAL refused concludes the action, and the entry
 * goes on counting until its TU interval has ended, as any concluded
 * slot's does: an entry that has not run to completion cannot be
 * removed to make room for a new one. The entry is read in place and
 * what the end event needs is taken before it is emitted, since a
 * client answering it may schedule again, and an intake may retire the
 * entry and hand its slot to another.
 *
 * @param core The Core instance.
 * @param idx The action's index among the upcoming entries.
 */
static void conclude_refused(struct rstx_core *core, uint8_t idx)
{
	struct rstx_core_entry *entry = rstx_core_up_at(core, idx);
	rstx_core_handle_t handle = entry->handle;
	bool rx = entry->kind == RSTX_CORE_ENTRY_RX;

	if (rx) {
		retain_rx(core, entry, 0, &(struct rx_time_fields){ 0 }, false);
	}
	sleep_windows_drop(core, idx);
	up_conclude(core, idx);
	if (rx) {
		emit_rx_end(core, handle, RSTX_CORE_ERROR_RX_FAILED,
			    NULL, NULL);
	} else {
		emit_tx_end(core, handle, RSTX_CORE_ERROR_TX_FAILED);
	}
}

/** System ticks TREF's system tick can begin after its radio instant on
 * the frequency quotient, half a tick rounded up (sleep_wake_instant). */
#define RSTX_CORE_TREF_TICK_LAG_SYS 1u

/**
 * @brief A radio-tick interval in system ticks, rounded up.
 *
 * A radio-tick interval in system ticks, rounded up, so an instant it
 * is subtracted from lands no later than the radio one.
 *
 * @param core The Core instance.
 * @param ticks The interval in radio ticks.
 * @return The interval in system ticks.
 */
static uint64_t rad_to_sys_ceil(const struct rstx_core *core, uint64_t ticks)
{
	uint64_t f = core->port->system_time_freq_hz;
	uint64_t r = core->radio_freq_hz;

	if (core->rad_per_sys != 0u) {
		return (ticks + core->rad_per_sys - 1u) / core->rad_per_sys;
	}
	return ticks / r * f + ((ticks % r) * f + r - 1u) / r;
}

/**
 * @brief The wake instant W of a sleep window held for an action.
 *
 * W of a window held for an action: the window's end or, where the
 * action's RAL command reaches back before it, that instant.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @param win The entry carrying the window: the action's, or a gap's
 *        (sleep_window).
 * @return W, in system time.
 */
static rstx_system_instant_t sleep_wake_instant(struct rstx_core *core,
						const struct rstx_core_entry *entry,
						const struct rstx_core_entry *win)
{
	uint64_t reach;
	int64_t ahead;
	uint64_t lag;

	if (entry->kind == RSTX_CORE_ENTRY_TX) {
		reach = core_tx_lead(core);
	} else {
		/* A reception's early edge, from the guard alone: the drift
		 * term that edge takes never carries it before the slot's
		 * start, which is no earlier than the end of the window it
		 * follows, so wherever the term reaches back at all the
		 * window's end is the earlier and the term never moves W. */
		reach = (uint64_t)core->rx_guard;
	}
	/* The distance from the window's end to that instant in the period
	 * their system instants name: the action can lie any distance past
	 * the window, a gap and the start of a timeframe between them, and a
	 * signed difference over the counter alone reads one half a period
	 * or more past the end as lying before it. */
	ahead = rstx_core_radio_diff_near(core, win->sleep_e_radio,
			rstx_core_mask_radio(core, entry->target_radio - reach),
			(int64_t)(entry_target_sys(core, entry) -
				  win->sleep_e_sys) -
			rstx_core_rad_to_sys(core, (int64_t)reach));
	lag = (uint64_t)core->wakeup_ticks + (uint64_t)core->sched_lead;
	if (ahead < 0) {
		lag += (uint64_t)(-ahead);
	}
	/*
	 * Earlier still by the interval the binding declares its alarm's
	 * call may follow the instant it is armed for, since the wake is
	 * issued from that call. The window's end is a floor of TREF's
	 * system instant and the span (grid_sys), and the pairing after the
	 * wake places TREF's radio time where that system instant puts it
	 * (rstx_core_tref_correct), off where the radio counter had run it
	 * by the radio clock's drift since the most recent pair Core read.
	 * With an integer number of radio ticks
	 * per system tick TREF's system tick is the one containing it, so
	 * it begins no later than TREF; on the frequency quotient it is the
	 * tick nearest the extrapolation from the pairing, which begins up to
	 * half a tick after TREF, so W is taken a tick earlier there. W then
	 * falls no later than the radio instant it is computed for on
	 * either path.
	 */
	return win->sleep_e_sys -
	       (rstx_system_instant_t)rad_to_sys_ceil(core, lag) -
	       (rstx_system_instant_t)core->port->alarm_delivery_ticks -
	       ((core->rad_per_sys == 0u) ? RSTX_CORE_TREF_TICK_LAG_SYS : 0u);
}

/** System ticks TREF's system tick can lie before its radio instant on
 * the frequency quotient, a tick and a half rounded up (sleep_start_instant).
 */
#define RSTX_CORE_TREF_TICK_LEAD_SYS 2u

/**
 * @brief The system tick a sleep window begins at, predicted.
 *
 * The first system tick that begins no earlier than the window's start
 * on the slot grid, at the nominal ratio of the two clocks: what Core
 * takes the start at where the RAL is in `SLEEP` and serves no radio
 * time to read it from, which a radio clock deviating from the system
 * clock since the last pair moves. Where the RAL is awake Core reads
 * the start from its radio time instead (sleep_hold). The start is
 * taken from its radio instant through TREF as the
 * reference stands when Core asks, in the period of the counter its
 * floor in system time names. With an integer number of radio ticks per
 * system tick each tick begins at a radio instant the epoch-aligned
 * ratio names (rstx_core_sys_tick_anchor), so the tick is exact. On the
 * frequency quotient TREF's system tick lies up to a tick and a half
 * before its radio instant - a pair's reading anywhere inside the tick
 * it is paired with, and the tick nearest the extrapolation from it -
 * so the window's start through TREF rounded up is taken two ticks
 * later.
 *
 * @param core The Core instance.
 * @param entry The entry carrying the window (sleep_window).
 * @return The system tick.
 */
static rstx_system_instant_t sleep_start_instant(const struct rstx_core *core,
						 const struct rstx_core_entry *entry)
{
	int64_t x = rstx_core_radio_diff_near(core, core->tref_radio,
			entry->sleep_s_radio,
			(int64_t)(entry->sleep_s_sys - core->tref_sys));
	uint64_t u;
	int64_t up;

	if (core->rad_per_sys != 0u) {
		int64_t d = x + rstx_ral_compute_diff(
			rstx_core_mask_radio(core,
				(uint64_t)core->tref_sys * core->rad_per_sys),
			core->tref_radio, core->radio_tick_width);

		return core->tref_sys - (rstx_system_instant_t)
			rstx_core_floordiv(-d, (int64_t)core->rad_per_sys);
	}
	if (x >= 0) {
		up = (int64_t)rad_to_sys_ceil(core, (uint64_t)x);
	} else {
		u = (uint64_t)(-x);
		up = -(int64_t)(u / core->radio_freq_hz *
				core->port->system_time_freq_hz +
				u % core->radio_freq_hz *
				core->port->system_time_freq_hz /
				core->radio_freq_hz);
	}
	/* TREF lies the part of a tick nominal advances carried after its
	 * system time (`tref_sys_frac`), which moves the rounded-up start a
	 * tick on where it exceeds what the rounding added. */
	u = (x >= 0) ? (uint64_t)x : (uint64_t)(-x);
	u = u % core->radio_freq_hz * core->port->system_time_freq_hz %
	    core->radio_freq_hz;
	if (x >= 0 && u != 0u) {
		u = core->radio_freq_hz - u;
	}
	if (core->tref_sys_frac > u) {
		up++;
	}
	return core->tref_sys + (rstx_system_instant_t)up +
	       RSTX_CORE_TREF_TICK_LEAD_SYS;
}

/**
 * @brief The sleep window the action at @p idx is held for now.
 *
 * The windows of permitted skips accepted since the previous action are
 * held for the action scheduled next, in their order. A window pending
 * when a gap is scheduled - a timeframe start or a skip without the
 * permission - is carried by the gap's entry (rstx_core_schedule_timeframe,
 * rstx_core_schedule_skip), so one a timeframe start ends is slept and
 * woken ahead of that start, and the last window by the action itself.
 * The earliest of them still carried is the one the action is held for
 * now.
 *
 * @param core The Core instance.
 * @param idx The action's index among the upcoming entries.
 * @return The entry carrying the window, or NULL where none is left.
 */
static struct rstx_core_entry *sleep_window(struct rstx_core *core, int idx)
{
	struct rstx_core_entry *entry;

	for (int i = 0; i < idx; i++) {
		entry = rstx_core_up_at(core, (uint8_t)i);
		if ((entry->kind == RSTX_CORE_ENTRY_TIMEFRAME ||
		     entry->kind == RSTX_CORE_ENTRY_SKIP) &&
		    entry->has_sleep) {
			return entry;
		}
	}
	entry = rstx_core_up_at(core, (uint8_t)idx);
	return entry->has_sleep ? entry : NULL;
}

/**
 * @brief Give up the windows held for an action that concludes unrun.
 *
 * The windows gaps carry for the action at @p idx, which concludes
 * without being submitted, end with it as its own does: they are not
 * held for an action scheduled after it.
 *
 * @param core The Core instance.
 * @param idx The action's index among the upcoming entries.
 */
static void sleep_windows_drop(struct rstx_core *core, int idx)
{
	for (int i = idx - 1; i >= 0; i--) {
		struct rstx_core_entry *entry =
			rstx_core_up_at(core, (uint8_t)i);

		if (entry->kind == RSTX_CORE_ENTRY_TIMEFRAME ||
		    entry->kind == RSTX_CORE_ENTRY_SKIP) {
			entry->has_sleep = false;
		} else if (!entry->concluded) {
			break;
		}
	}
}

/**
 * @brief Put the RAL in SLEEP for Core's own sleep window.
 *
 * Core's own SLEEP command, its outcome captured, and TREF's pairing
 * cleared as a client's sleep clears it.
 *
 * @param core The Core instance.
 * @return 0, or -EIO where the RAL refused the sleep.
 */
static int ral_sleep(struct rstx_core *core)
{
	struct rstx_ral_event evt;

	rstx_core_cap_arm(core, RSTX_RAL_EVT_STATE_SLEEP_END);
	(void)rstx_ral_state_sleep(core->ral);
	if (!rstx_core_cap_take(core, &evt) ||
	    evt.state_sleep_end.command_status != RSTX_RAL_SUCCESS) {
		return -EIO;
	}
	sleep_observed(core);
	return 0;
}

/**
 * @brief The wake alarm's callback: begin a sleep window or end one.
 *
 * @param arg The Core instance the alarm was armed for.
 */
static void sleep_alarm(void *arg)
{
	struct rstx_core *core = arg;
	struct rstx_core_event evt = { .id = RSTX_CORE_EVT_WAKEUP };
	int idx;

	/* An alarm armed before an initialisation that failed reaches an
	 * instance that processes no command, and wakes nothing. */
	if (core->init_failed) {
		return;
	}
	if (core->sleep_state == SLEEP_WAIT_RANGE) {
		/* The held action's target has come in range: dispatch
		 * submits it. */
		core->sleep_state = SLEEP_NONE;
		dispatch(core);
		return;
	}
	if (core->sleep_state == SLEEP_WAIT_START ||
	    core->sleep_state == SLEEP_WOKEN) {
		/* The window has begun: dispatch takes the sleep. Or W has
		 * come for a radio already woken: dispatch submits the
		 * action, no wake executing it. */
		if (core->sleep_state == SLEEP_WOKEN) {
			int idx = up_first_action(core);
			struct rstx_core_entry *win =
				(idx >= 0) ? sleep_window(core, idx) : NULL;

			if (win != NULL) {
				win->has_sleep = false;
			}
		}
		core->sleep_state = SLEEP_NONE;
		dispatch(core);
		return;
	}
	if (core->sleep_state != SLEEP_ASLEEP) {
		return;
	}
	core->sleep_state = SLEEP_NONE;
	idx = up_first_action(core);
	if (idx >= 0) {
		struct rstx_core_entry *entry =
			rstx_core_up_at(core, (uint8_t)idx);
		struct rstx_core_entry *win = sleep_window(core, idx);

		if (win != NULL) {
			win->has_sleep = false;
		}
		/* The event is the wake of a sleep Core took during the
		 * skip, carrying the action it wakes for; the wake of a
		 * RAL its client slept, which Core held to W without
		 * sleeping it, emits none. A wake the RAL refuses
		 * concludes that action, since nothing can be submitted to
		 * a RAL in SLEEP. */
		if (rstx_core_ral_awake(core) == 0) {
			if (!core->sleep_adopted) {
				evt.wakeup.command_handle = entry->handle;
				rstx_core_emit(core, &evt);
			}
		} else {
			conclude_refused(core, (uint8_t)idx);
		}
	}
	dispatch(core);
}

/**
 * @brief Whether the first action's submission waits on its sleep window.
 *
 * Whether the first action's submission waits on its sleep window.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @param win The entry carrying the window it is held for now
 *        (sleep_window).
 * @return True where the submission waits.
 */
static bool sleep_hold(struct rstx_core *core, struct rstx_core_entry *entry,
		       struct rstx_core_entry *win)
{
	const struct rstx_core_port *port = core->port;
	rstx_system_instant_t now;
	rstx_system_instant_t start;
	rstx_system_instant_t w;
	bool adopted;

	/* A window being waited for or slept holds the action; no intake
	 * wakes the RAL inside it to read radio time. */
	if (core->sleep_state != SLEEP_NONE &&
	    core->sleep_handle == entry->handle) {
		return true;
	}
	if (port->alarm_set == NULL) {
		goto no_sleep;
	}
	w = sleep_wake_instant(core, entry, win);
	now = rstx_core_system_now(core);
	/*
	 * Whether the window has begun, and the instant Core takes it at,
	 * now where it has. Where the RAL is awake Core reads
	 * its radio time and takes the window as begun once that time has
	 * reached the window's start on the slot grid, so a skip without
	 * the permission before the window is never slept, whatever the
	 * radio clock's rate against the system clock; otherwise it holds
	 * the action on the alarm, armed for the remainder converted at the
	 * nominal ratio and rounded up, and reads again there. A window
	 * whose W does not fall after that instant is not slept - one too
	 * short to sleep and wake in, and one whose W has passed - and nor
	 * is one whose radio time the RAL does not serve. A RAL in `SLEEP`
	 * has no radio time to read, and the window's start is taken at the
	 * system tick sleep_start_instant() gives.
	 */
	if (!rstx_core_ral_asleep(core)) {
		rstx_ral_instant_t radio_now;
		int64_t rem;

		if (rstx_core_tref_pair(core) != 0 ||
		    rstx_core_radio_now(core, &radio_now) != 0) {
			goto no_sleep;
		}
		rem = rstx_core_radio_diff_near(core, radio_now,
				win->sleep_s_radio,
				(int64_t)(win->sleep_s_sys - now));
		start = (rem > 0) ? now + (rstx_system_instant_t)
			rad_to_sys_ceil(core, (uint64_t)rem) : now;
	} else {
		start = sleep_start_instant(core, win);
		if ((int64_t)(start - now) < 0) {
			start = now;
		}
	}
	if ((int64_t)(w - start) <= 0) {
		goto no_sleep;
	}
	if ((int64_t)(start - now) > 0) {
		if (port->alarm_set(port, start, sleep_alarm,
				    core) != 0) {
			goto no_sleep;
		}
		core->sleep_state = SLEEP_WAIT_START;
		core->sleep_handle = entry->handle;
		return true;
	}
	/*
	 * The window has begun. Its wake is armed before the radio sleeps,
	 * so a binding that refuses the alarm leaves the radio awake and
	 * the window unslept rather than slept and woken again with no
	 * event, and a sleep the RAL refuses takes the alarm back. A RAL
	 * the client has slept is the window's sleep: Core holds it to W
	 * and wakes it there, as it would have its own, but emits no
	 * CORE_Wakeup_Event for it: the event marks the wake of a sleep
	 * Core took during the skip, and Core took none.
	 */
	if (port->alarm_set(port, w, sleep_alarm, core) != 0) {
		goto no_sleep;
	}
	adopted = rstx_core_ral_asleep(core);
	if (!adopted && ral_sleep(core) != 0) {
		port->alarm_cancel(port);
		goto no_sleep;
	}
	core->sleep_state = SLEEP_ASLEEP;
	core->sleep_adopted = adopted;
	core->sleep_handle = entry->handle;
	core->sleep_w = w;
	return true;

no_sleep:
	win->has_sleep = false;
	core->sleep_state = SLEEP_NONE;
	return false;
}

/**
 * @brief Whether an action's command waits until the RAL can tell its
 *        radio time ahead.
 *
 * The RAL judges the radio time a schedule command names - `tx_at`,
 * `rx_min_at` - against its own sample of the current radio time over
 * the counter's width, so one half a period or more ahead is refused as
 * in the past and one a period or more ahead names an instant a period
 * early. Core measures that instant, the slot's target less @p reach,
 * against the RAL's current radio time when it would issue the command,
 * in the period of the counter the slot's system instant names, and
 * issues the command at once wherever it lies less than half a period
 * ahead. An instant already behind the RAL's radio time is one the RAL
 * would refuse as late, and one half a period or more behind it would
 * read as ahead and perform a period after its slot, so Core issues
 * nothing for it and the action concludes. Otherwise it holds the
 * action on its wake alarm, armed for the
 * system tick at which the instant will, at the nominal ratio, lie less
 * than half a period ahead, and measures again there, so a radio clock
 * running slow of the system clock holds it once more for what is left.
 * Where it would hold and the binding offers no alarm or refuses to arm
 * it, or where half a period less one radio tick and less one system
 * tick is shorter than the action lead (rstx_core_action_lead), so no release can leave the
 * command both in range and the lead the action needs, the action
 * concludes with nothing issued.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @param reach Radio ticks the command's instant lies before the
 *        slot's target: 0 for `tx_at`, the early edge for `rx_min_at`.
 * @param now The reading the command is measured against, taken here
 *        unless the early edge's limit took it.
 * @return 0 where the command is issued now, 1 where the action is held,
 *         -1 where it concludes.
 */
static int range_hold(struct rstx_core *core, struct rstx_core_entry *entry,
		      uint64_t reach, struct issue_now *now)
{
	const struct rstx_core_port *port = core->port;
	rstx_system_instant_t now_sys;
	int64_t half;
	int64_t ahead;

	issue_now_take(core, now);
	if (now->err != 0) {
		/* No radio time to measure against: the RAL judges it. */
		return 0;
	}
	now_sys = now->sys;
	ahead = rstx_core_radio_diff_near(core, now->radio,
			entry->target_radio,
			(int64_t)(entry_target_sys(core, entry) - now_sys)) -
		(int64_t)reach;
	half = rstx_core_half_window(core);
	if (ahead < 0) {
		return -1;
	}
	if (ahead < half) {
		return 0;
	}
	if (half - 1 - (int64_t)rstx_core_sys_tick_ticks(core) <
	    (int64_t)rstx_core_action_lead(core) ||
	    port->alarm_set == NULL ||
	    port->alarm_set(port, now_sys + (rstx_system_instant_t)
			    rad_to_sys_ceil(core,
					    (uint64_t)(ahead - (half - 1))),
			    sleep_alarm, core) != 0) {
		return -1;
	}
	core->sleep_state = SLEEP_WAIT_RANGE;
	core->sleep_handle = entry->handle;
	return 1;
}

/**
 * @brief Follow a window being slept to where a move of the grid put it.
 *
 * @param core The Core instance.
 */
static void sleep_moved(struct rstx_core *core)
{
	const struct rstx_core_port *port = core->port;
	struct rstx_core_entry *entry;
	struct rstx_core_entry *win;
	rstx_system_instant_t w;
	int idx = up_first_action(core);

	if (idx < 0) {
		return;
	}
	entry = rstx_core_up_at(core, (uint8_t)idx);
	win = sleep_window(core, idx);
	if (win == NULL) {
		return;
	}
	rstx_core_calibration_refresh(core);
	w = sleep_wake_instant(core, entry, win);
	if (w == core->sleep_w) {
		return;
	}
	port->alarm_cancel(port);
	if (core->sleep_state == SLEEP_ASLEEP &&
	    (int64_t)(sleep_start_instant(core, win) -
		      rstx_core_system_now(core)) > 0) {
		/* The moved window has not begun: the radio is woken and the
		 * hold slept again from the moved start. A radio already woken
		 * for a skip without the permission is held awake to the moved
		 * W. A wake the RAL refuses here concludes the action it was
		 * issued for, as one refused at W does: nothing can be
		 * submitted to a RAL in SLEEP. */
		core->sleep_state = SLEEP_NONE;
		if (rstx_core_ral_awake(core) != 0) {
			conclude_refused(core, (uint8_t)idx);
		}
		dispatch(core);
		return;
	}
	core->sleep_w = w;
	if ((int64_t)(w - rstx_core_system_now(core)) <= 0 ||
	    port->alarm_set(port, w, sleep_alarm, core) != 0) {
		sleep_alarm(core);
	}
}

/*
 * The hold re-evaluated at the end of a command. A window that has not
 * begun waits on an alarm armed for its start as it stood, and a
 * reference a command established since moves the window with the grid:
 * the alarm is armed again for the start, and W, as the command leaves
 * them, and a window the move has begun is slept at once. A window being
 * slept that the move puts ahead again is woken, with no event, and
 * slept from its moved start; one the move leaves begun is held to its
 * moved W, the radio staying in SLEEP, since no command wakes it to
 * read radio time.
 */
void rstx_core_sleep_resume(struct rstx_core *core)
{
	/* An action held until its target is in range is judged again
	 * from the grid as the command leaves it. */
	if (core->sleep_state == SLEEP_WAIT_RANGE) {
		core->port->alarm_cancel(core->port);
		core->sleep_state = SLEEP_NONE;
		dispatch(core);
		return;
	}
	if (core->sleep_state == SLEEP_WAIT_START) {
		core->port->alarm_cancel(core->port);
		core->sleep_state = SLEEP_NONE;
		dispatch(core);
	} else if (core->sleep_state == SLEEP_ASLEEP ||
		   core->sleep_state == SLEEP_WOKEN) {
		sleep_moved(core);
	}
}

/**
 * @brief End the sleep window an action is holding.
 *
 * End the window the action `handle` is holding, waking the RAL
 * without an event where the window is slept.
 *
 * @param core The Core instance.
 * @param handle The action's command handle.
 */
static void sleep_end_for(struct rstx_core *core, rstx_core_handle_t handle)
{
	if (core->sleep_state == SLEEP_NONE || core->sleep_handle != handle) {
		return;
	}
	core->port->alarm_cancel(core->port);
	if (core->sleep_state == SLEEP_ASLEEP) {
		(void)rstx_core_ral_awake(core);
	}
	core->sleep_state = SLEEP_NONE;
}

/**
 * @brief Submit the first queued action if the RAL is free.
 *
 * Submit the first queued action if the RAL is free. Reentrancy-safe:
 * Core commands issued from event callbacks reach this with in_dispatch
 * set and return immediately; the outer loop picks up new entries.
 *
 * @param core The Core instance.
 */
static void dispatch(struct rstx_core *core)
{
	if (core->in_dispatch) {
		return;
	}
	core->in_dispatch = true;
#ifdef CONFIG_READYSTX_CORE_DISPATCH_DIAG
	/* Depth of the loop that actually runs, so the guard above holds it
	 * at 1 (CONFIG_READYSTX_CORE_DISPATCH_DIAG). */
	core->dispatch_depth++;
	if (core->dispatch_depth > core->dispatch_depth_max) {
		core->dispatch_depth_max = core->dispatch_depth;
	}
#endif

	while (!core->ral_busy) {
		int idx = up_first_action(core);
		struct rstx_core_entry *entry;
		struct rstx_core_entry *win;
		bool held;
		int hold;

		if (idx < 0) {
			/* Only timeframe markers and concluded slots
			 * queued: nothing to submit, and each retires at
			 * the intake that finds its interval ended. */
			break;
		}
		entry = rstx_core_up_at(core, (uint8_t)idx);
		if (!entry->prepared) {
			/* A transmission whose accepting call is still in
			 * the status that accepted it: that call prepares it
			 * and dispatches it afterwards (tx_prepare). */
			break;
		}
		/* The calibrations the action is judged and sized with -
		 * its sleep window's wake, its range, its window - are read
		 * again, the RAL having no command outstanding here. */
		rstx_core_calibration_refresh(core);
		/* Each window held for the action, in turn: one not slept
		 * is given up and the next one judged. */
		held = false;
		while ((win = sleep_window(core, idx)) != NULL) {
			if (sleep_hold(core, entry, win)) {
				held = true;
				break;
			}
		}
		if (held) {
			break;
		}
		/* An action held until the RAL can tell its radio time
		 * ahead waits on the alarm armed for it. */
		if (core->sleep_state == SLEEP_WAIT_RANGE &&
		    core->sleep_handle == entry->handle) {
			break;
		}
		hold = submit_entry(core, entry);
		if (hold == 0) {
			/* The RAL command is outstanding, or it closed before
			 * returning and its end event concluded the action,
			 * which leaves the RAL free for the next one. */
			continue;
		}
		if (hold > 0) {
			break;
		}

		conclude_refused(core, (uint8_t)idx);
	}
#ifdef CONFIG_READYSTX_CORE_DISPATCH_DIAG
	core->dispatch_depth--;
#endif
	core->in_dispatch = false;
}

/* ------------------------------------------------------------------ */
/* RAL event sink                                                      */
/* ------------------------------------------------------------------ */

/**
 * @brief Conclude the submitted transmission at the RAL's end event.
 *
 * @param core The Core instance.
 * @param ral_status The status the RAL's end event carried.
 */
static void on_tx_end(struct rstx_core *core, enum rstx_ral_status ral_status)
{
	int idx = up_first_action(core);
	struct rstx_core_entry *entry;

	if (idx < 0) {
		return;
	}
	entry = rstx_core_up_at(core, (uint8_t)idx);
	if (entry->kind != RSTX_CORE_ENTRY_TX || !entry->submitted) {
		return;
	}

	struct rstx_core_entry done = *entry;
	enum rstx_core_status status;

	/* The lifecycle closes here; the entry retires when its TU
	 * interval has ended, a cancellation's included, whose remainder
	 * is a skip the capacity counts and the configuration freeze holds
	 * to its end. */
	up_conclude(core, (uint8_t)idx);
	if (ral_status == RSTX_RAL_CANCELLED) {
		record_cancelled_remainder(core, &done);
	}
	core->ral_busy = false;

	/* SUCCESS from SUCCESS, CANCELLED from CANCELLED, and
	 * ERROR_TX_FAILED from every other status the RAL
	 * reports. */
	switch (ral_status) {
	case RSTX_RAL_SUCCESS:
		status = RSTX_CORE_SUCCESS;
		break;
	case RSTX_RAL_CANCELLED:
		status = RSTX_CORE_CANCELLED;
		break;
	default:
		status = RSTX_CORE_ERROR_TX_FAILED;
		break;
	}
	/* The TX handle retires with this event. */
	emit_tx_end(core, done.handle, status);
	dispatch(core);
}

/**
 * @brief Conclude the submitted reception at the RAL's end event.
 *
 * @param core The Core instance.
 * @param ral_evt The RAL's end event.
 */
static void on_rx_end(struct rstx_core *core,
		      const struct rstx_ral_event *ral_evt)
{
	int idx = up_first_action(core);
	struct rstx_core_entry *entry;

	if (idx < 0) {
		return;
	}
	entry = rstx_core_up_at(core, (uint8_t)idx);
	if (entry->kind != RSTX_CORE_ENTRY_RX || !entry->submitted) {
		return;
	}

	struct rstx_core_entry done = *entry;
	struct rstx_core_packet *packet = NULL;
	enum rstx_core_status status;
	rstx_ral_instant_t t_rx = 0;
	struct rx_time_fields time = { 0 };
	/* What this reception delivered: the buffer's `rsdu_length`, which
	 * a reception concluding SUCCESS sets to the RSDU it delivered
	 * before the event that hands the buffer back, and which is read
	 * once, here, on that conclusion alone. */
	uint16_t delivered = 0;
	uint8_t *was_data = NULL;
	uint16_t was_len = 0;

	/* As for a transmission: the lifecycle closes here and the entry
	 * retires at its interval's end, a cancelled one's included. A
	 * reception Core itself cancelled to refuse its frame was not
	 * cancelled by a client: it concludes as a failed reception does,
	 * and leaves no remainder. */
	up_conclude(core, (uint8_t)idx);
	if (ral_evt->rx_schedule_end.command_status == RSTX_RAL_CANCELLED &&
	    !done.refused) {
		record_cancelled_remainder(core, &done);
	}
	core->ral_busy = false;

	switch (ral_evt->rx_schedule_end.command_status) {
	case RSTX_RAL_SUCCESS:
		t_rx = ral_evt->rx_schedule_end.t_rx;
		delivered = done.packet->pb->rsdu_length;
#ifdef CONFIG_READYSTX_CORE_TIMING_DIAG
		/* Timing diagnostics (CONFIG_READYSTX_CORE_TIMING_DIAG):
		 * signed offset of the reception's PTA from the PTA
		 * expected, the slot start plus coreTxOffset, in radio
		 * ticks, logged at the RAL's SUCCESS before Core validates
		 * the frame. Diagnostics only -- the Core
		 * API never exposes radio time. */
		RSTX_LOG_INF("rx slot=%u off=%lld", done.start_tuc,
			     (long long)rstx_ral_compute_diff(
					done.target_radio, t_rx,
					core->radio_tick_width));
#endif
		/*
		 * The received RSDU has to be made readable before it is
		 * parsed, region by region (see rx_make_readable): octets
		 * Core cannot read fail the reception for the same reason a
		 * header that does not parse does.
		 */
		/* What the CorePacket designates when the command was
		 * accepted, which a reception that does not succeed leaves it
		 * designating: the walk points it at the payload before the
		 * header check after SUCCESS can refuse the frame. */
		was_data = done.packet->data;
		was_len = done.packet->data_len;
		if (rx_make_readable(core, done.packet->pb, delivered) != 0) {
			status = RSTX_CORE_ERROR_RX_FAILED;
			time.has_tuc = false;
			time.has_tfc = false;
		} else {
			int parsed = rx_parse(core, done.packet, &time,
					      delivered, done.secured);

			/* A reception whose nonce was committed with its
			 * command requested no data event, so its header is
			 * checked here, once the RAL has reported SUCCESS,
			 * and a frame it refuses concludes as one the walk
			 * refused. */
			if (parsed == 0 && done.rx_implicit) {
				struct hdr_layout lay;

				/* Whether Core holds a TFC, and the TFC of
				 * the reception's timeframe, as they stand
				 * when the header is checked. */
				done.rx_own_time = core->tfc_held;
				done.tfc = entry_timeframe_tfc(core, &done);
				hdr_walk(done.frame_control, &lay);
				if (!rx_header_admitted(&done,
							done.packet->pb->rsdu,
							&lay)) {
					parsed = -EPROTO;
				}
			}
			if (parsed == 0) {
				status = RSTX_CORE_SUCCESS;
				packet = done.packet;
			} else {
				/* A truncated header, a frame of another
				 * format or another network, or one too
				 * short to announce either: a frame that
				 * arrived and is unusable, which is
				 * ERROR_RX_FAILED whatever made it so. A
				 * RSDU the buffer could not make readable
				 * never reaches here: that failure is
				 * answered by the branch above. The end
				 * event carries no time field of it, and a
				 * synchronization from the reception is
				 * refused for its end. The source the walk
				 * read is reported as none, the source
				 * fields being valid only on SUCCESS. */
				status = RSTX_CORE_ERROR_RX_FAILED;
				time.has_tuc = false;
				time.has_tfc = false;
				time.src_addr_mode = RSTX_CORE_ADDR_MODE_NONE;
				time.src_addr = 0;
				done.packet->data = was_data;
				done.packet->data_len = was_len;
			}
		}
		break;
	/*
	 * The two RAL statuses that say no frame was received in the
	 * window are ERROR_DETECTION_TIMEOUT; ERROR_PTA_TIMEOUT is what
	 * the RAL reports for a frame detected with its PTA past the
	 * window's late edge. A frame that arrived and did not complete
	 * inside `frame_timeout`, ERROR_FRAME_TIMEOUT, is a failed
	 * reception and falls to the default below.
	 */
	case RSTX_RAL_ERROR_DETECTION_TIMEOUT:
	case RSTX_RAL_ERROR_PTA_TIMEOUT:
		status = RSTX_CORE_ERROR_DETECTION_TIMEOUT;
		break;
	/*
	 * A reception a client cancelled ends CANCELLED. One Core cancelled
	 * because it could not read the header or commit the nonce of the
	 * frame arriving into it ends ERROR_RX_FAILED and yields no
	 * CorePacket; `time` stays the zeroed initialiser, so nothing of the
	 * frame is retained.
	 */
	case RSTX_RAL_CANCELLED:
		status = done.refused ? RSTX_CORE_ERROR_RX_FAILED :
					RSTX_CORE_CANCELLED;
		break;
	/*
	 * Every other status is a frame that arrived unusable or a window the
	 * RAL never armed: ERROR_RX_FAILED. That includes a frame that did not
	 * complete inside its frame deadline (ERROR_FRAME_TIMEOUT), a frame of
	 * a length the reception does not accept (ERROR_FRAME_REJECTED), a
	 * protected reception whose tag did not verify
	 * (ERROR_NOT_AUTHENTICATED), one whose cipher failed
	 * (ERROR_DECRYPTION_FAILED) and one given no nonce
	 * (ERROR_NONCE_REQUIRED, which this Core never meets: every protected
	 * reception it submits references its nonce area). Nothing of such a
	 * reception is retained: `time` is still the zeroed initialiser.
	 */
	default:
		status = RSTX_CORE_ERROR_RX_FAILED;
		break;
	}
	retain_rx(core, &done, t_rx, &time, status == RSTX_CORE_SUCCESS);
	emit_rx_end(core, done.handle, status, packet, &time);
	dispatch(core);
}

/**
 * @brief Check a protected reception's header at its data event and commit its
 *        nonce.
 *
 * The data event of a protected reception's header: the header's last
 * octet has arrived, so Core reads the header with
 * `RAL_Buffer_Ensure_Available_Command`, checks it and builds the nonce
 * from it into the area the reception's `nonce` parameter references,
 * and commits it with `RAL_Nonce_Commit_Command`. The check is the
 * receive procedure's, at this event since the reception requested one:
 * the frame is refused where its Frame Control field differs from
 * `frame_control`, where Core holds a TFC and the frame carries a TFC or
 * TUC other than its own, where a value the nonce needs is neither in
 * the frame nor available to Core, and where Core cannot read the header
 * or commit the nonce. Nothing else of the frame is acted on here: the
 * RAL guarantees nothing of the octets until the reception concludes
 * SUCCESS.
 *
 * Core refuses a frame by cancelling the reception, which then ends
 * ERROR_RX_FAILED: a reception whose nonce is never committed would hold
 * its arrived frame with its lifecycle open for a commit nobody issues,
 * and Core's next action waits on that reception's end event.
 *
 * @param core The Core instance.
 * @param rsdu_index The RSDU index the data event reports.
 */
static void on_rx_data(struct rstx_core *core, uint16_t rsdu_index)
{
	int idx = up_first_action(core);
	struct rstx_core_entry *entry;
	struct rstx_ral_packet_buffer *pb;
	struct hdr_layout lay;
	uint16_t header;

	if (idx < 0) {
		return;
	}
	entry = rstx_core_up_at(core, (uint8_t)idx);
	if (entry->kind != RSTX_CORE_ENTRY_RX || !entry->submitted ||
	    !entry->secured) {
		return;
	}
	pb = entry->packet->pb;
	header = hdr_clear(pb);
	if ((uint32_t)rsdu_index + 1u != header) {
		return;
	}
	/* The nonce is built, and the header checked, here, so whether Core
	 * holds a TFC and the TFC of the reception's timeframe are read
	 * here. */
	entry->rx_own_time = core->tfc_held;
	entry->tfc = entry_timeframe_tfc(core, entry);
	hdr_walk(entry->frame_control, &lay);
	if (rstx_ral_buffer_ensure_available(core->ral, pb, hdr_region(pb), 0,
					     header) == 0 &&
	    rx_header_admitted(entry, pb->rsdu, &lay) &&
	    rx_nonce(entry, pb->rsdu, &lay, core->op_nonce) &&
	    rstx_ral_nonce_commit(core->ral) == 0) {
		return;
	}
	entry->refused = true;
	(void)rstx_ral_cancel(core->ral);
}

/**
 * @brief The RAL event sink Core registers.
 *
 * @param ral The RAL instance that emitted the event.
 * @param event The event.
 * @param user_data The Core instance.
 */
static void ral_event_sink(struct rstx_ral *ral,
			   const struct rstx_ral_event *event, void *user_data)
{
	struct rstx_core *core = user_data;

	(void)ral;
	/* The registration a failed initialisation gave back can be this
	 * instance's own from before it, and then the RAL still delivers
	 * here: an instance that processes no command takes nothing. */
	if (core->init_failed) {
		return;
	}
	if (core->cap.armed && event->id == core->cap.want) {
		core->cap.evt = *event;
		core->cap.got = true;
		core->cap.armed = false;
		return;
	}
	switch (event->id) {
	case RSTX_RAL_EVT_TX_SCHEDULE_END:
		on_tx_end(core, event->tx_schedule_end.command_status);
		break;
	case RSTX_RAL_EVT_RX_SCHEDULE_END:
		on_rx_end(core, event);
		break;
	case RSTX_RAL_EVT_RX_DATA_AVAILABLE:
		on_rx_data(core, event->rx_data_available.rsdu_index);
		break;
	case RSTX_RAL_EVT_STATE_SLEEP_END:
		if (event->state_sleep_end.command_status == RSTX_RAL_SUCCESS) {
			sleep_observed(core);
		}
		break;
	case RSTX_RAL_EVT_STATE_WAKEUP_END:
		/* A wake a client issued; Core's own is captured and
		 * observed where it is issued (rstx_core_ral_awake). */
		if (event->state_wakeup_end.command_status ==
		    RSTX_RAL_SUCCESS) {
			/* TREF is paired again after the wake. */
			(void)rstx_core_tref_pair(core);
			/* It ends a slept window: the held action is
			 * submitted at once, and Core, having woken
			 * nothing, emits no event. */
			if (core->sleep_state == SLEEP_ASLEEP) {
				int idx = up_first_action(core);
				struct rstx_core_entry *win = (idx >= 0) ?
					sleep_window(core, idx) : NULL;

				sleep_end_for(core, core->sleep_handle);
				if (win != NULL) {
					win->has_sleep = false;
				}
				dispatch(core);
			}
		}
		break;
	default:
		/* Intake statuses, cancel ends, buffer events: consumed
		 * internally; Core is the RAL sink. */
		break;
	}
}

/* ------------------------------------------------------------------ */
/* Instance lifecycle                                                  */
/* ------------------------------------------------------------------ */

/**
 * @brief Read one RAL configuration attribute through its command and end
 *        event.
 *
 * One read of the RAL Configuration Service, through the command and the
 * end event the capture sink takes, so a value reaches Core only as the
 * service answered it. Used at initialisation, and again for the three
 * quantities that carry a calibration (rstx_core_calibration_refresh)
 * where the RAL has no command outstanding: a Get is refused while the
 * RAL is ACTIVE, which is the state Core translates from. Every other
 * attribute read this way is a read-only property of the binding, fixed
 * for the RAL instance's life, so the answer read at initialisation is
 * the answer; `phyTxRmarkerOffset` and `phyRxRmarkerOffset` are
 * writable, and `phyDetectionInterval` counts the second, so those three
 * are read again.
 *
 * @param core The Core instance.
 * @param attribute The attribute read.
 * @param value Set to the value read.
 * @return True where the RAL answered SUCCESS.
 */
static bool ral_attr_read_wide(struct rstx_core *core,
			       enum rstx_ral_conf_attr attribute,
			       uint64_t *value)
{
	struct rstx_ral_event evt;

	rstx_core_cap_arm(core, RSTX_RAL_EVT_CONF_GET_END);
	(void)rstx_ral_conf_get(core->ral, attribute);
	if (!rstx_core_cap_take(core, &evt) ||
	    evt.conf_get_end.command_status != RSTX_RAL_SUCCESS) {
		return false;
	}
	*value = evt.conf_get_end.value;
	return true;
}

/**
 * @brief Read a RAL attribute whose value fits 32 bits.
 *
 * As ral_attr_read_wide, for every attribute Core reads but
 * `phyDetectionInterval`, the one of them whose value can pass 32 bits.
 *
 * @param core The Core instance.
 * @param attribute The attribute read.
 * @param value Set to the value read.
 * @return True where the RAL answered SUCCESS.
 */
static bool ral_attr_read(struct rstx_core *core,
			  enum rstx_ral_conf_attr attribute,
			  rstx_ral_conf_value_t *value)
{
	uint64_t wide;

	if (!ral_attr_read_wide(core, attribute, &wide)) {
		return false;
	}
	*value = (rstx_ral_conf_value_t)wide;
	return true;
}

/**
 * @brief Read a frame's airtime through RAL_Time_Airtime_Command.
 *
 * The on-air duration from the PTA to the end of a PPDU carrying an RSDU
 * of `rsdu_length`, protected or not, as the RAL Time Service answers it,
 * captured from the command's synchronous end event as an attribute read
 * is.
 *
 * @param core The Core instance.
 * @param rsdu_length The RSDU length asked about.
 * @param protected_frame Whether the frame asked about is protected.
 * @param duration Set to the duration where the RAL answered SUCCESS.
 * @return False where the RAL did not answer SUCCESS.
 */
static bool ral_airtime_read(struct rstx_core *core, uint16_t rsdu_length,
			     bool protected_frame, uint64_t *duration)
{
	struct rstx_ral_event evt;

	rstx_core_cap_arm(core, RSTX_RAL_EVT_TIME_AIRTIME_END);
	(void)rstx_ral_time_airtime(core->ral, rsdu_length, protected_frame);
	if (!rstx_core_cap_take(core, &evt) ||
	    evt.time_airtime_end.command_status != RSTX_RAL_SUCCESS) {
		return false;
	}
	*duration = evt.time_airtime_end.duration;
	return true;
}

int rstx_core_init(struct rstx_core *core, struct rstx_ral *ral,
		   const struct rstx_core_port *port,
		   rstx_core_event_cb_t event_cb, void *user_data)
{
	rstx_ral_event_cb_t prev_ral_cb;
	void *prev_ral_user_data;
	rstx_ral_conf_value_t freq;
	rstx_ral_conf_value_t width;
	rstx_ral_conf_value_t phy_max;
	rstx_ral_conf_value_t margin;
	rstx_ral_conf_value_t nonce_size;

	/* Arguments the reads below dereference or divide by; a port with
	 * no system time source is refused here. */
	if (core == NULL || ral == NULL || ral->port == NULL ||
	    port == NULL || port->system_time_now == NULL ||
	    port->system_time_freq_hz == 0) {
		return -EINVAL;
	}
	/* An instance the RAL's events go to, with a RAL command
	 * outstanding or the RAL in SLEEP for a window it holds, is refused
	 * before it is cleared: the registration a refusal gives back is
	 * this instance, which the action's end event, or the wake at W of
	 * the window, must still find as it was. A RAL that is ACTIVE would
	 * refuse the reads below anyway. */
	if (ral->user_data == core &&
	    (core->ral_busy || core->sleep_state == SLEEP_ASLEEP)) {
		return -EIO;
	}
	memset(core, 0, sizeof(*core));
	/* Protection off and no key written: a new protection epoch. */
	rstx_core_security_epoch_next(core);
	/* Every slot of the upcoming schedule free, in index order. */
	for (uint8_t i = 0; i < RSTX_CORE_UPCOMING_CAP; i++) {
		core->up_order[i] = i;
	}
	core->ral = ral;
	core->port = port;
	core->event_cb = event_cb;
	core->user_data = user_data;

	/* Core owns the RAL event sink. struct rstx_ral is exposed for
	 * static allocation; the sink registration belongs to the
	 * layer directly above the RAL. Kept, because the read below
	 * can refuse and an init that fails owns nothing. */
	prev_ral_cb = ral->event_cb;
	prev_ral_user_data = ral->user_data;
	ral->event_cb = ral_event_sink;
	ral->user_data = core;

	core->rad_per_sys = port->radio_ticks_per_system_tick;

	/* Waking the radio is the upper layer's move: init issues no RAL
	 * state command, works on a RAL in SLEEP (the Configuration
	 * Service answers there) and leaves one already woken awake. */

	/*
	 * The RAL's quantities Core computes with, read through the RAL
	 * Configuration Service as the layer above the RAL reads them:
	 * `radioTimeFrequency` for every radio-to-system conversion
	 * (core-overview.md), and eight more the Configuration Service
	 * serves beside it, the transmit and receive calibrations being read
	 * below - the counter width every radio instant is formed and ordered
	 * within, the scheduling lead and the detection interval a discovery
	 * window's scan tail is sized from, the wake-up time a sleep Core
	 * takes is timed against, what precedes the PTA on air, which the
	 * initial `coreTxOffset` and a guarded window's early drift room are
	 * computed from, the buffer margin an unprotected reception's
	 * partition is declared from, the maximum RSDU length
	 * (`rsduMaxLength`) a CorePacket's capacity and a reception's frame
	 * deadline are bounded by, and the nonce's width that says whether
	 * the RAL has a cipher.
	 */
	if (!ral_attr_read(core, RSTX_RAL_ATTR_RADIO_TIME_FREQUENCY, &freq) ||
	    freq == 0u ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_RADIO_TIME_COUNTER_WIDTH,
			   &width) ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_RADIO_SCHEDULING_LEAD,
			   &core->sched_lead) ||
	    !ral_attr_read_wide(core, RSTX_RAL_ATTR_PHY_DETECTION_INTERVAL,
				&core->rx_detect) ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_WAKEUP_DURATION,
			   &core->wakeup_ticks) ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_PHY_PRE_PTA_DURATION,
			   &core->pre_pta_air) ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_RSDU_MAX_LENGTH,
			   &phy_max) ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_BUFFER_SPACE_MARGIN,
			   &margin) ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_NONCE_SIZE, &nonce_size)) {
		/* Zero is refused with the read's own failure because a
		 * frequency that never advances gives the two clocks no
		 * correspondence. */
		goto refused;
	}
	/*
	 * The transmit calibration is read with them, and a refused read is a
	 * calibration of zero rather than a failed initialisation: support
	 * for a PHY attribute is per attribute, a RAL that does not support
	 * this one ends its read NOT_ALLOWED, and that RAL's own transmit
	 * intake then applies none, so the lead Core reckons is
	 * `radioSchedulingLead` alone, which is that RAL's.
	 */
	if (!ral_attr_read(core, RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET,
			   &core->tx_rmarker)) {
		core->tx_rmarker = 0u;
	}
	/* The receive calibration is read the same way: a RAL that does not
	 * support it ends its read NOT_ALLOWED and subtracts none from what
	 * it determines of a received frame, so Core computes with 0. */
	if (!ral_attr_read(core, RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET,
			   &core->rx_rmarker)) {
		core->rx_rmarker = 0u;
	}
	core->radio_freq_hz = freq;
	/* The nominal ratio in its lowest terms, reduced once here rather
	 * than per conversion: scaled by it, an interval converts exactly
	 * as it does by the two frequencies (rstx_core_scale_round). */
	{
		uint32_t a = core->radio_freq_hz;
		uint32_t b = port->system_time_freq_hz;

		while (b != 0u) {
			uint32_t r = a % b;

			a = b;
			b = r;
		}
		core->ratio_rad = core->radio_freq_hz / a;
		core->ratio_sys = port->system_time_freq_hz / a;
	}
	core->rsdu_max_length = (uint16_t)phy_max;
	core->buffer_margin = (uint16_t)margin;
	core->nonce_size = (uint16_t)nonce_size;
	/* 1..64 bits, guaranteed by the bind: the service answers the
	 * width of the port rstx_ral_init accepted, so the mask is the
	 * width's own and the half-wraparound window every interval check
	 * below sizes itself against is the radio's. A 64-bit counter's
	 * mask is every bit, which a shift by the width cannot form. */
	core->radio_tick_width = (uint8_t)width;
	core->radio_mask = (width >= RSTX_CORE_INSTANT_BITS) ? UINT64_MAX :
					    ((uint64_t)1 << width) - 1u;
	/*
	 * Core orders two grid instants, and a grid instant against now, in
	 * radio time, in the counter's wraparound period that the
	 * difference of their system-time expressions names
	 * (`grid_instant_future`, `record_cancelled_remainder`). At the
	 * nominal ratio that difference lies under two system ticks from
	 * the radio one, so a counter whose half period is shorter could
	 * name the wrong period where the two clocks agree, and order the
	 * two instants the wrong way. Refused as a RAL whose served
	 * quantities Core cannot compute with is, the registration given
	 * back.
	 */
	if (rstx_core_half_window(core) <
	    (int64_t)(RSTX_CORE_GRID_BAND_SYS_TICKS * rstx_core_sys_tick_ticks(core))) {
		goto refused;
	}

	/* A wake alarm a previous instance left armed on this binding
	 * would wake a radio that instance no longer owns. Disarmed past
	 * the last refusal, so a refused initialisation, which gives the
	 * RAL back to that instance, leaves it the wake it holds an action
	 * on. */
	if (port->alarm_cancel != NULL) {
		port->alarm_cancel(port);
	}

	/*
	 * coreTuSize starts at the whole radio ticks in one period of the
	 * 32.768 kHz clock a TU corresponds to in the Overview's words,
	 * and at one tick for a radio clock slower than that, so the
	 * first timeframe's precondition holds from initialisation. A Set
	 * of 0 is refused, so the attribute never reads unconfigured.
	 */
	core->tu_size = (freq >= RSTX_CORE_TU_REFERENCE_HZ) ?
			(uint32_t)(freq / RSTX_CORE_TU_REFERENCE_HZ) : 1u;
	/*
	 * The receive guard is an attribute whose default is the
	 * build's: a client that never writes one gets the floor ReadySTX
	 * sized rather than the zero of the narrowest possible
	 * window. Clamped, because the range the attribute admits is
	 * the bound port's counter and a build-time constant knows
	 * nothing about it - a Get that answered with a value a Set
	 * would refuse would be the interface disagreeing with itself.
	 */
	core->rx_guard = CONFIG_READYSTX_CORE_RX_GUARD_TICKS;
	if (core->rx_guard > rstx_core_rx_guard_max(core)) {
		core->rx_guard = rstx_core_rx_guard_max(core);
	}
	/*
	 * The offset starts at the least whole number of TU that holds a
	 * reception's early edge inside its slot: the window opens one
	 * `coreRxGuard` ahead of the PTA and the RAL listens ahead of that
	 * for what the bound PHY airs before the PTA (`phyPrePtaDuration`),
	 * so a slot whose PTA sits that far past its start contains the
	 * reception from its first octet on air, and a transmission's head,
	 * which the guard's span covers too. The same sum is what the early
	 * edge's drift room is measured past (rx_drift_room_early). Computed
	 * from the TU, the guard and the head Core holds here, in 64 bits so
	 * the sum cannot wrap; both terms are 32-bit, so the quotient fits the
	 * 32-bit attribute for any TU of two ticks or more, and only a TU of
	 * one tick with the two summing past 2^32 - 1 ticks would not. The
	 * attribute is the client's to write once
	 * it knows its own drift room. The address attributes start at
	 * values Core gives no meaning of its own; which frames carry
	 * addressing at all is the command's alone.
	 */
	core->tx_offset_tu = (uint32_t)(((uint64_t)core->rx_guard +
					 (uint64_t)core->pre_pta_air +
					 core->tu_size - 1u) / core->tu_size);
	/*
	 * The pair is what a receive window absorbs, and a binding
	 * characterises one device, so the port's figure is doubled
	 * here rather than at every use. A binding that characterises
	 * nothing leaves the term off and the window at its floor. The
	 * bound's carrier is twice as wide as the port's figure, so the
	 * doubling cannot wrap.
	 */
	core->sys_accuracy_ppb = RSTX_CORE_ACCURACY_DEVICES * port->system_time_accuracy_ppb;
	core->confirm_sys = 0;
	core->confirm_valid = false;
	core->short_address = RSTX_CORE_SHORT_ADDRESS_INITIAL;
	core->extended_address = 0;
	core->pan_id = RSTX_CORE_PAN_ID_BROADCAST;
	/* The security attributes as they read until written: no
	 * protection, no key and a four-octet MIC. A key the RAL holds
	 * stays installed there. */
	core->security_enabled = false;
	core->key_written = false;
	core->mic_size = RSTX_CORE_MIC_SIZE_DEFAULT;
	return 0;

refused:
	/*
	 * Every refusal past the arguments is taken AFTER the registration
	 * above, because the reads run through the sink that captures them.
	 * So the failure gives the registration back: a caller told the
	 * instance is unusable must not leave the RAL holding a pointer to
	 * it, and everything else this call would have changed in the RAL
	 * and its binding, the binding's wake alarm included, happens after
	 * the last refusal.
	 */
	ral->event_cb = prev_ral_cb;
	ral->user_data = prev_ral_user_data;
	/* An initialisation that failed past the clear leaves an instance
	 * that processes no command (rstx_core_unprocessed): it holds none
	 * of the RAL's values a command is judged or placed with. */
	core->init_failed = true;
	return -EIO;
}

/* ------------------------------------------------------------------ */
/* Execution Service commands                                          */
/* ------------------------------------------------------------------ */

int rstx_core_schedule_timeframe(struct rstx_core *core, uint32_t duration_tu)
{
	struct rstx_core_event evt = {
		.id = RSTX_CORE_EVT_SCHEDULE_TIMEFRAME_END,
	};
	enum rstx_core_status status;

	if (rstx_core_unprocessed(core)) {
		return -EIO;
	}

	/* Entries that have run to completion do not count against the
	 * capacity, and a scheduling intake is where they are found to
	 * have. */
	/* A new intake reads radio time afresh for its grid instants. */
	rstx_core_grid_now_drop(core);
	up_retire(core);

	/*
	 * The refusals this command's Description lists, in the order it
	 * states them, the first that applies deciding, and after them the
	 * one it does not list, of a timeframe whose start has passed. A
	 * zero `duration` is outside the parameter's Valid Range, which
	 * binds the caller, and no sentence refuses it, so it schedules a
	 * timeframe of no TU, fully allocated as it opens; `coreTuSize` is
	 * configured from initialisation.
	 */
	if (rstx_core_timeframe_active(core) &&
	    core->tf_alloc_tuc < core->tf_duration_tu) {
		status = RSTX_CORE_ERROR_TIMEFRAME_ACTIVE;
	} else if (!core->tref_valid) {
		status = RSTX_CORE_ERROR_TREF_NOT_SET;
	} else if (core->up_count >= RSTX_CORE_UPCOMING_CAP) {
		status = RSTX_CORE_ERROR_SCHEDULE_FULL;
	} else if (core->tf_open && !rstx_core_timeframe_active(core) &&
		   !tf_interval_future(core)) {
		/* The timeframe scheduled here starts where the previous
		 * one's TU interval ends, so where that interval has ended
		 * its start has passed and TREF cannot be advanced before
		 * it. A timeframe that stays ended across a Set or a
		 * synchronization has its interval moved with TREF, so its
		 * end is read again. Whether it has ended is judged as every grid instant
		 * is, a start not yet reached is not refused however near
		 * it lies, and the first timeframe, which has no previous
		 * one, is never refused for its start. */
		status = RSTX_CORE_ERROR_START_PASSED;
	} else {
		status = RSTX_CORE_SUCCESS;
	}
	if (status == RSTX_CORE_SUCCESS) {
		if (core->tf_open) {
			/* The advanced TREF, the start of the timeframe
			 * scheduled here, is the previous timeframe's start
			 * plus that timeframe's span as it was scheduled, in
			 * radio time: `coreTuSize` may have been written
			 * since that timeframe ended, and the span it took
			 * is the one it was placed with. Every slot this
			 * timeframe is given is placed from it, and TREF
			 * refers to it once the timeframe begins and not
			 * before: until then the running timeframe's start,
			 * which its own start marker keeps, is TREF.
			 * Queued slots carry precomputed targets, so the
			 * advance moves none of them. */
			bool held;
			/* The advanced TREF at the nominal ratio, from the
			 * TREF the previous timeframe held: the period of the
			 * radio counter the advanced radio TREF lies in, which
			 * the span alone fixes and a pair sampled now does
			 * not where the span reaches more than half a period
			 * past it. */
			uint64_t nominal_rem;
			rstx_system_instant_t nominal = grid_sys_rem(core,
						core->tf_span_ticks,
						&nominal_rem);

			/*
			 * The advanced TREF in system time, expressed from the
			 * pair Core holds, as a synchronization expresses the
			 * TREF it establishes: the two expressions of TREF then
			 * differ by the conversion of the interval from that
			 * pair to TREF, and the capture after the next sleep
			 * takes TREF's system time from the same pair. This
			 * holds where TREF is paired and the RAL is not in
			 * SLEEP, which the acceptance does not wake it from;
			 * where the RAL is in SLEEP, where TREF is not paired
			 * since it left SLEEP, or where Core holds no pair,
			 * no reading it made having been answered and paired
			 * with the tick it was taken within, the span is
			 * converted at the nominal ratio from the TREF the
			 * previous timeframe held, which the capture after the
			 * wake takes TREF's system time from. The radio TREF
			 * advances by the span in every case.
			 */
			held = core->tref_paired && core->pair_valid;
			core->tref_radio = rstx_core_mask_radio(core,
					core->tref_radio + core->tf_span_ticks);
			if (held) {
				core->tref_sys = rstx_core_tref_sys_at(core,
						core->pair_sys,
						core->pair_anchor,
						core->tref_radio, nominal);
			} else {
				core->tref_sys = nominal;
			}
			/* The part of a tick the nominal conversion leaves is
			 * carried to the next advance, so advances at the
			 * nominal ratio convert their spans together, as the
			 * capture after a sleep takes TREF's system time from
			 * TREF's radio time; an expression from a pair
			 * carries none. */
			core->tref_sys_frac = held ? 0u : nominal_rem;
			/* One more of this node's own timeframes, which
			 * tells a reception still pending in the timeframe
			 * this one follows from one of this timeframe and
			 * numbers a reception's timeframe where Core uses
			 * its TFC. */
			core->tf_gen++;
			/* The NETWORK's number of the timeframe now
			 * opening, which every frame of it carries and
			 * which the channel selection indexes by. It
			 * advances beside tf_gen and is a different
			 * quantity: a node that joins adopts this one
			 * and leaves tf_gen alone. It wraps modulo 2^32,
			 * the TFC field's four octets, which the nonce
			 * carries whole: the new timeframe takes the TFC of
			 * the previous one plus one, modulo 2^32. */
			core->tf_counter = (core->tf_counter + 1u) &
					   (RSTX_CORE_TFC_LIMIT - 1u);
		}
		/* The timeframe that was current is superseded by this
		 * one, which is the first of the three conditions its
		 * start marker retires on. */
		for (uint8_t i = 0; i < core->up_count; i++) {
			struct rstx_core_entry *prev = rstx_core_up_at(core, i);

			if (prev->kind == RSTX_CORE_ENTRY_TIMEFRAME) {
				prev->superseded = true;
			}
		}
		/* A reception retained so far took place in a timeframe
		 * this one follows. */
		expired_superseded(core);
		core->tf_open = true;
		core->tf_ended = false;
		core->tf_duration_tu = duration_tu;
		core->tf_span_ticks = (uint64_t)duration_tu * core->tu_size;
		core->tf_alloc_tuc = 0;

		struct rstx_core_entry *marker = up_push(core);

		memset(marker, 0, sizeof(*marker));
		marker->kind = RSTX_CORE_ENTRY_TIMEFRAME;
		marker->handle = RSTX_CORE_HANDLE_INVALID;
		/* The TREF this timeframe starts at, in both clocks, which
		 * TREF refers to once it begins. */
		marker->tf_tref_radio = core->tref_radio;
		marker->tf_tref_sys = core->tref_sys;
		marker->end_radio = rstx_core_mask_radio(core,
				core->tref_radio +
				(uint64_t)duration_tu * core->tu_size);
		marker->end_sys = grid_sys(core, core->tf_span_ticks);
		/* A window pending when a timeframe is scheduled ends no
		 * later than that timeframe's start, and its start carries
		 * it, so a permitted skip opening the timeframe opens a
		 * window of its own and both are held, in turn, for the
		 * action scheduled next (sleep_window). */
		marker->has_sleep = core->sleep_pending;
		marker->sleep_s_sys = core->sleep_s_sys;
		marker->sleep_s_radio = core->sleep_s_radio;
		marker->sleep_e_sys = core->sleep_e_sys;
		marker->sleep_e_radio = core->sleep_e_radio;
		core->sleep_pending = false;

		evt.schedule_timeframe_end.tref = core->tref_sys;
	}
	evt.schedule_timeframe_end.command_status = status;
	rstx_core_emit(core, &evt);
	if (status == RSTX_CORE_SUCCESS) {
		dispatch(core);
	}
	rstx_core_sleep_resume(core);
	return rstx_core_status_ret(status);
}

/* The seed Core draws is the four octets `Aux Sec` carries and the
 * nonce opens with. */
_Static_assert(RSTX_CORE_HDR_AUX_SEC_LEN == RSTX_RAL_CRYPTO_IV_LEN,
	       "Aux Sec is not the drawn seed");

/*
 * Draw a new IV seed through `RAL_Crypto_Iv_Seed_Command` and hold it as
 * this Core's own, a seed no frame has used yet. Returns false where the
 * RAL drew none, which leaves Core holding no seed: the one it held is
 * discarded. A transmission draws through it where it needs a seed, and
 * a write of `TRUE` to `coreSecurityEnabled` when it turns protection
 * on.
 */
bool rstx_core_seed_draw(struct rstx_core *core)
{
	uint8_t iv[RSTX_RAL_CRYPTO_IV_LEN];
	struct rstx_ral_event evt;

	rstx_core_cap_arm(core, RSTX_RAL_EVT_CRYPTO_IV_SEED_END);
	(void)rstx_ral_crypto_iv_seed(core->ral, iv, sizeof(iv));
	if (!rstx_core_cap_take(core, &evt) ||
	    evt.crypto_iv_seed_end.command_status != RSTX_RAL_SUCCESS) {
		core->seed_held = false;
		core->seed_used = false;
		return false;
	}
	memcpy(core->seed, iv, sizeof(iv));
	core->seed_held = true;
	core->seed_used = false;
	return true;
}

/**
 * @brief Whether a transmission's addressing is one this instance can carry.
 *
 * Whether a transmission's addressing is one this instance can carry: a
 * mode the two-bit field cannot encode, or the one value of it that
 * names no address width, cannot be laid out at either end. Protection
 * asks for no shape of its own, so whether `coreSecurityEnabled` is on
 * does not enter; whether the header and the payload fit the buffer is
 * the partition declaration's to answer.
 *
 * @param params The transmission's parameters.
 * @return True where both modes can be laid out.
 */
static bool tx_addressing_admitted(const struct rstx_core_tx_params *params)
{
	if ((unsigned int)params->dst_addr_mode ==
	    RSTX_CORE_HDR_FC_MODE_RESERVED ||
	    (unsigned int)params->dst_addr_mode >
	    (unsigned int)RSTX_CORE_ADDR_MODE_EXTENDED ||
	    (unsigned int)params->src_addr_mode ==
	    RSTX_CORE_HDR_FC_MODE_RESERVED ||
	    (unsigned int)params->src_addr_mode >
	    (unsigned int)RSTX_CORE_ADDR_MODE_EXTENDED) {
		/* A mode the two-bit field cannot encode, or the one
		 * value of it that names no address width. */
		return false;
	}
	return true;
}

/**
 * @brief Whether the optional `src_addr` and `aux_sec` a transmission supplies
 *        are ones Core takes.
 *
 * Whether the optional `src_addr` and `aux_sec` a transmission supplies
 * are ones Core takes: `src_addr` is a short address, so it is refused
 * beside an EXTENDED source mode, whose address it does not identify,
 * whether or not protection is on, and `aux_sec` is refused while
 * `coreSecurityEnabled` is FALSE. Either may be given without the
 * other.
 *
 * @param core The Core instance.
 * @param params The transmission's parameters.
 * @return True where Core takes them.
 */
static bool tx_supplied_values_admitted(const struct rstx_core *core,
					const struct rstx_core_tx_params *params)
{
	if (params->has_src_addr &&
	    params->src_addr_mode == RSTX_CORE_ADDR_MODE_EXTENDED) {
		return false;
	}
	if (params->has_aux_sec && !core->security_enabled) {
		return false;
	}
	return true;
}

/**
 * @brief Whether a transmission needs a new IV seed drawn before it is
 *        accepted.
 *
 * Whether a transmission needs a new IV seed drawn before it is
 * accepted: a protected one supplying no `aux_sec`, where Core holds
 * no seed, or where the frame's TFC and TUC, as the nonce holds them
 * and compared TFC first, are not greater than those of the previous
 * frame Core used its seed for. `tuc` is the TUC the frame airs, its
 * slot's plus `coreTxOffset`. A supplied `aux_sec` needs no draw, and
 * no other transmission draws one.
 *
 * @param core The Core instance.
 * @param params The transmission's parameters.
 * @param tuc The TUC the frame airs.
 * @return True where a seed must be drawn.
 */
static bool tx_needs_seed(const struct rstx_core *core,
			  const struct rstx_core_tx_params *params,
			  uint32_t tuc)
{
	uint32_t tfc = (uint32_t)core->tf_counter;

	if (!core->security_enabled || params->has_aux_sec) {
		return false;
	}
	if (!core->seed_held) {
		return true;
	}
	if (!core->seed_used) {
		return false;
	}
	return tfc < core->seed_tfc ||
	       (tfc == core->seed_tfc && tuc <= core->seed_tuc);
}

/**
 * @brief Fix a protected transmission's nonce at its acceptance.
 *
 * Fix a protected transmission's nonce at its acceptance: from `src_addr`
 * where it is given and otherwise `coreShortAddress`, from `aux_sec`
 * where it is given and otherwise Core's own IV seed, and from the slot's
 * TFC and its TUC `TUC_slot + coreTxOffset`, in the layout of the Nonce
 * table. A frame sealed under Core's own seed is the previous frame the
 * next draw condition compares with, its TFC and TUC recorded as the
 * nonce holds them; a supplied `aux_sec` neither replaces nor advances
 * that state.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @param params The transmission's parameters.
 */
static void tx_fix_nonce(struct rstx_core *core,
			 struct rstx_core_entry *entry,
			 const struct rstx_core_tx_params *params)
{
	rstx_core_nonce_build(tx_seed(core, params),
			      params->has_src_addr ? params->src_addr :
			      core->short_address,
			      (uint32_t)entry->tfc, entry->pta_tuc, entry->nonce);
	if (!params->has_aux_sec) {
		core->seed_used = true;
		core->seed_tfc = (uint32_t)entry->tfc;
		core->seed_tuc = entry->pta_tuc;
	}
}

/**
 * @brief Translate an accepted transmission: declare its partition, write its
 *        header and mark it touched.
 *
 * The transmit procedure's steps 4 and 5, run in the accepting call
 * after the status that accepts the command: "Core then translates the
 * action". The header's size first, then the partition it lies in, then
 * the header written into it and the frame reported touched - the order
 * the steps give, so nothing of the frame is written into a partition
 * the RAL refused. The entry is found by its handle and only while it is
 * open and not yet prepared: a cancel from inside the status closed it,
 * and its execution has then ceased before step 4, and a lifecycle
 * closes once. A partition or a mark the RAL refuses is a Buffer Manager
 * command of this transmission failing, and concludes it
 * ERROR_TX_FAILED, unsubmitted, so the windows gaps carry for it end
 * with it (sleep_windows_drop). Until it is prepared the entry is not submitted, so a
 * command issued from inside the status cannot hand the RAL a frame this
 * call has not built.
 *
 * @param core The Core instance.
 * @param handle The transmission's command handle.
 * @param params The transmission's parameters.
 */
static void tx_prepare(struct rstx_core *core, rstx_core_handle_t handle,
		       const struct rstx_core_tx_params *params)
{
	for (uint8_t i = 0; i < core->up_count; i++) {
		struct rstx_core_entry *e = rstx_core_up_at(core, i);
		bool ready;

		if (e->kind != RSTX_CORE_ENTRY_TX || e->concluded ||
		    e->prepared || e->handle != handle) {
			continue;
		}
		ready = tx_declare(core, e, tx_header_size(core, params)) == 0;
		if (ready) {
			tx_build_header(core, e, params);
			ready = tx_mark(core, e) == 0;
		}
		if (ready) {
			e->prepared = true;
		} else {
			sleep_windows_drop(core, i);
			up_conclude(core, i);
			emit_tx_end(core, handle, RSTX_CORE_ERROR_TX_FAILED);
		}
		return;
	}
}

/**
 * @brief Whether a slot of a duration can be allocated in the current
 *        timeframe.
 *
 * @param core The Core instance.
 * @param duration_tu The slot's duration in TU.
 * @param no_timeframe The status where no timeframe is active.
 * @param overrun The status where the slot overruns the timeframe.
 * @param full The status where the upcoming schedule is full.
 * @return SUCCESS, or the status given for the condition that applies.
 */
static enum rstx_core_status slot_check(struct rstx_core *core,
					uint32_t duration_tu,
					enum rstx_core_status no_timeframe,
					enum rstx_core_status overrun,
					enum rstx_core_status full)
{
	/* A timeframe fully allocated with slots is no longer active once
	 * its TU interval has ended, so an action or a skip requested
	 * after that is refused rather than placed in a slot already
	 * past; one left partly allocated still takes a slot, past its
	 * interval included. */
	if (!rstx_core_timeframe_active(core)) {
		return no_timeframe;
	}
	if (duration_tu > core->tf_duration_tu - core->tf_alloc_tuc) {
		return overrun;
	}
	if (core->up_count >= RSTX_CORE_UPCOMING_CAP) {
		return full;
	}
	return RSTX_CORE_SUCCESS;
}

/**
 * @brief Take a transmit or receive command into the schedule.
 *
 * @param core The Core instance.
 * @param kind The entry kind, transmission or reception.
 * @param duration_tu The slot's duration in TU.
 * @param discovery Whether a reception asks for a discovery window.
 * @param core_packet The CorePacket the action uses.
 * @param params The transmission's parameters, or NULL for the broadcast
 *               default.
 * @param rx_params The reception's parameters, or NULL for none given.
 * @return 0 where the command was accepted, otherwise the negated REJECTED
 *         status.
 */
static int schedule_action(struct rstx_core *core, uint8_t kind,
			   uint32_t duration_tu, bool discovery,
			   struct rstx_core_packet *core_packet,
			   const struct rstx_core_tx_params *params,
			   const struct rstx_core_rx_params *rx_params)
{
	static const struct rstx_core_tx_params zero_tx = {
		.dst_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
		.src_addr_mode = RSTX_CORE_ADDR_MODE_NONE,
	};
	/* NULL gives none of the receive command's parameters, which reads
	 * as `frame_control` 0 and neither `src_addr` nor `aux_sec` given. */
	static const struct rstx_core_rx_params none_given = { 0 };
	struct rstx_core_event evt = { .id = RSTX_CORE_EVT_COMMAND_STATUS };
	struct rstx_core_tx_params taken;
	enum rstx_core_status status;

	/*
	 * NULL gives every parameter its zero value - no addressing, no
	 * `Aux Sec` and neither time field - and it is resolved here rather
	 * than at the write so that the intake check and the header writer
	 * see the same frame.
	 */
	if (params == NULL) {
		params = &zero_tx;
	}
	/*
	 * The parameters are the command's as it is issued: the intake judges
	 * them and fixes a protected frame's nonce from them, and the header
	 * written after ACCEPTED is built from the same values, so a client
	 * reusing the struct it passed - from inside the status, or at any
	 * later instant - reaches nothing of the frame.
	 */
	taken = *params;
	params = &taken;
	if (rx_params == NULL) {
		rx_params = &none_given;
	}
	evt.command_status.command_id = (kind == RSTX_CORE_ENTRY_TX) ?
		RSTX_CORE_CMD_SCHEDULE_TX : RSTX_CORE_CMD_SCHEDULE_RX;

	/* A new intake reads radio time afresh for its grid instants. */
	rstx_core_grid_now_drop(core);
	up_retire(core);
	status = slot_check(core, duration_tu, RSTX_CORE_REJECTED,
			    RSTX_CORE_REJECTED, RSTX_CORE_REJECTED);
	/*
	 * A transmission or a reception of no TU is refused: it would
	 * allocate no TU, so the slot after it would start at its TUC, and
	 * two slots of one timeframe would carry one TUC, which a frame
	 * recorded in one would pass the check of in the other.
	 */
	if (status == RSTX_CORE_SUCCESS && duration_tu == 0u) {
		status = RSTX_CORE_REJECTED;
	}
	/*
	 * Every transmission and every reception is refused where its
	 * slot's `TUC_slot + coreTxOffset` does not fit the three octets of
	 * the `TUC` field and of the nonce: a transmission's frame could not
	 * carry its TUC, and a reception's own TUC, which it holds a frame to
	 * and builds a nonce from, would be one no frame carries. The sum is taken in 64 bits, as neither term is bounded below
	 * 2^32. A skip has no TUC and is never refused for it, so the
	 * timeframe can still be filled.
	 */
	if (status == RSTX_CORE_SUCCESS &&
	    (uint64_t)core->tf_alloc_tuc + core->tx_offset_tu >=
	    RSTX_CORE_TUC_LIMIT) {
		status = RSTX_CORE_REJECTED;
	}
	if (status == RSTX_CORE_SUCCESS) {
		/*
		 * A `core_packet` that does not identify a valid
		 * CorePacket - none at all, a slot of no CorePacket, a
		 * deleted one, or memory that is no slot of this instance -
		 * is rejected ahead of every refusal that reads the
		 * CorePacket or the frame it would carry, and so ahead of
		 * the draw: the delete's own test, applied at the intake.
		 */
		if (!rstx_core_packet_of(core, core_packet) ||
		    (core_packet->flags & RSTX_CORE_PACKET_F_LIVE) == 0) {
			status = RSTX_CORE_REJECTED;
		} else if (kind == RSTX_CORE_ENTRY_TX &&
			   !tx_addressing_admitted(params)) {
			status = RSTX_CORE_REJECTED;
		} else if (kind == RSTX_CORE_ENTRY_TX &&
			   !tx_supplied_values_admitted(core, params)) {
			status = RSTX_CORE_REJECTED;
		} else if (rstx_core_packet_in_use(core, core_packet)) {
			/*
			 * The CorePacket is bound to a pending action. A
			 * committed CorePacket is immutable until that
			 * lifecycle closes (core-packet-manager-service.md);
			 * accepting a second action would rewrite the
			 * committed RSDU (TX header build) or hand the same
			 * buffer to a concurrent RX.
			 */
			status = RSTX_CORE_REJECTED;
		} else if (kind == RSTX_CORE_ENTRY_TX &&
			   tx_needs_seed(core, params, core->tf_alloc_tuc +
					 core->tx_offset_tu) &&
			   !rstx_core_seed_draw(core)) {
			/*
			 * The IV seed this transmission needs, drawn only for
			 * a command nothing else refuses, so a refused command
			 * spends no draw. A draw that fails rejects the
			 * command and discards the seed Core held. Turning
			 * protection on draws one, so a Core needs one here
			 * only where that draw or a later one failed, or where
			 * the frame does not follow the previous one. The TUC
			 * is the one the frame airs.
			 */
			status = RSTX_CORE_REJECTED;
		}
	}
	if (status != RSTX_CORE_SUCCESS) {
		evt.command_status.command_status = RSTX_CORE_REJECTED;
		rstx_core_emit(core, &evt);
		rstx_core_sleep_resume(core);
		return rstx_core_status_ret(RSTX_CORE_REJECTED);
	}

	rstx_core_handle_t handle = handle_alloc(core);
	uint32_t start_tuc = core->tf_alloc_tuc;
	/*
	 * The position the PPDU's PTA is placed at, which is the slot's
	 * start advanced by coreTxOffset, and the value the Core header
	 * carries. A receive window is centred on the same position, since
	 * it is where a conforming transmitter puts its PTA. Whether a slot
	 * no longer than the offset holds its PTA is the layer above's to
	 * size, and Core places it there all the same. The intake admitted
	 * the sum only below 2^24, so it is kept whole in 32 bits, and the
	 * instant is computed from it in 64, the product with `coreTuSize`
	 * passing 32 bits.
	 */
	uint32_t pta_tuc = start_tuc + core->tx_offset_tu;

	core->tf_alloc_tuc = start_tuc + duration_tu;
	/* The entry below is what the Configuration Service's freeze
	 * reads: the action is upcoming until the lifecycle of the command
	 * that scheduled it closes. */

	struct rstx_core_entry *entry = up_push(core);
	bool window = core->sleep_pending;

	core->sleep_pending = false;
	*entry = (struct rstx_core_entry){
		.kind = kind,
		.submitted = false,
		.prepared = (kind != RSTX_CORE_ENTRY_TX),
		.handle = handle,
		.duration_tu = duration_tu,
		.start_tuc = start_tuc,
		.pta_tuc = pta_tuc,
		.tf_gen = core->tf_gen,
		/* The window of permitted skips since the previous action
		 * is this action's to sleep in. */
		.has_sleep = window,
		.sleep_s_sys = core->sleep_s_sys,
		.sleep_s_radio = core->sleep_s_radio,
		.sleep_e_sys = core->sleep_e_sys,
		.sleep_e_radio = core->sleep_e_radio,
		.tfc = core->tf_counter,
		.target_radio = rstx_core_mask_radio(core, core->tref_radio +
				((uint64_t)start_tuc + core->tx_offset_tu) *
				core->tu_size),
		.end_sys = slot_start_sys(core, start_tuc + duration_tu),
		.end_radio = rstx_core_mask_radio(core, core->tref_radio +
				(uint64_t)(start_tuc + duration_tu) *
				core->tu_size),
		.packet = core_packet,
		.discovery = discovery,
		.frame_control = rx_params->frame_control,
		.rx_src_addr = rx_params->src_addr,
		.rx_has_src_addr = rx_params->has_src_addr,
		.rx_has_aux_sec = rx_params->has_aux_sec,
	};
	memcpy(entry->rx_aux_sec, rx_params->aux_sec, RSTX_RAL_CRYPTO_IV_LEN);
	if (kind == RSTX_CORE_ENTRY_TX && core->security_enabled) {
		/* The CorePacket commits at acceptance: a protected frame's
		 * nonce is fixed here, with the TFC and the TUC the header
		 * will carry and the seed its `Aux Sec` will, so a later
		 * change of the TFC, or a seed drawn for another command,
		 * changes none of them. */
		tx_fix_nonce(core, entry, params);
		/* A Core that holds no TFC, because no synchronization has
		 * set one, holds one from its first protected transmission,
		 * and it does from this acceptance, where the frame's TFC
		 * is fixed with its header and nonce, whatever becomes of
		 * the frame afterwards. */
		core->tfc_held = true;
	}

	evt.command_status.command_status = RSTX_CORE_ACCEPTED;
	evt.command_status.command_handle = handle;
	rstx_core_emit(core, &evt);
	if (kind == RSTX_CORE_ENTRY_TX) {
		tx_prepare(core, handle, params);
	}
	dispatch(core);
	return 0;
}

int rstx_core_schedule_tx(struct rstx_core *core, uint32_t duration_tu,
			  struct rstx_core_packet *core_packet,
			  const struct rstx_core_tx_params *params)
{
	if (rstx_core_unprocessed(core)) {
		return -EIO;
	}

	return schedule_action(core, RSTX_CORE_ENTRY_TX, duration_tu, false,
			       core_packet, params, NULL);
}

int rstx_core_schedule_rx(struct rstx_core *core, uint32_t duration_tu,
			  struct rstx_core_packet *core_packet,
			  bool discovery,
			  const struct rstx_core_rx_params *params)
{
	if (rstx_core_unprocessed(core)) {
		return -EIO;
	}

	return schedule_action(core, RSTX_CORE_ENTRY_RX, duration_tu,
			       discovery, core_packet, NULL, params);
}

int rstx_core_schedule_skip(struct rstx_core *core, uint32_t duration_tu,
			    bool allow_sleep)
{
	struct rstx_core_event evt = { .id = RSTX_CORE_EVT_SCHEDULE_SKIP_END };
	enum rstx_core_status status;

	if (rstx_core_unprocessed(core)) {
		return -EIO;
	}

	/* A new intake reads radio time afresh for its grid instants. */
	rstx_core_grid_now_drop(core);
	up_retire(core);
	/* The three refusals the Description lists; a zero `duration`,
	 * which the Valid Range bars the caller from passing and no
	 * sentence refuses, allocates no TU. */
	status = slot_check(core, duration_tu, RSTX_CORE_ERROR_NO_TIMEFRAME,
			    RSTX_CORE_ERROR_OVERRUN,
			    RSTX_CORE_ERROR_SCHEDULE_FULL);
	if (status == RSTX_CORE_SUCCESS) {
		/* The skip is an entry of the upcoming schedule until its
		 * TU interval has ended: it completes here, having no
		 * lifecycle, and counts toward the capacity to that end,
		 * when an intake retires it as it retires a concluded
		 * action slot. Both clocks: the question is answered in
		 * radio time, which is exact, while the RAL is awake, and in
		 * system time, compared across its wraparound, while it
		 * sleeps. */
		struct rstx_core_entry *skip = up_push(core);

		memset(skip, 0, sizeof(*skip));
		skip->kind = RSTX_CORE_ENTRY_SKIP;
		skip->concluded = true;
		skip->handle = RSTX_CORE_HANDLE_INVALID;
		skip->duration_tu = duration_tu;
		skip->start_tuc = core->tf_alloc_tuc;
		skip->tf_gen = core->tf_gen;
		core->tf_alloc_tuc += duration_tu;
		skip->end_sys = slot_start_sys(core, core->tf_alloc_tuc);
		skip->end_radio = slot_start_radio(core, core->tf_alloc_tuc);
		/* And it is a future slot until that end, which holds the
		 * configuration freeze. */
		core->last_skip_end_sys = slot_start_sys(core,
							core->tf_alloc_tuc);
		core->last_skip_end_radio = slot_start_radio(core,
							core->tf_alloc_tuc);
		core->skip_pending = true;
		/* A permitted skip is a window the radio may sleep in,
		 * taken before the action scheduled next; one that follows
		 * a pending window extends it. Its end in both clocks: the
		 * wake instant is taken in system time and measured against
		 * the end in radio time. A gap - a skip without the
		 * permission that allocates a TU, however much shorter than
		 * a system tick, or a timeframe start - carries the window
		 * pending before it (rstx_core_schedule_timeframe), and an
		 * action takes it, so a window is pending here only where
		 * no slot lies between it and this skip on the slot grid. */
		if (allow_sleep) {
			uint32_t start_tuc = core->tf_alloc_tuc - duration_tu;
			rstx_ral_instant_t start = slot_start_radio(core,
								    start_tuc);

			if (!core->sleep_pending) {
				core->sleep_s_sys = slot_start_sys(core,
								   start_tuc);
				core->sleep_s_radio = start;
			}
			core->sleep_pending = true;
			core->sleep_e_sys = slot_start_sys(core,
							   core->tf_alloc_tuc);
			core->sleep_e_radio = slot_start_radio(core,
							core->tf_alloc_tuc);
		} else if (core->sleep_pending && duration_tu != 0u) {
			/* A skip without the permission is a gap, and it
			 * carries the window pending before it, which is held
			 * for the action scheduled next ahead of any window
			 * after the gap (sleep_window). */
			skip->has_sleep = true;
			skip->sleep_s_sys = core->sleep_s_sys;
			skip->sleep_s_radio = core->sleep_s_radio;
			skip->sleep_e_sys = core->sleep_e_sys;
			skip->sleep_e_radio = core->sleep_e_radio;
			core->sleep_pending = false;
		}
	}
	evt.schedule_skip_end.command_status = status;
	rstx_core_emit(core, &evt);
	/* A skip without the permission scheduled while the radio sleeps
	 * for a window wakes it as soon as it is scheduled. The wake is the
	 * one the sleep Core took during the skip is woken by, so it emits
	 * CORE_Wakeup_Event carrying the handle of the action held for the
	 * window, which stays held to that window's W, the alarm armed for
	 * it; that W emits no second event, and a later window held for the
	 * action is slept and woken with an event of its own, one for each
	 * sleep. A wake the RAL refuses
	 * leaves the window slept, and its wake is taken again at W, with
	 * the event, where a refusal concludes the action. */
	if (status == RSTX_CORE_SUCCESS && !allow_sleep &&
	    core->sleep_state == SLEEP_ASLEEP &&
	    rstx_core_ral_awake(core) == 0) {
		struct rstx_core_event wk = { .id = RSTX_CORE_EVT_WAKEUP };

		core->sleep_state = SLEEP_WOKEN;
		if (!core->sleep_adopted) {
			wk.wakeup.command_handle = core->sleep_handle;
			rstx_core_emit(core, &wk);
		}
	}
	rstx_core_sleep_resume(core);
	return rstx_core_status_ret(status);
}

int rstx_core_cancel(struct rstx_core *core, rstx_core_handle_t command_handle)
{
	struct rstx_core_event evt = { .id = RSTX_CORE_EVT_CANCEL_END };
	int found = -1;

	if (rstx_core_unprocessed(core)) {
		return -EIO;
	}

	for (uint8_t i = 0; i < core->up_count; i++) {
		struct rstx_core_entry *entry = rstx_core_up_at(core, i);

		/* A concluded slot's handle names no active command any
		 * more, whatever the entry still counts for. */
		if (entry->kind != RSTX_CORE_ENTRY_TIMEFRAME &&
		    !entry->concluded && entry->handle == command_handle) {
			found = i;
			break;
		}
	}
	/* A handle naming no active command cancels nothing, and the RAL is
	 * not asked to abort what it holds. */
	if (found < 0) {
		evt.cancel_end.command_status =
			RSTX_CORE_ERROR_ACTIVE_COMMAND_NOT_FOUND;
		rstx_core_emit(core, &evt);
		return rstx_core_status_ret(
			RSTX_CORE_ERROR_ACTIVE_COMMAND_NOT_FOUND);
	}

	struct rstx_core_entry *entry = rstx_core_up_at(core, (uint8_t)found);

	/*
	 * Core cancels the identified command, following the transmit and
	 * receive procedures' arms. While its RAL command is the RAL's
	 * active command, Core issues `RAL_Cancel_Command`. The arm between
	 * issuing that command and the RAL's accepting or rejecting it is
	 * one no cancellation reaches here: the RAL's intake is synchronous
	 * and delivers its status to Core's own sink before any client code
	 * runs. Before Core has issued it, Core ceases the action and emits
	 * CANCELLED.
	 */
	if (entry->submitted) {
		/* The RAL CANCELLED end event closes the Core action,
		 * mapped by the status the RAL reports; it may arrive
		 * synchronously from this call. Its cancel ends SUCCESS
		 * or, finding no active command, ERROR_ACTIVE_COMMAND_NOT_FOUND,
		 * so anything but SUCCESS says that the lifecycle of the
		 * RAL command Core issued closed
		 * before the RAL cancelled it, so the cancel ends
		 * ERROR_ACTIVE_COMMAND_CLOSED and the action concludes at
		 * the end event that closed it. */
		if (rstx_ral_cancel(core->ral) != 0) {
			evt.cancel_end.command_status =
				RSTX_CORE_ERROR_ACTIVE_COMMAND_CLOSED;
			rstx_core_emit(core, &evt);
			return rstx_core_status_ret(
				RSTX_CORE_ERROR_ACTIVE_COMMAND_CLOSED);
		}
	} else {
		struct rstx_core_entry done;

		/* A cancel ends the sleep window the action was holding,
		 * waking the radio without an event. The wake pairs TREF,
		 * which moves the slot's interval with the grid, so the
		 * entry is read after it. */
		sleep_end_for(core, command_handle);
		done = *entry;
		sleep_windows_drop(core, found);
		up_conclude(core, (uint8_t)found);
		record_cancelled_remainder(core, &done);
		/* The TU interval stays allocated: the cancelled slot
		 * degrades to a skip, so the TUC positions of later slots
		 * are unchanged (core-overview.md), and its remainder holds
		 * the configuration freeze to its end as a skip does. The
		 * entry stays too: the command's lifecycle closes with the
		 * cancel, and the remainder counts toward the capacity
		 * until the slot's interval has ended, as a skip does. */
		if (done.kind == RSTX_CORE_ENTRY_RX) {
			retain_rx(core, &done, 0, &(struct rx_time_fields){ 0 },
				  false);
			emit_rx_end(core, done.handle, RSTX_CORE_CANCELLED,
				    NULL, NULL);
		} else {
			emit_tx_end(core, done.handle, RSTX_CORE_CANCELLED);
		}
		evt.cancel_end.command_status = RSTX_CORE_SUCCESS;
		rstx_core_emit(core, &evt);
		/* The action held back for its window was the only thing
		 * keeping the next one from the RAL. */
		dispatch(core);
		return 0;
	}
	evt.cancel_end.command_status = RSTX_CORE_SUCCESS;
	rstx_core_emit(core, &evt);
	return 0;
}
