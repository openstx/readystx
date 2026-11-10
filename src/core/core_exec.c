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
 * and keeps a FIFO ring of schedule entries. At most one RAL command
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
 * radio reading and the pair is kept only where both name the same tick;
 * an attempt takes far less than a tick, so the attempt after a turned
 * tick almost always agrees, and RSTX_CORE_PAIR_ATTEMPTS attempts left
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

/**
 * @brief Whether the RAL is in SLEEP, asked without changing its state.
 *
 * Whether the RAL is in SLEEP, asked without changing its state.
 *
 * @param core The Core instance.
 * @return True where the RAL reports SLEEP; false where it reports another
 *         state or the query fails.
 */
static bool ral_asleep(struct rstx_core *core)
{
	struct rstx_ral_event evt;

	rstx_core_cap_arm(core, RSTX_RAL_EVT_STATE_GET_END);
	(void)rstx_ral_state_get(core->ral);
	return rstx_core_cap_take(core, &evt) &&
	       evt.state_get_end.ral_state == RSTX_RAL_STATE_SLEEP;
}

/**
 * @brief Record the time pair the RAL entered SLEEP at.
 *
 * The RAL has entered SLEEP: its own end event, through this sink. The
 * pair sampled here is what the wake that follows measures the sleep
 * against. The radio instant is served in SLEEP, and it is the
 * counter's value as the sleep begins.
 *
 * @param core The Core instance.
 */
static void sleep_observed(struct rstx_core *core)
{
	core->sleep_seen = rstx_core_time_pair(core, &core->sleep_sys,
					       &core->sleep_radio) == 0;
}

/*
 * The RAL has left SLEEP. Radio time is monotonic only outside SLEEP
 * (ral-overview.md "Radio Time"), so a counter may come back from one
 * having counted less than system time did, and system time is the
 * source that stays available across it (core-overview.md). So the sleep
 * is measured in system time: where what the radio counter counted
 * differs from what system time counted by one system tick and the
 * reading error the binding declares, and by the half radio tick Core's
 * conversion rounds by where a system tick is not a whole number of
 * radio ticks, or more (rstx_core_sleep_threshold_ticks), every radio
 * instant Core holds - the reference, each queued entry's target and
 * interval end, each retained reception's timestamp, the latest skip's
 * end and the pending sleep window's end - moves by that difference, and
 * the grid stands where system time puts it. A smaller difference is the
 * two pairs' places within their system ticks, each pair's reading lying
 * inside its own, and what the conversion and the binding's readings
 * round, and moves nothing, which is what leaves a counter that kept
 * counting exactly where it was; so does a sleep from whose beginning
 * Core holds no pair, or at whose wake it cannot read one.
 */
void rstx_core_wake_observed(struct rstx_core *core)
{
	rstx_system_instant_t sys_now;
	rstx_ral_instant_t radio_now;
	rstx_ral_instant_t expected;
	int64_t lag, tick;
	uint64_t delta;

	if (!core->sleep_seen) {
		return;
	}
	core->sleep_seen = false;
	if (rstx_core_time_pair(core, &sys_now, &radio_now) != 0) {
		return;
	}
	expected = rstx_core_mask_radio(core, core->sleep_radio +
			(uint64_t)rstx_core_sys_to_rad(core,
				(int64_t)(sys_now - core->sleep_sys)));
	lag = rstx_ral_compute_diff(expected, radio_now,
				    core->radio_tick_width);
	tick = rstx_core_sleep_threshold_ticks(core);
	if (lag > -tick && lag < tick) {
		return;
	}
	delta = rstx_core_mask_radio(core, (uint64_t)lag);
	if (core->tref_valid) {
		core->tref_radio = rstx_core_mask_radio(core,
					core->tref_radio + delta);
	}
	rstx_core_retarget_queued(core, delta, 0, false);
	for (uint8_t i = 0; i < RSTX_CORE_EXPIRED_CAP; i++) {
		if (core->expired[i].valid) {
			core->expired[i].t_rx = rstx_core_mask_radio(core,
					core->expired[i].t_rx + delta);
		}
	}
	if (core->skip_pending) {
		core->last_skip_end_radio = rstx_core_mask_radio(core,
					core->last_skip_end_radio + delta);
	}
}

int rstx_core_ral_awake(struct rstx_core *core)
{
	struct rstx_ral_event evt;

	if (!ral_asleep(core)) {
		return 0;
	}
	rstx_core_cap_arm(core, RSTX_RAL_EVT_STATE_WAKEUP_END);
	(void)rstx_ral_state_wakeup(core->ral);
	if (!rstx_core_cap_take(core, &evt) ||
	    evt.state_wakeup_end.command_status != RSTX_RAL_SUCCESS) {
		return -EIO;
	}
	rstx_core_wake_observed(core);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Schedule rings and handles                                          */
/* ------------------------------------------------------------------ */

/**
 * @brief Whether a command handle is still carried by an entry.
 *
 * A handle is in use while an upcoming action or a retained expired
 * entry still carries it: no reuse while the underlying entry is
 * retained (relevant once the 16-bit counter wraps).
 *
 * @param core The Core instance.
 * @param handle The handle asked about.
 * @return True where an upcoming action or a retained expired entry carries it.
 */
static bool handle_in_use(struct rstx_core *core, rstx_core_handle_t handle)
{
	for (uint8_t i = 0; i < core->up_count; i++) {
		const struct rstx_core_entry *entry = rstx_core_up_at(core, i);

		if (entry->kind != RSTX_CORE_ENTRY_TIMEFRAME &&
		    entry->handle == handle) {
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
 * @param core The Core instance.
 * @return The new entry at the tail of the ring, for the caller to fill.
 */
static struct rstx_core_entry *up_push(struct rstx_core *core)
{
	struct rstx_core_entry *entry =
		&core->upcoming[(core->up_head + core->up_count) %
				RSTX_CORE_UPCOMING_CAP];

	core->up_count++;
	return entry;
}

/**
 * @brief Find the first open action entry of the upcoming schedule.
 *
 * Logical index (0 = head) of the first OPEN action entry, or -1.
 * Timeframe start markers and concluded slots ahead of it stay in the
 * ring: an entry retires only when it has run to completion, which for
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
 * @param core The Core instance.
 * @param idx Logical index of the entry (0 = head).
 */
static void up_remove_at(struct rstx_core *core, uint8_t idx)
{
	for (uint8_t i = idx; (uint8_t)(i + 1u) < core->up_count; i++) {
		*rstx_core_up_at(core, i) = *rstx_core_up_at(core, (uint8_t)(i + 1u));
	}
	core->up_count--;
}

/**
 * @brief Record a cancelled slot's remainder as the latest skip.
 *
 * A cancelled slot's remainder is a skip slot (core-overview.md), so it
 * holds the configuration freeze until its TU interval has ended as an
 * accepted skip does: its end is recorded as the latest skip's where it
 * ends later than the one recorded. The two ends are ordered as a grid
 * instant is ordered against now (`grid_instant_future`): in system
 * time where they differ by more than one system tick, and in radio
 * time only inside that window, so the radio difference taken here
 * never approaches half the counter's period however far apart the two
 * ends lie.
 *
 * @param core The Core instance.
 * @param done The cancelled slot's entry.
 */
static void record_cancelled_remainder(struct rstx_core *core,
				       const struct rstx_core_entry *done)
{
	if (core->skip_pending) {
		int64_t dsys = (int64_t)(done->end_sys -
					 core->last_skip_end_sys);

		if (dsys < -1 ||
		    (dsys <= 1 &&
		     rstx_ral_compute_diff(core->last_skip_end_radio,
					   done->end_radio,
					   core->radio_tick_width) <= 0)) {
			return;
		}
	}
	core->last_skip_end_sys = done->end_sys;
	core->last_skip_end_radio = done->end_radio;
	core->skip_pending = true;
}

/**
 * @brief Close a slot's lifecycle without retiring its entry.
 *
 * Close a slot's lifecycle without retiring its entry: the handle it
 * carries is no longer an active command's and the CorePacket is no
 * longer in use, but the entry goes on counting against the capacity
 * until the TU interval the slot was allocated has ended. The handle
 * stays on the entry so that it is not reused while the entry is
 * retained.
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

static bool grid_instant_future(struct rstx_core *core,
				rstx_system_instant_t end_sys,
				rstx_ral_instant_t end_radio);

/**
 * @brief Whether the TU interval an entry was allocated has ended.
 *
 * Has the TU interval the entry was allocated ended? Its end is a grid
 * instant, asked about at an intake as every grid instant is
 * (`grid_instant_future`): in system time outside a system tick of the
 * end, so an end left any number of the radio counter's wraparound
 * periods behind is behind, and inside that tick in radio time, where a
 * RAL in SLEEP is not woken and the interval is taken as not ended.
 *
 * @param core The Core instance.
 * @param entry The upcoming entry.
 * @return True where its end is established to have passed.
 */
static bool up_ended(struct rstx_core *core,
		     const struct rstx_core_entry *entry)
{
	return !grid_instant_future(core, entry->end_sys, entry->end_radio);
}

/**
 * @brief Retire the upcoming entries that have run to completion.
 *
 * Retire the entries that have run to completion, at a scheduling
 * command's intake. A concluded slot leaves once the TU interval it was
 * allocated has ended. A timeframe start leaves once a later timeframe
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
		core->sleep_e_sys += (rstx_system_instant_t)delta_sys;
		core->sleep_e_radio = rstx_core_mask_radio(core,
				core->sleep_e_radio + delta_radio);
	}
	for (uint8_t i = 0; i < RSTX_CORE_EXPIRED_CAP; i++) {
		if (core->expired[i].valid) {
			core->expired[i].tf_tref_radio = rstx_core_mask_radio(core,
					core->expired[i].tf_tref_radio + delta_radio);
		}
	}
	for (uint8_t i = 0; i < core->up_count; i++) {
		struct rstx_core_entry *entry = rstx_core_up_at(core, i);

		/* Where the slot's timeframe sits on this grid moves with
		 * the grid whether or not the slot's own operation can. */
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
		 * alike. */
		entry->end_radio = rstx_core_mask_radio(core,
				entry->end_radio + delta_radio);
		entry->end_sys += (rstx_system_instant_t)delta_sys;
		if (entry->kind == RSTX_CORE_ENTRY_TIMEFRAME) {
			entry->tf_tref_sys += (rstx_system_instant_t)delta_sys;
		}
		if (entry->has_sleep) {
			entry->sleep_s_sys += (rstx_system_instant_t)delta_sys;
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
 * begins, in system time: TREF's own expression, which a pair sampled
 * when TREF was established gave, plus the slot's offset floored.
 *
 * It is not exact, and what reads it does not need it to be. Where the
 * binding declares an integer ratio TREF is the tick that contains it,
 * so the value is never later than the slot's start and at most two
 * floors earlier; on the frequency quotient TREF is the nearest tick,
 * so the value lies between half a tick after the slot's start and a
 * tick and a half before it. The comparisons that read it answer in
 * system time only outside a tick either side and settle the rest in
 * radio time, where the grid instant is exact (`grid_instant_future`),
 * and the wake instant that reads it is taken a tick earlier on the
 * quotient path.
 *
 * The quotient path splits `ticks` at the radio frequency before it
 * scales them, so no intermediate leaves 64 bits unless the instant
 * itself would - the remainder's product is a remainder times a
 * frequency, both below 2^32, and the quotient's product is a part of
 * the instant - whatever interval the 64-bit counter carries.
 *
 * @param core The Core instance.
 * @param ticks Radio ticks from TREF.
 * @return The instant in system time.
 */
static rstx_system_instant_t grid_sys(const struct rstx_core *core,
				      uint64_t ticks)
{
	uint64_t whole, num, den;

	if (core->rad_per_sys != 0) {
		whole = 0u;
		num = ticks;
		den = core->rad_per_sys;
	} else {
		den = core->radio_freq_hz;
		whole = ticks / den * core->port->system_time_freq_hz;
		num = ticks % den * core->port->system_time_freq_hz;
	}
	return core->tref_sys + (rstx_system_instant_t)(whole + num / den);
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
 * @brief Whether a grid instant is still ahead.
 *
 * Is a grid instant still ahead - the end of the timeframe scheduled
 * last, which says whether a timeframe is active, the end of an
 * upcoming entry, which says whether it has run to completion, the end
 * of the latest skip, which says whether a skip is still a future slot,
 * or the start of a timeframe scheduled behind the running one, which
 * says whether TREF refers to it yet?
 *
 * The comparison is in SYSTEM time. Nothing bounds how long a client may
 * leave an instance alone before it asks, and a radio difference is
 * defined only within half the counter's wraparound period, so a radio
 * instant left behind by an idle client would read as ahead again.
 * System time answers while the radio sleeps, and its difference is
 * taken across `SystemInstant`'s wraparound as the radio's is across the
 * counter's: read as a signed 64-bit quantity, it is right while the two
 * lie within half the binding's 64-bit range of each other, which no run
 * approaches.
 *
 * It answers every case but one, and the exception is a WINDOW rather
 * than an instant. A SystemInstant denotes the start of its tick, so an
 * instant inside the tick already running reads as equal to now there,
 * and system time has no finer question to ask. Beside that, the
 * instant's system-time expression is itself a floor that can sit a
 * tick low: the conversion has a sub-tick remainder, and a reference
 * adopted by `CORE_Tref_Sync_Command` or established by
 * `CORE_Tref_Set_Command` lands wherever inside its tick the radio put
 * it, which no field of the system-time pair can express. Both errors
 * are under a tick, so a difference of two or more settles the question
 * whichever way it points and a difference of one or less does not.
 *
 * That window is decided in radio time, where `end_radio` is exact - it
 * is the grid instant itself rather than a conversion of one. The
 * difference read there is bounded by two system ticks by construction,
 * so the aging the paragraph above keeps the comparison out of the
 * radio domain for cannot be reached through it. While the RAL is in
 * SLEEP the counter is served but not guaranteed to run, so nothing
 * establishes which side of the instant now is, and inside the window
 * the instant is taken as still ahead without waking the RAL for it.
 *
 * @param core The Core instance.
 * @param end_sys The instant in system time.
 * @param end_radio The same instant in radio time.
 * @return True where the instant is ahead of now, or cannot be established to
 *         have passed.
 */
static bool grid_instant_future(struct rstx_core *core,
				rstx_system_instant_t end_sys,
				rstx_ral_instant_t end_radio)
{
	rstx_ral_instant_t now_radio;
	int64_t dsys = (int64_t)(end_sys - rstx_core_system_now(core));

	if (dsys > 1) {
		return true;
	}
	if (dsys < -1) {
		return false;
	}
	if (ral_asleep(core) || rstx_core_radio_now(core, &now_radio) != 0) {
		return true;
	}
	return rstx_ral_compute_diff(now_radio, end_radio,
				     core->radio_tick_width) > 0;
}

/*
 * TREF as the Overview defines it: the start of the current timeframe. A
 * timeframe scheduled while another runs is placed on the grid from the
 * start Core computed for it at the acceptance, and TREF refers to that
 * start once the timeframe begins and not before, so the current
 * timeframe is the latest one whose start has been reached: each start
 * marker keeps its timeframe's TREF and the markers stand in the order
 * the timeframes were scheduled. A start is judged as every grid instant
 * is, in system time outside a tick either side of it and in radio time
 * inside one, and taken as not yet reached where the RAL is in SLEEP
 * inside that tick (`grid_instant_future`). Where no timeframe has begun
 * the earliest scheduled one is the current one, its start being the
 * TREF a Set or a synchronization established; where none is scheduled,
 * that TREF is the one Core holds. Answers the start marker of the
 * current timeframe, or NULL where there is none, and the TREF in both
 * clocks.
 */
struct rstx_core_entry *rstx_core_tref_current(struct rstx_core *core,
					       rstx_ral_instant_t *radio,
					       rstx_system_instant_t *sys)
{
	struct rstx_core_entry *current = NULL;

	for (uint8_t i = 0; i < core->up_count; i++) {
		struct rstx_core_entry *marker = rstx_core_up_at(core, i);

		if (marker->kind != RSTX_CORE_ENTRY_TIMEFRAME) {
			continue;
		}
		if (current != NULL &&
		    grid_instant_future(core, marker->tf_tref_sys,
					marker->tf_tref_radio)) {
			break;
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
 * scheduled it closes, and the ring is the record: `up_first_action`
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
 * A SKIP has no lifecycle to close, because it is never placed in the
 * ring, and the remainder of a cancelled action slot is a skip; so a
 * skip is future until the end of the TU interval it took, and that is
 * a grid instant compared with now as every grid instant is
 * (`grid_instant_future`). Only the latest skip's end is kept, since
 * slots are allocated in order and no earlier skip ends later.
 */
bool rstx_core_schedule_has_future_slot(struct rstx_core *core)
{
	if (up_first_action(core) >= 0) {
		return true;
	}
	return core->skip_pending &&
	       grid_instant_future(core, core->last_skip_end_sys,
				   core->last_skip_end_radio);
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
 * instant a command asks about at an instant of its own.
 */
bool rstx_core_timeframe_active(struct rstx_core *core)
{
	if (!core->tf_open) {
		return false;
	}
	if (core->tf_alloc_tuc < core->tf_duration_tu) {
		return true;
	}
	return grid_instant_future(core, grid_sys(core, core->tf_span_ticks),
				   rstx_core_mask_radio(core,
					core->tref_radio + core->tf_span_ticks));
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
 * Retain a closed RX action, evicting the oldest entry. A reception
 * that did not end SUCCESS is retained with no time field, so a
 * synchronization from it is refused ERROR_NOT_SYNCHRONIZABLE, whether
 * protection is on or off.
 *
 * @param core The Core instance.
 * @param done The reception's upcoming entry.
 * @param t_rx The radio instant the frame was received at.
 * @param time The header time fields the reception carried.
 */
static void retain_rx(struct rstx_core *core,
		      const struct rstx_core_entry *done,
		      rstx_ral_instant_t t_rx,
		      const struct rx_time_fields *time)
{
	struct rstx_core_expired *ex = &core->expired[core->ex_next];

	core->ex_next = (uint8_t)((core->ex_next + 1u) % RSTX_CORE_EXPIRED_CAP);
	ex->valid = true;
	ex->handle = done->handle;
	ex->t_rx = t_rx;
	ex->has_tuc = time->has_tuc;
	ex->tuc = time->tuc;
	ex->tuc_ticks = (uint64_t)time->tuc * core->tu_size;
	ex->has_tfc = time->has_tfc;
	ex->tfc = time->tfc;
	/* The action's own timeframe, not whichever one is standing now:
	 * the next timeframe may already have been accepted while this
	 * reception was pending. */
	ex->tf_gen = done->tf_gen;
	ex->tf_tref_radio = done->tf_tref_radio;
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
 * @brief Store a value little-endian into a PSDU.
 *
 * Little-endian store of `len` octets of `value`, returning the next
 * offset, so a caller writes fields in the order the diagram has
 * them without repeating the shift arithmetic per field.
 *
 * @param psdu The PSDU written.
 * @param off Offset of the first octet.
 * @param value The value stored.
 * @param len Octets stored.
 * @return The offset after the stored octets.
 */
static uint16_t put_le(uint8_t *psdu, uint16_t off, uint64_t value,
		       uint16_t len)
{
	uint16_t i;

	for (i = 0; i < len; i++) {
		psdu[off + i] = (uint8_t)((value >> (8u * i)) & 0xffu); /* bare: shift 8u, mask 0xffu */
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
	/* Every frame Core transmits carries both time fields, and a
	 * protected one `Aux Sec` where it asks for it. */
	len = (uint16_t)(len + RSTX_CORE_HDR_TFC_LEN + RSTX_CORE_HDR_TUC_LEN);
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
 * @param at Where the field starts in the PSDU.
 */
static void put_aux_sec(const uint8_t *seed, uint8_t *at)
{
	memcpy(at, seed, RSTX_CORE_HDR_AUX_SEC_LEN);
}

/**
 * @brief Write a transmission's Core header and payload into its PSDU.
 *
 * Write the Core header `tx_header_size` measured, and the payload
 * behind it, into the PSDU whose partition the transmit procedure has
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
	uint8_t *psdu = pb->psdu;
	uint16_t data_len = entry->packet->data_len;
	uint16_t hdr = tx_header_size(core, params);
	enum rstx_core_addr_mode dst = params->dst_addr_mode;
	enum rstx_core_addr_mode src = params->src_addr_mode;
	bool src_pan = tx_src_pan(core, params);
	bool aux = tx_aux_sec(core, params);
	uint16_t fc = RSTX_CORE_HDR_FC_TYPE_OPENSTX |
		      RSTX_CORE_HDR_FC_BIT_TFC |
		      RSTX_CORE_HDR_FC_BIT_TUC |
		      (uint16_t)((uint16_t)dst <<
				 RSTX_CORE_HDR_FC_DST_MODE_SHIFT) |
		      (uint16_t)((uint16_t)src <<
				 RSTX_CORE_HDR_FC_SRC_MODE_SHIFT);
	uint16_t off;

	if (src_pan) {
		fc |= RSTX_CORE_HDR_FC_BIT_PANID_COMPRESSION;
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
	/* Normalize a payload left shifted by a previous RX delivery,
	 * or by a transmission whose header was a different width. */
	if (entry->packet->data != psdu + hdr) {
		memmove(psdu + hdr, entry->packet->data, data_len);
		entry->packet->data = psdu + hdr;
	}
	off = put_le(psdu, 0, fc, RSTX_CORE_HDR_SIZE_MIN);
	if (dst != RSTX_CORE_ADDR_MODE_NONE) {
		off = put_le(psdu, off, params->dst_pan_id, RSTX_CORE_HDR_PAN_ID_LEN);
		off = put_le(psdu, off, params->dst_addr, addr_mode_len(dst));
	}
	if (src_pan) {
		off = put_le(psdu, off, core->pan_id, RSTX_CORE_HDR_PAN_ID_LEN);
	}
	if (src != RSTX_CORE_ADDR_MODE_NONE) {
		/* `src_addr` where it is given and the mode is SHORT, and
		 * otherwise the attribute the mode names; a request
		 * giving `src_addr` with an EXTENDED mode was rejected at
		 * its intake. */
		off = put_le(psdu, off,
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
	 * The header is written once, here: a later change of the TFC
	 * rewrites none of it. */
	off = put_le(psdu, off, entry->tfc, RSTX_CORE_HDR_TFC_LEN);
	off = put_le(psdu, off, entry->pta_tuc, RSTX_CORE_HDR_TUC_LEN);
	if (aux) {
		/* The seed the nonce was fixed with at the acceptance,
		 * which leads the nonce's octets: a seed drawn since,
		 * for another command, is not this frame's. */
		put_aux_sec(entry->nonce, psdu + off);
	}
	/* `psdu_length` is not written here: the declaration that precedes
	 * this write set it to `H + data_len + F`, the frame check
	 * sequence being the RAL's to compute behind the payload. */
}

/**
 * @brief The region a Core header lies in.
 *
 * The region a Core header lies in: `BUFFER_REGION_AUTHENTICATED` where
 * the partition authenticates it, `BUFFER_REGION_UNSECURED` otherwise
 * (slot_regions_try). Core declares one of the two and leaves the other
 * empty, so both start at the PSDU's first octet and a header offset is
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
	return pb->psdu_region_authenticated_size != 0U ?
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
	return (uint16_t)(pb->psdu_region_unsecured_size +
			  pb->psdu_region_authenticated_size);
}

/**
 * @brief Make a received PSDU readable before it is parsed.
 *
 * Make a received PSDU readable before anything parses it: the receive
 * procedure's `RAL_Buffer_Ensure_Available_Command` over `from = 0` to
 * `to = psdu_length - F`, the header parsed only once it succeeded.
 *
 * On a tightly coupled buffer the octets belong to the radio until
 * Ensure_Available fetches them (ral-buffer-manager-service.md), and
 * Core is the only layer that can ask, since the upper layer never
 * touches a PacketBuffer. The length is the one the reception delivered,
 * which it left in the buffer's `psdu_length`, and not the capacity the
 * partition was declared at, the last region of which the reception
 * ended with the frame. The span is requested as one command per region
 * it crosses, each naming its region and addressed inside it, which is
 * how a client states what protection the octets carry, and a reception
 * that concluded SUCCESS left `BUFFER_REGION_ENCRYPTED` deciphered and
 * verified. A GPPB moves no octets, so on this tree's platforms the
 * request is a validated no-op.
 *
 * @param core The Core instance.
 * @param pb The reception's PacketBuffer.
 * @param psdu_length The PSDU length the reception delivered.
 * @return 0 where every `RAL_Buffer_Ensure_Available_Command` succeeded,
 *         nonzero otherwise.
 */
static int rx_make_readable(struct rstx_core *core,
			    struct rstx_ral_packet_buffer *pb,
			    uint16_t psdu_length)
{
	uint16_t clear = hdr_clear(pb);
	/* What the regions hold of this frame: the PSDU less a frame check
	 * sequence the PHY counts inside it, which lies in none of them and
	 * which Core does not read. */
	const uint16_t fcs = rstx_core_psdu_fcs_len(core);
	const uint16_t extent =
		(psdu_length > fcs) ? (uint16_t)(psdu_length - fcs) : 0U;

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
 * @brief Parse a received Core header and point the CorePacket at its payload.
 *
 * Points core_packet data/data_len at the payload region on success.
 *
 * @param core The Core instance.
 * @param packet The reception's CorePacket.
 * @param time Set to the header time fields the frame carries.
 * @param psdu_length The PSDU length the reception delivered.
 * @param secured Whether the reception's partition is protected.
 * @return 0 where the header is admitted, a negative code naming the check that
 *         refused it otherwise.
 */
static int rx_parse(const struct rstx_core *core,
		    struct rstx_core_packet *packet,
		    struct rx_time_fields *time,
		    uint16_t psdu_length, bool secured)
{
	struct rstx_ral_packet_buffer *pb = packet->pb;
	uint8_t *psdu = pb->psdu;
	/* The header and the payload, which are what precedes a frame check
	 * sequence the PHY counts inside its PSDU: those octets are the
	 * RAL's and no part of the payload delivered. A PSDU too short to
	 * hold them leaves no header to read either. */
	const uint16_t fcs = rstx_core_psdu_fcs_len(core);
	uint16_t len = (psdu_length > fcs) ? (uint16_t)(psdu_length - fcs) : 0U;
	uint16_t hdr;
	enum rstx_core_addr_mode dst;
	enum rstx_core_addr_mode src;
	uint16_t dst_bits;
	uint16_t src_bits;
	uint16_t fc;
	uint16_t i;
	/* Where the fields read below lie, an offset of 0 being a field the
	 * frame does not carry (hdr_walk). */
	struct hdr_layout lay;

	if (len < RSTX_CORE_HDR_SIZE_MIN) {
		return -EIO;
	}
	fc = (uint16_t)psdu[0] | (uint16_t)((uint16_t)psdu[1] << 8); /* bare: shift 8 */
	/*
	 * A frame this Core does not implement is refused rather than
	 * read: a frame type that is not the OpenSTX one, a version from
	 * a later revision of the format, and a reserved bit that
	 * something else has given a meaning. Like every refusal of this
	 * walk it concludes the reception ERROR_RX_FAILED; the codes the
	 * walk returns name which check refused and nothing more. Telling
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
	hdr_walk(fc, &lay);
	hdr = lay.size;
	/*
	 * The whole header is measured before any field of it is read,
	 * so this is the one bound the walk needs: a frame shorter than
	 * what its own Frame Control field announces is refused here,
	 * and nothing behind the field list is ever read out of it.
	 * Checking per field instead would leave every check backed by
	 * this one and none of them deciding anything. `len` being
	 * `psdu_length - F`, it is the receive procedure's
	 * `psdu_length < H + F`.
	 */
	if (len < hdr) {
		return -EIO;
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
		uint16_t dst_pan = (uint16_t)psdu[lay.dst_pan_off] |
				   (uint16_t)((uint16_t)psdu[lay.dst_pan_off + 1]
					      << 8); /* bare: shift 8 */

		if (dst_pan != core->pan_id &&
		    dst_pan != RSTX_CORE_PAN_ID_BROADCAST) {
			return -EXDEV;
		}
	}
	if (lay.tfc_off != 0u) {
		time->tfc = 0;
		for (i = 0; i < RSTX_CORE_HDR_TFC_LEN; i++) {
			time->tfc |= (uint64_t)psdu[lay.tfc_off + i] << (8u * i); /* bare: shift 8u */
		}
		time->has_tfc = true;
	}
	if (lay.tuc_off != 0u) {
		time->tuc = 0;
		for (i = 0; i < RSTX_CORE_HDR_TUC_LEN; i++) {
			time->tuc |= (uint32_t)psdu[lay.tuc_off + i] << (8u * i); /* bare: shift 8u */
		}
		time->has_tuc = true;
	}
	if (lay.aux_off != 0u) {
		memcpy(time->aux_sec, psdu + lay.aux_off,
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
			time->src_addr |= (uint64_t)psdu[lay.src_off + i] <<
					  (8u * i); /* bare: shift 8u */
		}
	}
	/* The octet that follows the header, and `psdu_length - H - F`
	 * of them. */
	packet->data = psdu + hdr;
	packet->data_len = (uint16_t)(len - hdr);
	return 0;
}

/**
 * @brief Load a little-endian field of a received header.
 *
 * Little-endian load of `len` octets at `off` of a received header.
 *
 * @param psdu The received PSDU.
 * @param off Offset of the field's first octet.
 * @param len Octets of the field.
 * @return The field's value.
 */
static uint32_t hdr_get_le(const uint8_t *psdu, uint16_t off, uint16_t len)
{
	uint32_t value = 0u;

	for (uint16_t i = 0; i < len; i++) {
		value |= (uint32_t)psdu[off + i] << (8u * i); /* bare: shift 8u */
	}
	return value;
}

/**
 * @brief The TUC a reception holds its frame to.
 *
 * The TUC a reception holds its frame to, `TUC_slot + coreTxOffset` as
 * the three octets of the field and of the nonce carry it.
 *
 * @param entry The reception's upcoming entry.
 * @return `TUC_slot + coreTxOffset` as three octets carry it.
 */
static uint32_t rx_own_tuc(const struct rstx_core_entry *entry)
{
	return entry->pta_tuc & (RSTX_CORE_TUC_LIMIT - 1u);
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
 * comes from Core and the command, `psdu` is not read and may be NULL.
 * An EXTENDED source is not a short source address, so a frame carrying
 * one takes `src_addr` as one without a source does. Returns false where
 * a value the nonce needs is neither in the frame nor available to Core,
 * which refuses the frame.
 *
 * @param entry The reception's upcoming entry.
 * @param psdu The received PSDU, or NULL where no value comes from the frame.
 * @param lay The header the reception's `frame_control` describes.
 * @param nonce Set to the nonce.
 * @return False where a value the nonce needs is neither in the frame nor
 *         available to Core.
 */
static bool rx_nonce(const struct rstx_core_entry *entry, const uint8_t *psdu,
		     const struct hdr_layout *lay,
		     uint8_t nonce[RSTX_RAL_CRYPTO_NONCE_LEN])
{
	const uint8_t *seed;
	uint16_t src;

	if (lay->aux_off != 0u) {
		seed = psdu + lay->aux_off;
	} else if (entry->rx_has_aux_sec) {
		seed = entry->rx_aux_sec;
	} else {
		return false;
	}
	if (lay->src == RSTX_CORE_ADDR_MODE_SHORT) {
		src = (uint16_t)hdr_get_le(psdu, lay->src_off,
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
			      hdr_get_le(psdu, lay->tfc_off,
					 RSTX_CORE_HDR_TFC_LEN),
			      hdr_get_le(psdu, lay->tuc_off,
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
 * @param psdu The received PSDU.
 * @param lay The header the reception's `frame_control` describes.
 * @return True where the frame's Frame Control field and time fields are the
 *         ones held.
 */
static bool rx_header_admitted(const struct rstx_core_entry *entry,
			       const uint8_t *psdu,
			       const struct hdr_layout *lay)
{
	if (hdr_get_le(psdu, 0, RSTX_CORE_HDR_SIZE_MIN) !=
	    entry->frame_control) {
		return false;
	}
	if (!entry->rx_own_time) {
		return true;
	}
	if (lay->tfc_off != 0u &&
	    hdr_get_le(psdu, lay->tfc_off, RSTX_CORE_HDR_TFC_LEN) !=
	    (uint32_t)entry->tfc) {
		return false;
	}
	if (lay->tuc_off != 0u &&
	    hdr_get_le(psdu, lay->tuc_off, RSTX_CORE_HDR_TUC_LEN) !=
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
	/* The timeframe the FRAME was sent in, which is what a layer
	 * above can act on; this node's own number is Core's, which
	 * `coreTimeframeCounter` serves. Absent on every conclusion
	 * that delivered no header. */
	if (time != NULL) {
		evt.schedule_rx_end.has_tfc = time->has_tfc;
		evt.schedule_rx_end.tfc = time->tfc;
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

uint64_t rstx_core_timeframe_counter(const struct rstx_core *core)
{
	return core->tf_counter;
}

/*
 * The head of a transmission: the smallest `coreTxOffset` whose span
 * covers what the bound PHY puts on air before the PTA Core anchors a
 * slot to, its sync header and PHY header, as the RAL served it when
 * Core was initialised (`phyPrePtaDuration`). A layer above that
 * contains its operations in their slots sets the offset past it and
 * `coreRxGuard` together, a reception's window opening one guard ahead
 * of the PTA; Core refuses nothing below either.
 */
uint32_t rstx_core_tx_offset_floor_tu(const struct rstx_core *core)
{
	uint64_t lead = core->pre_pta_air;

	/*
	 * Ceiling division: a partial TU of overhang still leaves octets
	 * outside the slot, so the floor is the next whole TU up. In 64
	 * bits, because `coreTuSize` is a 32-bit attribute a client may
	 * write to its full range and the numerator would wrap for a TU
	 * within one lead of the top - returning 0 for a floor of 1,
	 * which is a public function answering a question wrongly.
	 */
	return (uint32_t)((lead + core->tu_size - 1u) / core->tu_size);
}

/**
 * @brief The interval the RAL requires a transmit command to precede its
 *        `tx_at`.
 *
 * The interval by which the RAL requires `RAL_Tx_Schedule_Command` to
 * precede its `tx_at`: `radioSchedulingLead` increased by
 * `phyTxRmarkerOffset`, both as Core read them when it was initialised.
 * The offset is the RAL instance's own calibration, which no command
 * Core issues writes, so the sum is the instance's for its life.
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
 * it the binding's longest interval from a conclusion to the RAL's
 * processing of the command Core issues there.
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

/**
 * @brief The on-air duration of a received PPDU after its PTA, for the largest
 *        frame a buffer accepts.
 *
 * The on-air duration of the part of a received PPDU that follows the
 * PTA, for the largest complete on-air PSDU a PacketBuffer accepts whose
 * `room` behind the RAL's `bufferSpaceMargin` is given: that room,
 * bounded while security is on by the PHY's maximum less the MIC
 * (rstx_core_rx_psdu_bound), the MIC of `coreMicSize` octets the frame
 * carries behind it there, and the octets the PHY airs after both that
 * the PSDU does not count. A CorePacket's room is
 * `L + max_data_len + F`, so the figure is the CorePacket's own. It is
 * every reception's `frame_timeout` and the frame half of what a
 * discovery window holds past its late edge. The rate and what the PHY
 * airs after the complete on-air PSDU are the RAL's `phyOctetDuration`
 * and `phyTrailerDuration` as it served them when Core was initialised.
 * A RAL serving neither makes the value 0, the RAL's ignore value, and a
 * reception there is bounded by the frame the radio reports ending.
 *
 * @param core The Core instance.
 * @param room The octets the PacketBuffer holds behind the RAL's
 *             `bufferSpaceMargin`.
 * @return The duration in radio ticks, 0 where the RAL serves neither rate nor
 *         trailer.
 */
static uint64_t rx_frame_air(const struct rstx_core *core, uint32_t room)
{
	uint32_t octets = rstx_core_rx_psdu_bound(core, room);

	if (core->security_enabled) {
		/* The MIC that follows the payload is `coreMicSize` octets
		 * long. */
		octets += core->mic_size;
	}
	return (uint64_t)octets * core->octet_air + core->trailer_air;
}

/**
 * @brief What a reception holds past its window's late edge.
 *
 * What a reception holds past its window's late edge: the conclusion of
 * an empty window, which is the platform's detection interval, or the
 * whole of the largest frame the window can deliver, whichever is
 * longer. A discovery window's late edge is placed so this falls inside
 * the slot, and a guarded window's drift term is held so it does: the
 * reception a slot contains runs to the later of the two.
 *
 * @param core The Core instance.
 * @param room The octets the PacketBuffer holds behind the RAL's
 *             `bufferSpaceMargin`.
 * @return The longer of the detection interval and the largest frame's airtime,
 *         in radio ticks.
 */
static uint64_t rx_late_hold(const struct rstx_core *core, uint32_t room)
{
	uint64_t detect = core->rx_detect;
	uint64_t air = rx_frame_air(core, room);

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
 * @param room The octets the PacketBuffer holds behind the RAL's
 *             `bufferSpaceMargin`.
 * @return The room in radio ticks.
 */
static uint64_t rx_late_reserve(const struct rstx_core *core,
				uint64_t tx_lead, uint32_t room)
{
	return rx_late_hold(core, room) + rx_next_arm(core, tx_lead);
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
 * interval) concludes an EMPTY slot no later than the slot boundary and
 * the next queued action still clears the RAL schedule lead. Both edges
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
 * @param room The octets the PacketBuffer holds behind the RAL's
 *             `bufferSpaceMargin`.
 * @return True where discovery was asked for and the slot is long enough to
 *         hold a discovery window.
 */
static bool rx_discovery_window(const struct rstx_core *core, bool discovery,
				uint64_t slot_ticks, uint64_t tx_lead,
				uint32_t room)
{
	uint64_t reserve = rx_late_reserve(core, tx_lead, room);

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
 * @param room The octets the PacketBuffer holds behind the RAL's
 *             `bufferSpaceMargin`.
 * @return The window's width past its expected PTA, in radio ticks.
 */
static uint64_t rx_window_span(const struct rstx_core *core, bool discovery,
			       uint64_t slot_ticks, uint64_t drift,
			       uint64_t tx_lead, uint32_t room)
{
	uint64_t off, hold, span;

	if (!rx_discovery_window(core, discovery, slot_ticks, tx_lead,
				 room)) {
		return (uint64_t)core->rx_guard + drift;
	}
	off = (uint64_t)core->tx_offset_tu * core->tu_size;
	hold = rx_late_hold(core, room);
	span = slot_ticks - rx_late_reserve(core, tx_lead, room);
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
uint64_t rstx_core_scan_blind_ticks(const struct rstx_core *core,
				    uint32_t slot_tu, uint16_t max_data_len)
{
	uint64_t slot_ticks = (uint64_t)slot_tu * core->tu_size;
	uint32_t room = rstx_core_packet_room(core, max_data_len);
	uint64_t tx_lead = core_tx_lead(core);
	uint64_t covered = (uint64_t)core->rx_guard +
			   rx_window_span(core, true, slot_ticks, 0u, tx_lead,
					  room);

	return slot_ticks > covered ? slot_ticks - covered : 0u;
}

/*
 * The airtime every reception into a CorePacket of `max_data_len` is
 * armed with as its `frame_timeout`, served from the function that arms
 * it rather than restated.
 */
uint64_t rstx_core_rx_frame_air_ticks(const struct rstx_core *core,
				      uint16_t max_data_len)
{
	return rx_frame_air(core, rstx_core_packet_room(core, max_data_len));
}

/*
 * `coreActionLead`: the room the next slot's action needs ahead of its
 * own PTA, as the discovery tail and the late drift share reserve it
 * (rx_next_arm), which the Configuration Service serves to a layer above
 * that sizes its slots. Core issues that action's RAL command no earlier
 * than the lifecycle of the previous slot's closes, so this is how far
 * ahead of its expected PTA a slot's action may conclude and leave it
 * its command.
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
	 * and on the 64-bit counter both ports declare that offset
	 * stays far inside the half period.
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
	uint64_t rad;

	if (core->sys_accuracy_ppb == 0u || elapsed_sys == 0u) {
		return 0u;
	}
	rad = rstx_core_age_radio(core, elapsed_sys);
	if (rad >= (UINT64_MAX - (RSTX_CORE_PPB_ONE - 1ull)) / core->sys_accuracy_ppb) {
		return max_w;
	}
	rad = (rad * (uint64_t)core->sys_accuracy_ppb + (RSTX_CORE_PPB_ONE - 1ull)) /
	      RSTX_CORE_PPB_ONE;
	return rad > max_w ? max_w : rad;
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
 * of; the offset, the guard and the longer of the frame and the detection
 * interval are what the layer above sizes the slot for.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @param slot_ticks The slot's duration in radio ticks.
 * @return The term in radio ticks, 0 where the window takes none.
 */
static uint64_t rx_action_drift(const struct rstx_core *core,
				const struct rstx_core_entry *entry,
				uint64_t slot_ticks)
{
	if (rx_discovery_window(core, entry->discovery, slot_ticks,
				core_tx_lead(core),
				rstx_core_buffer_room(core,
						      entry->packet->pb))) {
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
	return rx_drift_ticks(core,
			      rx_elapsed_sys(core,
					     rstx_ral_compute_diff(
						     core->tref_radio,
						     entry->target_radio,
						     core->radio_tick_width)));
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
 * the longest the path from a conclusion to the RAL's own sample takes.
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
 * @return The term in radio ticks, limited so the RAL can still arm the early
 *         edge.
 */
static uint64_t rx_early_term(struct rstx_core *core,
			      const struct rstx_core_entry *entry,
			      uint64_t drift)
{
	rstx_ral_instant_t now;
	rstx_ral_instant_diff_t ahead;
	uint64_t floor;

	if (drift == 0u || rstx_core_radio_now(core, &now) != 0) {
		return 0u;
	}
	ahead = rstx_ral_compute_diff(now, entry->target_radio,
				      core->radio_tick_width);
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
 * the end of the largest frame whose PTA is at `rx_max_at` and the
 * detection deadline one detection interval past it. So the early edge
 * has what the offset leaves ahead of the guard and those headers, and
 * the late edge what the slot leaves past the offset, the guard, the
 * longer of that frame's airtime and the detection interval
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
 * @param room The octets the PacketBuffer holds behind the RAL's
 *             `bufferSpaceMargin`.
 * @return The room in radio ticks, 0 where the slot leaves none.
 */
static uint64_t rx_drift_room_late(const struct rstx_core *core,
				   uint64_t slot_ticks, uint32_t room)
{
	uint64_t off = (uint64_t)core->tx_offset_tu * core->tu_size;
	uint64_t arm = rx_next_arm(core, core_tx_lead(core));
	uint64_t held = off +
			(uint64_t)core->rx_guard + rx_late_hold(core, room);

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
 * of these five lines to diverge from, and the tests assert the
 * channels this produces as literal values, so a platform on which it
 * did differ would fail them rather than hop differently in silence.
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
 * `psdu_length = H + data_len + F`, before anything of it is written.
 * The length is the frame's and not the buffer's capacity, because the
 * declared length fixes where the third region ends and every
 * region-relative address is translated through the partition standing
 * at the time, so a declaration left at the capacity would answer a
 * client for octets the frame does not reach. The longest PSDU it
 * accepts is what a RECEPTION declares, at its submission, for the
 * opposite reason: there the length is the reception's to discover.
 * Returns 0, or nonzero where the RAL refused the declaration, which
 * concludes the action.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @param hdr The Core header's size `H`.
 * @return 0, or nonzero where the RAL refused the declaration.
 */
static int tx_declare(struct rstx_core *core, struct rstx_core_entry *entry,
		      uint16_t hdr)
{
	uint32_t psdu_length = (uint32_t)hdr + entry->packet->data_len +
			       rstx_core_psdu_fcs_len(core);
	bool secured;

	/* A length past what the parameter carries is passed as the
	 * largest value it does, which no buffer's fit admits, so the RAL
	 * refuses it as it would the length itself rather than accept the
	 * short one a wrap would leave. */
	if (psdu_length > UINT16_MAX) {
		psdu_length = UINT16_MAX;
	}
	if (!rstx_core_regions_declare_tx(core, entry->packet->pb,
					  (uint16_t)psdu_length, hdr,
					  &secured)) {
		return -1;
	}
	entry->secured = secured;
	return 0;
}

/**
 * @brief Report the frame a transmission's header was written into as touched.
 *
 * Step 5's report: the PSDU the header was just written into is touched
 * over `from = 0` to `to = H + data_len`, at acceptance, as one command
 * per region the span crosses, each naming its region and addressed
 * inside it. Returns 0, or nonzero where the RAL refused a marking,
 * which concludes the action.
 *
 * A transmission adopts the content of every range nobody reported as
 * modified (ral-execution-service.md's reuse rule), and the upper layer
 * exchanges data only through the CorePacket, so Core is the only layer
 * that can report what changed. It cannot know which octets the layer
 * above wrote, so it reports the whole frame content, split at the
 * partition's own boundary: naming the region is how a client states what
 * protection the octets require, and an unsplit range would claim the
 * encrypted ones need none. Nothing of the frame is written afterwards,
 * so nothing later is marked. A GPPB answers as a validated no-op.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @return 0, or nonzero where the RAL refused a marking.
 */
static int tx_mark(struct rstx_core *core, struct rstx_core_entry *entry)
{
	struct rstx_ral_packet_buffer *pb = entry->packet->pb;
	uint16_t clear = hdr_clear(pb);
	/* The frame content, which ends short of a frame check sequence
	 * the PHY counts inside its PSDU: its octets are the RAL's to
	 * compute, so Core reports no content of them. */
	uint16_t extent = (uint16_t)(pb->psdu_length -
				     rstx_core_psdu_fcs_len(core));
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
 * outstanding and this one is not yet submitted, so the write is served
 * and the next operation armed is the one that carries it.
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
 * @brief The TFC of the timeframe a reception is scheduled in, as Core numbers
 *        it now.
 *
 * The TFC of the timeframe a reception is scheduled in, as Core numbers
 * that timeframe now: the TFC of the most recently scheduled timeframe
 * less the timeframes scheduled since the reception's own, modulo 2^32.
 * A synchronization sets the TFC of the frame's timeframe and with it
 * the numbering of every timeframe after it, so a reception queued
 * across one takes the number it gives wherever the number is read.
 *
 * @param core The Core instance.
 * @param entry The reception's schedule entry.
 * @return The TFC, modulo 2^32.
 */
static uint64_t rx_timeframe_tfc(const struct rstx_core *core,
				 const struct rstx_core_entry *entry)
{
	return (core->tf_counter - (uint64_t)(uint32_t)(core->tf_gen -
							entry->tf_gen)) &
	       (RSTX_CORE_TFC_LIMIT - 1u);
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

/**
 * @brief Submit an action's RAL command.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @return 0, or nonzero where the action could not be submitted and concludes.
 */
static int submit_entry(struct rstx_core *core, struct rstx_core_entry *entry)
{
	bool secured;

	/* A RAL in SLEEP is woken before anything is submitted to it
	 * (transmit step 6 and receive step 2), and a wake it refuses
	 * concludes the action with nothing submitted. */
	if (rstx_core_ral_awake(core) != 0) {
		return -1;
	}
	/* A reception's channel is selected from the TFC of its timeframe
	 * as Core numbers that timeframe now, and a nonce committed with
	 * the command is built from the same; where the nonce is built
	 * and the header checked later, the hold and the TFC are read
	 * again there (on_rx_data, on_rx_end). */
	if (entry->kind == RSTX_CORE_ENTRY_RX) {
		entry->tfc = rx_timeframe_tfc(core, entry);
	}
	if (hop_apply(core, entry) != 0) {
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
	 * at the largest PSDU the buffer accepts, or while protection is
	 * on the header `frame_control` describes authenticated and
	 * `H + max_data_len + F` in all. Per action rather than left
	 * standing from the create: a transmission from the same
	 * CorePacket declares its own frame, so the partition a reception
	 * needs is not the one it would find. A declaration the RAL
	 * refuses fails the reception, which is not scheduled.
	 */
	struct hdr_layout expect;

	hdr_walk(entry->frame_control, &expect);
	if (!rstx_core_regions_declare_rx(core, entry->packet, expect.size,
					  &secured)) {
		return -1;
	}

	uint64_t slot_ticks = (uint64_t)entry->duration_tu * core->tu_size;
	uint32_t room = rstx_core_buffer_room(core, entry->packet->pb);
	uint64_t drift = rx_action_drift(core, entry, slot_ticks);
	uint64_t late_room = rx_drift_room_late(core, slot_ticks, room);
	uint64_t rx_span = rx_window_span(core, entry->discovery, slot_ticks,
					  drift < late_room ? drift : late_room,
					  core_tx_lead(core), room);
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
	uint64_t early = rx_early_term(core, entry, drift);
	uint64_t early_room = rx_drift_room_early(core);
	uint64_t rx_early = (uint64_t)core->rx_guard +
			    (early < early_room ? early : early_room);
	struct rstx_ral_rx_params params = {
		/* The PacketBuffer of the action's own CorePacket, which is
		 * what the receive procedure says the `packet` parameter
		 * should be. */
		.packet = entry->packet->pb,
		.rx_min_at = rstx_core_mask_radio(core, entry->target_radio -
				rx_early),
		.rx_max_at = rstx_core_mask_radio(core,
				entry->target_radio + rx_span),
		/* The on-air duration of the part of the PPDU that follows
		 * the PTA, for the largest complete on-air PSDU the
		 * PacketBuffer accepts, the MIC included where the frame is
		 * protected, for every reception whatever its window: a frame
		 * whose PTA is at `rx_max_at` is then received complete. */
		.frame_timeout = rx_frame_air(core, room),
		.scan = false,
		.psdu_trigger_count = 0,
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
			params.psdu_trigger_indexes = &header_last;
			params.psdu_trigger_count = 1;
		}
	}
	submit_mark(core, entry, true);
	if (rstx_ral_rx_schedule(core->ral, &params) != 0) {
		submit_mark(core, entry, false);
		return -1;
	}
	return 0;
}

/*
 * Taking a skip's permission to sleep the radio. The window of permitted
 * skips is attached to the action scheduled next; before that action is
 * submitted, Core sends the RAL to SLEEP once the window has begun and
 * wakes it at W, the latest system tick that still leaves the action's
 * RAL command its target: the window's end or the instant the command
 * reaches back to (a transmission's lead, a reception's early edge),
 * whichever is earlier, less `radioWakeupTime`, `radioSchedulingLead`
 * and the delivery the binding declares for its alarm, and one system
 * tick more where the binding declares no integer ratio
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
};

static void dispatch(struct rstx_core *core);

/**
 * @brief Conclude an action whose submission the RAL refused.
 *
 * A submission the RAL refused concludes the action, and the entry
 * goes on counting until its TU interval has ended, as any concluded
 * slot's does: an entry that has not run to completion cannot be
 * removed to make room for a new one. The entry is read in place and
 * what the end event needs is taken before it is emitted, since a
 * client answering it may move the ring.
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
		retain_rx(core, entry, 0, &(struct rx_time_fields){ 0 });
	}
	up_conclude(core, idx);
	if (rx) {
		emit_rx_end(core, handle, RSTX_CORE_ERROR_RX_FAILED,
			    NULL, NULL);
	} else {
		emit_tx_end(core, handle, RSTX_CORE_ERROR_TX_FAILED);
	}
}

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

/*
 * The transmit intake's lead in system ticks, the transmit calibration
 * Core read at initialisation in it (`core_tx_lead`), and rounded up for
 * the reason the conversion above rounds: an instant this many ticks
 * ahead lies at least the lead ahead.
 */
rstx_system_instant_t rstx_core_tx_lead_sys(const struct rstx_core *core)
{
	return (rstx_system_instant_t)rad_to_sys_ceil(core,
						      core_tx_lead(core));
}

/**
 * @brief The wake instant W for an action carrying a sleep window.
 *
 * W for an action carrying a window.
 *
 * @param core The Core instance.
 * @param entry The action's schedule entry.
 * @return W, in system time.
 */
static rstx_system_instant_t sleep_wake_instant(struct rstx_core *core,
						const struct rstx_core_entry *entry)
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
	ahead = rstx_ral_compute_diff(entry->sleep_e_radio,
				      rstx_core_mask_radio(core,
					      entry->target_radio - reach),
				      core->radio_tick_width);
	lag = (uint64_t)core->wakeup_ticks + (uint64_t)core->sched_lead;
	if (ahead < 0) {
		lag += (uint64_t)(-ahead);
	}
	/*
	 * Earlier still by the interval the binding declares its alarm's
	 * call may follow the instant it is armed for, since the wake is
	 * issued from that call; and by one more tick where the binding
	 * declares no integer ratio, since the window's end is then
	 * expressed through a TREF that may lie up to half a tick after
	 * its radio instant (grid_sys). W then falls no later than the
	 * instant it is computed for on either path.
	 */
	return entry->sleep_e_sys -
	       (rstx_system_instant_t)rad_to_sys_ceil(core, lag) -
	       (rstx_system_instant_t)core->port->alarm_delivery_ticks -
	       (rstx_system_instant_t)(core->rad_per_sys == 0u ? 1u : 0u);
}

/**
 * @brief Put the RAL in SLEEP for Core's own sleep window.
 *
 * Core's own SLEEP command, its outcome captured, and the sleep's start
 * recorded the way a client's is.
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

	if (core->sleep_state == SLEEP_WAIT_START) {
		/* The window has begun: dispatch takes the sleep. */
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

		entry->has_sleep = false;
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
 * @return True where the submission waits.
 */
static bool sleep_hold(struct rstx_core *core, struct rstx_core_entry *entry)
{
	const struct rstx_core_port *port = core->port;
	rstx_system_instant_t now;
	rstx_system_instant_t w;
	bool adopted;

	if (core->sleep_state != SLEEP_NONE &&
	    core->sleep_handle == entry->handle) {
		if (core->sleep_state == SLEEP_WAIT_START ||
		    ral_asleep(core)) {
			return true;
		}
		/* An intake woke the RAL to read radio time. That wake is
		 * not the one the window is slept for and carries no
		 * event; the sleep is taken again while the window lasts. */
		port->alarm_cancel(port);
		core->sleep_state = SLEEP_NONE;
	}
	if (port->alarm_set == NULL) {
		goto no_sleep;
	}
	w = sleep_wake_instant(core, entry);
	now = rstx_core_system_now(core);
	if ((int64_t)(w - entry->sleep_s_sys) <= 0 ||
	    (int64_t)(w - now) <= 0) {
		goto no_sleep;
	}
	if ((int64_t)(entry->sleep_s_sys - now) > 0) {
		if (port->alarm_set(port, entry->sleep_s_sys, sleep_alarm,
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
	adopted = ral_asleep(core);
	if (!adopted && ral_sleep(core) != 0) {
		port->alarm_cancel(port);
		goto no_sleep;
	}
	core->sleep_state = SLEEP_ASLEEP;
	core->sleep_adopted = adopted;
	core->sleep_handle = entry->handle;
	return true;

no_sleep:
	entry->has_sleep = false;
	core->sleep_state = SLEEP_NONE;
	return false;
}

/*
 * The hold re-evaluated at the end of a command. A RAL an intake woke
 * to read radio time is slept again while the window lasts. A window
 * that has not begun waits on an alarm armed for its start as it
 * stood, and a reference a command established since moves the window
 * with the grid: the alarm is armed again for the start, and W, as the
 * command leaves them, and a window the move has begun is slept at
 * once.
 */
void rstx_core_sleep_resume(struct rstx_core *core)
{
	if (core->sleep_state == SLEEP_WAIT_START) {
		core->port->alarm_cancel(core->port);
		core->sleep_state = SLEEP_NONE;
		dispatch(core);
	} else if (core->sleep_state == SLEEP_ASLEEP && !ral_asleep(core)) {
		dispatch(core);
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
		if (entry->has_sleep && sleep_hold(core, entry)) {
			break;
		}
		if (submit_entry(core, entry) == 0) {
			/* The RAL command is outstanding, or it closed before
			 * returning and its end event concluded the action,
			 * which leaves the RAL free for the next one. */
			continue;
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
	 * interval has ended, or at once for a cancellation, whose
	 * remainder is a skip the capacity need not count and the
	 * configuration freeze holds to its end. */
	if (ral_status == RSTX_RAL_CANCELLED) {
		up_remove_at(core, (uint8_t)idx);
		record_cancelled_remainder(core, &done);
	} else {
		up_conclude(core, (uint8_t)idx);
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
	/* What this reception delivered: the buffer's `psdu_length`, which
	 * a reception concluding SUCCESS sets to the PSDU it delivered
	 * before the event that hands the buffer back, and which is read
	 * once, here, on that conclusion alone. */
	uint16_t delivered = 0;

	/* As for a transmission: the lifecycle closes here and the entry
	 * retires at its interval's end, or at once when cancelled. A
	 * reception Core itself cancelled to refuse its frame was not
	 * cancelled by a client: it concludes as a failed reception does. */
	if (ral_evt->rx_schedule_end.command_status == RSTX_RAL_CANCELLED &&
	    !done.refused) {
		up_remove_at(core, (uint8_t)idx);
		record_cancelled_remainder(core, &done);
	} else {
		up_conclude(core, (uint8_t)idx);
	}
	core->ral_busy = false;

	switch (ral_evt->rx_schedule_end.command_status) {
	case RSTX_RAL_SUCCESS:
		t_rx = ral_evt->rx_schedule_end.t_rx;
		delivered = done.packet->pb->psdu_length;
#ifdef CONFIG_READYSTX_CORE_TIMING_DIAG
		/* Timing diagnostics (CONFIG_READYSTX_CORE_TIMING_DIAG):
		 * signed PTA offset of the reception from its slot
		 * boundary, in radio ticks. Diagnostics only -- the Core
		 * API never exposes radio time. */
		RSTX_LOG_INF("rx slot=%u off=%lld", done.start_tuc,
			     (long long)rstx_ral_compute_diff(
					done.target_radio, t_rx,
					core->radio_tick_width));
#endif
		/*
		 * The received PSDU has to be made readable before it is
		 * parsed, region by region (see rx_make_readable): octets
		 * Core cannot read fail the reception for the same reason a
		 * header that does not parse does.
		 */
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
				done.tfc = rx_timeframe_tfc(core, &done);
				hdr_walk(done.frame_control, &lay);
				if (!rx_header_admitted(&done,
							done.packet->pb->psdu,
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
				 * PSDU the buffer could not make readable
				 * never reaches here: that failure is
				 * answered by the branch above. Nothing
				 * of a frame that did not parse is
				 * retained: a field read out of a header
				 * the walk rejected is a field read at a
				 * guessed offset, and a refused member of
				 * another network must retain no TUC a
				 * sync could consume. */
				status = RSTX_CORE_ERROR_RX_FAILED;
				time.has_tuc = false;
				time.has_tfc = false;
				time.src_addr_mode = RSTX_CORE_ADDR_MODE_NONE;
				time.src_addr = 0;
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
	 * reception is retained: `time` is still the zeroed initialiser, so no
	 * TUC a synchronization could consume survives.
	 */
	default:
		status = RSTX_CORE_ERROR_RX_FAILED;
		break;
	}
	retain_rx(core, &done, t_rx, &time);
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
 * @param psdu_index The PSDU index the data event reports.
 */
static void on_rx_data(struct rstx_core *core, uint16_t psdu_index)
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
	if ((uint32_t)psdu_index + 1u != header) {
		return;
	}
	/* The nonce is built, and the header checked, here, so whether Core
	 * holds a TFC and the TFC of the reception's timeframe are read
	 * here. */
	entry->rx_own_time = core->tfc_held;
	entry->tfc = rx_timeframe_tfc(core, entry);
	hdr_walk(entry->frame_control, &lay);
	if (rstx_ral_buffer_ensure_available(core->ral, pb, hdr_region(pb), 0,
					     header) == 0 &&
	    rx_header_admitted(entry, pb->psdu, &lay) &&
	    rx_nonce(entry, pb->psdu, &lay, core->op_nonce) &&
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
		on_rx_data(core, event->rx_data_available.psdu_index);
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
			rstx_core_wake_observed(core);
			/* It ends a slept window: the held action is
			 * submitted at once, and Core, having woken
			 * nothing, emits no event. */
			if (core->sleep_state == SLEEP_ASLEEP) {
				int idx = up_first_action(core);

				sleep_end_for(core, core->sleep_handle);
				if (idx >= 0) {
					rstx_core_up_at(core, (uint8_t)idx)
						->has_sleep = false;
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
 * service answered it. Used at initialisation alone, and that is
 * deliberate rather than a convenience: a Get is refused while the RAL
 * is PENDING or RUNNING, which are the states Core translates from.
 * Every attribute read this way but the transmit calibration is a
 * read-only property of the binding, fixed for the RAL instance's life,
 * so the answer read once is the answer; the calibration is writable,
 * and is read once because the binding gives it to the port before the
 * instance is initialised and no primitive Core issues writes it.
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
	rstx_ral_conf_value_t fcs_len;

	/* Arguments the reads below dereference or divide by; a port with
	 * no system time source is refused here. */
	if (core == NULL || ral == NULL || ral->port == NULL ||
	    port == NULL || port->system_time_now == NULL ||
	    port->system_time_freq_hz == 0) {
		return -EINVAL;
	}
	memset(core, 0, sizeof(*core));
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
	/* A wake alarm a previous instance left armed on this binding
	 * would call into state this initialisation has just cleared. */
	if (port->alarm_cancel != NULL) {
		port->alarm_cancel(port);
	}

	/* Waking the radio is the upper layer's move: init must work on
	 * a RAL in SLEEP (the Configuration Service answers there) and
	 * tolerate one already woken by the application. */

	/*
	 * The RAL's quantities Core computes with, read through the RAL
	 * Configuration Service as the layer above the RAL reads them:
	 * `radioTimeFrequency` for every radio-to-system conversion
	 * (core-overview.md), and eleven of the twelve the Configuration
	 * Service serves beside it, the transmit calibration being read
	 * below - the counter width every radio instant is formed and ordered
	 * within, the scheduling lead and the detection interval a discovery
	 * window's scan tail is sized from, the wake-up time a sleep Core
	 * takes is timed against, a frame's airtime on either side of the
	 * PTA, which a reception's frame deadline and the offset floor are
	 * computed from, the buffer margin an unprotected reception's
	 * partition is declared from, the PHY's maximum PSDU a reception's
	 * frame deadline is bounded by, the nonce's width that says whether
	 * the RAL has a cipher, and the frame check sequence's width `F`
	 * every length Core composes and parses counts.
	 */
	if (!ral_attr_read(core, RSTX_RAL_ATTR_RADIO_TIME_FREQUENCY, &freq) ||
	    freq == 0u ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_RADIO_TIME_COUNTER_WIDTH,
			   &width) ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_RADIO_SCHEDULING_LEAD,
			   &core->sched_lead) ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_PHY_DETECTION_INTERVAL,
			   &core->rx_detect) ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_RADIO_WAKEUP_TIME,
			   &core->wakeup_ticks) ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_PHY_OCTET_DURATION,
			   &core->octet_air) ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_PHY_TRAILER_DURATION,
			   &core->trailer_air) ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_PHY_PRE_PTA_DURATION,
			   &core->pre_pta_air) ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE,
			   &phy_max) ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_BUFFER_SPACE_MARGIN,
			   &margin) ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_NONCE_SIZE, &nonce_size) ||
	    !ral_attr_read(core, RSTX_RAL_ATTR_FCS_LENGTH, &fcs_len)) {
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
	core->radio_freq_hz = freq;
	core->phy_max_psdu = (uint16_t)phy_max;
	core->buffer_margin = (uint16_t)margin;
	core->nonce_size = (uint16_t)nonce_size;
	core->fcs_len = (uint16_t)fcs_len;
	/* 1..64 bits, guaranteed by the bind: the service answers the
	 * width of the port rstx_ral_init accepted, so the mask is the
	 * width's own and the half-wraparound window every interval check
	 * below sizes itself against is the radio's. A 64-bit counter's
	 * mask is every bit, which a shift by the width cannot form. */
	core->radio_tick_width = (uint8_t)width;
	core->radio_mask = (width >= RSTX_CORE_INSTANT_BITS) ? UINT64_MAX :
					    ((uint64_t)1 << width) - 1u;
	/*
	 * Inside a system tick of a grid instant Core decides in radio time
	 * (`grid_instant_future`, `record_cancelled_remainder`), and the
	 * radio difference it takes there is under two system ticks, so a
	 * counter whose half period is shorter than that would wrap inside
	 * the band and order the two instants the wrong way. Refused as a
	 * RAL whose served quantities Core cannot compute with is, the
	 * registration given back.
	 */
	if (rstx_core_half_window(core) <
	    (int64_t)(RSTX_CORE_GRID_BAND_SYS_TICKS * rstx_core_sys_tick_ticks(core))) {
		goto refused;
	}

	/*
	 * The instance starts with `coreSecurityEnabled` FALSE and no key
	 * written, so on a RAL that has a cipher it removes whatever key the
	 * RAL holds: the RAL then holds no key while Core reads FALSE, which
	 * is what a FALSE write leaves. Last, after the reads, so an
	 * initialisation refused for one of them has removed nothing. A RAL
	 * that served the reads is neither PENDING nor RUNNING, the only
	 * states in which it refuses the removal; one that refuses it all the
	 * same is answered as a refused read is - the registration given back
	 * and the key left where it was.
	 */
	if (core->nonce_size != 0u) {
		struct rstx_ral_event evt;

		rstx_core_cap_arm(core, RSTX_RAL_EVT_CRYPTO_REMOVE_KEY_END);
		(void)rstx_ral_crypto_remove_key(ral);
		if (!rstx_core_cap_take(core, &evt) ||
		    evt.crypto_remove_key_end.command_status !=
			    RSTX_RAL_SUCCESS) {
			goto refused;
		}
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
	 * The offset starts at zero, which places every PTA at its slot's
	 * start; a client whose slots are to contain what the bound PHY
	 * airs ahead of the PTA raises it - to
	 * rstx_core_tx_offset_floor_tu() for its transmissions, and past
	 * `coreRxGuard` and `corePrePtaDuration` together, in one whole-TU
	 * rounding, for its receptions. The address attributes start at
	 * the values meaning none assigned; which frames carry addressing
	 * at all is the command's alone.
	 */
	core->tx_offset_tu = 0;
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
	core->short_address = RSTX_CORE_SHORT_ADDRESS_NONE;
	core->extended_address = 0;
	core->pan_id = RSTX_CORE_PAN_ID_BROADCAST;
	/* The security attributes as they read until written: no
	 * protection, no key and a four-octet MIC, over a RAL the
	 * removal above left holding no key. */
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
	 * happens after the last refusal.
	 */
	ral->event_cb = prev_ral_cb;
	ral->user_data = prev_ral_user_data;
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

	/* Entries that have run to completion do not count against the
	 * capacity, and a scheduling intake is where they are found to
	 * have. */
	up_retire(core);

	/*
	 * The refusals this command's Description lists, and no other, in
	 * the order it states them, the first that applies deciding. A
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
			 * Bookkeeping only: queued slots carry precomputed
			 * targets, so the current timeframe is not
			 * disrupted. */
			rstx_system_instant_t sys_now;
			rstx_ral_instant_t radio_now;

			core->tref_radio = rstx_core_mask_radio(core,
					core->tref_radio + core->tf_span_ticks);
			/*
			 * The same instant in system time, re-expressed from
			 * a pair sampled now, as a synchronization expresses
			 * the TREF it establishes: the two expressions of
			 * TREF then differ by the conversion of the interval
			 * from the pair to TREF, whatever the two clocks'
			 * relative drift and however long the grid has run.
			 * The pair is sampled at the transition, waking a
			 * RAL in SLEEP; where the RAL refuses that wake, or
			 * where Core holds no pair because the RAL refused
			 * the reading or system time turned inside every
			 * attempt, the span is converted at the nominal
			 * ratio from the TREF the previous timeframe held,
			 * which the next transition's pair corrects.
			 */
			if (rstx_core_ral_awake(core) == 0 &&
			    rstx_core_time_pair(core, &sys_now,
						&radio_now) == 0) {
				core->tref_sys = rstx_core_tref_sys_at(core,
						sys_now, radio_now,
						core->tref_radio);
			} else {
				core->tref_sys = grid_sys(core,
						core->tf_span_ticks);
			}
			/* One more of this node's own transitions: a
			 * reception retained from an earlier timeframe
			 * corrects the grid by its own timeframe's start
			 * and advances the counter by this count. */
			core->tf_gen++;
			/* The NETWORK's number of the timeframe now
			 * opening, which every frame of it carries and
			 * which the channel selection indexes by. It
			 * advances beside tf_gen and is a different
			 * quantity: a node that joins adopts this one
			 * and leaves tf_gen alone. It wraps modulo 2^32,
			 * the TFC field's four octets, which the nonce
			 * carries whole. */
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
		core->tf_open = true;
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

	tuc &= RSTX_CORE_TUC_LIMIT - 1u;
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
		core->seed_tuc = entry->pta_tuc & (RSTX_CORE_TUC_LIMIT - 1u);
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
 * ERROR_TX_FAILED. Until it is prepared the entry is not submitted, so a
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
	static const struct rstx_core_tx_params broadcast = {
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
	 * NULL is the broadcast default, and it is resolved here rather
	 * than at the write so that the intake check and the header
	 * writer see the same frame.
	 */
	if (params == NULL) {
		params = &broadcast;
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

	up_retire(core);
	status = slot_check(core, duration_tu, RSTX_CORE_REJECTED,
			    RSTX_CORE_REJECTED, RSTX_CORE_REJECTED);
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
			 * committed PSDU (TX header build) or hand the same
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
	 * size, and Core places it there all the same. The sum of two 32-bit
	 * quantities can pass 32 bits, so the instant is computed from it in
	 * 64; the header and the nonce carry it in the TUC's 24 bits, which
	 * the 32-bit sum kept here leaves as they are.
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
		.tf_tref_radio = core->tref_radio,
		/* The window of permitted skips since the previous action
		 * is this action's to sleep in. */
		.has_sleep = window,
		.sleep_s_sys = core->sleep_s_sys,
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
	return schedule_action(core, RSTX_CORE_ENTRY_TX, duration_tu, false,
			       core_packet, params, NULL);
}

int rstx_core_schedule_rx(struct rstx_core *core, uint32_t duration_tu,
			  struct rstx_core_packet *core_packet,
			  bool discovery,
			  const struct rstx_core_rx_params *params)
{
	return schedule_action(core, RSTX_CORE_ENTRY_RX, duration_tu,
			       discovery, core_packet, NULL, params);
}

int rstx_core_schedule_skip(struct rstx_core *core, uint32_t duration_tu,
			    bool allow_sleep)
{
	struct rstx_core_event evt = { .id = RSTX_CORE_EVT_SCHEDULE_SKIP_END };
	enum rstx_core_status status;

	up_retire(core);
	/* The three refusals the Description lists; a zero `duration`,
	 * which the Valid Range bars the caller from passing and no
	 * sentence refuses, allocates no TU. */
	status = slot_check(core, duration_tu, RSTX_CORE_ERROR_NO_TIMEFRAME,
			    RSTX_CORE_ERROR_OVERRUN,
			    RSTX_CORE_ERROR_SCHEDULE_FULL);
	if (status == RSTX_CORE_SUCCESS) {
		/* The allocation and the skip's end are all Core keeps of
		 * a skip: it completes here and is not stored, later slot
		 * targets being absolute, and it is a
		 * future slot until its TU interval has ended, which holds
		 * the configuration freeze. Both clocks: the coarse
		 * question is answered in system time, compared across its
		 * wraparound, and the sub-tick one in radio time, which is
		 * exact. */
		core->tf_alloc_tuc += duration_tu;
		core->last_skip_end_sys = slot_start_sys(core,
							core->tf_alloc_tuc);
		core->last_skip_end_radio = slot_start_radio(core,
							core->tf_alloc_tuc);
		core->skip_pending = true;
		/* A permitted skip is a window the radio may sleep in,
		 * taken before the action scheduled next; one that follows
		 * a pending window without a gap extends it. Its end in
		 * both clocks: the wake instant is taken in system time
		 * and measured against the end in radio time. */
		if (allow_sleep) {
			rstx_system_instant_t start = slot_start_sys(core,
					core->tf_alloc_tuc - duration_tu);

			if (!core->sleep_pending ||
			    core->sleep_e_sys != start) {
				core->sleep_s_sys = start;
			}
			core->sleep_pending = true;
			core->sleep_e_sys = slot_start_sys(core,
							   core->tf_alloc_tuc);
			core->sleep_e_radio = slot_start_radio(core,
							core->tf_alloc_tuc);
		}
	}
	evt.schedule_skip_end.command_status = status;
	rstx_core_emit(core, &evt);
	rstx_core_sleep_resume(core);
	return rstx_core_status_ret(status);
}

int rstx_core_cancel(struct rstx_core *core, rstx_core_handle_t command_handle)
{
	struct rstx_core_event evt = { .id = RSTX_CORE_EVT_CANCEL_END };
	int found = -1;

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
	 * Core cancels the identified command and reports SUCCESS,
	 * following the transmit and receive procedures' arms. While its
	 * RAL command is the RAL's active command, Core issues
	 * `RAL_Cancel_Command`. The arm between issuing that command and
	 * the RAL's accepting or rejecting it is one no cancellation
	 * reaches here: the RAL's intake is synchronous and delivers its
	 * status to Core's own sink before any client code runs. Before
	 * Core has issued it, Core ceases the action and emits CANCELLED.
	 */
	if (entry->submitted) {
		/* The RAL CANCELLED end event closes the Core action,
		 * mapped by the status the RAL reports; it may arrive
		 * synchronously from this call. */
		(void)rstx_ral_cancel(core->ral);
	} else {
		struct rstx_core_entry done = *entry;

		/* A cancel ends the sleep window the action was holding,
		 * waking the radio without an event. */
		sleep_end_for(core, done.handle);
		up_remove_at(core, (uint8_t)found);
		record_cancelled_remainder(core, &done);
		/* The TU interval stays allocated: the cancelled slot
		 * degrades to a skip, so the TUC positions of later slots
		 * are unchanged (core-overview.md), and its remainder holds
		 * the configuration freeze to its end as a skip does. The
		 * entry itself goes now: the command's lifecycle closes
		 * with the cancel, which is when a cancelled slot has run
		 * to completion, and the skip permission reaches the
		 * remainder. */
		if (done.kind == RSTX_CORE_ENTRY_RX) {
			retain_rx(core, &done, 0, &(struct rx_time_fields){ 0 });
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
