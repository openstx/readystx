/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - Core Synchronization Service (core-synchronization-service.md)
 *
 * TREF is kept simultaneously in system time and radio time.
 * Set-by-system-time samples the (system, radio) instant pair
 * back-to-back and extrapolates; sync-by-reception back-computes TREF
 * from the retained RX timestamp and header TUC, then recomputes the
 * system-time TREF from a fresh correspondence pair.
 */

#include <string.h>

#include "core_private.h"

rstx_system_instant_t rstx_core_system_now(const struct rstx_core *core)
{
	return core->port->system_time_now(core->port);
}

/**
 * @brief Sample the (system, radio) correspondence pair.
 *
 * Sample the (system, radio) correspondence pair, waking a RAL in SLEEP
 * first so that the radio instant is one of a counter that is running.
 * The pair is read with interrupts locked and its radio reading inside
 * the system tick it is paired with, bounding the pairing error to the
 * system tick granularity (the quantization figure the Overview's
 * accuracy sentence states; ReadySTX scopes it to this case, which the
 * specification does not yet do). Returns 0 on
 * success, and nonzero where Core holds no pair: the RAL refused the
 * wake, it answered the time read FAILURE, or Core cannot pair the
 * reading with the system time tick within which it was taken, no
 * attempt's two system readings agreeing.
 *
 * @param core The Core instance.
 * @param sys_now Set to the system instant of the pair.
 * @param radio_now Set to the radio instant of the pair.
 * @return 0 on success, nonzero where Core holds no pair.
 */
static int sample_time_pair(struct rstx_core *core,
			    rstx_system_instant_t *sys_now,
			    rstx_ral_instant_t *radio_now)
{
	if (rstx_core_ral_awake(core) != 0) {
		return -EIO;
	}
	return rstx_core_time_pair(core, sys_now, radio_now);
}

/**
 * @brief Move everything this node placed on the grid.
 *
 * Move everything this node placed on the grid by `dradio` radio ticks
 * and `dsys` system ticks, the difference between a new reference and
 * the one it supersedes: the new TREF takes effect immediately
 * (core-synchronization-service.md), so a slot queued against the
 * superseded reference runs on the new grid and keeps its TUC. The end
 * of the latest skip accepted is a grid instant too, and the only one a
 * skip leaves behind, and so is the start of every timeframe scheduled,
 * which is TREF once that timeframe begins. A slot already submitted to
 * the RAL keeps its target and the end of the interval it was
 * allocated, its operation being the radio's, and keeps that end once
 * its action has concluded, through every later move until its entry
 * retires; where its timeframe sits on the grid moves all the same.
 * Both commands that establish a reference move the grid the same way,
 * since both are what a slot accepted before them is measured from; the
 * caller moves the reference the grid is placed from by the same
 * difference.
 *
 * @param core The Core instance.
 * @param dradio The move in radio ticks.
 * @param dsys The move in system ticks.
 */
static void move_grid(struct rstx_core *core, uint64_t dradio, int64_t dsys)
{
	if (!core->tref_valid) {
		return;
	}
	if (core->skip_pending) {
		core->last_skip_end_sys += (rstx_system_instant_t)dsys;
		core->last_skip_end_radio = rstx_core_mask_radio(core,
				core->last_skip_end_radio + dradio);
	}
	rstx_core_retarget_queued(core, dradio, dsys, true);
}

int rstx_core_tref_set(struct rstx_core *core,
		       rstx_system_instant_t system_time_instant)
{
	struct rstx_core_event evt = { .id = RSTX_CORE_EVT_TREF_SET_END };
	rstx_system_instant_t sys_now;
	rstx_ral_instant_t radio_now;
	rstx_ral_instant_t tref_radio;
	rstx_ral_instant_t cur_radio;
	rstx_system_instant_t cur_sys;
	int64_t dsys;
	uint64_t dsys_mag;
	int64_t dradio;

	if (sample_time_pair(core, &sys_now, &radio_now) != 0) {
		/* Core holds no pair - the RAL refused the wake, it answered
		 * the time read FAILURE, or Core cannot pair the reading with
		 * the system time tick within which it was taken, system time
		 * turning inside every attempt - so there is no
		 * correspondence to establish TREF from; the event vocabulary
		 * offers no dedicated status for this condition, and Core
		 * substitutes no instant derived from system time and the
		 * clock ratio. */
		evt.tref_set_end.command_status = RSTX_CORE_ERROR_INVALID_VALUE;
		rstx_core_emit(core, &evt);
		return rstx_core_status_ret(RSTX_CORE_ERROR_INVALID_VALUE);
	}

	/* Extrapolate the radio time of the given system instant from
	 * the sampled pair, anchored at the current system tick
	 * boundary: a SystemInstant denotes the start of its tick. */
	dsys = (int64_t)(system_time_instant - sys_now);
	/*
	 * The magnitude is taken in the unsigned domain: negating the
	 * most negative difference is undefined, and that difference is
	 * a value a client can pass, since SystemInstant is bound to
	 * uint64 and every bit pattern is therefore a legal argument.
	 * rstx_core_scale_round takes the same care with the same
	 * reasoning.
	 */
	dsys_mag = (dsys < 0) ? -(uint64_t)dsys : (uint64_t)dsys;

	/* A SystemInstant whose radio time extrapolation a signed 64-bit
	 * radio time difference cannot carry is one Core cannot place, so
	 * it is not a valid SystemInstant. */
	if (core->rad_per_sys != 0) {
		if (dsys_mag > (uint64_t)INT64_MAX / core->rad_per_sys) {
			goto invalid;
		}
	} else if (dsys_mag > (uint64_t)INT64_MAX /
			((uint64_t)core->radio_freq_hz + 1u)) {
		/* Widened for the reason rstx_core_age_radio's twin is:
		 * every nonzero uint32 frequency is declarable, and a
		 * 32-bit sum folds to zero at the top of that range. */
		goto invalid;
	}
	dradio = rstx_core_sys_to_rad(core, dsys);
	tref_radio = rstx_core_mask_radio(core,
			rstx_core_sys_tick_anchor(core, sys_now, radio_now) +
			(uint64_t)dradio);
	/*
	 * A reference established under a standing grid moves it, as a
	 * synchronization does; the timeframe counter, the timeframe
	 * generation and the confirmation stay as they are, a Set being
	 * neither a new timeframe nor agreement with a peer. The Set releases
	 * the TFC Core holds, so that the next synchronization can set it
	 * from any received frame; the value stays, and only the hold goes. A
	 * Set refused for its instant, or for a wake the RAL refused,
	 * establishes no TREF and releases nothing.
	 *
	 * What the Set establishes is TREF, the start of the current
	 * timeframe, so the grid moves by the difference between the new
	 * reference and that one, and a timeframe scheduled to begin after
	 * the current one keeps its place behind it: its start, which every
	 * slot of it is placed from, moves by the same difference.
	 */
	(void)rstx_core_tref_current(core, &cur_radio, &cur_sys);
	if (core->tref_valid) {
		uint64_t dmove = rstx_core_mask_radio(core,
						      tref_radio - cur_radio);
		int64_t dmove_sys = (int64_t)(system_time_instant - cur_sys);

		move_grid(core, dmove, dmove_sys);
		core->tref_radio = rstx_core_mask_radio(core,
						core->tref_radio + dmove);
		core->tref_sys += (rstx_system_instant_t)dmove_sys;
	} else {
		core->tref_radio = tref_radio;
		core->tref_sys = system_time_instant;
	}
	core->tref_valid = true;
	core->tfc_held = false;

	evt.tref_set_end.command_status = RSTX_CORE_SUCCESS;
	evt.tref_set_end.tref = system_time_instant;
	rstx_core_emit(core, &evt);
	rstx_core_sleep_resume(core);
	return 0;

invalid:
	evt.tref_set_end.command_status = RSTX_CORE_ERROR_INVALID_VALUE;
	rstx_core_emit(core, &evt);
	rstx_core_sleep_resume(core);
	return rstx_core_status_ret(RSTX_CORE_ERROR_INVALID_VALUE);
}

int rstx_core_tref_get(struct rstx_core *core)
{
	struct rstx_core_event evt = { .id = RSTX_CORE_EVT_TREF_GET_END };
	rstx_ral_instant_t radio;

	if (!core->tref_valid) {
		evt.tref_get_end.command_status = RSTX_CORE_ERROR_TREF_NOT_SET;
	} else {
		/* The current TREF is the start of the current timeframe,
		 * which a timeframe scheduled after it does not become until
		 * it begins. */
		evt.tref_get_end.command_status = RSTX_CORE_SUCCESS;
		(void)rstx_core_tref_current(core, &radio,
					     &evt.tref_get_end.tref);
	}
	rstx_core_emit(core, &evt);
	return rstx_core_status_ret(evt.tref_get_end.command_status);
}

/*
 * A synchronization adopts the TFC its frame carries and holds a TFC from
 * then on, and from a frame carrying none it sets the TFC of no timeframe
 * and begins no hold.
 */
int rstx_core_tref_sync(struct rstx_core *core,
			rstx_core_handle_t command_handle)
{
	struct rstx_core_event evt = { .id = RSTX_CORE_EVT_TREF_SYNC_END };
	const struct rstx_core_expired *ex;
	rstx_system_instant_t sys_now;
	rstx_system_instant_t tref_sys;
	rstx_ral_instant_t radio_now;
	rstx_ral_instant_t tref_radio;
	rstx_ral_instant_t cur_radio;
	enum rstx_core_status status;

	/* Only closed RX actions live in the retention ring. */
	ex = rstx_core_expired_find(core, command_handle);
	if (ex == NULL) {
		status = RSTX_CORE_ERROR_INVALID_ACTION;
	} else if (!ex->has_tuc) {
		status = RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE;
	} else if (sample_time_pair(core, &sys_now, &radio_now) != 0) {
		status = RSTX_CORE_ERROR_INVALID_VALUE;
	} else {
		/*
		 * The sender's TREF for the reception's timeframe is t_rx
		 * less the TUC times `coreTuSize` as it stood at the
		 * reception (`tuc_ticks`), in radio time, where that TUC has
		 * not wrapped, and what the reception says is how far that
		 * lies from where this node's grid put the same timeframe.
		 * That correction is applied to the reference the grid is
		 * placed from, the start of the most recently scheduled
		 * timeframe, which is the reception's own timeframe's when
		 * no later one has been scheduled and the start of a later
		 * one otherwise: the grid is one grid, so a correction
		 * measured on any of its timeframes moves all of them.
		 */
		tref_radio = rstx_core_mask_radio(core, core->tref_radio +
				rstx_core_mask_radio(core, ex->t_rx -
					ex->tuc_ticks - ex->tf_tref_radio));

		/* The system-time TREF from a correspondence pair
		 * captured now: the containing tick with an exact ratio,
		 * the nearest one without. */
		tref_sys = rstx_core_tref_sys_at(core, sys_now, radio_now,
						 tref_radio);
		move_grid(core, rstx_core_mask_radio(core,
						     tref_radio - core->tref_radio),
			  (int64_t)(tref_sys - core->tref_sys));
		core->tref_sys = tref_sys;
		core->tref_radio = tref_radio;
		core->tref_valid = true;
		/* Every timeframe's start is expressed in system time from
		 * the same pair, as the reference is, rather than moved by
		 * the reference's own system-time difference, which would
		 * carry the rounding of the expression it moves: the TREF
		 * the command reports and every one a later timeframe
		 * begins at then differ from their radio instants by one
		 * conversion each. */
		for (uint8_t i = 0; i < core->up_count; i++) {
			struct rstx_core_entry *marker = rstx_core_up_at(core, i);

			if (marker->kind == RSTX_CORE_ENTRY_TIMEFRAME) {
				marker->tf_tref_sys = rstx_core_tref_sys_at(core,
						sys_now, radio_now,
						marker->tf_tref_radio);
			}
		}
		/*
		 * The reference is CONFIRMED here and nowhere else: a
		 * reception that Core did not synchronize from says
		 * nothing about where the sender's grid is, and a
		 * `CORE_Tref_Set_Command` establishes a grid rather
		 * than agreeing with one. What the instant is used for
		 * is the drift term, which charges the receive window
		 * for the interval since this moment. It is stamped in
		 * system time because that is the clock that keeps
		 * running while the radio sleeps, and the interval it
		 * measures usually contains a sleep.
		 */
		core->confirm_sys = sys_now;
		core->confirm_valid = true;
		/*
		 * The frame placed this node inside its sender's
		 * timeframe, so the number that timeframe carries is the
		 * number of the timeframe this node is now in: the sync
		 * adopts both, and the next transition advances both
		 * ends together. A frame carrying a TUC and no timeframe
		 * counter synchronizes and adopts nothing, the format
		 * making an absent field a legal frame - that is not the
		 * TUC's own refusal above, which is what
		 * ERROR_NOT_SYNCHRONIZABLE names.
		 */
		if (ex->has_tfc) {
			/* The frame's counter is its own timeframe's, and the
			 * most recently scheduled timeframe is as many
			 * numbers further on as timeframes have been
			 * scheduled since. A reception already queued takes
			 * the TFC of its timeframe where Core builds its
			 * nonce and checks its header, and a transmission
			 * already accepted keeps the TFC it was accepted
			 * with, in its header and in the channel it uses. */
			core->tf_counter = (ex->tfc +
					    (core->tf_gen - ex->tf_gen)) &
					   (RSTX_CORE_TFC_LIMIT - 1u);
			/* And Core holds a TFC from then on. */
			core->tfc_held = true;
		}
		/* The IV seed is not the network's: a synchronization takes
		 * none, and Core's own is the one it draws for the frames it
		 * seals with no `aux_sec` supplied, a relay passing the seed
		 * of the frame it relays as `aux_sec`. */

		status = RSTX_CORE_SUCCESS;
		/* The new TREF, the start of the current timeframe as the
		 * correction leaves it. */
		(void)rstx_core_tref_current(core, &cur_radio,
					     &evt.tref_sync_end.tref);
	}
	evt.tref_sync_end.command_status = status;
	rstx_core_emit(core, &evt);
	rstx_core_sleep_resume(core);
	return rstx_core_status_ret(status);
}
