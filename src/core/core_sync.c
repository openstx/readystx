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
 * from the retained RX timestamp and header TUC, then expresses it in
 * system time from a fresh correspondence pair, or from the most recent
 * one where Core cannot read a fresh one.
 */

#include <string.h>

#include "core_private.h"

rstx_system_instant_t rstx_core_system_now(const struct rstx_core *core)
{
	return core->port->system_time_now(core->port);
}

/**
 * @brief The (system, radio) correspondence a command places TREF from.
 *
 * The pair read now, with interrupts
 * locked and its radio reading inside the system tick it is paired
 * with, bounding the pairing error to the system tick granularity (the
 * quantization figure the Overview's accuracy sentence states;
 * ReadySTX scopes it to this case, which the specification does not
 * yet do). Core does not wake a RAL in SLEEP for it, which refuses the
 * read there, and where Core holds no pair - the RAL did not answer the
 * time read SUCCESS, or Core cannot pair the reading with the system time tick
 * within which it was taken, no attempt's two system readings agreeing
 * - the command is not refused for it: the pair is system time read now
 * and the radio instant the correspondence of the most recent pair
 * extrapolates to it, which places TREF and every slot on the grid until
 * the pairing Core makes before it next issues radio time captures their
 * radio time again (rstx_core_tref_pair).
 *
 * @param core The Core instance.
 * @param sys_now Set to the system instant of the pair.
 * @param radio_now Set to the radio instant of the pair.
 * @return True where Core read the pair now with the RAL not in SLEEP,
 *         false where it extrapolated it.
 */
static bool sample_time_pair(struct rstx_core *core,
			     rstx_system_instant_t *sys_now,
			     rstx_ral_instant_t *radio_now)
{
	if (rstx_core_time_pair(core, sys_now, radio_now) == 0) {
		return true;
	}
	*sys_now = rstx_core_system_now(core);
	if (core->pair_valid) {
		*radio_now = rstx_core_mask_radio(core, core->pair_anchor +
				(uint64_t)rstx_core_sys_to_rad(core,
				(int64_t)(*sys_now - core->pair_sys)));
	} else {
		*radio_now = rstx_core_sys_tick_anchor(core, *sys_now, 0u);
	}
	return false;
}

/**
 * @brief Record the correspondence a command placed TREF from.
 *
 * A pairing where Core read the pair now; where it extrapolated it,
 * the correspondence alone, TREF staying unpaired.
 *
 * @param core The Core instance.
 * @param sys_now The system instant of the pair.
 * @param radio_now The radio instant of the pair.
 * @param fresh Whether Core read the pair now.
 */
static void pair_record(struct rstx_core *core, rstx_system_instant_t sys_now,
			rstx_ral_instant_t radio_now, bool fresh)
{
	rstx_core_pairing_record(core, sys_now, radio_now);
	core->tref_paired = fresh;
}

/**
 * @brief Move everything this node placed on the grid.
 *
 * Move everything this node placed on the grid by `dradio` radio ticks
 * and `dsys` system ticks, the difference between a new reference and
 * the one it supersedes: the new TREF takes effect immediately
 * (core-synchronization-service.md), so a slot queued against the
 * superseded reference runs on the new grid and keeps its TUC; a slot
 * that has run to completion stays where it ran, the caller having
 * settled it (rstx_core_grid_settle). The end
 * of the latest skip accepted is a grid instant too, and the only one a
 * skip leaves behind - the remainder of a cancelled slot the RAL took is
 * not, ending where that slot ends - and so is the start of every
 * timeframe scheduled,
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
	if (core->skip_pending) {
		core->last_skip_end_sys += (rstx_system_instant_t)dsys;
		core->last_skip_end_radio = rstx_core_mask_radio(core,
				core->last_skip_end_radio + dradio);
	}
	rstx_core_retarget_queued(core, dradio, dsys, true);
}

/**
 * @brief Express one end of a sleep window in system time afresh.
 *
 * From the start of the timeframe the window lies in, as its skip's
 * acceptance expressed it: that start's system time, and the window's
 * distance from it in radio time converted at the nominal ratio and
 * floored. The distance is taken in the period of the radio counter the
 * two instants' system times named before the start was expressed afresh.
 *
 * @param core The Core instance.
 * @param tf The start marker of the window's timeframe.
 * @param was The start's system time before it was expressed afresh.
 * @param frac The part of a system tick the start lies past its tick.
 * @param radio The window's end in radio time.
 * @param sys The same in system time, expressed afresh.
 */
static void window_express(const struct rstx_core *core,
			   const struct rstx_core_entry *tf,
			   rstx_system_instant_t was, uint64_t frac,
			   rstx_ral_instant_t radio, rstx_system_instant_t *sys)
{
	int64_t span = rstx_core_radio_diff_near(core, tf->tf_tref_radio,
						 radio, (int64_t)(*sys - was));

	*sys = rstx_core_nominal_sys(core, tf->tf_tref_sys, frac,
				     (uint64_t)span, NULL);
}

/**
 * @brief Express in system time, after a new TREF, every timeframe
 *        scheduled behind the current one and every sleep window ahead.
 *
 * A Set establishes the current timeframe's TREF and moves the grid, so
 * every timeframe scheduled behind the current one has a new radio
 * start, and its system time is expressed afresh from that start as an
 * accept expresses the TREF it advances to: from the pair the Set read
 * where it read one - the system time tick that contains the start
 * where the binding declares an integer ratio, the nearest tick where
 * it declares none - and otherwise from the TREF the Set established,
 * each timeframe's span, taken in the period of the radio counter the
 * two starts' system times name, converted at the nominal ratio and the
 * part of a system time tick the conversion leaves carried to the next.
 * The last of them is the TREF Core advances from, so `tref_sys` and the
 * fraction it carries follow it. A synchronization establishes the TREF
 * of the timeframe scheduled last, so it has none behind it. A sleep
 * window in the current timeframe or one behind it is expressed from
 * that timeframe's start as it now stands, whatever part of a tick the
 * start lay past its tick when the window's skip was accepted, so the
 * wake instant taken from the window's end is no later than the radio
 * instant it is taken for (sleep_wake_instant).
 *
 * @param core The Core instance.
 * @param current The start marker of the timeframe whose TREF the
 *        command established, or NULL.
 * @param fresh Whether the command read its pair now.
 * @param sys_now The system instant of the command's pair.
 * @param radio_now The radio instant of the command's pair.
 */
static void express_pending(struct rstx_core *core,
			    const struct rstx_core_entry *current, bool fresh,
			    rstx_system_instant_t sys_now,
			    rstx_ral_instant_t radio_now)
{
	const struct rstx_core_entry *tf = NULL;
	rstx_system_instant_t was = 0u;
	uint64_t frac = 0u;

	if (current == NULL) {
		return;
	}
	for (uint8_t i = 0; i < core->up_count; i++) {
		struct rstx_core_entry *marker = rstx_core_up_at(core, i);
		rstx_system_instant_t moved;

		if (marker == current) {
			tf = marker;
			was = marker->tf_tref_sys;
			continue;
		}
		if (tf == NULL) {
			continue;
		}
		/* A window a start carries lies in the timeframe before
		 * it, and one a slot carries in its own. */
		if (marker->has_sleep && !marker->off_grid) {
			window_express(core, tf, was, frac,
				       marker->sleep_s_radio,
				       &marker->sleep_s_sys);
			window_express(core, tf, was, frac,
				       marker->sleep_e_radio,
				       &marker->sleep_e_sys);
		}
		if (marker->kind != RSTX_CORE_ENTRY_TIMEFRAME) {
			continue;
		}
		moved = marker->tf_tref_sys;
		if (fresh) {
			marker->tf_tref_sys = rstx_core_tref_sys_at(core,
					sys_now, radio_now,
					marker->tf_tref_radio,
					marker->tf_tref_sys);
		} else {
			marker->tf_tref_sys = rstx_core_nominal_sys(core,
					tf->tf_tref_sys, frac,
					(uint64_t)rstx_core_radio_diff_near(
						core, tf->tf_tref_radio,
						marker->tf_tref_radio,
						(int64_t)(moved - was)),
					&frac);
		}
		tf = marker;
		was = moved;
	}
	if (tf == NULL) {
		return;
	}
	if (core->sleep_pending) {
		window_express(core, tf, was, frac, core->sleep_s_radio,
			       &core->sleep_s_sys);
		window_express(core, tf, was, frac, core->sleep_e_radio,
			       &core->sleep_e_sys);
	}
	core->tref_sys = tf->tf_tref_sys;
	core->tref_sys_frac = frac;
}

/**
 * @brief The start marker of the timeframe scheduled last.
 *
 * @param core The Core instance.
 * @return The marker, or NULL where no timeframe is scheduled.
 */
static const struct rstx_core_entry *last_marker(struct rstx_core *core)
{
	const struct rstx_core_entry *last = NULL;

	for (uint8_t i = 0; i < core->up_count; i++) {
		const struct rstx_core_entry *entry = rstx_core_up_at(core, i);

		if (entry->kind == RSTX_CORE_ENTRY_TIMEFRAME) {
			last = entry;
		}
	}
	return last;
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
	bool fresh;
	struct rstx_core_entry *current;

	if (rstx_core_unprocessed(core)) {
		return -EIO;
	}

	/* Core records the system time value whether or not it can capture
	 * the radio time at the command; a capture it cannot make leaves
	 * TREF unpaired until the pairing it makes before it next issues
	 * radio time. */
	rstx_core_grid_now_drop(core);
	/* The current timeframe's TREF is read first: asking which
	 * timeframe it is can pair TREF (grid_now_take), which moves the
	 * grid onto the pair it reads, and a pair the Set samples after it
	 * is then the basis of both the grid and the new reference, so the
	 * move below never places the grid back onto a correspondence
	 * older than that pairing. */
	current = rstx_core_tref_current(core, &cur_radio, &cur_sys);
	fresh = sample_time_pair(core, &sys_now, &radio_now);
	/* Where no pairing holds, the Set's capture is the pairing after
	 * the sleep: it is made for the TREF Core holds before the grid
	 * moves, so every radio instant derived from that TREF - a
	 * concluded slot's interval end the move below keeps included -
	 * is derived from it first, and the move then starts from it. */
	if (fresh && core->tref_valid && !core->tref_paired) {
		cur_radio = rstx_core_mask_radio(core, cur_radio +
				rstx_core_tref_correct(core, sys_now,
						       radio_now));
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

	/* The accuracy of a TREF set from system time is bounded by the
	 * system time tick granularity, and an instant away from the pair
	 * Core samples reaches its radio time through the two clocks'
	 * nominal ratio, which the drift bound Core holds lets stray by
	 * that bound times the distance. An instant so far from the pair
	 * that the drift could exceed one system tick is one Core cannot
	 * place within the bound, so it is not a valid SystemInstant; a
	 * bound of 0, sources that do not drift against each other,
	 * refuses no instant for it. */
	if (core->sys_accuracy_ppb != 0u &&
	    dsys_mag > RSTX_CORE_PPB_ONE / core->sys_accuracy_ppb) {
		goto invalid;
	}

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
	/* The later radio tick at a half, whichever side of the reading
	 * the instant lies. */
	dradio = rstx_core_sys_to_rad_later(core, dsys);
	tref_radio = rstx_core_mask_radio(core,
			rstx_core_sys_tick_anchor(core, sys_now, radio_now) +
			(uint64_t)dradio);
	/* Whether the timeframe has ended, and whether a slot has run to
	 * completion, is the grid's question as it stands before the Set
	 * moves it: what has stays where it ran, however the new TREF moves
	 * the interval. */
	rstx_core_grid_settle(core, sys_now, radio_now, fresh);
	pair_record(core, sys_now, radio_now, fresh);
	/*
	 * A reference established under a standing grid moves it, as a
	 * synchronization does; the timeframe counter, the timeframe
	 * generation and the confirmation stay as they are, a Set being
	 * neither a new timeframe nor agreement with a peer. The Set releases
	 * the TFC Core holds, so that the next synchronization can set it
	 * from any received frame; the value stays, and only the hold goes. A
	 * Set refused for its instant establishes no TREF and releases
	 * nothing.
	 *
	 * What the Set establishes is TREF, the start of the current
	 * timeframe, so the grid moves by the difference between the new
	 * reference and that one, and a timeframe scheduled to begin after
	 * the current one keeps its place behind it: its start, which every
	 * slot of it is placed from, moves by the same difference.
	 */
	/* TREF's radio time is placed here, not carried by a capture, so
	 * no capture's rounding is owed to it, and the current timeframe's
	 * system time is the instant given, so no nominal advance's
	 * fraction is either. A timeframe scheduled to begin after the
	 * current one moves with the grid and is then expressed afresh
	 * (express_pending). */
	core->pairing_rem = 0;
	core->tref_sys_frac = 0u;
	if (core->tref_valid) {
		uint64_t dmove = rstx_core_mask_radio(core,
						      tref_radio - cur_radio);
		int64_t dmove_sys = (int64_t)(system_time_instant - cur_sys);

		move_grid(core, dmove, dmove_sys);
		core->tref_radio = rstx_core_mask_radio(core,
						core->tref_radio + dmove);
		core->tref_sys += (rstx_system_instant_t)dmove_sys;
		express_pending(core, current, fresh, sys_now, radio_now);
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

	if (rstx_core_unprocessed(core)) {
		return -EIO;
	}

	/* A new intake reads radio time afresh for its grid instants. */
	rstx_core_grid_now_drop(core);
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
	enum rstx_core_status status;
	bool fresh;

	if (rstx_core_unprocessed(core)) {
		return -EIO;
	}

	/* Only closed RX actions live in the retention ring. */
	ex = rstx_core_expired_find(core, command_handle);
	if (ex == NULL) {
		status = RSTX_CORE_ERROR_INVALID_ACTION;
	} else if (!ex->succeeded) {
		/* Refused for an end other than SUCCESS, on every network,
		 * and ahead of the no-TUC refusal, the order the Description
		 * states them in. */
		status = RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE;
	} else if (!ex->has_tuc) {
		status = RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE;
	} else if (!ex->latest) {
		/* A reception of a timeframe a later one followed, or taken
		 * before the RAL last entered SLEEP. The RAL being in SLEEP
		 * now is such a sleep, so the command below runs with the RAL
		 * awake and no sleep since the reception, and the most recent
		 * pair is one Core read after the RAL last left SLEEP: the
		 * reception's own submission needed a pairing. */
		status = RSTX_CORE_ERROR_NOT_SYNCHRONIZABLE;
	} else {
		/*
		 * TREF is the reception's timestamp less the received TUC
		 * times the TU duration, which `coreTuSize` gives as it
		 * stands at the command, in radio time, where that TUC has
		 * not wrapped. The reception is of the most recently
		 * scheduled timeframe, whose start is the reference the grid
		 * is placed from, so the grid moves by the difference.
		 */
		tref_radio = rstx_core_mask_radio(core, ex->t_rx -
				(uint64_t)ex->tuc * core->tu_size);

		/* The system-time TREF from a correspondence pair
		 * captured now, or, where Core cannot read one, from the
		 * most recent pair: the containing tick with an exact ratio,
		 * the nearest one without. The synchronization pairs TREF
		 * with radio time from the reception either way, so a read
		 * that fails refuses nothing and leaves TREF paired. */
		fresh = sample_time_pair(core, &sys_now, &radio_now);
		/* The synchronization moves the grid as a Set does, so what
		 * has run to completion is settled where it ran first, on
		 * the grid as it stands before the move, at the pair read
		 * just now: as at a Set, which drops it at its entry, an
		 * instant an intake issuing the command took is not the
		 * command's, and that intake reads radio time afresh. */
		rstx_core_grid_now_drop(core);
		rstx_core_grid_settle(core, sys_now, radio_now, fresh);
		/* As at a Set: the reception places TREF's radio time, and
		 * the pair expresses its system time. */
		core->pairing_rem = 0;
		core->tref_sys_frac = 0u;
		tref_sys = rstx_core_tref_sys_at(core, sys_now, radio_now,
				tref_radio, ex->t_rx_sys -
				(rstx_system_instant_t)rstx_core_rad_to_sys(
					core, (int64_t)((uint64_t)ex->tuc *
							core->tu_size)));
		/* Where no pair is read the pairing is the reception's
		 * and the pair Core holds stays the one read before it,
		 * which the accepts after it express TREF through and a
		 * capture after a sleep takes, having no other. */
		if (fresh) {
			rstx_core_pairing_record(core, sys_now, radio_now);
		}
		core->tref_paired = true;
		move_grid(core, rstx_core_mask_radio(core,
						     tref_radio - core->tref_radio),
			  (int64_t)(tref_sys - core->tref_sys));
		core->tref_sys = tref_sys;
		core->tref_radio = tref_radio;
		core->tref_valid = true;
		/* A sleep window the move carried along is expressed from
		 * the new TREF. */
		express_pending(core, last_marker(core), fresh,
				sys_now, radio_now);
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
		 * adopts both, and the next timeframe accepted advances both
		 * ends together. A frame carrying a TUC and no timeframe
		 * counter synchronizes and adopts nothing, the format
		 * making an absent field a legal frame - that is not the
		 * TUC's own refusal above, which is what
		 * ERROR_NOT_SYNCHRONIZABLE names.
		 */
		if (ex->has_tfc) {
			/* The frame's counter is its own timeframe's, the
			 * most recently scheduled one. A reception already
			 * queued takes the TFC of its timeframe where Core
			 * builds its nonce and checks its header, a protected
			 * transmission already accepted keeps the TFC it was
			 * accepted with, in its header and in the channel it
			 * uses, and an unprotected one takes its timeframe's
			 * where Core issues its command; one whose command is
			 * already issued keeps the TFC it was committed with,
			 * its octets being the RAL's. */
			core->tf_counter = ex->tfc &
					   (RSTX_CORE_TFC_LIMIT - 1u);
			/* And Core holds a TFC from then on. */
			core->tfc_held = true;
		}
		/* The IV seed is not the network's: a synchronization takes
		 * none, and Core's own is the one it draws for the frames it
		 * seals with no `aux_sec` supplied, a relay passing the seed
		 * of the frame it relays as `aux_sec`. */

		status = RSTX_CORE_SUCCESS;
		/* The new TREF, the start of the reception's timeframe, which
		 * is the most recently scheduled one and has begun. */
		evt.tref_sync_end.tref = tref_sys;
	}
	evt.tref_sync_end.command_status = status;
	rstx_core_emit(core, &evt);
	rstx_core_sleep_resume(core);
	return rstx_core_status_ret(status);
}
