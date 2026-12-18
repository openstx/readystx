/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief The persisting TFC store's write turn: whether the TFC the
 *        protocol hands the store follows a flood of the same run.
 *
 * The protocol hands its store a flood timeframe's TFC at that
 * timeframe's opening, in the end event of the last action of the cycle
 * before it. Where the TFC handed is the one handed before it plus one,
 * that cycle was a flood of this run, so the flood has ended and its
 * off phase lies ahead: the store's writer has its turn. The first TFC
 * of a run, and the first after a cycle that handed none, give no turn.
 * Kept apart from the sample's source so a suite runs the same rule.
 */

#ifndef SAMPLES_BCAST_TFC_TURN_H_
#define SAMPLES_BCAST_TFC_TURN_H_

#include <stdbool.h>
#include <stdint.h>

/** The TFCs a run has handed its store, as far as the turn reads them. */
struct sample_tfc_turn {
	uint32_t last;	/**< The TFC handed last, where `any` is set. */
	bool any;	/**< Whether a TFC was handed since the run's start. */
};

/**
 * @brief Take the TFC handed to the store, and say whether it is a turn.
 *
 * @param t   The run's record.
 * @param tfc The TFC handed.
 * @return True where `tfc` is the TFC handed before it plus one.
 */
static inline bool sample_tfc_turn_take(struct sample_tfc_turn *t,
					uint32_t tfc)
{
	bool turn = t->any && tfc == t->last + 1u;

	t->last = tfc;
	t->any = true;
	return turn;
}

/**
 * @brief A run begins: the next TFC handed gives no turn.
 *
 * @param t The run's record.
 */
static inline void sample_tfc_turn_reset(struct sample_tfc_turn *t)
{
	t->any = false;
}

#endif /* SAMPLES_BCAST_TFC_TURN_H_ */
