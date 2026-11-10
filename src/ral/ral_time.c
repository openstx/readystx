/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - RAL Time Service (ral-time-service.md)
 */

#include <readystx/ral.h>
#include <readystx/ral_port.h>

#include "ral_private.h"

/*
 * Normative compute_diff procedure: mask both instants to the counter
 * width, subtract mod 2^width, sign-extend into RalInstantDiff. Valid
 * only if the real interval between t1 and t2 is below half the
 * wraparound period.
 */
rstx_ral_instant_diff_t rstx_ral_compute_diff(rstx_ral_instant_t t1,
					      rstx_ral_instant_t t2,
					      uint8_t counter_width)
{
	uint64_t u_diff;

	if (counter_width == 0U) {
		return 0;
	}

	if (counter_width >= RSTX_RAL_INSTANT_BITS) {
		u_diff = t2 - t1;
	} else {
		uint64_t mask = ((uint64_t)1U << counter_width) - 1U;

		u_diff = ((t2 & mask) - (t1 & mask)) & mask;
		if ((u_diff & ((uint64_t)1U << (counter_width - 1U))) != 0U) {
			u_diff |= ~mask;
		}
	}

	/* Reinterpret the two's complement pattern without relying on
	 * implementation-defined unsigned-to-signed conversion. */
	if ((u_diff & ((uint64_t)1U << (RSTX_RAL_INSTANT_BITS - 1U))) != 0U) {
		return -(rstx_ral_instant_diff_t)~u_diff - 1;
	}
	return (rstx_ral_instant_diff_t)u_diff;
}

int rstx_ral_time_instant_now(struct rstx_ral *ral)
{
	const struct rstx_ral_port *port = ral->port;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_TIME_INSTANT_NOW_END,
	};

	/*
	 * Answered in every state, SLEEP included: the command returns the
	 * radio's current instant, and FAILURE is for an instant that
	 * cannot be obtained, which no port here has. What SLEEP takes
	 * away is the counter's guarantee of running, which is what the
	 * value means rather than whether it is served.
	 */
	evt.time_instant_now_end.command_status = RSTX_RAL_SUCCESS;
	evt.time_instant_now_end.instant = rstx_ral_instant_trunc(
		port->ops->time_now(port), port->tick_counter_width);

	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(evt.time_instant_now_end.command_status);
}

int rstx_ral_time_instant_diff(struct rstx_ral *ral, rstx_ral_instant_t t1,
			       rstx_ral_instant_t t2)
{
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_TIME_INSTANT_DIFF_END,
		.time_instant_diff_end = {
			.diff = rstx_ral_compute_diff(
				t1, t2, ral->port->tick_counter_width),
		},
	};

	rstx_ral_emit(ral, &evt);
	return 0;
}
