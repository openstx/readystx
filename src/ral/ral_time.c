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
		.time_instant_now_end = {
			.command_status = RSTX_RAL_ERROR_NOT_ALLOWED,
		},
	};

	/*
	 * Refused in SLEEP. Outside it the counter is read, and refused the
	 * same way where the port has lost count of the counter's
	 * increments, the value read then not being the counter the RAL
	 * served before. The port is asked after the read, so a loss found
	 * by that read refuses it. A refusal carries the instant 0.
	 */
	if (ral->state != RSTX_RAL_STATE_SLEEP) {
		evt.time_instant_now_end.command_status = RSTX_RAL_SUCCESS;
		evt.time_instant_now_end.instant = rstx_ral_instant_trunc(
			port->ops->time_now(port), port->tick_counter_width);
		if (port->ops->time_lost != NULL &&
		    port->ops->time_lost(port)) {
			evt.time_instant_now_end.command_status =
				RSTX_RAL_ERROR_NOT_ALLOWED;
			evt.time_instant_now_end.instant = 0;
		}
	}

	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(evt.time_instant_now_end.command_status);
}

int rstx_ral_time_airtime(struct rstx_ral *ral, uint16_t rsdu_length,
			  bool protected_frame)
{
	const struct rstx_ral_port *port = ral->port;
	const uint32_t mic = protected_frame ? rstx_ral_mic_size(ral) : 0U;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_TIME_AIRTIME_END,
	};

	/*
	 * The valid range is the RSDU Length one: `rsduMaxLength` for an
	 * unprotected frame and `rsduMaxLength - micSize` for a protected
	 * one, the bound a protected RSDU and its MIC together reach.
	 */
	if ((uint32_t)rsdu_length + mic > port->rsdu_max_length) {
		evt.time_airtime_end.command_status =
			RSTX_RAL_ERROR_INVALID_VALUE;
	} else {
		/*
		 * From the PTA to the end of the PPDU: the RSDU, the MIC of a
		 * protected frame, the FCS octets the PHY's length field
		 * counts and the octets it airs after them, each at the
		 * port's per-octet duration, which is a whole number of
		 * ticks, so the product needs no rounding. The descriptor
		 * fields are the ones this port times its own operations
		 * with, read when the command is issued.
		 */
		evt.time_airtime_end.command_status = RSTX_RAL_SUCCESS;
		evt.time_airtime_end.duration =
			((uint64_t)rsdu_length + mic + port->psdu_fcs_octets +
			 port->air_trailer_octets) *
			port->octet_air_ticks;
	}

	/* Computed and emitted before the command returns. */
	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(evt.time_airtime_end.command_status);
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
