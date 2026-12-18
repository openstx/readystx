/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - application umbrella API.
 *
 * The one include an application needs: pulls in the RAL and Core
 * public APIs together with their instance definitions and, when
 * CONFIG_READYSTX_PROTO_BCAST is enabled, the rstx-bcast protocol,
 * and offers one-call bring-up of a complete stack instance.
 *
 * Implementation-level convenience layer, not an OpenSTX primitive
 * surface: instance lifecycle is outside the spec's primitive
 * model, and the layer only composes the existing bindings -- the C
 * command/event binding, the platform system-time binding and the
 * executor bring-up rules.
 *
 * A freshly initialized RAL is in the SLEEP state, and Core wakes it
 * before it submits an action, and for nothing else: a TREF command
 * issued while it sleeps is paired after the wake. rstx_stack_init()
 * wakes it as its final step all the same, so the radio's start-up is paid at
 * bring-up rather than at the first scheduling command: when the
 * call returns 0 the RAL is IDLE.
 *
 * A build without the Core layer (CONFIG_READYSTX_CORE=n) has no stack to
 * bring up: both bring-up calls return -ENOTSUP, and the application
 * binds its RAL through rstx_ral_init().
 */

#ifndef READYSTX_READYSTX_H_
#define READYSTX_READYSTX_H_

#include <readystx/ral.h>
#include <readystx/ral_port.h>
#include <readystx/core.h>
#include <readystx/core_types.h>

#ifdef CONFIG_READYSTX_PROTO_BCAST
#include <bcast/bcast.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief One complete ReadySTX stack: a RAL bound to the platform
 *        port plus the Core layer driving it.
 *
 * Allocate in static storage and bring up with rstx_stack_init();
 * afterwards hand rstx_stack_core() to a protocol (e.g.
 * rstx_bcast_start()) or issue Core commands directly. The members
 * are owned by the stack: applications pass them around through the
 * accessors, never poke their fields (see readystx/ral_port.h and
 * readystx/core_types.h).
 *
 * Implementation-level convenience, not an OpenSTX primitive surface
 * (see the file comment).
 */
struct rstx_stack {
	/** RAL instance, bound to the platform port by
	 *  rstx_stack_init(). */
	struct rstx_ral ral;
	/** Core instance driving @ref ral; access via
	 *  rstx_stack_core(). */
	struct rstx_core core;
};

/**
 * @brief The narrowest radio counter the stack bring-up binds, in bits.
 *
 * rstx_stack_init() and rstx_stack_init_ports() refuse a RAL port
 * declaring a narrower `radioTimeCounterWidth`: on it a timesync node
 * that never sleeps carries Core's inference of the counter's period
 * past the distance that keeps it right, and then stalls or transmits a
 * whole counter period off its slot. The bring-up reads the width
 * alone, and 29 bits holds that distance across the node's 2^32-TU run
 * only at 16 MHz, 488 ticks a TU and a relative drift bound, twice the
 * accuracy Core's binding declares, of at most 120 ppm: a faster
 * counter, a longer TU or a larger declared accuracy needs a wider
 * counter than this refusal asks for. Core itself binds every width its
 * initialisation admits (rstx_core_init()).
 *
 * Implementation-level, not an OpenSTX primitive.
 */
#define RSTX_STACK_COUNTER_WIDTH_MIN 29

/**
 * @brief Bring up a complete stack over the ports given: RAL, Core,
 *        radio awake.
 *
 * Refuses a RAL port whose `radioTimeCounterWidth` is narrower than
 * #RSTX_STACK_COUNTER_WIDTH_MIN, touching nothing, and otherwise
 * performs steps 2 to 4 of rstx_stack_init() over @p ral_port and
 * @p core_port. rstx_stack_init() is this call over the platform ports
 * compiled into the build; an application wiring ports of its own, the
 * simulator's in a host test among them, brings them up here under the
 * same refusal, or through rstx_ral_init() and rstx_core_init()
 * without it.
 *
 * Implementation-level convenience, not an OpenSTX primitive.
 *
 * @param stack          Caller-allocated stack instance.
 * @param ral_port       The RAL's port descriptor.
 * @param core_port      Core's system-time binding.
 * @param core_cb        Callback receiving every event of the stack's
 *                       Core instance; may be NULL.
 * @param core_user_data Opaque pointer passed to each core_cb call.
 *
 * @return 0 on success, the RAL `IDLE`; -EINVAL on a NULL stack or
 *         port, or a RAL port narrower than
 *         #RSTX_STACK_COUNTER_WIDTH_MIN, the stack untouched; -ENOTSUP
 *         in a build without the Core layer, whatever the port's
 *         width, the stack untouched; -EINVAL
 *         when the RAL's initialisation is refused, Core's own errno
 *         when Core's is, and -EIO when the RAL refuses the wake, the
 *         steps before the failing one not undone.
 */
int rstx_stack_init_ports(struct rstx_stack *stack,
			  const struct rstx_ral_port *ral_port,
			  const struct rstx_core_port *core_port,
			  rstx_core_event_cb_t core_cb, void *core_user_data);

/**
 * @brief Bring up a complete stack: platform ports, RAL, Core, radio
 *        awake.
 *
 * Performs, in order:
 *   1. Binds the platform ports compiled into the build. With
 *      CONFIG_READYSTX_PLATFORM_NRF52 these are the nRF52 RAL port
 *      and the Zephyr-kernel-clock Core port; the RAL port is the
 *      Bluetooth LE one unless the build selects the IEEE 802.15.4
 *      one (CONFIG_READYSTX_NRF52_PHY), the Bluetooth PHY being the
 *      one every part of the family has. Without a built-in platform
 *      the call returns -ENOTSUP and the application wires the ports
 *      itself, through rstx_stack_init_ports() or rstx_ral_init() and
 *      rstx_core_init() -- e.g. the simulator port in a host test.
 *   2. Initializes the RAL with a benign bring-up event callback:
 *      rstx_ral_init() requires one (single registered sink) and
 *      rstx_core_init() replaces it with Core's own sink, so nothing
 *      is expected to arrive at it.
 *   3. Initializes Core over the RAL with `core_cb` and
 *      `core_user_data` as its event callback, so that a client
 *      issuing Core commands directly receives their events; a
 *      protocol started on the stack registers its own sink in its
 *      place (rstx_bcast_start()).
 *   4. Wakes the radio (`RAL_State_Wakeup_Command`), so that its
 *      start-up is paid here rather than at the first command that
 *      needs radio time (see the file comment).
 *
 * Steps 2 to 4 are rstx_stack_init_ports() over the ports step 1
 * binds, under its refusal of a counter narrower than
 * #RSTX_STACK_COUNTER_WIDTH_MIN; both nRF52 ports declare 32 bits.
 *
 * Implementation-level convenience, not an OpenSTX
 * primitive.
 *
 * @param stack          Caller-allocated stack instance.
 * @param core_cb        Callback receiving every event of the stack's
 *                       Core instance; may be NULL.
 * @param core_user_data Opaque pointer passed to each core_cb call.
 *
 * @return 0 on success, the RAL `IDLE`; -EINVAL on NULL stack, the
 *         stack untouched; -ENOTSUP when no nRF52 port or no Core layer
 *         is compiled into the build, the stack untouched; -EINVAL when the RAL's
 *         initialisation is refused, Core's own errno when Core's is,
 *         and -EIO when the RAL refuses the wake, the steps before the
 *         failing one not undone.
 */
int rstx_stack_init(struct rstx_stack *stack, rstx_core_event_cb_t core_cb,
		    void *core_user_data);

/**
 * @brief Get the Core instance of a stack.
 *
 * The handle to pass to a protocol (e.g. rstx_bcast_start()) or to
 * direct rstx_core_*() commands after rstx_stack_init() succeeded.
 *
 * Implementation-level convenience, not an OpenSTX primitive.
 *
 * @param stack Initialized stack instance.
 *
 * @return The stack's Core instance.
 */
static inline struct rstx_core *rstx_stack_core(struct rstx_stack *stack)
{
	return &stack->core;
}

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_READYSTX_H_ */
