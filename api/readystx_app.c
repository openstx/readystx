/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - application umbrella bring-up (readystx/readystx.h).
 *
 * One-call stack bring-up over the platform port compiled into the
 * build. Implementation-level convenience, not spec code, hence it
 * lives in api/, outside src/; the bindings it composes are named in
 * the header.
 */

#include <errno.h>
#include <stddef.h>

#include <readystx/readystx.h>

#if defined(CONFIG_READYSTX_CORE) && defined(CONFIG_READYSTX_PLATFORM_NRF52)
#include <nrf52/nrf52_port.h>
#endif

#ifdef CONFIG_READYSTX_CORE
/**
 * @brief Bring-up RAL event sink.
 *
 * rstx_ral_init() requires a callback, the single registered sink, and
 * rstx_core_init() replaces it with Core's own sink, so nothing is
 * expected to arrive here.
 *
 * @param ral       The RAL the event is from.
 * @param event     The event.
 * @param user_data The context registered with the callback, NULL.
 */
static void stack_ral_event(struct rstx_ral *ral,
			    const struct rstx_ral_event *event,
			    void *user_data)
{
	(void)ral;
	(void)event;
	(void)user_data;
}
#endif

int rstx_stack_init_ports(struct rstx_stack *stack,
			  const struct rstx_ral_port *ral_port,
			  const struct rstx_core_port *core_port,
			  rstx_core_event_cb_t core_cb, void *core_user_data)
{
	if (stack == NULL || ral_port == NULL || core_port == NULL) {
		return -EINVAL;
	}
#ifdef CONFIG_READYSTX_CORE
	int err;

	/* A narrower counter carries a never-sleeping timesync node's
	 * period inference past the distance that keeps it right, so the
	 * stack does not bind one; Core does, for a client wiring it
	 * directly. */
	if (ral_port->tick_counter_width < RSTX_STACK_COUNTER_WIDTH_MIN) {
		return -EINVAL;
	}

	err = rstx_ral_init(&stack->ral, ral_port, stack_ral_event, NULL);
	if (err != 0) {
		return -EINVAL;
	}

	/* The caller's callback, since no public call registers one
	 * afterwards: a client issuing Core commands directly would
	 * otherwise see none of their end events. */
	err = rstx_core_init(&stack->core, &stack->ral, core_port, core_cb,
			     core_user_data);
	if (err != 0) {
		return err;
	}

	/* Core wakes a RAL in SLEEP before it submits an action, and for
	 * nothing else; waking it here pays the radio's start-up at bring-up
	 * rather than at the protocol's first action. */
	if (rstx_ral_state_wakeup(&stack->ral) != 0) {
		return -EIO;
	}
	return 0;
#else
	/* No Core layer compiled in, so there is no stack to bring up: the
	 * application binds its RAL through rstx_ral_init(). */
	(void)core_cb;
	(void)core_user_data;
	return -ENOTSUP;
#endif
}

int rstx_stack_init(struct rstx_stack *stack, rstx_core_event_cb_t core_cb,
		    void *core_user_data)
{
	if (stack == NULL) {
		return -EINVAL;
	}

#if defined(CONFIG_READYSTX_CORE) && defined(CONFIG_READYSTX_PLATFORM_NRF52)
	/*
	 * The PHY is bound by the port getter. Which one this
	 * convenience layer calls is a build choice
	 * (CONFIG_READYSTX_NRF52_PHY_*, snippet rstx-phy-ieee); an
	 * application wiring its ports by hand calls the getter it wants
	 * and never sees the symbol.
	 */
	return rstx_stack_init_ports(stack,
#ifdef CONFIG_READYSTX_NRF52_PHY_IEEE
				     rstx_nrf52_ieee_port_get(),
#else
				     rstx_nrf52_ble_port_get(),
#endif
				     rstx_nrf52_core_port_get(), core_cb,
				     core_user_data);
#else
	/* No platform port compiled in: the application wires the
	 * ports itself, through rstx_stack_init_ports() or
	 * rstx_ral_init() and rstx_core_init(), e.g. the simulator port
	 * in the host tests. Or no Core layer: there is no stack. */
	(void)core_cb;
	(void)core_user_data;
	return -ENOTSUP;
#endif
}
