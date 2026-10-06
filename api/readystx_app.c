/*
 * ReadySTX - application umbrella bring-up (readystx/readystx.h).
 *
 * One-call stack bring-up over the platform port compiled into the
 * build. Implementation-level convenience, not spec code, hence it
 * lives in api/, outside src/ (src/ is spec code only); the
 * bindings it composes are named in the header.
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <errno.h>
#include <stddef.h>

#include <readystx/readystx.h>

#ifdef CONFIG_READYSTX_PLATFORM_NRF52
#include <nrf52/nrf52_port.h>
#endif

/*
 * Bring-up RAL event sink: rstx_ral_init() requires a callback (single
 * registered sink) and rstx_core_init() replaces it with Core's own
 * sink, so nothing is expected to arrive here.
 */
static void stack_ral_event(struct rstx_ral *ral,
			    const struct rstx_ral_event *event,
			    void *user_data)
{
	(void)ral;
	(void)event;
	(void)user_data;
}

int rstx_stack_init(struct rstx_stack *stack)
{
	if (stack == NULL) {
		return -EINVAL;
	}

#ifdef CONFIG_READYSTX_PLATFORM_NRF52
	int err;

	/*
	 * The PHY is bound by the port getter. Which one this
	 * convenience layer calls is a build choice
	 * (CONFIG_READYSTX_NRF52_PHY_*, snippet rstx-phy-ieee); an
	 * application wiring its ports by hand calls the getter it wants
	 * and never sees the symbol.
	 */
	err = rstx_ral_init(&stack->ral,
#ifdef CONFIG_READYSTX_NRF52_PHY_IEEE
			    rstx_nrf52_ieee_port_get(),
#else
			    rstx_nrf52_ble_port_get(),
#endif
			    stack_ral_event, NULL);
	if (err != 0) {
		return err;
	}

	err = rstx_core_init(&stack->core, &stack->ral,
			     rstx_nrf52_core_port_get(), NULL, NULL);
	if (err != 0) {
		return err;
	}

	/* Core wakes a RAL in SLEEP wherever it needs radio time;
	 * waking it here pays the radio's start-up at bring-up rather
	 * than at the protocol's first command. */
	return rstx_ral_state_wakeup(&stack->ral);
#else
	/* No platform port compiled in: the application wires the
	 * ports manually via rstx_ral_init()/rstx_core_init(), e.g.
	 * the simulator port in the host tests. */
	(void)stack_ral_event;
	return -ENOTSUP;
#endif
}
