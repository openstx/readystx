/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - thin OS wrapper.
 *
 * Deliberately a transparent pass-through to the host OS (Zephyr is the
 * first-party target), NOT an abstraction layer: no own log subsystem,
 * no pub/sub, no trace, no deferred pools. Every facility here is a
 * zero-cost alias for the corresponding Zephyr facility.
 *
 * It exists for `src/ral/` and `src/core/`, which are spec code and
 * must compile with no OS under them. The set is therefore exactly the
 * two things those sources cannot say in plain C - logging and an IRQ
 * critical section - and each has an inert non-Zephyr branch below.
 * A facility nothing calls does not belong here.
 *
 * The platform ports are not clients of it and are not meant to be.
 * `platform/nrf52/` is a Zephyr port by construction, down to the
 * clock-control and RTC-timer drivers it includes, so it calls
 * `k_work_submit()`, `k_is_in_isr()` and `k_uptime_ticks()` directly
 * and an alias for each would hide nothing. The nRF52 port states its
 * context model in Zephyr's own vocabulary for the same reason.
 *
 * Implementation-level, not an OpenSTX primitive surface; the
 * pass-through (rather than an OSAL) is part of the event-context
 * design.
 *
 * The generated documentation shows the non-Zephyr view
 * (__ZEPHYR__ undefined), where the logging aliases are inert and the
 * critical section is a no-op.
 */

#ifndef READYSTX_OS_H_
#define READYSTX_OS_H_

#ifdef __ZEPHYR__

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>

/*
 * Logging: pass through to the Zephyr log subsystem. The severity
 * ladder is kept whole even where a level has no call site today.
 * It is one facility rather than four, and a ladder with holes in
 * it sends the next site that needs the missing level past this
 * header to the Zephyr macro directly, which is how a wrapper
 * stops being the thing its own sources use.
 */
/** @brief Alias for Zephyr LOG_MODULE_REGISTER. */
#define RSTX_LOG_MODULE_REGISTER(name, level) LOG_MODULE_REGISTER(name, level)
/** @brief Alias for Zephyr LOG_MODULE_DECLARE. */
#define RSTX_LOG_MODULE_DECLARE(name, level)  LOG_MODULE_DECLARE(name, level)
/** @brief Alias for Zephyr LOG_ERR. */
#define RSTX_LOG_ERR(...) LOG_ERR(__VA_ARGS__)
/** @brief Alias for Zephyr LOG_WRN. */
#define RSTX_LOG_WRN(...) LOG_WRN(__VA_ARGS__)
/** @brief Alias for Zephyr LOG_INF. */
#define RSTX_LOG_INF(...) LOG_INF(__VA_ARGS__)
/** @brief Alias for Zephyr LOG_DBG. */
#define RSTX_LOG_DBG(...) LOG_DBG(__VA_ARGS__)

/** @brief IRQ critical section key (alias for the irq_lock() value). */
typedef unsigned int rstx_os_irq_key_t;

/**
 * @brief Alias for Zephyr irq_lock().
 *
 * @return The key irq_unlock() takes to restore the interrupt state.
 */
static inline rstx_os_irq_key_t rstx_os_irq_lock(void)
{
	return irq_lock();
}

/**
 * @brief Alias for Zephyr irq_unlock().
 *
 * @param key The key the matching rstx_os_irq_lock() returned.
 */
static inline void rstx_os_irq_unlock(rstx_os_irq_key_t key)
{
	irq_unlock(key);
}

#else /* !__ZEPHYR__ */

/*
 * Non-Zephyr hosts are not supported as an OS target; the portable RAL
 * and Core sources compile OS-free (single-context). Provide inert
 * logging and no-op critical sections so those sources stay
 * compilable.
 */

/** @brief Inert non-Zephyr stand-in for LOG_MODULE_REGISTER. */
#define RSTX_LOG_MODULE_REGISTER(name, level)
/** @brief Inert non-Zephyr stand-in for LOG_MODULE_DECLARE. */
#define RSTX_LOG_MODULE_DECLARE(name, level)
/** @brief Inert non-Zephyr stand-in for LOG_ERR. */
#define RSTX_LOG_ERR(...)
/** @brief Inert non-Zephyr stand-in for LOG_WRN. */
#define RSTX_LOG_WRN(...)
/** @brief Inert non-Zephyr stand-in for LOG_INF. */
#define RSTX_LOG_INF(...)
/** @brief Inert non-Zephyr stand-in for LOG_DBG. */
#define RSTX_LOG_DBG(...)

/** @brief IRQ critical section key; no interrupts exist on a plain
 *         host process, so lock/unlock are no-ops. */
typedef unsigned int rstx_os_irq_key_t;

/**
 * @brief No-op critical section entry (non-Zephyr host).
 *
 * @return 0, a key rstx_os_irq_unlock() ignores.
 */
static inline rstx_os_irq_key_t rstx_os_irq_lock(void)
{
	return 0;
}

/**
 * @brief No-op critical section exit (non-Zephyr host).
 *
 * @param key The key the matching rstx_os_irq_lock() returned; unused.
 */
static inline void rstx_os_irq_unlock(rstx_os_irq_key_t key)
{
	(void)key;
}

#endif /* __ZEPHYR__ */

#endif /* READYSTX_OS_H_ */
