/*
 * ReadySTX - Core Configuration Service (core-configuration-service.md)
 *
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "core_private.h"

/*
 * Whether a value fits the attribute's own width, or for the two
 * security attributes carried as numbers, its own values.
 *
 * The carrier is sixty-four bits because one attribute needs them
 * (`readystx/core.h`), which leaves every narrower attribute able to
 * be handed a value its field cannot hold. The service validates the
 * request before applying any state change. The narrow attributes whose
 * value is written into a frame are where a truncation would be an
 * octet on air nobody asked for; `coreSecurityEnabled` and
 * `coreMicSize` take a few values of the carrier and no other.
 */
static bool attr_value_fits(enum rstx_core_conf_attr attribute,
			    rstx_core_conf_value_t value)
{
	switch (attribute) {
	case RSTX_CORE_ATTR_SHORT_ADDRESS:
	case RSTX_CORE_ATTR_PAN_ID:
		return value <= 0xffffu;
	case RSTX_CORE_ATTR_TU_SIZE:
	case RSTX_CORE_ATTR_TX_OFFSET:
		return value <= 0xffffffffu;
	case RSTX_CORE_ATTR_TIMEFRAME_COUNTER:
		/* The four octets of the TFC field. */
		return value < RSTX_CORE_TFC_LIMIT;
	case RSTX_CORE_ATTR_SECURITY_ENABLED:
		/* A Boolean, carried as 0 and 1. */
		return value <= 1u;
	case RSTX_CORE_ATTR_MIC_SIZE:
		/* "4, 8 or 16". */
		return value == 4u || value == 8u || value == 16u;
	default:
		return true;
	}
}

/*
 * Install a key written to `coreSecurityKey` in the RAL, and say whether
 * the write did. The key goes to `RAL_Crypto_ConfigureKey_Command` as the
 * caller handed it, and the RAL keeps its own copy, so nothing of it
 * stays in Core once the write has concluded. A refusal is mapped as the
 * attribute's rule gives: ERROR_UNSUPPORTED where the RAL has no cipher,
 * ERROR_NOT_ALLOWED where it is busy, and ERROR_INVALID_VALUE for
 * anything else, a key length the RAL does not support and a key it
 * cannot install among them; and a refused write is a last key that was
 * not installed.
 */
static enum rstx_core_status security_key_write(struct rstx_core *core,
						const uint8_t *key,
						size_t key_len)
{
	struct rstx_ral_event evt;

	core->key_written = false;
	rstx_core_cap_arm(core, RSTX_RAL_EVT_CRYPTO_CONFIGURE_KEY_END);
	(void)rstx_ral_crypto_configure_key(core->ral, key, (uint8_t)key_len);
	if (!rstx_core_cap_take(core, &evt)) {
		return RSTX_CORE_ERROR_INVALID_VALUE;
	}
	switch (evt.crypto_configure_key_end.command_status) {
	case RSTX_RAL_SUCCESS:
		core->key_written = true;
		return RSTX_CORE_SUCCESS;
	case RSTX_RAL_ERROR_UNSUPPORTED:
		return RSTX_CORE_ERROR_UNSUPPORTED;
	case RSTX_RAL_ERROR_NOT_ALLOWED:
		return RSTX_CORE_ERROR_NOT_ALLOWED;
	default:
		return RSTX_CORE_ERROR_INVALID_VALUE;
	}
}

/*
 * A write of TRUE to `coreSecurityEnabled`, in the order its rule states
 * the refusals: already TRUE, which leaves the attribute and the RAL as
 * they are; a RAL that reported `nonceSize` 0; no key written and
 * installed since security was last turned off; and then `coreMicSize`
 * written to the RAL's `micSize`, whose refusal keeps the attribute
 * FALSE.
 */
static enum rstx_core_status security_enable(struct rstx_core *core)
{
	struct rstx_ral_event evt;

	if (core->security_enabled) {
		return RSTX_CORE_ERROR_NOT_ALLOWED;
	}
	if (core->nonce_size == 0u) {
		return RSTX_CORE_ERROR_UNSUPPORTED;
	}
	if (!core->key_written) {
		return RSTX_CORE_ERROR_NOT_ALLOWED;
	}
	rstx_core_cap_arm(core, RSTX_RAL_EVT_CONF_SET_END);
	(void)rstx_ral_conf_set(core->ral, RSTX_RAL_ATTR_MIC_SIZE,
				core->mic_size);
	if (!rstx_core_cap_take(core, &evt)) {
		return RSTX_CORE_ERROR_INVALID_VALUE;
	}
	if (evt.conf_set_end.command_status != RSTX_RAL_SUCCESS) {
		return (evt.conf_set_end.command_status ==
			RSTX_RAL_ERROR_NOT_ALLOWED) ?
		       RSTX_CORE_ERROR_NOT_ALLOWED :
		       RSTX_CORE_ERROR_INVALID_VALUE;
	}
	core->security_enabled = true;
	return RSTX_CORE_SUCCESS;
}

/*
 * A write of FALSE to `coreSecurityEnabled`: the key goes, through
 * `RAL_Crypto_RemoveKey_Command`, and security can be turned on again
 * only after a new key is written. A RAL that has no cipher holds no key
 * to remove, so none is asked for there. The RAL refuses a removal only
 * while it is busy, and a refused one leaves the attribute as it was.
 */
static enum rstx_core_status security_disable(struct rstx_core *core)
{
	struct rstx_ral_event evt;

	if (core->nonce_size != 0u) {
		rstx_core_cap_arm(core, RSTX_RAL_EVT_CRYPTO_REMOVE_KEY_END);
		(void)rstx_ral_crypto_remove_key(core->ral);
		if (!rstx_core_cap_take(core, &evt) ||
		    evt.crypto_remove_key_end.command_status !=
			    RSTX_RAL_SUCCESS) {
			return RSTX_CORE_ERROR_NOT_ALLOWED;
		}
	}
	core->security_enabled = false;
	core->key_written = false;
	return RSTX_CORE_SUCCESS;
}

/*
 * The widest `coreRxGuard` the bound port's counter admits, which is
 * the range this project proposes for the attribute: a quarter of the
 * counter. A counter narrower than three bits leaves room for no
 * guard at all.
 *
 * The quarter is a bound on the FLOOR and not on the window, because
 * the window is the floor to one side and the floor plus the drift
 * term to the other. What keeps the late edge within the half
 * wraparound period every interval comparison is defined within is
 * the term's own cap at this same quarter (`rx_drift_ticks`), so the
 * floor and the term together reach at most half of it. The quarter
 * here is what makes the floor alone incapable of exhausting it, so
 * a Get never answers with a value a Set would refuse.
 */
uint64_t rstx_core_rx_guard_max(const struct rstx_core *core)
{
	if (core->radio_tick_width < 3u) {
		return 0u;
	}
	return (uint64_t)1 << (core->radio_tick_width - 2u);
}

/*
 * One `CORE_Config_Set_Command`, whichever carrier its value came in:
 * `octets` false is the integer carrier and `value` holds the value,
 * true is the octet-string carrier and `octet_len` octets at `octet` are
 * the value. One ladder for both, so a refusal a Set owes before its
 * value is looked at answers the same through either.
 */
static int config_set(struct rstx_core *core,
		      enum rstx_core_conf_attr attribute,
		      rstx_core_conf_value_t value, bool octets,
		      const uint8_t *octet, size_t octet_len)
{
	struct rstx_core_event evt = { .id = RSTX_CORE_EVT_CONFIG_SET_END };
	enum rstx_core_status status;

	if (rstx_core_upcoming_has_action(core)) {
		/* The Configuration Service's freeze, read by its rejection
		 * rule's own antecedent: an upcoming ACTION slot refuses a
		 * Set, and a skip - an accepted one, or the remainder of a
		 * cancelled action slot - does not. */
		status = RSTX_CORE_ERROR_NOT_ALLOWED;
	} else if ((unsigned int)attribute >= RSTX_CORE_ATTR_COUNT) {
		status = RSTX_CORE_ERROR_UNSUPPORTED;
	} else if (attribute == RSTX_CORE_ATTR_UPCOMING_SCHEDULE_CAPACITY ||
		   attribute == RSTX_CORE_ATTR_EXPIRED_SCHEDULE_CAPACITY) {
		/* The schedule capacities are constant, read-only. */
		status = RSTX_CORE_ERROR_NOT_ALLOWED;
	} else if (attribute == RSTX_CORE_ATTR_TU_SIZE &&
		   rstx_core_timeframe_active(core)) {
		/* coreTuSize is writable only while no timeframe is
		 * active, fully allocated or not, and a timeframe is
		 * active until the TU interval of the most recently
		 * scheduled one has ended. The timeframe scheduled
		 * next starts at that end whatever the size is then,
		 * because TREF advances by the span the previous
		 * timeframe was scheduled with. */
		status = RSTX_CORE_ERROR_NOT_ALLOWED;
	} else if (octets != (attribute == RSTX_CORE_ATTR_SECURITY_KEY) ||
		   (octets && octet == NULL)) {
		/* A value in a carrier its attribute is not carried in: the
		 * key is an octet string and every other attribute a number.
		 * It is not a value valid for the attribute, so validation
		 * fails. */
		status = RSTX_CORE_ERROR_INVALID_VALUE;
	} else if (octets && octet_len != 16u && octet_len != 32u) {
		/* "16 octets for AES-128, or 32 octets for AES-256":
		 * judged before the RAL is asked, which answers for the
		 * length it supports. */
		status = RSTX_CORE_ERROR_INVALID_VALUE;
	} else if (attribute == RSTX_CORE_ATTR_TU_SIZE && value == 0) {
		status = RSTX_CORE_ERROR_INVALID_VALUE;
	} else if (!attr_value_fits(attribute, value)) {
		/* The carrier is wider than every attribute but three,
		 * so a value the attribute's own field cannot hold is
		 * refused rather than truncated, and what a truncation
		 * would cost differs by attribute. Where the field is
		 * written into a frame it is an octet on air the client
		 * did not ask for and cannot see; on the two timing
		 * quantities it is a value a later Get answers with in
		 * place of the one that was set. One refusal covers
		 * both. */
		status = RSTX_CORE_ERROR_INVALID_VALUE;
	} else if (attribute == RSTX_CORE_ATTR_RX_GUARD &&
		   value > (rstx_core_conf_value_t)
				   rstx_core_rx_guard_max(core)) {
		/* The attribute's own range, which is the port's counter
		 * rather than the field's width. */
		status = RSTX_CORE_ERROR_INVALID_VALUE;
	} else {
		status = RSTX_CORE_SUCCESS;
		switch (attribute) {
		case RSTX_CORE_ATTR_TU_SIZE:
			core->tu_size = (uint32_t)value;
			break;
		case RSTX_CORE_ATTR_TX_OFFSET:
			/* Every value that fits the field: the bound PHY's
			 * floor is judged where an action is scheduled with
			 * the offset, not at the write. */
			core->tx_offset_tu = (uint32_t)value;
			break;
		case RSTX_CORE_ATTR_SHORT_ADDRESS:
			core->short_address = (uint16_t)value;
			break;
		case RSTX_CORE_ATTR_EXTENDED_ADDRESS:
			core->extended_address = value;
			break;
		case RSTX_CORE_ATTR_TIMEFRAME_COUNTER:
			core->tf_counter = value;
			break;
		case RSTX_CORE_ATTR_CHANNEL_MAP:
			/* Every bit pattern is a legal map: the whole
			 * carrier is the channel set. */
			core->channel_map = value;
			break;
		case RSTX_CORE_ATTR_RX_GUARD:
			core->rx_guard = value;
			break;
		case RSTX_CORE_ATTR_SYSTEM_TIME_ACCURACY:
			/* Every value of the carrier is a legal rate, which
			 * is the range this project proposes: a bound of
			 * zero is a client saying it wants no drift term,
			 * and a product the term cannot carry is clamped
			 * where it is computed rather than refused where it
			 * is written. */
			core->sys_accuracy_ppb = value;
			break;
		case RSTX_CORE_ATTR_PAN_ID:
			core->pan_id = (uint16_t)value;
			break;
		case RSTX_CORE_ATTR_SECURITY_ENABLED:
			status = (value != 0u) ? security_enable(core) :
						 security_disable(core);
			break;
		case RSTX_CORE_ATTR_SECURITY_KEY:
			status = security_key_write(core, octet, octet_len);
			break;
		case RSTX_CORE_ATTR_MIC_SIZE:
			/* Changes nothing while security is on, since the
			 * RAL's `micSize` was written from it when security
			 * was turned on. */
			if (core->security_enabled) {
				status = RSTX_CORE_ERROR_NOT_ALLOWED;
			} else {
				core->mic_size = (uint16_t)value;
			}
			break;
		case RSTX_CORE_ATTR_UPCOMING_SCHEDULE_CAPACITY:
		case RSTX_CORE_ATTR_EXPIRED_SCHEDULE_CAPACITY:
		case RSTX_CORE_ATTR_COUNT:
			/* Unreachable: the read-only attributes and every
			 * id at or past the count are refused above. Named
			 * rather than left to a `default` arm, so a
			 * writable attribute added to the enum without a
			 * case fails the build here instead of being
			 * stored into whichever field the default arm
			 * happened to write - the exhaustive switch the
			 * event sweep uses, applied to the writer. */
			status = RSTX_CORE_ERROR_UNSUPPORTED;
			break;
		}
	}
	evt.config_set_end.command_status = status;
	evt.config_set_end.attribute = attribute;
	rstx_core_emit(core, &evt);
	return rstx_core_status_ret(status);
}

int rstx_core_config_set(struct rstx_core *core,
			 enum rstx_core_conf_attr attribute,
			 rstx_core_conf_value_t value)
{
	return config_set(core, attribute, value, false, NULL, 0u);
}

int rstx_core_config_set_octets(struct rstx_core *core,
				enum rstx_core_conf_attr attribute,
				const uint8_t *value, size_t value_len)
{
	return config_set(core, attribute, 0u, true, value, value_len);
}

int rstx_core_config_get(struct rstx_core *core,
			 enum rstx_core_conf_attr attribute)
{
	struct rstx_core_event evt = { .id = RSTX_CORE_EVT_CONFIG_GET_END };
	enum rstx_core_status status = RSTX_CORE_SUCCESS;
	rstx_core_conf_value_t value = 0;

	if ((unsigned int)attribute >= RSTX_CORE_ATTR_COUNT) {
		/* The range guard the Set carries, moved here so the
		 * reader's own switch can be exhaustive for the reason the
		 * writer's is: what a Set stores a Get has to return,
		 * so an attribute added to the enum without a case at BOTH
		 * sites is a half-served attribute, and this is the half a
		 * `default` arm would answer `UNSUPPORTED` in silence. */
		status = RSTX_CORE_ERROR_UNSUPPORTED;
		goto emit;
	}

	switch (attribute) {
	case RSTX_CORE_ATTR_TU_SIZE:
		value = core->tu_size;
		break;
	case RSTX_CORE_ATTR_TX_OFFSET:
		value = core->tx_offset_tu;
		break;
	case RSTX_CORE_ATTR_SHORT_ADDRESS:
		value = core->short_address;
		break;
	case RSTX_CORE_ATTR_EXTENDED_ADDRESS:
		value = core->extended_address;
		break;
	case RSTX_CORE_ATTR_PAN_ID:
		value = core->pan_id;
		break;
	case RSTX_CORE_ATTR_UPCOMING_SCHEDULE_CAPACITY:
		value = RSTX_CORE_UPCOMING_CAP;
		break;
	case RSTX_CORE_ATTR_EXPIRED_SCHEDULE_CAPACITY:
		value = RSTX_CORE_EXPIRED_CAP;
		break;
	case RSTX_CORE_ATTR_TIMEFRAME_COUNTER:
		value = core->tf_counter;
		break;
	case RSTX_CORE_ATTR_CHANNEL_MAP:
		value = core->channel_map;
		break;
	case RSTX_CORE_ATTR_RX_GUARD:
		value = core->rx_guard;
		break;
	case RSTX_CORE_ATTR_SYSTEM_TIME_ACCURACY:
		value = core->sys_accuracy_ppb;
		break;
	case RSTX_CORE_ATTR_SECURITY_ENABLED:
		value = core->security_enabled ? 1u : 0u;
		break;
	case RSTX_CORE_ATTR_SECURITY_KEY:
		/* Write-only: no value to report, and none is. */
		status = RSTX_CORE_ERROR_NOT_ALLOWED;
		break;
	case RSTX_CORE_ATTR_MIC_SIZE:
		value = core->mic_size;
		break;
	case RSTX_CORE_ATTR_COUNT:
		/* Unreachable: the range guard above takes it. Named
		 * rather than defaulted, so the switch is exhaustive. */
		status = RSTX_CORE_ERROR_UNSUPPORTED;
		break;
	}
emit:
	evt.config_get_end.command_status = status;
	evt.config_get_end.attribute = attribute;
	if (status == RSTX_CORE_SUCCESS) {
		evt.config_get_end.value = value;
	}
	rstx_core_emit(core, &evt);
	return rstx_core_status_ret(status);
}
