/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - Core Configuration Service (core-configuration-service.md)
 */

#include "core_private.h"

/**
 * @brief Whether a value fits the attribute it is written to.
 *
 * Whether a value fits the attribute's own width, or for the two
 * security attributes carried as numbers, its own values.
 *
 * The carrier is sixty-four bits because one attribute needs them
 * (`readystx/core.h`), which leaves every narrower attribute able to be
 * handed a value its field cannot hold. The service validates the
 * request before applying any state change. The narrow attributes whose
 * value is written into a frame are where a truncation would be an
 * octet on air nobody asked for; `coreSecurityEnabled` and
 * `coreMicSize` take a few values of the carrier and no other.
 *
 * @param attribute The attribute written.
 * @param value The value of the integer carrier.
 * @return True where the attribute's field can hold the value, or it is one of
 *         the attribute's own values.
 */
static bool attr_value_fits(enum rstx_core_conf_attr attribute,
			    rstx_core_conf_value_t value)
{
	switch (attribute) {
	case RSTX_CORE_ATTR_SHORT_ADDRESS:
	case RSTX_CORE_ATTR_PAN_ID:
		return value <= RSTX_CORE_ATTR_TWO_OCTET_MAX;
	case RSTX_CORE_ATTR_TU_SIZE:
	case RSTX_CORE_ATTR_TX_OFFSET:
	case RSTX_CORE_ATTR_TIMEFRAME_COUNTER:
		return value <= RSTX_CORE_ATTR_FIELD32_MAX;
	case RSTX_CORE_ATTR_SECURITY_ENABLED:
		/* A Boolean, carried as 0 and 1. */
		return value <= 1u;
	case RSTX_CORE_ATTR_MIC_SIZE:
		/* "4, 8 or 16". */
		return value == RSTX_CORE_MIC_SIZE_SMALL || value == RSTX_CORE_MIC_SIZE_MIDDLE ||
		       value == RSTX_CORE_MIC_SIZE_LARGE;
	default:
		return true;
	}
}

/**
 * @brief Install a key written to `coreSecurityKey` in the RAL.
 *
 * Install a key written to `coreSecurityKey` in the RAL, and say whether
 * the write did. The key goes to `RAL_Crypto_ConfigureKey_Command` as the
 * caller handed it, and the RAL keeps its own copy, so nothing of it
 * stays in Core once the write has concluded. A refusal is mapped as the
 * attribute's rule gives: ERROR_UNSUPPORTED where the RAL has no cipher,
 * ERROR_NOT_ALLOWED where it is busy, and ERROR_INVALID_VALUE for
 * anything else, a key length the RAL does not support and a key it
 * cannot install among them. Whether the key was installed is recorded by
 * `config_set` from the status the write ends with, whoever refused it.
 *
 * @param core The Core instance.
 * @param key The key octets as the caller handed them.
 * @param key_len Octets of @p key.
 * @return SUCCESS, ERROR_UNSUPPORTED, ERROR_NOT_ALLOWED or ERROR_INVALID_VALUE.
 */
static enum rstx_core_status security_key_write(struct rstx_core *core,
						const uint8_t *key,
						size_t key_len)
{
	struct rstx_ral_event evt;

	rstx_core_cap_arm(core, RSTX_RAL_EVT_CRYPTO_CONFIGURE_KEY_END);
	(void)rstx_ral_crypto_configure_key(core->ral, key, (uint8_t)key_len);
	if (!rstx_core_cap_take(core, &evt)) {
		return RSTX_CORE_ERROR_INVALID_VALUE;
	}
	switch (evt.crypto_configure_key_end.command_status) {
	case RSTX_RAL_SUCCESS:
		return RSTX_CORE_SUCCESS;
	case RSTX_RAL_ERROR_UNSUPPORTED:
		return RSTX_CORE_ERROR_UNSUPPORTED;
	case RSTX_RAL_ERROR_NOT_ALLOWED:
		return RSTX_CORE_ERROR_NOT_ALLOWED;
	default:
		return RSTX_CORE_ERROR_INVALID_VALUE;
	}
}

/**
 * @brief Turn `coreSecurityEnabled` on.
 *
 * A write of TRUE to `coreSecurityEnabled`, in the order its rule states
 * the refusals: already TRUE, which leaves the attribute and the RAL as
 * they are; a RAL that reported `nonceSize` 0; no key written since
 * security was last turned off, or the last one not installed; and then
 * `coreMicSize` written to the RAL's `micSize`, whose refusal keeps the
 * attribute FALSE. A write none of them refuses then draws the IV seed
 * Core seals its own frames under.
 *
 * @param core The Core instance.
 * @return SUCCESS, or the status of the first refusal that applies.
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
	/* The seed's draw, before any frame can use it and last, so a
	 * write any rule above refuses spends none. A draw the RAL cannot
	 * serve refuses nothing the attribute's rule lists: it leaves Core
	 * holding no seed, and the first protected transmission that
	 * supplies no `aux_sec` draws one. */
	(void)rstx_core_seed_draw(core);
	core->security_enabled = true;
	return RSTX_CORE_SUCCESS;
}

/**
 * @brief Turn `coreSecurityEnabled` off.
 *
 * A write of FALSE to `coreSecurityEnabled`: the key goes, through
 * `RAL_Crypto_RemoveKey_Command`, and security can be turned on again
 * only after a new key is written. A RAL that has no cipher holds no key
 * to remove, so none is asked for there. The RAL refuses a removal only
 * while it is busy, and a refused one leaves the attribute as it was.
 *
 * @param core The Core instance.
 * @return SUCCESS, or ERROR_NOT_ALLOWED where the RAL refused the key's
 *         removal.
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
 * The widest `coreRxGuard` the bound port's counter admits: ReadySTX
 * gives the attribute, which the specification does not define yet, the
 * range of a quarter of the counter. A counter narrower than three bits
 * leaves room for no guard at all.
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
	if (core->radio_tick_width < RSTX_CORE_RX_GUARD_MAX_SHIFT + 1u) {
		return 0u;
	}
	return (uint64_t)1 << (core->radio_tick_width - RSTX_CORE_RX_GUARD_MAX_SHIFT);
}

/**
 * @brief Carry out one `CORE_Config_Set_Command`.
 *
 * One `CORE_Config_Set_Command`, whichever carrier its value came in:
 * `octets` false is the integer carrier and `value` holds the value,
 * true is the octet-string carrier and `octet_len` octets at `octet` are
 * the value. One ladder for both, so a refusal a Set owes before its
 * value is looked at answers the same through either.
 *
 * @param core The Core instance.
 * @param attribute The attribute written.
 * @param value The value of the integer carrier.
 * @param octets Whether the value came in the octet-string carrier.
 * @param octet The octet-string value, where @p octets.
 * @param octet_len Octets at @p octet.
 * @return 0 where the Set succeeded, otherwise the negated status its end event
 *         carried.
 */
static int config_set(struct rstx_core *core,
		      enum rstx_core_conf_attr attribute,
		      rstx_core_conf_value_t value, bool octets,
		      const uint8_t *octet, size_t octet_len)
{
	struct rstx_core_event evt = { .id = RSTX_CORE_EVT_CONFIG_SET_END };
	enum rstx_core_status status;

	/* A new intake reads radio time afresh for its grid instants. */
	rstx_core_grid_now_drop(core);
	if (rstx_core_schedule_has_future_slot(core)) {
		/* The Configuration Service's freeze, over every future
		 * slot: an action slot until its command's lifecycle closes,
		 * and a skip - an accepted one, or the remainder of a
		 * cancelled action slot - until its TU interval has ended.
		 * The bound "while no future slots are scheduled" and the
		 * rejection rule over an upcoming action slot beneath it
		 * refuse together, so refusing on the wider bound meets
		 * both. */
		status = RSTX_CORE_ERROR_NOT_ALLOWED;
	} else if ((unsigned int)attribute >= RSTX_CORE_ATTR_COUNT) {
		status = RSTX_CORE_ERROR_UNSUPPORTED;
	} else if (attribute == RSTX_CORE_ATTR_UPCOMING_SCHEDULE_CAPACITY ||
		   attribute == RSTX_CORE_ATTR_EXPIRED_SCHEDULE_CAPACITY ||
		   attribute == RSTX_CORE_ATTR_PRE_PTA_DURATION ||
		   attribute == RSTX_CORE_ATTR_OCTET_DURATION ||
		   attribute == RSTX_CORE_ATTR_TRAILER_DURATION ||
		   attribute == RSTX_CORE_ATTR_MAX_FRAME_LENGTH ||
		   attribute == RSTX_CORE_ATTR_ACTION_LEAD ||
		   attribute == RSTX_CORE_ATTR_RX_RMARKER_OFFSET ||
		   attribute == RSTX_CORE_ATTR_DETECTION_INTERVAL ||
		   attribute == RSTX_CORE_ATTR_RADIO_TIME_FREQUENCY) {
		/* The schedule capacities are constant, read-only, and so are
		 * the three airtimes, the largest frame's length and the radio
		 * time tick's frequency, which are the bound RAL's as Core read
		 * them when it was initialised; the detection interval and the
		 * receive offset are read-only and read again where they are
		 * read. The next action's lead is
		 * read-only too: it is Core's own figure from those, the guard
		 * as it stands and the binding's issue path. */
		status = RSTX_CORE_ERROR_NOT_ALLOWED;
	} else if (attribute == RSTX_CORE_ATTR_TU_SIZE &&
		   rstx_core_timeframe_active(core)) {
		/* coreTuSize is writable only while no timeframe is
		 * active, fully allocated or not, and the most recently
		 * scheduled timeframe is active until it is fully
		 * allocated and its TU interval has ended. The timeframe
		 * scheduled next starts at that end whatever the size is
		 * then, because TREF advances by the span the previous
		 * timeframe was scheduled with. */
		status = RSTX_CORE_ERROR_NOT_ALLOWED;
	} else if (attribute == RSTX_CORE_ATTR_TIMEFRAME_COUNTER &&
		   core->tf_open) {
		/* `coreTimeframeCounter` is writable only before Core
		 * schedules its first timeframe: from then on every
		 * timeframe takes the TFC of the previous one plus one, and
		 * a write would give the next another number. A layer above
		 * that starts above the numbers it used on a Core that has
		 * run initialises that Core again first. */
		status = RSTX_CORE_ERROR_NOT_ALLOWED;
	} else if (octets != (attribute == RSTX_CORE_ATTR_SECURITY_KEY) ||
		   (octets && octet == NULL)) {
		/* A value in a carrier its attribute is not carried in: the
		 * key is an octet string and every other attribute a number.
		 * It is not a value valid for the attribute, so validation
		 * fails. */
		status = RSTX_CORE_ERROR_INVALID_VALUE;
	} else if (octets && octet_len != RSTX_CORE_KEY_LEN_AES128 &&
		   octet_len != RSTX_CORE_KEY_LEN_AES256) {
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
	} else if (attribute == RSTX_CORE_ATTR_TIMEFRAME_COUNTER &&
		   value < rstx_core_timeframe_counter(core)) {
		/* A write raises the counter and never lowers it, so the
		 * first timeframe takes no TFC below the one it would take. */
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
			 * floor is a figure Core serves and judges
			 * nowhere. */
			core->tx_offset_tu = (uint32_t)value;
			break;
		case RSTX_CORE_ATTR_SHORT_ADDRESS:
			core->short_address = (uint16_t)value;
			break;
		case RSTX_CORE_ATTR_EXTENDED_ADDRESS:
			core->extended_address = value;
			break;
		case RSTX_CORE_ATTR_CHANNEL_MAP:
			/* Every bit pattern is a legal map: the whole
			 * carrier is the channel set. */
			core->channel_map = value;
			break;
		case RSTX_CORE_ATTR_RX_GUARD:
			core->rx_guard = value;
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
		case RSTX_CORE_ATTR_PRE_PTA_DURATION:
		case RSTX_CORE_ATTR_OCTET_DURATION:
		case RSTX_CORE_ATTR_TRAILER_DURATION:
		case RSTX_CORE_ATTR_DETECTION_INTERVAL:
		case RSTX_CORE_ATTR_RADIO_TIME_FREQUENCY:
		case RSTX_CORE_ATTR_TIMEFRAME_COUNTER:
			/* The TFC the first timeframe Core schedules takes,
			 * no timeframe having been scheduled. */
			core->tf_counter = (uint64_t)value;
			break;
		case RSTX_CORE_ATTR_ACTION_LEAD:
		case RSTX_CORE_ATTR_MAX_FRAME_LENGTH:
		case RSTX_CORE_ATTR_RX_RMARKER_OFFSET:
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
	if (attribute == RSTX_CORE_ATTR_SECURITY_KEY) {
		/* The record a write of TRUE reads: whether the last key
		 * written since security was last turned off was installed. A
		 * key write Core refuses before the RAL is asked - its
		 * carrier, its length, the freeze - is a key written and not
		 * installed, as one the RAL refuses is, so every write of the
		 * attribute sets the record from the status it ends with. */
		core->key_written = (status == RSTX_CORE_SUCCESS);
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
		 * writer's is: what a Set stores a Get has to return, so
		 * an attribute added to the enum without a case at BOTH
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
	case RSTX_CORE_ATTR_CHANNEL_MAP:
		value = core->channel_map;
		break;
	case RSTX_CORE_ATTR_RX_GUARD:
		value = core->rx_guard;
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
	case RSTX_CORE_ATTR_PRE_PTA_DURATION:
		/* The RAL's `phyPrePtaDuration` as the Configuration Service
		 * answered it at initialisation. */
		value = core->pre_pta_air;
		break;
	case RSTX_CORE_ATTR_OCTET_DURATION:
		/* The airtime RAL_Time_Airtime_Command answered at
		 * initialisation for a one-octet unprotected RSDU less the
		 * one it answered for an empty one. */
		value = core->octet_air;
		break;
	case RSTX_CORE_ATTR_TRAILER_DURATION:
		/* The airtime RAL_Time_Airtime_Command answered at
		 * initialisation for an empty unprotected RSDU: what follows
		 * a frame's payload and MIC, its frame check sequence and
		 * what the PHY airs behind it. */
		value = core->trailer_air;
		break;
	case RSTX_CORE_ATTR_DETECTION_INTERVAL:
		/* The RAL's `phyDetectionInterval` as the Configuration
		 * Service answers it now, read again here and at each
		 * reception Core submits, which a reception that detects
		 * nothing runs past its late edge. */
		rstx_core_calibration_refresh(core);
		value = core->rx_detect;
		break;
	case RSTX_CORE_ATTR_RX_RMARKER_OFFSET:
		/* The RAL's `phyRxRmarkerOffset` as the Configuration Service
		 * answers it now, read again here and before each action Core
		 * submits, by which a reception that receives a frame ends
		 * after that frame's end on air; 0 where the RAL does not
		 * support it. */
		rstx_core_calibration_refresh(core);
		value = core->rx_rmarker;
		break;
	case RSTX_CORE_ATTR_RADIO_TIME_FREQUENCY:
		/* The RAL's `radioTimeFrequency` as the Configuration Service
		 * answered it at initialisation, which every conversion Core
		 * makes between its two clocks takes. */
		value = core->radio_freq_hz;
		break;
	case RSTX_CORE_ATTR_ACTION_LEAD:
		/* The interval the action after a slot needs between this
		 * slot's conclusion and its own expected PTA for Core to issue
		 * its RAL command, from the RAL's leads as Core read them last,
		 * the transmit calibration read again here, and `coreRxGuard`
		 * as it stands, increased by the binding's issue path. */
		rstx_core_calibration_refresh(core);
		value = rstx_core_action_lead(core);
		break;
	case RSTX_CORE_ATTR_TIMEFRAME_COUNTER:
		/* The TFC of the next timeframe Core schedules. */
		value = rstx_core_timeframe_counter(core);
		break;
	case RSTX_CORE_ATTR_MAX_FRAME_LENGTH:
		/* `rsduMaxLength`, which bounds the octets of Core header,
		 * payload and MIC a frame carries together, as Core read it
		 * at initialisation. */
		value = core->rsdu_max_length;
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
	/* `value` is present only when the Get succeeds. */
	if (status == RSTX_CORE_SUCCESS) {
		evt.config_get_end.value = value;
	}
	rstx_core_emit(core, &evt);
	return rstx_core_status_ret(status);
}

/*
 * The pairwise clock-rate bound, held at the width of its argument: every
 * value is a legal rate - zero is a client saying it wants no drift term,
 * and a term past the counter's bound is clamped where it is computed
 * rather than refused where it is set.
 */
void rstx_core_system_time_accuracy_set(struct rstx_core *core, uint64_t ppb)
{
	core->sys_accuracy_ppb = ppb;
}

uint64_t rstx_core_system_time_accuracy_get(const struct rstx_core *core)
{
	return core->sys_accuracy_ppb;
}
