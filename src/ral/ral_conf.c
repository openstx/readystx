/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - RAL Configuration Service (ral-config-service.md)
 *
 * The attribute set, and how this service reads the document where it
 * is open: locally served read-only attributes come from the port
 * descriptor, PHY attributes route to the port's conf_apply/conf_read,
 * and everything else - the UWB group,
 * unknown ids and `phyBroadcastTxPower` - is unsupported. Every generic
 * attribute marked "+" and `phyMaxPacketSize` is answered by the service
 * itself on every binding; every other attribute's support is per
 * attribute ("If the indicated `attribute` is not supported"). Two
 * attributes hold one value on each bound PHY: `phyCurrentCode`, zero and
 * read-only on every PHY this tree binds, and `phyMaxPacketSize`, the
 * value the standard defining the bound PHY gives it, which the snapshot
 * lists without the read-only mark and the service validates a write of
 * against that value; the bound PHY's maximum RSDU length is
 * `rsduMaxLength`.
 * A read-only attribute the RAL supports is one no value is valid for, so
 * its write fails validation. A read needs no prior write,
 * since the service asks the port the same way before a write as after
 * for port-owned values. Set and Get are rejected while a command is
 * active. The two attributes the snapshot keys on the cipher are the
 * service's own, `nonceSize` and `micSize`, from whether the image binds
 * a cipher backend, `micSize` holding the width the instance was last
 * written.
 */

#include <readystx/ral.h>
#include <readystx/ral_port.h>

#include "ral_private.h"

/**
 * @brief Map a port's conf_apply or conf_read result to a status.
 *
 * Port conf_apply/conf_read result contract: 0 ok, -1 unsupported,
 * -2 invalid value. Anything else counts as unsupported.
 *
 * @param err The port's result.
 * @return SUCCESS, ERROR_INVALID_VALUE or ERROR_NOT_ALLOWED.
 */
static enum rstx_ral_status port_err_status(int err)
{
	if (err == 0) {
		return RSTX_RAL_SUCCESS;
	}
	if (err == RSTX_RAL_PORT_CONF_INVALID_VALUE) {
		return RSTX_RAL_ERROR_INVALID_VALUE;
	}
	return RSTX_RAL_ERROR_NOT_ALLOWED;
}

static enum rstx_ral_status conf_read_from_port(const struct rstx_ral_port *port,
						enum rstx_ral_conf_attr attribute,
						rstx_ral_conf_value_t *value);

int rstx_ral_conf_set(struct rstx_ral *ral, enum rstx_ral_conf_attr attribute,
		      rstx_ral_conf_value_t value)
{
	const struct rstx_ral_port *port = ral->port;
	enum rstx_ral_status status;
	rstx_ral_conf_value_t held;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_CONF_SET_END,
	};

	if (rstx_ral_has_active(ral)) {
		/* Refused while the RAL state is ACTIVE, as the Set's
		 * description states (ral-config-service.md). */
		status = RSTX_RAL_ERROR_NOT_ALLOWED;
	} else {
		switch (attribute) {
		case RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET:
			/* Supported where the port's reader serves it, as its
			 * Get is, and a setter exists: support is resolved
			 * first and asks the port nothing that writes. */
			if (port->ops->conf_apply == NULL ||
			    conf_read_from_port(port, attribute, &held) !=
				    RSTX_RAL_SUCCESS) {
				status = RSTX_RAL_ERROR_NOT_ALLOWED;
			} else {
				status = port_err_status(port->ops->conf_apply(
					port, attribute, value));
			}
			break;
		case RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO:
		case RSTX_RAL_ATTR_PHY_TX_POWER:
		case RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET:
			if (port->ops->conf_apply == NULL) {
				status = RSTX_RAL_ERROR_NOT_ALLOWED;
			} else {
				status = port_err_status(port->ops->conf_apply(
					port, attribute, value));
			}
			break;
		case RSTX_RAL_ATTR_PHY_BROADCAST_TX_POWER: {
			/* Supported where the port's reader serves it and a
			 * setter exists, as phyRxRmarkerOffset is, and where
			 * the port serves phyTxPower, the bound it is judged
			 * against. A value above phyTxPower fails validation
			 * before the port is asked: the imported attribute
			 * "shall be lower or equal to phyTxPower" (IEEE
			 * 802.15.4-2024, Table 12-2), and which level a PPDU
			 * airs at is the port's. */
			rstx_ral_conf_value_t tx_power;

			if (port->ops->conf_apply == NULL ||
			    conf_read_from_port(port, RSTX_RAL_ATTR_PHY_TX_POWER,
						&tx_power) != RSTX_RAL_SUCCESS ||
			    conf_read_from_port(port, attribute, &held) !=
				    RSTX_RAL_SUCCESS) {
				status = RSTX_RAL_ERROR_NOT_ALLOWED;
			} else if ((int32_t)value > (int32_t)tx_power) {
				status = RSTX_RAL_ERROR_INVALID_VALUE;
			} else {
				status = port_err_status(port->ops->conf_apply(
					port, attribute, value));
			}
			break;
		}
		case RSTX_RAL_ATTR_PHY_MAX_TX_POWER:
			/* Read-only, and supported where the port's reader
			 * serves it, as its Get is: there the write fails
			 * validation, and elsewhere the attribute is not
			 * supported. The port's setter is never asked. */
			status = (conf_read_from_port(port, attribute, &held) ==
				  RSTX_RAL_SUCCESS)
					 ? RSTX_RAL_ERROR_INVALID_VALUE
					 : RSTX_RAL_ERROR_NOT_ALLOWED;
			break;
		case RSTX_RAL_ATTR_RADIO_TIME_FREQUENCY:
		case RSTX_RAL_ATTR_RADIO_TIME_COUNTER_WIDTH:
		case RSTX_RAL_ATTR_WAKEUP_DURATION:
		case RSTX_RAL_ATTR_RADIO_SCHEDULING_LEAD:
		case RSTX_RAL_ATTR_PHY_DETECTION_INTERVAL:
		case RSTX_RAL_ATTR_RADIO_TX_PLACEMENT_ACCURACY:
		case RSTX_RAL_ATTR_RADIO_RX_MEASUREMENT_TOLERANCE:
		case RSTX_RAL_ATTR_PHY_PRE_PTA_DURATION:
		case RSTX_RAL_ATTR_BUFFER_SPACE_MARGIN:
		case RSTX_RAL_ATTR_BUFFER_CAPACITY_TCPB:
		case RSTX_RAL_ATTR_NONCE_SIZE:
		case RSTX_RAL_ATTR_RSDU_MAX_LENGTH:
			/* Read-only attributes the service serves on every
			 * binding: supported, and no value meets the
			 * constraint of a read-only attribute, so a write
			 * fails validation, answered by the service so every
			 * platform answers alike. */
			status = RSTX_RAL_ERROR_INVALID_VALUE;
			break;
		case RSTX_RAL_ATTR_PHY_CURRENT_CODE:
			/* Read-only on every PHY but the HRP UWB and CSS
			 * PHYs, as the item under the attribute states, and
			 * this tree binds neither: a write of any value, the
			 * zero it holds included, fails validation. */
			status = RSTX_RAL_ERROR_INVALID_VALUE;
			break;
		case RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE:
			/* Writable, as the snapshot lists it without the
			 * read-only mark, and validated against the one value
			 * the import gives it on the bound PHY: that value is
			 * accepted and changes nothing, any other fails
			 * validation. */
			status = (value == port->phy_max_packet_size)
					 ? RSTX_RAL_SUCCESS
					 : RSTX_RAL_ERROR_INVALID_VALUE;
			break;
		case RSTX_RAL_ATTR_MIC_SIZE:
			/* Writable ("+" and no dagger), and the bullet states
			 * its own validation: 4, 8 and 16 are the widths, and
			 * any other value, and every write on a RAL that has no
			 * cipher, ends INVALID_VALUE - not the read-only
			 * refusal, although such a RAL reads 0. */
			if (port->crypto == NULL ||
			    (value != RSTX_RAL_MIC_SIZE_INITIAL && value != RSTX_RAL_MIC_SIZE_MIDDLE &&
			     value != RSTX_RAL_MIC_SIZE_LARGEST)) {
				status = RSTX_RAL_ERROR_INVALID_VALUE;
			} else {
				ral->mic_size = (uint8_t)value;
				status = RSTX_RAL_SUCCESS;
			}
			break;
		default:
			/* The UWB group and unknown ids: not supported,
			 * answered by the service so every platform answers
			 * alike. */
			status = RSTX_RAL_ERROR_NOT_ALLOWED;
			break;
		}
	}

	evt.conf_set_end.command_status = status;
	evt.conf_set_end.attribute = attribute;
	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(status);
}

/**
 * @brief Read an attribute the platform owns.
 *
 * Read an attribute the PLATFORM owns. A port that offers no reader
 * supports none of them, so a Get of one is an unsupported
 * attribute's.
 *
 * @param port The bound port.
 * @param attribute The attribute read.
 * @param value Set to the value read.
 * @return SUCCESS, or ERROR_NOT_ALLOWED where the port does not serve the
 *         attribute.
 */
static enum rstx_ral_status conf_read_from_port(const struct rstx_ral_port *port,
						enum rstx_ral_conf_attr attribute,
						rstx_ral_conf_value_t *value)
{
	if (port->ops->conf_read == NULL) {
		return RSTX_RAL_ERROR_NOT_ALLOWED;
	}
	if (port->ops->conf_read(port, attribute, value) != 0) {
		/*
		 * Every refusal a port gives a READ collapses to one
		 * status, which is the only one the Get end event's
		 * parameter table admits beside SUCCESS. The result
		 * convention is shared with `conf_apply`, so the
		 * INVALID_VALUE code is an answer a conforming port may
		 * give here, and mapping it the way the Set does would
		 * put a status on the event the document forbids for it,
		 * where a Get carries no value to validate. The Set keeps
		 * the distinction: `port_err_status` above is its mapping
		 * and INVALID_VALUE is in its range.
		 */
		return RSTX_RAL_ERROR_NOT_ALLOWED;
	}
	return RSTX_RAL_SUCCESS;
}

/**
 * @brief A declared bound, for the calibration in effect.
 *
 * The port's @p bound holds while the offset @p offset_attr names is
 * @p declared; under another offset the PTA is placed or dated the
 * difference away, so the bound served grows by it. The sum is carried
 * in 64 bits, so every bound and offset a port declares is served
 * whole. An offset the port does not serve is applied as 0, and counted
 * so.
 *
 * @param port        The bound port.
 * @param offset_attr The rmarker offset the bound depends on.
 * @param declared    The offset the bound is declared under.
 * @param bound       The declared bound, in radio ticks.
 * @return The bound under the offset in effect, in radio ticks.
 */
static uint64_t bound_in_effect(
	const struct rstx_ral_port *port, enum rstx_ral_conf_attr offset_attr,
	uint32_t declared, uint32_t bound)
{
	rstx_ral_conf_value_t offset;

	if (conf_read_from_port(port, offset_attr, &offset) !=
	    RSTX_RAL_SUCCESS) {
		offset = 0;
	}
	return (uint64_t)bound + (offset > declared ? offset - declared
						    : declared - offset);
}

int rstx_ral_conf_get(struct rstx_ral *ral, enum rstx_ral_conf_attr attribute)
{
	const struct rstx_ral_port *port = ral->port;
	enum rstx_ral_status status = RSTX_RAL_SUCCESS;
	rstx_ral_conf_value_t value = 0;
	uint64_t served = 0;
	bool wide = false;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_CONF_GET_END,
	};

	if (rstx_ral_has_active(ral)) {
		/* Refused while the RAL state is ACTIVE, as the Get's
		 * description states (ral-config-service.md). */
		status = RSTX_RAL_ERROR_NOT_ALLOWED;
	} else {
		switch (attribute) {
		case RSTX_RAL_ATTR_RADIO_TIME_FREQUENCY:
			value = port->tick_freq_hz;
			break;
		case RSTX_RAL_ATTR_WAKEUP_DURATION:
			/* A duration in tick units, as the attribute is
			 * defined: what the port declares for its wakeup,
			 * inside which the end event is emitted. */
			value = port->wakeup_ticks;
			break;
		case RSTX_RAL_ATTR_PHY_DETECTION_INTERVAL:
			/* The term the receive procedure's own derivation
			 * needs and no attribute carried: a client that
			 * places a window covering a slot has to know when
			 * an empty one concludes, or the formula the
			 * procedure states is one it cannot evaluate.
			 *
			 * A frame is detected at its PTA as the RAL determines
			 * it, which is phyRxRmarkerOffset before the frame
			 * reaches the RAL, so a reception waits the offset out
			 * past the port's interval and the interval served
			 * counts it; a port that serves no offset counts none.
			 * The sum is carried in 64 bits, so every offset the
			 * attribute's range admits is served whole. */
			if (conf_read_from_port(port,
						RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET,
						&value) != RSTX_RAL_SUCCESS) {
				value = 0;
			}
			served = (uint64_t)value + port->rx_detect_ticks;
			wide = true;
			break;
		case RSTX_RAL_ATTR_RADIO_SCHEDULING_LEAD:
			/* The bound the Executor enforces as a rejection and
			 * nothing published: a client that guesses it low
			 * learns so from a refusal that carries no reason,
			 * by which time the instant it was arming is gone.
			 * Served from the descriptor rather than through the
			 * port's reader, because it is the same field the
			 * intake compares against and a second source could
			 * disagree with it. */
			value = port->min_schedule_lead;
			break;
		case RSTX_RAL_ATTR_RADIO_TX_PLACEMENT_ACCURACY:
			/* The bounds the port declares for its own placement
			 * and measurement, served from the descriptor fields
			 * that declare them, each for the calibration in
			 * effect: a PTA placed or dated under an offset other
			 * than the one the bound is declared under is that
			 * difference further off. */
			served = bound_in_effect(port,
						 RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET,
						 port->bound_tx_rmarker_offset,
						 port->tx_placement_accuracy);
			wide = true;
			break;
		case RSTX_RAL_ATTR_RADIO_RX_MEASUREMENT_TOLERANCE:
			served = bound_in_effect(port,
						 RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET,
						 port->bound_rx_rmarker_offset,
						 port->rx_measurement_tolerance);
			wide = true;
			break;
		case RSTX_RAL_ATTR_RADIO_TIME_COUNTER_WIDTH:
			/* The counter's width, from the descriptor the port
			 * declared it in, as the frequency is. */
			value = port->tick_counter_width;
			break;
		case RSTX_RAL_ATTR_PHY_PRE_PTA_DURATION:
			/* What precedes the PTA on air, which no airtime
			 * after it determines. */
			value = port->pta_air_lead;
			break;
		case RSTX_RAL_ATTR_BUFFER_SPACE_MARGIN:
			/* The headroom and tailroom a caller allocates
			 * (ral-buffer-manager-service.md, Buffer_Create),
			 * 16 octets for the MIC among them wherever a
			 * cipher backend is bound: whether a RAL has a
			 * cipher is the image's, so the figure does not
			 * wait on a key. */
			value = rstx_ral_buffer_space_margin(ral);
			break;
		case RSTX_RAL_ATTR_BUFFER_CAPACITY_TCPB:
			value = 0; /* No TCPB support */
			break;
		case RSTX_RAL_ATTR_MIC_SIZE:
			value = rstx_ral_mic_size(ral);
			break;
		case RSTX_RAL_ATTR_NONCE_SIZE:
			/* The nonce the bound cipher takes, and 0 where the
			 * image binds none. */
			value = port->crypto != NULL ? RSTX_RAL_CRYPTO_NONCE_LEN
						     : 0U;
			break;
		case RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE:
			/* The value the standard defining the bound PHY gives
			 * the attribute, which the port declares with its PHY,
			 * answered by the service on every binding. */
			value = port->phy_max_packet_size;
			break;
		case RSTX_RAL_ATTR_RSDU_MAX_LENGTH:
			/* rsduMaxLength of the bound PHY, served from the
			 * descriptor field the schedule intakes and the
			 * partition declaration compare against, so the
			 * attribute cannot report one bound while the RAL
			 * enforces another. */
			value = port->rsdu_max_length;
			break;
		case RSTX_RAL_ATTR_PHY_CURRENT_CODE:
			/* Zero on every PHY this tree binds: Table 12-14
			 * (12.3.12) gives the attribute zero for every PHY
			 * other than the HRP UWB and CSS PHYs, whether or not
			 * IEEE 802.15.4-2024 defines the bound PHY, and
			 * ral-config-service.md imports 12.3.12 by name, so
			 * the specification supplies the value and a read is
			 * not refused.
			 *
			 * An HRP UWB or CSS port has a real code to report
			 * and needs a literal of its own (ral_port.h),
			 * which no platform here binds. */
			value = 0;
			break;
		case RSTX_RAL_ATTR_PHY_MAX_TX_POWER:
		case RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO:
		case RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET:
		case RSTX_RAL_ATTR_PHY_TX_POWER:
		case RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET:
		case RSTX_RAL_ATTR_PHY_BROADCAST_TX_POWER:
			status = conf_read_from_port(port, attribute, &value);
			break;
		default:
			/* The UWB group and unknown ids. */
			status = RSTX_RAL_ERROR_NOT_ALLOWED;
			break;
		}
	}

	evt.conf_get_end.command_status = status;
	evt.conf_get_end.attribute = attribute;
	evt.conf_get_end.value = (status != RSTX_RAL_SUCCESS) ? 0 :
				 wide ? served : value;
	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(status);
}
