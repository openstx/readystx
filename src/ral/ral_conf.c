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
 * attributes the snapshot lists without the read-only mark hold one value
 * on each bound PHY, and the service validates a write of either against
 * it: `phyCurrentCode`, zero on every PHY this tree binds, and
 * `phyMaxPacketSize`, the bound PHY's `PHY_MAX_PSDU_LENGTH`. The standard
 * the port declares is what gates the Bluetooth group, whose attributes
 * only a Bluetooth binding answers, and a read needs no prior write,
 * since the service asks the port the same way before a write as after
 * for port-owned values. Set and Get are rejected while a command is
 * active. The three attributes the snapshot keys on the FCS and the
 * cipher are the service's own: `fcsLength` from the port descriptor, and
 * `nonceSize` and `micSize` from whether the image binds a cipher
 * backend, `micSize` holding the width the instance was last written.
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

int rstx_ral_conf_set(struct rstx_ral *ral, enum rstx_ral_conf_attr attribute,
		      rstx_ral_conf_value_t value)
{
	const struct rstx_ral_port *port = ral->port;
	enum rstx_ral_status status;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_CONF_SET_END,
	};

	if (rstx_ral_has_active(ral)) {
		/* "action ACTIVE or PENDING" read as RAL state
		 * PENDING or RUNNING. */
		status = RSTX_RAL_ERROR_NOT_ALLOWED;
	} else {
		switch (attribute) {
		case RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS:
		case RSTX_RAL_ATTR_PHY_BLE_CRC_INIT:
			/* Writable, and only where the bound PHY belongs to the
			 * group - the same declaration gate the read uses.
			 * ReadySTX's attribute list, which the specification
			 * does not carry yet, marks neither with a dagger, and
			 * the convention that list imports makes an unmarked
			 * attribute writable, so refusing these would depart
			 * from ReadySTX's own list. */
			if (port->phy_standard !=
			    RSTX_RAL_PHY_STANDARD_BLUETOOTH ||
			    port->ops->conf_apply == NULL) {
				status = RSTX_RAL_ERROR_NOT_ALLOWED;
			} else {
				status = port_err_status(port->ops->conf_apply(
					port, attribute, value));
			}
			break;
		case RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO:
		case RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET:
		case RSTX_RAL_ATTR_PHY_TX_POWER:
		case RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET:
			if (port->ops->conf_apply == NULL) {
				status = RSTX_RAL_ERROR_NOT_ALLOWED;
			} else {
				status = port_err_status(port->ops->conf_apply(
					port, attribute, value));
			}
			break;
		case RSTX_RAL_ATTR_PHY_CURRENT_CODE:
			/* Writable, as the snapshot lists it without the
			 * read-only mark, and validated against the one
			 * value the attribute has on every PHY this tree
			 * binds: zero. Zero is accepted and changes
			 * nothing; any other value fails validation. */
			status = (value == 0U) ? RSTX_RAL_SUCCESS
					       : RSTX_RAL_ERROR_INVALID_VALUE;
			break;
		case RSTX_RAL_ATTR_PHY_MAX_PACKET_SIZE:
			/* Writable on the same ground, and validated against
			 * the bound PHY's PHY_MAX_PSDU_LENGTH, the one value
			 * ReadySTX gives it there, not yet specified:
			 * that value is accepted and changes nothing, any
			 * other fails validation. */
			status = (value == port->phy_max_psdu_length)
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
			/* Read-only attributes, the UWB group,
			 * `phyBroadcastTxPower` and unknown ids, answered by
			 * the service so every platform answers alike. */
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
		 * put a status on the event the document forbids for it -
		 * the one the Get's validation sentence asks for, which
		 * ReadySTX does not follow since a Get carries no value
		 * to validate. The Set keeps the distinction:
		 * `port_err_status` above is its mapping and
		 * INVALID_VALUE is in its range.
		 */
		return RSTX_RAL_ERROR_NOT_ALLOWED;
	}
	return RSTX_RAL_SUCCESS;
}

int rstx_ral_conf_get(struct rstx_ral *ral, enum rstx_ral_conf_attr attribute)
{
	const struct rstx_ral_port *port = ral->port;
	enum rstx_ral_status status = RSTX_RAL_SUCCESS;
	rstx_ral_conf_value_t value = 0;
	struct rstx_ral_event evt = {
		.id = RSTX_RAL_EVT_CONF_GET_END,
	};

	if (rstx_ral_has_active(ral)) {
		/* Rejected as written; the spec's Set/Get typo is
		 * resolved by emitting the Get end event. */
		status = RSTX_RAL_ERROR_NOT_ALLOWED;
	} else {
		switch (attribute) {
		case RSTX_RAL_ATTR_RADIO_TIME_FREQUENCY:
			value = port->tick_freq_hz;
			break;
		case RSTX_RAL_ATTR_RADIO_WAKEUP_TIME:
			/* A duration in tick units rather than a difference
			 * of two counter readings, because the counter is
			 * not guaranteed to advance across SLEEP at all. */
			value = port->wakeup_ticks;
			break;
		case RSTX_RAL_ATTR_PHY_DETECTION_INTERVAL:
			/* The term the receive procedure's own derivation
			 * needs and no attribute carried: a client that
			 * places a window covering a slot has to know when
			 * an empty one concludes, or the formula the
			 * procedure states is one it cannot evaluate. */
			value = port->rx_detect_ticks;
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
		case RSTX_RAL_ATTR_RADIO_TIME_COUNTER_WIDTH:
			/* Served beside the frequency, because the two are
			 * only useful together: with both, a client computes
			 * the wraparound period and the half-period every
			 * interval comparison is defined within, which is
			 * the bound the layer above cannot otherwise reach. */
			value = port->tick_counter_width;
			break;
		case RSTX_RAL_ATTR_PHY_OCTET_DURATION:
			/* A frame's airtime, which the layer above sets every
			 * reception's frame_timeout from, served as the rate
			 * and the two spans around the PSDU so a client
			 * computes it for any length: from the descriptor
			 * fields this port times its own operations with. */
			value = port->octet_air_ticks;
			break;
		case RSTX_RAL_ATTR_PHY_TRAILER_DURATION:
			/* What follows the complete on-air PSDU: the octets
			 * the PHY airs that `psdu_length` does not count, at
			 * the PSDU's rate. */
			value = (rstx_ral_conf_value_t)port->air_trailer_octets *
				port->octet_air_ticks;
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
		case RSTX_RAL_ATTR_FCS_LENGTH:
			/* `F`, from the descriptor field every rule of this
			 * RAL that subtracts it reads, so the value a client
			 * computes with and the one the RAL does cannot
			 * part. */
			value = rstx_ral_psdu_fcs_len(ral);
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
			/* PHY_MAX_PSDU_LENGTH of the bound PHY (a gloss not
			 * yet in the specification), served from the descriptor
			 * field the transmit intake compares against so the
			 * two cannot part. */
			value = port->phy_max_psdu_length;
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
		case RSTX_RAL_ATTR_PHY_BLE_ACCESS_ADDRESS:
		case RSTX_RAL_ATTR_PHY_BLE_CRC_INIT:
			/* The Bluetooth group, served before the specification
			 * carries it, and only where the bound PHY belongs to
			 * it: the gate is the port's own
			 * declaration. Gating this group is what the service
			 * reads `phy_standard` for; `phyCurrentCode` above
			 * needs no gate, since it answers the same value
			 * whichever standard is declared. */
			if (port->phy_standard !=
			    RSTX_RAL_PHY_STANDARD_BLUETOOTH) {
				status = RSTX_RAL_ERROR_NOT_ALLOWED;
			} else {
				status = conf_read_from_port(port, attribute,
							     &value);
			}
			break;
		case RSTX_RAL_ATTR_PHY_MAX_TX_POWER:
		case RSTX_RAL_ATTR_PHY_CURRENT_CHANNEL_INFO:
		case RSTX_RAL_ATTR_PHY_RX_RMARKER_OFFSET:
		case RSTX_RAL_ATTR_PHY_TX_POWER:
		case RSTX_RAL_ATTR_PHY_TX_RMARKER_OFFSET:
			status = conf_read_from_port(port, attribute, &value);
			break;
		default:
			/* The UWB group, `phyBroadcastTxPower` and
			 * unknown ids. */
			status = RSTX_RAL_ERROR_NOT_ALLOWED;
			break;
		}
	}

	evt.conf_get_end.command_status = status;
	evt.conf_get_end.attribute = attribute;
	evt.conf_get_end.value = (status == RSTX_RAL_SUCCESS) ? value : 0;
	rstx_ral_emit(ral, &evt);
	return rstx_ral_status_ret(status);
}
