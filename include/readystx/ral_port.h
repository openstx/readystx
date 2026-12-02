/*
 * Copyright (c) 2026 OpenSTX Foundation
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief ReadySTX - RAL platform port interface.
 *
 * The RAL command/event logic in src/ral/ is portable; everything the
 * radio hardware must provide is behind this port interface. A
 * "platform" (platform/nrf52, platform/sim) implements the port and
 * reports operation outcomes back through the rstx_ral_port_on_*()
 * functions.
 *
 * The whole port contract is implementation-level, not an OpenSTX
 * primitive surface: the specification describes RAL behavior, not
 * how a RAL binds to hardware. The contract carries the
 * hardware-dependent slice of the spec's normative requirements
 * (window and timeout semantics of ral-execution-service.md, the tick counter
 * of ral-overview.md "Radio Time").
 *
 * Context contract: the RAL emits upper-layer events synchronously from
 * whatever context calls it. The platform is responsible for calling
 * rstx_ral_port_on_*() from a context where the upper layer may run
 * (e.g. deferred from ISR to a work item on Zephyr; plain function calls
 * in the simulator).
 */

#ifndef READYSTX_RAL_PORT_H_
#define READYSTX_RAL_PORT_H_

#include <readystx/ral.h>

#ifdef __cplusplus
extern "C" {
#endif

struct rstx_ral_port;

/**
 * @brief What a port's conf_apply returns for a value its attribute does
 *        not take, which the service reports as ERROR_INVALID_VALUE.
 *
 * Implementation-level, not an OpenSTX primitive: a result of the
 * hardware binding beneath the RAL primitives.
 */
#define RSTX_RAL_PORT_CONF_INVALID_VALUE (-2)

/**
 * @brief What a port's seal, unseal or decipher returns where its engine
 *        could not run: nonzero, and for unseal neither the 0 of a tag
 *        that verified nor the -1 of one that did not.
 *
 * Implementation-level, not an OpenSTX primitive: a result of the
 * hardware binding beneath the RAL primitives.
 */
#define RSTX_RAL_PORT_CIPHER_FAILED (-2)

/**
 * @brief Octets of one block of the cipher a backend runs, which the
 *        keystream and integrity-code state a port carries are.
 *
 * Implementation-level, not an OpenSTX primitive: the width of state
 * the hardware binding keeps beneath the RAL primitives.
 */
#define RSTX_RAL_PORT_CIPHER_BLOCK_LEN 16

/**
 * @brief RSDU positions per octet of a trigger map, one bit each.
 *
 * Implementation-level, not an OpenSTX primitive: the layout of the
 * record the RAL keeps of a reception's trigger indexes for its port.
 */
#define RSTX_RAL_TRIGGER_MAP_BITS 8U

/**
 * @brief Operations a radio platform implements for the RAL.
 *
 * Implementation-level, not an OpenSTX primitive: this is the
 * hardware binding beneath the RAL primitives (see the file comment).
 */
struct rstx_ral_port_ops {
	/** Bind the port to a RAL instance and bring hardware to SLEEP. */
	int (*init)(const struct rstx_ral_port *port, struct rstx_ral *ral);

	/** Current radio tick counter value (the counter behind
	 *  ral-overview.md "Radio Time"); the Time Service masks what it
	 *  reports to the counter width. */
	rstx_ral_instant_t (*time_now)(const struct rstx_ral_port *port);

	/** Whether the port has lost count of the tick counter's
	 *  increments outside SLEEP, which ends
	 *  `RAL_Time_Instant_Now_Command` `ERROR_NOT_ALLOWED` and rejects
	 *  every schedule command. A port that extends its counter in
	 *  software implements it; NULL: never lost. */
	bool (*time_lost)(const struct rstx_ral_port *port);

	/**
	 * Arm a TX whose PTA must appear on air at tx_at (absolute radio
	 * time). Only called with a validated future tx_at, ahead of the
	 * RAL's ACCEPTED. Returns 0 once armed, and nonzero only where tx_at
	 * has become too close for the radio to start transmitting at it,
	 * which the RAL rejects at intake as the second rejection
	 * condition; a port refuses an arm for no other reason. The port calls
	 * rstx_ral_port_on_op_started() at ramp-up and
	 * rstx_ral_port_on_tx_done() at completion -
	 * rstx_ral_port_on_tx_late() for a transmission it stopped at an
	 * octet's deadline, rstx_ral_port_on_tx_unstarted() for one it
	 * found it could not start at tx_at - and never from inside this
	 * call or rx_arm: an arm only arms, so the RAL's ACCEPTED precedes
	 * every report of the operation it accepts, and a layer above that
	 * commits its next action from an end event relies on no outcome
	 * arriving before the arm has returned.
	 *
	 * `packet` is the RAL's own record of the client's PacketBuffer,
	 * taken when the transmission was accepted, its references pointing
	 * into the client's `buffer_data`, and it stays valid and unchanged
	 * until the operation's terminal outcome: a declaration accepted
	 * for the client's instance meanwhile, or a `rsdu_length` written
	 * into it, does not reach it. So `packet->rsdu_length` is the final
	 * RSDU length here and at every later instant a port reads it: the
	 * client set it before issuing the command. It counts neither the
	 * MIC nor the frame check sequence, neither of which is part of the
	 * RSDU (ral-overview.md "RSDU"): the port generates the FCS and
	 * airs it behind the RSDU and any MIC. A transmission the RAL
	 * secures - one whose partition is protected
	 * (rstx_ral_port_secured) - airs the MIC after the third region and
	 * ahead of the FCS, so the port programs the PHY length as
	 * rstx_ral_port_tx_air_len() gives it - the same predicate that
	 * decides whether the port airs the sealed frame from its own
	 * storage. The RAL has rejected a transmission whose RSDU and MIC
	 * together exceed `rsduMaxLength` (`rsdu_max_length`), so that
	 * length is within the PHY's maximum on every PHY. A port may derive the PHY header at the arm
	 * and never read the field again, which is the only instant a port
	 * with PPI-timed ramp-up can rely on: on nRF52 the length octet is
	 * in RAM before TASKS_TXEN, and the first software instant
	 * afterwards is the compare's interrupt at the start of the
	 * ramp-up, which races the radio's own start.
	 */
	int (*tx_arm)(const struct rstx_ral_port *port,
		      const struct rstx_ral_packet_buffer *packet,
		      rstx_ral_instant_t tx_at);

	/**
	 * The armed transmission's commit position moved to `commit_pos`,
	 * the `c` of `RAL_Tx_Data_Commit_Command`: an offset into the RSDU,
	 * every RSDU octet before it committed and none at or after it. Called from that command after a commit succeeds, while
	 * the transmission is ACTIVE; a commit with `t = c`
	 * reports the position it found.
	 *
	 * The port evaluates each RSDU octet's commit deadline
	 * itself, at the latest instant its radio can still place that
	 * octet on air, and ends a transmission holding an uncommitted
	 * octet at its deadline through rstx_ral_port_on_tx_late(), which
	 * the RAL concludes `ERROR_TX_DATA_LATE`;
	 * rstx_ral_port_tx_first_uncommitted() names the octet. The frame
	 * check sequence is no RSDU octet and needs no commit: the port
	 * generates it. A protected
	 * transmission airs the sealed frame from the port's own storage,
	 * where the cipher puts each octet as the commits make it available
	 * (`seal_clear`, `seal`), so the port judges each of its octets the
	 * same way, at its own deadline, against what it holds final there:
	 * an octet not committed, or committed and not yet produced by the
	 * cipher, is not final, and the transmission is stopped at its
	 * deadline and reported through rstx_ral_port_on_tx_late(). NULL
	 * for a port that reads the position where it evaluates rather than
	 * being told when it moves.
	 */
	void (*tx_commit)(const struct rstx_ral_port *port,
			  uint16_t commit_pos);

	/**
	 * Arm an RX listening from rx_min_at (minus PHY lead) with the
	 * spec's window semantics (ral-execution-service.md
	 * `RAL_Rx_Schedule_Command`). The port reports completion through
	 * rstx_ral_port_on_rx_done() with the PTA timestamp on success,
	 * and rstx_ral_port_on_rx_data() for trigger indexes it supports.
	 * A reception the port finds it cannot start listening for ahead
	 * of rx_min_at, once armed, is reported through
	 * rstx_ral_port_on_rx_done() with ERROR_DETECTION_TIMEOUT: the
	 * radio never listened, and it does not listen late (the nRF52
	 * port's deferral). Returns 0 once armed, and nonzero only where
	 * rx_min_at has become too close for the radio to start listening
	 * at it, rejected at intake as tx_arm's refusal is.
	 *
	 * A protected frame carries its MIC after the RSDU, and the length
	 * the port reports counts it; the RAL takes it off. The length
	 * reported is the one the frame's PHY header announced, whether or
	 * not the port stored that many octets, and it counts the frame
	 * check sequence octets the PHY's length field counts
	 * (`psdu_fcs_octets`): the RAL refuses a frame too short to hold
	 * the FCS and, on a protected partition, the MIC, or whose RSDU is
	 * longer than the declaration, which a port storing no more than
	 * rstx_ral_port_rx_bound() cannot tell from what it stored. The port
	 * checks the received FCS and delivers the RSDU and a protected
	 * frame's MIC behind it; it places no FCS octet in `buffer_data`.
	 *
	 * Stop receive-buffer writes before reporting an early terminal
	 * outcome, and preserve public trigger/cancellation ordering.
	 */
	int (*rx_arm)(const struct rstx_ral_port *port,
		      struct rstx_ral_packet_buffer *packet,
		      const struct rstx_ral_rx_params *params);

	/**
	 * Abort any armed or running radio operation. Idempotent.
	 *
	 * The abort also ends that operation's reporting: once op_abort()
	 * has RETURNED, the port must never report ANYTHING about the
	 * aborted operation - not its ramp-up, not an RSDU trigger, not its
	 * outcome. Any of those the hardware latched before the abort
	 * landed may be reported from INSIDE this call, where the RAL's
	 * cancel barrier drops them; delivered afterwards they belong to
	 * whichever lifecycle is open by then, because
	 * rstx_ral_port_on_*() carry no operation identity and the RAL
	 * cannot tell a stale report from a current one. This line is
	 * therefore the only place the rule can live.
	 */
	void (*op_abort)(const struct rstx_ral_port *port);

	/**
	 * Enter radio power-saving. Called from IDLE only, as the RAL
	 * enters SLEEP. Power saving is a permission and not an
	 * obligation ("The RAL may cause the radio hardware to enter a
	 * power-saving mode", ral-overview.md), so the RAL enters SLEEP
	 * and reports SUCCESS whatever this returns; a port that cannot
	 * power the radio down leaves it powered and returns nonzero.
	 */
	int (*sleep)(const struct rstx_ral_port *port);
	/**
	 * Leave radio power-saving. Called from SLEEP only, as the RAL
	 * leaves it; a nonzero return is a radio the port could not make
	 * operational, which the RAL answers ERROR_WAKEUP_FAILED, staying
	 * in SLEEP. On a return of 0 the
	 * tick counter `time_now` reads is running at `radioTimeFrequency`,
	 * since the RAL reports the wakeup's end event as soon as this
	 * returns.
	 */
	int (*wakeup)(const struct rstx_ral_port *port);

	/**
	 * Apply a PHY configuration attribute. Return 0 on success, -1 if
	 * the attribute is unsupported by this platform, -2 if the value
	 * is invalid. Only called while no operation is active. NULL for a
	 * port that supports none of the PHY attributes it owns: a Set of
	 * one then ends NOT_ALLOWED, as an unsupported attribute's does.
	 */
	int (*conf_apply)(const struct rstx_ral_port *port,
			  enum rstx_ral_conf_attr attribute,
			  rstx_ral_conf_value_t value);
	/**
	 * Read a PHY configuration attribute. Same return convention as
	 * conf_apply, with one narrowing: a read carries no value to
	 * validate, so -2 says nothing a reader can mean and the service
	 * reports every nonzero answer as NOT_ALLOWED, which is the only
	 * refusal a Get end event's status range carries. Only called
	 * while no operation is active, rstx_ral_tx_schedule_lead()
	 * included. A Get end event carries a value only for SUCCESS,
	 * and the service carries none for any other answer. NULL for a
	 * port that supports none of the PHY attributes it owns: a Get
	 * of one then ends NOT_ALLOWED, as an unsupported attribute's
	 * does.
	 */
	int (*conf_read)(const struct rstx_ral_port *port,
			 enum rstx_ral_conf_attr attribute,
			 rstx_ral_conf_value_t *value);
};

/**
 * @brief One block of a reception's keystream, carried from one
 *        decipher to the next.
 *
 * Implementation-level, not an OpenSTX primitive: the RAL deciphers a
 * reception's encrypted region at the data events that report it, a few
 * octets at a time, and each event's run usually starts inside the
 * keystream block the previous one ended in. The block the backend last
 * computed is kept here with its counter, so a run starting inside it
 * takes it from here rather than computing it again, and any number of
 * data events through one block cost that block once. It is keystream,
 * and so secret material: the RAL holds one per instance, for the active
 * reception only, and sets it to zero at the reception's close and
 * wherever it erases what the reception deciphered.
 */
struct rstx_ral_keystream {
	/** The keystream block. */
	uint8_t block[RSTX_RAL_PORT_CIPHER_BLOCK_LEN];
	/** The counter the block was computed for; 0 holds none, the
	 *  body's keystream counting from 1. */
	uint16_t counter;
};

/**
 * @brief How far a protected transmission's cipher has got.
 *
 * Implementation-level, not an OpenSTX primitive: the cipher of a
 * protected transmission runs at every command that commits part of its
 * inputs, over what that command made available, and each run takes up
 * where the last one stopped. What carries from one run to the next is
 * here: the integrity code's chain over the blocks absorbed so far, how
 * many body octets are enciphered, whether the tag is taken, and the
 * keystream block the last run computed, so a body committed a few
 * octets at a time costs each block once. The keystream block is secret
 * material, and the chain is a function of the frame under the key: the
 * RAL holds one of these per instance, for the active transmission only,
 * and sets it to zero at the transmission's close, so it is zero outside
 * one and every transmission starts from nothing. A backend reads and
 * writes it only inside `seal`.
 */
struct rstx_ral_seal_progress {
	/** The CBC-MAC chain over what has been absorbed. */
	uint8_t mac[RSTX_RAL_PORT_CIPHER_BLOCK_LEN];
	/** Octets of the formatted authenticated input after its first
	 *  block absorbed into `mac`. */
	uint32_t mac_fed;
	/** Whether the first block is absorbed: from the first run that
	 *  holds the nonce on. */
	bool mac_started;
	/** Octets of the body whose ciphertext is final where the port
	 *  transmits from, from the body's first. */
	uint16_t enciphered;
	/** Whether the tag is final there, behind the body. */
	bool tagged;
	/** The keystream block the last run computed, with its counter. */
	struct rstx_ral_keystream keystream;
};

/**
 * @brief The cipher a platform offers the RAL, and what it costs on
 *        air.
 *
 * Implementation-level, not an OpenSTX primitive: the specification
 * requires a RAL that has a cipher to protect frames with AES-CCM
 * (ral-security-service.md, "The Cipher") and says nothing about how
 * a RAL obtains it. A port either offers one of these or leaves
 * `rstx_ral_port.crypto` NULL, and the second case is a RAL that has
 * no cipher: it realises no protected partition, computes no MIC,
 * reports `nonceSize` and `micSize` 0 and ends every command of the
 * RAL Security Service ERROR_UNSUPPORTED.
 *
 * An AES engine is a peripheral on the parts this tree binds, which is
 * why the cipher crosses the same boundary the radio does. What crosses
 * it, though, is the whole cipher and not the engine: every port here
 * binds `lib/crypto/`, whose CCM construction is portable and whose
 * AES-128 block is chosen at build time (`lib/crypto/rstx_aes.h`), so a
 * part with an engine changes what a cipher costs and not what it
 * computes.
 *
 * Every entry is mandatory in a bound backend, and no operation may
 * block or allocate: they run from the contexts a radio outcome is
 * replayed in. A backend that cannot compute over some width answers
 * for it in software or is not the backend the port binds, which is
 * what keeps a frame on air identical to every peer's.
 *
 * No operation of a bound backend issues a RAL command, the key and
 * random-source entries included. The RAL calls the backend from
 * inside its own commands and port reports - `seal` and `seal_clear`
 * while a transmission is ACTIVE, `decipher` before a data
 * event is emitted, and `unseal` once a reception's lifecycle is
 * released, with the RAL already IDLE and the reception's nonce still
 * in use - and is not re-entered from there: what a run covers is what
 * was committed when it started, and the instant between a reception's
 * release and its end event is no command's. A cancel from inside
 * `decipher` would close a reception between its decipher and the
 * event that decipher made plain. This is a precondition of this
 * contract and not a rule of the specification, which has no backend
 * to constrain.
 *
 * Nor does a port start an engine ahead of the octets it reads.
 * `decipher` reads only octets a data event reports and `unseal` only
 * a frame that has ended, so a backend computing inside those calls
 * meets this as it stands. A port binding an engine that reads octets
 * the radio is still writing starts it after the nonce commit and no
 * earlier than T >= t_body + max over k of [A*(k + 1) - F - R*k], for
 * body octet k arriving at t_body + A*(k + 1) and read at T + F + R*k,
 * k running over the cipher region with the tag last, so only its last
 * octet binds; F and R are declared at or below the engine's measured
 * offset and rate, so the start errs late. An engine that reads an
 * octet before the radio writes it fails the tag on a sound frame. The
 * nRF52 CCM peripheral is such an engine, reading one octet at a time
 * in arrival order with the tag last; no port of this tree binds it.
 */
struct rstx_ral_crypto_backend {
	/**
	 * Install RSTX_RAL_CRYPTO_KEY_LEN octets of network key into a
	 * backend clear_key has just set to zero, keeping a copy: the
	 * caller's storage is not referenced afterwards. Nonzero is a
	 * key the backend cannot install, which the RAL reports as
	 * ERROR_KEY_INSTALL_FAILED after clearing it again, whatever
	 * the backend took of it before refusing.
	 */
	int (*set_key)(const struct rstx_ral_port *port,
		       const uint8_t *key);

	/**
	 * Prove the cipher under the key set_key just installed, before
	 * the RAL reports the key installed: the construction's
	 * known-answer test against a published vector, and a frame sealed
	 * and opened under the installed key. Nonzero is a cipher that
	 * cannot be trusted with the key, which the RAL treats as a key
	 * that cannot be installed. `rstx_sw_ccm_selftest` in
	 * `crypto/rstx_sw_ccm.h` is that test.
	 */
	int (*self_test)(const struct rstx_ral_port *port);

	/**
	 * Set to zero every copy of the network key this backend holds -
	 * the key, its expanded schedule and any copy an engine keeps of
	 * its own - which is what the RAL calls whenever it removes,
	 * replaces or withdraws a key, before it reports the change,
	 * after an install that failed, before it reports the failure,
	 * and at instance bring-up. Cannot fail.
	 */
	void (*clear_key)(const struct rstx_ral_port *port);

	/**
	 * Draw `len` octets from the platform's cryptographic random
	 * source, at most RSTX_RAL_CRYPTO_IV_LEN, which is the one width
	 * the RAL draws through this op. A source that works is drawn
	 * from within the call, which waits for the octets its generator
	 * is still producing and returns once they are in, waiting at most
	 * a draw bound the port states: a generator short of its octets
	 * once the bound has elapsed is a source that fails
	 * (rstx_ral_port_draw_verdict). Nonzero is a source that is
	 * missing or fails, and only that. Nonzero
	 * reports ERROR_CSPRNG_UNAVAILABLE and must leave `out` untouched:
	 * a partially filled seed that looks drawn is the fixed value the
	 * RAL may not return instead. A port that has to stage the draw in
	 * order to keep that half may bound itself by the same width.
	 */
	int (*random)(const struct rstx_ral_port *port, uint8_t *out,
		      uint8_t len);

	/**
	 * Run the armed protected transmission's cipher over what is
	 * committed now, taking up where `progress` says the last run
	 * stopped, and leave what it produces where this port transmits
	 * from. Nonzero is a runtime failure of the engine.
	 *
	 * What the tag COVERS is the `aad` octets, which are `AE+-`, and
	 * the body, which is `AE++`, and nothing else: a backend whose
	 * authenticated input differed by one octet would compute the
	 * right ciphertext and a tag no other backend verifies.
	 * `rstx_sw_ccm_seal` in `crypto/rstx_sw_ccm.h` is that
	 * construction, and a backend computing its own tag agrees with
	 * it or it is a second frame format.
	 *
	 * `committed` is the commit position: the frame's first `committed`
	 * octets - its clear region's, then its body's - are committed, and
	 * no octet at or past it is. Of what it covers, the run enciphers
	 * every body octet `progress` does not count enciphered yet,
	 * counter mode, from the caller's octets straight into where the
	 * port transmits from, each final for the radio as soon as it is
	 * written; it then absorbs into the integrity code every block of
	 * the authenticated input - the `aad` octets, then the body - whose
	 * octets are all committed, the first block, which needs only the
	 * nonce and the lengths, on the first run; and where the whole
	 * frame content is committed it takes the tag and makes it final
	 * behind the body. It reads no octet at or past `committed`: those
	 * are the caller's to write until they are committed, and a cipher
	 * that read one early would put on air the value it found rather
	 * than the one committed. The RAL calls it once the nonce is
	 * committed, at every command that moves the commit position after
	 * that and at the nonce commit itself, so a frame committed in
	 * parts is enciphered in parts and the tag is left only the blocks
	 * committed last; the runs together compute what one seal over the
	 * whole frame computes. `rstx_sw_ccm_encipher` and the
	 * `rstx_sw_ccm_mac_` entries in `crypto/rstx_sw_ccm.h` are those
	 * pieces.
	 *
	 * The seal WRITES NO OCTET of the caller's buffer. `body` and
	 * `aad` are inputs: a backend reads them and puts its output
	 * somewhere of its own, because where a port transmits from is
	 * the port's - RAM on the parts this tree binds, an external
	 * transceiver's buffer or a FIFO register elsewhere - and a
	 * destination in this contract would promote a port decision
	 * into spec code. That is what makes the caller's octets
	 * plaintext for their whole observable lifetime and what the
	 * RAL restores nothing to achieve.
	 *
	 * Nor does it ever put a PLAINTEXT octet of the body where the port
	 * transmits from: it writes the body's ciphertext there, counter
	 * mode first from the caller's octets, and takes the integrity code
	 * over the caller's plaintext, so at every instant that storage
	 * holds the clear region, ciphertext, the tag and whatever it held
	 * before - and what it held before is nothing of an earlier
	 * operation's, since a port invalidates it at every operation's
	 * end. That is what a frame the radio reads while the cipher is
	 * still running depends on: the RAL arms a transmission before its
	 * intake runs the cipher, and a commit may run it while the frame
	 * is on air, so a port puts on air only octets it holds final
	 * there, stopping the transmission where the radio would reach one
	 * it does not. A construction writes nothing outside the body's
	 * place in the frame and the tag's.
	 *
	 * `body_off` is where the body sits in the frame - the clear
	 * region's width - and it is what a port needs to lay the
	 * enciphered octets out. It is a placement fact about the FRAME
	 * rather than an address of the port's storage, which stays the
	 * port's own.
	 *
	 * `mic_len` is the RAL's `micSize` - 4, 8 or 16 - and the tag is
	 * that many octets of AES-CCM's, formatted for that width rather
	 * than truncated from another one. The width is the RAL's to
	 * choose per operation and not the backend's to fix, so a backend
	 * supports all three; one whose engine cannot is not the backend
	 * the port binds.
	 *
	 * The clear region is the half of the frame the cipher does not
	 * produce, and `seal_clear` below has put the committed part of it
	 * in place before this runs, so the frame is complete once a run
	 * covering the whole frame content returns 0.
	 *
	 * `body_len` may be 0: a partition protecting its authenticated
	 * region alone has an encrypted region of no octets and is one this
	 * RAL supports and seals, so a tag over an empty body is a width a
	 * backend is asked for rather than an input it may assume away.
	 * `body` is a valid address either way: what a zero length means is
	 * that a backend reads none of the body, not that there is no body
	 * to point at. An engine that cannot compute over that width
	 * returns nonzero, and the transmission then ends
	 * ERROR_ENCRYPTION_FAILED: the frame is refused rather than sent
	 * with a tag nothing produced, and a run a commit issues that fails
	 * aborts the transmission at once, the radio started or not. A
	 * backend
	 * whose key has passed the self-test has no failure of its cipher
	 * left to report but its engine's own - the nRF52 ECB engine's spin
	 * bound - and its one refusal of its own, a frame its storage
	 * cannot hold, is one no frame the intake measured reaches.
	 */
	int (*seal)(const struct rstx_ral_port *port, const uint8_t *nonce,
		    const uint8_t *aad, uint16_t aad_len,
		    const uint8_t *body, uint16_t body_len,
		    uint16_t body_off, uint8_t mic_len, uint16_t committed,
		    struct rstx_ral_seal_progress *progress);

	/**
	 * Copy octets `from` up to `to` (exclusive) of the frame's clear
	 * region, whose first octet `clear` is, to where this port
	 * transmits from at the same offsets, and make them final there.
	 * The RAL calls it with the clear octets each command commits, in
	 * order and whether or not the nonce is committed yet: a clear
	 * octet goes on air as written and needs no cipher to be placed
	 * there, so it is due at its own deadline like an unprotected
	 * transmission's octet. The radio reads a frame front to back, so
	 * these are the octets it reads first, and none of the body's is
	 * final before every one of them is.
	 *
	 * The clear region is the half of the frame the cipher does not
	 * produce, so it is copied by an entry of its own rather than by
	 * every construction. A copy cannot fail, so this returns
	 * nothing.
	 */
	void (*seal_clear)(const struct rstx_ral_port *port,
			   const uint8_t *clear, uint16_t from, uint16_t to);

	/**
	 * Decrypt `body` in place under `nonce` and verify `mic`, which is
	 * `mic_len` octets - the RAL's `micSize`, as at the seal - over the
	 * `aad` octets and the body: the same authenticated input `seal`
	 * above states, since a verdict taken over any other input is a
	 * verdict on a different frame format.
	 *
	 * The first `body_plain` octets of the body are plaintext already:
	 * `decipher` below recovered them at the reception's data events,
	 * so this runs the counter stage over the rest alone and then takes
	 * the integrity code over the whole plaintext. Returns 0 when the
	 * tag verified, -1 when it did not, and any other nonzero value for
	 * a failure of the engine itself - which the RAL reports as
	 * ERROR_DECRYPTION_FAILED rather than as ERROR_NOT_AUTHENTICATED.
	 * `body_len` may be 0 here for the same reason it may at the seal,
	 * and the engine that cannot verify over that width reports the
	 * engine failure rather than a verdict.
	 *
	 * The body is left decrypted by either VERDICT; what a failed one
	 * leaves is the RAL's to remove, and it erases the body before it
	 * reports the reception. An engine failure is the case that says
	 * nothing about the body: it may be untouched, partly recovered
	 * where the engine stopped inside the counter stage, or wholly
	 * recovered where it refused after that stage, and the erasure
	 * covers all three.
	 *
	 * This pointer has ONE caller: a reception's conclusion. Nothing
	 * at a transmission's close runs a cipher, because a seal
	 * transforms no octet of the caller's buffer and so leaves
	 * nothing to undo.
	 */
	int (*unseal)(const struct rstx_ral_port *port, const uint8_t *nonce,
		      const uint8_t *aad, uint16_t aad_len,
		      uint8_t *body, uint16_t body_len, uint16_t body_plain,
		      const uint8_t *mic, uint8_t mic_len);

	/**
	 * Decipher octets `from` up to `to` (exclusive) of a reception's
	 * body in place under `nonce`, with the cipher's counter stage
	 * alone: the keystream the conclusion would apply to those
	 * octets, and no integrity check, which needs the whole frame and
	 * is `unseal`'s. Called from a
	 * `RAL_Rx_Data_Available_CommandEvent` whose range reaches the
	 * encrypted region, before that event is emitted, over the body
	 * octets the event reports and none past them, so every octet it
	 * reads has been delivered on a radio that writes the frame as it
	 * arrives. Nonzero is a failure of the engine, which the RAL
	 * reports as ERROR_DECRYPTION_FAILED; what it left of those
	 * octets the RAL erases.
	 *
	 * `carry` is the reception's keystream block carried from one call
	 * to the next (struct rstx_ral_keystream): a backend whose cipher
	 * has a counter stage takes a block it holds from there and leaves
	 * the last block it computed in it, so data events a few octets
	 * apart cost one block between them rather than one each. The RAL
	 * owns it and sets it to zero; a backend only reads and writes it
	 * inside this call.
	 *
	 * Mandatory with the rest: a backend without it could not make an
	 * early range of the encrypted region plain at its event, which
	 * the Executor requires of every RAL.
	 */
	int (*decipher)(const struct rstx_ral_port *port, const uint8_t *nonce,
			uint8_t *body, uint16_t from, uint16_t to,
			struct rstx_ral_keystream *carry);
};

/**
 * @brief The radio standard that defines a port's PHY.
 *
 * Implementation-level, not an OpenSTX primitive: the specification has
 * no PHY selector in its normative text, and this binding fixes the PHY
 * at the port rather than at a runtime attribute. What the declaration
 * is FOR is narrow: this RAL serves the Bluetooth pair
 * `phyBleAccessAddress` and `phyBleCrcInit` only where the bound PHY is
 * a Bluetooth LE one, and does not support them anywhere else, which
 * the service can only decide from the port's own declaration. That
 * gate is what the service reads the declaration for; a port leaving it
 * unset is bound, and serves no such group. It gates no generic
 * attribute. `ral-config-service.md` defines those by importing the
 * IEEE 802.15.4-2024 PHY PIB attributes of the same name, and one of
 * those definitions - `phyCurrentCode`'s - fixes the value at zero for
 * every PHY but the HRP UWB and CSS PHYs, which no port here binds, so
 * the service answers it without consulting the declaration.
 *
 * It says which standard's definitions reach the PHY, not what the PHY
 * is: framing, channel plan and every timing constant stay where they
 * already are, in this descriptor and in the platform's own PHY
 * descriptor. The named standards are the ones this tree binds, which
 * is a subset of the working group's own model, whose `PhyMode`
 * enumeration reads `IEEE_802_15_4, BLE, UWB`; the binding that model
 * draws, one PHY per instance fixed when the instance is initialized,
 * is proposed upstream as normative text. The model's third literal is
 * missing here for a reason worth stating: the two IEEE PHYs that HAVE
 * a preamble code, HRP UWB and CSS, would each need a literal of their
 * own, since the value the service serves is the one IEEE fixes for
 * every PHY that does not.
 */
enum rstx_ral_phy_standard {
	/** Nothing declared: a port leaving the field unset. The service
	 *  serves no attribute group it gates on a standard for it, the
	 *  Bluetooth pair being the one. */
	RSTX_RAL_PHY_STANDARD_UNSPECIFIED = 0,
	/** No radio standard defines this PHY: an invented or idealized
	 *  radio, such as the simulator's (platform/sim). */
	RSTX_RAL_PHY_STANDARD_NONE,
	/** IEEE 802.15.4-2024 defines this PHY - the O-QPSK 250 kb/s PHY
	 *  of the nRF52840 port, for instance - so the definitions
	 *  `ral-config-service.md` imports apply to it. NOT for the HRP
	 *  UWB and CSS PHYs, which that standard also defines: their
	 *  `phyCurrentCode` carries a real preamble code where every
	 *  other IEEE PHY's is fixed at zero, so a port binding one of
	 *  them needs a literal of its own and a service branch that
	 *  reads the code from the port. */
	RSTX_RAL_PHY_STANDARD_IEEE_802_15_4,
	/** The Bluetooth Core Specification defines this PHY (the LE 1M
	 *  PHY of the nRF52 port). IEEE's PIB definitions do not describe
	 *  it. */
	RSTX_RAL_PHY_STANDARD_BLUETOOTH,
};

/**
 * @brief The value `phyBleAccessAddress` reads until written.
 *
 * Implementation-level, not an OpenSTX primitive: the value a port
 * declaring `RSTX_RAL_PHY_STANDARD_BLUETOOTH` holds the attribute at
 * from its initialisation until the first write. The specification
 * states no initial value yet; ReadySTX fixes one so that two RALs no
 * layer above writes the pair on still exchange frames. Every port that
 * serves the pair starts it here.
 */
#define RSTX_RAL_BLE_ACCESS_ADDRESS_INITIAL 0x13DD3B6BU

/**
 * @brief The value `phyBleCrcInit` reads until written.
 *
 * Implementation-level, not an OpenSTX primitive: the CRC
 * initialization value a port declaring
 * `RSTX_RAL_PHY_STANDARD_BLUETOOTH` holds until the first write; the
 * specification states no initial value yet, and ReadySTX fixes this one.
 */
#define RSTX_RAL_BLE_CRC_INIT_INITIAL 0x555555U

/**
 * @brief Platform port descriptor: operations plus the platform
 *        constants the RAL serves to upper layers.
 *
 * Implementation-level, not an OpenSTX primitive; the constants bind
 * the spec parameters named on each field.
 */
struct rstx_ral_port {
	/** Operation table; all entries mandatory. */
	const struct rstx_ral_port_ops *ops;

	/** `radioTimeCounterWidth` (ral-config-service.md, ral-overview.md
	 *  "Radio Time"): bits in the radio tick counter, and 1 to 64 of them - 64 being the
	 *  width of the `RalInstant` this binding carries
	 *  (rstx_ral_instant_t), so a wider counter's instants would not
	 *  fit the type. rstx_ral_init() REFUSES a port declaring 0 or
	 *  more than 64, and every layer above takes the width as given.
	 *  Both shipped ports declare 64 - the nRF52 port extends its
	 *  32-bit TIMER in software - and the simulator narrows for
	 *  wraparound tests. */
	uint8_t tick_counter_width;
	/** The longest this port's wakeup op takes, in radio ticks, from
	 *  its call to its return, which bounds the interval from the
	 *  issue of `RAL_State_Wakeup_Command` to the emission of its end
	 *  event, emitted once the op has returned. Served as
	 *  `wakeupDuration`. A duration in tick units and NOT a
	 *  difference of two counter readings: the counter is not
	 *  guaranteed to advance across `SLEEP`. */
	uint32_t wakeup_ticks;
	/** `radioTimeFrequency` (ral-config-service.md, ral-overview.md
	 *  "Radio Time"): the frequency, in hertz, at which the radio
	 *  tick counter increments, served as the configuration
	 *  attribute of that name. */
	uint32_t tick_freq_hz;
	/** The port's part of `bufferSpaceMargin` (ral-config-service.md):
	 *  everything besides the RSDU this port's radio places in
	 *  buffer_data to build the PPDU - headroom and tailroom, such as a
	 *  stored PHY header or an octet the radio writes behind a received
	 *  frame. The FCS is not among them: the port places none in
	 *  buffer_data. The RAL serves this plus 16 octets for the MIC, the
	 *  largest `micSize`, wherever a cipher backend is bound, since the
	 *  MIC takes tailroom too, so a buffer of
	 *  `rsdu_length + bufferSpaceMargin` can carry an RSDU of that
	 *  length and its MIC at any width. A port that binds a cipher
	 *  backend declares no more here than leaves those 16 octets room
	 *  in this field's width, and rstx_ral_init() refuses one that
	 *  does, as it refuses a `rsdu_offset` past this margin. */
	uint16_t buffer_space_margin;
	/** Fixed RSDU offset the port requires inside buffer_data: where
	 *  `Buffer_Create` sets every PacketBuffer's `rsdu` reference
	 *  (ral-overview.md "PacketBuffer"). */
	uint16_t rsdu_offset;
	/** `rsduMaxLength` (ral-config-service.md, ral-overview.md "RSDU
	 *  Length") for the configured PHY: the maximum RSDU length of an
	 *  unprotected partition, and with the MIC of a protected one, the
	 *  bound `rsduMaxLength - micSize` leaves. It bounds `rsdu_length`
	 *  plus the `micSize` of a protected frame's MIC on every PHY: the
	 *  schedule commands reject a transmission past it or a reception
	 *  declared past it, and the partition declaration refuses a
	 *  partition past it, so the longest length field a frame of this
	 *  binding states is this value and the FCS octets its length field
	 *  counts (`psdu_fcs_octets`). Served as `rsduMaxLength`. */
	uint16_t rsdu_max_length;
	/** `phyMaxPacketSize` of the configured PHY: the maximum PSDU size
	 *  the standard that defines the PHY gives it - IEEE 802.15.4-2024
	 *  Table 12-2 on the PHYs of that standard and on a PHY no standard
	 *  defines, and on a Bluetooth LE PHY the largest Payload field of a
	 *  Data Physical Channel PDU the Bluetooth Core Specification
	 *  states. The Configuration Service serves it and validates a write
	 *  of the attribute against it. */
	uint16_t phy_max_packet_size;
	/** Octets of frame check sequence the bound PHY's length field
	 *  counts: 2 on the IEEE 802.15.4 O-QPSK PHY, whose PHR Frame Length
	 *  counts the FCS that ends its PSDU, and 0 where the length field
	 *  does not count the PHY's check field - the Bluetooth LE Length
	 *  counts no CRC, which is `air_trailer_octets` instead.
	 *
	 *  The FCS is not part of the RSDU (ral-overview.md "RSDU"): the
	 *  port generates it behind the RSDU and any MIC, checks a received
	 *  one, and places none in buffer_data, and a client never supplies
	 *  its content. The RAL reads this field where a length the PHY
	 *  header states meets the RSDU: the PHY length a transmission
	 *  programs (rstx_ral_port_tx_air_len), the received length a port
	 *  reports, from which the RAL refuses a frame too short to hold
	 *  the FCS, and the on-air duration the Time Service answers. Zero is
	 *  what a port leaving the field unset gets, which is a PHY whose
	 *  length field counts no check field. */
	uint8_t psdu_fcs_octets;
	/** The standard that defines this port's PHY: what the
	 *  Configuration Service consults before serving an attribute
	 *  group only the PHYs of one standard belong to (the Bluetooth
	 *  pair). Both shipped ports declare it. */
	enum rstx_ral_phy_standard phy_standard;
	/** PHY-characteristic scheduling lead (ramp-up + sync header) in
	 *  ticks: commands targeting instants closer than now + lead are
	 *  rejected per ral-execution-service.md ("too close in the
	 *  future"). Served to the layer above as
	 *  `radioSchedulingLead`, from this field rather than through the
	 *  port's reader, so the bound a client reads is the one the
	 *  intake compares against, the transmit intake adding the stored
	 *  `phyTxRmarkerOffset` to it. */
	uint32_t min_schedule_lead;
	/** The bound this platform declares on the absolute error between `tx_at` and the
	 *  instant the transmitted PPDU's PTA is on air, in ticks,
	 *  calibration in effect, random term included, holding while
	 *  `phyTxRmarkerOffset` and `phyRxRmarkerOffset` are the
	 *  propagation times they define, which each platform's
	 *  calibration records with its provenance. A declared
	 *  promise the platform must keep, not a measured property the RAL
	 *  checks: nothing in the RAL compares an operation against it.
	 *  Served to the layer above as `radioTxPlacementAccuracy`. */
	uint32_t tx_placement_accuracy;
	/** The bound this platform declares on the absolute error between
	 *  the instant a received PPDU's PTA is on air and the `t_rx` it
	 *  reports, in ticks, on the same terms as the placement bound
	 *  above. Served to the layer above as
	 *  `radioRxMeasurementTolerance`. */
	uint32_t rx_measurement_tolerance;
	/** Octets of PPDU this PHY puts on air BEFORE the PTA - its sync
	 *  header and PHY header - expressed in ticks. The PTA is the
	 *  beginning of the RSDU on air (ral-services introduction), so
	 *  this is the part of a transmission that precedes the instant
	 *  Core anchors a slot to, and it is what a per-PHY floor on
	 *  `coreTxOffset` is computed from.
	 *
	 *  It is deliberately NOT `min_schedule_lead`, which is the same
	 *  quantity plus ramp-up plus whatever arming margin a port needs
	 *  and is therefore neither on air nor portable: reusing it would
	 *  give the simulator a floor its own timing model does not have,
	 *  since a simulated PTA appears on air with nothing ahead of it.
	 *  Zero is the honest value for such a port, and it is the
	 *  default a port that leaves the field unset gets. Served to the
	 *  layer above as `phyPrePtaDuration`, which Core reads to answer
	 *  rstx_core_tx_offset_floor_tu(). */
	uint32_t pta_air_lead;
	/** Ticks one octet occupies on air after the PTA: the rate at which
	 *  the RSDU, the MIC behind it, the FCS and any trailer go out on
	 *  this PHY, a whole number of ticks. With `psdu_fcs_octets` and
	 *  `air_trailer_octets` it is what `RAL_Time_Airtime_Command`
	 *  computes the on-air duration of the part of a PPDU that follows
	 *  the PTA from, for an RSDU of a given length: Core arms every
	 *  reception's `frame_timeout` with that duration for the largest
	 *  RSDU its buffer accepts, and a discovery window holds it past its
	 *  late edge. Zero is the honest value for a port that states no
	 *  rate; a Core bound to one passes the RAL's ignore value and
	 *  reserves no airtime a window's detection interval does not
	 *  already hold. */
	uint32_t octet_air_ticks;
	/** Octets this PHY airs after the RSDU, any MIC and the FCS octets
	 *  its length field counts (`psdu_fcs_octets`) that the length field
	 *  does not count - a check field the length field leaves out, such
	 *  as the Bluetooth LE CRC. `RAL_Time_Airtime_Command` counts them,
	 *  at `octet_air_ticks` each. */
	uint8_t air_trailer_octets;
	/** Detection deadline of a `scan = false` RX, in ticks past
	 *  `rx_max_at` (ral-execution-service.md).
	 *  With no frame detected, the port concludes the reception with
	 *  ERROR_DETECTION_TIMEOUT NO LATER than `rx_max_at` plus this
	 *  value increased by the stored `phyRxRmarkerOffset`, which it
	 *  waits out since a frame is detected at the PTA the RAL
	 *  determines and reaches the radio that offset later; the RAL
	 *  serves the sum as `phyDetectionInterval`, and a port declares a
	 *  value whose sum with its initial receive offset fits that
	 *  attribute. The spec's detection interval is that same instant
	 *  measured from `rx_min_at`, hence increased by
	 *  `rx_max_at - rx_min_at`. It is a worst case, not a nominal: a
	 *  platform whose deadline timer is quantized, or whose
	 *  conclusion is deferred out of interrupt context, adds that
	 *  slack to its PHY-characteristic interval here. Served rather
	 *  than kept inside the port because a timer-free Core places
	 *  the next slot's action after this deadline, and the nominal
	 *  value would place it exactly one scheduling lead too early.
	 *  Served to the layer above, increased by the stored
	 *  `phyRxRmarkerOffset`, as `phyDetectionInterval`. */
	uint32_t rx_detect_ticks;
	/** The cipher this platform offers, or NULL for a platform that
	 *  offers none - which is what makes a RAL that has no cipher,
	 *  since the backend is chosen when the image is built and nothing
	 *  at runtime binds or unbinds one. */
	const struct rstx_ral_crypto_backend *crypto;

	/** Platform private data. @note internal */
	void *ctx;
};

/**
 * @brief Where a draw from a generator the port waits on stands.
 *
 * Implementation-level, not an OpenSTX primitive: the verdict
 * rstx_ral_port_draw_verdict() reaches after each read of the
 * generator behind the cipher backend's `random`.
 */
enum rstx_ral_port_draw {
	/** Octets are still missing and the bound has not elapsed: the
	 *  port reads the generator again. */
	RSTX_RAL_PORT_DRAW_WAIT,
	/** Every octet asked for is in: the draw succeeded. */
	RSTX_RAL_PORT_DRAW_DONE,
	/** Octets are still missing once the bound has elapsed: the
	 *  source fails, and `random` answers nonzero. */
	RSTX_RAL_PORT_DRAW_FAILED,
};

/**
 * @brief Judge a draw from the random source against the port's bound.
 *
 * Implementation-level, not an OpenSTX primitive. A port whose `random`
 * waits on a generator still producing its octets waits at most its own
 * draw bound, which it states: a source that has not produced every
 * octet asked for once the bound has elapsed is a source that fails, so
 * the command ends `ERROR_CSPRNG_UNAVAILABLE` within a time the port
 * states rather than when the generator next produces. Octets that are
 * all in are a draw however long they took, the read that completed the
 * draw being the one that decides it.
 *
 * @param filled Octets drawn so far.
 * @param len Octets asked for.
 * @param elapsed_us Microseconds since the draw began, read after the
 *        read that brought @p filled.
 * @param bound_us The port's draw bound, in microseconds.
 * @return RSTX_RAL_PORT_DRAW_DONE, _FAILED or _WAIT.
 */
static inline enum rstx_ral_port_draw rstx_ral_port_draw_verdict(
	uint8_t filled, uint8_t len, uint32_t elapsed_us, uint32_t bound_us)
{
	if (filled >= len) {
		return RSTX_RAL_PORT_DRAW_DONE;
	}
	if (elapsed_us >= bound_us) {
		return RSTX_RAL_PORT_DRAW_FAILED;
	}
	return RSTX_RAL_PORT_DRAW_WAIT;
}

/**
 * @brief Whether the RAL secures an operation on this buffer.
 *
 * Implementation-level, not an OpenSTX primitive: whether the partition
 * declared for the buffer is a protected one, its
 * `BUFFER_REGION_AUTHENTICATED` or `BUFFER_REGION_ENCRYPTED` of a
 * non-zero size (ral-execution-service.md, both schedule commands).
 * That is the one reading of "a protected partition" every rule of this
 * binding takes - the key the schedules require, the MIC the complete
 * on-air PSDU counts, the declaration's bound and the cipher itself -
 * so a partition whose protected regions are both empty is an unsecured
 * buffer on every RAL, carries no MIC and is sealed and verified by
 * nothing. The region sizes are zero until a partition is declared, and
 * a RAL that has no cipher accepts no protected partition, so only a
 * port that binds a cipher ever answers true. An operation reaches a
 * port only with a partition declared and, where it is protected, a key
 * installed, since the schedules reject any other at intake, and the
 * partition a port reads is the one the intake judged: a transmission's
 * `packet` is the record the RAL took at its acceptance, which no later
 * declaration reaches, and a reception's buffer cannot be declared
 * again while the reception owns all of it. So this is the predicate
 * that decides whether the port airs the sealed frame from its own
 * storage. It reads the partition as DECLARED: a successful reception
 * ends the last non-empty region at the frame it delivered, which can
 * leave the public size of an encrypted region at zero, and the
 * partition stays the protected one it was declared as.
 *
 * @param packet The PacketBuffer the operation names.
 * @return Whether the operation's frame carries an integrity value.
 */
static inline bool rstx_ral_port_secured(
	const struct rstx_ral_packet_buffer *packet)
{
	return packet->partition_authenticated_size != 0U ||
	       packet->partition_encrypted_size != 0U;
}

/**
 * @brief The first RSDU octet the armed transmission has not committed.
 *
 * Implementation-level, not an OpenSTX primitive: the octet a port's
 * next commit deadline belongs to. The commit position `c` is an offset
 * into the RSDU (the `rsdu` reference), every RSDU octet before it
 * committed and none at or after it, so the octet is `c` itself where
 * `c` is short of `C = rsdu_length`, the end of the three regions, and
 * at `c = C` no octet is owed a commit - which an empty RSDU always is,
 * from its acceptance on. The frame check sequence is no RSDU octet and
 * needs no commit: the port generates it.
 *
 * @param commit_pos The transmission's commit position `c`.
 * @param packet     The PacketBuffer handed to `tx_arm`.
 * @return The RSDU index of the first uncommitted octet, or
 *         `rsdu_length` where no octet is owed a commit.
 */
static inline uint16_t rstx_ral_port_tx_first_uncommitted(
	uint16_t commit_pos,
	const struct rstx_ral_packet_buffer *packet)
{
	return (commit_pos < packet->rsdu_length) ?
		       commit_pos : packet->rsdu_length;
}

/**
 * @brief RAL instance state.
 *
 * All fields are implementation-internal: allocate an instance and
 * pass it around, never poke. Defined here (rather than kept opaque)
 * only so instances can live in static storage.
 *
 * @note internal (every field)
 */
struct rstx_ral {
	const struct rstx_ral_port *port;	/**< Bound platform port. @note internal */
	rstx_ral_event_cb_t event_cb;	/**< Registered event callback. @note internal
	 */
	void *user_data;	/**< Opaque pointer for event_cb. @note internal */

	enum rstx_ral_state state;	/**< Current RAL state. @note internal */
	enum rstx_ral_cmd_id active_cmd;	/**< Active command while ACTIVE. @note internal */
	/** The stored `phyTxRmarkerOffset` as the port's reader answered it
	 *  at the last scheduling command's intake, 0 where the reader
	 *  refused it: what rstx_ral_tx_schedule_lead() serves while an
	 *  operation is active, the port's reader being called only while
	 *  none is. @note internal */
	uint32_t tx_calibration;

	/** Active TX/RX PacketBuffer. @note internal */
	struct rstx_ral_packet_buffer *active_packet;
	/** The active transmission's PacketBuffer as it stood when the
	 *  transmission was accepted: a copy of the client's instance, taken
	 *  at the intake once the rejection list has judged it, whose
	 *  references still point into the client's `buffer_data`. It is the
	 *  `packet` `tx_arm` is handed, and what the cipher, the data
	 *  commit's translation and the late status read, so the partition
	 *  and the `rsdu_length` the intake judged are the ones the
	 *  transmission runs under, whatever a declaration accepted after
	 *  it, or a write of the client's own fields, does to the instance.
	 *  Read only while a transmission is active. @note internal */
	struct rstx_ral_packet_buffer tx_packet;
	/** The active reception's PacketBuffer as the partition it is
	 *  measured against and delivered into declares it: a copy of the
	 *  client's instance, taken when the reception is accepted, whose
	 *  `rsdu_length` is the one `Buffer_Configure_Regions` declared
	 *  rather than whatever a client or an earlier reception has written
	 *  into the field since; the regions are the declared partition's in
	 *  every record. The two range commands read it for that buffer
	 *  while the reception is active, for the absolute bound and for a
	 *  region-relative translation and bound alike, so a prefix a data
	 *  event reports is one they serve. No declaration reaches the buffer while the
	 *  reception owns it, so the copy stays the partition in effect.
	 *  Read only while a reception is active. @note internal */
	struct rstx_ral_packet_buffer rx_packet;
	/** The active transmission's commit position `c`: an offset into
	 *  its RSDU, every RSDU octet before it committed and none
	 *  at or after it, between 0 and `C = rsdu_length`. Set at the
	 *  transmission's acceptance, to 0 or to `C` under
	 *  `packet_implicit_commit`, and moved only forward, by a
	 *  successful `RAL_Tx_Data_Commit_Command`. The octets before it
	 *  are the ones the transmission owns. @note internal */
	uint16_t commit_pos;
	/** How far into the RSDU a reception has already reported ready
	 *  through `RAL_Rx_Data_Available_CommandEvent`: an offset into the
	 *  RSDU, exclusive, no further than the octets `buffer_data` holds
	 *  from the `rsdu` reference on; 0 while nothing has been reported.
	 *  It is what lets a caller read a prefix of a frame the RAL still
	 *  owns (ral-buffer-manager-service.md "Ownership of Buffer Data").
	 *  @note internal */
	uint16_t rx_available_until;

	/** Active RX parameters (copied at intake; its
	 *  rsdu_trigger_indexes is NULL, the set being rx_trigger_map).
	 *  @note internal */
	struct rstx_ral_rx_params rx_params;
	/** The octet positions the active reception lists in
	 *  `rsdu_trigger_indexes`, one bit per position below
	 *  RSTX_RAL_RSDU_POSITIONS, recorded at intake; a port reads it
	 *  through rstx_ral_port_rx_trigger_next().
	 *  @note internal */
	uint8_t rx_trigger_map[RSTX_RAL_RSDU_POSITIONS / RSTX_RAL_TRIGGER_MAP_BITS];
	/** Stored `micSize`: 4 from `rstx_ral_init()` until a Set writes 4,
	 *  8 or 16, and served only where a cipher backend is bound.
	 *  @note internal */
	uint8_t mic_size;

	/** Cancellation barrier (see ral-execution-service.md cancel note).
	 *  @note internal */
	bool cancel_pending;
	/** The status the active operation closes with because it may not
	 *  run - `ERROR_NONCE_REQUIRED` for a transmission or a reception,
	 *  or `ERROR_ENCRYPTION_FAILED` from a seal that could not run -
	 *  once the event with which the command that decided it reports
	 *  its outcome has been delivered, or `SUCCESS` where it carries
	 *  none. An operation carrying one has nothing armed, so a cancel
	 *  of it asks the port to abort nothing.
	 *  @note internal */
	enum rstx_ral_status refusal;

	/** Whether a network key is installed: from a successful
	 *  `RAL_Crypto_ConfigureKey_Command` until the key is removed,
	 *  replaced or withdrawn by a later install that failed.
	 *  @note internal */
	bool key_installed;
	/** Whether the active scheduling command's nonce is committed:
	 *  implicitly at its intake or by `RAL_Nonce_Commit_Command`. Read
	 *  only while that command is active, and cleared at every
	 *  schedule's intake, so no command finds an earlier one's nonce
	 *  committed. @note internal */
	bool nonce_committed;
	/** Whether the operation holds a nonce value: the octets its
	 *  `nonce` parameter referenced, read at the commit. @note internal */
	bool nonce_valid;
	/** The active scheduling command's `nonce` parameter, read at the
	 *  nonce's commit and not before.
	 *  @note internal */
	const uint8_t *nonce_ref;
	/** The operation's nonce, as read at its commit and held until the
	 *  operation's last cipher use.
	 *  @note internal */
	uint8_t op_nonce[RSTX_RAL_CRYPTO_NONCE_LEN];
	/** The active reception's frame has arrived and is held, with the
	 *  lifecycle open, for the nonce commit it needs before the cipher
	 *  may run over it. @note internal */
	bool rx_awaiting;
	/** The held frame's PTA timestamp, as the port reported it.
	 *  @note internal */
	rstx_ral_instant_t rx_await_t_rx;
	/** The held frame's received length, the MIC included, as the port
	 *  reported it. @note internal */
	uint16_t rx_await_len;
	/** Octets of the active protected transmission's clear region the
	 *  RAL has handed to `seal_clear`, from the region's first: the
	 *  clear octets committed so far. @note internal */
	uint16_t tx_clear_staged;
	/** Whether the active transmission's cipher has run with its nonce
	 *  committed, and over what: the commit position the last run
	 *  covered, so a command that commits nothing new runs nothing
	 *  again. @note internal */
	bool tx_ciphered;
	/** See tx_ciphered. @note internal */
	uint16_t tx_ciphered_to;
	/** The commit position when the active transmission's nonce was
	 *  committed: 0 where it came with the command, so every octet's
	 *  pair is completed by the octet's own commit, and otherwise the
	 *  position `RAL_Nonce_Commit_Command` found - the octets before it
	 *  had their pair completed by the nonce. It decides which input's
	 *  deadline a transmission the cipher could not keep ahead of its
	 *  radio missed. @note internal */
	uint16_t tx_nonce_pos;
	/** Whether the active transmission's nonce was committed by
	 *  `RAL_Nonce_Commit_Command` rather than with the command. A frame
	 *  of no content is committed in full at its acceptance, so its
	 *  `tx_nonce_pos` is 0 either way, and its integrity code's pair is
	 *  completed by the nonce only where the nonce came after that
	 *  acceptance. @note internal */
	bool tx_nonce_explicit;
	/** How far the active protected transmission's cipher has got,
	 *  zero outside one. @note internal */
	struct rstx_ral_seal_progress tx_seal;
	/** Whether the active transmission's return of `buffer_data` is
	 *  due: set by the run of the cipher that composed the whole
	 *  protected frame where the port transmits from, and cleared where
	 *  the command that ran it emits
	 *  `RAL_Tx_Buffer_Released_CommandEvent` after its own event, or
	 *  where the transmission closes first. @note internal */
	bool tx_release_due;
	/** Whether the active transmission has returned `buffer_data` to the
	 *  caller ahead of its end event: set where
	 *  `RAL_Tx_Buffer_Released_CommandEvent` is emitted, after which the
	 *  transmission owns no octet of the buffer. @note internal */
	bool tx_released;
	/** Octets of the active reception's encrypted region the RAL has
	 *  deciphered in place so far, from the region's first octet: at
	 *  the data events that report them, and at the conclusion. What
	 *  a reception that does not end SUCCESS erases. @note internal */
	uint16_t rx_deciphered;
	/** The active reception's keystream block carried from one data
	 *  event's decipher to the next, zero outside a reception.
	 *  @note internal */
	struct rstx_ral_keystream rx_keystream;
	/** The active reception holds data events back, the range of the
	 *  first reaching an encrypted octet its nonce, not committed yet,
	 *  is needed to decipher: from `rx_deferred_from` to
	 *  `rx_deferred_to`, every listed position between them, of a frame
	 *  the port announced as `rx_deferred_len` octets. The commit emits
	 *  them. @note internal */
	bool rx_deferring;
	/** See rx_deferring. @note internal */
	uint16_t rx_deferred_from;
	/** See rx_deferring. @note internal */
	uint16_t rx_deferred_to;
	/** See rx_deferring. @note internal */
	uint16_t rx_deferred_len;
	/** The active reception's cipher failed deciphering a data event's
	 *  range of a frame the received-length rule refuses: the reception
	 *  emits no further data event and its end report decides its
	 *  status. Cleared at every scheduling intake and when the
	 *  reception closes. @note internal */
	bool rx_reveal_spent;

/** @brief Capacity of the per-instance PacketBuffer metadata pool. */
#define RSTX_RAL_BUFFER_POOL_SIZE 6
	/** PacketBuffer instance pool (metadata only; the octet regions
	 *  are caller-provided per ral-buffer-manager-service.md).
	 *  @note internal */
	struct rstx_ral_packet_buffer buffer_pool[RSTX_RAL_BUFFER_POOL_SIZE];
};

/**
 * @brief Octets of MIC an operation's frame carries.
 *
 * Implementation-level, not an OpenSTX primitive: the RAL's `micSize`
 * where the RAL secures the operation (rstx_ral_port_secured) and 0
 * where it does not. The width is the instance's current `micSize`
 * (ral-config-service.md), which a Set cannot change while an operation
 * is active, and whether the operation is secured is read off a
 * partition no declaration changes while it is active - a
 * transmission's record, taken at its acceptance, or a buffer its
 * reception owns - so a port reads the same value at the arm, while the
 * frame is on air and at its conclusion.
 *
 * @param ral    The RAL instance the operation belongs to.
 * @param packet The PacketBuffer the operation names.
 * @return The MIC's width in octets, or 0.
 */
static inline uint16_t rstx_ral_port_mic_len(
	const struct rstx_ral *ral,
	const struct rstx_ral_packet_buffer *packet)
{
	return rstx_ral_port_secured(packet) ? ral->mic_size : 0U;
}

/**
 * @brief The most octets a reception may store behind the `rsdu` reference.
 *
 * Implementation-level, not an OpenSTX primitive: every port bounds
 * what it stores of a reception by this, beside the room the buffer
 * affords behind the `rsdu` reference. It is the `rsdu_length` the
 * partition was declared at, the longest RSDU the reception accepts,
 * and behind it the MIC of `micSize` octets a protected frame carries
 * (rstx_ral_port_mic_len): a frame longer than that is refused whatever
 * its octets hold and its content is undefined, and no trigger position
 * past the bound names an octet a client can read.
 *
 * @param ral    The receiving RAL instance; its `micSize` decides the
 *               MIC's width.
 * @param packet The PacketBuffer handed to `rx_arm`.
 * @return The storage bound the declaration sets.
 */
static inline uint16_t rstx_ral_port_rx_bound(
	const struct rstx_ral *ral,
	const struct rstx_ral_packet_buffer *packet)
{
	return (uint16_t)(packet->partition_rsdu_len +
			  rstx_ral_port_mic_len(ral, packet));
}

/**
 * @brief Octets a transmission's PHY header counts after itself.
 *
 * Implementation-level, not an OpenSTX primitive: the length every port
 * programs into the PHY header at `tx_arm`. It is the RSDU, the MIC of
 * `micSize` octets where the RAL secures the transmission
 * (rstx_ral_port_mic_len), and the frame check sequence octets the PHY's
 * length field counts behind them (`psdu_fcs_octets`): neither the MIC
 * nor the FCS is part of the RSDU (ral-overview.md "RSDU"), so the port
 * adds both and airs them after the third region, the MIC first. The
 * transmit intake has held the RSDU and the MIC together to
 * `rsduMaxLength`. The predicate is the one that decides whether a port
 * airs the sealed frame from its own storage rather than the caller's
 * buffer, which is what keeps the header and the octets it describes one
 * decision.
 *
 * @param ral    The transmitting RAL instance; its `micSize` decides
 *               the MIC's width.
 * @param packet The PacketBuffer handed to `tx_arm`.
 * @return The octet count the PHY header states.
 */
static inline uint16_t rstx_ral_port_tx_air_len(
	const struct rstx_ral *ral,
	const struct rstx_ral_packet_buffer *packet)
{
	return (uint16_t)(packet->rsdu_length +
			  rstx_ral_port_mic_len(ral, packet) +
			  ral->port->psdu_fcs_octets);
}

/* ------------------------------------------------------------------ */
/* Port-to-RAL completion interface                                    */
/*                                                                     */
/* These report the ONE operation the port currently has armed; none   */
/* of them names it, so each is attributed to whatever lifecycle the   */
/* RAL has open when the call arrives. A port that has aborted an      */
/* operation therefore stops reporting it, at the latest when          */
/* op_abort() returns (see the op_abort contract above).               */
/* ------------------------------------------------------------------ */

/**
 * @brief Report that the radio started ramp-up for the armed
 *        operation.
 *
 * Implementation-level, not an OpenSTX primitive: part of the
 * platform port contract. The RAL's `ACTIVE` state includes
 * the ramp-up (ral-overview.md "RAL States"), so the report moves no
 * state, and the RAL takes nothing from it.
 *
 * @param ral RAL instance bound to the reporting port.
 */
void rstx_ral_port_on_op_started(struct rstx_ral *ral);

/**
 * @brief Report that the armed TX operation concluded.
 *
 * Implementation-level, not an OpenSTX primitive: part of the
 * platform port contract. Triggers the emission of
 * `RAL_Tx_Schedule_CommandEndEvent` (ral-execution-service.md)
 * from the calling context. A transmission the port stopped at an
 * octet's deadline is reported through rstx_ral_port_on_tx_late()
 * instead, which says what the RAL needs to name the deadline
 * missed.
 *
 * A status the transmit end event's Valid Range does not carry ends the
 * transmission ERROR_TX_DATA_LATE instead.
 *
 * @param ral    RAL instance bound to the reporting port.
 * @param status RSTX_RAL_SUCCESS: the frame was transmitted whole.
 */
void rstx_ral_port_on_tx_done(struct rstx_ral *ral, enum rstx_ral_status status);

/**
 * @brief Report that the armed TX operation was stopped at an octet's
 *        deadline.
 *
 * Implementation-level, not an OpenSTX primitive: part of the platform
 * port contract. The port's radio reached the deadline of an octet it
 * did not hold final where it transmits from - one not committed, or on
 * a protected transmission one the cipher had not produced - and stopped
 * there, so nothing of the frame from that octet on is on air. Triggers
 * the emission of `RAL_Tx_Schedule_CommandEndEvent` from the calling
 * context, with the status the RAL decides from the values below:
 * `ERROR_TX_DATA_LATE` where an octet that was due was not committed,
 * whether or not the nonce was, and on a protected transmission whose
 * due octets were all committed, `ERROR_NONCE_LATE` or
 * `ERROR_TX_DATA_LATE` by which input's deadline those octets missed.
 *
 * The octets are offsets into the PSDU, a protected frame's integrity
 * code counted from the end of its RSDU (`rsdu_length`) on,
 * where it airs. Every octet from `octet` up to `due_end` (exclusive)
 * had its deadline pass with the port not holding it final: every octet
 * whose deadline is the one the port stopped at - one octet, `due_end`
 * being `octet + 1`, where the port judges that octet at a deadline of
 * its own, the octets sharing it where several do, and every octet from
 * `octet` to the frame's end on a port whose every deadline is the same
 * instant. All three values are the
 * port's to give, because they belong to the instant the radio stopped
 * rather than the instant this report runs: a commit arriving between
 * the two is late all the same, and the RAL cannot see that instant
 * itself.
 *
 * @param ral        RAL instance bound to the reporting port.
 * @param octet      The first octet the port did not hold final.
 * @param due_end    One past the last octet whose deadline had passed,
 *                   greater than `octet`.
 * @param commit_pos The commit position the port held when the radio
 *                   stopped, as rstx_ral_port_tx_commit_position() and
 *                   `tx_commit` gave it.
 */
void rstx_ral_port_on_tx_late(struct rstx_ral *ral, uint16_t octet,
			      uint16_t due_end, uint16_t commit_pos);

/**
 * @brief Report that the armed TX operation cannot be started at its
 *        target.
 *
 * Implementation-level, not an OpenSTX primitive: part of the platform
 * port contract. The port accepted the arm and then found it can no
 * longer begin the ramp-up in time to transmit the PTA at `tx_at` - on
 * the nRF52, a target deferred past the compare's range that the
 * periodic reading finds due. Nothing of the frame has gone on air and
 * nothing will: a late transmission is never started. Triggers the
 * emission of `RAL_Tx_Schedule_CommandEndEvent` with
 * `ERROR_TX_DATA_LATE` from the calling context.
 *
 * @param ral RAL instance bound to the reporting port.
 */
void rstx_ral_port_on_tx_unstarted(struct rstx_ral *ral);

/**
 * @brief Report that the armed operation, not started, cannot start since
 *        the port has lost count of the tick counter.
 *
 * Implementation-level, not an OpenSTX primitive: part of the platform
 * port contract. Called once, where `time_lost` turns true, outside any
 * RAL call, after every outcome the port recorded has been reported, and
 * only for an operation whose start has not happened; one that has
 * started runs to its own end, which for a reception whose deadline
 * the port can no longer place is that deadline's timeout, and the port
 * locks no frame from then on, ending a scan with none locked at once.
 * The RAL aborts it through op_abort() and
 * ends a transmission `ERROR_TX_DATA_LATE` and a reception
 * `ERROR_DETECTION_TIMEOUT`, as an operation the radio can no longer
 * start at its requested time.
 *
 * @param ral RAL instance bound to the reporting port.
 */
void rstx_ral_port_on_time_lost(struct rstx_ral *ral);

/**
 * @brief Report that the armed RX operation concluded.
 *
 * Implementation-level, not an OpenSTX primitive: part of the platform
 * port contract. Triggers the emission of
 * `RAL_Rx_Schedule_CommandEndEvent` (ral-execution-service.md) from the
 * calling context - or, for a protected frame the cipher has to check
 * and whose nonce is not committed yet, holds the frame in the buffer
 * the reception still owns, and the end event follows the nonce commit
 * that releases it. The port's operation is over either way.
 *
 * A frame that ended - reported SUCCESS, or ERROR_FRAME_CORRUPTED where
 * its check field failed - is measured against the declaration first: a
 * length the reception does not accept ends it ERROR_FRAME_REJECTED
 * whatever the check field said, the MUST deciding where the SHOULD of
 * a data error would too. A status the receive end event's Valid Range
 * does not carry ends the reception ERROR_FRAME_CORRUPTED instead,
 * delivering no frame.
 *
 * @param ral         RAL instance bound to the reporting port.
 * @param status      RSTX_RAL_SUCCESS, ERROR_DETECTION_TIMEOUT,
 *                    ERROR_PTA_TIMEOUT, ERROR_FRAME_TIMEOUT,
 *                    ERROR_FRAME_CORRUPTED, or ERROR_FRAME_REJECTED for
 *                    a frame its PHY header refuses - on Bluetooth LE,
 *                    one whose Header field has the CP field set - which
 *                    reports no frame.
 * @param t_rx        PTA timestamp of a reception that succeeded,
 *                    which the RAL reports masked to the counter
 *                    width. Undefined for every other
 *                    status.
 * @param rsdu_length `W`: the complete on-air PSDU length the frame's
 *                    PHY header announced, its MIC and FCS included,
 *                    for SUCCESS and ERROR_FRAME_CORRUPTED; 0 for the
 *                    statuses that report no frame.
 */
void rstx_ral_port_on_rx_done(struct rstx_ral *ral, enum rstx_ral_status status,
			      rstx_ral_instant_t t_rx, uint16_t rsdu_length);

/**
 * @brief Report that an RSDU trigger index was delivered during an
 *        ongoing RX.
 *
 * Implementation-level, not an OpenSTX primitive: part of the platform
 * port contract. Triggers the emission of
 * `RAL_Rx_Data_Available_CommandEvent` (ral-execution-service.md) from
 * the calling context, once the range it reports is plain: where that
 * range reaches the encrypted region of a protected frame the RAL
 * deciphers it first, through the reported octet and no further, and
 * where the nonce that needs is not committed yet the event follows the
 * commit. A position outside the received RSDU - at or past `L`, the
 * smaller of `W - M - F` and the `rsdu_length` the reception's partition
 * was declared at, `F` the FCS octets the length field counts - gets no
 * event, so a port reports `W` with every position it
 * reports. Where the cipher fails deciphering a position's range of a
 * frame whose `W` a length rule refuses, neither that position nor a
 * later one gets an event and the port's rstx_ral_port_on_rx_done()
 * decides the status, so a port may drain positions after the frame
 * ended without changing the outcome.
 *
 * @param ral         RAL instance bound to the reporting port.
 * @param rsdu_index  Octet index whose delivery is reported.
 * @param rsdu_length `W`, the complete on-air PSDU length the frame's
 *                    PHY header announced, as at
 *                    rstx_ral_port_on_rx_done(): it is what tells the
 *                    octets of the frame's encrypted region from those
 *                    of its MIC and FCS behind it.
 */
void rstx_ral_port_on_rx_data(struct rstx_ral *ral, uint16_t rsdu_index,
			      uint16_t rsdu_length);

/**
 * @brief The first octet position at or after @p from that the active
 *        reception lists in `rsdu_trigger_indexes`.
 *
 * Implementation-level, not an OpenSTX primitive: part of the platform
 * port contract. A port walks the listed positions in ascending order
 * with it, from 0, arming its octet counter for each in turn. The RAL
 * records the set it accepted at intake, so a port never reads the
 * caller's list, whose storage need last only as long as the command
 * call.
 *
 * @param ral  RAL instance bound to the calling port.
 * @param from First position to consider.
 *
 * @return The position, or RSTX_RAL_RSDU_POSITIONS when no position at
 *         or after @p from is listed.
 */
uint16_t rstx_ral_port_rx_trigger_next(const struct rstx_ral *ral,
				       uint16_t from);

/**
 * @brief The commit position of the armed transmission.
 *
 * Implementation-level, not an OpenSTX primitive: part of the platform
 * port contract. The `c` of `RAL_Tx_Data_Commit_Command`, an offset
 * into the RSDU: every RSDU octet before it is committed, and it stands
 * at `C = rsdu_length` under an implicit commit. A port
 * reads it where it evaluates a commit deadline; one that arms a
 * deadline in hardware reads it at `tx_arm`, which the RAL calls with
 * the position already set, and is told of every move through
 * `tx_commit`.
 *
 * @param ral RAL instance bound to the calling port.
 *
 * @return The commit position.
 */
uint16_t rstx_ral_port_tx_commit_position(const struct rstx_ral *ral);

#ifdef __cplusplus
}
#endif

#endif /* READYSTX_RAL_PORT_H_ */
