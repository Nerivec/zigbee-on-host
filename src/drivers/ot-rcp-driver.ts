import type EventEmitter from "node:events";
import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { SpinelCommandId } from "../spinel/commands.js";
import { HdlcReservedByte } from "../spinel/hdlc.js";
import { SpinelPropertyId } from "../spinel/properties.js";
import {
    decodeSpinelFrame,
    encodeSpinelFrame,
    getPackedUInt,
    readPropertyc,
    readPropertyi,
    readPropertyii,
    readPropertyU,
    readStreamRaw,
    SPINEL_HEADER_FLG_SPINEL,
    type SpinelFrame,
    SpinelResetReason,
    type SpinelStreamRawMetadata,
    type StreamRawConfig,
    writePropertyAC,
    writePropertyb,
    writePropertyC,
    writePropertyc,
    writePropertyE,
    writePropertyId,
    writePropertyS,
    writePropertyStreamRaw,
} from "../spinel/spinel.js";
import { SpinelStatus } from "../spinel/statuses.js";
import { logger } from "../utils/logger.js";
import { convertMaskToChannels, ZigbeeConsts } from "../zigbee/zigbee.js";
import { ZigbeeAPSDeliveryMode } from "../zigbee/zigbee-aps.js";
import { ZigbeeNWKRouteDiscovery } from "../zigbee/zigbee-nwk.js";
import { APSHandler, type APSHandlerCallbacks } from "../zigbee-stack/aps-handler.js";
import { processFrame } from "../zigbee-stack/frame.js";
import { MACHandler, type MACHandlerCallbacks } from "../zigbee-stack/mac-handler.js";
import { NWKGPHandler, type NWKGPHandlerCallbacks } from "../zigbee-stack/nwk-gp-handler.js";
import { NWKHandler, type NWKHandlerCallbacks } from "../zigbee-stack/nwk-handler.js";
import { type NetworkParameters, type StackCallbacks, StackContext, type StackContextCallbacks } from "../zigbee-stack/stack-context.js";

const NS = "ot-rcp-driver";

// const SPINEL_FRAME_MAX_SIZE = 1300;
// const SPINEL_FRAME_MAX_COMMAND_HEADER_SIZE = 4;
// const SPINEL_FRAME_MAX_COMMAND_PAYLOAD_SIZE = SPINEL_FRAME_MAX_SIZE - SPINEL_FRAME_MAX_COMMAND_HEADER_SIZE;
// const SPINEL_ENCRYPTER_EXTRA_DATA_SIZE = 0;
// const SPINEL_FRAME_BUFFER_SIZE = SPINEL_FRAME_MAX_SIZE + SPINEL_ENCRYPTER_EXTRA_DATA_SIZE;

const CONFIG_TID_MASK = 0x0e;

export interface TransportInterfaceEventMap {
    data: [data: Buffer];
}

export interface TransportInterface extends EventEmitter<TransportInterfaceEventMap> {
    write(buffer: Buffer): boolean;
}

export class OTRCPDriver {
    transport: TransportInterface;
    #inputBuffer = Buffer.alloc(0);

    readonly #onMACFrame: StackCallbacks["onMACFrame"];
    readonly #streamRawConfig: StreamRawConfig;

    #protocolVersionMajor = 0;
    #protocolVersionMinor = 0;
    #ncpVersion = "";
    #interfaceType = 0;
    #rcpAPIVersion = 0;
    #rcpMinHostAPIVersion = 0;

    /** Centralized stack context holding all shared state */
    readonly context: StackContext;
    /** MAC layer handler */
    readonly macHandler: MACHandler;
    /** NWK layer handler */
    readonly nwkHandler: NWKHandler;
    /** APS layer handler */
    readonly apsHandler: APSHandler;
    /** NWK GP layer handler */
    readonly nwkGPHandler: NWKGPHandler;

    /**
     * Transaction ID used in Spinel frame
     *
     * NOTE: 0 is used for "no response expected/needed" (e.g. unsolicited update commands from NCP to host)
     */
    #spinelTID = -1; // start at 0 but effectively 1 returned by first `nextSpinelTID` call

    /** If defined, indicates we're waiting for the property with the specific payload to come in */
    #resetWaiter: { timer: NodeJS.Timeout | undefined; resolve: (frame: SpinelFrame) => void } | undefined;
    /** TID currently being awaited */
    readonly #tidWaiters = new Map<
        number,
        {
            timer: NodeJS.Timeout | undefined;
            resolve: (frame: SpinelFrame) => void;
            reject: (error: Error) => void;
        }
    >();
    /** Last queued STREAM_RAW transmit. The RCP holds one TX frame, so the next one waits for its LAST_STATUS */
    #streamRawTail: Promise<void> | undefined;

    #networkUp = false;

    #pendingChangeChannel: NodeJS.Timeout | undefined;

    constructor(
        transport: TransportInterface,
        callbacks: StackCallbacks,
        streamRawConfig: StreamRawConfig,
        netParams: NetworkParameters,
        saveDir: string,
        emitMACFrames = false,
    ) {
        /* v8 ignore else -- @preserve */
        if (!existsSync(saveDir)) {
            mkdirSync(saveDir);
        }

        this.transport = transport;
        this.#onMACFrame = callbacks.onMACFrame;
        this.#streamRawConfig = streamRawConfig;

        const contextCallbacks: StackContextCallbacks = {
            onDeviceLeft: callbacks.onDeviceLeft,
        };

        this.context = new StackContext(contextCallbacks, join(saveDir, "zoh.save"), netParams);

        const macCallbacks: MACHandlerCallbacks = {
            onFrame: callbacks.onMACFrame,
            onSendFrame: this.sendStreamRaw.bind(this),
            onAPSSendTransportKeyNWK: async (address16, key, keySeqNum, destination64) => {
                await this.apsHandler.sendTransportKeyNWK(address16, key, keySeqNum, destination64);
            },
            onMarkRouteSuccess: (destination16) => {
                this.nwkHandler.markRouteSuccess(destination16);
            },
            onMarkRouteFailure: (destination16) => {
                this.nwkHandler.markRouteFailure(destination16);
            },
        };

        this.macHandler = new MACHandler(this.context, macCallbacks, SpinelStatus.NO_ACK, emitMACFrames);

        const nwkCallbacks: NWKHandlerCallbacks = {
            onAPSSendTransportKeyNWK: async (address16, key, keySeqNum, destination64) => {
                await this.apsHandler.sendTransportKeyNWK(address16, key, keySeqNum, destination64);
            },
        };

        this.nwkHandler = new NWKHandler(this.context, this.macHandler, nwkCallbacks);

        const apsCallbacks: APSHandlerCallbacks = {
            onFrame: callbacks.onFrame,
            onDeviceJoined: callbacks.onDeviceJoined,
            onDeviceRejoined: callbacks.onDeviceRejoined,
            onDeviceAuthorized: callbacks.onDeviceAuthorized,
        };

        this.apsHandler = new APSHandler(this.context, this.macHandler, this.nwkHandler, apsCallbacks);

        // Setup NWK GP handler callbacks
        const nwkGPCallbacks: NWKGPHandlerCallbacks = {
            onGPFrame: callbacks.onGPFrame,
        };

        this.nwkGPHandler = new NWKGPHandler(nwkGPCallbacks);

        this.transport.on("data", this.onTransportData.bind(this));
    }

    // #region Getters/Setters

    get protocolVersionMajor(): number {
        return this.#protocolVersionMajor;
    }

    get protocolVersionMinor(): number {
        return this.#protocolVersionMinor;
    }

    get ncpVersion(): string {
        return this.#ncpVersion;
    }

    get interfaceType(): number {
        return this.#interfaceType;
    }

    get rcpAPIVersion(): number {
        return this.#rcpAPIVersion;
    }

    get rcpMinHostAPIVersion(): number {
        return this.#rcpMinHostAPIVersion;
    }

    get currentSpinelTID(): number {
        return this.#spinelTID + 1;
    }

    // #endregion

    // #region TIDs/counters

    /**
     * @returns increased TID offsetted by +1. [1-14] range for the "actually-used" value (0 is reserved)
     */
    private nextSpinelTID(): number {
        this.#spinelTID = (this.#spinelTID + 1) % CONFIG_TID_MASK;

        return this.#spinelTID + 1;
    }

    // #endregion

    // #region HDLC/Spinel

    public async waitForTID(tid: number, timeout: number): Promise<SpinelFrame> {
        return await new Promise<SpinelFrame>((resolve, reject) => {
            // TODO reject if tid already present? (shouldn't happen as long as concurrency is fine...)
            this.#tidWaiters.set(tid, {
                timer: setTimeout(reject.bind(this, new Error(`-x-> SPINEL[tid=${tid}] Timeout after ${timeout}ms`)), timeout),
                resolve,
                reject,
            });
        });
    }

    /**
     * Logic optimizes code paths to try to avoid more parsing when frames will eventually get ignored by detecting as early as possible.
     * HOT PATH: This method is called for every incoming frame. Optimizations:
     * - Early bail-outs to minimize processing
     * - Inline-able operations
     * - Minimal allocations in critical paths
     */
    public async onStreamRawFrame(payload: Buffer, metadata: SpinelStreamRawMetadata | undefined): Promise<void> {
        if (!this.#networkUp) {
            return;
        }

        // Emit MAC frames if listeners registered (not in hot path for normal operation)
        if (this.macHandler.emitFrames) {
            const rssi = metadata?.rssi;

            setImmediate(() => {
                this.#onMACFrame(payload, rssi);
            });
        }

        // Metadata logging
        if (metadata !== undefined) {
            logger.debug(
                () => `<--- SPINEL STREAM_RAW METADATA[rssi=${metadata.rssi} noiseFloor=${metadata.noiseFloor} flags=${metadata.flags}]`,
                NS,
            );
        }

        try {
            await processFrame(payload, this.context, this.macHandler, this.nwkHandler, this.nwkGPHandler, this.apsHandler, metadata?.rssi);
        } catch (error) {
            // TODO log or throw depending on error
            logger.error((error as Error).stack!, NS);
        }
    }

    private onTransportData(chunk: Buffer): void {
        let data = Buffer.concat([this.#inputBuffer, chunk]);

        if (data[0] !== HdlcReservedByte.FLAG) {
            // discard data before FLAG
            data = data.subarray(data.indexOf(HdlcReservedByte.FLAG));
        }

        let position: number = data.indexOf(HdlcReservedByte.FLAG, 1);

        while (position !== -1) {
            const endPosition = position + 1;

            // ignore repeated successive flags
            if (position > 1) {
                const frame = data.subarray(0, endPosition);

                this.onFrame(frame).catch((error) => {
                    logger.error(`<xx< [TRANSPORT ${frame.toString("hex")}] ${error}`, NS);
                });

                // remove the frame from internal buffer (set below)
                data = data.subarray(endPosition);
            } else {
                data = data.subarray(position);
            }

            position = data.indexOf(HdlcReservedByte.FLAG, 1);
        }

        this.#inputBuffer = data;
    }

    public async onFrame(buffer: Buffer): Promise<void> {
        const spinelFrame = decodeSpinelFrame(buffer);

        /* v8 ignore if -- @preserve */
        if (spinelFrame.header.flg !== SPINEL_HEADER_FLG_SPINEL) {
            // non-Spinel frame (likely BLE HCI)
            return;
        }

        logger.debug(() => `<--- SPINEL[tid=${spinelFrame.header.tid} cmdId=${spinelFrame.commandId} len=${spinelFrame.payload.byteLength}]`, NS);

        // resolve waiter if any (never for tid===0 since unsolicited frames)
        const waiter = spinelFrame.header.tid > 0 ? this.#tidWaiters.get(spinelFrame.header.tid) : undefined;
        let status: SpinelStatus = SpinelStatus.OK;

        if (waiter) {
            clearTimeout(waiter.timer);
        }

        /* v8 ignore else -- @preserve */
        if (spinelFrame.commandId === SpinelCommandId.PROP_VALUE_IS) {
            const [propId, pOffset] = getPackedUInt(spinelFrame.payload, 0);

            switch (propId) {
                case SpinelPropertyId.STREAM_RAW: {
                    const [macData, metadata] = readStreamRaw(spinelFrame.payload, pOffset);

                    await this.onStreamRawFrame(macData, metadata);
                    break;
                }
                case SpinelPropertyId.LAST_STATUS: {
                    [status] = getPackedUInt(spinelFrame.payload, pOffset);

                    // verbose, waiter will provide feedback
                    // logger.debug(() => `<--- SPINEL LAST_STATUS[${SpinelStatus[status]}]`, NS);

                    // TODO: getting RESET_POWER_ON after RESET instead of RESET_SOFTWARE??
                    if (this.#resetWaiter && (status === SpinelStatus.RESET_SOFTWARE || status === SpinelStatus.RESET_POWER_ON)) {
                        clearTimeout(this.#resetWaiter.timer);
                        this.#resetWaiter.resolve(spinelFrame);

                        this.#resetWaiter = undefined;
                    }

                    break;
                }
                case SpinelPropertyId.MAC_ENERGY_SCAN_RESULT: {
                    // https://datatracker.ietf.org/doc/html/draft-rquattle-spinel-unified#section-5.8.10
                    let resultOffset = pOffset;
                    const channel = spinelFrame.payload.readUInt8(resultOffset);
                    resultOffset += 1;
                    const rssi = spinelFrame.payload.readInt8(resultOffset);
                    resultOffset += 1;

                    logger.info(`<=== ENERGY_SCAN[channel=${channel} rssi=${rssi}]`, NS);
                    break;
                }
            }
        }

        if (waiter) {
            if (status === SpinelStatus.OK) {
                waiter.resolve(spinelFrame);
            } else {
                waiter.reject(new Error(`Failed with status=${SpinelStatus[status]}`, { cause: status }));
            }
        }

        this.#tidWaiters.delete(spinelFrame.header.tid);
    }

    public async sendCommand(commandId: SpinelCommandId, buffer: Buffer, waitForResponse: false): Promise<undefined>;
    public async sendCommand(commandId: SpinelCommandId, buffer: Buffer, waitForResponse: true, timeout: number): Promise<SpinelFrame>;
    public async sendCommand(commandId: SpinelCommandId, buffer: Buffer, waitForResponse = true, timeout = 10000): Promise<SpinelFrame | undefined> {
        const tid = this.nextSpinelTID();
        logger.debug(() => `---> SPINEL[tid=${tid} cmdId=${commandId} len=${buffer.byteLength} wait=${waitForResponse} timeout=${timeout}]`, NS);
        const spinelFrame = {
            header: {
                tid,
                nli: 0,
                flg: SPINEL_HEADER_FLG_SPINEL,
            },
            commandId,
            payload: buffer,
        };
        const hdlcFrame = encodeSpinelFrame(spinelFrame);
        let waiter: Promise<SpinelFrame> | undefined;

        if (waitForResponse) {
            waiter = this.waitForTID(spinelFrame.header.tid, timeout);
        }

        this.transport.write(hdlcFrame);

        if (waiter !== undefined) {
            return await waiter;
        }
    }

    public async getProperty(propertyId: SpinelPropertyId, timeout = 10000): ReturnType<typeof this.sendCommand> {
        const [data] = writePropertyId(propertyId, 0);

        return await this.sendCommand(SpinelCommandId.PROP_VALUE_GET, data, true, timeout);
    }

    public async setProperty(payload: Buffer, timeout = 10000): Promise<void> {
        // LAST_STATUS checked in `onFrame`
        await this.sendCommand(SpinelCommandId.PROP_VALUE_SET, payload, true, timeout);
    }

    public async sendStreamRaw(payload: Buffer): Promise<void> {
        const data = writePropertyStreamRaw(payload, this.#streamRawConfig);
        const prev = this.#streamRawTail;
        const send = prev === undefined ? this.setProperty(data) : prev.then(() => this.setProperty(data));
        const tail = send.catch(() => {});
        this.#streamRawTail = tail;

        try {
            await send;
        } finally {
            if (this.#streamRawTail === tail) {
                this.#streamRawTail = undefined;
            }
        }
    }

    /**
     * @returns [SPINEL_PROTOCOL_VERSION_THREAD_MAJOR, SPINEL_PROTOCOL_VERSION_THREAD_MINOR]
     */
    public async getProtocolVersion(): Promise<[major: number, minor: number]> {
        const response = await this.getProperty(SpinelPropertyId.PROTOCOL_VERSION);

        return readPropertyii(SpinelPropertyId.PROTOCOL_VERSION, response.payload);
    }

    /**
     * Recommended format: STACK-NAME/STACK-VERSION[BUILD_INFO][; OTHER_INFO]; BUILD_DATE_AND_TIME
     * Encoded as a zero-terminated UTF-8 string.
     */
    public async getNCPVersion(): Promise<string> {
        const response = await this.getProperty(SpinelPropertyId.NCP_VERSION);

        return readPropertyU(SpinelPropertyId.NCP_VERSION, response.payload).replaceAll("\u0000", "");
    }

    /**
     * @returns SPINEL_PROTOCOL_TYPE_*
     */
    public async getInterfaceType(): Promise<number> {
        const response = await this.getProperty(SpinelPropertyId.INTERFACE_TYPE);

        return readPropertyi(SpinelPropertyId.INTERFACE_TYPE, response.payload);
    }

    public async getRCPAPIVersion(): Promise<number> {
        const response = await this.getProperty(SpinelPropertyId.RCP_API_VERSION);

        return readPropertyi(SpinelPropertyId.RCP_API_VERSION, response.payload);
    }

    public async getRCPMinHostAPIVersion(): Promise<number> {
        const response = await this.getProperty(SpinelPropertyId.RCP_MIN_HOST_API_VERSION);

        return readPropertyi(SpinelPropertyId.RCP_MIN_HOST_API_VERSION, response.payload);
    }

    /**
     * The CCA (clear-channel assessment) threshold.
     * NOTE: Currently not implemented in: ot-ti
     * @returns dBm (int8)
     */
    public async getPHYCCAThreshold(): Promise<number> {
        const response = await this.getProperty(SpinelPropertyId.PHY_CCA_THRESHOLD);

        return readPropertyc(SpinelPropertyId.PHY_CCA_THRESHOLD, response.payload);
    }

    /**
     * The CCA (clear-channel assessment) threshold.
     * Set to -128 to disable.
     * The value will be rounded down to a value that is supported by the underlying radio hardware.
     * NOTE: Currently not implemented in: ot-ti
     * @param ccaThreshold dBm (>= -128 and <= 127)
     */
    public async setPHYCCAThreshold(ccaThreshold: number): Promise<void> {
        await this.setProperty(writePropertyc(SpinelPropertyId.PHY_CCA_THRESHOLD, Math.min(Math.max(ccaThreshold, -128), 127)));
    }

    /**
     * The transmit power of the radio.
     * @returns dBm (int8)
     */
    public async getPHYTXPower(): Promise<number> {
        const response = await this.getProperty(SpinelPropertyId.PHY_TX_POWER);

        return readPropertyc(SpinelPropertyId.PHY_TX_POWER, response.payload);
    }

    /**
     * The transmit power of the radio.
     * The value will be rounded down to a value that is supported by the underlying radio hardware.
     * @param txPower dBm (>= -128 and <= 127)
     */
    public async setPHYTXPower(txPower: number): Promise<void> {
        await this.setProperty(writePropertyc(SpinelPropertyId.PHY_TX_POWER, Math.min(Math.max(txPower, -128), 127)));
    }

    /**
     * The current RSSI (Received signal strength indication) from the radio.
     * This value can be used in energy scans and for determining the ambient noise floor for the operating environment.
     * @returns dBm (int8)
     */
    public async getPHYRSSI(): Promise<number> {
        const response = await this.getProperty(SpinelPropertyId.PHY_RSSI);

        return readPropertyc(SpinelPropertyId.PHY_RSSI, response.payload);
    }

    /**
     * The radio receive sensitivity.
     * This value can be used as lower bound noise floor for link metrics computation.
     * @returns dBm (int8)
     */
    public async getPHYRXSensitivity(): Promise<number> {
        const response = await this.getProperty(SpinelPropertyId.PHY_RX_SENSITIVITY);

        return readPropertyc(SpinelPropertyId.PHY_RX_SENSITIVITY, response.payload);
    }

    /**
     * Start an energy scan.
     * Cannot be used after state is loaded or network is up.
     * @see https://datatracker.ietf.org/doc/html/draft-rquattle-spinel-unified#section-5.8.1
     * @see https://datatracker.ietf.org/doc/html/draft-rquattle-spinel-unified#section-5.8.10
     * @param channels List of channels to scan
     * @param period milliseconds per channel
     * @param txPower
     */
    public async startEnergyScan(channels: number[], period: number, txPower: number): Promise<void> {
        if (this.context.loaded || this.#networkUp) {
            return;
        }

        const radioRSSI = await this.getPHYRSSI();
        const rxSensitivity = await this.getPHYRXSensitivity();

        logger.info(`PHY state: rssi=${radioRSSI} rxSensitivity=${rxSensitivity}`, NS);

        await this.setProperty(writePropertyb(SpinelPropertyId.PHY_ENABLED, true));
        await this.setPHYTXPower(txPower);
        await this.setProperty(writePropertyb(SpinelPropertyId.MAC_RX_ON_WHEN_IDLE_MODE, true));
        await this.setProperty(writePropertyAC(SpinelPropertyId.MAC_SCAN_MASK, channels));
        await this.setProperty(writePropertyS(SpinelPropertyId.MAC_SCAN_PERIOD, period));
        await this.setProperty(writePropertyC(SpinelPropertyId.MAC_SCAN_STATE, 2 /* SCAN_STATE_ENERGY */));
    }

    public async stopEnergyScan(): Promise<void> {
        await this.setProperty(writePropertyS(SpinelPropertyId.MAC_SCAN_PERIOD, 100));
        await this.setProperty(writePropertyC(SpinelPropertyId.MAC_SCAN_STATE, 0 /* SCAN_STATE_IDLE */));
        await this.setProperty(writePropertyb(SpinelPropertyId.PHY_ENABLED, false));
    }

    /**
     * Start sniffing.
     * Cannot be used after state is loaded or network is up.
     * WARNING: This is expected to run in the "run-and-quit" pattern as it overrides the `onStreamRawFrame` function.
     * @param channel The channel to sniff on
     */
    public async startSniffer(channel: number): Promise<void> {
        if (this.context.loaded || this.#networkUp) {
            return;
        }

        await this.setProperty(writePropertyb(SpinelPropertyId.PHY_ENABLED, true));
        await this.setProperty(writePropertyC(SpinelPropertyId.PHY_CHAN, channel));
        // 0 => MAC_PROMISCUOUS_MODE_OFF" => Normal MAC filtering is in place.
        // 1 => MAC_PROMISCUOUS_MODE_NETWORK" => All MAC packets matching network are passed up the stack.
        // 2 => MAC_PROMISCUOUS_MODE_FULL" => All decoded MAC packets are passed up the stack.
        await this.setProperty(writePropertyC(SpinelPropertyId.MAC_PROMISCUOUS_MODE, 2));
        await this.setProperty(writePropertyb(SpinelPropertyId.MAC_RX_ON_WHEN_IDLE_MODE, true));
        await this.setProperty(writePropertyb(SpinelPropertyId.MAC_RAW_STREAM_ENABLED, true));

        // override `onStreamRawFrame` behavior for sniff
        this.onStreamRawFrame = async (payload, metadata) => {
            this.#onMACFrame(payload, metadata?.rssi);
            await Promise.resolve();
        };
    }

    public async stopSniffer(): Promise<void> {
        await this.setProperty(writePropertyC(SpinelPropertyId.MAC_PROMISCUOUS_MODE, 0));
        await this.setProperty(writePropertyb(SpinelPropertyId.PHY_ENABLED, false)); // first, avoids BUSY signal
        await this.setProperty(writePropertyb(SpinelPropertyId.MAC_RAW_STREAM_ENABLED, false));
    }

    // #endregion

    // #region Network Management

    //---- 05-3474-23 #2.5.4.6
    // Network Discovery, Get, and Set attributes (both requests and confirms) are mandatory
    // Zigbee Coordinator:
    //   - The NWK Formation request and confirm, the NWK Leave request, NWK Leave indication, NWK Leave confirm, NWK Join indication,
    //     NWK Permit Joining request, NWK Permit Joining confirm, NWK Route Discovery request, and NWK Route Discovery confirm SHALL be supported.
    //   - The NWK Direct Join request and NWK Direct Join confirm MAY be supported.
    //   - The NWK Join request and the NWK Join confirm SHALL NOT be supported.
    // NWK Sync request, indication and confirm plus NWK reset request and confirm plus NWK route discovery request and confirm SHALL be optional
    // reception of the NWK Network Status indication SHALL be supported, but no action is required

    get isNetworkUp(): boolean {
        return this.#networkUp;
    }

    /**
     * Set the Spinel properties required to start a 802.15.4 MAC network.
     *
     * Should be called after `start`.
     */
    public async formNetwork(): Promise<void> {
        logger.info("======== Network starting ========", NS);

        if (!this.context.loaded) {
            throw new Error("Cannot form network before state is loaded");
        }

        // TODO: sanity checks?
        await this.setProperty(writePropertyb(SpinelPropertyId.PHY_ENABLED, true));
        await this.setProperty(writePropertyC(SpinelPropertyId.PHY_CHAN, this.context.netParams.channel));

        // TODO: ?
        // try { await this.setPHYCCAThreshold(10); } catch (error) {}
        await this.setPHYTXPower(this.context.netParams.txPower);

        await this.setProperty(writePropertyE(SpinelPropertyId.MAC_15_4_LADDR, this.context.netParams.eui64));
        await this.setProperty(writePropertyS(SpinelPropertyId.MAC_15_4_SADDR, ZigbeeConsts.COORDINATOR_ADDRESS));
        await this.setProperty(writePropertyS(SpinelPropertyId.MAC_15_4_PANID, this.context.netParams.panId));

        await this.setProperty(writePropertyb(SpinelPropertyId.MAC_RX_ON_WHEN_IDLE_MODE, true));
        await this.setProperty(writePropertyb(SpinelPropertyId.MAC_RAW_STREAM_ENABLED, true));

        const txPower = await this.getPHYTXPower();
        const radioRSSI = await this.getPHYRSSI();
        this.context.rssiMin = await this.getPHYRXSensitivity();
        let ccaThreshold: number | undefined;

        try {
            ccaThreshold = await this.getPHYCCAThreshold();
        } catch (error) {
            logger.debug(() => `PHY_CCA_THRESHOLD: ${error}`, NS);
        }

        logger.info(
            `======== Network started (PHY: txPower=${txPower}dBm rssi=${radioRSSI}dBm rxSensitivity=${this.context.rssiMin}dBm ccaThreshold=${ccaThreshold}dBm) ========`,
            NS,
        );

        await this.startStack();

        this.#networkUp = true;
    }

    /**
     * Remove the current state file and clear all related tables.
     *
     * Will throw if state already loaded (should be called before `start`).
     */
    public async resetNetwork(): Promise<void> {
        logger.info("======== Network resetting ========", NS);

        if (this.context.loaded) {
            throw new Error("Cannot reset network after state already loaded");
        }

        await this.context.clear();

        logger.info("======== Network reset ========", NS);
    }

    /**
     * Start the components of the Zigbee stack
     */
    public async startStack(): Promise<void> {
        await this.context.start();
        await this.macHandler.start();
        await this.nwkHandler.start();
        await this.nwkGPHandler.start();
        await this.apsHandler.start();
    }

    /**
     * Stop the components of the Zigbee stack
     */
    public stopStack(): void {
        this.apsHandler.stop();
        this.nwkGPHandler.stop();
        this.nwkHandler.stop();
        this.macHandler.stop();
        this.context.stop();
    }

    // TODO: interference detection (& optionally auto channel changing)

    // #endregion

    // #region Driver

    public async waitForReset(): Promise<void> {
        await new Promise<SpinelFrame>((resolve, reject) => {
            this.#resetWaiter = {
                timer: setTimeout(reject.bind(this, new Error("Reset timeout after 5000ms")), 5000),
                resolve,
            };
        });
    }

    /**
     * Get the basic info from the RCP firmware and reset it.
     * @see https://datatracker.ietf.org/doc/html/draft-rquattle-spinel-unified#appendix-C.1
     *
     * Should be called before `formNetwork` but after `resetNetwork` (if needed)
     */
    public async start(): Promise<void> {
        logger.info("======== Driver starting ========", NS);
        await this.context.loadState();

        // flush
        this.transport.write(Buffer.from([HdlcReservedByte.FLAG]));

        // Example output:
        //   Protocol version: 4.3
        //   NCP version: SL-OPENTHREAD/2.5.2.0_GitHub-1fceb225b; EFR32; Mar 19 2025 13:45:44
        //   Interface type: 3
        //   RCP API version: 10
        //   RCP min host API version: 4

        // check the protocol version to see if it is supported
        [this.#protocolVersionMajor, this.#protocolVersionMinor] = await this.getProtocolVersion();
        logger.info(`Protocol version: ${this.#protocolVersionMajor}.${this.#protocolVersionMinor}`, NS);

        // check the NCP version to see if a firmware update may be necessary
        this.#ncpVersion = await this.getNCPVersion();
        logger.info(`NCP version: ${this.#ncpVersion}`, NS);

        // check interface type to make sure that it is what we expect
        this.#interfaceType = await this.getInterfaceType();
        logger.info(`Interface type: ${this.#interfaceType}`, NS);

        this.#rcpAPIVersion = await this.getRCPAPIVersion();
        logger.info(`RCP API version: ${this.#rcpAPIVersion}`, NS);

        this.#rcpMinHostAPIVersion = await this.getRCPMinHostAPIVersion();
        logger.info(`RCP min host API version: ${this.#rcpMinHostAPIVersion}`, NS);

        const waiter = this.waitForReset();

        await this.sendCommand(SpinelCommandId.RESET, Buffer.from([SpinelResetReason.STACK]), false);
        await waiter;

        logger.info("======== Driver started ========", NS);
    }

    public async stop(): Promise<void> {
        logger.info("======== Driver stopping ========", NS);

        const networkWasUp = this.#networkUp;
        // pre-emptive
        this.#networkUp = false;

        // TODO: clear all timeouts/intervals
        if (this.#resetWaiter?.timer) {
            clearTimeout(this.#resetWaiter.timer);
            this.#resetWaiter.timer = undefined;
            this.#resetWaiter = undefined;
        }

        this.stopStack();

        clearTimeout(this.#pendingChangeChannel);
        this.#pendingChangeChannel = undefined;

        for (const [, waiter] of this.#tidWaiters) {
            clearTimeout(waiter.timer);
            waiter.timer = undefined;
        }

        this.#tidWaiters.clear();
        // sends behind cleared waiters never settle, do not chain new ones to them
        this.#streamRawTail = undefined;

        if (networkWasUp) {
            // TODO: proper spinel/radio shutdown?
            await this.setProperty(writePropertyb(SpinelPropertyId.PHY_ENABLED, false));
            await this.setProperty(writePropertyb(SpinelPropertyId.MAC_RAW_STREAM_ENABLED, false));
        }

        if (this.context.loaded) {
            await this.context.saveState();
        }

        logger.info("======== Driver stopped ========", NS);
    }

    /**
     * Performs a STACK reset after resetting a few PHY/MAC properties to default.
     * If up, will stop network before.
     */
    public async resetStack(): Promise<void> {
        await this.setProperty(writePropertyC(SpinelPropertyId.MAC_SCAN_STATE, 0 /* SCAN_STATE_IDLE */));
        // await this.setProperty(writePropertyC(SpinelPropertyId.MAC_PROMISCUOUS_MODE, 0 /* MAC_PROMISCUOUS_MODE_OFF */));
        await this.setProperty(writePropertyb(SpinelPropertyId.PHY_ENABLED, false));
        await this.setProperty(writePropertyb(SpinelPropertyId.MAC_RAW_STREAM_ENABLED, false));

        if (this.#networkUp) {
            await this.stop();
        }

        const waiter = this.waitForReset();

        await this.sendCommand(SpinelCommandId.RESET, Buffer.from([SpinelResetReason.STACK]), false);
        await waiter;
    }

    /**
     * Performs a software reset into bootloader.
     * If up, will stop network before.
     */
    public async resetIntoBootloader(): Promise<void> {
        if (this.#networkUp) {
            await this.stop();
        }

        await this.sendCommand(SpinelCommandId.RESET, Buffer.from([SpinelResetReason.BOOTLOADER]), false);
    }

    // #endregion

    // #region Wrappers

    /**
     * Wraps Zigbee APS DATA sending for ZDO.
     * Throws if could not send.
     * @param payload
     * @param nwkDest16
     * @param nwkDest64
     * @param clusterId
     * @returns
     * - The APS counter of the sent frame.
     * - The ZDO counter of the sent frame.
     */
    public async sendZDO(payload: Buffer, nwkDest16: number, nwkDest64: bigint | undefined, clusterId: number): Promise<[number, number]> {
        if (nwkDest16 === ZigbeeConsts.COORDINATOR_ADDRESS || nwkDest64 === this.context.netParams.eui64) {
            throw new Error("Cannot send ZDO to coordinator");
        }

        // increment and set the ZDO sequence number in outgoing payload
        const zdoCounter = this.apsHandler.nextZDOSeqNum();
        payload[0] = zdoCounter;

        logger.debug(() => `===> ZDO[seqNum=${payload[0]} clusterId=${clusterId} nwkDst=${nwkDest16}:${nwkDest64}]`, NS);

        if (clusterId === ZigbeeConsts.NWK_UPDATE_REQUEST && nwkDest16 >= ZigbeeConsts.BCAST_DEFAULT && payload[5] === 0xfe) {
            // TODO: needs testing
            this.context.netParams.channel = convertMaskToChannels(payload.readUInt32LE(1))[0];
            this.context.netParams.nwkUpdateId = payload[6];

            // force saving after net params change
            await this.context.savePeriodicState();

            this.#pendingChangeChannel = setTimeout(
                this.setProperty.bind(this, writePropertyC(SpinelPropertyId.PHY_CHAN, this.context.netParams.channel)),
                ZigbeeConsts.BCAST_TIME_WINDOW,
            );
        }

        const apsCounter = await this.apsHandler.sendData(
            payload,
            ZigbeeNWKRouteDiscovery.SUPPRESS, // nwkDiscoverRoute
            nwkDest16, // nwkDest16
            nwkDest64, // nwkDest64
            nwkDest16 < ZigbeeConsts.BCAST_MIN ? ZigbeeAPSDeliveryMode.UNICAST : ZigbeeAPSDeliveryMode.BCAST, // apsDeliveryMode
            clusterId, // clusterId
            ZigbeeConsts.ZDO_PROFILE_ID, // profileId
            ZigbeeConsts.ZDO_ENDPOINT, // destEndpoint
            ZigbeeConsts.ZDO_ENDPOINT, // sourceEndpoint
            undefined, // group
        );

        return [apsCounter, zdoCounter];
    }

    /**
     * Wraps Zigbee APS DATA sending for unicast.
     * Throws if could not send.
     * @param payload
     * @param profileId
     * @param clusterId
     * @param dest16
     * @param dest64
     * @param destEp
     * @param sourceEp
     * @returns The APS counter of the sent frame.
     */
    public async sendUnicast(
        payload: Buffer,
        profileId: number,
        clusterId: number,
        dest16: number,
        dest64: bigint | undefined,
        destEp: number,
        sourceEp: number,
    ): Promise<number> {
        if (dest16 === ZigbeeConsts.COORDINATOR_ADDRESS || dest64 === this.context.netParams.eui64) {
            throw new Error("Cannot send unicast to coordinator");
        }

        return await this.apsHandler.sendData(
            payload,
            ZigbeeNWKRouteDiscovery.SUPPRESS, // nwkDiscoverRoute
            dest16, // nwkDest16
            dest64, // nwkDest64
            ZigbeeAPSDeliveryMode.UNICAST, // apsDeliveryMode
            clusterId, // clusterId
            profileId, // profileId
            destEp, // destEndpoint
            sourceEp, // sourceEndpoint
            undefined, // group
        );
    }

    /**
     * Wraps Zigbee APS DATA sending for groupcast.
     * Throws if could not send.
     * @param payload
     * @param profileId
     * @param clusterId
     * @param group The group to send to
     * @param destEp
     * @param sourceEp
     * @returns The APS counter of the sent frame.
     */
    public async sendGroupcast(payload: Buffer, profileId: number, clusterId: number, group: number, sourceEp: number): Promise<number> {
        return await this.apsHandler.sendData(
            payload,
            ZigbeeNWKRouteDiscovery.SUPPRESS, // nwkDiscoverRoute
            ZigbeeConsts.BCAST_RX_ON_WHEN_IDLE, // nwkDest16
            undefined, // nwkDest64
            ZigbeeAPSDeliveryMode.GROUP, // apsDeliveryMode
            clusterId, // clusterId
            profileId, // profileId
            undefined, // destEndpoint
            sourceEp, // sourceEndpoint
            group, // group
        );
    }

    /**
     * Wraps Zigbee APS DATA sending for broadcast.
     * Throws if could not send.
     * @param payload
     * @param profileId
     * @param clusterId
     * @param dest16 The broadcast address to send to [0xfff8..0xffff]
     * @param destEp
     * @param sourceEp
     * @returns The APS counter of the sent frame.
     */
    public async sendBroadcast(
        payload: Buffer,
        profileId: number,
        clusterId: number,
        dest16: number,
        destEp: number,
        sourceEp: number,
    ): Promise<number> {
        if (dest16 < ZigbeeConsts.BCAST_MIN || dest16 > ZigbeeConsts.BCAST_SLEEPY) {
            throw new Error("Invalid parameters");
        }

        return await this.apsHandler.sendData(
            payload,
            ZigbeeNWKRouteDiscovery.SUPPRESS, // nwkDiscoverRoute
            dest16, // nwkDest16
            undefined, // nwkDest64
            ZigbeeAPSDeliveryMode.BCAST, // apsDeliveryMode
            clusterId, // clusterId
            profileId, // profileId
            destEp, // destEndpoint
            sourceEp, // sourceEndpoint
            undefined, // group
        );
    }

    // #endregion
}
