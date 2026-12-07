/* tslint:disable */
/* eslint-disable */

export class InboundGroup {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Returns an object with plaintext (bytes) and index (ratchet position).
     */
    decrypt(message: string): any;
    firstKnownIndex(): number;
    static fromPickle(pickle: string, key: Uint8Array | number[]): InboundGroup;
    constructor(session_key: string);
    pickle(key: Uint8Array | number[]): string;
    sessionId(): string;
}

export class InboundResult {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    plaintext(): Uint8Array;
    session(): OlmSession;
}

export class MlsClient {
    free(): void;
    [Symbol.dispose](): void;
    addMembers(group_id: string, key_packages: string[]): any;
    clearPendingCommit(group_id: string): void;
    /**
     * A group bound to a conversation: `uid` is 32 lowercase hex characters, `host` the
     * conversation's server ("" for a server without federation).
     */
    createBoundGroup(group_id: string, suite: string, uid: string, host: string): void;
    createGroupWith(group_id: string, suite: string): void;
    createGroup(group_id: string): void;
    encrypt(group_id: string, plaintext: Uint8Array | number[]): string;
    epoch(group_id: string): bigint;
    exportSecret(group_id: string, label: string, length: number): Uint8Array;
    static fromSnapshot(bytes: Uint8Array | number[]): MlsClient;
    /**
     * `{uid, host}` for a bound group, null for one made without a binding. Throws if
     * the binding is malformed.
     */
    groupBinding(group_id: string): any;
    groupCiphersuite(group_id: string): string;
    /**
     * `admittedAt(epoch)` returns the array of {identity, signatureKey} the conversation
     * admits at the group's epoch; it may throw. Returns {groupId, epoch, refused}: the
     * group is stored only if `refused` is empty (see `mls::MlsClient::join_from_welcome`).
     */
    joinFromWelcome(welcome: string, admitted_at: (epoch: number) => Array<{identity: string, signatureKey: string}>): any;
    /**
     * Returns an object with commit and welcome (both base64 MLS messages).
     */
    keyPackageCiphersuite(key_package: string): string;
    keyPackageFor(suite: string): string;
    /**
     * `{ciphersuite, identity, signatureKey}` of a key package, after checking its signature.
     */
    keyPackageInfo(key_package: string): any;
    keyPackage(): string;
    members(group_id: string): any;
    mergePendingCommit(group_id: string): void;
    constructor(identity: string);
    /**
     * Returns an object with kind (message, commit, proposal, own, own-commit, refused), plaintext,
     * sender and sender_key when it is a message, and for refused the leaves that were not admitted.
     * `admitted` is an array of {identity, signatureKey}: the only leaves a commit may add
     * or replace, and the only leaves an application message is read from. Anything else
     * is refused and leaves the group as it was.
     */
    process(group_id: string, message: string, admitted: any): any;
    removeMembers(group_id: string, leaf_indexes: Uint32Array | number[]): any;
    selfUpdate(group_id: string): any;
    signaturePublicKey(): string;
    snapshot(): Uint8Array;
}

export class OlmAccount {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Returns a result holding the decrypted first message and a session handle; take the session once.
     */
    createInboundSession(their_identity_key: string, prekey_message: string): InboundResult;
    createOutboundSession(their_identity_key: string, their_one_time_key: string): OlmSession;
    static fromPickle(pickle: string, key: Uint8Array | number[]): OlmAccount;
    generateOneTimeKeys(count: number): void;
    identityKeys(): any;
    markKeysAsPublished(): void;
    maxOneTimeKeys(): number;
    constructor();
    oneTimeKeys(): any;
    pickle(key: Uint8Array | number[]): string;
    sign(message: Uint8Array | number[]): string;
}

export class OlmSession {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    decrypt(kind: number, body: string): Uint8Array;
    /**
     * Returns an object with kind (0 pre-key, 1 normal) and body (base64).
     */
    encrypt(plaintext: Uint8Array | number[]): any;
    static fromPickle(pickle: string, key: Uint8Array | number[]): OlmSession;
    hasReceivedMessage(): boolean;
    pickle(key: Uint8Array | number[]): string;
    sessionId(): string;
}

export class OutboundGroupSession {
    free(): void;
    [Symbol.dispose](): void;
    encrypt(plaintext: Uint8Array | number[]): string;
    static fromPickle(pickle: string, key: Uint8Array | number[]): OutboundGroupSession;
    messageIndex(): number;
    constructor();
    pickle(key: Uint8Array | number[]): string;
    sessionId(): string;
    sessionKey(): string;
}

export function ciphersuiteName(): string;

/**
 * Open a version 1 object for `purpose` with the key pair derived from `ikm`; throws otherwise.
 */
export function pqOpen(ikm: Uint8Array | number[], purpose: number, sealed: Uint8Array | number[]): Uint8Array;

/**
 * X-Wing public key for 32 bytes of key material (see `pq_seal`).
 */
export function pqPublicKey(ikm: Uint8Array | number[]): Uint8Array;

/**
 * HPKE (X-Wing, HKDF-SHA256, ChaCha20-Poly1305) seal for one purpose (1 history, 2 backup).
 */
export function pqSeal(public_key: Uint8Array | number[], purpose: number, plaintext: Uint8Array | number[]): Uint8Array;

/**
 * The seal version an object claims (0 when it carries no post-quantum header).
 */
export function pqVersion(sealed: Uint8Array | number[]): number;

/**
 * Ciphersuites this build can create groups for, most preferred first.
 */
export function supportedCiphersuites(): string[];

export function verifyEd25519(public_key: string, message: Uint8Array | number[], signature: string): boolean;

export function version(): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_inboundgroup_free: (a: number, b: number) => void;
    readonly __wbg_inboundresult_free: (a: number, b: number) => void;
    readonly __wbg_mlsclient_free: (a: number, b: number) => void;
    readonly __wbg_olmaccount_free: (a: number, b: number) => void;
    readonly __wbg_olmsession_free: (a: number, b: number) => void;
    readonly __wbg_outboundgroupsession_free: (a: number, b: number) => void;
    readonly ciphersuiteName: () => [number, number];
    readonly inboundgroup_decrypt: (a: number, b: number, c: number) => [number, number, number];
    readonly inboundgroup_firstKnownIndex: (a: number) => number;
    readonly inboundgroup_fromPickle: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly inboundgroup_new: (a: number, b: number) => [number, number, number];
    readonly inboundgroup_pickle: (a: number, b: number, c: number) => [number, number, number, number];
    readonly inboundgroup_sessionId: (a: number) => [number, number];
    readonly inboundresult_plaintext: (a: number) => [number, number];
    readonly inboundresult_session: (a: number) => [number, number, number];
    readonly mlsclient_addMembers: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly mlsclient_clearPendingCommit: (a: number, b: number, c: number) => [number, number];
    readonly mlsclient_createBoundGroup: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number];
    readonly mlsclient_createGroup: (a: number, b: number, c: number) => [number, number];
    readonly mlsclient_createGroupWith: (a: number, b: number, c: number, d: number, e: number) => [number, number];
    readonly mlsclient_encrypt: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly mlsclient_epoch: (a: number, b: number, c: number) => [bigint, number, number];
    readonly mlsclient_exportSecret: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly mlsclient_fromSnapshot: (a: number, b: number) => [number, number, number];
    readonly mlsclient_groupBinding: (a: number, b: number, c: number) => [number, number, number];
    readonly mlsclient_groupCiphersuite: (a: number, b: number, c: number) => [number, number, number, number];
    readonly mlsclient_joinFromWelcome: (a: number, b: number, c: number, d: any) => [number, number, number];
    readonly mlsclient_keyPackage: (a: number) => [number, number, number, number];
    readonly mlsclient_keyPackageCiphersuite: (a: number, b: number, c: number) => [number, number, number, number];
    readonly mlsclient_keyPackageFor: (a: number, b: number, c: number) => [number, number, number, number];
    readonly mlsclient_keyPackageInfo: (a: number, b: number, c: number) => [number, number, number];
    readonly mlsclient_members: (a: number, b: number, c: number) => [number, number, number];
    readonly mlsclient_mergePendingCommit: (a: number, b: number, c: number) => [number, number];
    readonly mlsclient_new: (a: number, b: number) => [number, number, number];
    readonly mlsclient_process: (a: number, b: number, c: number, d: number, e: number, f: any) => [number, number, number];
    readonly mlsclient_removeMembers: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly mlsclient_selfUpdate: (a: number, b: number, c: number) => [number, number, number];
    readonly mlsclient_signaturePublicKey: (a: number) => [number, number];
    readonly mlsclient_snapshot: (a: number) => [number, number, number, number];
    readonly olmaccount_createInboundSession: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly olmaccount_createOutboundSession: (a: number, b: number, c: number, d: number, e: number) => [number, number, number];
    readonly olmaccount_fromPickle: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly olmaccount_generateOneTimeKeys: (a: number, b: number) => void;
    readonly olmaccount_identityKeys: (a: number) => [number, number, number];
    readonly olmaccount_markKeysAsPublished: (a: number) => void;
    readonly olmaccount_maxOneTimeKeys: (a: number) => number;
    readonly olmaccount_new: () => number;
    readonly olmaccount_oneTimeKeys: (a: number) => [number, number, number];
    readonly olmaccount_pickle: (a: number, b: number, c: number) => [number, number, number, number];
    readonly olmaccount_sign: (a: number, b: number, c: number) => [number, number];
    readonly olmsession_decrypt: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly olmsession_encrypt: (a: number, b: number, c: number) => [number, number, number];
    readonly olmsession_fromPickle: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly olmsession_hasReceivedMessage: (a: number) => number;
    readonly olmsession_pickle: (a: number, b: number, c: number) => [number, number, number, number];
    readonly olmsession_sessionId: (a: number) => [number, number];
    readonly outboundgroupsession_encrypt: (a: number, b: number, c: number) => [number, number];
    readonly outboundgroupsession_fromPickle: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly outboundgroupsession_messageIndex: (a: number) => number;
    readonly outboundgroupsession_new: () => number;
    readonly outboundgroupsession_pickle: (a: number, b: number, c: number) => [number, number, number, number];
    readonly outboundgroupsession_sessionId: (a: number) => [number, number];
    readonly outboundgroupsession_sessionKey: (a: number) => [number, number];
    readonly pqOpen: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly pqPublicKey: (a: number, b: number) => [number, number, number, number];
    readonly pqSeal: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly pqVersion: (a: number, b: number) => number;
    readonly supportedCiphersuites: () => [number, number];
    readonly verifyEd25519: (a: number, b: number, c: number, d: number, e: number, f: number) => number;
    readonly version: () => [number, number];
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __externref_drop_slice: (a: number, b: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
