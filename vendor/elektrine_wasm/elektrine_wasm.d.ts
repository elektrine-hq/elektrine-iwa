/* tslint:disable */
/* eslint-disable */

export function dispatch_enclave_rpc_wasm(request_json: string): string;

export function init_enclave(): void;

export function seal_cas_chunk_binary_wasm(epoch: number, cas_master_seed: Uint8Array | number[], account_uuid: Uint8Array | number[], chunk_id: Uint8Array | number[], chunk_index: number, plaintext: Uint8Array | number[]): Uint8Array;

export function seal_mailbox_hybrid_v4_binary_wasm(epoch: number, x25519_pk: Uint8Array | number[], mlkem768_ek: Uint8Array | number[], kind: string, floor: number, plaintext: Uint8Array | number[]): Uint8Array;

export function unseal_cas_chunk_binary_wasm(cas_master_seed: Uint8Array | number[], account_uuid: Uint8Array | number[], chunk_id: Uint8Array | number[], chunk_index: number, chunk_bytes: Uint8Array | number[]): Uint8Array;

export function unseal_mailbox_hybrid_v4_binary_wasm(x25519_sk: Uint8Array | number[], mlkem768_sk: Uint8Array | number[], blob: Uint8Array | number[], kind: string): Uint8Array;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly dispatch_enclave_rpc_wasm: (a: number, b: number) => [number, number];
    readonly init_enclave: () => void;
    readonly seal_cas_chunk_binary_wasm: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => [number, number];
    readonly seal_mailbox_hybrid_v4_binary_wasm: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => [number, number];
    readonly unseal_cas_chunk_binary_wasm: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number];
    readonly unseal_mailbox_hybrid_v4_binary_wasm: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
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
