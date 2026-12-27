#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>


typedef struct RustBuffer
{
    int64_t capacity;
    int64_t len;
    uint8_t *_Nullable data;
} RustBuffer;

typedef struct ForeignBytes
{
    int32_t len;
    const uint8_t *_Nullable data;
} ForeignBytes;

typedef struct UniffiRustCallStatus {
  int8_t code;
  RustBuffer errorBuf;
} UniffiRustCallStatus;

// Public interface members begin here.


// Contains loading, initialization code,
// and the FFI Function declarations.

typedef void (*UniffiRustFutureContinuationCallback)(int64_t, int8_t
    );

typedef void (*UniffiForeignFutureFree)(int64_t
    );

typedef void (*UniffiCallbackInterfaceFree)(int64_t
    );

typedef struct UniffiForeignFuture {
    int64_t handle;
    UniffiForeignFutureFree free;
} UniffiForeignFuture;

typedef struct UniffiForeignFutureStructU8 {
    int8_t returnValue;
    UniffiRustCallStatus callStatus;
} UniffiForeignFutureStructU8;

typedef void (*UniffiForeignFutureCompleteU8)(int64_t, UniffiForeignFutureStructU8
    );

typedef struct UniffiForeignFutureStructI8 {
    int8_t returnValue;
    UniffiRustCallStatus callStatus;
} UniffiForeignFutureStructI8;

typedef void (*UniffiForeignFutureCompleteI8)(int64_t, UniffiForeignFutureStructI8
    );

typedef struct UniffiForeignFutureStructU16 {
    int16_t returnValue;
    UniffiRustCallStatus callStatus;
} UniffiForeignFutureStructU16;

typedef void (*UniffiForeignFutureCompleteU16)(int64_t, UniffiForeignFutureStructU16
    );

typedef struct UniffiForeignFutureStructI16 {
    int16_t returnValue;
    UniffiRustCallStatus callStatus;
} UniffiForeignFutureStructI16;

typedef void (*UniffiForeignFutureCompleteI16)(int64_t, UniffiForeignFutureStructI16
    );

typedef struct UniffiForeignFutureStructU32 {
    int32_t returnValue;
    UniffiRustCallStatus callStatus;
} UniffiForeignFutureStructU32;

typedef void (*UniffiForeignFutureCompleteU32)(int64_t, UniffiForeignFutureStructU32
    );

typedef struct UniffiForeignFutureStructI32 {
    int32_t returnValue;
    UniffiRustCallStatus callStatus;
} UniffiForeignFutureStructI32;

typedef void (*UniffiForeignFutureCompleteI32)(int64_t, UniffiForeignFutureStructI32
    );

typedef struct UniffiForeignFutureStructU64 {
    int64_t returnValue;
    UniffiRustCallStatus callStatus;
} UniffiForeignFutureStructU64;

typedef void (*UniffiForeignFutureCompleteU64)(int64_t, UniffiForeignFutureStructU64
    );

typedef struct UniffiForeignFutureStructI64 {
    int64_t returnValue;
    UniffiRustCallStatus callStatus;
} UniffiForeignFutureStructI64;

typedef void (*UniffiForeignFutureCompleteI64)(int64_t, UniffiForeignFutureStructI64
    );

typedef struct UniffiForeignFutureStructF32 {
    float returnValue;
    UniffiRustCallStatus callStatus;
} UniffiForeignFutureStructF32;

typedef void (*UniffiForeignFutureCompleteF32)(int64_t, UniffiForeignFutureStructF32
    );

typedef struct UniffiForeignFutureStructF64 {
    double returnValue;
    UniffiRustCallStatus callStatus;
} UniffiForeignFutureStructF64;

typedef void (*UniffiForeignFutureCompleteF64)(int64_t, UniffiForeignFutureStructF64
    );

typedef struct UniffiForeignFutureStructPointer {
    void * returnValue;
    UniffiRustCallStatus callStatus;
} UniffiForeignFutureStructPointer;

typedef void (*UniffiForeignFutureCompletePointer)(int64_t, UniffiForeignFutureStructPointer
    );

typedef struct UniffiForeignFutureStructRustBuffer {
    RustBuffer returnValue;
    UniffiRustCallStatus callStatus;
} UniffiForeignFutureStructRustBuffer;

typedef void (*UniffiForeignFutureCompleteRustBuffer)(int64_t, UniffiForeignFutureStructRustBuffer
    );

typedef struct UniffiForeignFutureStructVoid {
    UniffiRustCallStatus callStatus;
} UniffiForeignFutureStructVoid;

typedef void (*UniffiForeignFutureCompleteVoid)(int64_t, UniffiForeignFutureStructVoid
    );

typedef void (*UniffiCallbackInterfaceZkProgressMethod0)(int64_t, RustBuffer, int32_t, int32_t, void *, 
        UniffiRustCallStatus *_Nonnull uniffiCallStatus
    );

typedef void (*UniffiCallbackInterfaceZkTlsChannelMethod0)(int64_t, RustBuffer, void *, 
        UniffiRustCallStatus *_Nonnull uniffiCallStatus
    );

typedef void (*UniffiCallbackInterfaceZkTlsChannelMethod1)(int64_t, RustBuffer *, 
        UniffiRustCallStatus *_Nonnull uniffiCallStatus
    );

typedef void (*UniffiCallbackInterfaceZkTlsChannelMethod2)(int64_t, void *, 
        UniffiRustCallStatus *_Nonnull uniffiCallStatus
    );

typedef void (*UniffiCallbackInterfaceZkTlsReceiptIssuerMethod0)(int64_t, RustBuffer, RustBuffer, RustBuffer *, 
        UniffiRustCallStatus *_Nonnull uniffiCallStatus
    );

typedef void (*UniffiCallbackInterfaceZkTlsRevealChooserMethod0)(int64_t, RustBuffer, RustBuffer *, 
        UniffiRustCallStatus *_Nonnull uniffiCallStatus
    );

typedef struct UniffiVTableCallbackInterfaceZkProgress {
    UniffiCallbackInterfaceZkProgressMethod0 onProgress;
    UniffiCallbackInterfaceFree uniffiFree;
} UniffiVTableCallbackInterfaceZkProgress;

typedef struct UniffiVTableCallbackInterfaceZkTlsChannel {
    UniffiCallbackInterfaceZkTlsChannelMethod0 send;
    UniffiCallbackInterfaceZkTlsChannelMethod1 receive;
    UniffiCallbackInterfaceZkTlsChannelMethod2 close;
    UniffiCallbackInterfaceFree uniffiFree;
} UniffiVTableCallbackInterfaceZkTlsChannel;

typedef struct UniffiVTableCallbackInterfaceZkTlsReceiptIssuer {
    UniffiCallbackInterfaceZkTlsReceiptIssuerMethod0 issue;
    UniffiCallbackInterfaceFree uniffiFree;
} UniffiVTableCallbackInterfaceZkTlsReceiptIssuer;

typedef struct UniffiVTableCallbackInterfaceZkTlsRevealChooser {
    UniffiCallbackInterfaceZkTlsRevealChooserMethod0 choose;
    UniffiCallbackInterfaceFree uniffiFree;
} UniffiVTableCallbackInterfaceZkTlsRevealChooser;

void * uniffi_diw_zk_fn_clone_blecentral(void * ptr, UniffiRustCallStatus *_Nonnull out_status
);
void uniffi_diw_zk_fn_free_blecentral(void * ptr, UniffiRustCallStatus *_Nonnull out_status
);
void uniffi_diw_zk_fn_method_blecentral_connect(void * ptr, int32_t timeoutMs, UniffiRustCallStatus *_Nonnull out_status
);
void uniffi_diw_zk_fn_method_blecentral_disconnect(void * ptr, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_method_blecentral_discover(void * ptr, int32_t timeoutMs, UniffiRustCallStatus *_Nonnull out_status
);
int8_t uniffi_diw_zk_fn_method_blecentral_is_connected(void * ptr, UniffiRustCallStatus *_Nonnull out_status
);
int16_t uniffi_diw_zk_fn_method_blecentral_mtu(void * ptr, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_method_blecentral_next_event(void * ptr, int32_t timeoutMs, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_method_blecentral_read(void * ptr, RustBuffer service, RustBuffer characteristic, int32_t timeoutMs, UniffiRustCallStatus *_Nonnull out_status
);
int8_t uniffi_diw_zk_fn_method_blecentral_scan(void * ptr, RustBuffer service, int32_t timeoutMs, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_method_blecentral_state(void * ptr, UniffiRustCallStatus *_Nonnull out_status
);
void uniffi_diw_zk_fn_method_blecentral_stop_scan(void * ptr, UniffiRustCallStatus *_Nonnull out_status
);
void uniffi_diw_zk_fn_method_blecentral_subscribe(void * ptr, RustBuffer service, RustBuffer characteristic, int32_t timeoutMs, UniffiRustCallStatus *_Nonnull out_status
);
void uniffi_diw_zk_fn_method_blecentral_write(void * ptr, RustBuffer service, RustBuffer characteristic, RustBuffer value, int8_t withResponse, int32_t timeoutMs, UniffiRustCallStatus *_Nonnull out_status
);
void * uniffi_diw_zk_fn_clone_camerastream(void * ptr, UniffiRustCallStatus *_Nonnull out_status
);
void uniffi_diw_zk_fn_free_camerastream(void * ptr, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_method_camerastream_frame(void * ptr, int32_t timeoutMs, UniffiRustCallStatus *_Nonnull out_status
);
void uniffi_diw_zk_fn_method_camerastream_stop(void * ptr, UniffiRustCallStatus *_Nonnull out_status
);
void * uniffi_diw_zk_fn_clone_zkcanceltoken(void * ptr, UniffiRustCallStatus *_Nonnull out_status
);
void uniffi_diw_zk_fn_free_zkcanceltoken(void * ptr, UniffiRustCallStatus *_Nonnull out_status
);
void * uniffi_diw_zk_fn_constructor_zkcanceltoken_new(UniffiRustCallStatus *_Nonnull out_status
    
);
void uniffi_diw_zk_fn_method_zkcanceltoken_cancel(void * ptr, UniffiRustCallStatus *_Nonnull out_status
);
void * uniffi_diw_zk_fn_clone_zkpassportproofsession(void * ptr, UniffiRustCallStatus *_Nonnull out_status
);
void uniffi_diw_zk_fn_free_zkpassportproofsession(void * ptr, UniffiRustCallStatus *_Nonnull out_status
);
void * uniffi_diw_zk_fn_constructor_zkpassportproofsession_new(RustBuffer configJson, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_method_zkpassportproofsession_next(void * ptr, UniffiRustCallStatus *_Nonnull out_status
);
void uniffi_diw_zk_fn_method_zkpassportproofsession_provide(void * ptr, RustBuffer id, RustBuffer data, UniffiRustCallStatus *_Nonnull out_status
);
void uniffi_diw_zk_fn_init_callback_vtable_zkprogress(UniffiVTableCallbackInterfaceZkProgress const * vtable
);
void uniffi_diw_zk_fn_init_callback_vtable_zktlschannel(UniffiVTableCallbackInterfaceZkTlsChannel const * vtable
);
void uniffi_diw_zk_fn_init_callback_vtable_zktlsreceiptissuer(UniffiVTableCallbackInterfaceZkTlsReceiptIssuer const * vtable
);
void uniffi_diw_zk_fn_init_callback_vtable_zktlsrevealchooser(UniffiVTableCallbackInterfaceZkTlsRevealChooser const * vtable
);
RustBuffer uniffi_diw_zk_fn_func_bbs_blind_proof_gen(RustBuffer publicKeyBytes, RustBuffer signature, RustBuffer header, RustBuffer presentationHeader, RustBuffer messages, RustBuffer committedMessages, RustBuffer disclosedIndexes, RustBuffer secretProverBlind, UniffiRustCallStatus *_Nonnull out_status
);
int8_t uniffi_diw_zk_fn_func_bbs_blind_proof_verify(RustBuffer publicKeyBytes, RustBuffer proofBytes, RustBuffer header, RustBuffer presentationHeader, int64_t lengthMessages, RustBuffer disclosedMessages, RustBuffer disclosedIndexes, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_bbs_blind_sign(RustBuffer secretKeyBytes, RustBuffer publicKeyBytes, RustBuffer commitmentWithProof, RustBuffer header, RustBuffer messages, UniffiRustCallStatus *_Nonnull out_status
);
int8_t uniffi_diw_zk_fn_func_bbs_blind_verify(RustBuffer publicKeyBytes, RustBuffer signature, RustBuffer header, RustBuffer messages, RustBuffer committedMessages, RustBuffer secretProverBlind, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_bbs_commit(RustBuffer committedMessages, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_bbs_generate_key_pair(RustBuffer keyMaterial, RustBuffer keyInfo, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_bbs_nym_commit(RustBuffer committedMessages, RustBuffer proverNym, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_bbs_nym_finalize(RustBuffer publicKeyBytes, RustBuffer signature, RustBuffer header, RustBuffer messages, RustBuffer committedMessages, RustBuffer proverNym, RustBuffer signerNymEntropy, RustBuffer secretProverBlind, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_bbs_nym_proof_gen(RustBuffer publicKeyBytes, RustBuffer signature, RustBuffer header, RustBuffer presentationHeader, RustBuffer nymSecretBytes, RustBuffer contextId, RustBuffer messages, RustBuffer committedMessages, RustBuffer disclosedIndexes, RustBuffer secretProverBlind, UniffiRustCallStatus *_Nonnull out_status
);
int8_t uniffi_diw_zk_fn_func_bbs_nym_proof_verify(RustBuffer publicKeyBytes, RustBuffer proofBytes, RustBuffer header, RustBuffer presentationHeader, RustBuffer pseudonym, RustBuffer contextId, int64_t lengthMessages, RustBuffer disclosedMessages, RustBuffer disclosedIndexes, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_bbs_nym_sign(RustBuffer secretKeyBytes, RustBuffer publicKeyBytes, RustBuffer commitmentWithProof, RustBuffer header, RustBuffer signerNymEntropy, RustBuffer messages, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_bbs_proof_gen(RustBuffer publicKeyBytes, RustBuffer signature, RustBuffer header, RustBuffer presentationHeader, RustBuffer messages, RustBuffer disclosedIndexes, UniffiRustCallStatus *_Nonnull out_status
);
int8_t uniffi_diw_zk_fn_func_bbs_proof_verify(RustBuffer publicKeyBytes, RustBuffer proofBytes, RustBuffer header, RustBuffer presentationHeader, RustBuffer disclosedMessages, RustBuffer disclosedIndexes, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_bbs_public_key(RustBuffer secretKeyBytes, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_bbs_random_scalar(UniffiRustCallStatus *_Nonnull out_status
    
);
RustBuffer uniffi_diw_zk_fn_func_bbs_sign(RustBuffer secretKeyBytes, RustBuffer publicKeyBytes, RustBuffer header, RustBuffer messages, UniffiRustCallStatus *_Nonnull out_status
);
int8_t uniffi_diw_zk_fn_func_bbs_verify(RustBuffer publicKeyBytes, RustBuffer signature, RustBuffer header, RustBuffer messages, UniffiRustCallStatus *_Nonnull out_status
);
void * uniffi_diw_zk_fn_func_ble_central_open(UniffiRustCallStatus *_Nonnull out_status
    
);
RustBuffer uniffi_diw_zk_fn_func_brotli_decode(RustBuffer data, int64_t limit, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_c2pa_fetch(RustBuffer url, RustBuffer options, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_camera_list(UniffiRustCallStatus *_Nonnull out_status
    
);
void * uniffi_diw_zk_fn_func_camera_open(int32_t index, int32_t width, int32_t height, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_create_age_prepare_input(RustBuffer documentsPath, RustBuffer sdJwt, RustBuffer issuerKeyX, RustBuffer issuerKeyY, UniffiRustCallStatus *_Nonnull out_status
);
void uniffi_diw_zk_fn_func_create_age_show_input(RustBuffer documentsPath, RustBuffer nonce, RustBuffer deviceSignature, RustBuffer claimName, int8_t claimFormat, int64_t cutoff, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_crypto_aes_gcm(int8_t encrypt, RustBuffer key, RustBuffer nonce, RustBuffer aad, RustBuffer data, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_crypto_block_cipher(RustBuffer cipher, RustBuffer mode, int8_t encrypt, RustBuffer key, RustBuffer iv, RustBuffer data, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_crypto_digest(RustBuffer algorithm, RustBuffer data, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_crypto_ec_multiply(RustBuffer curve, RustBuffer scalar, RustBuffer point, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_crypto_ec_public_key(RustBuffer curve, RustBuffer scalar, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_crypto_ec_uncompress(RustBuffer curve, RustBuffer point, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_crypto_ecdsa_sign(RustBuffer curve, RustBuffer scalar, RustBuffer hash, UniffiRustCallStatus *_Nonnull out_status
);
int8_t uniffi_diw_zk_fn_func_crypto_ecdsa_verify(RustBuffer curve, RustBuffer point, RustBuffer hash, RustBuffer signature, UniffiRustCallStatus *_Nonnull out_status
);
int8_t uniffi_diw_zk_fn_func_crypto_ed25519_verify(RustBuffer publicKey, RustBuffer message, RustBuffer signature, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_crypto_ml_dsa_sign(int32_t level, RustBuffer seed, RustBuffer message, int8_t sign, UniffiRustCallStatus *_Nonnull out_status
);
int8_t uniffi_diw_zk_fn_func_crypto_ml_dsa_verify(int32_t level, RustBuffer publicKey, RustBuffer message, RustBuffer signature, UniffiRustCallStatus *_Nonnull out_status
);
int8_t uniffi_diw_zk_fn_func_crypto_rsa_pkcs1_verify(RustBuffer modulus, RustBuffer exponent, RustBuffer digest, RustBuffer hash, RustBuffer signature, UniffiRustCallStatus *_Nonnull out_status
);
int8_t uniffi_diw_zk_fn_func_crypto_rsa_pss_verify(RustBuffer modulus, RustBuffer exponent, RustBuffer digest, RustBuffer mgfDigest, int32_t saltLength, RustBuffer hash, RustBuffer signature, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_crypto_secp256k1_recover(RustBuffer hash, RustBuffer signature, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_crypto_sm2_sign(RustBuffer scalar, RustBuffer id, RustBuffer message, UniffiRustCallStatus *_Nonnull out_status
);
int8_t uniffi_diw_zk_fn_func_crypto_sm2_verify(RustBuffer point, RustBuffer id, RustBuffer message, RustBuffer signature, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_file_gunzip(RustBuffer source, RustBuffer target, int64_t limit, void * cancel, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_file_sha256(RustBuffer path, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_generate_shared_blinds(RustBuffer documentsPath, void * cancel, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_jpeg2000_decode(RustBuffer data, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_native_info(UniffiRustCallStatus *_Nonnull out_status
    
);
RustBuffer uniffi_diw_zk_fn_func_oprf_blind(RustBuffer query, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_oprf_evaluate(RustBuffer secret, RustBuffer requestJson, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_oprf_finalize(RustBuffer requestJson, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_oprf_public_key(RustBuffer secret, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_oprf_public_key_hash(RustBuffer pkJson, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_pgp_certificates(RustBuffer data, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_pgp_certifications(RustBuffer certificate, RustBuffer issuer, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_pgp_decrypt(RustBuffer message, int8_t algorithm, RustBuffer key, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_pgp_encrypt(RustBuffer data, RustBuffer fileName, RustBuffer recipients, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_pgp_first_packet(RustBuffer data, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_pgp_literal(RustBuffer message, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_pgp_merge(RustBuffer old, RustBuffer update, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_pgp_read(RustBuffer data, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_pgp_verify(RustBuffer certificate, RustBuffer fingerprint, RustBuffer signature, RustBuffer content, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_pgp_verify_key_body(RustBuffer keyBody, RustBuffer data, RustBuffer signature, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_prove_jwt(RustBuffer documentsPath, void * cancel, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_prove_show(RustBuffer documentsPath, void * cancel, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_read_public_signals(RustBuffer documentsPath, void * cancel, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_reblind_jwt(RustBuffer documentsPath, void * cancel, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_reblind_show(RustBuffer documentsPath, void * cancel, UniffiRustCallStatus *_Nonnull out_status
);
int8_t uniffi_diw_zk_fn_func_self_test(UniffiRustCallStatus *_Nonnull out_status
    
);
RustBuffer uniffi_diw_zk_fn_func_tls_fetch(RustBuffer host, int16_t port, RustBuffer request, int64_t maxRecv, RustBuffer extraRoots, int64_t timeoutMillis, UniffiRustCallStatus *_Nonnull out_status
);
int8_t uniffi_diw_zk_fn_func_ultrahonk_verify(int8_t legacy, RustBuffer vk, RustBuffer proof, RustBuffer publicInputs, RustBuffer crsDir, UniffiRustCallStatus *_Nonnull out_status
);
int8_t uniffi_diw_zk_fn_func_verify_age_presentation(RustBuffer documentsPath, RustBuffer nonce, RustBuffer claimName, int8_t claimFormat, int64_t cutoff, RustBuffer expectedIssuerKeyX, RustBuffer expectedIssuerKeyY, void * cancel, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_xml_parse(RustBuffer text, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zkpassport_certificates(RustBuffer packageJson, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zkpassport_circuit_root(RustBuffer manifestJson, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zkpassport_facematch_circuits(UniffiRustCallStatus *_Nonnull out_status
    
);
RustBuffer uniffi_diw_zk_fn_func_zkpassport_facematch_inputs(RustBuffer requestJson, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zkpassport_facematch_nonce(RustBuffer requestJson, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zkpassport_facematch_statement(RustBuffer requestJson, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zkpassport_inspect(RustBuffer proofsJson, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zkpassport_integrity_key_hash(RustBuffer key, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zkpassport_legacy_backend(RustBuffer library, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zkpassport_plan(RustBuffer requestJson, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zkpassport_prove(RustBuffer commandJson, RustBuffer vkeyHash, RustBuffer crsDir, void * cancel, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zkpassport_verify(RustBuffer requestJson, RustBuffer crsDir, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zkpassport_verify_legacy(RustBuffer requestJson, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zkpdf_check(RustBuffer input, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zkpdf_policy(RustBuffer spec, RustBuffer bundle, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zkpdf_prove(RustBuffer input, void * cancel, int64_t progress, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zkpdf_verify(RustBuffer spec, RustBuffer bundle, RustBuffer assetsDir, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zktls_prove(int64_t channel, RustBuffer request, int64_t choose, void * cancel, RustBuffer requestHash, RustBuffer verifierStaticPublic, RustBuffer extraRootsDer, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zktls_verify(int64_t channel, RustBuffer expectedHost, int16_t port, int32_t maxSent, int32_t maxRecv, RustBuffer mode, void * cancel, RustBuffer requestHash, RustBuffer verifierStaticPrivate, RustBuffer extraRootsDer, int64_t issuer, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zlib_compress(RustBuffer data, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer uniffi_diw_zk_fn_func_zlib_decompress(RustBuffer data, int64_t limit, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer ffi_diw_zk_rustbuffer_alloc(int64_t size, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer ffi_diw_zk_rustbuffer_from_bytes(ForeignBytes bytes, UniffiRustCallStatus *_Nonnull out_status
);
void ffi_diw_zk_rustbuffer_free(RustBuffer buf, UniffiRustCallStatus *_Nonnull out_status
);
RustBuffer ffi_diw_zk_rustbuffer_reserve(RustBuffer buf, int64_t additional, UniffiRustCallStatus *_Nonnull out_status
);
void ffi_diw_zk_rust_future_poll_u8(int64_t handle, UniffiRustFutureContinuationCallback callback, int64_t callbackData
);
void ffi_diw_zk_rust_future_cancel_u8(int64_t handle
);
void ffi_diw_zk_rust_future_free_u8(int64_t handle
);
int8_t ffi_diw_zk_rust_future_complete_u8(int64_t handle, UniffiRustCallStatus *_Nonnull out_status
);
void ffi_diw_zk_rust_future_poll_i8(int64_t handle, UniffiRustFutureContinuationCallback callback, int64_t callbackData
);
void ffi_diw_zk_rust_future_cancel_i8(int64_t handle
);
void ffi_diw_zk_rust_future_free_i8(int64_t handle
);
int8_t ffi_diw_zk_rust_future_complete_i8(int64_t handle, UniffiRustCallStatus *_Nonnull out_status
);
void ffi_diw_zk_rust_future_poll_u16(int64_t handle, UniffiRustFutureContinuationCallback callback, int64_t callbackData
);
void ffi_diw_zk_rust_future_cancel_u16(int64_t handle
);
void ffi_diw_zk_rust_future_free_u16(int64_t handle
);
int16_t ffi_diw_zk_rust_future_complete_u16(int64_t handle, UniffiRustCallStatus *_Nonnull out_status
);
void ffi_diw_zk_rust_future_poll_i16(int64_t handle, UniffiRustFutureContinuationCallback callback, int64_t callbackData
);
void ffi_diw_zk_rust_future_cancel_i16(int64_t handle
);
void ffi_diw_zk_rust_future_free_i16(int64_t handle
);
int16_t ffi_diw_zk_rust_future_complete_i16(int64_t handle, UniffiRustCallStatus *_Nonnull out_status
);
void ffi_diw_zk_rust_future_poll_u32(int64_t handle, UniffiRustFutureContinuationCallback callback, int64_t callbackData
);
void ffi_diw_zk_rust_future_cancel_u32(int64_t handle
);
void ffi_diw_zk_rust_future_free_u32(int64_t handle
);
int32_t ffi_diw_zk_rust_future_complete_u32(int64_t handle, UniffiRustCallStatus *_Nonnull out_status
);
void ffi_diw_zk_rust_future_poll_i32(int64_t handle, UniffiRustFutureContinuationCallback callback, int64_t callbackData
);
void ffi_diw_zk_rust_future_cancel_i32(int64_t handle
);
void ffi_diw_zk_rust_future_free_i32(int64_t handle
);
int32_t ffi_diw_zk_rust_future_complete_i32(int64_t handle, UniffiRustCallStatus *_Nonnull out_status
);
void ffi_diw_zk_rust_future_poll_u64(int64_t handle, UniffiRustFutureContinuationCallback callback, int64_t callbackData
);
void ffi_diw_zk_rust_future_cancel_u64(int64_t handle
);
void ffi_diw_zk_rust_future_free_u64(int64_t handle
);
int64_t ffi_diw_zk_rust_future_complete_u64(int64_t handle, UniffiRustCallStatus *_Nonnull out_status
);
void ffi_diw_zk_rust_future_poll_i64(int64_t handle, UniffiRustFutureContinuationCallback callback, int64_t callbackData
);
void ffi_diw_zk_rust_future_cancel_i64(int64_t handle
);
void ffi_diw_zk_rust_future_free_i64(int64_t handle
);
int64_t ffi_diw_zk_rust_future_complete_i64(int64_t handle, UniffiRustCallStatus *_Nonnull out_status
);
void ffi_diw_zk_rust_future_poll_f32(int64_t handle, UniffiRustFutureContinuationCallback callback, int64_t callbackData
);
void ffi_diw_zk_rust_future_cancel_f32(int64_t handle
);
void ffi_diw_zk_rust_future_free_f32(int64_t handle
);
float ffi_diw_zk_rust_future_complete_f32(int64_t handle, UniffiRustCallStatus *_Nonnull out_status
);
void ffi_diw_zk_rust_future_poll_f64(int64_t handle, UniffiRustFutureContinuationCallback callback, int64_t callbackData
);
void ffi_diw_zk_rust_future_cancel_f64(int64_t handle
);
void ffi_diw_zk_rust_future_free_f64(int64_t handle
);
double ffi_diw_zk_rust_future_complete_f64(int64_t handle, UniffiRustCallStatus *_Nonnull out_status
);
void ffi_diw_zk_rust_future_poll_pointer(int64_t handle, UniffiRustFutureContinuationCallback callback, int64_t callbackData
);
void ffi_diw_zk_rust_future_cancel_pointer(int64_t handle
);
void ffi_diw_zk_rust_future_free_pointer(int64_t handle
);
void * ffi_diw_zk_rust_future_complete_pointer(int64_t handle, UniffiRustCallStatus *_Nonnull out_status
);
void ffi_diw_zk_rust_future_poll_rust_buffer(int64_t handle, UniffiRustFutureContinuationCallback callback, int64_t callbackData
);
void ffi_diw_zk_rust_future_cancel_rust_buffer(int64_t handle
);
void ffi_diw_zk_rust_future_free_rust_buffer(int64_t handle
);
RustBuffer ffi_diw_zk_rust_future_complete_rust_buffer(int64_t handle, UniffiRustCallStatus *_Nonnull out_status
);
void ffi_diw_zk_rust_future_poll_void(int64_t handle, UniffiRustFutureContinuationCallback callback, int64_t callbackData
);
void ffi_diw_zk_rust_future_cancel_void(int64_t handle
);
void ffi_diw_zk_rust_future_free_void(int64_t handle
);
void ffi_diw_zk_rust_future_complete_void(int64_t handle, UniffiRustCallStatus *_Nonnull out_status
);
int16_t uniffi_diw_zk_checksum_func_bbs_blind_proof_gen(void
    
);
int16_t uniffi_diw_zk_checksum_func_bbs_blind_proof_verify(void
    
);
int16_t uniffi_diw_zk_checksum_func_bbs_blind_sign(void
    
);
int16_t uniffi_diw_zk_checksum_func_bbs_blind_verify(void
    
);
int16_t uniffi_diw_zk_checksum_func_bbs_commit(void
    
);
int16_t uniffi_diw_zk_checksum_func_bbs_generate_key_pair(void
    
);
int16_t uniffi_diw_zk_checksum_func_bbs_nym_commit(void
    
);
int16_t uniffi_diw_zk_checksum_func_bbs_nym_finalize(void
    
);
int16_t uniffi_diw_zk_checksum_func_bbs_nym_proof_gen(void
    
);
int16_t uniffi_diw_zk_checksum_func_bbs_nym_proof_verify(void
    
);
int16_t uniffi_diw_zk_checksum_func_bbs_nym_sign(void
    
);
int16_t uniffi_diw_zk_checksum_func_bbs_proof_gen(void
    
);
int16_t uniffi_diw_zk_checksum_func_bbs_proof_verify(void
    
);
int16_t uniffi_diw_zk_checksum_func_bbs_public_key(void
    
);
int16_t uniffi_diw_zk_checksum_func_bbs_random_scalar(void
    
);
int16_t uniffi_diw_zk_checksum_func_bbs_sign(void
    
);
int16_t uniffi_diw_zk_checksum_func_bbs_verify(void
    
);
int16_t uniffi_diw_zk_checksum_func_ble_central_open(void
    
);
int16_t uniffi_diw_zk_checksum_func_brotli_decode(void
    
);
int16_t uniffi_diw_zk_checksum_func_c2pa_fetch(void
    
);
int16_t uniffi_diw_zk_checksum_func_camera_list(void
    
);
int16_t uniffi_diw_zk_checksum_func_camera_open(void
    
);
int16_t uniffi_diw_zk_checksum_func_create_age_prepare_input(void
    
);
int16_t uniffi_diw_zk_checksum_func_create_age_show_input(void
    
);
int16_t uniffi_diw_zk_checksum_func_crypto_aes_gcm(void
    
);
int16_t uniffi_diw_zk_checksum_func_crypto_block_cipher(void
    
);
int16_t uniffi_diw_zk_checksum_func_crypto_digest(void
    
);
int16_t uniffi_diw_zk_checksum_func_crypto_ec_multiply(void
    
);
int16_t uniffi_diw_zk_checksum_func_crypto_ec_public_key(void
    
);
int16_t uniffi_diw_zk_checksum_func_crypto_ec_uncompress(void
    
);
int16_t uniffi_diw_zk_checksum_func_crypto_ecdsa_sign(void
    
);
int16_t uniffi_diw_zk_checksum_func_crypto_ecdsa_verify(void
    
);
int16_t uniffi_diw_zk_checksum_func_crypto_ed25519_verify(void
    
);
int16_t uniffi_diw_zk_checksum_func_crypto_ml_dsa_sign(void
    
);
int16_t uniffi_diw_zk_checksum_func_crypto_ml_dsa_verify(void
    
);
int16_t uniffi_diw_zk_checksum_func_crypto_rsa_pkcs1_verify(void
    
);
int16_t uniffi_diw_zk_checksum_func_crypto_rsa_pss_verify(void
    
);
int16_t uniffi_diw_zk_checksum_func_crypto_secp256k1_recover(void
    
);
int16_t uniffi_diw_zk_checksum_func_crypto_sm2_sign(void
    
);
int16_t uniffi_diw_zk_checksum_func_crypto_sm2_verify(void
    
);
int16_t uniffi_diw_zk_checksum_func_file_gunzip(void
    
);
int16_t uniffi_diw_zk_checksum_func_file_sha256(void
    
);
int16_t uniffi_diw_zk_checksum_func_generate_shared_blinds(void
    
);
int16_t uniffi_diw_zk_checksum_func_jpeg2000_decode(void
    
);
int16_t uniffi_diw_zk_checksum_func_native_info(void
    
);
int16_t uniffi_diw_zk_checksum_func_oprf_blind(void
    
);
int16_t uniffi_diw_zk_checksum_func_oprf_evaluate(void
    
);
int16_t uniffi_diw_zk_checksum_func_oprf_finalize(void
    
);
int16_t uniffi_diw_zk_checksum_func_oprf_public_key(void
    
);
int16_t uniffi_diw_zk_checksum_func_oprf_public_key_hash(void
    
);
int16_t uniffi_diw_zk_checksum_func_pgp_certificates(void
    
);
int16_t uniffi_diw_zk_checksum_func_pgp_certifications(void
    
);
int16_t uniffi_diw_zk_checksum_func_pgp_decrypt(void
    
);
int16_t uniffi_diw_zk_checksum_func_pgp_encrypt(void
    
);
int16_t uniffi_diw_zk_checksum_func_pgp_first_packet(void
    
);
int16_t uniffi_diw_zk_checksum_func_pgp_literal(void
    
);
int16_t uniffi_diw_zk_checksum_func_pgp_merge(void
    
);
int16_t uniffi_diw_zk_checksum_func_pgp_read(void
    
);
int16_t uniffi_diw_zk_checksum_func_pgp_verify(void
    
);
int16_t uniffi_diw_zk_checksum_func_pgp_verify_key_body(void
    
);
int16_t uniffi_diw_zk_checksum_func_prove_jwt(void
    
);
int16_t uniffi_diw_zk_checksum_func_prove_show(void
    
);
int16_t uniffi_diw_zk_checksum_func_read_public_signals(void
    
);
int16_t uniffi_diw_zk_checksum_func_reblind_jwt(void
    
);
int16_t uniffi_diw_zk_checksum_func_reblind_show(void
    
);
int16_t uniffi_diw_zk_checksum_func_self_test(void
    
);
int16_t uniffi_diw_zk_checksum_func_tls_fetch(void
    
);
int16_t uniffi_diw_zk_checksum_func_ultrahonk_verify(void
    
);
int16_t uniffi_diw_zk_checksum_func_verify_age_presentation(void
    
);
int16_t uniffi_diw_zk_checksum_func_xml_parse(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpassport_certificates(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpassport_circuit_root(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpassport_facematch_circuits(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpassport_facematch_inputs(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpassport_facematch_nonce(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpassport_facematch_statement(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpassport_inspect(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpassport_integrity_key_hash(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpassport_legacy_backend(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpassport_plan(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpassport_prove(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpassport_verify(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpassport_verify_legacy(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpdf_check(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpdf_policy(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpdf_prove(void
    
);
int16_t uniffi_diw_zk_checksum_func_zkpdf_verify(void
    
);
int16_t uniffi_diw_zk_checksum_func_zktls_prove(void
    
);
int16_t uniffi_diw_zk_checksum_func_zktls_verify(void
    
);
int16_t uniffi_diw_zk_checksum_func_zlib_compress(void
    
);
int16_t uniffi_diw_zk_checksum_func_zlib_decompress(void
    
);
int16_t uniffi_diw_zk_checksum_method_blecentral_connect(void
    
);
int16_t uniffi_diw_zk_checksum_method_blecentral_disconnect(void
    
);
int16_t uniffi_diw_zk_checksum_method_blecentral_discover(void
    
);
int16_t uniffi_diw_zk_checksum_method_blecentral_is_connected(void
    
);
int16_t uniffi_diw_zk_checksum_method_blecentral_mtu(void
    
);
int16_t uniffi_diw_zk_checksum_method_blecentral_next_event(void
    
);
int16_t uniffi_diw_zk_checksum_method_blecentral_read(void
    
);
int16_t uniffi_diw_zk_checksum_method_blecentral_scan(void
    
);
int16_t uniffi_diw_zk_checksum_method_blecentral_state(void
    
);
int16_t uniffi_diw_zk_checksum_method_blecentral_stop_scan(void
    
);
int16_t uniffi_diw_zk_checksum_method_blecentral_subscribe(void
    
);
int16_t uniffi_diw_zk_checksum_method_blecentral_write(void
    
);
int16_t uniffi_diw_zk_checksum_method_camerastream_frame(void
    
);
int16_t uniffi_diw_zk_checksum_method_camerastream_stop(void
    
);
int16_t uniffi_diw_zk_checksum_method_zkcanceltoken_cancel(void
    
);
int16_t uniffi_diw_zk_checksum_method_zkpassportproofsession_next(void
    
);
int16_t uniffi_diw_zk_checksum_method_zkpassportproofsession_provide(void
    
);
int16_t uniffi_diw_zk_checksum_constructor_zkcanceltoken_new(void
    
);
int16_t uniffi_diw_zk_checksum_constructor_zkpassportproofsession_new(void
    
);
int16_t uniffi_diw_zk_checksum_method_zkprogress_on_progress(void
    
);
int16_t uniffi_diw_zk_checksum_method_zktlschannel_send(void
    
);
int16_t uniffi_diw_zk_checksum_method_zktlschannel_receive(void
    
);
int16_t uniffi_diw_zk_checksum_method_zktlschannel_close(void
    
);
int16_t uniffi_diw_zk_checksum_method_zktlsreceiptissuer_issue(void
    
);
int16_t uniffi_diw_zk_checksum_method_zktlsrevealchooser_choose(void
    
);
int32_t ffi_diw_zk_uniffi_contract_version(void
    
);