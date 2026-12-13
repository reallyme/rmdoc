// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#ifndef REALLYME_MDOC_READER_H
#define REALLYME_MDOC_READER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Begin schema-owned native error declarations.
enum reallyme_mdoc_reader_native_error {
    REALLYME_MDOC_INVALID_BUFFER = -1,
    REALLYME_MDOC_SIZE_LIMIT = -2,
    REALLYME_MDOC_INVALID_HANDLE = -3,
    REALLYME_MDOC_BUFFER_TOO_SMALL = -4,
    REALLYME_MDOC_RESOURCE_EXHAUSTED = -5,
    REALLYME_MDOC_RESPONSE_ENCODING = -6,
    REALLYME_MDOC_INTERNAL_FAILURE = -7,
    REALLYME_MDOC_PLATFORM_FAILURE = -8
};
// End schema-owned native error declarations.


/* Returns a positive owned handle or a negative native error. The input is an
 * initialized, immutable binary EncodeRequest. A zero-length input may be null.
 * The request-level outcome is in the generated EncodeResponse. Use a worker
 * thread for encoding. Concurrent callers must not mutate input memory. */
int64_t reallyme_mdoc_reader_request_encode_v1(const uint8_t *input, size_t length);

/* Exported only by libraries built with the native-verification Cargo feature.
 * Referencing it against a library built without that feature fails at link
 * time; an unreferenced declaration adds no link dependency. A trusted Rust
 * embedder provides the ticket within NativeVerificationSession::with_invocation
 * on the current worker. The call uses the scope's actual transport and trust
 * policy. Only one exchange can consume the ticket. Request bytes stay live and
 * immutable until the synchronous call returns, including during radio
 * callbacks. The result is a positive owned VerifyResponse handle or a negative
 * native error. */
int64_t reallyme_mdoc_reader_verify_proximity_v1(
    int64_t ticket, const uint8_t *input, size_t length);

/* Exported only by libraries built with the native-batch Cargo feature, with
 * the same link-time behavior as above. A worker-scoped batch ticket accepts
 * exactly one immutable VerifyBatchRequest and returns a VerifyBatchResponse
 * handle. Trust, clocks, reader credentials and recipient keys remain
 * provisioned in Rust. Wrong-operation tickets fail without consuming their
 * invocation. */
int64_t reallyme_mdoc_reader_verify_batch_v1(
    int64_t ticket, const uint8_t *input, size_t length);

/* Returns the response byte count or a negative native error. */
int64_t reallyme_mdoc_reader_response_length_v1(int64_t handle);

/* Copies the whole encoded response to initialized, exclusively writable
 * memory. Returns the bytes written or a negative native error. No byte is
 * written if capacity is insufficient. The caller clears its destination. */
int64_t reallyme_mdoc_reader_response_copy_v1(
    int64_t handle, uint8_t *output, size_t capacity);

/* Releases a handle and clears its owned response. A repeated release returns
 * an invalid-handle error. Release and copy are serialized by the library. */
int64_t reallyme_mdoc_reader_response_release_v1(int64_t handle);

/* Callback ABI for Rust embedders building with native-transport. Status codes
 * below apply only to callbacks. A peer end is valid for receive with zero
 * written bytes. A send with uncertain delivery is terminal. Callbacks must
 * return an explicit status; zero is unspecified and cannot report success.
 * Close requires an explicit ABORT or GRACEFUL disposition. */
// Begin schema-owned transport declarations.
enum reallyme_mdoc_transport_status {
    REALLYME_MDOC_TRANSPORT_UNSPECIFIED = 0,
    REALLYME_MDOC_TRANSPORT_OK = 1,
    REALLYME_MDOC_TRANSPORT_PEER_END = 2,
    REALLYME_MDOC_TRANSPORT_UNAVAILABLE = -1,
    REALLYME_MDOC_TRANSPORT_DISCONNECTED = -2,
    REALLYME_MDOC_TRANSPORT_DELIVERY_UNKNOWN = -3,
    REALLYME_MDOC_TRANSPORT_CANCELLED = -4,
    REALLYME_MDOC_TRANSPORT_TIMED_OUT = -5,
    REALLYME_MDOC_TRANSPORT_INVALID_MESSAGE = -6,
    REALLYME_MDOC_TRANSPORT_CLOSE_FAILED = -7
};

enum reallyme_mdoc_ble_role {
    REALLYME_MDOC_BLE_UNSPECIFIED = 0,
    REALLYME_MDOC_BLE_CENTRAL_CLIENT = 1,
    REALLYME_MDOC_BLE_PERIPHERAL_SERVER = 2
};

enum reallyme_mdoc_close_disposition {
    REALLYME_MDOC_CLOSE_UNSPECIFIED = 0,
    REALLYME_MDOC_CLOSE_ABORT = 1,
    REALLYME_MDOC_CLOSE_GRACEFUL = 2
};

typedef struct reallyme_mdoc_ble_plan_v1 {
    uint32_t role;
    uint8_t service[16];
    uint8_t state[16];
    uint8_t outgoing[16];
    uint8_t incoming[16];
    uint8_t ident_characteristic[16];
    uint8_t ident[16];
} reallyme_mdoc_ble_plan_v1;

typedef struct reallyme_mdoc_nfc_plan_v1 {
    uint32_t command_data_bytes;
    uint32_t response_data_bytes;
    uint32_t extended_length;
} reallyme_mdoc_nfc_plan_v1;
// End schema-owned transport declarations.

typedef struct reallyme_mdoc_operation_control_v1 {
    void *context;
    int32_t (*check)(void *context);
} reallyme_mdoc_operation_control_v1;

/* The Rust integration adopts context on successful table validation and
 * invokes destroy exactly once, including if no channel was prepared or close
 * failed. On validation failure the original owner must destroy context.
 * At least one prepare callback and all the other callbacks are required.
 *
 * Prepare configures with the passed limits and identifiers, without activating
 * I/O. BLE UUIDs are in RFC 4122 byte order. For a central client both Ident
 * fields are zero. Clear any native copies with the channel's resources.
 *
 * All callbacks run synchronously on the adopting worker and must return without
 * unwinding. Pointers and buffers are valid for that call only. Poll the control
 * function on this worker while waiting and enforce the same cancellation and
 * deadline in pending platform I/O. Do not move the control to a radio callback
 * thread or retain borrowed pointers. Native code must frame and reassemble within
 * the supplied capacity. Send transfers one complete session message once.
 * Receive writes only within the initialized destination and sets written to
 * its exact complete message length or zero for peer end. A partial receive
 * cannot report peer end. Close and destroy must promptly release or cancel
 * local resources without waiting for remote progress. */
typedef struct reallyme_mdoc_transport_callbacks_v1 {
    void *context;
    int32_t (*prepare_ble)(void *context, const reallyme_mdoc_ble_plan_v1 *plan,
                          const reallyme_mdoc_operation_control_v1 *control);
    int32_t (*prepare_nfc)(void *context, const reallyme_mdoc_nfc_plan_v1 *plan,
                          const reallyme_mdoc_operation_control_v1 *control);
    int32_t (*open)(void *context, const reallyme_mdoc_operation_control_v1 *control);
    int32_t (*send)(void *context, const uint8_t *data, size_t length,
                   const reallyme_mdoc_operation_control_v1 *control);
    int32_t (*receive)(void *context, uint8_t *data, size_t capacity, size_t *written,
                      const reallyme_mdoc_operation_control_v1 *control);
    int32_t (*close)(void *context, uint32_t disposition);
    void (*destroy)(void *context);
} reallyme_mdoc_transport_callbacks_v1;

#ifdef __cplusplus
}
#endif

#endif
