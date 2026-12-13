// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

#include "reallyme_mdoc_reader.h"
_Static_assert(REALLYME_MDOC_INVALID_BUFFER == -1, "stable invalid-buffer ABI");
_Static_assert(REALLYME_MDOC_SIZE_LIMIT == -2, "stable size-limit ABI");
_Static_assert(REALLYME_MDOC_INVALID_HANDLE == -3, "stable invalid-handle ABI");
_Static_assert(REALLYME_MDOC_BUFFER_TOO_SMALL == -4, "stable output-buffer ABI");
_Static_assert(REALLYME_MDOC_RESOURCE_EXHAUSTED == -5, "stable resource ABI");
_Static_assert(REALLYME_MDOC_RESPONSE_ENCODING == -6, "stable encoding ABI");
_Static_assert(REALLYME_MDOC_INTERNAL_FAILURE == -7, "stable internal ABI");
_Static_assert(REALLYME_MDOC_PLATFORM_FAILURE == -8, "stable platform ABI");

_Static_assert(sizeof(reallyme_mdoc_ble_plan_v1) == 100, "BLE plan size");
_Static_assert(offsetof(reallyme_mdoc_ble_plan_v1, ident) == 84, "Ident offset");
_Static_assert(sizeof(reallyme_mdoc_nfc_plan_v1) == 12, "NFC plan size");
_Static_assert(REALLYME_MDOC_TRANSPORT_UNSPECIFIED == 0, "unspecified callback ABI");
_Static_assert(REALLYME_MDOC_CLOSE_UNSPECIFIED == 0, "unspecified closure ABI");
_Static_assert(REALLYME_MDOC_TRANSPORT_OK == 1, "completed callback ABI");
_Static_assert(REALLYME_MDOC_TRANSPORT_PEER_END == 2, "peer end ABI");
_Static_assert(REALLYME_MDOC_TRANSPORT_UNAVAILABLE == -1, "unavailable callback ABI");
_Static_assert(REALLYME_MDOC_TRANSPORT_DISCONNECTED == -2, "disconnected callback ABI");
_Static_assert(REALLYME_MDOC_TRANSPORT_DELIVERY_UNKNOWN == -3, "uncertain delivery ABI");
_Static_assert(REALLYME_MDOC_TRANSPORT_CANCELLED == -4, "cancelled callback ABI");
_Static_assert(REALLYME_MDOC_TRANSPORT_TIMED_OUT == -5, "deadline callback ABI");
_Static_assert(REALLYME_MDOC_TRANSPORT_INVALID_MESSAGE == -6, "invalid message ABI");
_Static_assert(REALLYME_MDOC_TRANSPORT_CLOSE_FAILED == -7, "failed closure ABI");
_Static_assert(REALLYME_MDOC_BLE_CENTRAL_CLIENT == 1, "central client ABI");
_Static_assert(REALLYME_MDOC_BLE_PERIPHERAL_SERVER == 2, "peripheral server ABI");
_Static_assert(REALLYME_MDOC_CLOSE_ABORT == 1, "abort closure ABI");
_Static_assert(REALLYME_MDOC_CLOSE_GRACEFUL == 2, "graceful closure ABI");

static int32_t receive_message(void *context, uint8_t *data, size_t capacity,
                               size_t *written,
                               const reallyme_mdoc_operation_control_v1 *control) {
    if (context == NULL || data == NULL || capacity == 0 || written == NULL || control == NULL) {
        return REALLYME_MDOC_TRANSPORT_INVALID_MESSAGE;
    }
    int32_t status = control->check(control->context);
    if (status != REALLYME_MDOC_TRANSPORT_OK) {
        return status;
    }
    *written = 0;
    return REALLYME_MDOC_TRANSPORT_PEER_END;
}

static int32_t check_cancelled(void *context) {
    return context == NULL ? REALLYME_MDOC_TRANSPORT_UNAVAILABLE : REALLYME_MDOC_TRANSPORT_CANCELLED;
}

int main(void) {
    uint8_t context = 0;
    uint8_t data = 0;
    size_t written = 1;
    const reallyme_mdoc_operation_control_v1 control = {&context, check_cancelled};
    const reallyme_mdoc_transport_callbacks_v1 callbacks = {
        .context = &context,
        .receive = receive_message,
    };
    return callbacks.receive(callbacks.context, &data, sizeof(data), &written, &control)
                   == REALLYME_MDOC_TRANSPORT_CANCELLED && written == 1
               ? 0
               : 1;
}
