// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "reallyme_mdoc_reader.h"
#include <stdlib.h>
#include <string.h>
typedef int32_t (*consume_batch)(int64_t, const uint8_t *, size_t, const uint8_t *, size_t, uint32_t);
extern int32_t rmdoc_test_run_batch(uint32_t, uint32_t, uint32_t, consume_batch);
static int32_t consume(int64_t ticket, const uint8_t *input, size_t length,
                       const uint8_t *expected, size_t expected_length, uint32_t stops) {
    (void)stops;
    int64_t handle = reallyme_mdoc_reader_verify_batch_v1(ticket, input, length);
    if (handle <= 0) return 1;
    int64_t size = reallyme_mdoc_reader_response_length_v1(handle);
    if (size < 0 || (uint64_t)size != expected_length) {
        reallyme_mdoc_reader_response_release_v1(handle);
        return 1;
    }
    uint8_t *bytes = calloc(expected_length, 1);
    if (bytes == NULL) { reallyme_mdoc_reader_response_release_v1(handle); return 1; }
    int64_t copied = reallyme_mdoc_reader_response_copy_v1(handle, bytes, expected_length);
    int32_t result = copied == size && memcmp(bytes, expected, expected_length) == 0 ? 0 : 1;
    memset(bytes, 0, expected_length);
    free(bytes);
    if (reallyme_mdoc_reader_response_release_v1(handle) != 0) return 1;
    return result;
}
int main(void) {
    for (uint32_t edition = 1; edition <= 2; ++edition)
        for (uint32_t mode = 0; mode <= 16; ++mode)
            if (rmdoc_test_run_batch(mode, edition, 0, consume) != 0) return 1;
    return 0;
}
