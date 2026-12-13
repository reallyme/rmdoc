// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Schema-owned native values and the retained C layout.

#![cfg(feature = "native-transport")]

use reallyme_mdoc_reader_ffi::{
    NativeBlePlanV1, NativeBleRole, NativeCloseDisposition, NativeNfcPlanV1, NativeTransportStatus,
};
use rmdoc_proto_codec::v1;

#[test]
fn schema_statuses_retain_the_native_callback_abi() {
    let values = [
        (
            NativeTransportStatus::Unspecified,
            v1::NativeTransportStatus::Unspecified,
            0,
        ),
        (NativeTransportStatus::Ok, v1::NativeTransportStatus::Ok, 1),
        (
            NativeTransportStatus::PeerEnd,
            v1::NativeTransportStatus::PeerEnd,
            2,
        ),
        (
            NativeTransportStatus::Unavailable,
            v1::NativeTransportStatus::Unavailable,
            -1,
        ),
        (
            NativeTransportStatus::Disconnected,
            v1::NativeTransportStatus::Disconnected,
            -2,
        ),
        (
            NativeTransportStatus::DeliveryUnknown,
            v1::NativeTransportStatus::DeliveryUnknown,
            -3,
        ),
        (
            NativeTransportStatus::Cancelled,
            v1::NativeTransportStatus::Cancelled,
            -4,
        ),
        (
            NativeTransportStatus::TimedOut,
            v1::NativeTransportStatus::TimedOut,
            -5,
        ),
        (
            NativeTransportStatus::InvalidMessage,
            v1::NativeTransportStatus::InvalidMessage,
            -6,
        ),
        (
            NativeTransportStatus::CloseFailed,
            v1::NativeTransportStatus::CloseFailed,
            -7,
        ),
    ];
    for (native, schema, expected) in values {
        assert_eq!(native as i32, schema as i32);
        assert_eq!(native as i32, expected);
    }
    assert_eq!(NativeBleRole::CentralClient as u32, 1);
    assert_eq!(NativeBleRole::PeripheralServer as u32, 2);
    assert_eq!(NativeCloseDisposition::Unspecified as u32, 0);
    assert_eq!(NativeCloseDisposition::Abort as u32, 1);
    assert_eq!(NativeCloseDisposition::Graceful as u32, 2);
}

#[test]
fn schema_projection_preserves_c_field_widths_and_offsets() {
    assert_eq!(core::mem::size_of::<NativeBlePlanV1>(), 100);
    assert_eq!(core::mem::offset_of!(NativeBlePlanV1, service), 4);
    assert_eq!(core::mem::offset_of!(NativeBlePlanV1, state), 20);
    assert_eq!(core::mem::offset_of!(NativeBlePlanV1, outgoing), 36);
    assert_eq!(core::mem::offset_of!(NativeBlePlanV1, incoming), 52);
    assert_eq!(
        core::mem::offset_of!(NativeBlePlanV1, ident_characteristic),
        68
    );
    assert_eq!(core::mem::offset_of!(NativeBlePlanV1, ident), 84);
    assert_eq!(core::mem::size_of::<NativeNfcPlanV1>(), 12);
    assert_eq!(
        core::mem::offset_of!(NativeNfcPlanV1, command_data_bytes),
        0
    );
    assert_eq!(
        core::mem::offset_of!(NativeNfcPlanV1, response_data_bytes),
        4
    );
    assert_eq!(core::mem::offset_of!(NativeNfcPlanV1, extended_length), 8);
}
