// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::NativeReaderError as Error;
use crate::define_error::ffi_result;
use crate::manage_responses::{MAX_ABI_BYTES, copy_for_jni, encode, length, release};
use jni::Outcome;
use jni::errors::Error as JniError;
use jni::objects::{JByteArray, JClass};
use jni::sys::jlong;
use jni::{Env, EnvUnowned};
use zeroize::Zeroizing;

pub(super) fn with_env<'local>(
    mut unowned: EnvUnowned<'local>,
    operation: impl FnOnce(&mut Env<'local>) -> Result<i64, Error>,
) -> i64 {
    // Own the unwind boundary across both environment acquisition and use.
    // JNI only borrows the calling thread's frame for this operation.
    ffi_result(|| {
        match unowned
            .with_env_no_catch(|env| Ok::<_, JniError>(operation(env)))
            .into_outcome()
        {
            Outcome::Ok(result) => result,
            Outcome::Err(_) => Err(Error::PlatformFailure),
            Outcome::Panic(payload) => {
                core::mem::forget(payload);
                Err(Error::InternalFailure)
            }
        }
    })
}

fn capacity(env: &Env<'_>, array: &JByteArray<'_>) -> Result<usize, Error> {
    if array.is_null() {
        return Err(Error::InvalidBuffer);
    }
    let count = platform_result(env, array.len(env))?;
    if count > MAX_ABI_BYTES {
        return Err(Error::SizeLimit);
    }
    Ok(count)
}

fn platform_result<T>(env: &Env<'_>, result: jni::errors::Result<T>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(JniError::JavaException) => {
            // The transfer was requested by this call. Clear its pending
            // exception on this thread and report the typed ABI failure.
            env.exception_clear();
            Err(Error::PlatformFailure)
        }
        Err(_) => Err(Error::PlatformFailure),
    }
}

fn read_input(env: &Env<'_>, input: &JByteArray<'_>) -> Result<Zeroizing<Vec<u8>>, Error> {
    let count = capacity(env, input)?;
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(count)
        .map_err(|_| Error::ResourceExhausted)?;
    bytes.resize(count, 0u8);
    if count > 0 {
        // SAFETY: The zeroizing buffer owns an exclusive initialized range
        // of exactly count bytes. i8 and u8 have identical layout, and
        // every byte value is valid in both representations.
        let signed =
            unsafe { core::slice::from_raw_parts_mut(bytes.as_mut_ptr().cast::<i8>(), count) };
        platform_result(env, input.get_region(env, 0, signed))?;
    }
    Ok(bytes)
}

// SAFETY: The JVM invokes this symbol with its thread-local environment and
// the byte-array argument declared by the matching static native method.
#[unsafe(no_mangle)]
extern "system" fn Java_com_reallyme_mdoc_NativeRequestBridge_nativeEncode(
    env: EnvUnowned<'_>,
    _class: JClass<'_>,
    input: JByteArray<'_>,
) -> jlong {
    with_env(env, |env| encode(&read_input(env, &input)?))
}

// SAFETY: The matching static native signature supplies this thread-local
// environment and byte array. Only a protected copy enters the verified scope.
#[cfg(feature = "native-verification")]
#[unsafe(no_mangle)]
extern "system" fn Java_com_reallyme_mdoc_NativeRequestBridge_nativeVerifyProximity(
    env: EnvUnowned<'_>,
    _class: JClass<'_>,
    ticket: jlong,
    input: JByteArray<'_>,
) -> jlong {
    with_env(env, |env| {
        crate::manage_verification::verify(ticket, &read_input(env, &input)?)
    })
}

// SAFETY: The JVM supplies the environment and class for the static signature.
#[unsafe(no_mangle)]
extern "system" fn Java_com_reallyme_mdoc_NativeRequestBridge_nativeLength(
    _env: EnvUnowned<'_>,
    _class: JClass<'_>,
    handle: jlong,
) -> jlong {
    ffi_result(|| length(handle))
}

// SAFETY: The JVM invokes this static symbol on the attached calling thread.
// The byte-array reference remains in the calling frame and is never retained.
#[unsafe(no_mangle)]
extern "system" fn Java_com_reallyme_mdoc_NativeRequestBridge_nativeCopy(
    env: EnvUnowned<'_>,
    _class: JClass<'_>,
    handle: jlong,
    output: JByteArray<'_>,
) -> jlong {
    with_env(env, |env| {
        let count = capacity(env, &output)?;
        let bytes = copy_for_jni(handle, count)?;
        // Release the store lock before entering the managed runtime. The
        // staging owner clears even if the VM cannot complete the copy.
        // SAFETY: Both byte types have alignment one and admit every bit
        // pattern. The immutable view cannot outlive the staging owner.
        let signed =
            unsafe { core::slice::from_raw_parts(bytes.as_ptr().cast::<i8>(), bytes.len()) };
        platform_result(env, output.set_region(env, 0, signed))?;
        i64::try_from(bytes.len()).map_err(|_| Error::SizeLimit)
    })
}

// SAFETY: The JVM supplies the environment and class for the static signature.
#[unsafe(no_mangle)]
extern "system" fn Java_com_reallyme_mdoc_NativeRequestBridge_nativeRelease(
    _env: EnvUnowned<'_>,
    _class: JClass<'_>,
    handle: jlong,
) -> jlong {
    ffi_result(|| release(handle))
}

// SAFETY: The matching JVM signature supplies a live byte array and current
// thread environment. Only a protected bounded copy enters the batch scope.
#[cfg(feature = "native-batch")]
#[unsafe(no_mangle)]
extern "system" fn Java_com_reallyme_mdoc_NativeRequestBridge_nativeVerifyBatch(
    env: EnvUnowned<'_>,
    _class: JClass<'_>,
    ticket: jlong,
    input: JByteArray<'_>,
) -> jlong {
    with_env(env, |env| {
        crate::manage_verification::verify_kind(
            ticket,
            &read_input(env, &input)?,
            crate::manage_verification::VerificationKind::Batch,
        )
    })
}
