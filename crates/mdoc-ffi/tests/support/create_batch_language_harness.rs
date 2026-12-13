// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Linked only into a disposable native-language test build, never the library.
#![allow(unsafe_code,reason="synthetic language fixtures call the actual worker-local ABI")]
use crate::invocation;
use jni::{EnvUnowned,jni_sig,jni_str,objects::{JClass,JValue},sys::{jboolean,jint}};
use mdoc_core::IsoEncodingProfile;
fn profile(edition:u32)->Option<IsoEncodingProfile>{match edition{1=>Some(IsoEncodingProfile::Iso2021),2=>Some(IsoEncodingProfile::Edition2Draft),_=>None}}
type Consume=unsafe extern "C" fn(i64,*const u8,usize,*const u8,usize,u32)->i32;
/// Execute a compiled language consumer within one actual provisioned batch scope.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rmdoc_test_run_batch(mode:u32,edition:u32,throws:u32,consume:Option<Consume>)->i32{
 std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
  let Some(profile)=profile(edition)else{return 1;};let Some(consume)=consume else{return 1;};
  invocation::with_case(mode,profile,|ticket,input,expected|{
   // SAFETY: The compiled fixture borrows both immutable initialized ranges only
   // for this synchronous callback. The provisioning worker and ticket stay live.
   unsafe{consume(ticket,input.as_ptr(),input.len(),expected.as_ptr(),expected.len(),throws)}
  }).unwrap_or(1)
 })).unwrap_or(1)
}
/// Invoke the compiled Kotlin consumer on the same attached provisioning worker.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_reallyme_mdoc_NativeBatchHarness_nativeRun(
    env: EnvUnowned<'_>,
    class: JClass<'_>,
    mode: jint,
    edition: jint,
    throws: jboolean,
) -> jint {
    let code = crate::bind_jni::with_env(env, |env| {
        let failure = crate::NativeReaderError::PlatformFailure;
        let mode = u32::try_from(mode).map_err(|_| failure)?;
        let profile = profile(u32::try_from(edition).map_err(|_| failure)?).ok_or(failure)?;
        let result = invocation::with_case(mode, profile, |ticket, input, expected| {
            let input = env.byte_array_from_slice(input)?;
            let expected = env.byte_array_from_slice(expected)?;
            env.call_static_method(
                &class,
                jni_str!("consume"),
                jni_sig!("(J[B[BZ)I"),
                &[
                    JValue::Long(ticket),
                    JValue::Object(input.as_ref()),
                    JValue::Object(expected.as_ref()),
                    JValue::Bool(throws),
                ],
            )?
            .i()
        });
        if env.exception_check() {
            env.exception_clear();
            return Err(failure);
        }
        Ok(i64::from(result.map_err(|_| failure)?.map_err(|_| failure)?))
    });
    i32::try_from(code).ok().filter(|code| *code >= 0).unwrap_or(1)
}
