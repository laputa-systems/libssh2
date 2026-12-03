use graviola::hashing::sha2::{Sha256Context, Sha384Context, Sha512Context};
use graviola::hashing::sha1::Sha1Context;
use graviola::hashing::{hmac::Hmac, Sha256};
use graviola::aead::SshChaCha20Poly1305;
use graviola::cipher::Aes256Ctr;
use graviola::key_agreement::x25519::{PublicKey, StaticPrivateKey};
use graviola::signing::eddsa::{Ed25519SigningKey, Ed25519VerifyingKey};
use std::slice;
use zeroize::Zeroize;

#[cfg(libssh2_ffi_test)]
static INJECT_HASH_PANIC: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(libssh2_ffi_test)]
static HASH_PANIC_OBSERVED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(libssh2_ffi_test)]
#[unsafe(no_mangle)]
pub extern "C" fn libssh2_graviola_test_hash_panic(skip: u32) {
    HASH_PANIC_OBSERVED.store(false, std::sync::atomic::Ordering::SeqCst);
    INJECT_HASH_PANIC.store(skip as usize + 1, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(libssh2_ffi_test)]
#[unsafe(no_mangle)]
pub extern "C" fn libssh2_graviola_test_hash_panic_observed() -> i32 {
    i32::from(HASH_PANIC_OBSERVED.load(std::sync::atomic::Ordering::SeqCst))
}

#[cfg(libssh2_ffi_test)]
fn inject_hash_panic() -> bool {
    use std::sync::atomic::Ordering::SeqCst;
    let mut remaining = INJECT_HASH_PANIC.load(SeqCst);
    loop {
        if remaining == 0 {
            return false;
        }
        match INJECT_HASH_PANIC.compare_exchange(remaining, remaining - 1, SeqCst, SeqCst) {
            Ok(_) => return remaining == 1,
            Err(current) => remaining = current,
        }
    }
}

#[cfg(panic = "abort")]
compile_error!("the libssh2 Graviola bridge requires panic=unwind");

macro_rules! ffi_guard {
    ($fallback:expr, $body:block) => {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| $body)).unwrap_or($fallback)
    };
}

macro_rules! ffi_cleanup {
    ($body:block) => {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| $body)).is_err() {
            std::process::abort();
        }
    };
}

#[unsafe(no_mangle)]
/// # Safety
/// `key` and `iv` must be readable for 32 and 16 bytes respectively.
pub unsafe extern "C" fn libssh2_graviola_aes256ctr_new(key: *const u8, iv: *const u8) -> *mut Aes256Ctr {
    ffi_guard!(std::ptr::null_mut(), {
        // SAFETY: the caller supplies readable key and IV buffers.
        let (Some(key), Some(iv)) = (unsafe { input(key, 32) }, unsafe { input(iv, 16) }) else { return std::ptr::null_mut() };
        let (Ok(key), Ok(iv)) = (<&[u8; 32]>::try_from(key), <&[u8; 16]>::try_from(iv)) else { return std::ptr::null_mut() };
        Box::into_raw(Box::new(Aes256Ctr::new(key, iv)))
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `ctx` must be a live exclusive context; `data` must be writable for `len` bytes without overlapping it.
pub unsafe extern "C" fn libssh2_graviola_aes256ctr_apply(ctx: *mut Aes256Ctr, data: *mut u8, len: usize) -> i32 {
    ffi_guard!(0, {
        // SAFETY: the caller supplies a live exclusive context.
        let Some(ctx) = (unsafe { ctx.as_mut() }) else { return 0 };
        if len > isize::MAX as usize || (len != 0 && data.is_null()) { return 0; }
        let data = if len == 0 {
            &mut []
        } else {
            // SAFETY: the caller supplies a writable, nonoverlapping buffer.
            unsafe { slice::from_raw_parts_mut(data, len) }
        };
        i32::from(ctx.apply_keystream(data).is_ok())
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `ctx` must be null or a live, uniquely owned context returned by this bridge.
pub unsafe extern "C" fn libssh2_graviola_aes256ctr_free(ctx: *mut Aes256Ctr) {
    ffi_cleanup!({
        if !ctx.is_null() {
            // SAFETY: ownership of the live context is transferred to this call.
            drop(unsafe { Box::from_raw(ctx) });
        }
    });
}

pub struct SshCipher {
    cipher: SshChaCha20Poly1305,
    packets: u64,
}

#[unsafe(no_mangle)]
/// # Safety
/// `key` must be readable for 64 bytes.
pub unsafe extern "C" fn libssh2_graviola_ssh_cipher_new(key: *const u8) -> *mut SshCipher {
    ffi_guard!(std::ptr::null_mut(), {
    // SAFETY: the caller guarantees a readable key allocation.
    let Some(key) = (unsafe { input(key, 64) }) else { return std::ptr::null_mut() };
    let Ok(key) = <&[u8; 64]>::try_from(key) else { return std::ptr::null_mut() };
    Box::into_raw(Box::new(SshCipher { cipher: SshChaCha20Poly1305::new(key), packets: 0 }))
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `ctx` must be live and `input` and `out` must each be valid for four bytes; `out` must not overlap `ctx`.
pub unsafe extern "C" fn libssh2_graviola_ssh_cipher_length(
    ctx: *const SshCipher, seq: u32, encrypted: *const u8, out: *mut u8,
) -> i32 {
    ffi_guard!(0, {
    // SAFETY: the caller supplies a live context and readable input.
    let (Some(ctx), Some(input)) = (unsafe { ctx.as_ref() }, unsafe { input(encrypted, 4) }) else { return 0 };
    let Ok(input) = <[u8; 4]>::try_from(input) else { return 0 };
    // SAFETY: the caller guarantees a writable four-byte output.
    i32::from(unsafe { write(out, &ctx.cipher.decrypt_length(seq, input)) })
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `ctx` must be a live, exclusive context and `packet` must be writable for `len + 16` bytes without overlapping it.
pub unsafe extern "C" fn libssh2_graviola_ssh_cipher_packet(
    ctx: *mut SshCipher, seq: u32, packet: *mut u8, len: usize, encrypt: i32,
) -> i32 {
    ffi_guard!(0, {
    if packet.is_null() || len < 4 || len > isize::MAX as usize - 16 { return 0; }
    // SAFETY: the caller supplies a live exclusive context.
    let Some(ctx) = (unsafe { ctx.as_mut() }) else { return 0 };
    if ctx.packets >= u64::from(u32::MAX) { return 0; }
    ctx.packets += 1;
    // SAFETY: the caller guarantees len + 16 writable bytes.
    let tag_ptr = unsafe { packet.add(len) };
    if encrypt != 0 {
        let mut tag = [0u8; 16];
        // SAFETY: the caller guarantees len + 16 writable bytes.
        let data = unsafe { slice::from_raw_parts_mut(packet, len) };
        if ctx.cipher.seal(seq, data, &mut tag).is_err() { return 0; }
        // SAFETY: the tag is a separate local array and the caller reserved 16 bytes.
        unsafe { std::ptr::copy_nonoverlapping(tag.as_ptr(), tag_ptr, 16) };
        1
    } else {
        let mut tag = [0u8; 16];
        // SAFETY: the caller guarantees len + 16 readable bytes.
        unsafe { std::ptr::copy_nonoverlapping(tag_ptr, tag.as_mut_ptr(), 16) };
        // SAFETY: the caller guarantees len + 16 writable bytes.
        let data = unsafe { slice::from_raw_parts_mut(packet, len) };
        i32::from(ctx.cipher.open(seq, data, &tag).is_ok())
    }
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `ctx` must be null or a live, uniquely owned cipher context returned by `libssh2_graviola_ssh_cipher_new`.
pub unsafe extern "C" fn libssh2_graviola_ssh_cipher_free(ctx: *mut SshCipher) {
    ffi_cleanup!({
    if !ctx.is_null() {
        // SAFETY: the caller transfers its live context to this function.
        drop(unsafe { Box::from_raw(ctx) });
    }
    })
}

pub enum Hash {
    Sha1(Sha1Context),
    Sha256(Sha256Context),
    Sha384(Sha384Context),
    Sha512(Sha512Context),
}

pub struct HmacSha1 {
    inner: Sha1Context,
    outer: Sha1Context,
}

pub enum HmacContext {
    Sha1(HmacSha1),
    Sha256(Hmac<Sha256>),
}

#[unsafe(no_mangle)]
/// # Safety
/// `key` must be readable for `len` bytes when `len` is nonzero.
pub unsafe extern "C" fn libssh2_graviola_hmac_new(algorithm: u32, key: *const u8, len: usize) -> *mut HmacContext {
    ffi_guard!(std::ptr::null_mut(), {
    // SAFETY: the caller supplies a readable key buffer of len bytes.
    let Some(key) = (unsafe { input(key, len) }) else { return std::ptr::null_mut() };
    let ctx = match algorithm {
        1 => HmacContext::Sha1(HmacSha1::new(key)),
        256 => HmacContext::Sha256(Hmac::<Sha256>::new(key)),
        _ => return std::ptr::null_mut(),
    };
    Box::into_raw(Box::new(ctx))
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `ctx` must be a live, exclusively borrowed context; `data` must be readable for `len` bytes.
pub unsafe extern "C" fn libssh2_graviola_hmac_update(ctx: *mut HmacContext, data: *const u8, len: usize) -> i32 {
    ffi_guard!(0, {
    // SAFETY: the caller owns a live context and a readable input buffer.
    let (Some(ctx), Some(data)) = (unsafe { ctx.as_mut() }, unsafe { input(data, len) }) else { return 0 };
    match ctx {
        HmacContext::Sha1(h) => h.inner.update(data),
        HmacContext::Sha256(h) => h.update(data),
    }
    1
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `ctx` must be live and `out` must be writable for `len` bytes without overlapping it.
pub unsafe extern "C" fn libssh2_graviola_hmac_finish(ctx: *const HmacContext, out: *mut u8, len: usize) -> i32 {
    ffi_guard!(0, {
    // SAFETY: the caller owns a live context.
    let Some(ctx) = (unsafe { ctx.as_ref() }) else { return 0 };
    if out.is_null() || len > isize::MAX as usize { return 0; }
    let digest = match ctx {
        HmacContext::Sha1(h) => HmacSha1 { inner: h.inner.clone(), outer: h.outer.clone() }.finish().to_vec(),
        HmacContext::Sha256(h) => h.clone().finish().as_ref().to_vec(),
    };
    if len < digest.len() { return 0; }
    // SAFETY: the caller guarantees a writable allocation of len bytes.
    unsafe { std::ptr::copy_nonoverlapping(digest.as_ptr(), out, digest.len()) };
    1
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `ctx` must be null or a live, uniquely owned context returned by `libssh2_graviola_hmac_new`.
pub unsafe extern "C" fn libssh2_graviola_hmac_free(ctx: *mut HmacContext) {
    ffi_cleanup!({
    if !ctx.is_null() {
        // SAFETY: the caller transfers its live context to this function.
        drop(unsafe { Box::from_raw(ctx) });
    }
    })
}

impl HmacSha1 {
    fn new(key: &[u8]) -> Self {
        let mut block = [0u8; 64];
        if key.len() > block.len() {
            let mut hash = Sha1Context::new();
            hash.update(key);
            block[..20].copy_from_slice(&hash.finish());
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        for b in &mut block { *b ^= 0x36; }
        let mut inner = Sha1Context::new();
        inner.update(&block);
        for b in &mut block { *b ^= 0x36 ^ 0x5c; }
        let mut outer = Sha1Context::new();
        outer.update(&block);
        block.zeroize();
        Self { inner, outer }
    }

    fn finish(mut self) -> [u8; 20] {
        self.outer.update(&self.inner.finish());
        self.outer.finish()
    }
}

impl Hash {
    fn new(algorithm: u32) -> Option<Self> {
        match algorithm {
            1 => Some(Self::Sha1(Sha1Context::new())),
            256 => Some(Self::Sha256(Sha256Context::new())),
            384 => Some(Self::Sha384(Sha384Context::new())),
            512 => Some(Self::Sha512(Sha512Context::new())),
            _ => None,
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha1(h) => h.update(bytes),
            Self::Sha256(h) => h.update(bytes),
            Self::Sha384(h) => h.update(bytes),
            Self::Sha512(h) => h.update(bytes),
        }
    }

    fn finish(self) -> Vec<u8> {
        match self {
            Self::Sha1(h) => h.finish().to_vec(),
            Self::Sha256(h) => h.finish().to_vec(),
            Self::Sha384(h) => h.finish().to_vec(),
            Self::Sha512(h) => h.finish().to_vec(),
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn libssh2_graviola_hash_new(algorithm: u32) -> *mut Hash {
    ffi_guard!(std::ptr::null_mut(), {
        Hash::new(algorithm).map_or(std::ptr::null_mut(), |h| Box::into_raw(Box::new(h)))
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `ctx` must be a live, exclusively borrowed context; `data` must be readable for `len` bytes.
pub unsafe extern "C" fn libssh2_graviola_hash_update(
    ctx: *mut Hash, data: *const u8, len: usize,
) -> i32 {
    ffi_guard!(0, {
    // SAFETY: the caller owns a live context and a readable input buffer.
    let (Some(ctx), Some(data)) = (unsafe { ctx.as_mut() }, unsafe { input(data, len) }) else { return 0 };
    #[cfg(libssh2_ffi_test)]
    if matches!(&*ctx, Hash::Sha256(_)) && inject_hash_panic() {
        HASH_PANIC_OBSERVED.store(true, std::sync::atomic::Ordering::SeqCst);
        panic!("injected hash failure");
    }
    ctx.update(data);
    1
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `ctx` must be null or a live, uniquely owned context; `out` must be writable for `out_len` bytes and must not overlap the context.
pub unsafe extern "C" fn libssh2_graviola_hash_finish(
    ctx: *mut Hash, out: *mut u8, out_len: usize,
) -> i32 {
    ffi_guard!(0, {
    if ctx.is_null() { return 0; }
    // SAFETY: the caller transfers its live context to this function.
    let hash = unsafe { Box::from_raw(ctx) }.finish();
    if out.is_null() || out_len > isize::MAX as usize || out_len < hash.len() { return 0; }
    // SAFETY: the caller guarantees a writable allocation of out_len bytes.
    unsafe { std::ptr::copy_nonoverlapping(hash.as_ptr(), out, hash.len()) };
    1
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `ctx` must be null or a live, uniquely owned context returned by `libssh2_graviola_hash_new`.
pub unsafe extern "C" fn libssh2_graviola_hash_free(ctx: *mut Hash) {
    ffi_cleanup!({
    if !ctx.is_null() {
        // SAFETY: the caller transfers its live context to this function.
        drop(unsafe { Box::from_raw(ctx) });
    }
    })
}

unsafe fn input<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null() || len > isize::MAX as usize {
        return None;
    }
    // SAFETY: the caller guarantees a readable allocation of len bytes.
    Some(unsafe { slice::from_raw_parts(ptr, len) })
}

unsafe fn write<const N: usize>(out: *mut u8, bytes: &[u8; N]) -> bool {
    if out.is_null() {
        return false;
    }
    // SAFETY: the caller guarantees a writable allocation of N bytes.
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, N) };
    true
}

#[unsafe(no_mangle)]
/// # Safety
/// `private` must be readable for 32 bytes and `out` writable for 32 bytes.
pub unsafe extern "C" fn libssh2_graviola_x25519_public(
    private: *const u8, out: *mut u8,
) -> i32 {
    ffi_guard!(0, {
    // SAFETY: this function forwards the caller's buffer contract.
    let Some(private) = (unsafe { input(private, 32) }) else { return 0 };
    let Ok(key) = StaticPrivateKey::try_from_slice(private) else { return 0 };
    // SAFETY: this function forwards the caller's buffer contract.
    i32::from(unsafe { write(out, &key.public_key().as_bytes()) })
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `out` must be writable for `len` bytes.
pub unsafe extern "C" fn libssh2_graviola_random(out: *mut u8, len: usize) -> i32 {
    ffi_guard!(0, {
    if out.is_null() || len > isize::MAX as usize {
        return 0;
    }
    // SAFETY: the caller guarantees a writable allocation of len bytes.
    let out = unsafe { slice::from_raw_parts_mut(out, len) };
    i32::from(graviola::random::fill(out).is_ok())
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `private` and `peer` must be readable for 32 bytes and `out` writable for 32 bytes.
pub unsafe extern "C" fn libssh2_graviola_x25519_shared(
    private: *const u8, peer: *const u8, out: *mut u8,
) -> i32 {
    ffi_guard!(0, {
    // SAFETY: this function forwards the caller's buffer contract.
    let (Some(private), Some(peer)) = (unsafe { input(private, 32) }, unsafe { input(peer, 32) }) else { return 0 };
    let (Ok(key), Ok(peer)) = (StaticPrivateKey::try_from_slice(private), PublicKey::try_from_slice(peer)) else { return 0 };
    let Ok(secret) = key.diffie_hellman(&peer) else { return 0 };
    let mut bytes = secret.as_bytes();
    // SAFETY: this function forwards the caller's buffer contract.
    let ok = unsafe { write(out, &bytes) };
    bytes.zeroize();
    i32::from(ok)
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `public` and `signature` must be readable for 32 and 64 bytes respectively; `message` must be readable for `message_len` bytes.
pub unsafe extern "C" fn libssh2_graviola_ed25519_verify(
    public: *const u8, signature: *const u8, message: *const u8, message_len: usize,
) -> i32 {
    ffi_guard!(0, {
    // SAFETY: this function forwards the caller's buffer contract.
    let (Some(public), Some(signature), Some(message)) = (unsafe { input(public, 32) }, unsafe { input(signature, 64) }, unsafe { input(message, message_len) }) else { return 0 };
    let Ok(key) = Ed25519VerifyingKey::from_bytes(public) else { return 0 };
    i32::from(key.verify(signature, message).is_ok())
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `seed` must be readable for 32 bytes.
pub unsafe extern "C" fn libssh2_graviola_ed25519_from_seed(seed: *const u8) -> *mut Ed25519SigningKey {
    ffi_guard!(std::ptr::null_mut(), {
        // SAFETY: the caller supplies a readable 32-byte seed.
        let Some(seed) = (unsafe { input(seed, 32) }) else { return std::ptr::null_mut() };
        match Ed25519SigningKey::from_bytes(seed) {
            Ok(key) => Box::into_raw(Box::new(key)),
            Err(_) => std::ptr::null_mut(),
        }
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `der` must be readable for `len` bytes when `len` is nonzero.
pub unsafe extern "C" fn libssh2_graviola_ed25519_from_pkcs8(der: *const u8, len: usize) -> *mut Ed25519SigningKey {
    ffi_guard!(std::ptr::null_mut(), {
        // SAFETY: the caller supplies the readable DER buffer.
        let Some(der) = (unsafe { input(der, len) }) else { return std::ptr::null_mut() };
        match Ed25519SigningKey::from_pkcs8_der(der) {
            Ok(key) => Box::into_raw(Box::new(key)),
            Err(_) => std::ptr::null_mut(),
        }
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `key` must be live and `out` must be writable for 32 bytes without overlapping it.
pub unsafe extern "C" fn libssh2_graviola_ed25519_public(key: *const Ed25519SigningKey, out: *mut u8) -> i32 {
    ffi_guard!(0, {
        // SAFETY: the caller supplies a live key.
        let Some(key) = (unsafe { key.as_ref() }) else { return 0 };
        // SAFETY: the caller supplies the writable output buffer.
        i32::from(unsafe { write(out, &key.public_key().as_bytes()) })
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `key` must be live, `message` readable for `len` bytes, and `out` writable for 64 bytes without overlapping either.
pub unsafe extern "C" fn libssh2_graviola_ed25519_sign(key: *const Ed25519SigningKey, message: *const u8, len: usize, out: *mut u8) -> i32 {
    ffi_guard!(0, {
        // SAFETY: the caller supplies a live key and readable message.
        let (Some(key), Some(message)) = (unsafe { key.as_ref() }, unsafe { input(message, len) }) else { return 0 };
        // SAFETY: the caller supplies the writable output buffer.
        i32::from(unsafe { write(out, &key.sign(message)) })
    })
}

#[unsafe(no_mangle)]
/// # Safety
/// `key` must be null or a live, uniquely owned key returned by this bridge.
pub unsafe extern "C" fn libssh2_graviola_ed25519_key_free(key: *mut Ed25519SigningKey) {
    ffi_cleanup!({
        if !key.is_null() {
            // SAFETY: ownership of the live key is transferred to this call.
            drop(unsafe { Box::from_raw(key) });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn panic_fixture() -> i32 {
        ffi_guard!(0, { panic!("injected provider failure") })
    }

    #[test]
    fn panic_at_c_boundary_returns_failure() {
        assert_eq!(panic_fixture(), 0);
    }

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), N * 2);
        let mut result = [0; N];
        for (i, b) in result.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        result
    }

    #[test]
    fn ed25519_seed_and_pkcs8_sign_with_matching_public_key() {
        let seed = hex::<32>("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let expected_public = hex::<32>("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let expected_signature = hex::<64>("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        let signing_key = Ed25519SigningKey::from_bytes(&seed).unwrap();
        let mut der = [0u8; 128];
        let der = signing_key.to_pkcs8_der(&mut der).unwrap();
        // SAFETY: the test buffers are live for their stated lengths and keys are freed once.
        unsafe {
            let seeded = libssh2_graviola_ed25519_from_seed(seed.as_ptr());
            let parsed = libssh2_graviola_ed25519_from_pkcs8(der.as_ptr(), der.len());
            assert!(!seeded.is_null() && !parsed.is_null());
            for key in [seeded, parsed] {
                let mut public = [0u8; 32];
                let mut signature = [0u8; 64];
                assert_eq!(libssh2_graviola_ed25519_public(key, public.as_mut_ptr()), 1);
                assert_eq!(public, expected_public);
                assert_eq!(libssh2_graviola_ed25519_sign(key, std::ptr::null(), 0, signature.as_mut_ptr()), 1);
                assert_eq!(signature, expected_signature);
                libssh2_graviola_ed25519_key_free(key);
            }
            assert!(libssh2_graviola_ed25519_from_pkcs8(std::ptr::null(), 0).is_null());
        }
    }

    #[test]
    fn aes256ctr_bridge_streams_and_rejects_counter_wrap() {
        let key = hex::<32>("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let iv = hex::<16>("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        let mut data = hex::<32>("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        let expected = hex::<32>("601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5");
        // SAFETY: the test arrays are live and nonoverlapping, and each context is freed once.
        unsafe {
            let ctx = libssh2_graviola_aes256ctr_new(key.as_ptr(), iv.as_ptr());
            assert!(!ctx.is_null());
            assert_eq!(libssh2_graviola_aes256ctr_apply(ctx, std::ptr::null_mut(), 0), 1);
            assert_eq!(libssh2_graviola_aes256ctr_apply(ctx, data.as_mut_ptr(), 7), 1);
            assert_eq!(libssh2_graviola_aes256ctr_apply(ctx, data.as_mut_ptr().add(7), 25), 1);
            assert_eq!(data, expected);
            libssh2_graviola_aes256ctr_free(ctx);

            let ctx = libssh2_graviola_aes256ctr_new(key.as_ptr(), [0xff; 16].as_ptr());
            assert!(!ctx.is_null());
            let mut bytes = [0u8; 17];
            assert_eq!(libssh2_graviola_aes256ctr_apply(ctx, bytes.as_mut_ptr(), bytes.len()), 0);
            assert_eq!(bytes, [0u8; 17]);
            assert_eq!(libssh2_graviola_aes256ctr_apply(ctx, bytes.as_mut_ptr(), 16), 1);
            assert_eq!(libssh2_graviola_aes256ctr_apply(ctx, bytes.as_mut_ptr().add(16), 1), 0);
            libssh2_graviola_aes256ctr_free(ctx);
        }
    }

    #[test]
    fn ssh_packet_matches_openssh_and_rejects_tampering() {
        let key = hex::<64>("aeb9910ce0ce442e85d3ff47f89be87938bfb1cfc77ed52002e8d3c27f2c1e217ae436b0b31da1ff88ed4988ab411467f87d2e2ee9f38e10fe9b3bebada9ddd8");
        let expected = hex::<24>("67a2cbbe26445830ea959911b2eaa2754d27523769f6a105");
        let mut packet = [0u8; 24];
        packet[..8].copy_from_slice(&hex::<8>("1626bc7414052b5f"));
        // SAFETY: the buffers and unique cipher contexts meet their size and ownership contracts.
        unsafe {
            let sender = libssh2_graviola_ssh_cipher_new(key.as_ptr());
            let receiver = libssh2_graviola_ssh_cipher_new(key.as_ptr());
            assert!(!sender.is_null() && !receiver.is_null());
            assert_eq!(libssh2_graviola_ssh_cipher_packet(sender, 0, packet.as_mut_ptr(), 8, 1), 1);
            assert_eq!(packet, expected);
            let mut length = [0; 4];
            assert_eq!(libssh2_graviola_ssh_cipher_length(receiver, 0, packet.as_ptr(), length.as_mut_ptr()), 1);
            assert_eq!(length, hex::<4>("1626bc74"));
            packet[23] ^= 1;
            let corrupted = packet;
            assert_eq!(libssh2_graviola_ssh_cipher_packet(receiver, 0, packet.as_mut_ptr(), 8, 0), 0);
            assert_eq!(packet, corrupted);
            libssh2_graviola_ssh_cipher_free(sender);
            libssh2_graviola_ssh_cipher_free(receiver);
        }
    }

    #[test]
    fn ssh_packet_refuses_nonce_exhaustion() {
        let mut ctx = SshCipher {
            cipher: SshChaCha20Poly1305::new(&[0; 64]),
            packets: u64::from(u32::MAX),
        };
        let mut packet = [0x5a; 20];
        // SAFETY: the context and packet are exclusively borrowed and the packet includes its tag.
        assert_eq!(unsafe { libssh2_graviola_ssh_cipher_packet(&mut ctx, 0, packet.as_mut_ptr(), 4, 1) }, 0);
        assert_eq!(packet, [0x5a; 20]);
    }

    #[test]
    fn verifies_host_signature_and_rejects_changes() {
        let public = [0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a];
        let mut signature = [0xe5,0x56,0x43,0x00,0xc3,0x60,0xac,0x72,0x90,0x86,0xe2,0xcc,0x80,0x6e,0x82,0x8a,0x84,0x87,0x7f,0x1e,0xb8,0xe5,0xd9,0x74,0xd8,0x73,0xe0,0x65,0x22,0x49,0x01,0x55,0x5f,0xb8,0x82,0x15,0x90,0xa3,0x3b,0xac,0xc6,0x1e,0x39,0x70,0x1c,0xf9,0xb4,0x6b,0xd2,0x5b,0xf5,0xf0,0x59,0x5b,0xbe,0x24,0x65,0x51,0x41,0x43,0x8e,0x7a,0x10,0x0b];
        let message = [];
        // SAFETY: all arguments point to arrays of the required size.
        assert_eq!(unsafe { libssh2_graviola_ed25519_verify(public.as_ptr(), signature.as_ptr(), message.as_ptr(), 0) }, 1);
        signature[0] ^= 1;
        // SAFETY: all arguments point to arrays of the required size.
        assert_eq!(unsafe { libssh2_graviola_ed25519_verify(public.as_ptr(), signature.as_ptr(), message.as_ptr(), 0) }, 0);
    }

    #[test]
    fn rejects_low_order_peer_without_changing_output() {
        let private = [7; 32];
        let peer = [0; 32];
        let mut out = [9; 32];
        // SAFETY: all arguments point to arrays of the required size.
        assert_eq!(unsafe { libssh2_graviola_x25519_shared(private.as_ptr(), peer.as_ptr(), out.as_mut_ptr()) }, 0);
        assert_eq!(out, [9; 32]);
    }

    #[test]
    fn hmac_sha1_matches_rfc_2202() {
        let key = [0x0b; 20];
        let message = b"Hi There";
        let mut out = [0; 20];
        // SAFETY: all buffers and the context are valid for their given sizes.
        unsafe {
            let ctx = libssh2_graviola_hmac_new(1, key.as_ptr(), key.len());
            assert!(!ctx.is_null());
            assert_eq!(libssh2_graviola_hmac_update(ctx, message.as_ptr(), 3), 1);
            assert_eq!(libssh2_graviola_hmac_update(ctx, message[3..].as_ptr(), message.len() - 3), 1);
            assert_eq!(libssh2_graviola_hmac_finish(ctx, out.as_mut_ptr(), out.len()), 1);
            libssh2_graviola_hmac_free(ctx);
        }
        assert_eq!(out, [0xb6,0x17,0x31,0x86,0x55,0x05,0x72,0x64,0xe2,0x8b,0xc0,0xb6,0xfb,0x37,0x8c,0x8e,0xf1,0x46,0xbe,0x00]);
    }

    #[test]
    fn incremental_hash_preserves_chunk_boundaries() {
        let ctx = libssh2_graviola_hash_new(256);
        let mut out = [0; 32];
        // SAFETY: ctx is live and the inputs and output have the given sizes.
        unsafe {
            assert_eq!(libssh2_graviola_hash_update(ctx, b"a".as_ptr(), 1), 1);
            assert_eq!(libssh2_graviola_hash_update(ctx, b"bc".as_ptr(), 2), 1);
            assert_eq!(libssh2_graviola_hash_finish(ctx, out.as_mut_ptr(), out.len()), 1);
        }
        assert_eq!(out, [0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad]);
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231() {
        let key = [0x0b; 20];
        let message = b"Hi There";
        let mut out = [0; 32];
        // SAFETY: all buffers and the context are valid for their given sizes.
        unsafe {
            let ctx = libssh2_graviola_hmac_new(256, key.as_ptr(), key.len());
            assert!(!ctx.is_null());
            assert_eq!(libssh2_graviola_hmac_update(ctx, message.as_ptr(), message.len()), 1);
            assert_eq!(libssh2_graviola_hmac_finish(ctx, out.as_mut_ptr(), out.len()), 1);
            libssh2_graviola_hmac_free(ctx);
        }
        assert_eq!(out, [0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7]);
    }

    #[test]
    fn hmac_sha1_hashes_keys_longer_than_a_block() {
        let key = [0xaa; 80];
        let message = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let mut out = [0; 20];
        // SAFETY: all buffers and the context are valid for their given sizes.
        unsafe {
            let ctx = libssh2_graviola_hmac_new(1, key.as_ptr(), key.len());
            assert!(!ctx.is_null());
            assert_eq!(libssh2_graviola_hmac_update(ctx, message.as_ptr(), message.len()), 1);
            assert_eq!(libssh2_graviola_hmac_finish(ctx, out.as_mut_ptr(), out.len()), 1);
            libssh2_graviola_hmac_free(ctx);
        }
        assert_eq!(out, [0xaa,0x4a,0xe5,0xe1,0x52,0x72,0xd0,0x0e,0x95,0x70,0x56,0x37,0xce,0x8a,0x3b,0x55,0xed,0x40,0x21,0x12]);
    }

    #[test]
    fn hmac_short_output_is_rejected_without_writing() {
        let mut out = [0x5a; 19];
        // SAFETY: the empty key and the output buffer meet their size contracts.
        unsafe {
            let ctx = libssh2_graviola_hmac_new(1, std::ptr::null(), 0);
            assert!(!ctx.is_null());
            assert_eq!(libssh2_graviola_hmac_finish(ctx, out.as_mut_ptr(), out.len()), 0);
            libssh2_graviola_hmac_free(ctx);
        }
        assert_eq!(out, [0x5a; 19]);
    }
}
