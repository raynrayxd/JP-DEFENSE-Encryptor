use crate::{Crypto, Error, Header, KeyFile, Password, Result};
use zeroize::Zeroizing;

pub(crate) fn derive<C: Crypto>(
    crypto: &mut C,
    password: Password,
    keyfile: &KeyFile,
    header: &Header,
) -> Result<Zeroizing<[u8; 32]>> {
    let mut pkey = Zeroizing::new([0; 32]);
    crypto.argon2id(
        &password.0,
        header.bytes[32..48].try_into().map_err(|_| Error::Format)?,
        header.memory_kib,
        &mut pkey,
    )?;
    drop(password);
    let mut ikm = Zeroizing::new([0; 64]);
    ikm[..32].copy_from_slice(&keyfile.0[16..]);
    ikm[32..].copy_from_slice(&pkey[..]);
    drop(pkey);
    const CONTEXT: &[u8] = b"JENC/v1/secretstream\0";
    // Same concatenation as HKDF expand_multi_info; only public header bytes.
    let mut info = [0; CONTEXT.len() + 80];
    info[..CONTEXT.len()].copy_from_slice(CONTEXT);
    info[CONTEXT.len()..].copy_from_slice(&header.bytes[..80]);
    let mut key = Zeroizing::new([0; 32]);
    crypto.hkdf_sha256(&header.bytes[48..80], &ikm[..], &info, &mut key)?;
    Ok(key)
}
