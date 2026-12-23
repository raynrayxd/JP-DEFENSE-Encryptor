use jenc_core::Password;
use jenc_crypto_native::{NativeCrypto, WipingAllocator};
use std::{
    io::{self, Read},
    path::PathBuf,
};
use zeroize::Zeroizing;

#[global_allocator]
static ALLOCATOR: WipingAllocator<std::alloc::System> =
    WipingAllocator::new(std::alloc::System);
fn error_json(e: jenc_file_native::JobError) -> String {
    let storage:Vec<_>=[e.storage.as_ref(),e.cleanup.as_ref()].into_iter().flatten().map(|s|serde_json::json!({"published_output":s.published_path,"residual":s.residual_path,"cause":format!("{:?}",s.cause.kind())})).collect();
    serde_json::json!({"error":format!("{e:?}"),"published_key":e.published_key,"storage_errors":storage}).to_string()
}
fn read_password(reader: &mut impl Read, creating: bool) -> Result<Password, String> {
    let mut bytes = Zeroizing::new(vec![0; 1025]);
    let mut count = 0;
    loop {
        match reader.read(&mut bytes[count..]) {
            Ok(0) => break,
            Ok(n) => {
                count += n;
                if count == bytes.len() {
                    return Err("invalid password".into());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("password input".into()),
        }
    }
    bytes.truncate(count);
    Password::new(std::mem::take(&mut *bytes), creating).map_err(|_| "invalid password".into())
}
fn run() -> Result<serde_json::Value, String> {
    let a: Vec<String> = std::env::args().collect();
    if a.len() == 5 && a[1] == "import-key" {
        let mut crypto = NativeCrypto::load(&PathBuf::from(&a[2])).map_err(|_| "DLL")?;
        return jenc_file_native::import_key(
            &mut crypto,
            &PathBuf::from(&a[3]),
            &PathBuf::from(&a[4]),
        )
        .map(|p| serde_json::json!({"status":"verified","key":p}))
        .map_err(error_json);
    }
    if a.len() < 6 {
        return Err("Usage: jenc-cli encrypt DLL SOURCE OUTPUT_DIR KEY_DIR [65536|262144] | decrypt DLL CONTAINER KEY OUTPUT_DIR [NEW_NAME]. Password: exact UTF-8 stdin bytes until EOF; no newline.".into());
    }
    let pw = read_password(&mut io::stdin(), a[1] == "encrypt")?;
    let mut crypto = NativeCrypto::load(&PathBuf::from(&a[2]))
        .map_err(|_| "cannot load pinned libsodium 1.0.22")?;
    #[cfg(windows)]
    let _pin = if a[1] == "decrypt" {
        Some(jenc_file_native::pin_v2_container(&PathBuf::from(&a[3]), None).map_err(error_json)?)
    } else {
        None
    };
    let result = match a[1].as_str() {
        "encrypt" => jenc_file_native::encrypt_file(
            &mut crypto,
            &PathBuf::from(&a[3]),
            &PathBuf::from(&a[4]),
            &PathBuf::from(&a[5]),
            pw,
            a.get(6)
                .map_or(Ok(65536), |s| s.parse())
                .map_err(|_| "memory parameter")?,
            &mut |_, _, _| true,
        )
        .map(|v| serde_json::json!({"status":"verified","key":v.key,"container":v.container})),
        "decrypt" => jenc_file_native::decrypt_file(
            &mut crypto,
            &PathBuf::from(&a[3]),
            &PathBuf::from(&a[4]),
            &PathBuf::from(&a[5]),
            a.get(6).map(String::as_str),
            pw,
            &mut |_, _, _| true,
        )
        .map(|v| serde_json::json!({"status":"verified","file":v})),
        _ => return Err("unknown command".into()),
    };
    result.map_err(error_json)
}

fn main() {
    match run() {
        Ok(v) => println!("{v}"),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}
