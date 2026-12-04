//! Release signing tool (used by the release workflow; maintainers only).
//!
//!     cargo run --example release_sign -- keygen <secret-key-file>
//!         Creates a new signing key (hex, 32 bytes) and prints its public key.
//!     cargo run --example release_sign -- sign <file>...
//!         Reads the hex secret key from the KEYVAULT_SIGNING_KEY environment variable and
//!         writes <file>.sig next to each file.
//!     cargo run --example release_sign -- verify <file>...
//!         Checks <file>.sig against the public key built into the app.
//!
//! Keep the secret key out of git. Anyone who has it can ship updates to every user.

use ed25519_dalek::{Signer, SigningKey};
use keyvault::release::{from_hex, signed_message, to_hex, verify};
use std::path::Path;
use zeroize::Zeroizing;

fn name_of(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .expect("file name")
        .to_owned()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let out = args.get(1).expect("keygen <secret-key-file>");
            assert!(
                !Path::new(out).exists(),
                "{out} already exists; refusing to overwrite a signing key"
            );
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut seed[..]).expect("OS randomness");
            let key = SigningKey::from_bytes(&seed);
            std::fs::write(out, to_hex(&seed[..])).expect("write key");
            println!("{}", to_hex(key.verifying_key().as_bytes()));
        }
        Some("sign") => {
            let hex = Zeroizing::new(
                std::env::var("KEYVAULT_SIGNING_KEY").expect("KEYVAULT_SIGNING_KEY not set"),
            );
            let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
                from_hex(hex.trim())
                    .and_then(|v| v.try_into().ok())
                    .expect("KEYVAULT_SIGNING_KEY must be 64 hex characters"),
            );
            let key = SigningKey::from_bytes(&seed);
            for f in &args[1..] {
                let path = Path::new(f);
                let data = std::fs::read(path).expect("read file");
                let sig = key.sign(&signed_message(&name_of(path), &data));
                let sig_path = format!("{f}.sig");
                std::fs::write(&sig_path, to_hex(&sig.to_bytes())).expect("write sig");
                // Prove the pipeline key matches the key built into the app.
                verify(&name_of(path), &data, &to_hex(&sig.to_bytes()))
                    .expect("signature does not verify with the built-in public key");
                println!("signed {f}");
            }
        }
        Some("verify") => {
            for f in &args[1..] {
                let path = Path::new(f);
                let data = std::fs::read(path).expect("read file");
                let sig = std::fs::read_to_string(format!("{f}.sig")).expect("read sig");
                match verify(&name_of(path), &data, &sig) {
                    Ok(()) => println!("ok   {f}"),
                    Err(e) => {
                        println!("FAIL {f}: {e}");
                        std::process::exit(1);
                    }
                }
            }
        }
        _ => {
            eprintln!("usage: release_sign keygen <file> | sign <file>... | verify <file>...");
            std::process::exit(2);
        }
    }
}
