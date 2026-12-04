//! What an attacker with a copy of the vault file can do: guess passwords offline.
//! No back-off applies offline; the only cost is the Argon2id derivation per guess.
//!
//!     cargo run --release --example crack_attempt -- <vault.db> [wordlist.txt]
//!
//! Prints the time per guess and, with a word list, tries each line as the password.

use std::time::Instant;

use keyvault::Vault;

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .expect("usage: crack_attempt <vault.db> [wordlist]");
    let words: Vec<String> = match args.next() {
        Some(f) => std::fs::read_to_string(f)
            .expect("read word list")
            .lines()
            .map(str::to_owned)
            .collect(),
        None => [
            "123456",
            "password",
            "12345678",
            "qwerty",
            "admin",
            "letmein",
            "iloveyou",
            "keyvault",
            "password123",
            "demo-password",
        ]
        .map(String::from)
        .to_vec(),
    };
    let v = Vault::open(std::path::Path::new(&path)).expect("open vault");
    let (_, params) = v.kdf_info().expect("vault not created");
    println!(
        "KDF: Argon2id, {} MiB, {} passes, {} lane(s)",
        params.m_cost_kib / 1024,
        params.t_cost,
        params.p_cost
    );
    let start = Instant::now();
    for (i, w) in words.iter().enumerate() {
        if v.verify_password(w.as_bytes()).is_ok() {
            println!("FOUND after {} guesses: {w}", i + 1);
            report(start, i + 1);
            return;
        }
    }
    println!("not found in {} guesses", words.len());
    report(start, words.len());
}

fn report(start: Instant, n: usize) {
    let per = start.elapsed().as_secs_f64() / n as f64;
    println!(
        "{:.3} s per guess on one core ({:.1} guesses/s)",
        per,
        1.0 / per
    );
    // A rough upper bound for a well-funded attacker: 1,000 such cores.
    let rate = 1000.0 / per;
    for (label, space) in [
        ("8 random lowercase letters", 26f64.powi(8)),
        ("10 random letters+digits", 62f64.powi(10)),
        ("4 random words (7776-word list)", 7776f64.powi(4)),
        ("5 random words", 7776f64.powi(5)),
    ] {
        let years = space / 2.0 / rate / 3.156e7;
        println!("  {label:<34} ~{years:.1e} years on 1,000 cores");
    }
}
