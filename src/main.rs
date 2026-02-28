mod gpu;
mod md5_cpu;

use clap::Parser;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser)]
#[command(name = "md5crack", about = "GPU-accelerated MD5 hash cracker for Apple Silicon")]
struct Args {
    /// Path to wordlist file
    wordlist: PathBuf,

    /// Target MD5 hash (hex string or $1$salt$hash format)
    hash: String,
}

const BATCH_SIZE: usize = 4096;

enum HashMode {
    Plain { target: [u8; 16] },
    Crypt { salt: Vec<u8>, target: [u8; 16] },
}

/// Parse a $1$salt$encoded_hash string into (salt, 16-byte hash)
fn parse_md5_crypt_hash(s: &str) -> Option<(Vec<u8>, [u8; 16])> {
    let s = s.strip_prefix("$1$")?;
    let dollar = s.find('$')?;
    let salt = s[..dollar].as_bytes().to_vec();
    let encoded = &s[dollar + 1..];
    let hash = md5_cpu::crypt_base64_decode(encoded)?;
    Some((salt, hash))
}

fn main() {
    let args = Args::parse();

    let mode = if args.hash.starts_with("$1$") {
        let (salt, target) = parse_md5_crypt_hash(&args.hash)
            .unwrap_or_else(|| {
                eprintln!("Error: Invalid $1$ hash format. Expected $1$salt$hash");
                std::process::exit(1);
            });
        println!("Mode: MD5-crypt ($1$)");
        println!("Salt: {}", String::from_utf8_lossy(&salt));
        HashMode::Crypt { salt, target }
    } else {
        let target_bytes = hex::decode(&args.hash).expect("Invalid hex hash string");
        if target_bytes.len() != 16 {
            eprintln!("Error: MD5 hash must be exactly 32 hex characters (16 bytes)");
            std::process::exit(1);
        }
        let mut target = [0u8; 16];
        target.copy_from_slice(&target_bytes);
        println!("Mode: Plain MD5");
        HashMode::Plain { target }
    };

    // Read wordlist (lossy: rockyou.txt contains non-UTF-8 bytes)
    let raw = std::fs::read(&args.wordlist)
        .unwrap_or_else(|e| {
            eprintln!("Error reading wordlist: {}", e);
            std::process::exit(1);
        });
    let wordlist = String::from_utf8_lossy(&raw);
    let words: Vec<&str> = wordlist.lines().collect();
    let total_words = words.len();

    println!("Loaded {} words from {}", total_words, args.wordlist.display());
    println!("Target hash: {}", args.hash);

    // Find shader path relative to current dir
    let shader_path = find_shader_path();
    println!("Using shader: {}", shader_path.display());

    let cracker = gpu::GpuCracker::new(&shader_path);

    let start = Instant::now();
    let mut checked = 0usize;

    for batch in words.chunks(BATCH_SIZE) {
        let found = match &mode {
            HashMode::Plain { target } => cracker.crack_batch(batch, target),
            HashMode::Crypt { salt, target } => cracker.crack_batch_crypt(batch, salt, target),
        };

        if let Some(found) = found {
            let elapsed = start.elapsed();
            println!("\nFound! Password: {}", found);
            println!(
                "Checked {} words in {:.3}s ({:.0} words/sec)",
                checked + batch.len(),
                elapsed.as_secs_f64(),
                (checked + batch.len()) as f64 / elapsed.as_secs_f64()
            );

            // CPU verification
            match &mode {
                HashMode::Plain { target } => {
                    let cpu_hash = md5_cpu::md5(found.as_bytes());
                    if cpu_hash == *target {
                        println!("CPU verification: PASS");
                    } else {
                        println!("CPU verification: FAIL (bug in GPU implementation!)");
                    }
                }
                HashMode::Crypt { salt, target } => {
                    let cpu_hash = md5_cpu::md5_crypt(found.as_bytes(), salt);
                    if cpu_hash == *target {
                        println!("CPU verification: PASS");
                    } else {
                        println!("CPU verification: FAIL (bug in GPU implementation!)");
                    }
                }
            }
            return;
        }
        checked += batch.len();

        // Progress update every 10 batches
        if (checked / BATCH_SIZE) % 10 == 0 && checked > 0 {
            let elapsed = start.elapsed().as_secs_f64();
            eprint!(
                "\rChecked {}/{} words ({:.0} words/sec)...",
                checked,
                total_words,
                checked as f64 / elapsed
            );
        }
    }

    let elapsed = start.elapsed();
    println!(
        "\nNot found. Checked {} words in {:.3}s ({:.0} words/sec)",
        total_words,
        elapsed.as_secs_f64(),
        total_words as f64 / elapsed.as_secs_f64()
    );
}

fn find_shader_path() -> PathBuf {
    let candidates = [
        PathBuf::from("shaders/md5.metal"),
        PathBuf::from("../shaders/md5.metal"),
    ];

    // Also try relative to the executable
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            let exe_candidate = exe_dir.join("../../shaders/md5.metal");
            if exe_candidate.exists() {
                return exe_candidate;
            }
        }
    }

    for path in &candidates {
        if path.exists() {
            return path.clone();
        }
    }

    candidates[0].clone()
}
