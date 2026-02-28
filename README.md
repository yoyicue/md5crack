# md5crack

GPU-accelerated MD5 hash cracker for Apple Silicon, using Metal compute shaders.

## Features

- **Plain MD5** — crack raw 32-char hex hashes
- **MD5-crypt ($1$)** — crack Linux `crypt(3)` hashes (`$1$salt$hash` format, 1000 rounds)
- **GPU-accelerated** — parallel dictionary attack via Metal compute shaders
- **CPU verification** — every GPU match is verified on CPU to catch shader bugs
- Auto-detects hash format from input

## Requirements

- macOS with Apple Silicon (M1/M2/M3/M4)
- Rust toolchain

## Build

```
cargo build --release
```

## Usage

```
md5crack <WORDLIST> <HASH>
```

**Plain MD5:**

```
$ md5crack rockyou.txt 5d41402abc4b2a76b9719d911017c592

Mode: Plain MD5
Loaded 14344391 words from rockyou.txt
Found! Password: hello
CPU verification: PASS
```

**MD5-crypt ($1$):**

```
$ md5crack rockyou.txt '$1$test$M9erorcvF.jJgcRU6F4.F1'

Mode: MD5-crypt ($1$)
Salt: test
Found! Password: hello
CPU verification: PASS
```

## Performance

On Apple M-series chips, typical throughput:

| Mode | Speed |
|------|-------|
| Plain MD5 | ~200M words/sec |
| MD5-crypt ($1$) | ~330K words/sec |

MD5-crypt is inherently slower due to 1000 rounds of MD5 per candidate.

## How it works

Words are packed into flat buffers and dispatched to the GPU in batches of 4096. Each GPU thread computes the hash for one word and compares against the target. For MD5-crypt, each thread runs the full crypt(3) algorithm: digest B, digest A with bit manipulation, then 1000 rounds of iterative MD5.

## License

MIT
