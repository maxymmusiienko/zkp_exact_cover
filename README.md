# zkboo_exact_cover

A minimal from-scratch implementation of the ZKBoo (MPC-in-the-Head) zero-knowledge proof protocol in Rust for the NP-complete Exact Cover problem over `F_251`.

## Overview

Given a binary matrix `M` of size `m × n` (with entries in `{0, 1}`), the prover demonstrates knowledge of a binary vector `x` of length `m` such that every column is covered exactly once, without revealing `x`.

The verification circuit consists of two sets of constraints over `F_251`:
- Linear column checks: `sum(M[r][c] * x[r]) - 1 = 0` for `r = 0..m-1`
- Non-linear binary checks: `x[r] * (x[r] - 1) = 0`

## Protocol Details

- 3-party additive secret sharing over `F_251`.
- Deterministic counter-mode SHA-256 PRG for generating masking tapes from 32-byte seeds.
- Domain-separated SHA-256 commitments (`VIEW`) and Fiat-Shamir challenges (`CHALLENGE`) bound to the instance matrix, round index, and player index.
- Default configuration uses 219 rounds, targeting a soundness error of `(2/3)^219 < 2^-128`.

## Project Structure

- `src/field.rs` — arithmetic modulo `P = 251`.
- `src/prg.rs` — deterministic PRG based on counter-mode SHA-256.
- `src/exact_cover.rs` — instance validation and single-player circuit evaluation (`eval_player`).
- `src/zkboo.rs` — view commitments, Fiat-Shamir heuristic, `prove`, and `verify`.
- `src/main.rs` — benchmark runner and unit tests.

## Usage

Run the test suite:

```bash
cargo test
```

Run the benchmark in release mode:

```bash
cargo run --release
```

## Disclaimer

This repository is intended for educational purposes only and is not audited for production use.
