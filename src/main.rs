mod exact_cover;
mod field;
mod prg;
mod zkboo;

use std::time::Instant;

use exact_cover::Instance;
use zkboo::{prove, verify};

fn main() {
    // Small Exact Cover example (5 subsets x 4 elements)
    // Valid cover: row 1 ({1, 2}) + row 3 ({3, 4}) => x = [0, 1, 0, 1, 0]
    let matrix = vec![
        vec![1, 0, 1, 0], // row 0: {1, 3}
        vec![1, 1, 0, 0], // row 1: {1, 2}
        vec![0, 1, 1, 0], // row 2: {2, 3}
        vec![0, 0, 1, 1], // row 3: {3, 4}
        vec![1, 0, 0, 1], // row 4: {1, 4}
    ];
    let inst = Instance::new(matrix);
    let secret_x = vec![0, 1, 0, 1, 0];
    let num_rounds = 219; // (2/3)^219 < 2^-128 soundness error

    let t0 = Instant::now();
    let proof = prove(&inst, &secret_x, num_rounds);
    let prove_time = t0.elapsed();

    let t1 = Instant::now();
    let ok = verify(&inst, &proof);
    let verify_time = t1.elapsed();

    let proof_bytes = bincode::serialize(&proof)
        .expect("Failed to serialize proof")
        .len();

    println!("Rounds:      {}", num_rounds);
    println!("Valid proof: {}", ok);
    println!("Prove time:  {:?}", prove_time);
    println!("Verify time: {:?}", verify_time);
    println!("Proof size:  {:.2} KB ({} bytes)", proof_bytes as f64 / 1024.0, proof_bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::{add, sub, P};
    use crate::zkboo::{commit_view, prove_round, verify_round};

    fn sample_instance() -> Instance {
        // Universe size n = 4, subsets m = 5
        Instance::new(vec![
            vec![1, 0, 1, 0], // row 0
            vec![1, 1, 0, 0], // row 1
            vec![0, 1, 1, 0], // row 2
            vec![0, 0, 1, 1], // row 3
            vec![1, 0, 0, 1], // row 4
        ])
    }

    #[test]
    fn test_valid_exact_cover() {
        let inst = sample_instance();
        // row 1 + row 3 covers every column exactly once
        let secret_x = vec![0, 1, 0, 1, 0];
        let proof = prove(&inst, &secret_x, 30);
        assert!(verify(&inst, &proof), "Honest proof must be accepted");
    }

    #[test]
    fn test_overlapping_cover_rejected() {
        let inst = sample_instance();
        // row 0 ({1, 3}) + row 1 ({1, 2}) + row 3 ({3, 4}) overlaps on columns 0 and 2
        let bad_x = vec![1, 1, 0, 1, 0];
        let proof = prove(&inst, &bad_x, 30);
        assert!(
            !verify(&inst, &proof),
            "Overlapping cover must be rejected by col_residuals"
        );
    }

    #[test]
    fn test_non_binary_attack_rejected() {
        // Simple 2x2 instance where non-binary x satisfies linear column checks:
        // col 0: 1*2 + 1*(P-1) = 1 mod P
        // col 1: 0*2 + 1*1     = 1 mod P  (using 3x2 below)
        let inst = Instance::new(vec![
            vec![1, 0], // row 0
            vec![1, 1], // row 1
            vec![1, 0], // row 2
        ]);
        // Check column sums for x = [2, 1, P - 2]:
        // col 0: 2 + 1 + (P - 2) = 1 mod P (PASSES col_residuals!)
        // col 1: 1               = 1 mod P (PASSES col_residuals!)
        // Binary check: x[0]*(x[0]-1) = 2*1 = 2 != 0 (MUST FAIL mult_shares!)
        let non_binary_x = vec![2, 1, sub(0, 2) as u8];
        let proof = prove(&inst, &non_binary_x, 30);
        assert!(
            !verify(&inst, &proof),
            "Non-binary witness must be rejected by mult_shares"
        );
    }

    #[test]
    fn test_tampered_view_rejected() {
        let inst = sample_instance();
        let secret_x = vec![0, 1, 0, 1, 0];
        let round_idx = 0;

        let mut round_proof = prove_round(&inst, &secret_x, round_idx);
        let e = round_proof.e as usize;

        // Tamper with one byte in open_views.0.y_share and fix the sum with y_shares[(e+2)%3]
        // so the sum-to-zero check still passes.
        let hidden = (e + 2) % 3;
        round_proof.open_views.0.y_share[0] =
            add(round_proof.open_views.0.y_share[0] as u16, 1) as u8;
        round_proof.y_shares[e][0] = round_proof.open_views.0.y_share[0];
        round_proof.y_shares[hidden][0] =
            sub(round_proof.y_shares[hidden][0] as u16, 1) as u8;

        // Even if the attacker recomputes the commitment for the tampered view,
        // verify_round must still catch the mismatch during eval_player re-execution.
        round_proof.commits[e] = commit_view(round_idx, e as u8, &round_proof.open_views.0);

        assert!(
            !verify_round(&inst, &round_proof, round_idx),
            "Tampered View must be rejected by commitment or re-execution check"
        );
    }
}
