use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::exact_cover::{eval_player, Instance};
use crate::field::{add, sub, P};
use crate::prg::Prg;

/// A single player's execution transcript for one round.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct View {
    pub seed: [u8; 32],
    pub x_share: Vec<u8>,
    pub mult_shares: Vec<u8>,
    pub y_share: Vec<u8>,
}

/// Proof data for a single ZKBoo round.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RoundProof {
    pub e: u8,
    pub commits: [[u8; 32]; 3],
    pub y_shares: [Vec<u8>; 3],
    pub open_views: (View, View),
}

/// Complete non-interactive ZKBoo proof across multiple rounds.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Proof {
    pub rounds: Vec<RoundProof>,
}

/// Commits to a player's View using SHA-256 with domain separation.
pub fn commit_view(round_idx: usize, player_idx: u8, view: &View) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"VIEW");
    hasher.update((round_idx as u64).to_be_bytes());
    hasher.update([player_idx]);
    hasher.update(view.seed);
    hasher.update(&view.x_share);
    hasher.update(&view.mult_shares);
    hasher.update(&view.y_share);
    hasher.finalize().into()
}

/// Computes the Fiat-Shamir challenge e in {0, 1, 2}.
/// Includes the instance matrix to prevent weak Fiat-Shamir attacks.
pub fn fiat_shamir_challenge(
    inst: &Instance,
    commits: &[[u8; 32]; 3],
    round_idx: usize,
) -> u8 {
    let mut hasher = Sha256::new();
    hasher.update(b"CHALLENGE");
    hasher.update((inst.m as u64).to_be_bytes());
    hasher.update((inst.n as u64).to_be_bytes());
    for row in &inst.matrix {
        hasher.update(row);
    }
    for c in commits {
        hasher.update(c);
    }
    hasher.update((round_idx as u64).to_be_bytes());
    let hash = hasher.finalize();
    hash[0] % 3
}

/// Splits secret vector `secret_x` into 3 additive shares over F_p.
fn share_secret(secret_x: &[u8], rng: &mut impl Rng) -> [Vec<u8>; 3] {
    let m = secret_x.len();
    let mut x0 = Vec::with_capacity(m);
    let mut x1 = Vec::with_capacity(m);
    let mut x2 = Vec::with_capacity(m);

    for &val in secret_x {
        let r0 = (rng.next_u32() % P as u32) as u16;
        let r1 = (rng.next_u32() % P as u32) as u16;
        // x2 = (secret - x0 - x1) mod P
        let r2 = sub(sub(val as u16, r0), r1);

        x0.push(r0 as u8);
        x1.push(r1 as u8);
        x2.push(r2 as u8);
    }

    [x0, x1, x2]
}

/// Generates a proof for a single round.
pub fn prove_round(inst: &Instance, secret_x: &[u8], round_idx: usize) -> RoundProof {
    let mut rng = rand::rng();

    // 1. Generate 3 random 32-byte seeds (tapes)
    let mut seeds = [[0u8; 32]; 3];
    for seed in &mut seeds {
        rng.fill_bytes(seed);
    }

    // 2. Create 3-party additive secret shares of the witness
    let x_shares = share_secret(secret_x, &mut rng);

    // 3. Simulate all 3 players and build their Views
    let mut views: Vec<View> = Vec::with_capacity(3);
    for i in 0..3 {
        let nxt = (i + 1) % 3;
        let mut prg_i = Prg::new(seeds[i]);
        let mut prg_nxt = Prg::new(seeds[nxt]);

        let (mult_shares, y_share) = eval_player(
            i,
            inst,
            &x_shares[i],
            &x_shares[nxt],
            &mut prg_i,
            &mut prg_nxt,
        );

        views.push(View {
            seed: seeds[i],
            x_share: x_shares[i].clone(),
            mult_shares,
            y_share,
        });
    }

    // 4. Commit to all 3 views
    let commits = [
        commit_view(round_idx, 0, &views[0]),
        commit_view(round_idx, 1, &views[1]),
        commit_view(round_idx, 2, &views[2]),
    ];

    // 5. Derive challenge e via Fiat-Shamir
    let e = fiat_shamir_challenge(inst, &commits, round_idx);
    let e_idx = e as usize;
    let nxt_idx = (e_idx + 1) % 3;

    // 6. Publish all 3 output shares and open the 2 challenged views
    let y_shares = [
        views[0].y_share.clone(),
        views[1].y_share.clone(),
        views[2].y_share.clone(),
    ];
    let open_views = (views[e_idx].clone(), views[nxt_idx].clone());

    RoundProof {
        e,
        commits,
        y_shares,
        open_views,
    }
}

/// Verifies a single ZKBoo round.
pub fn verify_round(inst: &Instance, proof: &RoundProof, round_idx: usize) -> bool {
    if proof.e >= 3 {
        return false;
    }

    // 1. Recompute and check Fiat-Shamir challenge
    let expected_e = fiat_shamir_challenge(inst, &proof.commits, round_idx);
    if proof.e != expected_e {
        return false;
    }

    let e_idx = proof.e as usize;
    let nxt_idx = (e_idx + 1) % 3;
    let (v_e, v_nxt) = &proof.open_views;

    // 2. Check commitments for both opened views
    if commit_view(round_idx, e_idx as u8, v_e) != proof.commits[e_idx] {
        return false;
    }
    if commit_view(round_idx, nxt_idx as u8, v_nxt) != proof.commits[nxt_idx] {
        return false;
    }

    // 3. Check that the opened views' y_shares match the published y_shares
    if v_e.y_share != proof.y_shares[e_idx] || v_nxt.y_share != proof.y_shares[nxt_idx] {
        return false;
    }

    // 4. Verify that the sum of all 3 output shares is the zero vector
    let y_len = inst.n + inst.m;
    if proof.y_shares.iter().any(|y| y.len() != y_len) {
        return false;
    }
    for j in 0..y_len {
        let sum = add(
            add(proof.y_shares[0][j] as u16, proof.y_shares[1][j] as u16),
            proof.y_shares[2][j] as u16,
        );
        if sum != 0 {
            return false;
        }
    }

    // 5. Re-execute player `e` using only the 2 opened views
    if v_e.x_share.len() != inst.m || v_nxt.x_share.len() != inst.m {
        return false;
    }
    let mut prg_e = Prg::new(v_e.seed);
    let mut prg_nxt = Prg::new(v_nxt.seed);
    let (recomputed_mult, recomputed_y) = eval_player(
        e_idx,
        inst,
        &v_e.x_share,
        &v_nxt.x_share,
        &mut prg_e,
        &mut prg_nxt,
    );

    recomputed_mult == v_e.mult_shares && recomputed_y == v_e.y_share
}

/// Generates a full non-interactive proof with `num_rounds` parallel repetitions.
pub fn prove(inst: &Instance, secret_x: &[u8], num_rounds: usize) -> Proof {
    let rounds = (0..num_rounds)
        .map(|r| prove_round(inst, secret_x, r))
        .collect();
    Proof { rounds }
}

/// Verifies all rounds of a ZKBoo proof.
pub fn verify(inst: &Instance, proof: &Proof) -> bool {
    if proof.rounds.is_empty() {
        return false;
    }
    proof
        .rounds
        .iter()
        .enumerate()
        .all(|(r, round)| verify_round(inst, round, r))
}
