use crate::field::{add, mul, sub, P};
use crate::prg::Prg;

pub struct Instance {
    pub m: usize, // number of rows (subsets)
    pub n: usize, // number of columns (universe elements)
    pub matrix: Vec<Vec<u8>>,
}

impl Instance {
    pub fn new(matrix: Vec<Vec<u8>>) -> Self {
        let m = matrix.len();
        assert!(m > 0, "Matrix cannot be empty");
        assert!(
            (m as u16) < P,
            "Number of rows ({m}) must be less than field modulus P ({P})"
        );

        let n = matrix[0].len();
        assert!(n > 0, "Matrix must have at least one column");
        for row in &matrix {
            assert_eq!(row.len(), n, "All matrix rows must have the same length");
            for &val in row {
                assert!(val == 0 || val == 1, "Matrix must be binary (0 or 1)");
            }
        }

        Self { m, n, matrix }
    }
}

/// Evaluates the Exact Cover circuit for player `i` (0, 1, or 2).
/// Only accesses player `i`'s data and right neighbor `nxt = (i + 1) % 3`.
/// Returns `(mult_shares, y_share)`.
pub fn eval_player(
    i: usize,
    inst: &Instance,
    x_i: &[u8],
    x_nxt: &[u8],
    prg_i: &mut Prg,
    prg_nxt: &mut Prg,
) -> (Vec<u8>, Vec<u8>) {
    let nxt = (i + 1) % 3;
    
    // 1. Linear column residuals: sum(M[r][c] * x[r]) - 1 == 0
    let mut col_residuals = Vec::with_capacity(inst.n);
    for c in 0..inst.n {
        let mut acc: u16 = 0;
        for r in 0..inst.m {
            if inst.matrix[r][c] == 1 {
                acc = add(acc, x_i[r] as u16);
            }
        }
        // Only player 0 subtracts the public 1 (1 = 1 + 0 + 0 mod P)
        if i == 0 {
            acc = sub(acc, 1);
        }
        col_residuals.push(acc as u8);
    }

    // 2. Non-linear binary check: x[r] * (x[r] - 1) == 0
    let mut mult_shares = Vec::with_capacity(inst.m);
    for r in 0..inst.m {
        let a_i = x_i[r] as u16;
        let a_nxt = x_nxt[r] as u16;

        let b_i = if i == 0 { sub(a_i, 1) } else { a_i };
        let b_nxt = if nxt == 0 { sub(a_nxt, 1) } else { a_nxt };

        let r_i = prg_i.next_fe() as u16;
        let r_nxt = prg_nxt.next_fe() as u16;

        // c_i = (a_i * b_i + a_i * b_nxt + a_nxt * b_i + r_i - r_nxt) mod P
        let term1 = mul(a_i, b_i);
        let term2 = mul(a_i, b_nxt);
        let term3 = mul(a_nxt, b_i);
        let sum = add(add(term1, term2), term3);
        let c_i = sub(add(sum, r_i), r_nxt);

        mult_shares.push(c_i as u8);
    }

    // Final verification vector: [col_checks | mult_shares]
    let mut y_share = Vec::with_capacity(inst.n + inst.m);
    y_share.extend_from_slice(&col_residuals);
    y_share.extend_from_slice(&mult_shares);

    (mult_shares, y_share)
}
