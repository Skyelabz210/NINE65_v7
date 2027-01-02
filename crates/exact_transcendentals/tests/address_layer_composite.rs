//! Composite-modulus regression tests for the address-layer inversion gate.
use exact_transcendentals::arrow_step::{mat_identity, mat_inv_mod, mat_mul_mod, ArrowStep};

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

fn check_inverse(a: &[u64], n: usize, m: u64, inv: &[u64]) {
    let id = mat_identity(n);
    assert_eq!(mat_mul_mod(a, inv, n, m), id, "A*inv mod {m}");
    assert_eq!(mat_mul_mod(inv, a, n, m), id, "inv*A mod {m}");
}

#[test]
fn composite_unit_without_an_initial_unit_pivot() {
    // Both first-column entries are nonunits modulo 6, but det = -5 is a unit.
    let a = [2, 3, 3, 2];
    let inv = mat_inv_mod(&a, 2, 6).expect("determinant -5 is a unit mod 6");
    check_inverse(&a, 2, 6, &inv);
    let scalar = mat_inv_mod(&[5], 1, 6).expect("5 is its own inverse mod 6");
    assert_eq!(scalar, vec![5]); // Fermat's exponent m-2 returned 1 here.
}

#[test]
fn exact_unit_gate_covers_30031_and_shared_factors() {
    let m = 30_031u64; // 59 * 509
    assert_eq!(59 * 509, m);
    assert!(mat_inv_mod(&[59], 1, m).is_none());
    assert!(mat_inv_mod(&[509], 1, m).is_none());
    let a = [59, 1, 1, 0]; // determinant -1, despite a nonunit first pivot
    let inv = mat_inv_mod(&a, 2, m).unwrap();
    check_inverse(&a, 2, m, &inv);
}

#[test]
fn all_two_by_two_matrices_against_independent_determinant_rule() {
    for m in 2u64..=10 {
        for a in 0..m {
            for b in 0..m {
                for c in 0..m {
                    for d in 0..m {
                        let mat = [a, b, c, d];
                        let det = (a as i128 * d as i128 - b as i128 * c as i128)
                            .rem_euclid(m as i128) as u64;
                        let got = mat_inv_mod(&mat, 2, m);
                        assert_eq!(got.is_some(), gcd(det, m) == 1, "m={m}, A={mat:?}");
                        if let Some(inv) = got {
                            check_inverse(&mat, 2, m, &inv);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn arbitrary_precision_row_swaps_and_input_boundaries() {
    let m = u64::MAX;
    let a = [m - 1, 0, 0, 0, m - 1, 0, 0, 0, m - 1];
    let inv = mat_inv_mod(&a, 3, m).unwrap();
    check_inverse(&a, 3, m, &inv); // determinant exceeds i128
    let swap = [0, 1, 1, 0];
    check_inverse(&swap, 2, 36, &mat_inv_mod(&swap, 2, 36).unwrap());
    assert!(mat_inv_mod(&[1, 2, 3], 2, 7).is_none());
    assert!(mat_inv_mod(&[1], 1, 0).is_none());
    assert!(mat_inv_mod(&[1], 1, 1).is_none());
    assert!(mat_inv_mod(&[], usize::MAX, 7).is_none());
    assert_eq!(mat_inv_mod(&[], 0, 7), Some(vec![]));
}

#[test]
fn composite_heat_step_round_trip_and_nonunit_refusal() {
    let arrow = ArrowStep::for_heat(4, 1, 0, 5, &[36, 30_031]);
    let initial = vec![vec![0, 1, 17, 35], vec![1, 2, 30_000, 30_030]];
    let emitted = arrow.apply(&initial);
    assert_eq!(arrow.unfold(1, 0, &emitted), Some(initial));
    let blocked = ArrowStep::for_heat(4, 6, 0, 5, &[36]);
    assert_eq!(blocked.reversible_lanes(6, 0), vec![false]);
    assert!(blocked.unfold(6, 0, &[vec![1, 2, 3, 4]]).is_none());
}

#[test]
fn three_by_three_determinants_against_independent_expansion() {
    let mut seed = 0x1ace_2715_u64;
    for m in 2u64..=32 {
        for _ in 0..200 {
            let mut a = [0u64; 9];
            for value in &mut a {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                *value = (seed >> 24) % m;
            }
            let b: Vec<i128> = a.iter().map(|&v| v as i128).collect();
            let det = (b[0] * (b[4] * b[8] - b[5] * b[7]) - b[1] * (b[3] * b[8] - b[5] * b[6])
                + b[2] * (b[3] * b[7] - b[4] * b[6]))
                .rem_euclid(m as i128) as u64;
            let inv = mat_inv_mod(&a, 3, m);
            assert_eq!(inv.is_some(), gcd(det, m) == 1, "m={m}, A={a:?}");
            if let Some(inv) = inv {
                check_inverse(&a, 3, m, &inv);
            }
        }
    }
}
