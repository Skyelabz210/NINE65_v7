use exact_transcendentals::order34::{AdmissionError, Order34Source};

fn phases(s: &Order34Source) -> (i128, i128) {
    let p = s.phases(&s.primary(), Some(&s.star())).unwrap();
    (p.order34, p.order10)
}

#[test]
fn full_shell_all_winding_classes_and_signed_extremes() {
    for winding in -8..=8 {
        for r in 0..30_030 {
            let x: i128 = 30_030 * winding + r;
            assert_eq!(
                phases(&Order34Source::descend(x)),
                (x.rem_euclid(34), x.rem_euclid(10))
            );
        }
    }
    for x in [i128::MIN, i128::MAX, 901_830_930] {
        assert_eq!(
            phases(&Order34Source::descend(x)),
            (x.rem_euclid(34), x.rem_euclid(10))
        );
    }
}

#[test]
fn wrong_source_old_epoch_even_when_residues_equal_and_missing() {
    let mut s = Order34Source::descend(0);
    let equal = Order34Source::descend(0);
    let collision = Order34Source::descend(30_030);
    let (primary, star) = (s.primary(), s.star());
    assert_eq!(s.phases(&primary, None), Err(AdmissionError::MissingStar));
    for foreign in [equal.star(), collision.star()] {
        assert_eq!(
            s.phases(&primary, Some(&foreign)),
            Err(AdmissionError::ForeignOrStaleStar)
        );
    }
    assert_eq!(
        s.phases(&equal.primary(), Some(&star)),
        Err(AdmissionError::ForeignOrStalePrimary)
    );
    s.advance_by(0);
    assert_eq!(phases(&s), (0, 0));
    assert_eq!(
        s.phases(&primary, Some(&star)),
        Err(AdmissionError::ForeignOrStalePrimary)
    );
    assert_eq!(
        s.phases(&s.primary(), Some(&star)),
        Err(AdmissionError::ForeignOrStaleStar)
    );
}

#[test]
fn signed_trajectory_continues_in_residues_only() {
    let mut s = Order34Source::descend(-1);
    assert_eq!(phases(&s), (33, 9));
    s.advance_by(1);
    assert_eq!(phases(&s), (0, 0));
    s.advance_by(30_030);
    assert_eq!(phases(&s), (8, 0));
    let mut s = Order34Source::descend(i128::MAX);
    s.advance_by(i128::MAX);
    assert_eq!(
        phases(&s),
        ((2 * (i128::MAX % 34)) % 34, (2 * (i128::MAX % 10)) % 10)
    );
}
