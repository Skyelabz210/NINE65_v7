//! End-to-end heterogeneous CRAM 3-SAT test through UNHAL -> MANA.
//!
//! Each MANA task owns one B5 residue lane and evaluates the complete batch
//! of formulas/assignments for that lane. The schema remains heterogeneous:
//! lane i executes schema[i]'s operator at every gate stage. The five lane
//! outputs are then compared bit-for-bit with one another and with an
//! independent Boolean oracle.
//!
//! Run:
//! cargo test -p nine65 --test cram_3sat_mana -- --nocapture

use exact_transcendentals::cram_machine::{Cram, DISCRIMINATING_BASIS};
use exact_transcendentals::cram_ops::{parse_schema, CramOp, Schema};
use exact_transcendentals::s7::{S7Frame, SisterRole, SisterSpec};
use std::collections::{BTreeMap, BTreeSet};
use unhal::accelerator::{Accelerator, AcceleratorConfig};

type Clause = [(usize, bool); 3];

#[derive(Clone, Debug)]
struct Formula {
    n: usize,
    clauses: Vec<Clause>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Row {
    assignment_values: Vec<u8>,
    sat: bool,
    witness: Option<usize>,
}

#[derive(Clone)]
struct LaneResult {
    worker: String,
    rows: Vec<Row>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ResidueAmbiguityWitness {
    formula_index: usize,
    variable: usize,
    left_assignment: usize,
    right_assignment: usize,
    quadratic_signature: [u8; 3],
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ResidueObservabilityReport {
    satisfiable_formulas: usize,
    unsatisfiable_formulas: usize,
    satisfying_assignments: usize,
    target_queries: usize,
    formula_forced_targets: usize,
    square_signature_targets: usize,
    square_signature_ambiguities: usize,
    linear_mod3_resolutions: usize,
    linear_mod3_reads: usize,
    targets_after_refinement: usize,
    unresolved_after_refinement: usize,
    ambiguity_witnesses: Vec<ResidueAmbiguityWitness>,
}

/// Quadratic-index observation, evaluated only on the distinct prime lanes
/// 3, 5 and 7 through CRAM Sqr -> Mul -> Add.
fn quadratic_signature(assignment: usize, n: usize) -> [u8; 3] {
    let primes = [3u64, 5, 7];
    let mut signature = [0u8; 3];

    for (lane, &prime) in primes.iter().enumerate() {
        let mut sum = 0u64;
        for variable in 0..n {
            let index = (variable + 1) as u64;
            let bit = ((assignment >> variable) & 1) as u64;
            let weight = CramOp::Sqr
                .apply(index, 0, prime)
                .expect("squaring an index is defined on every prime lane");
            let term = CramOp::Mul
                .apply(weight, bit, prime)
                .expect("multiplication is defined on every prime lane");
            sum = CramOp::Add
                .apply(sum, term, prime)
                .expect("addition is defined on every prime lane");
        }
        signature[lane] = sum as u8;
    }
    signature
}

/// Target-demanded linear observation. It is not called unless a target
/// collides under the quadratic packet.
fn linear_signature_mod3(assignment: usize, n: usize) -> u8 {
    let mut sum = 0u64;
    for variable in 0..n {
        let index = (variable + 1) as u64;
        let bit = ((assignment >> variable) & 1) as u64;
        let term = CramOp::Mul
            .apply(index, bit, 3)
            .expect("linear observation multiplication is defined mod 3");
        sum = CramOp::Add
            .apply(sum, term, 3)
            .expect("linear observation addition is defined mod 3");
    }
    sum as u8
}

/// Returns an ambiguity witness if one observation fiber contains satisfying
/// assignments that disagree on the target. An optional cached linear packet
/// is shared across all target queries for this formula.
fn target_collision_witness(
    assignment_values: &[u8],
    n: usize,
    target_variable: usize,
    linear_observations: Option<&[Option<u8>]>,
) -> Option<(usize, usize)> {
    let mut fibers: BTreeMap<([u8; 3], u8), [Option<usize>; 2]> = BTreeMap::new();

    for (assignment, &satisfies) in assignment_values.iter().enumerate() {
        if satisfies == 0 {
            continue;
        }
        let signature = quadratic_signature(assignment, n);
        let linear = match linear_observations {
            Some(values) => values[assignment]
                .expect("every satisfying assignment has one cached linear read"),
            None => 0,
        };
        let key = (signature, linear);
        let bit = ((assignment >> target_variable) & 1) as usize;
        let fiber = fibers.entry(key).or_insert([None, None]);
        if let Some(other) = fiber[1 - bit] {
            return Some((other, assignment));
        }
        fiber[bit] = Some(assignment);
    }
    None
}

fn analyze_residue_observability(
    formulas: &[Formula],
    rows: &[Row],
) -> ResidueObservabilityReport {
    assert_eq!(formulas.len(), rows.len(), "formula/result batch shape");
    let mut report = ResidueObservabilityReport::default();

    for (formula_index, (formula, row)) in formulas.iter().zip(rows.iter()).enumerate() {
        if !row.sat {
            report.unsatisfiable_formulas += 1;
            continue;
        }
        report.satisfiable_formulas += 1;
        report.satisfying_assignments += row
            .assignment_values
            .iter()
            .filter(|&&value| value == 1)
            .count();

        let satisfying: Vec<usize> = row
            .assignment_values
            .iter()
            .enumerate()
            .filter_map(|(assignment, &value)| (value == 1).then_some(assignment))
            .collect();
        assert!(!satisfying.is_empty(), "SAT row must have a satisfying assignment");
        // The additional linear lane observation is acquired only if the
        // first quadratic packet leaves a target ambiguous. Once acquired,
        // its same-event values are shared by every target query in this row.
        let mut linear_observations: Option<Vec<Option<u8>>> = None;

        for target_variable in 0..formula.n {
            report.target_queries += 1;
            let first_value = (satisfying[0] >> target_variable) & 1;
            if satisfying
                .iter()
                .all(|&assignment| ((assignment >> target_variable) & 1) == first_value)
            {
                report.formula_forced_targets += 1;
            }

            let square_witness = target_collision_witness(
                &row.assignment_values,
                formula.n,
                target_variable,
                None,
            );
            match square_witness {
                None => {
                    report.square_signature_targets += 1;
                    report.targets_after_refinement += 1;
                }
                Some((left, right)) => {
                    report.square_signature_ambiguities += 1;
                    report.ambiguity_witnesses.push(ResidueAmbiguityWitness {
                        formula_index,
                        variable: target_variable,
                        left_assignment: left,
                        right_assignment: right,
                        quadratic_signature: quadratic_signature(left, formula.n),
                    });

                    if linear_observations.is_none() {
                        let mut observed = vec![None; row.assignment_values.len()];
                        for &assignment in &satisfying {
                            observed[assignment] =
                                Some(linear_signature_mod3(assignment, formula.n));
                            report.linear_mod3_reads += 1;
                        }
                        linear_observations = Some(observed);
                    }
                    let refined_witness = target_collision_witness(
                        &row.assignment_values,
                        formula.n,
                        target_variable,
                        linear_observations.as_deref(),
                    );
                    if refined_witness.is_none() {
                        report.linear_mod3_resolutions += 1;
                        report.targets_after_refinement += 1;
                    } else {
                        report.unresolved_after_refinement += 1;
                    }
                }
            }
        }
    }
    report
}

fn apply(schemas: &[Schema], stage: usize, lane: usize, a: u64, b: u64, p: u64) -> u64 {
    schemas[stage].ops()[lane]
        .apply(a, b, p)
        .expect("the selected CRAM operator must be defined on this Boolean input")
}

fn not_lane(s: &[Schema], lane: usize, p: u64, zero: u64, one: u64, a: u64) -> u64 {
    let intermediate = apply(s, 0, lane, a, zero, p);
    apply(s, 1, lane, one, intermediate, p)
}

fn and_lane(
    s: &[Schema],
    lane: usize,
    p: u64,
    zero: u64,
    three: u64,
    a: u64,
    b: u64,
) -> u64 {
    let mut value = apply(s, 2, lane, a, b, p);       // MAMMM
    value = apply(s, 3, lane, value, zero, p);        // _Q__Q
    value = apply(s, 4, lane, value, a, p);           // _S___
    value = apply(s, 5, lane, value, b, p);           // _S___
    apply(s, 6, lane, value, three, p)                // _M___
}

fn or_lane(
    s: &[Schema],
    lane: usize,
    p: u64,
    zero: u64,
    one: u64,
    three: u64,
    a: u64,
    b: u64,
) -> u64 {
    let na = not_lane(s, lane, p, zero, one, a);
    let nb = not_lane(s, lane, p, zero, one, b);
    let both_false = and_lane(s, lane, p, zero, three, na, nb);
    not_lane(s, lane, p, zero, one, both_false)
}

fn reduce_tree<F>(mut values: Vec<u64>, mut op: F) -> u64
where
    F: FnMut(u64, u64) -> u64,
{
    assert!(!values.is_empty());
    while values.len() > 1 {
        let mut next = Vec::with_capacity((values.len() + 1) / 2);
        let mut i = 0;
        while i + 1 < values.len() {
            next.push(op(values[i], values[i + 1]));
            i += 2;
        }
        if i < values.len() {
            next.push(values[i]);
        }
        values = next;
    }
    values[0]
}

fn evaluate_formula_lane(
    formula: &Formula,
    lane: usize,
    p: u64,
    zero: u64,
    one: u64,
    three: u64,
    schemas: &[Schema],
) -> Row {
    let domain = 1usize << formula.n;
    let mut assignment_values = Vec::with_capacity(domain);

    for assignment in 0..domain {
        let clause_values: Vec<u64> = formula
            .clauses
            .iter()
            .map(|clause| {
                let literal: Vec<u64> = clause
                    .iter()
                    .map(|&(variable, negative)| {
                        let bit = ((assignment >> variable) & 1) as u64;
                        // S6 ingress: lane 2 is retained as the parity/source
                        // witness; this active B5 lane is the same Boolean bit.
                        let parity_source = bit % 2;
                        let residue = bit % p;
                        assert_eq!(parity_source, bit);
                        assert_eq!(residue, bit);
                        if negative {
                            not_lane(schemas, lane, p, zero, one, residue)
                        } else {
                            residue
                        }
                    })
                    .collect();
                let first_two = or_lane(
                    schemas, lane, p, zero, one, three, literal[0], literal[1],
                );
                or_lane(
                    schemas, lane, p, zero, one, three, first_two, literal[2],
                )
            })
            .collect();

        let formula_value = if clause_values.is_empty() {
            one // empty CNF is the identity: true
        } else {
            reduce_tree(clause_values, |a, b| {
                and_lane(schemas, lane, p, zero, three, a, b)
            })
        };
        assert!(formula_value <= 1, "CNF output must be Boolean");
        assignment_values.push(formula_value as u8);
    }

    // Existential OR-collapse, retaining every level for witness recovery.
    let mut levels = vec![assignment_values.iter().map(|&x| x as u64).collect::<Vec<_>>()];
    while levels.last().unwrap().len() > 1 {
        let previous = levels.last().unwrap();
        let mut next = Vec::with_capacity(previous.len() / 2);
        for pair in previous.chunks_exact(2) {
            next.push(or_lane(
                schemas, lane, p, zero, one, three, pair[0], pair[1],
            ));
        }
        levels.push(next);
    }

    let sat = levels.last().unwrap()[0] == 1;
    let witness = if sat {
        // Negate every left-child summary in one logical batch (per lane),
        // then follow the unique left-first path through the saved OR tree.
        let mut left_values = Vec::new();
        let mut offsets = vec![0usize; levels.len()];
        for level in 1..levels.len() {
            offsets[level] = left_values.len();
            for parent in 0..levels[level].len() {
                left_values.push(levels[level - 1][2 * parent]);
            }
        }
        let negated_lefts: Vec<u64> = left_values
            .into_iter()
            .map(|x| not_lane(schemas, lane, p, zero, one, x))
            .collect();

        let mut index = 0usize;
        let mut address = 0usize;
        for level in (1..levels.len()).rev() {
            let branch = negated_lefts[offsets[level] + index] as usize;
            address |= branch << (level - 1);
            index = 2 * index + branch;
        }
        Some(address)
    } else {
        None
    };

    Row { assignment_values, sat, witness }
}

fn evaluate_lane(
    lane: usize,
    formulas: &[Formula],
    schemas: &[Schema],
    constants: &[[u64; 5]; 3],
) -> LaneResult {
    let p = DISCRIMINATING_BASIS[lane];
    let zero = constants[0][lane];
    let one = constants[1][lane];
    let three = constants[2][lane];
    let rows = formulas
        .iter()
        .map(|formula| {
            evaluate_formula_lane(formula, lane, p, zero, one, three, schemas)
        })
        .collect();
    LaneResult {
        worker: format!("{:?}", std::thread::current().id()),
        rows,
    }
}

fn oracle_values(formula: &Formula) -> Vec<u8> {
    (0..(1usize << formula.n))
        .map(|assignment| {
            let sat = formula.clauses.iter().all(|clause| {
                clause.iter().any(|&(variable, negative)| {
                    (((assignment >> variable) & 1) == 1) != negative
                })
            });
            sat as u8
        })
        .collect()
}

fn oracle_witness(formula: &Formula) -> Option<usize> {
    oracle_values(formula).iter().position(|&value| value == 1)
}

fn canonical_three_variable_family() -> Vec<Formula> {
    let signed_clauses: Vec<Clause> = (0..8u8)
        .map(|signs| {
            [
                (0, signs & 1 != 0),
                (1, signs & 2 != 0),
                (2, signs & 4 != 0),
            ]
        })
        .collect();

    (0..256usize)
        .map(|mask| Formula {
            n: 3,
            clauses: signed_clauses
                .iter()
                .enumerate()
                .filter_map(|(index, clause)| {
                    ((mask >> index) & 1 == 1).then_some(*clause)
                })
                .collect(),
        })
        .collect()
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

fn random_clause(rng: &mut Rng, n: usize) -> Clause {
    let mut variables = [0usize; 3];
    loop {
        for variable in &mut variables {
            *variable = rng.below(n as u64) as usize;
        }
        if variables[0] != variables[1]
            && variables[0] != variables[2]
            && variables[1] != variables[2]
        {
            break;
        }
    }
    [
        (variables[0], rng.below(2) == 1),
        (variables[1], rng.below(2) == 1),
        (variables[2], rng.below(2) == 1),
    ]
}

fn extended_family() -> Vec<Formula> {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut formulas = Vec::new();
    for n in 3..=14usize {
        let count = if n <= 10 { 6 } else if n <= 12 { 3 } else { 2 };
        for case in 0..count {
            let clause_count = (426 * n + 50) / 100;
            let mut clauses: Vec<Clause> = (0..clause_count)
                .map(|_| random_clause(&mut rng, n))
                .collect();
            if case % 3 == 2 {
                for signs in 0..8u8 {
                    clauses.push([
                        (0, signs & 1 != 0),
                        (1, signs & 2 != 0),
                        (2, signs & 4 != 0),
                    ]);
                }
            }
            formulas.push(Formula { n, clauses });
        }
    }
    formulas
}

#[test]
fn heterogeneous_3sat_uses_mana_and_matches_sequential_and_boolean_oracles() {
    let schemas: Vec<Schema> = [
        "_NQ__", "SASSS", "MAMMM", "_Q__Q", "_S___", "_S___", "_M___",
    ]
    .iter()
    .map(|notation| parse_schema(notation, &DISCRIMINATING_BASIS).unwrap())
    .collect();

    // Every active schema is in the v9.1 degree-at-most-two core.
    assert!(schemas.iter().all(|schema| schema.max_deg() <= 2));
    assert!(schemas.iter().all(|schema| schema.rho() == 3));

    // Load constants through the CRAM machine, not hand-authored residue tuples.
    let mut machine = Cram::discriminating(4);
    machine.load(0, 0).unwrap();
    machine.load(1, 1).unwrap();
    machine.load(2, 3).unwrap();
    let constants: [[u64; 5]; 3] = [
        machine.read(0).unwrap().try_into().unwrap(),
        machine.read(1).unwrap().try_into().unwrap(),
        machine.read(2).unwrap().try_into().unwrap(),
    ];

    // The v9.1 multiplication endpoint is identical to the old divide-by-two
    // endpoint on every Boolean pair, while staying inside the strict core.
    for a in [0u64, 1] {
        for b in [0u64, 1] {
            let doubled = ((a + b) * (a + b) - a - b) as u64;
            let old = CramOp::Div.apply(doubled, 2, 5).unwrap();
            let revised = CramOp::Mul.apply(doubled, 3, 5).unwrap();
            assert_eq!(old, revised);
            assert_eq!(revised, a * b);
        }
    }

    let mut formulas = canonical_three_variable_family();
    formulas.extend(extended_family());
    assert_eq!(formulas.len(), 314);

    let parallel = Accelerator::new(AcceleratorConfig {
        lane_parallel_threshold: 2,
        ..AcceleratorConfig::default()
    });
    let sequential = Accelerator::new(AcceleratorConfig::sequential());

    // This is the production UNHAL entry point. MANA receives five independent
    // heterogeneous lane tasks; each task evaluates the entire formula batch.
    let parallel_lanes = parallel.run_lanes(5, |lane| {
        evaluate_lane(lane, &formulas, &schemas, &constants)
    });
    let sequential_lanes = sequential.run_lanes(5, |lane| {
        evaluate_lane(lane, &formulas, &schemas, &constants)
    });

    let parallel_workers: BTreeSet<String> =
        parallel_lanes.iter().map(|lane| lane.worker.clone()).collect();
    let parallel_rows: Vec<Vec<Row>> =
        parallel_lanes.iter().map(|lane| lane.rows.clone()).collect();
    let sequential_rows: Vec<Vec<Row>> =
        sequential_lanes.iter().map(|lane| lane.rows.clone()).collect();

    // Lane-order-independent, bit-identical equivalence with the sequential path.
    assert_eq!(parallel_rows, sequential_rows);
    for lane in 1..5 {
        assert_eq!(parallel_rows[0], parallel_rows[lane]);
    }

    let mut assignments = 0usize;
    let mut sat_count = 0usize;
    let mut unsat_count = 0usize;
    for (index, formula) in formulas.iter().enumerate() {
        let expected = oracle_values(formula);
        let expected_witness = oracle_witness(formula);
        let actual = &parallel_rows[0][index];
        assert_eq!(actual.assignment_values, expected, "formula {index}");
        assert_eq!(actual.sat, expected_witness.is_some(), "formula {index}");
        assert_eq!(actual.witness, expected_witness, "formula {index}");
        assignments += expected.len();
        if actual.sat {
            sat_count += 1;
        } else {
            unsat_count += 1;
        }
    }

    println!(
        "CRAM_3SAT_MANA formulas={} assignments={} sat={} unsat={} distinct_mana_workers={}",
        formulas.len(), assignments, sat_count, unsat_count, parallel_workers.len()
    );

    assert_eq!(sat_count, 288);
    assert_eq!(unsat_count, 26);
    assert_eq!(assignments, 81_872);

    // Execution observability: ask for each satisfying variable separately.
    // First query only the quadratic residue packet on the distinct 3/5/7
    // lanes. Add the linear mod-3 observation only for targets with a
    // two-assignment collision in the quadratic packet.
    let observability = analyze_residue_observability(&formulas, &parallel_rows[0]);
    assert_eq!(observability.satisfiable_formulas, 288);
    assert_eq!(observability.unsatisfiable_formulas, 26);
    assert_eq!(observability.satisfying_assignments, 1_098);
    assert_eq!(observability.target_queries, 1_016);
    assert_eq!(observability.formula_forced_targets, 269);
    assert_eq!(observability.square_signature_targets, 1_012);
    assert_eq!(observability.square_signature_ambiguities, 4);
    assert_eq!(observability.linear_mod3_resolutions, 4);
    assert_eq!(observability.linear_mod3_reads, 5);
    assert_eq!(observability.targets_after_refinement, 1_016);
    assert_eq!(observability.unresolved_after_refinement, 0);

    // All four unresolved square-signature targets share one genuine
    // two-assignment witness. The mod-3 linear read separates that pair.
    assert!(observability.ambiguity_witnesses.iter().all(|w| {
        w.formula_index == 299
            && w.left_assignment == 550
            && w.right_assignment == 1_006
            && w.quadratic_signature == [2, 4, 2]
    }));
    assert_eq!(linear_signature_mod3(550, 10), 0);
    assert_eq!(linear_signature_mod3(1_006, 10), 1);

    println!(
        "CRAM_3SAT_RESIDUE_OBSERVABILITY formulas={} sat_assignments={} target_queries={} formula_forced={} square_3_5_7={} square_ambiguities={} linear_mod3_resolved={} final_determined={}",
        observability.satisfiable_formulas,
        observability.satisfying_assignments,
        observability.target_queries,
        observability.formula_forced_targets,
        observability.square_signature_targets,
        observability.square_signature_ambiguities,
        observability.linear_mod3_resolutions,
        observability.targets_after_refinement
    );

    // B5 remains the active degree-two operator subtray. The complete S7
    // frame (fixed S6 + adjacent StarLift + dependent sisters) receives the
    // final oracle-checked formula result as one same-source/same-event state.
    let s7_sisters = [
        SisterSpec { modulus: 2, role: SisterRole::ParkingOverflow },
        SisterSpec { modulus: 11, role: SisterRole::CrankRankShadow },
        SisterSpec { modulus: 4, role: SisterRole::ParkingOverflow },
        SisterSpec { modulus: 121, role: SisterRole::CrankRankShadow },
        SisterSpec { modulus: 17, role: SisterRole::OverflowRecumbent },
        SisterSpec { modulus: 19, role: SisterRole::HotPass },
    ];
    let mut s7_formula_results = 0usize;
    for (index, row) in parallel_rows[0].iter().enumerate() {
        let mut source = [0u8; 32];
        source[..8].copy_from_slice(&(index as u64).to_le_bytes());
        let mut event = [0u8; 32];
        event[..8].copy_from_slice(&(index as u64 + 1).to_le_bytes());
        let output = row.sat as u64;
        let frame = S7Frame::ingress(source, event, output as i128, &s7_sisters).unwrap();
        assert_eq!(frame.starlift_winding(), 0, "Boolean result stays in the base sheet");
        assert_eq!(frame.transduce(484).unwrap(), output, "2/11 sister readout, formula {index}");
        assert_eq!(frame.transduce(323).unwrap(), output, "17/19 sister readout, formula {index}");
        assert!(frame.transduce(4913).is_err(), "missing 17-adic depth must fail closed");
        s7_formula_results += 1;
    }
    assert_eq!(s7_formula_results, formulas.len());
    println!("CRAM_3SAT_S7_RESULTS={}", s7_formula_results);
}
