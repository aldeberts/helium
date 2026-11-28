//! Groth16 circuit for an authenticated product of Paillier ciphertexts.
//!
//! All arithmetic modulo N^2 is represented by 32-bit limbs. The quotient,
//! remainder, and signed carries are range constrained, so field arithmetic
//! cannot stand in for the required integer equality.

use ark_bls12_381::Fr;
use ark_crypto_primitives::sponge::{
    CryptographicSponge,
    constraints::CryptographicSpongeVar,
    poseidon::{
        PoseidonConfig, PoseidonSponge, constraints::PoseidonSpongeVar, find_poseidon_ark_and_mds,
    },
};
use ark_ff::{Field, One, PrimeField, Zero};
use ark_r1cs_std::{
    alloc::AllocVar,
    boolean::Boolean,
    eq::EqGadget,
    fields::{FieldVar, fp::FpVar},
    select::CondSelectGadget,
};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use rug::{Integer, integer::Order};
use std::sync::OnceLock;

pub(crate) const LIMB_BITS: u32 = 32;
pub(crate) const CIPHERTEXT_LIMBS: usize = 128;
const HASH_CHUNK_LIMBS: usize = 4;
const CARRY_BITS: usize = 80;

#[derive(Clone)]
pub(crate) struct CircuitConfig {
    pub modulus_squared: Integer,
    pub num_clients: usize,
    pub threshold: usize,
    pub max_dropouts: usize,
}

#[derive(Clone)]
pub(crate) struct Slot {
    pub active: bool,
    pub index: u32,
    pub ciphertext: Integer,
    pub path: Vec<Fr>,
}

#[derive(Clone)]
pub(crate) struct SubsetCircuit {
    pub config: CircuitConfig,
    pub root: Fr,
    pub aggregate: Integer,
    pub slots: Vec<Slot>,
}

#[derive(Clone)]
struct IntVar {
    value: Integer,
    limbs: Vec<FpVar<Fr>>,
}

fn poseidon_config() -> &'static PoseidonConfig<Fr> {
    static CONFIG: OnceLock<PoseidonConfig<Fr>> = OnceLock::new();
    CONFIG.get_or_init(|| {
        // Hades parameters for a 255-bit field, rate two and capacity one.
        let (ark, mds) = find_poseidon_ark_and_mds::<Fr>(255, 2, 8, 31, 0);
        PoseidonConfig {
            full_rounds: 8,
            partial_rounds: 31,
            alpha: 17,
            ark,
            mds,
            rate: 2,
            capacity: 1,
        }
    })
}

fn hash_native(elements: &[Fr]) -> Fr {
    let mut sponge = PoseidonSponge::<Fr>::new(poseidon_config());
    sponge.absorb(&elements.to_vec());
    sponge.squeeze_field_elements(1)[0]
}

fn hash_var(
    cs: ConstraintSystemRef<Fr>,
    elements: &[FpVar<Fr>],
) -> Result<FpVar<Fr>, SynthesisError> {
    let mut sponge = PoseidonSpongeVar::<Fr>::new(cs, poseidon_config());
    sponge.absorb(&elements.to_vec())?;
    Ok(sponge.squeeze_field_elements(1)?[0].clone())
}

fn digits(value: &Integer) -> Vec<u32> {
    let mut limbs = value.to_digits::<u32>(Order::Lsf);
    limbs.resize(CIPHERTEXT_LIMBS, 0);
    limbs.truncate(CIPHERTEXT_LIMBS);
    limbs
}

fn range_var(
    cs: ConstraintSystemRef<Fr>,
    value: u128,
    bits: usize,
) -> Result<FpVar<Fr>, SynthesisError> {
    let var = FpVar::<Fr>::new_witness(cs, || Ok(Fr::from(value)))?;
    let _ = var.to_bits_le_with_top_bits_zero(bits)?;
    Ok(var)
}

fn int_var(cs: ConstraintSystemRef<Fr>, value: Integer) -> Result<IntVar, SynthesisError> {
    let limbs = digits(&value)
        .into_iter()
        .map(|limb| range_var(cs.clone(), limb as u128, LIMB_BITS as usize))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(IntVar { value, limbs })
}

fn enforce_below(
    cs: ConstraintSystemRef<Fr>,
    value: &IntVar,
    bound: &Integer,
) -> Result<(), SynthesisError> {
    let bound_minus_one = Integer::from(bound - 1);
    let bound_limbs = digits(&bound_minus_one);
    let value_limbs = digits(&value.value);
    let mut borrow_value = 0u32;
    let mut borrow = FpVar::<Fr>::zero();
    let base = Fr::from(1u64 << LIMB_BITS);
    for i in 0..CIPHERTEXT_LIMBS {
        let subtrahend = value_limbs[i] as i64 + borrow_value as i64;
        let (difference, next_borrow) = if (bound_limbs[i] as i64) < subtrahend {
            (
                (bound_limbs[i] as i64 + (1i64 << LIMB_BITS) - subtrahend) as u32,
                1u32,
            )
        } else {
            ((bound_limbs[i] as i64 - subtrahend) as u32, 0u32)
        };
        let diff_var = range_var(cs.clone(), difference as u128, LIMB_BITS as usize)?;
        let next = Boolean::new_witness(cs.clone(), || Ok(next_borrow == 1))?;
        let next_fp = FpVar::from(next);
        (&value.limbs[i] + &diff_var + &borrow)
            .enforce_equal(&(FpVar::Constant(Fr::from(bound_limbs[i] as u64)) + &next_fp * base))?;
        borrow = next_fp;
        borrow_value = next_borrow;
    }
    borrow.enforce_equal(&FpVar::zero())
}

fn hash_chunks(limbs: &[FpVar<Fr>]) -> Vec<FpVar<Fr>> {
    limbs
        .chunks(HASH_CHUNK_LIMBS)
        .map(|chunk| {
            chunk
                .iter()
                .enumerate()
                .fold(FpVar::<Fr>::zero(), |sum, (i, limb)| {
                    sum + limb * Fr::from(1u64 << 32).pow([i as u64])
                })
        })
        .collect()
}

fn native_chunks(value: &Integer) -> Vec<Fr> {
    digits(value)
        .chunks(HASH_CHUNK_LIMBS)
        .map(|chunk| {
            let mut bytes = Vec::with_capacity(16);
            for limb in chunk {
                bytes.extend_from_slice(&limb.to_le_bytes());
            }
            Fr::from_le_bytes_mod_order(&bytes)
        })
        .collect()
}

pub(crate) fn leaf_hash(index: u32, ciphertext: &Integer) -> Fr {
    let mut elements = vec![Fr::from(1u64), Fr::from(index as u64)];
    elements.extend(native_chunks(ciphertext));
    hash_native(&elements)
}

fn parent_hash(left: Fr, right: Fr) -> Fr {
    hash_native(&[Fr::from(2u64), left, right])
}

#[derive(Clone)]
pub(crate) struct Registry {
    pub levels: Vec<Vec<Fr>>,
}

pub(crate) fn public_inputs(root: Fr, count: usize, aggregate: &Integer) -> Vec<Fr> {
    let mut inputs = vec![root, Fr::from(count as u64)];
    inputs.extend(native_chunks(aggregate));
    inputs
}

impl SubsetCircuit {
    pub(crate) fn blank(config: CircuitConfig) -> Self {
        let depth = config
            .num_clients
            .max(2)
            .next_power_of_two()
            .trailing_zeros() as usize;
        let slots = (0..config.max_dropouts)
            .map(|_| Slot {
                active: false,
                index: 0,
                ciphertext: Integer::from(1),
                path: vec![Fr::zero(); depth],
            })
            .collect();
        Self {
            config,
            root: Fr::zero(),
            aggregate: Integer::from(1),
            slots,
        }
    }
}

impl Registry {
    pub(crate) fn new(ciphertexts: &[Integer]) -> Self {
        let leaves = ciphertexts
            .iter()
            .enumerate()
            .map(|(i, ct)| leaf_hash(i as u32, ct))
            .collect();
        Self::from_leaves(leaves)
    }

    pub(crate) fn from_leaves(mut leaves: Vec<Fr>) -> Self {
        let n = leaves.len().max(2).next_power_of_two();
        for i in leaves.len()..n {
            leaves.push(hash_native(&[Fr::from(3u64), Fr::from(i as u64)]));
        }
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let parents = levels
                .last()
                .unwrap()
                .chunks_exact(2)
                .map(|pair| parent_hash(pair[0], pair[1]))
                .collect();
            levels.push(parents);
        }
        Self { levels }
    }

    pub(crate) fn root(&self) -> Fr {
        self.levels.last().unwrap()[0]
    }

    pub(crate) fn path(&self, index: usize) -> Vec<Fr> {
        let mut at = index;
        let mut path = Vec::with_capacity(self.levels.len() - 1);
        for level in &self.levels[..self.levels.len() - 1] {
            path.push(level[at ^ 1]);
            at >>= 1;
        }
        path
    }
}

fn carry_values(a: &Integer, b: &Integer, q: &Integer, r: &Integer, m: &Integer) -> Vec<u128> {
    let (a, b, q, r, m) = (digits(a), digits(b), digits(q), digits(r), digits(m));
    let offset = Integer::from(1) << (CARRY_BITS - 1);
    let mut carry = Integer::new();
    let mut result = vec![offset.to_u128().unwrap()];
    let base = Integer::from(1) << LIMB_BITS;
    for k in 0..2 * CIPHERTEXT_LIMBS {
        let mut column = carry;
        for i in 0..=k {
            if i < CIPHERTEXT_LIMBS && k - i < CIPHERTEXT_LIMBS {
                column += Integer::from(a[i]) * b[k - i];
                column -= Integer::from(q[i]) * m[k - i];
            }
        }
        if k < CIPHERTEXT_LIMBS {
            column -= r[k];
        }
        carry = column / &base;
        result.push(Integer::from(&carry + &offset).to_u128().unwrap_or(0));
    }
    result
}

fn modmul(
    cs: ConstraintSystemRef<Fr>,
    a: &IntVar,
    b: &IntVar,
    modulus: &Integer,
) -> Result<IntVar, SynthesisError> {
    let product = Integer::from(&a.value * &b.value);
    let q_value = Integer::from(&product / modulus);
    let r_value = Integer::from(product % modulus);
    let quotient = int_var(cs.clone(), q_value)?;
    let remainder = int_var(cs.clone(), r_value)?;
    enforce_below(cs.clone(), &quotient, modulus)?;
    enforce_below(cs.clone(), &remainder, modulus)?;
    let m = digits(modulus);
    let carries = carry_values(
        &a.value,
        &b.value,
        &quotient.value,
        &remainder.value,
        modulus,
    );
    let mut carry = range_var(cs.clone(), carries[0], CARRY_BITS)?;
    carry.enforce_equal(&FpVar::Constant(
        Fr::from(2u64).pow([(CARRY_BITS - 1) as u64]),
    ))?;
    let offset = Fr::from(2u64).pow([(CARRY_BITS - 1) as u64]);
    let base = Fr::from(1u64 << LIMB_BITS);
    for k in 0..2 * CIPHERTEXT_LIMBS {
        let next = range_var(cs.clone(), carries[k + 1], CARRY_BITS)?;
        let mut lhs = &carry + FpVar::Constant((base - Fr::one()) * offset);
        for i in 0..=k {
            if i < CIPHERTEXT_LIMBS && k - i < CIPHERTEXT_LIMBS {
                lhs += &a.limbs[i] * &b.limbs[k - i];
                lhs -= &quotient.limbs[i] * Fr::from(m[k - i] as u64);
            }
        }
        if k < CIPHERTEXT_LIMBS {
            lhs -= &remainder.limbs[k];
        }
        lhs.enforce_equal(&(&next * base))?;
        carry = next;
    }
    carry.enforce_equal(&FpVar::Constant(offset))?;
    Ok(remainder)
}

impl ConstraintSynthesizer<Fr> for SubsetCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let config = &self.config;
        if config.num_clients == 0
            || config.num_clients > u32::MAX as usize
            || self.slots.len() != config.max_dropouts
        {
            return Err(SynthesisError::Unsatisfiable);
        }
        let depth = config
            .num_clients
            .max(2)
            .next_power_of_two()
            .trailing_zeros() as usize;
        let root = FpVar::<Fr>::new_input(cs.clone(), || Ok(self.root))?;
        let actual_count = self.slots.iter().filter(|s| s.active).count();
        let count_public =
            FpVar::<Fr>::new_input(cs.clone(), || Ok(Fr::from(actual_count as u64)))?;
        let aggregate = int_var(cs.clone(), self.aggregate)?;
        enforce_below(cs.clone(), &aggregate, &config.modulus_squared)?;
        for (chunk, value) in hash_chunks(&aggregate.limbs)
            .iter()
            .zip(native_chunks(&aggregate.value))
        {
            let input = FpVar::<Fr>::new_input(cs.clone(), || Ok(value))?;
            input.enforce_equal(chunk)?;
        }
        let mut selected = Vec::with_capacity(config.max_dropouts);
        let mut count = FpVar::<Fr>::zero();
        let mut previous_active = Boolean::constant(true);
        for slot in self.slots {
            if slot.path.len() != depth {
                return Err(SynthesisError::Unsatisfiable);
            }
            let active = Boolean::<Fr>::new_witness(cs.clone(), || Ok(slot.active))?;
            // Active slots form a prefix; all unused ciphertexts are one.
            (&active & !&previous_active).enforce_equal(&Boolean::constant(false))?;
            previous_active = active.clone();
            count += FpVar::from(active.clone());
            let index = FpVar::<Fr>::new_witness(cs.clone(), || Ok(Fr::from(slot.index as u64)))?;
            let (index_bits, _) = index.to_bits_le_with_top_bits_zero(32)?;
            let index_slack = (config.num_clients - 1).saturating_sub(slot.index as usize);
            let index_slack = range_var(cs.clone(), index_slack as u128, 32)?;
            (&index + index_slack)
                .enforce_equal(&FpVar::Constant(Fr::from((config.num_clients - 1) as u64)))?;
            (&index * FpVar::from(!&active)).enforce_equal(&FpVar::zero())?;
            let ciphertext = int_var(cs.clone(), slot.ciphertext)?;
            for (i, limb) in ciphertext.limbs.iter().enumerate() {
                let expected = FpVar::Constant(Fr::from((i == 0) as u64));
                ((limb - expected) * FpVar::from(!&active)).enforce_equal(&FpVar::zero())?;
            }
            let mut leaf = vec![FpVar::Constant(Fr::from(1u64)), index.clone()];
            leaf.extend(hash_chunks(&ciphertext.limbs));
            let mut hash = hash_var(cs.clone(), &leaf)?;
            for (level, sibling) in slot.path.into_iter().enumerate() {
                let sibling = FpVar::<Fr>::new_witness(cs.clone(), || Ok(sibling))?;
                let left = FpVar::conditionally_select(&index_bits[level], &sibling, &hash)?;
                let right = FpVar::conditionally_select(&index_bits[level], &hash, &sibling)?;
                hash = hash_var(cs.clone(), &[FpVar::Constant(Fr::from(2u64)), left, right])?;
            }
            ((hash - &root) * FpVar::from(active.clone())).enforce_equal(&FpVar::zero())?;
            selected.push((active, index, ciphertext));
        }
        count.enforce_equal(&count_public)?;
        let allowed = config.num_clients.saturating_sub(config.threshold);
        let count_slack = range_var(cs.clone(), allowed.saturating_sub(actual_count) as u128, 32)?;
        (&count + count_slack).enforce_equal(&FpVar::Constant(Fr::from(allowed as u64)))?;
        let mut acc = int_var(cs.clone(), Integer::from(1))?;
        for (_, _, ciphertext) in &selected {
            acc = modmul(cs.clone(), &acc, ciphertext, &config.modulus_squared)?;
        }
        for (actual, expected) in acc.limbs.iter().zip(&aggregate.limbs) {
            actual.enforce_equal(expected)?;
        }
        for i in 0..selected.len() {
            for j in i + 1..selected.len() {
                let collision = selected[i].1.is_eq(&selected[j].1)?;
                (&selected[i].0 & &selected[j].0 & &collision)
                    .enforce_equal(&Boolean::constant(false))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::r1cs::ConstraintSystem;

    fn satisfies(circuit: SubsetCircuit) -> bool {
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        cs.is_satisfied().unwrap()
    }

    fn slot(registry: &Registry, ciphertexts: &[Integer], index: u32) -> Slot {
        Slot {
            active: true,
            index,
            ciphertext: ciphertexts[index as usize].clone(),
            path: registry.path(index as usize),
        }
    }

    fn unused_slot(depth: usize) -> Slot {
        Slot {
            active: false,
            index: 0,
            ciphertext: Integer::from(1),
            path: vec![Fr::zero(); depth],
        }
    }

    #[test]
    fn subset_circuit_checks_product_and_membership() {
        let ciphertexts = vec![Integer::from(3), Integer::from(5)];
        let registry = Registry::new(&ciphertexts);
        let config = CircuitConfig {
            modulus_squared: Integer::from(121),
            num_clients: 2,
            threshold: 1,
            max_dropouts: 1,
        };
        let valid = SubsetCircuit {
            config: config.clone(),
            root: registry.root(),
            aggregate: Integer::from(5),
            slots: vec![Slot {
                active: true,
                index: 1,
                ciphertext: ciphertexts[1].clone(),
                path: registry.path(1),
            }],
        };
        let cs = ConstraintSystem::<Fr>::new_ref();
        valid.clone().generate_constraints(cs.clone()).unwrap();
        assert!(
            cs.is_satisfied().unwrap(),
            "{:?}",
            cs.which_is_unsatisfied()
        );

        let mut forged = valid;
        forged.aggregate = Integer::from(6);
        let cs = ConstraintSystem::<Fr>::new_ref();
        forged.generate_constraints(cs.clone()).unwrap();
        assert!(!cs.is_satisfied().unwrap());
    }

    #[test]
    fn modular_wrap_and_two_memberships() {
        let ciphertexts = vec![Integer::from(80), Integer::from(80), Integer::from(9)];
        let registry = Registry::new(&ciphertexts);
        let config = CircuitConfig {
            modulus_squared: Integer::from(121),
            num_clients: 3,
            threshold: 1,
            max_dropouts: 2,
        };
        let slots = [0u32, 1]
            .into_iter()
            .map(|index| Slot {
                active: true,
                index,
                ciphertext: ciphertexts[index as usize].clone(),
                path: registry.path(index as usize),
            })
            .collect();
        let circuit = SubsetCircuit {
            config,
            root: registry.root(),
            aggregate: Integer::from(108),
            slots,
        };
        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(
            cs.is_satisfied().unwrap(),
            "{:?}",
            cs.which_is_unsatisfied()
        );
    }

    #[test]
    fn rejects_duplicate_and_mismatched_registry_record() {
        let ciphertexts = vec![Integer::from(3), Integer::from(5)];
        let registry = Registry::new(&ciphertexts);
        let config = CircuitConfig {
            modulus_squared: Integer::from(121),
            num_clients: 2,
            threshold: 0,
            max_dropouts: 2,
        };
        let first = Slot {
            active: true,
            index: 0,
            ciphertext: ciphertexts[0].clone(),
            path: registry.path(0),
        };
        let duplicate = SubsetCircuit {
            config: config.clone(),
            root: registry.root(),
            aggregate: Integer::from(9),
            slots: vec![first.clone(), first.clone()],
        };
        let cs = ConstraintSystem::<Fr>::new_ref();
        duplicate.generate_constraints(cs.clone()).unwrap();
        assert!(!cs.is_satisfied().unwrap());

        let mut substituted = first;
        substituted.ciphertext = ciphertexts[1].clone();
        let forged = SubsetCircuit {
            config,
            root: registry.root(),
            aggregate: Integer::from(15),
            slots: vec![
                substituted,
                Slot {
                    active: true,
                    index: 1,
                    ciphertext: ciphertexts[1].clone(),
                    path: registry.path(1),
                },
            ],
        };
        let cs = ConstraintSystem::<Fr>::new_ref();
        forged.generate_constraints(cs.clone()).unwrap();
        assert!(!cs.is_satisfied().unwrap());
    }

    #[test]
    fn empty_and_full_capacity_subsets() {
        let ciphertexts = vec![Integer::from(3), Integer::from(5), Integer::from(7)];
        let registry = Registry::new(&ciphertexts);
        let config = CircuitConfig {
            modulus_squared: Integer::from(121),
            num_clients: 3,
            threshold: 1,
            max_dropouts: 2,
        };
        let empty = SubsetCircuit {
            config: config.clone(),
            root: registry.root(),
            aggregate: Integer::from(1),
            slots: vec![unused_slot(2), unused_slot(2)],
        };
        assert!(satisfies(empty));
        let full = SubsetCircuit {
            config,
            root: registry.root(),
            aggregate: Integer::from(21),
            slots: vec![
                slot(&registry, &ciphertexts, 0),
                slot(&registry, &ciphertexts, 2),
            ],
        };
        assert!(satisfies(full));
    }

    #[test]
    fn rejects_invalid_membership_and_unused_slots() {
        let ciphertexts = vec![Integer::from(3), Integer::from(5), Integer::from(7)];
        let registry = Registry::new(&ciphertexts);
        let config = CircuitConfig {
            modulus_squared: Integer::from(121),
            num_clients: 3,
            threshold: 1,
            max_dropouts: 2,
        };
        let valid = SubsetCircuit {
            config,
            root: registry.root(),
            aggregate: Integer::from(3),
            slots: vec![slot(&registry, &ciphertexts, 0), unused_slot(2)],
        };
        assert!(satisfies(valid.clone()));

        let mut wrong_root = valid.clone();
        wrong_root.root += Fr::one();
        assert!(!satisfies(wrong_root));

        let mut wrong_path = valid.clone();
        wrong_path.slots[0].path[0] += Fr::one();
        assert!(!satisfies(wrong_path));

        let mut out_of_range = valid.clone();
        out_of_range.slots[0].index = 3;
        assert!(!satisfies(out_of_range));

        let mut inactive_nonidentity = valid.clone();
        inactive_nonidentity.slots[1].ciphertext = Integer::from(5);
        assert!(!satisfies(inactive_nonidentity));

        let mut nonprefix = valid.clone();
        nonprefix.slots.swap(0, 1);
        assert!(!satisfies(nonprefix));

        let mut wrong_aggregate = valid;
        wrong_aggregate.aggregate += 1;
        assert!(!satisfies(wrong_aggregate));
    }

    #[test]
    fn rejects_more_clients_than_participation_policy() {
        let ciphertexts = vec![Integer::from(3), Integer::from(5), Integer::from(7)];
        let registry = Registry::new(&ciphertexts);
        let circuit = SubsetCircuit {
            config: CircuitConfig {
                modulus_squared: Integer::from(121),
                num_clients: 3,
                threshold: 2,
                max_dropouts: 2,
            },
            root: registry.root(),
            aggregate: Integer::from(15),
            slots: vec![
                slot(&registry, &ciphertexts, 0),
                slot(&registry, &ciphertexts, 1),
            ],
        };
        assert!(!satisfies(circuit));
    }

    #[test]
    fn large_limb_carries_and_modular_wrap() {
        let modulus = (Integer::from(1) << 4095) + 123;
        let cross_limb: Integer = (Integer::from(1) << 64) + (Integer::from(1) << 32) - 1;
        let cases = [
            (cross_limb.clone(), cross_limb),
            (Integer::from(&modulus - 2), Integer::from(&modulus - 3)),
        ];
        for (a, b) in cases {
            let ciphertexts = vec![a.clone(), b.clone()];
            let registry = Registry::new(&ciphertexts);
            let aggregate = Integer::from(a * b).modulo(&modulus);
            let valid = SubsetCircuit {
                config: CircuitConfig {
                    modulus_squared: modulus.clone(),
                    num_clients: 2,
                    threshold: 0,
                    max_dropouts: 2,
                },
                root: registry.root(),
                aggregate,
                slots: vec![
                    slot(&registry, &ciphertexts, 0),
                    slot(&registry, &ciphertexts, 1),
                ],
            };
            assert!(satisfies(valid.clone()));
            let mut wrong_remainder = valid;
            wrong_remainder.aggregate += 1;
            assert!(!satisfies(wrong_remainder));
        }
    }

    #[test]
    fn public_input_count_is_independent_of_capacity_and_selection() {
        for capacity in 0..=2 {
            let config = CircuitConfig {
                modulus_squared: Integer::from(121),
                num_clients: 3,
                threshold: 1,
                max_dropouts: capacity,
            };
            let cs = ConstraintSystem::<Fr>::new_ref();
            SubsetCircuit::blank(config)
                .generate_constraints(cs.clone())
                .unwrap();
            assert!(cs.is_satisfied().unwrap());
            // Arkworks includes its implicit constant one as an instance variable.
            assert_eq!(
                cs.num_instance_variables(),
                1 + 2 + CIPHERTEXT_LIMBS / HASH_CHUNK_LIMBS
            );
            assert_eq!(
                public_inputs(Fr::zero(), capacity, &Integer::from(1)).len(),
                2 + CIPHERTEXT_LIMBS / HASH_CHUNK_LIMBS
            );
        }
    }
}
