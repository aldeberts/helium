//! Groth16 circuit for an authenticated product of Paillier ciphertexts.
//!
//! All arithmetic modulo N^2 is represented by 48-bit limbs. The quotient,
//! remainder, and signed carries are range constrained, so field arithmetic
//! cannot stand in for the required integer equality. Intermediate remainders
//! need only be congruent modulo N^2; the public aggregate is canonical.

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

#[cfg(test)]
mod constraint_profile {
    use std::cell::RefCell;
    use std::time::Duration;

    #[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
    pub(super) struct Counts {
        pub range: usize,
        pub multiplication: usize,
        pub reduction: usize,
        pub merkle: usize,
        pub modmul_total: usize,
        pub modmul_range: usize,
        pub quotient_range: usize,
        pub remainder_range: usize,
        pub carry_range: usize,
        pub ciphertext_range: usize,
        pub index_range: usize,
        pub selection_padding: usize,
        pub aggregate_range: usize,
        pub aggregate_bound_range: usize,
        pub range_time: Duration,
        pub modmul_time: Duration,
        pub merkle_time: Duration,
    }

    thread_local! {
        static ACTIVE: RefCell<Option<Counts>> = const { RefCell::new(None) };
    }

    pub(super) fn start() {
        ACTIVE.with(|active| *active.borrow_mut() = Some(Counts::default()));
    }

    pub(super) fn finish() -> Counts {
        ACTIVE.with(|active| {
            active
                .borrow_mut()
                .take()
                .expect("constraint profile active")
        })
    }

    pub(super) fn read() -> Counts {
        ACTIVE.with(|active| active.borrow().unwrap_or_default())
    }

    pub(super) fn add_range(count: usize, duration: Duration) {
        ACTIVE.with(|active| {
            if let Some(counts) = active.borrow_mut().as_mut() {
                counts.range += count;
                counts.range_time += duration;
            }
        });
    }

    pub(super) fn add_multiplication(count: usize) {
        ACTIVE.with(|active| {
            if let Some(counts) = active.borrow_mut().as_mut() {
                counts.multiplication += count;
            }
        });
    }

    pub(super) fn add_reduction(count: usize) {
        ACTIVE.with(|active| {
            if let Some(counts) = active.borrow_mut().as_mut() {
                counts.reduction += count;
            }
        });
    }

    pub(super) fn add_merkle(count: usize, duration: Duration) {
        ACTIVE.with(|active| {
            if let Some(counts) = active.borrow_mut().as_mut() {
                counts.merkle += count;
                counts.merkle_time += duration;
            }
        });
    }

    pub(super) fn add_modmul(total: usize, range: usize, duration: Duration) {
        ACTIVE.with(|active| {
            if let Some(counts) = active.borrow_mut().as_mut() {
                counts.modmul_total += total;
                counts.modmul_range += range;
                counts.modmul_time += duration;
            }
        });
    }

    pub(super) fn add_detail(update: impl FnOnce(&mut Counts)) {
        ACTIVE.with(|active| {
            if let Some(counts) = active.borrow_mut().as_mut() {
                update(counts);
            }
        });
    }
}

pub(crate) const LIMB_BITS: u32 = 48;
pub(crate) const CIPHERTEXT_LIMBS: usize = 86;
const HASH_CHUNK_LIMBS: usize = 5;
const CARRY_GROUP_LIMBS: usize = 4;
// A product column is below 86 * 2^96 < 2^103. Grouping four columns
// (shifts up to 2^144) bounds the difference of both sides below 2^251,
// well below the BLS12-381 scalar modulus. A carry is below 2^56 in absolute
// value; the 2^57 offset makes its 58-bit representation nonnegative.
const CARRY_BITS: usize = 58;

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

fn digits(value: &Integer) -> Vec<u128> {
    let bytes = value.to_digits::<u8>(Order::Lsf);
    let mut limbs = bytes
        .chunks((LIMB_BITS / 8) as usize)
        .map(|chunk| {
            let mut word = [0u8; 16];
            word[..chunk.len()].copy_from_slice(chunk);
            u128::from_le_bytes(word)
        })
        .collect::<Vec<_>>();
    limbs.resize(CIPHERTEXT_LIMBS, 0);
    limbs.truncate(CIPHERTEXT_LIMBS);
    limbs
}

fn range_var(
    cs: ConstraintSystemRef<Fr>,
    value: u128,
    bits: usize,
) -> Result<FpVar<Fr>, SynthesisError> {
    #[cfg(test)]
    let before = cs.num_constraints();
    #[cfg(test)]
    let started = std::time::Instant::now();
    let var = FpVar::<Fr>::new_witness(cs.clone(), || Ok(Fr::from(value)))?;
    let _ = var.to_bits_le_with_top_bits_zero(bits)?;
    #[cfg(test)]
    constraint_profile::add_range(cs.num_constraints() - before, started.elapsed());
    Ok(var)
}

fn int_var(cs: ConstraintSystemRef<Fr>, value: Integer) -> Result<IntVar, SynthesisError> {
    let limbs = digits(&value)
        .into_iter()
        .map(|limb| range_var(cs.clone(), limb, LIMB_BITS as usize))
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
    let mut borrow_value = 0u128;
    let mut borrow = FpVar::<Fr>::zero();
    let base = Fr::from(2u64).pow([LIMB_BITS as u64]);
    for i in 0..CIPHERTEXT_LIMBS {
        let subtrahend = value_limbs[i] + borrow_value;
        let (difference, next_borrow) = if bound_limbs[i] < subtrahend {
            (bound_limbs[i] + (1u128 << LIMB_BITS) - subtrahend, 1u128)
        } else {
            (bound_limbs[i] - subtrahend, 0u128)
        };
        let diff_var = range_var(cs.clone(), difference, LIMB_BITS as usize)?;
        let next = Boolean::new_witness(cs.clone(), || Ok(next_borrow == 1))?;
        let next_fp = FpVar::from(next);
        (&value.limbs[i] + &diff_var + &borrow)
            .enforce_equal(&(FpVar::Constant(Fr::from(bound_limbs[i])) + &next_fp * base))?;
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
                    sum + limb * Fr::from(2u64).pow([(i as u64) * LIMB_BITS as u64])
                })
        })
        .collect()
}

fn native_chunks(value: &Integer) -> Vec<Fr> {
    digits(value)
        .chunks(HASH_CHUNK_LIMBS)
        .map(|chunk| {
            let mut bytes = Vec::with_capacity((HASH_CHUNK_LIMBS as u32 * LIMB_BITS / 8) as usize);
            for limb in chunk {
                bytes.extend_from_slice(&limb.to_le_bytes()[..(LIMB_BITS / 8) as usize]);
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
    // Poseidon's capacity lane carries the node domain tag. Two rate inputs
    // then need one permutation instead of absorbing a third input block.
    let mut sponge = PoseidonSponge::<Fr>::new(poseidon_config());
    sponge.state[0] = Fr::from(2u64);
    sponge.absorb(&[left, right].to_vec());
    sponge.squeeze_field_elements(1)[0]
}

fn parent_hash_var(
    cs: ConstraintSystemRef<Fr>,
    left: FpVar<Fr>,
    right: FpVar<Fr>,
) -> Result<FpVar<Fr>, SynthesisError> {
    let mut sponge = PoseidonSpongeVar::<Fr>::new(cs, poseidon_config());
    sponge.state[0] = FpVar::Constant(Fr::from(2u64));
    sponge.absorb(&vec![left, right])?;
    Ok(sponge.squeeze_field_elements(1)?[0].clone())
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
        if (k + 1) % CARRY_GROUP_LIMBS == 0 || k + 1 == 2 * CIPHERTEXT_LIMBS {
            result.push(Integer::from(&carry + &offset).to_u128().unwrap_or(0));
        }
    }
    result
}

fn product_columns(
    cs: ConstraintSystemRef<Fr>,
    a: &IntVar,
    b: &IntVar,
) -> Result<Vec<FpVar<Fr>>, SynthesisError> {
    let a_digits = digits(&a.value);
    let b_digits = digits(&b.value);
    let mut values = vec![Integer::new(); 2 * CIPHERTEXT_LIMBS - 1];
    for (i, &ai) in a_digits.iter().enumerate() {
        for (j, &bj) in b_digits.iter().enumerate() {
            values[i + j] += Integer::from(ai) * bj;
        }
    }
    let columns = values
        .iter()
        .map(|value| {
            FpVar::<Fr>::new_witness(cs.clone(), || {
                Ok(Fr::from_le_bytes_mod_order(
                    &value.to_digits::<u8>(Order::Lsf),
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    // A degree-(2m-2) polynomial is fixed by 2m-1 distinct evaluations.
    // Each true coefficient is below 86 * 2^96 < 2^103 < Fr's modulus,
    // so its field representation is also its exact integer value.
    for point in 1..=columns.len() {
        let point = Fr::from(point as u64);
        let mut a_at = FpVar::<Fr>::zero();
        let mut b_at = FpVar::<Fr>::zero();
        let mut product_at = FpVar::<Fr>::zero();
        let mut power = Fr::one();
        for (a_limb, b_limb) in a.limbs.iter().zip(&b.limbs) {
            a_at += a_limb * power;
            b_at += b_limb * power;
            power *= point;
        }
        power = Fr::one();
        for column in &columns {
            product_at += column * power;
            power *= point;
        }
        #[cfg(test)]
        let before = cs.num_constraints();
        a_at.mul_equals(&b_at, &product_at)?;
        #[cfg(test)]
        constraint_profile::add_multiplication(cs.num_constraints() - before);
    }
    Ok(columns)
}

fn modmul(
    cs: ConstraintSystemRef<Fr>,
    a: &IntVar,
    b: &IntVar,
    modulus: &Integer,
) -> Result<IntVar, SynthesisError> {
    #[cfg(test)]
    let before = (cs.num_constraints(), constraint_profile::read());
    #[cfg(test)]
    let started = std::time::Instant::now();
    let product = Integer::from(&a.value * &b.value);
    let q_value = Integer::from(&product / modulus);
    let r_value = Integer::from(product % modulus);
    #[cfg(test)]
    let range_before_quotient = constraint_profile::read().range;
    let quotient = int_var(cs.clone(), q_value)?;
    #[cfg(test)]
    constraint_profile::add_detail(|counts| {
        counts.quotient_range += counts.range - range_before_quotient;
    });
    #[cfg(test)]
    let range_before_remainder = constraint_profile::read().range;
    let remainder = int_var(cs.clone(), r_value)?;
    #[cfg(test)]
    constraint_profile::add_detail(|counts| {
        counts.remainder_range += counts.range - range_before_remainder;
    });
    #[cfg(test)]
    let range_before_carry = constraint_profile::read().range;
    // q*m + r = a*b is an exact integer equality: every limb and carry is
    // bounded, and each column is smaller than the circuit field. Neither q
    // nor an intermediate r needs to be canonical to preserve congruence.
    let m = digits(modulus);
    let columns = product_columns(cs.clone(), a, b)?;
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
    let base = Fr::from(2u64).pow([LIMB_BITS as u64]);
    for (group, start) in (0..2 * CIPHERTEXT_LIMBS)
        .step_by(CARRY_GROUP_LIMBS)
        .enumerate()
    {
        let end = (start + CARRY_GROUP_LIMBS).min(2 * CIPHERTEXT_LIMBS);
        let mut power = Fr::one();
        let mut lhs = carry.clone();
        for k in start..end {
            if k < columns.len() {
                lhs += &columns[k] * power;
            }
            for i in 0..=k {
                if i < CIPHERTEXT_LIMBS && k - i < CIPHERTEXT_LIMBS {
                    lhs -= &quotient.limbs[i] * (Fr::from(m[k - i]) * power);
                }
            }
            if k < CIPHERTEXT_LIMBS {
                lhs -= &remainder.limbs[k] * power;
            }
            power *= base;
        }
        lhs += FpVar::Constant((power - Fr::one()) * offset);
        let next = range_var(cs.clone(), carries[group + 1], CARRY_BITS)?;
        lhs.enforce_equal(&(&next * power))?;
        carry = next;
    }
    carry.enforce_equal(&FpVar::Constant(offset))?;
    #[cfg(test)]
    {
        let after = constraint_profile::read();
        constraint_profile::add_detail(|counts| {
            counts.carry_range += counts.range - range_before_carry;
        });
        let total = cs.num_constraints() - before.0;
        let range = after.range - before.1.range;
        constraint_profile::add_modmul(total, range, started.elapsed());
        constraint_profile::add_reduction(
            total - range - (after.multiplication - before.1.multiplication),
        );
    }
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
        let mut selected = Vec::with_capacity(config.max_dropouts);
        let mut count = FpVar::<Fr>::zero();
        let mut previous_active = Boolean::constant(true);
        let mut previous_index: Option<(u32, FpVar<Fr>)> = None;
        for slot in self.slots {
            #[cfg(test)]
            let slot_before = (cs.num_constraints(), constraint_profile::read());
            if slot.path.len() != depth {
                return Err(SynthesisError::Unsatisfiable);
            }
            let active = Boolean::<Fr>::new_witness(cs.clone(), || Ok(slot.active))?;
            // Active slots form a prefix; all unused ciphertexts are one.
            (&active & !&previous_active).enforce_equal(&Boolean::constant(false))?;
            previous_active = active.clone();
            count += FpVar::from(active.clone());
            let index = FpVar::<Fr>::new_witness(cs.clone(), || Ok(Fr::from(slot.index as u64)))?;
            #[cfg(test)]
            let index_range_before = cs.num_constraints();
            #[cfg(test)]
            let index_range_started = std::time::Instant::now();
            let (index_bits, _) = index.to_bits_le_with_top_bits_zero(depth)?;
            #[cfg(test)]
            constraint_profile::add_range(
                cs.num_constraints() - index_range_before,
                index_range_started.elapsed(),
            );
            let index_slack = (config.num_clients - 1).saturating_sub(slot.index as usize);
            let index_slack = range_var(cs.clone(), index_slack as u128, depth)?;
            (&index + index_slack)
                .enforce_equal(&FpVar::Constant(Fr::from((config.num_clients - 1) as u64)))?;
            (&index * FpVar::from(!&active)).enforce_equal(&FpVar::zero())?;
            if let Some((prior_value, prior)) = &previous_index {
                // The active prefix is strictly increasing. This proves
                // distinctness with one check per slot instead of every pair.
                let gap = (slot.index as i64 - *prior_value as i64 - 1).max(0) as u128;
                let gap = range_var(cs.clone(), gap, depth)?;
                ((&index - prior - Fr::one() - gap) * FpVar::from(active.clone()))
                    .enforce_equal(&FpVar::zero())?;
            }
            previous_index = Some((slot.index, index.clone()));
            #[cfg(test)]
            constraint_profile::add_detail(|counts| {
                counts.index_range += counts.range - slot_before.1.range;
            });
            #[cfg(test)]
            let ciphertext_range_before = constraint_profile::read().range;
            let ciphertext = int_var(cs.clone(), slot.ciphertext)?;
            #[cfg(test)]
            constraint_profile::add_detail(|counts| {
                counts.ciphertext_range += counts.range - ciphertext_range_before;
            });
            for (i, limb) in ciphertext.limbs.iter().enumerate() {
                let expected = FpVar::Constant(Fr::from((i == 0) as u64));
                ((limb - expected) * FpVar::from(!&active)).enforce_equal(&FpVar::zero())?;
            }
            #[cfg(test)]
            let merkle_before = cs.num_constraints();
            #[cfg(test)]
            let merkle_started = std::time::Instant::now();
            let mut leaf = vec![FpVar::Constant(Fr::from(1u64)), index.clone()];
            leaf.extend(hash_chunks(&ciphertext.limbs));
            let mut hash = hash_var(cs.clone(), &leaf)?;
            for (level, sibling) in slot.path.into_iter().enumerate() {
                let sibling = FpVar::<Fr>::new_witness(cs.clone(), || Ok(sibling))?;
                let left = FpVar::conditionally_select(&index_bits[level], &sibling, &hash)?;
                let right = FpVar::conditionally_select(&index_bits[level], &hash, &sibling)?;
                hash = parent_hash_var(cs.clone(), left, right)?;
            }
            ((hash - &root) * FpVar::from(active.clone())).enforce_equal(&FpVar::zero())?;
            #[cfg(test)]
            constraint_profile::add_merkle(
                cs.num_constraints() - merkle_before,
                merkle_started.elapsed(),
            );
            #[cfg(test)]
            {
                let after = constraint_profile::read();
                constraint_profile::add_detail(|counts| {
                    counts.selection_padding += cs.num_constraints()
                        - slot_before.0
                        - (after.range - slot_before.1.range)
                        - (after.merkle - slot_before.1.merkle);
                });
            }
            selected.push(ciphertext);
        }
        count.enforce_equal(&count_public)?;
        let allowed = config.num_clients.saturating_sub(config.threshold);
        let count_bits = depth + usize::from(config.num_clients.is_power_of_two());
        let count_slack = range_var(
            cs.clone(),
            allowed.saturating_sub(actual_count) as u128,
            count_bits,
        )?;
        (&count + count_slack).enforce_equal(&FpVar::Constant(Fr::from(allowed as u64)))?;
        // The first ciphertext already is the product of the first slot.
        // An inactive first slot is constrained to the identity above.
        let mut acc = match selected.first() {
            Some(ciphertext) => ciphertext.clone(),
            None => int_var(cs.clone(), Integer::from(1))?,
        };
        for ciphertext in selected.iter().skip(1) {
            acc = modmul(cs.clone(), &acc, ciphertext, &config.modulus_squared)?;
        }
        #[cfg(test)]
        let bound_range_before = constraint_profile::read().range;
        enforce_below(cs.clone(), &acc, &config.modulus_squared)?;
        #[cfg(test)]
        constraint_profile::add_detail(|counts| {
            counts.aggregate_bound_range += counts.range - bound_range_before;
        });
        for (chunk, value) in hash_chunks(&acc.limbs)
            .iter()
            .zip(native_chunks(&self.aggregate))
        {
            let input = FpVar::<Fr>::new_input(cs.clone(), || Ok(value))?;
            input.enforce_equal(chunk)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::Bls12_381;
    use ark_ff::UniformRand;
    use ark_groth16::r1cs_to_qap::{LibsnarkReduction, R1CSToQAP};
    use ark_groth16::{Groth16, prepare_verifying_key};
    use ark_poly::GeneralEvaluationDomain;
    use ark_relations::r1cs::{ConstraintSystem, OptimizationGoal, SynthesisMode};
    use rand_core::OsRng;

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
    fn rejects_out_of_order_indices() {
        let ciphertexts = vec![Integer::from(3), Integer::from(5)];
        let registry = Registry::new(&ciphertexts);
        let circuit = SubsetCircuit {
            config: CircuitConfig {
                modulus_squared: Integer::from(121),
                num_clients: 2,
                threshold: 0,
                max_dropouts: 2,
            },
            root: registry.root(),
            aggregate: Integer::from(15),
            slots: vec![
                slot(&registry, &ciphertexts, 1),
                slot(&registry, &ciphertexts, 0),
            ],
        };
        assert!(!satisfies(circuit));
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
        let cross_limb: Integer = (Integer::from(1) << LIMB_BITS) + (Integer::from(1) << 56) - 1;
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
            let mut noncanonical = valid.clone();
            noncanonical.aggregate += &modulus;
            assert!(!satisfies(noncanonical));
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
                1 + 2 + CIPHERTEXT_LIMBS.div_ceil(HASH_CHUNK_LIMBS)
            );
            assert_eq!(
                public_inputs(Fr::zero(), capacity, &Integer::from(1)).len(),
                2 + CIPHERTEXT_LIMBS.div_ceil(HASH_CHUNK_LIMBS)
            );
        }
    }

    #[test]
    fn constraint_count_grows_linearly_with_capacity() {
        let count = |capacity| {
            let circuit = SubsetCircuit::blank(CircuitConfig {
                modulus_squared: Integer::from(121),
                num_clients: 16,
                threshold: 0,
                max_dropouts: capacity,
            });
            let cs = ConstraintSystem::<Fr>::new_ref();
            circuit.generate_constraints(cs.clone()).unwrap();
            cs.num_constraints()
        };
        let (one, four, eight) = (count(1), count(4), count(8));
        println!("constraints: capacity 1={one}, 4={four}, 8={eight}");
        assert_eq!((eight - four) * 3, (four - one) * 4);
    }

    #[test]
    fn profile_constraint_categories() {
        for (clients, capacity) in [
            (16, 1),
            (16, 4),
            (16, 8),
            (10_000, 1),
            (10_000, 4),
            (10_000, 8),
            (10_000, 16),
        ] {
            let circuit = SubsetCircuit::blank(CircuitConfig {
                modulus_squared: if clients == 10_000 {
                    (Integer::from(1) << 4096) - 159
                } else {
                    Integer::from(121)
                },
                num_clients: clients,
                threshold: 0,
                max_dropouts: capacity,
            });
            let cs = ConstraintSystem::<Fr>::new_ref();
            constraint_profile::start();
            let started = std::time::Instant::now();
            circuit.generate_constraints(cs.clone()).unwrap();
            let synthesis_time = started.elapsed();
            let counts = constraint_profile::finish();
            let total = cs.num_constraints();
            let classified =
                counts.range + counts.multiplication + counts.reduction + counts.merkle;
            assert!(classified <= total);
            assert_eq!(
                counts.multiplication,
                (capacity - 1) * (2 * CIPHERTEXT_LIMBS - 1)
            );
            assert_eq!(
                counts.modmul_total,
                counts.modmul_range + counts.multiplication + counts.reduction
            );
            assert_eq!(
                counts.modmul_range,
                counts.quotient_range + counts.remainder_range + counts.carry_range
            );
            assert!(
                counts.range
                    >= counts.modmul_range
                        + counts.ciphertext_range
                        + counts.index_range
                        + counts.aggregate_range
                        + counts.aggregate_bound_range
            );
            println!(
                "clients={clients} capacity={capacity} total={total} paillier_modmul={} limb_products={} reduction={} range={} modmul_range={} quotient_range={} remainder_range={} carry_range={} ciphertext_range={} index_range={} selection_padding={} aggregate_range={} aggregate_bound_range={} merkle={} other={} synthesis_ms={:.1} modmul_ms={:.1} merkle_ms={:.1} range_ms={:.1}",
                counts.modmul_total,
                counts.multiplication,
                counts.reduction,
                counts.range,
                counts.modmul_range,
                counts.quotient_range,
                counts.remainder_range,
                counts.carry_range,
                counts.ciphertext_range,
                counts.index_range,
                counts.selection_padding,
                counts.aggregate_range,
                counts.aggregate_bound_range,
                counts.merkle,
                total - classified,
                synthesis_time.as_secs_f64() * 1000.0,
                counts.modmul_time.as_secs_f64() * 1000.0,
                counts.merkle_time.as_secs_f64() * 1000.0,
                counts.range_time.as_secs_f64() * 1000.0,
            );
            if (clients, capacity) == (16, 4) {
                let ciphertexts = (3..19).map(Integer::from).collect::<Vec<_>>();
                let registry = Registry::new(&ciphertexts);
                let active = SubsetCircuit {
                    config: CircuitConfig {
                        modulus_squared: Integer::from(121),
                        num_clients: clients,
                        threshold: 0,
                        max_dropouts: capacity,
                    },
                    root: registry.root(),
                    aggregate: Integer::from(3 * 4 * 5 * 6 % 121),
                    slots: (0..capacity as u32)
                        .map(|id| slot(&registry, &ciphertexts, id))
                        .collect(),
                };
                let active_cs = ConstraintSystem::<Fr>::new_ref();
                constraint_profile::start();
                active.generate_constraints(active_cs.clone()).unwrap();
                let active_counts = constraint_profile::finish();
                assert!(active_cs.is_satisfied().unwrap());
                assert_eq!(active_cs.num_constraints(), total);
                assert_eq!(active_counts.range, counts.range);
                assert_eq!(active_counts.multiplication, counts.multiplication);
                assert_eq!(active_counts.reduction, counts.reduction);
                assert_eq!(active_counts.merkle, counts.merkle);
                assert_eq!(active_counts.modmul_total, counts.modmul_total);
            }
        }
    }

    #[test]
    fn profile_witness_map() {
        let circuit = SubsetCircuit::blank(CircuitConfig {
            modulus_squared: Integer::from(121),
            num_clients: 10_000,
            threshold: 0,
            max_dropouts: 4,
        });
        let cs = ConstraintSystem::<Fr>::new_ref();
        cs.set_optimization_goal(OptimizationGoal::Constraints);
        let started = std::time::Instant::now();
        circuit.generate_constraints(cs.clone()).unwrap();
        let synthesis = started.elapsed();
        let started = std::time::Instant::now();
        cs.finalize();
        let finalize = started.elapsed();
        let started = std::time::Instant::now();
        let h =
            LibsnarkReduction::witness_map::<Fr, GeneralEvaluationDomain<Fr>>(cs.clone()).unwrap();
        let witness_map = started.elapsed();
        let assignment_cs = ConstraintSystem::<Fr>::new_ref();
        assignment_cs.set_optimization_goal(OptimizationGoal::Constraints);
        assignment_cs.set_mode(SynthesisMode::Prove {
            construct_matrices: false,
        });
        let started = std::time::Instant::now();
        SubsetCircuit::blank(CircuitConfig {
            modulus_squared: Integer::from(121),
            num_clients: 10_000,
            threshold: 0,
            max_dropouts: 4,
        })
        .generate_constraints(assignment_cs.clone())
        .unwrap();
        let assignment_only = started.elapsed();
        assert_eq!(assignment_cs.num_constraints(), cs.num_constraints());
        println!(
            "clients=10000 capacity=4 constraints={} h_coefficients={} synthesis_ms={:.1} finalize_ms={:.1} witness_map_ms={:.1} assignment_only_ms={:.1}",
            cs.num_constraints(),
            h.len(),
            synthesis.as_secs_f64() * 1000.0,
            finalize.as_secs_f64() * 1000.0,
            witness_map.as_secs_f64() * 1000.0,
            assignment_only.as_secs_f64() * 1000.0,
        );
    }

    #[test]
    fn cached_matrices_match_active_witness() {
        let ciphertexts = (3..19).map(Integer::from).collect::<Vec<_>>();
        let registry = Registry::new(&ciphertexts);
        let config = CircuitConfig {
            modulus_squared: Integer::from(121),
            num_clients: 16,
            threshold: 0,
            max_dropouts: 4,
        };
        let blank = SubsetCircuit::blank(config.clone());
        let active = SubsetCircuit {
            config,
            root: registry.root(),
            aggregate: Integer::from(3 * 4 * 5 * 6 % 121),
            slots: (0..4).map(|id| slot(&registry, &ciphertexts, id)).collect(),
        };
        let full_cs = ConstraintSystem::<Fr>::new_ref();
        full_cs.set_optimization_goal(OptimizationGoal::Constraints);
        active
            .clone()
            .generate_constraints(full_cs.clone())
            .unwrap();
        assert!(full_cs.is_satisfied().unwrap());
        full_cs.finalize();
        let matrices = full_cs.to_matrices().unwrap();

        let blank_cs = ConstraintSystem::<Fr>::new_ref();
        blank
            .clone()
            .generate_constraints(blank_cs.clone())
            .unwrap();
        blank_cs.finalize();
        assert_eq!(matrices, blank_cs.to_matrices().unwrap());

        let assignment_cs = ConstraintSystem::<Fr>::new_ref();
        assignment_cs.set_optimization_goal(OptimizationGoal::Constraints);
        assignment_cs.set_mode(SynthesisMode::Prove {
            construct_matrices: false,
        });
        active.generate_constraints(assignment_cs.clone()).unwrap();
        let assignment = assignment_cs.borrow().unwrap();
        let assignment = [
            assignment.instance_assignment.as_slice(),
            assignment.witness_assignment.as_slice(),
        ]
        .concat();
        assert_eq!(assignment_cs.num_constraints(), matrices.num_constraints);
        assert_eq!(
            assignment.len(),
            matrices.num_instance_variables + matrices.num_witness_variables
        );
        let pk = Groth16::<Bls12_381>::generate_random_parameters_with_reduction(blank, &mut OsRng)
            .unwrap();
        let proof = Groth16::<Bls12_381>::create_proof_with_reduction_and_matrices(
            &pk,
            Fr::rand(&mut OsRng),
            Fr::rand(&mut OsRng),
            &matrices,
            matrices.num_instance_variables,
            matrices.num_constraints,
            &assignment,
        )
        .unwrap();
        let public = public_inputs(registry.root(), 4, &Integer::from(3 * 4 * 5 * 6 % 121));
        assert!(
            Groth16::<Bls12_381>::verify_proof(&prepare_verifying_key(&pk.vk), &proof, &public,)
                .unwrap()
        );
    }
}
