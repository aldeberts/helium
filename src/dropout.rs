//! Paillier aggregation of dropout keys with a Merkle-authenticated Groth16 proof.
//!
//! The light server creates the Paillier and Groth16 keys, encrypts each
//! original Heli client key, and commits to the ciphertext registry. The heavy
//! server proves that its ciphertext is the product of at most the configured
//! number of distinct registered ciphertexts. The light server verifies the
//! proof before decrypting once. This proves the authorized subset relation;
//! it does not by itself prove that those clients were absent from a round.

pub(crate) mod snark;

use crate::crypto::{Scalar, paillier};
use anyhow::{Result, anyhow, ensure};
use ark_bls12_381::{Bls12_381, Fr};
use ark_ff::UniformRand;
use ark_groth16::{
    Groth16, PreparedVerifyingKey, Proof, ProvingKey, VerifyingKey, prepare_verifying_key,
};
use ark_relations::r1cs::{
    ConstraintMatrices, ConstraintSynthesizer, ConstraintSystem, OptimizationGoal, SynthesisMode,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand_core::{CryptoRng, OsRng, RngCore};
use rayon::prelude::*;
use rug::{Integer, integer::Order};
use serde::{Deserialize, Serialize};
use snark::{CircuitConfig, Registry, Slot, SubsetCircuit};
use std::{
    sync::{Arc, Mutex, OnceLock},
    time::Instant,
};

pub const PAILLIER_MODULUS_BITS: u32 = 2048;

#[derive(Clone, Serialize, Deserialize)]
pub struct DropoutVerifierKey {
    paillier: paillier::SecretKey,
    num_clients: usize,
    threshold: usize,
    max_dropouts: usize,
    verifying_key: Vec<u8>,
    #[serde(skip)]
    prepared_verifying_key: Arc<OnceLock<PreparedVerifyingKey<Bls12_381>>>,
    proving_key: Vec<u8>,
    registry_root: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRecord {
    encrypted_key: paillier::Ciphertext,
}

pub struct DropoutProverKey {
    paillier: paillier::PublicKey,
    records: Vec<KeyRecord>,
    proving_key: Mutex<Option<Vec<u8>>>,
    decoded_proving_key: OnceLock<ProvingKey<Bls12_381>>,
    matrices: OnceLock<ConstraintMatrices<Fr>>,
    config: CircuitConfig,
    registry: Registry,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropoutProof {
    pub(crate) key_sum: paillier::Ciphertext,
    pub(crate) count: usize,
    groth16: Vec<u8>,
}

#[cfg(test)]
impl DropoutProof {
    pub(crate) fn with_groth16_of(&self, other: &Self) -> Self {
        Self {
            key_sum: self.key_sum.clone(),
            count: self.count,
            groth16: other.groth16.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DropoutKeySum {
    pub key_sum: Scalar,
    pub count: usize,
}

/// Stage timings for benchmarking the heavy server's dropout correction.
pub struct ProveTimings {
    pub aggregation_nanos: u64,
    pub snark_nanos: u64,
    pub proving_key_decode_nanos: u64,
    pub groth16_nanos: u64,
}

/// Stage timings for benchmarking the light server's dropout correction.
pub struct VerifyTimings {
    pub snark_nanos: u64,
    pub decryption_nanos: u64,
}

pub struct SetupTimings {
    pub paillier_keygen_nanos: u64,
    pub snark_setup_nanos: u64,
}

fn elapsed_nanos(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_nanos()).expect("benchmark duration fits u64")
}

fn encode_ark<T: CanonicalSerialize>(value: &T) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    value.serialize_compressed(&mut bytes)?;
    Ok(bytes)
}

fn decode_ark<T: CanonicalDeserialize>(bytes: &[u8]) -> Result<T> {
    Ok(T::deserialize_compressed(bytes)?)
}

fn scalar_to_integer(value: &Scalar) -> Integer {
    Integer::from_digits(value.as_bytes(), Order::Lsf)
}

fn integer_to_scalar(value: &Integer) -> Result<Scalar> {
    ensure!(
        value.significant_bits() <= 512,
        "Dropout key sum is too large"
    );
    let mut bytes = [0u8; 64];
    value.write_digits(&mut bytes[..value.significant_digits::<u8>()], Order::Lsf);
    Ok(Scalar::from_bytes_mod_order_wide(&bytes))
}

impl DropoutVerifierKey {
    pub fn generate<R: RngCore + CryptoRng>(
        num_clients: usize,
        threshold: usize,
        max_dropouts: usize,
        rng: &mut R,
    ) -> Result<Self> {
        Self::generate_with_timing(num_clients, threshold, max_dropouts, rng).map(|(key, _)| key)
    }

    pub fn generate_with_timing<R: RngCore + CryptoRng>(
        num_clients: usize,
        threshold: usize,
        max_dropouts: usize,
        rng: &mut R,
    ) -> Result<(Self, SetupTimings)> {
        ensure!(
            num_clients > 0 && num_clients <= u32::MAX as usize,
            "invalid client population"
        );
        ensure!(threshold <= num_clients, "threshold exceeds population");
        ensure!(
            max_dropouts <= num_clients - threshold,
            "capacity exceeds dropout policy"
        );
        let paillier_start = Instant::now();
        let paillier = paillier::SecretKey::generate(PAILLIER_MODULUS_BITS, rng);
        let paillier_keygen_nanos = elapsed_nanos(paillier_start);
        // Each Heli scalar is below 2^256, so even the largest authorized
        // integer sum must fit in the Paillier plaintext space without wrap.
        let max_sum = Integer::from(max_dropouts as u64) << 256;
        ensure!(
            max_sum < *paillier.public_key().modulus(),
            "Paillier plaintext modulus is too small for the dropout capacity"
        );
        let circuit = SubsetCircuit::blank(CircuitConfig {
            modulus_squared: paillier.public_key().modulus_squared().clone(),
            num_clients,
            threshold,
            max_dropouts,
        });
        let snark_start = Instant::now();
        let proving_key =
            Groth16::<Bls12_381>::generate_random_parameters_with_reduction(circuit, rng)?;
        let verifying_key = encode_ark(&proving_key.vk)?;
        let proving_key = encode_ark(&proving_key)?;
        let snark_setup_nanos = elapsed_nanos(snark_start);
        Ok((
            Self {
                paillier,
                num_clients,
                threshold,
                max_dropouts,
                verifying_key,
                prepared_verifying_key: Arc::new(OnceLock::new()),
                proving_key,
                registry_root: None,
            },
            SetupTimings {
                paillier_keygen_nanos,
                snark_setup_nanos,
            },
        ))
    }

    pub fn paillier_public_key(&self) -> &paillier::PublicKey {
        self.paillier.public_key()
    }

    pub fn proving_key(&self) -> &[u8] {
        &self.proving_key
    }
    pub fn discard_proving_key(&mut self) {
        self.proving_key.clear();
    }
    pub fn max_dropouts(&self) -> usize {
        self.max_dropouts
    }
    pub fn threshold(&self) -> usize {
        self.threshold
    }
    pub fn num_clients(&self) -> usize {
        self.num_clients
    }

    pub fn key_records(&self, clients: &[(u32, Scalar)]) -> Vec<KeyRecord> {
        clients
            .par_iter()
            .map(|(_, key)| KeyRecord {
                encrypted_key: self.paillier.encrypt(&scalar_to_integer(key), &mut OsRng),
            })
            .collect()
    }

    pub fn set_registry_root(&mut self, root: Fr) -> Result<()> {
        self.registry_root = Some(encode_ark(&root)?);
        Ok(())
    }

    pub fn verify(&self, proof: &DropoutProof) -> Result<DropoutKeySum> {
        self.verify_with_timing(proof).map(|(sum, _)| sum)
    }

    pub fn verify_with_timing(
        &self,
        proof: &DropoutProof,
    ) -> Result<(DropoutKeySum, VerifyTimings)> {
        ensure!(
            proof.count <= self.max_dropouts && proof.count <= self.num_clients - self.threshold,
            "dropout limit exceeded"
        );
        let public = self.paillier.public_key();
        ensure!(
            *proof.key_sum.as_integer() > 0
                && proof.key_sum.as_integer() < public.modulus_squared(),
            "aggregate ciphertext out of range"
        );
        let root: Fr = decode_ark(
            self.registry_root
                .as_ref()
                .ok_or_else(|| anyhow!("registry incomplete"))?,
        )?;
        let snark_start = Instant::now();
        let prepared = if let Some(prepared) = self.prepared_verifying_key.get() {
            prepared
        } else {
            let vk: VerifyingKey<Bls12_381> = decode_ark(&self.verifying_key)?;
            self.prepared_verifying_key
                .get_or_init(|| prepare_verifying_key(&vk))
        };
        let groth16: Proof<Bls12_381> = decode_ark(&proof.groth16)?;
        let inputs = snark::public_inputs(root, proof.count, proof.key_sum.as_integer());
        ensure!(
            Groth16::<Bls12_381>::verify_proof(prepared, &groth16, &inputs)?,
            "invalid dropout proof"
        );
        let snark_nanos = elapsed_nanos(snark_start);
        let decryption_start = Instant::now();
        let plaintext = self.paillier.decrypt(&proof.key_sum)?;
        let decryption_nanos = elapsed_nanos(decryption_start);
        Ok((
            DropoutKeySum {
                key_sum: integer_to_scalar(&plaintext)?,
                count: proof.count,
            },
            VerifyTimings {
                snark_nanos,
                decryption_nanos,
            },
        ))
    }
}

impl KeyRecord {
    pub fn ciphertext(&self) -> &paillier::Ciphertext {
        &self.encrypted_key
    }

    pub fn leaf_hash(&self, index: u32) -> Fr {
        snark::leaf_hash(index, self.encrypted_key.as_integer())
    }
}

impl DropoutProof {
    pub fn groth16_bytes(&self) -> &[u8] {
        &self.groth16
    }

    pub fn aggregate_ciphertext(&self) -> &paillier::Ciphertext {
        &self.key_sum
    }
}

pub fn registry_root_from_leaves(leaves: Vec<Fr>) -> Fr {
    Registry::from_leaves(leaves).root()
}

impl DropoutProverKey {
    pub fn new(
        paillier: paillier::PublicKey,
        records: Vec<KeyRecord>,
        proving_key: Vec<u8>,
        threshold: usize,
        max_dropouts: usize,
    ) -> Result<Self> {
        let num_clients = records.len();
        ensure!(
            num_clients > 0 && num_clients <= u32::MAX as usize,
            "invalid client population"
        );
        ensure!(
            threshold <= num_clients && max_dropouts <= num_clients - threshold,
            "invalid dropout policy"
        );
        let ciphertexts = records
            .iter()
            .map(|r| r.encrypted_key.as_integer().clone())
            .collect::<Vec<_>>();
        let registry = Registry::new(&ciphertexts);
        let config = CircuitConfig {
            modulus_squared: paillier.modulus_squared().clone(),
            num_clients,
            threshold,
            max_dropouts,
        };
        Ok(Self {
            paillier,
            records,
            proving_key: Mutex::new(Some(proving_key)),
            decoded_proving_key: OnceLock::new(),
            matrices: OnceLock::new(),
            config,
            registry,
        })
    }

    pub fn paillier_public_key(&self) -> &paillier::PublicKey {
        &self.paillier
    }
    pub fn records(&self) -> &[KeyRecord] {
        &self.records
    }
    pub fn proving_key(&self) -> Result<Vec<u8>> {
        let guard = self
            .proving_key
            .lock()
            .map_err(|_| anyhow!("serialized proving key lock poisoned"))?;
        if let Some(bytes) = guard.as_ref() {
            return Ok(bytes.clone());
        }
        drop(guard);
        encode_ark(
            self.decoded_proving_key
                .get()
                .ok_or_else(|| anyhow!("proving key unavailable"))?,
        )
    }
    pub fn threshold(&self) -> usize {
        self.config.threshold
    }
    pub fn max_dropouts(&self) -> usize {
        self.config.max_dropouts
    }

    pub fn prove(&self, dropouts: &[u32]) -> Result<DropoutProof> {
        self.prove_with_timing(dropouts).map(|(proof, _)| proof)
    }

    pub fn prove_with_timing(&self, dropouts: &[u32]) -> Result<(DropoutProof, ProveTimings)> {
        ensure!(
            dropouts.len() <= self.config.num_clients - self.config.threshold,
            "Threshold not met"
        );
        ensure!(
            dropouts.len() <= self.config.max_dropouts,
            "dropout circuit capacity exceeded"
        );
        let mut sorted = dropouts.to_vec();
        sorted.sort_unstable();
        ensure!(
            sorted.windows(2).all(|p| p[0] < p[1]),
            "duplicate dropout id"
        );
        ensure!(
            sorted
                .last()
                .is_none_or(|id| (*id as usize) < self.records.len()),
            "dropout id out of range"
        );
        let ciphertexts = sorted
            .iter()
            .map(|id| self.records[*id as usize].ciphertext());
        let aggregation_start = Instant::now();
        let key_sum = self.paillier.sum(ciphertexts.par_bridge());
        let aggregation_nanos = elapsed_nanos(aggregation_start);
        let snark_start = Instant::now();
        let depth = self.registry.levels.len() - 1;
        let mut slots = sorted
            .iter()
            .map(|&id| Slot {
                active: true,
                index: id,
                ciphertext: self.records[id as usize].encrypted_key.as_integer().clone(),
                path: self.registry.path(id as usize),
            })
            .collect::<Vec<_>>();
        slots.resize_with(self.config.max_dropouts, || Slot {
            active: false,
            index: 0,
            ciphertext: Integer::from(1),
            path: vec![Fr::from(0u64); depth],
        });
        let circuit = SubsetCircuit {
            config: self.config.clone(),
            root: self.registry.root(),
            aggregate: key_sum.as_integer().clone(),
            slots,
        };
        let decode_start = Instant::now();
        let pk = if let Some(pk) = self.decoded_proving_key.get() {
            pk
        } else {
            let mut encoded = self
                .proving_key
                .lock()
                .map_err(|_| anyhow!("serialized proving key lock poisoned"))?;
            if self.decoded_proving_key.get().is_none() {
                let bytes = encoded
                    .as_ref()
                    .ok_or_else(|| anyhow!("serialized proving key unavailable"))?;
                let decoded: ProvingKey<Bls12_381> = decode_ark(bytes)?;
                let _ = self.decoded_proving_key.set(decoded);
                encoded.take();
            }
            self.decoded_proving_key
                .get()
                .expect("decoded proving key was initialized")
        };
        let proving_key_decode_nanos = elapsed_nanos(decode_start);
        let groth16_start = Instant::now();
        let cs = ConstraintSystem::<Fr>::new_ref();
        cs.set_optimization_goal(OptimizationGoal::Constraints);
        if self.matrices.get().is_some() {
            cs.set_mode(SynthesisMode::Prove {
                construct_matrices: false,
            });
        }
        circuit.generate_constraints(cs.clone())?;
        if self.matrices.get().is_none() {
            cs.finalize();
            let matrices = cs
                .to_matrices()
                .ok_or_else(|| anyhow!("dropout constraint matrices unavailable"))?;
            let _ = self.matrices.set(matrices);
        }
        let matrices = self
            .matrices
            .get()
            .expect("dropout constraint matrices were initialized");
        ensure!(
            cs.num_constraints() == matrices.num_constraints
                && cs.num_instance_variables() == matrices.num_instance_variables
                && cs.num_witness_variables() == matrices.num_witness_variables,
            "dropout circuit shape changed"
        );
        let assignment = {
            let cs = cs.borrow().expect("dropout constraint system exists");
            [
                cs.instance_assignment.as_slice(),
                cs.witness_assignment.as_slice(),
            ]
            .concat()
        };
        let groth16 = Groth16::<Bls12_381>::create_proof_with_reduction_and_matrices(
            pk,
            Fr::rand(&mut OsRng),
            Fr::rand(&mut OsRng),
            matrices,
            matrices.num_instance_variables,
            matrices.num_constraints,
            &assignment,
        )?;
        let groth16_nanos = elapsed_nanos(groth16_start);
        let groth16 = encode_ark(&groth16)?;
        let snark_nanos = elapsed_nanos(snark_start);
        Ok((
            DropoutProof {
                key_sum,
                count: sorted.len(),
                groth16,
            },
            ProveTimings {
                aggregation_nanos,
                snark_nanos,
                proving_key_decode_nanos,
                groth16_nanos,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ciphertext_from_integer(value: &Integer) -> Result<paillier::Ciphertext> {
        let bytes = value.to_digits::<u8>(Order::Lsf);
        Ok(bincode::deserialize(&bincode::serialize(&bytes)?)?)
    }

    #[test]
    fn direct_keys_prove_and_recover_authorized_sums() -> Result<()> {
        let mut verifier = DropoutVerifierKey::generate(3, 1, 2, &mut OsRng)?;
        let keys = [-Scalar::ONE, -Scalar::ONE, Scalar::from(7u64)];
        let clients = keys
            .iter()
            .enumerate()
            .map(|(i, key)| (i as u32, *key))
            .collect::<Vec<_>>();
        let records = verifier.key_records(&clients);
        for (record, key) in records.iter().zip(keys) {
            assert_eq!(
                verifier.paillier.decrypt(record.ciphertext())?,
                scalar_to_integer(&key)
            );
        }
        let root = registry_root_from_leaves(
            records
                .iter()
                .enumerate()
                .map(|(i, record)| record.leaf_hash(i as u32))
                .collect(),
        );
        verifier.set_registry_root(root)?;
        let prover = DropoutProverKey::new(
            verifier.paillier_public_key().clone(),
            records.clone(),
            verifier.proving_key().to_vec(),
            1,
            2,
        )?;
        verifier.discard_proving_key();

        for (ids, expected) in [
            (vec![], Scalar::ZERO),
            (vec![0], keys[0]),
            (vec![0, 1], keys[0] + keys[1]),
        ] {
            let proof = prover.prove(&ids)?;
            assert_eq!(
                verifier.verify(&proof)?,
                DropoutKeySum {
                    key_sum: expected,
                    count: ids.len(),
                }
            );

            if ids == [0, 1] {
                let restored: DropoutVerifierKey =
                    bincode::deserialize(&bincode::serialize(&verifier)?)?;
                assert_eq!(restored.verify(&proof)?, verifier.verify(&proof)?);

                let mut wrong_ciphertext = proof.clone();
                wrong_ciphertext.key_sum = records[2].ciphertext().clone();
                assert!(verifier.verify(&wrong_ciphertext).is_err());

                let mut wrong_count = proof.clone();
                wrong_count.count = 1;
                assert!(verifier.verify(&wrong_count).is_err());

                let mut wrong_root = verifier.clone();
                wrong_root.set_registry_root(root + Fr::from(1u64))?;
                assert!(wrong_root.verify(&proof).is_err());

                let mut out_of_range = proof.clone();
                out_of_range.key_sum =
                    ciphertext_from_integer(verifier.paillier_public_key().modulus_squared())?;
                assert!(verifier.verify(&out_of_range).is_err());

                let mut zero_ciphertext = proof.clone();
                zero_ciphertext.key_sum = ciphertext_from_integer(&Integer::from(0))?;
                assert!(verifier.verify(&zero_ciphertext).is_err());
            }
        }

        assert!(prover.proving_key.lock().unwrap().is_none());
        assert!(!prover.proving_key()?.is_empty());
        assert!(prover.prove(&[0, 0]).is_err());
        assert!(prover.prove(&[3]).is_err());
        assert!(prover.prove(&[0, 1, 2]).is_err());
        assert!(DropoutVerifierKey::generate(3, 2, 2, &mut OsRng).is_err());
        Ok(())
    }
}
