//! In-process timing on each of two machines, with the Paillier/Groth16 setup
//! and proofs transferred over TCP. The client protocol is intentionally absent.

use anyhow::{Result, anyhow, ensure};
use clap::{Parser, Subcommand};
use group::Group;
use heli::{
    agg_only_enc::AggOnlyEnc,
    crypto::{
        G, Scalar, paillier,
        prf::{KHPRF, ScalarPRF},
    },
    dropout::{
        DropoutProof, DropoutProverKey, DropoutVerifierKey, KeyRecord, PAILLIER_MODULUS_BITS,
        registry_root_from_leaves,
    },
    system::messages::Message,
};
use rand_core::{OsRng, RngCore};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::{
    hint::black_box,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::Instant,
};

#[derive(Parser)]
#[command(name = "dropout-two-vm-bench")]
struct Config {
    #[command(subcommand)]
    role: Role,
}

#[derive(Subcommand)]
enum Role {
    /// Run on the heavy VM. Accept one connection from the light VM.
    Heavy {
        #[arg(long, default_value = "0.0.0.0:9000")]
        listen: String,
    },
    /// Run on the light VM. Generate keys and verify the heavy VM's proofs.
    Light {
        #[arg(long)]
        connect: String,
        #[arg(long, default_value_t = 3)]
        clients: usize,
        #[arg(long, default_value_t = 2)]
        capacity: usize,
        /// Comma-separated dropout counts; defaults to zero and capacity.
        #[arg(long, value_delimiter = ',')]
        dropouts: Vec<usize>,
        /// Comma-separated dropout:measurement:bitwidth cases in one setup.
        #[arg(long, value_delimiter = ',')]
        case_grid: Vec<String>,
        #[arg(long, default_value_t = 1)]
        prove_iterations: usize,
        #[arg(long, default_value_t = 20)]
        verify_iterations: usize,
        #[arg(long, default_value_t = 1)]
        measurements: usize,
        #[arg(long, default_value_t = 1)]
        bitwidth: u32,
        /// Include synthetic report aggregation and aggregate decoding on heavy.
        #[arg(long)]
        server_work: bool,
        /// Record registration and setup without generating a proof.
        #[arg(long)]
        setup_only: bool,
    },
}

#[derive(Serialize, Deserialize)]
enum Wire {
    Setup {
        paillier_key: paillier::PublicKey,
        records: Vec<KeyRecord>,
        proving_key: Vec<u8>,
        threshold: usize,
        capacity: usize,
    },
    Ready {
        heavy_setup_nanos: u64,
        heavy_setup_cpu_nanos: u64,
        heavy_storage_bytes: u64,
    },
    Prove {
        count: usize,
        iterations: usize,
        measurements: usize,
        bitwidth: u32,
        server_work: bool,
    },
    Proved {
        proof: DropoutProof,
        prove_nanos: Vec<u64>,
        prove_cpu_nanos: Vec<u64>,
        aggregation_nanos: Vec<u64>,
        snark_prove_nanos: Vec<u64>,
    },
    Mask {
        mask: Vec<G>,
    },
    Complete {
        heavy_round_cpu_nanos: u64,
        report_aggregation_nanos: u64,
        report_aggregation_cpu_nanos: u64,
        aggregate_decode_nanos: u64,
        aggregate_decode_cpu_nanos: u64,
    },
    Done,
}

#[derive(Serialize)]
struct CaseResult {
    dropouts: usize,
    measurements: usize,
    bitwidth: u32,
    proof_bytes: u64,
    aggregate_ciphertext_bytes: u64,
    original_recovery_nanos: u64,
    original_light_nanos: u64,
    original_light_cpu_nanos: u64,
    original_request_bytes_estimate: u64,
    heavy_prove_nanos: Vec<u64>,
    heavy_prove_cpu_nanos: Vec<u64>,
    aggregation_nanos: Vec<u64>,
    snark_prove_nanos: Vec<u64>,
    light_verify_nanos: Vec<u64>,
    light_verify_cpu_nanos: Vec<u64>,
    snark_verify_nanos: Vec<u64>,
    decryption_nanos: Vec<u64>,
    request_bytes: usize,
    response_bytes: usize,
    mask_wire_bytes: usize,
    completion_wire_bytes: usize,
    protocol_request_bytes: u64,
    protocol_response_bytes: u64,
    mask_nanos: u64,
    mask_cpu_nanos: u64,
    report_aggregation_nanos: u64,
    report_aggregation_cpu_nanos: u64,
    aggregate_decode_nanos: u64,
    aggregate_decode_cpu_nanos: u64,
    server_round_nanos: u64,
    light_round_cpu_nanos: u64,
    heavy_round_cpu_nanos: u64,
    request_response_nanos: u64,
    correction_nanos: u64,
}

#[derive(Serialize)]
struct RunResult {
    clients: usize,
    capacity: usize,
    threshold: usize,
    measurements: usize,
    bitwidth: u32,
    server_work: bool,
    setup_only: bool,
    paillier_bits: u32,
    proving_key_bytes: usize,
    light_setup_nanos: u64,
    light_setup_cpu_nanos: u64,
    paillier_keygen_nanos: u64,
    snark_setup_nanos: u64,
    encryption_nanos: u64,
    merkle_nanos: u64,
    registration_nanos: u64,
    registration_cpu_nanos: u64,
    heavy_setup_nanos: u64,
    heavy_setup_cpu_nanos: u64,
    light_storage_bytes: u64,
    heavy_storage_bytes: u64,
    setup_wire_bytes: usize,
    setup_extension_bytes: u64,
    done_wire_bytes: usize,
    total_wire_bytes: usize,
    total_extension_communication_bytes: u64,
    setup_round_trip_nanos: u64,
    cases: Vec<CaseResult>,
}

fn send(socket: &mut TcpStream, message: &Wire) -> Result<usize> {
    let bytes = bincode::serialize(message)?;
    socket.write_all(&(bytes.len() as u64).to_be_bytes())?;
    socket.write_all(&bytes)?;
    Ok(bytes.len() + 8)
}

fn receive(socket: &mut TcpStream) -> Result<(Wire, usize)> {
    let mut length = [0u8; 8];
    socket.read_exact(&mut length)?;
    let len = usize::try_from(u64::from_be_bytes(length))?;
    let mut bytes = vec![0u8; len];
    socket.read_exact(&mut bytes)?;
    Ok((bincode::deserialize(&bytes)?, len + 8))
}

fn process_cpu_nanos() -> Result<u64> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // getrusage initializes the structure on success.
    ensure!(
        unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } == 0,
        "getrusage failed: {}",
        std::io::Error::last_os_error()
    );
    let usage = unsafe { usage.assume_init() };
    let seconds = u64::try_from(usage.ru_utime.tv_sec)? + u64::try_from(usage.ru_stime.tv_sec)?;
    let microseconds =
        u64::try_from(usage.ru_utime.tv_usec)? + u64::try_from(usage.ru_stime.tv_usec)?;
    Ok(seconds * 1_000_000_000 + microseconds * 1_000)
}

fn measured<T>(f: impl FnOnce() -> Result<T>) -> Result<(T, u64, u64)> {
    let cpu_start = process_cpu_nanos()?;
    let start = Instant::now();
    let result = f()?;
    let wall_nanos = u64::try_from(start.elapsed().as_nanos())?;
    let cpu_nanos = process_cpu_nanos()? - cpu_start;
    Ok((result, wall_nanos, cpu_nanos))
}

fn print_times(label: &str, samples: &[u64]) {
    let mean = samples.iter().map(|&n| n as f64).sum::<f64>() / samples.len() as f64;
    let min = samples.iter().min().expect("nonempty measurements");
    let max = samples.iter().max().expect("nonempty measurements");
    println!(
        "{label:<29} mean {:>10.2} ms  min {:>10.2} ms  max {:>10.2} ms  n={}",
        mean / 1_000_000.0,
        *min as f64 / 1_000_000.0,
        *max as f64 / 1_000_000.0,
        samples.len()
    );
}

fn run_heavy(listen: &str) -> Result<()> {
    let listener = TcpListener::bind(listen)?;
    println!("Heavy server listening on {listen}");
    let (mut socket, peer) = listener.accept()?;
    socket.set_nodelay(true)?;
    println!("Connected to light server at {peer}");
    let Wire::Setup {
        paillier_key,
        records,
        proving_key,
        threshold,
        capacity,
    } = receive(&mut socket)?.0
    else {
        return Err(anyhow!("expected setup"));
    };
    let heavy_storage_bytes = u64::try_from(
        bincode::serialized_size(&paillier_key)?
            + bincode::serialized_size(&records)?
            + proving_key.len() as u64,
    )?;
    let (prover, heavy_setup_nanos, heavy_setup_cpu_nanos) = measured(|| {
        DropoutProverKey::new(paillier_key, records, proving_key, threshold, capacity)
    })?;
    send(
        &mut socket,
        &Wire::Ready {
            heavy_setup_nanos,
            heavy_setup_cpu_nanos,
            heavy_storage_bytes,
        },
    )?;
    print_times("Heavy registry preparation", &[heavy_setup_nanos]);
    print_times("Heavy registry CPU core-ms", &[heavy_setup_cpu_nanos]);

    loop {
        match receive(&mut socket)?.0 {
            Wire::Prove {
                count,
                iterations,
                measurements,
                bitwidth,
                server_work,
            } => {
                let round_cpu_start = process_cpu_nanos()?;
                ensure!(iterations > 0, "proof iterations must be positive");
                ensure!(
                    measurements > 0 && (1..=16).contains(&bitwidth),
                    "invalid measurement configuration"
                );
                ensure!(
                    count <= prover.max_dropouts(),
                    "dropout count exceeds capacity"
                );
                let ids = (0..count as u32).collect::<Vec<_>>();
                let mut times = Vec::with_capacity(iterations);
                let mut cpu_times = Vec::with_capacity(iterations);
                let mut aggregation_times = Vec::with_capacity(iterations);
                let mut snark_times = Vec::with_capacity(iterations);
                let mut last = None;
                for _ in 0..iterations {
                    let ((proof, stages), elapsed, cpu_elapsed) =
                        measured(|| prover.prove_with_timing(black_box(&ids)))?;
                    times.push(elapsed);
                    cpu_times.push(cpu_elapsed);
                    aggregation_times.push(stages.aggregation_nanos);
                    snark_times.push(stages.snark_nanos);
                    last = Some(proof);
                }
                println!("Dropouts: {count}");
                print_times("Heavy aggregate + Groth16 prove", &times);
                print_times("Heavy prove CPU core-ms", &cpu_times);
                print_times("Paillier ciphertext aggregation", &aggregation_times);
                print_times("Groth16 proof generation", &snark_times);
                send(
                    &mut socket,
                    &Wire::Proved {
                        proof: last.expect("positive proof iteration count"),
                        prove_nanos: times,
                        prove_cpu_nanos: cpu_times,
                        aggregation_nanos: aggregation_times,
                        snark_prove_nanos: snark_times,
                    },
                )?;
                let Wire::Mask { mask } = receive(&mut socket)?.0 else {
                    return Err(anyhow!("expected aggregate decryption mask"));
                };
                ensure!(mask.len() == measurements, "mask length mismatch");
                let mut report_aggregation_nanos = 0;
                let mut report_aggregation_cpu_nanos = 0;
                let mut aggregate_decode_nanos = 0;
                let mut aggregate_decode_cpu_nanos = 0;
                if server_work {
                    let online = prover.records().len() - count;
                    let (mut aggregate, wall, cpu) = measured(|| {
                        let generator = G::generator();
                        let mut points = vec![G::identity(); measurements];
                        for _ in 0..online {
                            for point in &mut points {
                                *point += generator;
                            }
                        }
                        Ok(points)
                    })?;
                    report_aggregation_nanos = wall;
                    report_aggregation_cpu_nanos = cpu;
                    for (point, correction) in aggregate.iter_mut().zip(&mask) {
                        *point += correction;
                    }
                    let bound = if bitwidth == 1 {
                        online as u64
                    } else {
                        (online as u64)
                            .checked_mul(1u64 << bitwidth)
                            .ok_or_else(|| anyhow!("discrete-log bound overflow"))?
                    };
                    let (values, wall, cpu) =
                        measured(|| AggOnlyEnc::decrypt(&aggregate, &mask, bound))?;
                    ensure!(
                        values.iter().all(|&value| value == online as u64),
                        "synthetic aggregate mismatch"
                    );
                    aggregate_decode_nanos = wall;
                    aggregate_decode_cpu_nanos = cpu;
                }
                let heavy_round_cpu_nanos = process_cpu_nanos()? - round_cpu_start;
                send(
                    &mut socket,
                    &Wire::Complete {
                        heavy_round_cpu_nanos,
                        report_aggregation_nanos,
                        report_aggregation_cpu_nanos,
                        aggregate_decode_nanos,
                        aggregate_decode_cpu_nanos,
                    },
                )?;
            }
            Wire::Done => break,
            _ => return Err(anyhow!("expected proof request or completion")),
        }
    }
    Ok(())
}

fn run_light(
    connect: &str,
    clients: usize,
    capacity: usize,
    dropouts: Vec<usize>,
    case_grid: Vec<String>,
    prove_iterations: usize,
    verify_iterations: usize,
    measurements: usize,
    bitwidth: u32,
    server_work: bool,
    setup_only: bool,
) -> Result<()> {
    ensure!(
        clients > 0 && clients <= u32::MAX as usize,
        "invalid client count"
    );
    ensure!(capacity <= clients, "capacity exceeds clients");
    ensure!(
        measurements > 0 && (1..=16).contains(&bitwidth),
        "invalid measurement configuration"
    );
    ensure!(
        prove_iterations > 0 && verify_iterations > 0,
        "iterations must be positive"
    );
    ensure!(case_grid.is_empty() || dropouts.is_empty(), "use either --case-grid or --dropouts");
    let cases_to_run = if setup_only {
        Vec::new()
    } else if !case_grid.is_empty() {
        case_grid.iter().map(|case| {
            let parts = case.split(':').collect::<Vec<_>>();
            ensure!(parts.len() == 3, "case must be dropout:measurement:bitwidth");
            let count = parts[0].parse::<usize>()?;
            let dimensions = parts[1].parse::<usize>()?;
            let bits = parts[2].parse::<u32>()?;
            ensure!(count <= capacity && dimensions > 0 && (1..=16).contains(&bits),
                    "invalid case-grid parameters");
            Ok((count, dimensions, bits))
        }).collect::<Result<Vec<_>>>()?
    } else {
        let counts = if dropouts.is_empty() {
            let mut result = vec![0, capacity];
            result.dedup();
            result
        } else {
            dropouts
        };
        ensure!(counts.iter().all(|&d| d <= capacity), "dropout count exceeds capacity");
        counts.into_iter().map(|count| (count, measurements, bitwidth)).collect()
    };
    let threshold = clients - capacity;
    println!(
        "Light server: clients={clients}, capacity={capacity}, threshold={threshold}, Paillier={PAILLIER_MODULUS_BITS} bits"
    );

    let ((mut verifier, setup_stages), setup_nanos, setup_cpu_nanos) = measured(|| {
        DropoutVerifierKey::generate_with_timing(clients, threshold, capacity, &mut OsRng)
    })?;
    let mut prf_seed = [0u8; 32];
    OsRng.fill_bytes(&mut prf_seed);
    let original_prf = ScalarPRF::new(&prf_seed);
    let keys = (0..clients)
        .map(|i| (i as u32, original_prf.evaluate(i as u64)))
        .collect::<Vec<_>>();
    let all_key = keys.iter().fold(Scalar::ZERO, |sum, (_, key)| sum + key);
    let (records, encryption_nanos, encryption_cpu_nanos) =
        measured(|| Ok(verifier.key_records(&keys)))?;
    let (_, merkle_nanos, merkle_cpu_nanos) = measured(|| {
        let root = registry_root_from_leaves(
            records
                .iter()
                .enumerate()
                .map(|(i, record)| record.leaf_hash(i as u32))
                .collect(),
        );
        verifier.set_registry_root(root)?;
        Ok(())
    })?;
    let registration_nanos = encryption_nanos + merkle_nanos;
    let registration_cpu_nanos = encryption_cpu_nanos + merkle_cpu_nanos;
    let proving_key_bytes = verifier.proving_key().len();
    let setup_extension_bytes =
        4 + bincode::serialized_size(&Message::DropoutSetup {
            paillier_key: verifier.paillier_public_key().clone(),
            proving_key: verifier.proving_key().to_vec(),
            threshold,
            max_dropouts: capacity,
        })? + records
            .iter()
            .map(bincode::serialized_size)
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .sum::<u64>();
    let light_storage_bytes;
    let mut socket = TcpStream::connect(connect)?;
    socket.set_nodelay(true)?;
    let setup_start = Instant::now();
    let setup_wire_bytes = send(
        &mut socket,
        &Wire::Setup {
            paillier_key: verifier.paillier_public_key().clone(),
            records,
            proving_key: verifier.proving_key().to_vec(),
            threshold,
            capacity,
        },
    )?;
    verifier.discard_proving_key();
    light_storage_bytes = bincode::serialized_size(&verifier)?;
    let Wire::Ready {
        heavy_setup_nanos,
        heavy_setup_cpu_nanos,
        heavy_storage_bytes,
    } = receive(&mut socket)?.0
    else {
        return Err(anyhow!("expected heavy server readiness"));
    };
    let ready_wire_bytes = bincode::serialized_size(&Wire::Ready {
        heavy_setup_nanos,
        heavy_setup_cpu_nanos,
        heavy_storage_bytes,
    })? as usize
        + 8;
    let setup_wire_bytes = setup_wire_bytes + ready_wire_bytes;
    let setup_round_trip_nanos = u64::try_from(setup_start.elapsed().as_nanos())?;

    print_times("Light key generation + SRS", &[setup_nanos]);
    print_times("Light setup CPU core-ms", &[setup_cpu_nanos]);
    print_times("Light encrypt + registry root", &[registration_nanos]);
    print_times(
        "Paillier key generation",
        &[setup_stages.paillier_keygen_nanos],
    );
    print_times("Groth16 parameter setup", &[setup_stages.snark_setup_nanos]);
    print_times("Paillier client-key encryption", &[encryption_nanos]);
    print_times("Merkle registry construction", &[merkle_nanos]);
    print_times("Light registration CPU core-ms", &[registration_cpu_nanos]);
    print_times("Heavy registry preparation", &[heavy_setup_nanos]);
    print_times("Heavy registry CPU core-ms", &[heavy_setup_cpu_nanos]);
    print_times("Setup transfer + heavy ready", &[setup_round_trip_nanos]);
    println!("Proving key: {proving_key_bytes} bytes");
    println!("Setup transfer: {setup_wire_bytes} bytes");
    println!(
        "Additional serialized state: light {light_storage_bytes} bytes, heavy {heavy_storage_bytes} bytes"
    );
    println!("Stage durations exclude network; correction elapsed includes it. No client work.\n");
    let mut cases = Vec::with_capacity(cases_to_run.len());
    let mut total_wire_bytes = setup_wire_bytes;
    let mut total_extension_communication_bytes = setup_extension_bytes;
    for (count, measurements, bitwidth) in cases_to_run {
        let expected = keys[..count]
            .iter()
            .fold(Scalar::ZERO, |sum, (_, key)| sum + key);
        let indices = (0..count).collect::<Vec<_>>();
        let (original_sum, original_recovery_nanos, _) =
            measured(|| Ok(black_box(original_prf.batch_evaluate(black_box(&indices)))))?;
        ensure!(
            original_sum == expected,
            "original PRF recovery differs from registered keys"
        );
        // Original Heli's decryptor evaluates the dropout PRF and then the
        // same aggregation-only mask. Measure that path separately from the
        // extension's proof verification on this light VM.
        let ((original_round_sum, original_mask), original_light_nanos,
            original_light_cpu_nanos) = measured(|| {
            let dropout_sum = original_prf.batch_evaluate(black_box(&indices));
            let online_key = all_key - dropout_sum;
            let mask = (0..measurements).into_par_iter()
                .map(|index| KHPRF::evaluate_context(&online_key, 0, index))
                .collect::<Vec<_>>();
            Ok((dropout_sum, mask))
        })?;
        ensure!(original_round_sum == expected && original_mask.len() == measurements,
                "original Heli baseline mismatch");
        // Original Heli uses a four-byte frame and bincode's fixed-size
        // encoding of its DecryptMaskRequest. The original packed client IDs
        // use three bytes each; this estimate excludes transport overhead.
        let original_request_bytes_estimate = 4 + 4 + 4 + 4 + 8
            + u64::try_from(count)? * 3 + 1 + 8;
        let round_cpu_start = process_cpu_nanos()?;
        let round_start = Instant::now();
        let request_bytes = send(
            &mut socket,
            &Wire::Prove {
                count,
                iterations: prove_iterations,
                measurements,
                bitwidth,
                server_work,
            },
        )?;
        let (response, response_bytes) = receive(&mut socket)?;
        let Wire::Proved {
            proof,
            prove_nanos,
            prove_cpu_nanos,
            aggregation_nanos,
            snark_prove_nanos,
        } = response
        else {
            return Err(anyhow!("expected proof"));
        };
        total_wire_bytes += request_bytes + response_bytes;
        let request_response_nanos = u64::try_from(round_start.elapsed().as_nanos())?;
        let mut verify_times = Vec::with_capacity(verify_iterations);
        let mut verify_cpu_times = Vec::with_capacity(verify_iterations);
        let mut snark_verify_times = Vec::with_capacity(verify_iterations);
        let mut decryption_times = Vec::with_capacity(verify_iterations);
        let ((recovered, stages), elapsed, cpu_elapsed) =
            measured(|| verifier.verify_with_timing(black_box(&proof)))?;
        ensure!(
            recovered.count == count && recovered.key_sum == expected,
            "recovered key sum differs from registered subset"
        );
        verify_times.push(elapsed);
        verify_cpu_times.push(cpu_elapsed);
        snark_verify_times.push(stages.snark_nanos);
        decryption_times.push(stages.decryption_nanos);
        let correction_nanos = u64::try_from(round_start.elapsed().as_nanos())?;
        let online_key = all_key - recovered.key_sum;
        let (mask, mask_nanos, mask_cpu_nanos) = measured(|| {
            Ok((0..measurements)
                .into_par_iter()
                .map(|index| KHPRF::evaluate_context(&online_key, 0, index))
                .collect::<Vec<_>>())
        })?;
        let protocol_response_bytes =
            4 + bincode::serialized_size(&Message::DecryptMaskResponse { mask: mask.clone() })?;
        let mask_wire_bytes = send(&mut socket, &Wire::Mask { mask })?;
        let (completion, completion_wire_bytes) = receive(&mut socket)?;
        let Wire::Complete {
            heavy_round_cpu_nanos,
            report_aggregation_nanos,
            report_aggregation_cpu_nanos,
            aggregate_decode_nanos,
            aggregate_decode_cpu_nanos,
        } = completion
        else {
            return Err(anyhow!("expected server work completion"));
        };
        total_wire_bytes += mask_wire_bytes + completion_wire_bytes;
        let server_round_nanos = u64::try_from(round_start.elapsed().as_nanos())?;
        let light_round_cpu_nanos = process_cpu_nanos()? - round_cpu_start;
        for _ in 1..verify_iterations {
            let ((repeat, stages), elapsed, cpu_elapsed) =
                measured(|| verifier.verify_with_timing(black_box(&proof)))?;
            ensure!(
                repeat.count == count && repeat.key_sum == expected,
                "repeated verification differs from registered subset"
            );
            verify_times.push(elapsed);
            verify_cpu_times.push(cpu_elapsed);
            snark_verify_times.push(stages.snark_nanos);
            decryption_times.push(stages.decryption_nanos);
        }
        let proof_bytes = u64::try_from(proof.groth16_bytes().len())?;
        let aggregate_ciphertext_bytes = bincode::serialized_size(proof.aggregate_ciphertext())?;
        let protocol_request_bytes = 4 + bincode::serialized_size(&Message::DecryptMaskRequest {
            context: 0,
            dropout_proof: proof.clone(),
            length: measurements,
        })?;
        total_extension_communication_bytes += protocol_request_bytes + protocol_response_bytes;
        println!(
            "Dropouts: {count}; Groth16 proof: {proof_bytes} bytes; Paillier aggregate: {aggregate_ciphertext_bytes} bytes"
        );
        print_times("Original PRF key recovery", &[original_recovery_nanos]);
        print_times("Heavy aggregate + Groth16 prove", &prove_nanos);
        print_times("Heavy prove CPU core-ms", &prove_cpu_nanos);
        print_times("Paillier ciphertext aggregation", &aggregation_nanos);
        print_times("Groth16 proof generation", &snark_prove_nanos);
        print_times("Light verify + Paillier decrypt", &verify_times);
        print_times("Light verify CPU core-ms", &verify_cpu_times);
        print_times("Groth16 verification", &snark_verify_times);
        print_times("Paillier decryption", &decryption_times);
        print_times("Request to verified correction", &[correction_nanos]);
        println!(
            "Heli request + mask response: {} bytes; benchmark transport: {} bytes",
            protocol_request_bytes + protocol_response_bytes,
            request_bytes + response_bytes + mask_wire_bytes + completion_wire_bytes
        );
        println!();
        cases.push(CaseResult {
            dropouts: count,
            measurements,
            bitwidth,
            proof_bytes,
            aggregate_ciphertext_bytes,
            original_recovery_nanos,
            original_light_nanos,
            original_light_cpu_nanos,
            original_request_bytes_estimate,
            heavy_prove_nanos: prove_nanos,
            heavy_prove_cpu_nanos: prove_cpu_nanos,
            aggregation_nanos,
            snark_prove_nanos,
            light_verify_nanos: verify_times,
            light_verify_cpu_nanos: verify_cpu_times,
            snark_verify_nanos: snark_verify_times,
            decryption_nanos: decryption_times,
            request_bytes,
            response_bytes,
            mask_wire_bytes,
            completion_wire_bytes,
            protocol_request_bytes,
            protocol_response_bytes,
            mask_nanos,
            mask_cpu_nanos,
            report_aggregation_nanos,
            report_aggregation_cpu_nanos,
            aggregate_decode_nanos,
            aggregate_decode_cpu_nanos,
            server_round_nanos,
            light_round_cpu_nanos,
            heavy_round_cpu_nanos,
            request_response_nanos,
            correction_nanos,
        });
    }
    let done_wire_bytes = send(&mut socket, &Wire::Done)?;
    total_wire_bytes += done_wire_bytes;
    println!(
        "BENCH_JSON {}",
        serde_json::to_string(&RunResult {
            clients,
            capacity,
            threshold,
            measurements,
            bitwidth,
            server_work,
            setup_only,
            paillier_bits: PAILLIER_MODULUS_BITS,
            proving_key_bytes,
            light_setup_nanos: setup_nanos,
            light_setup_cpu_nanos: setup_cpu_nanos,
            paillier_keygen_nanos: setup_stages.paillier_keygen_nanos,
            snark_setup_nanos: setup_stages.snark_setup_nanos,
            encryption_nanos,
            merkle_nanos,
            registration_nanos,
            registration_cpu_nanos,
            heavy_setup_nanos,
            heavy_setup_cpu_nanos,
            light_storage_bytes,
            heavy_storage_bytes,
            setup_wire_bytes,
            setup_extension_bytes,
            done_wire_bytes,
            total_wire_bytes,
            total_extension_communication_bytes,
            setup_round_trip_nanos,
            cases,
        })?
    );
    Ok(())
}

fn main() -> Result<()> {
    match Config::parse().role {
        Role::Heavy { listen } => run_heavy(&listen),
        Role::Light {
            connect,
            clients,
            capacity,
            dropouts,
            case_grid,
            prove_iterations,
            verify_iterations,
            measurements,
            bitwidth,
            server_work,
            setup_only,
        } => run_light(
            &connect,
            clients,
            capacity,
            dropouts,
            case_grid,
            prove_iterations,
            verify_iterations,
            measurements,
            bitwidth,
            server_work,
            setup_only,
        ),
    }
}
