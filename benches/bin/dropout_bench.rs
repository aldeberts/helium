use anyhow::{Result, ensure};
use clap::Parser;
use heli::{
    crypto::Scalar,
    dropout::{
        DropoutProverKey, DropoutVerifierKey, PAILLIER_MODULUS_BITS, registry_root_from_leaves,
    },
};
use rand_core::{OsRng, RngCore};
use std::{
    hint::black_box,
    time::{Duration, Instant},
};

/// Local, in-process benchmark of the Paillier/Groth16 dropout recovery path.
#[derive(Parser)]
#[command(name = "dropout-bench")]
struct Config {
    /// Number of registered clients.
    #[arg(long, default_value_t = 3)]
    clients: usize,

    /// Maximum dropouts supported by this circuit; the threshold is clients - capacity.
    #[arg(long, default_value_t = 2)]
    capacity: usize,

    /// Dropout counts to measure, comma-separated. Defaults to 0 and capacity.
    #[arg(long, value_delimiter = ',')]
    dropouts: Vec<usize>,

    /// Number of independently generated proofs per dropout count.
    #[arg(long, default_value_t = 1)]
    prove_iterations: usize,

    /// Number of verify-and-decrypt measurements per dropout count.
    #[arg(long, default_value_t = 20)]
    verify_iterations: usize,
}

fn format_duration(duration: Duration) -> String {
    format!("{:.2}ms", duration.as_secs_f64() * 1000.0)
}

fn print_stats(stage: &str, samples: &[Duration]) {
    let mean = Duration::from_secs_f64(
        samples.iter().map(Duration::as_secs_f64).sum::<f64>() / samples.len() as f64,
    );
    let min = samples.iter().min().expect("nonempty measurements");
    let max = samples.iter().max().expect("nonempty measurements");
    println!(
        "{stage:<29} mean {:>12}  min {:>12}  max {:>12}  samples {}",
        format_duration(mean),
        format_duration(*min),
        format_duration(*max),
        samples.len()
    );
}

fn resources() -> Result<(Duration, u64)> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // getrusage only writes to the caller-owned structure.
    ensure!(
        unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } == 0,
        "getrusage failed"
    );
    let usage = unsafe { usage.assume_init() };
    let cpu = Duration::from_secs(usage.ru_utime.tv_sec as u64)
        + Duration::from_micros(usage.ru_utime.tv_usec as u64)
        + Duration::from_secs(usage.ru_stime.tv_sec as u64)
        + Duration::from_micros(usage.ru_stime.tv_usec as u64);
    // On macOS ru_maxrss is bytes; on Linux it is kilobytes.
    #[cfg(target_os = "macos")]
    let peak_rss_bytes = usage.ru_maxrss as u64;
    #[cfg(not(target_os = "macos"))]
    let peak_rss_bytes = (usage.ru_maxrss as u64) * 1024;
    Ok((cpu, peak_rss_bytes))
}

fn main() -> Result<()> {
    let config = Config::parse();
    ensure!(
        config.clients > 0 && config.clients <= u32::MAX as usize,
        "clients must be between 1 and {}",
        u32::MAX
    );
    ensure!(
        config.capacity <= config.clients,
        "capacity exceeds clients"
    );
    ensure!(
        config.prove_iterations > 0,
        "prove-iterations must be positive"
    );
    ensure!(
        config.verify_iterations > 0,
        "verify-iterations must be positive"
    );
    let dropout_counts = if config.dropouts.is_empty() {
        let mut counts = vec![0, config.capacity];
        counts.dedup();
        counts
    } else {
        config.dropouts.clone()
    };
    ensure!(
        dropout_counts.iter().all(|&d| d <= config.capacity),
        "dropout count exceeds circuit capacity"
    );

    let threshold = config.clients - config.capacity;
    println!(
        "Local dropout benchmark: clients={}, capacity={}, threshold={}, Paillier={} bits",
        config.clients, config.capacity, threshold, PAILLIER_MODULUS_BITS
    );
    println!("Dropout counts: {dropout_counts:?}");
    println!("This measures in-process cryptographic work, without network or database time.\n");

    let started = Instant::now();
    let mut verifier =
        DropoutVerifierKey::generate(config.clients, threshold, config.capacity, &mut OsRng)?;
    let key_setup_time = started.elapsed();
    let proving_key_bytes = verifier.proving_key().len();

    let clients = (0..config.clients)
        .map(|i| {
            let mut bytes = [0u8; 64];
            OsRng.fill_bytes(&mut bytes);
            (i as u32, Scalar::from_bytes_mod_order_wide(&bytes))
        })
        .collect::<Vec<_>>();
    let started = Instant::now();
    let records = verifier.key_records(&clients);
    let root = registry_root_from_leaves(
        records
            .iter()
            .enumerate()
            .map(|(i, record)| record.leaf_hash(i as u32))
            .collect(),
    );
    verifier.set_registry_root(root)?;
    let registration_time = started.elapsed();

    let started = Instant::now();
    let prover = DropoutProverKey::new(
        verifier.paillier_public_key().clone(),
        records,
        verifier.proving_key().to_vec(),
        threshold,
        config.capacity,
    )?;
    let heavy_setup_time = started.elapsed();
    verifier.discard_proving_key();

    print_stats("Light key generation + SRS", &[key_setup_time]);
    print_stats("Light encrypt + registry root", &[registration_time]);
    print_stats("Heavy registry preparation", &[heavy_setup_time]);
    println!("Proving key: {proving_key_bytes} bytes\n");

    for count in dropout_counts {
        let ids = (0..count as u32).collect::<Vec<_>>();
        let expected = clients[..count]
            .iter()
            .fold(Scalar::ZERO, |sum, (_, key)| sum + key);
        let mut prove_times = Vec::with_capacity(config.prove_iterations);
        let mut decode_times = Vec::with_capacity(config.prove_iterations);
        let mut groth16_times = Vec::with_capacity(config.prove_iterations);
        let mut cpu_times = Vec::with_capacity(config.prove_iterations);
        let mut peak_rss_bytes = 0;
        let mut proof = None;
        for _ in 0..config.prove_iterations {
            let (cpu_before, _) = resources()?;
            let started = Instant::now();
            let (generated, stages) = prover.prove_with_timing(black_box(&ids))?;
            let generated = black_box(generated);
            prove_times.push(started.elapsed());
            let (cpu_after, peak) = resources()?;
            cpu_times.push(cpu_after - cpu_before);
            peak_rss_bytes = peak_rss_bytes.max(peak);
            decode_times.push(Duration::from_nanos(stages.proving_key_decode_nanos));
            groth16_times.push(Duration::from_nanos(stages.groth16_nanos));
            proof = Some(generated);
        }
        let proof = proof.expect("positive proof iteration count");
        let proof_bytes = bincode::serialized_size(&proof)?;
        let mut verify_times = Vec::with_capacity(config.verify_iterations);
        for _ in 0..config.verify_iterations {
            let started = Instant::now();
            let recovered = black_box(verifier.verify(black_box(&proof))?);
            verify_times.push(started.elapsed());
            ensure!(
                recovered.count == count && recovered.key_sum == expected,
                "recovered key sum differs from selected registered keys"
            );
        }
        println!("Dropouts: {count}; proof: {proof_bytes} bytes");
        print_stats("Heavy aggregate + Groth16 prove", &prove_times);
        print_stats("  Cold first proof", &prove_times[..1]);
        if prove_times.len() > 1 {
            print_stats("  Warm subsequent proofs", &prove_times[1..]);
        }
        print_stats("  Proving key decode", &decode_times);
        print_stats("  Groth16 proof computation", &groth16_times);
        print_stats("Heavy proof CPU time", &cpu_times);
        println!(
            "Peak process RSS: {:.1} MiB",
            peak_rss_bytes as f64 / 1_048_576.0
        );
        print_stats("Light verify + Paillier decrypt", &verify_times);
        println!();
    }

    Ok(())
}
