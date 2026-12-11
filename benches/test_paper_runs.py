"""Offline checks for the final-report run list and its summaries."""

import argparse
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import paper_runs


def result(clients, capacity, dropouts, *, prove_s=1.0, sweep=True, setup_only=False):
    case = lambda count: {
        "dropouts": count,
        "proof_bytes": 192,
        "aggregate_ciphertext_bytes": 520,
        "original_recovery_nanos": 50 * count,
        # The first sample of each list is the cold one.
        "snark_prove_nanos": [int(9e9), int(prove_s * 1e9), int(prove_s * 1e9)],
        "heavy_prove_cpu_nanos": [int(9e9), int(6e9), int(6e9)],
        "aggregation_nanos": [300_000, 100_000, 100_000],
        "light_verify_nanos": [30_000_000, 10_000_000, 10_000_000],
        "light_verify_cpu_nanos": [30_000_000, 10_000_000, 10_000_000],
        "snark_verify_nanos": [20_000_000, 6_000_000, 6_000_000],
        "decryption_nanos": [9_000_000, 4_000_000, 4_000_000],
        "mask_nanos": 1_000_000,
        "protocol_request_bytes": 760,
        "protocol_response_bytes": 36,
    }
    return {
        "clients": clients, "capacity": capacity, "setup_only": setup_only,
        "proving_key_bytes": 24_000_000 * capacity,
        "paillier_keygen_nanos": 70_000_000, "snark_setup_nanos": 2_000_000_000,
        "encryption_nanos": 700_000 * clients, "merkle_nanos": 300_000 * clients,
        "light_additional_storage_mb": 0.0017,
        "heavy_additional_storage_mb": 24.0 + 0.00052 * clients,
        "heavy_peak_prover_memory_mb": 100.0 * capacity,
        "original_recovery_sweep": [
            {"dropouts": 1_000, "nanos": [40_000, 40_000, 40_000]},
            {"dropouts": 1_000_000, "nanos": [40_000_000, 40_000_000, 41_000_000]},
        ] if sweep else [],
        "cases": [case(count) for count in dropouts],
    }


class PaperRuns(unittest.TestCase):
    def test_run_list(self):
        self.assertEqual(paper_runs.RUNS[0].name, "pilot")
        self.assertLessEqual(max(item.capacity for item in paper_runs.RUNS), 256)
        self.assertTrue(all(max(item.dropouts, default=0) <= item.capacity
                            for item in paper_runs.RUNS))
        self.assertEqual(paper_runs.run_by_name("dropout-256").dropouts,
                         (10, 50, 100, 200, 256))
        self.assertEqual(
            sorted(item.capacity for item in paper_runs.RUNS if item.figure == "capacity"),
            [1, 4, 16, 64])
        self.assertEqual(len({item.name for item in paper_runs.RUNS}), len(paper_runs.RUNS))

    def test_constraints_match_the_profiled_circuit(self):
        self.assertEqual(paper_runs.constraints(1), 15_392)
        self.assertEqual(paper_runs.constraints(4), 82_079)
        self.assertEqual(paper_runs.constraints(16), 348_827)

    def test_medians_drop_the_cold_sample(self):
        row = paper_runs.case_rows(result(10_000, 256, (256,), prove_s=75))[0]
        self.assertEqual(row["snark_prove_median_s"], 75)
        self.assertEqual(row["snark_prove_first_s"], 9)
        self.assertEqual(row["light_verify_median_ms"], 10)
        self.assertEqual(paper_runs.warm([7]), [7])

    def test_break_even(self):
        table = paper_runs.capacity_rows([
            result(10_000, 64, (64,), prove_s=19.2),
            result(10_000, 256, (10, 256), prove_s=76.8),
        ])
        self.assertEqual([row["capacity"] for row in table], [64, 256])
        even = paper_runs.break_even(result(10_000, 256, (10, 256), prove_s=76.8), table)
        # 40 ns per dropout against 6 ms + 4 ms of verification and decryption.
        self.assertAlmostEqual(even["heli_recovery_ns_per_dropout"], 40)
        self.assertAlmostEqual(even["cpu_break_even_dropouts"], 250_000)
        self.assertAlmostEqual(even["communication_break_even_dropouts"], 712 / 3)
        self.assertAlmostEqual(even["prove_s_per_slot"], 0.3)
        self.assertAlmostEqual(even["extrapolated_prove_s_at_cpu_break_even"], 75_000)

    def test_break_even_falls_back_to_the_single_recovery_sample(self):
        even = paper_runs.break_even(result(10_000, 256, (256,), sweep=False), [])
        self.assertAlmostEqual(even["heli_recovery_ns_per_dropout"], 50)
        self.assertIn("rerun", even["heli_recovery_source"])
        self.assertNotIn("extrapolated_prove_s_at_cpu_break_even", even)

    def test_run_resumes_and_stops_at_the_requested_step(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            done = paper_runs.RUNS[0]
            (output / done.name).mkdir()
            (output / done.name / "result.json").write_text(json.dumps(
                result(done.clients, done.capacity, done.dropouts)))
            args = argparse.Namespace(
                output=output, through_step=2, max_vm_seconds=100,
                max_peak_prover_mb=48_000, prove_iterations=3, verify_iterations=20,
            )
            def fake(config):
                self.assertEqual((config.clients, config.capacity, config.dropouts),
                                 (10_000, 1, [1]))
                self.assertEqual(config.output, output / "capacity-1")
                config.output.mkdir()
                return {"heavy_peak_prover_memory_mb": 1.0}
            with patch.object(paper_runs.cloud, "run_benchmark", side_effect=fake) as run:
                paper_runs.run_all(args)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(
                json.loads((output / "capacity-1" / "run.json").read_text())["status"],
                "complete")

    def test_run_refuses_mismatched_saved_results(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            (output / "pilot").mkdir()
            (output / "pilot" / "result.json").write_text(json.dumps(result(100, 2, (0, 1))))
            args = argparse.Namespace(output=output, through_step=1, max_vm_seconds=100)
            with patch.object(paper_runs.cloud, "run_benchmark") as run:
                with self.assertRaises(RuntimeError):
                    paper_runs.run_all(args)
            run.assert_not_called()

    def test_summarize_writes_tables(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            for name, saved in (
                ("capacity-64", result(10_000, 64, (64,), prove_s=19.2)),
                ("dropout-256", result(10_000, 256, (10, 50, 100, 200, 256), prove_s=76.8)),
                ("setup-1000", result(1_000, 1, (), setup_only=True)),
            ):
                (output / name).mkdir()
                (output / name / "result.json").write_text(json.dumps(saved))
            paper_runs.summarize(argparse.Namespace(output=output, plots=False))
            names = sorted(path.name for path in (output / "summary").iterdir())
            self.assertEqual(names, ["break_even.csv", "capacity.csv", "cases.csv", "setup.csv"])


if __name__ == "__main__":
    unittest.main()
