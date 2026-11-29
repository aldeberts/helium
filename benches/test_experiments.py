"""Offline checks for the experiment schedule and its resource gates."""

import argparse
import csv
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import experiments


class ExperimentPlans(unittest.TestCase):
    def test_target_points(self):
        targets = lambda name: [c for c in experiments.experiment(name) if c.phase == "target"]
        self.assertEqual([c.dropouts for c in targets("dropout")],
                         [0, 10, 50, 100, 200, 500, 1000])
        self.assertEqual({c.capacity for c in targets("dropout")}, {1000})
        self.assertEqual([c.clients for c in targets("clients")],
                         [100, 1000, 10000, 100000, 1000000])
        self.assertTrue(all(c.dropouts == c.capacity == c.clients // 10
                            for c in targets("clients")))
        self.assertEqual([c.measurements for c in targets("measurements")],
                         [1, 8, 32, 128, 512])
        self.assertEqual([c.bitwidth for c in targets("bitwidth")], [1, 2, 4, 8, 16])
        self.assertEqual([c.capacity for c in targets("snark")], [1, 4, 16, 64, 256, 1024])
        self.assertTrue(all(c.dropouts == c.capacity for c in targets("snark")))
        self.assertEqual([c.clients for c in targets("setup")],
                         [100, 1000, 10000, 100000, 1000000])
        self.assertTrue(all(c.setup_only for c in targets("setup")))
        self.assertEqual([c.dropouts for c in targets("breakdown")], [0, 1, 10, 100, 1000])
        self.assertEqual([c.clients for c in targets("end-to-end")], [1000, 10000, 100000])
        self.assertTrue(all(c.measurements == 32 and c.bitwidth == 1 and c.server_work
                            for c in targets("end-to-end")))

    def test_default_gate_blocks_large_target_before_cloud(self):
        with tempfile.TemporaryDirectory() as temp:
            args = argparse.Namespace(
                output=Path(temp), through_step=1,
                max_clients=10, max_capacity=4, max_dropouts=4,
                max_measurements=32, max_work_units=100000,
                max_dlog_bound=100000, max_vm_seconds=1800,
            )
            with patch.object(experiments.cloud, "run_benchmark") as run:
                with self.assertRaisesRegex(RuntimeError, "blocked: clients"):
                    experiments.sweep_one("dropout", args)
                run.assert_not_called()

    def test_setup_only_index_has_setup_metrics(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp) / "setup"
            step = folder / "step-01"
            step.mkdir(parents=True)
            (step / "step.json").write_text(json.dumps({"case": {
                "phase": "target", "label": "100 clients"}}))
            (step / "result.json").write_text(json.dumps({
                "setup_only": True, "clients": 100, "capacity": 1,
                "paillier_keygen_nanos": 1_000_000_000,
                "snark_setup_nanos": 2_000_000_000,
                "encryption_nanos": 3_000_000_000,
                "merkle_nanos": 4_000_000_000,
                "light_additional_storage_mb": 1.5,
                "heavy_additional_storage_mb": 2.5,
                "heavy_peak_prover_memory_mb": 3.5,
            }))
            experiments.rebuild_index(folder)
            with (folder / "index.csv").open(newline="") as source:
                row = next(csv.DictReader(source))
            self.assertEqual(row["snark_setup_s"], "2.0")
            self.assertEqual(row["encryption_s"], "3.0")


if __name__ == "__main__":
    unittest.main()
