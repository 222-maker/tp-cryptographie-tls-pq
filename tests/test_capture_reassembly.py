"""Régression observée pendant la validation du 2 décembre 2026."""
import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from tls_measure import analyse_pcap


class ReassemblyTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("tshark"), "tshark requis (exécuter aussi dans l'image Docker)")
    def test_serverhello_recovered_after_missing_first_segment(self):
        capture = Path(__file__).parent / "fixtures/serverhello_out_of_order.pcap"
        results = analyse_pcap(capture)
        self.assertEqual(len(results), 3)
        self.assertEqual([r["tcp_stream"] for r in results], [0, 1, 2])
        self.assertTrue(all(r["negotiated_group"] == "SecP256r1MLKEM768" for r in results))
        self.assertTrue(all(r["t_total_ms"] > 0 for r in results))


if __name__ == "__main__":
    unittest.main()
