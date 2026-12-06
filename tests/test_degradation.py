"""Régressions : HRR != ServerHello, Finished != second ClientHello."""
import sys
import unittest
import socket
import threading
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from degradation_measure import FIELDS, HRR_RANDOM, analyse
from degradation_middlebox import first_record


def frame(n, t, client=True, types="", group="", random="", syn="False", ack="True"):
    row = dict.fromkeys(FIELDS, "")
    row.update({"frame.number": str(n), "frame.time_epoch": str(t),
                "tcp.srcport": "50000" if client else "4443", "tcp.len": "100",
                "tcp.flags.syn": syn, "tcp.flags.ack": ack, "tls.handshake.type": types,
                "tls.handshake.random": random, "tls.handshake.extensions_key_share_group": group,
                "tls.handshake.length": "100" if types else ""})
    return row


class HandshakeTests(unittest.TestCase):
    def test_hrr_latency_ends_at_finished(self):
        rows = [frame(1, 0, syn="True", ack="False"), frame(2, .025, types="1", group="23"),
                frame(3, .05, False, "2", "4588", HRR_RANDOM),
                frame(4, .075, types="1", group="4588"),
                frame(5, .1, False, "2", "4588", "aa"*32), frame(6, .15, types="20")]
        result = analyse(rows, 4443)
        self.assertEqual(result["hrr_count"], 1)
        self.assertEqual(result["server_hellos"], 1)
        self.assertEqual(result["t_total_ms"], 150)
        self.assertEqual(result["negotiated_group"], "X25519MLKEM768")

    def test_hrr_without_final_handshake_is_not_success(self):
        result = analyse([frame(1, 0, syn="1", ack="0"), frame(2, .025, types="1", group="23"),
                          frame(3, .05, False, "2", "4588", HRR_RANDOM)], 4443)
        self.assertIsNone(result["negotiated_group"])
        self.assertIsNone(result["t_total_ms"])
        self.assertFalse(result["client_finished"])

    def test_numeric_flags_and_rst(self):
        rows = [frame(1, 0, syn="1", ack="0"), frame(2, .01, types="1", group="29")]
        reset = frame(3, .02, False)
        reset["tcp.flags.reset"] = "True"
        result = analyse(rows + [reset], 4443)
        self.assertTrue(result["server_reset"])
        self.assertIsNone(result["t_total_ms"])


class RecordTests(unittest.TestCase):
    def test_record_reassembled_across_partial_reads(self):
        record = bytes.fromhex("1603010008") + bytes.fromhex("01000004") + b"test"
        reader, writer = socket.socketpair()
        reader.settimeout(2)
        writer.settimeout(2)
        def send():
            for byte in record:
                writer.sendall(bytes([byte]))
            writer.close()
        thread = threading.Thread(target=send)
        thread.start()
        try:
            self.assertEqual(first_record(reader), record)
        finally:
            reader.close()
            thread.join()

    def test_truncated_record_rejected(self):
        reader, writer = socket.socketpair()
        reader.settimeout(2)
        writer.settimeout(2)
        writer.sendall(bytes.fromhex("1603010008") + b"\x01")
        writer.close()
        try:
            with self.assertRaises(EOFError):
                first_record(reader)
        finally:
            reader.close()


if __name__ == "__main__":
    unittest.main()
