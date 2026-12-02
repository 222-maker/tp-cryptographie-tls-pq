"""Calculs pédagogiques 7.4, pas une bibliothèque cryptographique de production.

Vecteurs publics : RFC 5869 A.1 et RFC 8448 section 3.
Ordre des secrets hybrides : RFC 10024 section 4.3.
"""
import hashlib
import hmac
import unittest


def extract(salt, ikm, digest="sha256"):
    return hmac.new(salt, ikm, digest).digest()


def expand(prk, info, length, digest="sha256"):
    size = hashlib.new(digest).digest_size
    if not 0 <= length <= 255 * size:
        raise ValueError("longueur HKDF hors limites")
    result, block = b"", b""
    for i in range(1, (length + size - 1) // size + 1):
        block = hmac.new(prk, block + info + bytes([i]), digest).digest()
        result += block
    return result[:length]


def expand_label(secret, label, context, length, digest="sha256"):
    full = b"tls13 " + label.encode("ascii")
    if not 7 <= len(full) <= 255 or len(context) > 255 or not 0 <= length <= 65535:
        raise ValueError("encodage HkdfLabel hors limites")
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(context)]) + context
    return expand(secret, info, length, digest)


def hybrid_ikm(group, classic, pq):
    if len(classic) != 32 or len(pq) != 32:
        raise ValueError("deux secrets de 32 octets attendus")
    if group == "X25519MLKEM768":
        return pq + classic
    if group == "SecP256r1MLKEM768":
        return classic + pq
    raise ValueError("groupe non traité par cet exemple")


class KeyScheduleTests(unittest.TestCase):
    def test_rfc5869_case1(self):
        prk = extract(bytes.fromhex("000102030405060708090a0b0c"), b"\x0b" * 22)
        self.assertEqual(prk.hex(), "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        self.assertEqual(expand(prk, bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42).hex(),
                         "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")

    def test_rfc8448_secret_chain(self):
        early = extract(bytes(32), bytes(32))
        self.assertEqual(early.hex(), "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
        derived = expand_label(early, "derived", hashlib.sha256(b"").digest(), 32)
        self.assertEqual(derived.hex(), "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
        shared = bytes.fromhex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d")
        handshake = extract(derived, shared)
        self.assertEqual(handshake.hex(), "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac")
        transcript_hash = bytes.fromhex("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8")
        self.assertEqual(expand_label(handshake, "c hs traffic", transcript_hash, 32).hex(),
                         "b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")
        self.assertEqual(expand_label(handshake, "s hs traffic", transcript_hash, 32).hex(),
                         "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")

    def test_group_order_is_not_universal(self):
        classic, pq = bytes(range(32)), bytes(range(32, 64))
        self.assertEqual(hybrid_ikm("X25519MLKEM768", classic, pq), pq + classic)
        self.assertEqual(hybrid_ikm("SecP256r1MLKEM768", classic, pq), classic + pq)
        self.assertNotEqual(extract(bytes(48), pq + classic, "sha384"),
                            extract(bytes(48), classic + pq, "sha384"))

    def test_invalid_component_lengths(self):
        with self.assertRaises(ValueError):
            hybrid_ikm("X25519MLKEM768", bytes(31), bytes(32))
        with self.assertRaises(ValueError):
            hybrid_ikm("unknown", bytes(32), bytes(32))

    def test_label_encoding_limits(self):
        for label, context, length in [("", b"", 32), ("a"*250, b"", 32),
                                       ("key", bytes(256), 32), ("key", b"", 65536)]:
            with self.subTest(label=label[:10], length=length):
                with self.assertRaises(ValueError):
                    expand_label(bytes(32), label, context, length)

    def test_expand_length_limits(self):
        self.assertEqual(expand(bytes(32), b"", 0), b"")
        self.assertEqual(len(expand(bytes(32), b"", 255*32)), 255*32)
        for size in (-1, 255*32+1):
            with self.assertRaises(ValueError):
                expand(bytes(32), b"", size)


if __name__ == "__main__":
    unittest.main()
