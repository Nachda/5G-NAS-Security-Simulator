"""Vecteurs officiels : MILENAGE (TS 35.208), X25519 (RFC 7748), KDF 3GPP, croisement avec `cryptography`."""
import hashlib
import hmac
import unittest

from crypto import ecies, kdf, milenage, p256, x25519
from crypto.eia2 import nea2, nia2_mac

H = bytes.fromhex


class TestMilenage(unittest.TestCase):
    """TS 35.208, jeu de test 1."""
    K, RAND = H("465b5ce8b199b49faa5f0a2ee238a6bc"), H("23553cbe9637a89d218ae64dae47bf35")
    SQN, AMF = H("ff9bb4d0b607"), H("b9b9")
    OP = H("cdc202d5123e20f62b6d676ac72cb318")

    def test_vecteurs(self):
        opc = milenage.calculer_opc(self.K, self.OP)
        self.assertEqual(opc, H("cd63cb71954a9f4e48a5994e37a02baf"))
        m = milenage.Milenage(self.K, opc)
        self.assertEqual(m.f1(self.RAND, self.SQN, self.AMF), H("4a9ffac354dfafb3"))
        self.assertEqual(m.f1star(self.RAND, self.SQN, self.AMF), H("01cfaf9ec4e871e9"))
        res, ck, ik, ak = m.f2345(self.RAND)
        self.assertEqual(res, H("a54211d5e3ba50bf"))
        self.assertEqual(ck, H("b40ba9a3c58b2a05bbf0d987b21bf8cb"))
        self.assertEqual(ik, H("f769bcd751044604127672711c6d3441"))
        self.assertEqual(ak, H("aa689c648370"))
        self.assertEqual(m.f5star(self.RAND), H("451e8beca43b"))


class TestCourbes(unittest.TestCase):
    def test_x25519_rfc7748(self):
        k = H("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        # vecteur exact de la RFC 7748 section 5.2
        u = H("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        self.assertEqual(x25519.x25519(k, u), H("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"))

    def test_ecdh_p256_commutatif(self):
        a, A = p256.generer_paire()
        b, B = p256.generer_paire()
        self.assertEqual(p256.ecdh(a, B), p256.ecdh(b, A))

    def test_ecies_aller_retour_et_alteration(self):
        for profil in ("A", "B"):
            priv, pub = ecies.generer_paire_reseau(profil)
            sortie = ecies.chiffrer(profil, pub, b"\x00\x00\x00\x00\x10")
            self.assertEqual(ecies.dechiffrer(profil, priv, sortie), b"\x00\x00\x00\x00\x10")
            mauvais = bytearray(sortie)
            mauvais[-1] ^= 1
            with self.assertRaises(ValueError):
                ecies.dechiffrer(profil, priv, bytes(mauvais))


class TestKDF(unittest.TestCase):
    def test_forme_ts33220(self):
        """KDF = HMAC-SHA-256(clé, FC || P0 || L0 || ...) calculée indépendamment."""
        cle, p0 = bytes(range(32)), b"5G:mnc001.mcc001.3gppnetwork.org"
        attendu = hmac.new(cle, bytes([0x6C]) + p0 + len(p0).to_bytes(2, "big"), hashlib.sha256).digest()
        self.assertEqual(kdf.derive_kseaf(cle, p0.decode()), attendu)

    def test_cle_algo_128_bits_de_poids_faible(self):
        k = bytes(range(32))
        full = kdf.kdf_3gpp(k, 0x69, bytes([2]), bytes([2]))
        self.assertEqual(kdf.derive_cle_algo(k, 2, 2), full[16:])

    def test_hres_star(self):
        r, res = bytes(16), bytes(range(16))
        self.assertEqual(kdf.hres_star(r, res), hashlib.sha256(r + res).digest()[16:])


class TestCroisement(unittest.TestCase):
    """NIA2 = AES-CMAC et NEA2 = AES-CTR : on compare à la bibliothèque `cryptography` (si installée)."""
    def test_nia2_nea2(self):
        try:
            from cryptography.hazmat.primitives import cmac
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        except ImportError:
            self.skipTest("bibliothèque `cryptography` absente")
        import os
        k = os.urandom(16)
        msg = os.urandom(77)
        ent = (5).to_bytes(4, "big") + bytes([(3 << 3) | (1 << 2)]) + bytes(3)
        c = cmac.CMAC(algorithms.AES(k))
        c.update(ent + msg)
        self.assertEqual(nia2_mac(k, 5, 3, 1, msg), c.finalize()[:4])
        enc = Cipher(algorithms.AES(k), modes.CTR(ent + bytes(8))).encryptor()
        self.assertEqual(nea2(k, 5, 3, 1, msg), enc.update(msg) + enc.finalize())


if __name__ == "__main__":
    unittest.main()
