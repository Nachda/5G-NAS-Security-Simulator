"""Vecteurs officiels (FIPS 197, SP 800-38A, RFC 4493) et propriétés de RSA/NIA2/NEA2."""
import unittest

from crypto import aes, cmac, rsa
from crypto.eia2 import entete64, nia2_mac, nea2
from crypto.kdf import kdf_simple as kdf

H = bytes.fromhex


class TestAES(unittest.TestCase):
    PT = H("00112233445566778899aabbccddeeff")

    def _bloc(self, cle, attendu):
        Nk, Nr = aes.aes_params(cle)
        rk = aes.key_expansion(cle, Nk, Nr)
        c = bytes(aes.encrypt_block(list(self.PT), rk, Nr))
        self.assertEqual(c, H(attendu))
        self.assertEqual(bytes(aes.decrypt_block(list(c), rk, Nr)), self.PT)

    def test_fips197_128(self):
        self._bloc(H("000102030405060708090a0b0c0d0e0f"), "69c4e0d86a7b0430d8cdb78070b4c55a")

    def test_fips197_192(self):
        self._bloc(H("000102030405060708090a0b0c0d0e0f1011121314151617"), "dda97ca4864cdfe06eaf70a0ec0d7191")

    def test_fips197_256(self):
        self._bloc(H("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
                   "8ea2b7ca516745bfeafc49904b496089")

    def test_cbc_aller_retour(self):
        for taille in (0, 1, 15, 16, 17, 100):
            for lc in (16, 24, 32):
                cle, data = bytes(range(lc)), bytes(range(taille))
                self.assertEqual(aes.decrypt_data(aes.encrypt_data(data, cle), cle), data)

    def test_ctr_sp800_38a(self):
        cle = H("2b7e151628aed2a6abf7158809cf4f3c")
        ctr = H("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
        pt = H("6bc1bee22e409f96e93d7e117393172a")
        self.assertEqual(aes.ctr_xcrypt(pt, cle, ctr), H("874d6191b620e3261bef6864990db6ce"))


class TestCMAC(unittest.TestCase):
    CLE = H("2b7e151628aed2a6abf7158809cf4f3c")
    M = H("6bc1bee22e409f96e93d7e117393172a" "ae2d8a571e03ac9c9eb76fac45af8e51"
          "30c81c46a35ce411e5fbc1191a0a52ef" "f69f2445df4f9b17ad2b417be66c3710")

    def test_rfc4493(self):
        for n, att in ((0, "bb1d6929e95937287fa37d129b756746"), (16, "070a16b46b4d4144f79bdd9dd04a287c"),
                       (40, "dfa66747de9ae63030ca32611497c827"), (64, "51f0bebf7e3b9d92fc49741779363cfe")):
            self.assertEqual(cmac.aes_cmac(self.M[:n], self.CLE), H(att), n)

    def test_verifier(self):
        t = cmac.aes_cmac(b"abc", self.CLE)
        self.assertTrue(cmac.verifier_cmac(b"abc", self.CLE, t))
        self.assertFalse(cmac.verifier_cmac(b"abd", self.CLE, t))


class TestRSA(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pub, cls.pri = rsa.generer_cles_rsa(512)

    def test_aller_retour(self):
        for m in (b"001010000000001", b"a", b"x" * 40):
            self.assertEqual(rsa.rsa_dechiffrer(rsa.rsa_chiffrer(m, self.pub), self.pri), m)

    def test_bourrage_aleatoire(self):
        a, b = rsa.rsa_chiffrer(b"meme", self.pub), rsa.rsa_chiffrer(b"meme", self.pub)
        self.assertNotEqual(a, b)

    def test_miller_rabin(self):
        for p in (2, 3, 97, 7919, 2**61 - 1):
            self.assertTrue(rsa.miller_rabin(p), p)
        for c in (1, 4, 561, 1105, 1729, 2465, 6601, 2**61 + 1):   # Carmichael inclus
            self.assertFalse(rsa.miller_rabin(c), c)

    def test_euclide(self):
        for a, b in ((240, 46), (65537, 3120), (17, 3120)):
            g, x, y = rsa.euclide_etendu(a, b)
            self.assertEqual(a * x + b * y, g)
        self.assertEqual((rsa.inverse_mod(17, 3120) * 17) % 3120, 1)


class TestNIA2NEA2(unittest.TestCase):
    K = bytes(range(16))

    def test_entete(self):
        e = entete64(0x01020304, 5, 1)
        self.assertEqual(len(e), 8)
        self.assertEqual(e[:4], H("01020304"))
        self.assertEqual(e[4], (5 << 3) | (1 << 2))
        self.assertEqual(e[5:], bytes(3))

    def test_nea2_symetrique(self):
        d = b"message radio" * 5
        c = nea2(self.K, 7, 1, 0, d)
        self.assertNotEqual(c, d)
        self.assertEqual(nea2(self.K, 7, 1, 0, c), d)
        self.assertNotEqual(c, nea2(self.K, 8, 1, 0, d))     # COUNT différent -> flux différent
        self.assertNotEqual(c, nea2(self.K, 7, 1, 1, d))     # sens différent

    def test_nia2_sensibilite(self):
        m = b"RRC Measurement Report"
        t = nia2_mac(self.K, 3, 0, 0, m)
        self.assertEqual(len(t), 4)
        self.assertNotEqual(t, nia2_mac(self.K, 4, 0, 0, m))
        self.assertNotEqual(t, nia2_mac(self.K, 3, 0, 1, m))
        self.assertNotEqual(t, nia2_mac(self.K, 3, 0, 0, m[:-1] + b"?"))

    def test_croise_bibliotheque(self):
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            from cryptography.hazmat.primitives import cmac as c2
        except ImportError:
            self.skipTest("bibliothèque 'cryptography' absente (facultatif)")
        d = bytes(range(77))
        ctr = entete64(9, 1, 1) + bytes(8)
        ref = Cipher(algorithms.AES(self.K), modes.CTR(ctr)).encryptor()
        self.assertEqual(nea2(self.K, 9, 1, 1, d), ref.update(d) + ref.finalize())
        m = c2.CMAC(algorithms.AES(self.K)); m.update(entete64(9, 1, 1) + d)
        self.assertEqual(nia2_mac(self.K, 9, 1, 1, d), m.finalize()[:4])

    def test_kdf(self):
        self.assertEqual(len(kdf(self.K, "x", b"y")), 16)
        self.assertNotEqual(kdf(self.K, "x"), kdf(self.K, "z"))


if __name__ == "__main__":
    unittest.main()
