"""NAS, PDCP, RRC, NGAP, GTP-U, TLS 1.3 mutuel et PKI."""
import os
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest

from protocole import gtpu, nas, ngap, rrc
from protocole.pdcp import PDCP
from protocole.verif import Protections
from reseau import tlsutil

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestNAS(unittest.TestCase):
    def setUp(self):
        self.k = secrets.token_bytes(32)
        self.ue, self.amf = nas.ContexteNAS("ue", self.k, 2, 2), nas.ContexteNAS("amf", self.k, 2, 2)

    def test_aller_retour_chiffre(self):
        m = nas.construire(nas.AUTH_FAILURE, cause=21, auts=bytes(14))
        pdu, _ = nas.proteger(m, nas.SHT_IC, self.ue)
        self.assertNotIn(bytes(14), pdu[7:])           # chiffre : le contenu change
        ok, _, clair, _ = nas.verifier(pdu, self.amf)
        self.assertTrue(ok)
        self.assertEqual(nas.analyser(clair)[0], nas.AUTH_FAILURE)

    def test_modification_et_rejeu(self):
        pdu, _ = nas.proteger(nas.construire(nas.REG_COMPLETE), nas.SHT_IC, self.ue)
        mauvais = bytearray(pdu)
        mauvais[8] ^= 1
        self.assertFalse(nas.verifier(bytes(mauvais), self.amf)[0])
        self.assertTrue(nas.verifier(pdu, self.amf)[0])
        ok, raison, _, _ = nas.verifier(pdu, self.amf)
        self.assertFalse(ok)
        self.assertIn("rejeu", raison)

    def test_rejeu_accepte_sans_controle_count(self):
        amf = nas.ContexteNAS("amf", self.k, 2, 2, Protections(count_check=False))
        pdu, _ = nas.proteger(nas.construire(nas.REG_COMPLETE), nas.SHT_IC, self.ue)
        self.assertTrue(nas.verifier(pdu, amf)[0])
        self.assertTrue(nas.verifier(pdu, amf)[0])

    def test_depassement_du_sqn(self):
        for _ in range(700):                    # SQN sur 8 bits : le HFN doit etre estime
            pdu, _ = nas.proteger(nas.construire(nas.REG_COMPLETE), nas.SHT_IC, self.ue)
            self.assertTrue(nas.verifier(pdu, self.amf)[0])

    def test_sens_inverse_refuse(self):
        pdu, _ = nas.proteger(nas.construire(nas.REG_COMPLETE), nas.SHT_IC, self.amf)   # DL relu comme UL
        self.assertFalse(nas.verifier(pdu, self.amf)[0])

    def test_smc_non_chiffre(self):
        m = nas.construire(nas.SMC, nea=2, nia=2, ea=0xA0, ia=0x20)
        pdu, _ = nas.proteger(m, nas.SHT_I_NEUF, self.amf)
        self.assertEqual(nas.lire_algos_smc(pdu), (2, 2))
        self.assertEqual(nas.analyser(pdu[7:])[1]["ea"], 0xA0)

    def test_messages_mal_formes(self):
        for pdu in (b"", b"\x7e", b"\x7e\x00\x56\x00", b"\x00\x00\x41"):
            with self.assertRaises(ValueError):
                nas.analyser(pdu)


class TestPDCP(unittest.TestCase):
    def paire(self, drb=False, **kw):
        k1, k2 = secrets.token_bytes(16), secrets.token_bytes(16)
        a, b = PDCP("x", 0, "ue", drb, mac_len=4), PDCP("x", 0, "gnb", drb, Protections(**kw), 4)
        for p in (a, b):
            p.configurer(k1, k2, 2, 2)
            p.activer(True, True, True, True)
        return a, b

    def test_aller_retour_5000_messages(self):
        a, b = self.paire()
        for i in range(5000):                  # SN sur 12 bits : plus d'un tour de compteur
            pdu, _ = a.emettre(b"m%d" % i)
            ok, raison, d, _ = b.recevoir(pdu)
            self.assertTrue(ok, (i, raison))
            self.assertEqual(d, b"m%d" % i)

    def test_rejet_modification_et_rejeu(self):
        a, b = self.paire()
        pdu, _ = a.emettre(b"abcdef")
        mauvais = bytearray(pdu)
        mauvais[3] ^= 1
        self.assertIn("MAC-I", b.recevoir(bytes(mauvais))[1])
        self.assertTrue(b.recevoir(pdu)[0])
        self.assertIn("rejeu", b.recevoir(pdu)[1])

    def test_chiffre(self):
        a, _ = self.paire()
        pdu, info = a.emettre(b"texte secret")
        self.assertNotIn(b"secret", pdu)
        self.assertTrue(info["chiffrement"] and info["integrite"])

    def test_drb_sans_integrite_est_malleable(self):
        a, b = PDCP("d", 0, "ue", True), PDCP("d", 0, "gnb", True)
        k = secrets.token_bytes(16)
        for p in (a, b):
            p.configurer(k, k, 2, 2)
            p.activer(False, False, True, True)
        pdu, _ = a.emettre(b"AAAA")
        mod = bytearray(pdu)
        mod[2] ^= 0x01
        ok, _, d, _ = b.recevoir(bytes(mod))
        self.assertTrue(ok)
        self.assertEqual(d, b"@AAA")           # le clair change de facon previsible (CTR)

    def test_avant_securite_mac_nul(self):
        a, b = PDCP("s", 0, "ue"), PDCP("s", 0, "gnb")
        pdu, _ = a.emettre(b"clair")
        self.assertEqual(pdu[2:], b"clair" + bytes(4))
        self.assertTrue(b.recevoir(pdu)[0])


class TestFormats(unittest.TestCase):
    def test_rrc_ngap_gtpu(self):
        t, ch = rrc.analyser(rrc.construire(rrc.SETUP_COMPLETE, plmn=1, nas=b"abc"))
        self.assertEqual((t, ch[rrc.NAS]), (rrc.SETUP_COMPLETE, b"abc"))
        pdu_type, ies = ngap.decoder(ngap.encoder(0, {ngap.IE_NAS_PDU: b"xx"}))
        self.assertEqual(ies[ngap.IE_NAS_PDU], b"xx")
        self.assertEqual(gtpu.decapsuler(gtpu.encapsuler(0x101, b"hi")), (0x101, b"hi"))
        for mauvais in (b"", b"\xff", b"\x01\x00\x09\x00"):
            with self.assertRaises(ValueError):
                rrc.analyser(mauvais)


@unittest.skipUnless(os.path.exists(os.path.join(RACINE, "certs", "gnb.pem")), "lancer `python lancer.py setup`")
class TestTLS(unittest.TestCase):
    """TLS 1.3 mutuel avec la PKI du projet (certificats signes par notre RSA ecrit a la main)."""
    certs = os.path.join(RACINE, "certs")

    def serveur(self, ctx):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        res = {}

        def boucle():
            try:
                c, _ = s.accept()
                c = ctx.wrap_socket(c, server_side=True)
                res["pair"], res["version"] = tlsutil.cn_pair(c), c.version()
                c.sendall(b"ok")
                c.close()
            except (ssl.SSLError, OSError) as e:
                res["erreur"] = str(e)
        threading.Thread(target=boucle, daemon=True).start()
        return s.getsockname()[1], res

    def test_mutuel_tls13(self):
        port, res = self.serveur(tlsutil.ctx_serveur(self.certs, "amf"))
        c, info = tlsutil.connecter_tls(("127.0.0.1", port), tlsutil.ctx_client(self.certs, "gnb"))
        self.assertEqual(c.recv(2), b"ok")
        self.assertEqual(info["version"], "TLSv1.3")
        self.assertEqual(info["pair"], "amf")
        self.assertEqual(res["pair"], "gnb")

    def test_serveur_tls12_refuse(self):
        port, _ = self.serveur(tlsutil.ctx_serveur(self.certs, "amf", tls12_seulement=True))
        with self.assertRaises(ssl.SSLError):
            tlsutil.connecter_tls(("127.0.0.1", port), tlsutil.ctx_client(self.certs, "gnb"))

    def test_client_sans_certificat_refuse(self):
        port, res = self.serveur(tlsutil.ctx_serveur(self.certs, "amf"))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(os.path.join(self.certs, "ca.pem"))
        ctx.check_hostname = False
        try:
            c = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port)))
            c.recv(2)                    # en TLS 1.3 l'alerte arrive a la premiere lecture
            self.fail("client sans certificat accepté")
        except (ssl.SSLError, OSError):
            pass

    def test_autre_autorite_refusee(self):
        from crypto import x509
        with tempfile.TemporaryDirectory() as d:
            x509.creer_pki(d, ["faux"], 2048)
            port, _ = self.serveur(tlsutil.ctx_serveur(self.certs, "amf"))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_cert_chain(f"{d}/faux.pem", f"{d}/faux.key")
            ctx.load_verify_locations(os.path.join(self.certs, "ca.pem"))
            ctx.check_hostname = False
            with self.assertRaises((ssl.SSLError, OSError)):
                c = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port)))
                c.recv(2)

    @unittest.skipUnless(subprocess.run(["which", "openssl"], capture_output=True).returncode == 0, "openssl absent")
    def test_openssl_valide_nos_certificats(self):
        r = subprocess.run(["openssl", "verify", "-CAfile", os.path.join(self.certs, "ca.pem"),
                            os.path.join(self.certs, "gnb.pem")], capture_output=True, text=True)
        self.assertIn("OK", r.stdout, r.stderr)


if __name__ == "__main__":
    unittest.main()
