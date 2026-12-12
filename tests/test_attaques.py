"""Les 14 scenarios de bout en bout (processus separes) : avec protection puis sans."""
import os
import shutil
import tempfile
import unittest

import config
from reseau import provisioning, scenarios

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestScenarios(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.chdir(RACINE)
        cls.cfg = config.charger()
        provisioning.preparer(cls.cfg, afficher=lambda *_: None)
        cls.tmp = tempfile.mkdtemp()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_sc(self, sid, protections=None):
        return scenarios.executer(sid, self.cfg, os.path.join(self.tmp, sid + str(protections)), {"protections": protections or {}})

    def test_avec_protection(self):
        for sid in ("S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S9", "S10", "S11", "S12"):
            with self.subTest(sid):
                b = self.run_sc(sid)
                self.assertTrue(b["conforme"], b["observe"])
                self.assertFalse(b["sans_protection"])

    def test_sans_protection_l_attaque_reussit(self):
        cas = {"S3": "mac_check", "S4": "mac_check", "S5": "count_check", "S6": "sqn_check", "S7": "caps_check",
               "S8": "aka_check", "S10": "mac_check", "S11": "n2_tls"}
        for sid, flag in cas.items():
            with self.subTest(sid):
                b = self.run_sc(sid, {flag: False})
                self.assertFalse(b["conforme"], b["observe"])
                self.assertTrue(b["sans_protection"])

    def test_s13_malleabilite(self):
        b = self.run_sc("S13")
        self.assertTrue(b["sans_protection"] and "modifié" in b["observe"], b["observe"])
        b = self.run_sc("S13", {"up_integrite": True})
        self.assertTrue(b["conforme"], b["observe"])

    def test_resynchronisation_sqn(self):
        """UE en avance sur le reseau : cause 21 + AUTS, l'UDM se resynchronise, l'attachement reussit."""
        from reseau import lancement, provisioning
        provisioning.reinitialiser_sqn(self.cfg)
        r = lancement.attacher(self.cfg, os.path.join(self.tmp, "resync"), "resync", ue={"sqn_force": 10 ** 6, "persister": False})
        self.assertTrue(r.ue["attache"], r.ue)
        self.assertTrue(any("Resynchronisation" in e.get("texte", "") for e in r.ev if e["kind"] == "info"))

    def test_n2_tls13_et_version_affichee(self):
        from reseau import lancement
        r = lancement.attacher(self.cfg, os.path.join(self.tmp, "tls"), "tls")
        v = [e for e in r.ev if e["kind"] == "tls" and e["ent"] == "gnb" and e["ok"]]
        self.assertEqual({e["version"] for e in v}, {"TLSv1.3"})


if __name__ == "__main__":
    unittest.main()
