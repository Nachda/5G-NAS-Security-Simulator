# ============================================================================
# crypto/milenage.py - MILENAGE (3GPP TS 35.206), fonctions f1, f1*, f2, f3, f4, f5, f5*
# Construit sur le bloc AES-128 ecrit a la main (crypto/aes.py).
#
#   OPc  = OP XOR E_K(OP)
#   TEMP = E_K(RAND XOR OPc)
#   OUTi = E_K( rot(TEMP XOR OPc, ri) XOR ci ) XOR OPc            (i = 2..5)
#   OUT1 = E_K( TEMP XOR rot(IN1 XOR OPc, r1) XOR c1 ) XOR OPc    IN1 = SQN||AMF||SQN||AMF
#   r1..r5 = 64, 0, 32, 64, 96 bits ; c1..c5 = 0, 1, 2, 4, 8
#   f1 = OUT1[0:8] (MAC-A)   f1* = OUT1[8:16] (MAC-S)   f2 = OUT2[8:16] (RES)
#   f5 = OUT2[0:6] (AK)      f3 = OUT3 (CK)   f4 = OUT4 (IK)   f5* = OUT5[0:6] (AK*)
# Valide sur le jeu de test 1 de TS 35.208 (voir tests/test_milenage.py).
# ============================================================================
from .aes import aes_params, key_expansion, encrypt_block

R = (64, 0, 32, 64, 96)
C = tuple(bytes(15) + bytes([v]) for v in (0, 1, 2, 4, 8))


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _rot(x, bits):
    """Rotation cyclique a gauche d'un bloc de 16 octets."""
    n = int.from_bytes(x, "big")
    bits %= 128
    n = ((n << bits) | (n >> (128 - bits))) & ((1 << 128) - 1)
    return n.to_bytes(16, "big")


class Milenage:
    def __init__(self, k, opc):
        if len(k) != 16 or len(opc) != 16:
            raise ValueError("K et OPc : 16 octets")
        Nk, Nr = aes_params(k)
        self._rk, self._Nr = key_expansion(list(k), Nk, Nr), Nr
        self.opc = bytes(opc)

    def _e(self, bloc):
        return bytes(encrypt_block(list(bloc), self._rk, self._Nr))

    def _temp(self, rand):
        return self._e(_xor(rand, self.opc))

    def _out(self, temp, i):
        """OUT2..OUT5 (i = 2..5)."""
        x = _xor(_rot(_xor(temp, self.opc), R[i - 1]), C[i - 1])
        return _xor(self._e(x), self.opc)

    def _out1(self, rand, sqn, amf):
        temp = self._temp(rand)
        in1 = sqn + amf + sqn + amf
        x = _xor(temp, _rot(_xor(in1, self.opc), R[0]))
        return _xor(self._e(_xor(x, C[0])), self.opc)

    def f1(self, rand, sqn, amf):
        return self._out1(rand, sqn, amf)[:8]

    def f1star(self, rand, sqn, amf):
        return self._out1(rand, sqn, amf)[8:]

    def f2345(self, rand):
        """Retourne (RES, CK, IK, AK)."""
        t = self._temp(rand)
        o2 = self._out(t, 2)
        return o2[8:], self._out(t, 3), self._out(t, 4), o2[:6]

    def f5star(self, rand):
        return self._out(self._temp(rand), 5)[:6]


def calculer_opc(k, op):
    """OPc = OP XOR E_K(OP)."""
    Nk, Nr = aes_params(k)
    rk = key_expansion(list(k), Nk, Nr)
    return _xor(op, bytes(encrypt_block(list(op), rk, Nr)))
