import math
import sys
sys.path.append('../') # to import common.*
from common.ECC import EC
from common.hash import HF, get_hash
from Crypto.Random.random import randrange
from Crypto.Util.number import bytes_to_long, long_to_bytes
from fastecdsa.curve import Curve
from fastecdsa.point import Point
from collections import namedtuple

class ECDSA_Error(Exception):
    def __init__(self, msg):
        self.msg = msg

##
## EC-DSA Key Generation
##   - The signing key is d in [1..q-1]
##   - The verification key P = d * G
##
def ECDSA_Keygen(curve):
    d = randrange(1, curve.q)
    P = d * curve.G
    return d, P

##
## EC-DSA Signature algorithm
##
def ECDSA_Sign(msg, d, curve, H, k = 0):

    # Get curve parameters
    G = curve.G
    p = curve.p
    q = curve.q
    alpha = p.bit_length()
    beta = q.bit_length()
    beta_ = 8 * math.ceil(q.bit_length() / 8)

    # Get hash parameters
    gamma = 8 * H(b"").digest_size

    z = H(msg).digest()
    if gamma > beta_:
        z = z[:beta_ // 8]
    z = bytes_to_long(z)

    while True:
        if k == 0:
            k = randrange(1, q)

        Pi = k * G
        r = Pi.x % q
        if r == 0:
            continue

        s = pow(k, -1, q) * (z + d * r) % q
        if s == 0:
            continue
        return (r, s), k

##
## EC-DSA Verification Algorithm
##
def ECDSA_Verify(sig, msg, Q, curve, H):

    # Unpack signature
    r, s = sig

    # Get curve parameters
    q = curve.q
    p = curve.p
    G = curve.G
    alpha = p.bit_length()
    beta = q.bit_length()
    beta_ = 8 * math.ceil(q.bit_length() / 8)

    # Get hash parameters
    gamma = 8 * H(b"").digest_size

    # validate Q, r, s (Q should be validated in constructor of Point already but double check)
    if not curve.is_point_on_curve((Q.x, Q.y)):
        raise ECDSA_Error('Invalid public key, point is not on curve {}'.format(curve.name))
    elif r >= q or r < 1:
        raise ECDSA_Error('Invalid Signature: r is not a positive integer smaller than the curve order')
    elif s >= q or s < 1:
        raise ECDSA_Error('Invalid Signature: s is not a positive integer smaller than the curve order')

    z = H(msg).digest()
    if gamma > beta_:
        z = z[:beta_ // 8]
    z = bytes_to_long(z)

    u1 = (z * pow(s, -1, q)) % q
    u2 = (r * pow(s, -1, q)) % q
    Pi = u1 * G + u2 * Q
    if Pi._is_identity():
        raise ECDSA_Error('Invalid Signature: The intermediate point is the point at infinity.')
    v = Pi.x % q
    return (v == r)


def ECDSA_check():

    Test = namedtuple('Test', ['h', 'p', 'a', 'b', 'xG', 'yG', 'q', 'x', 'xP', 'yP', 'm', 'r', 's', 'k'])

    TestList = {
        "iso14883_1": Test(
            h  = "sha256",
            p  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
            a  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
            b  = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
            xG = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
            yG = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
            q  = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
            x  = 0xC477F9F65C22CCE20657FAA5B2D1D8122336F851A508A1ED04E479C34985BF96,
            xP = 0xB7E08AFDFE94BAD3F1DC8C734798BA1C62B3A0AD1E9EA2A38201CD0889BC7A19,
            yP = 0x3603F747959DBF7A4BB226E41928729063ADC7AE43529E61B563BBC606CC5E09,
            m  = b"Example of ECDSA with P-256",
            r  = 0x2B42F576D07F4165FF65D1F3B1500F81E44C316F1F0B3EF57325B69ACA46104F,
            s  = 0xDC42C2122D6392CD3E3A993A89502A8198C1886FE69D262C4B329BDB6B63FAF1,
            k  = 0x7A1A7E52797FC8CAAA435D2A4DACE39158504BF204FBE19F14DBB427FAEE50AE
        ),
        "iso14883_2": Test(
            h  = "sha224",
            p  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF,
            a  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFC,
            b  = 0x64210519E59C80E70FA7E9AB72243049FEB8DEECC146B9B1,
            xG = 0x188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF1012,
            yG = 0x07192B95FFC8DA78631011ED6B24CDD573F977A11E794811,
            q  = 0xFFFFFFFFFFFFFFFFFFFFFFFF99DEF836146BC9B1B4D22831,
            x  = 0x1A8D598FC15BF0FD89030B5CB1111AEB92AE8BAF5EA475FB,
            xP = 0x62B12D60690CDCF330BABAB6E69763B471F994DD702D16A5,
            yP = 0x63BF5EC08069705FFFF65E5CA5C0D69716DFCB3474373902,
            m  = b"abc",
            r  = 0x885052380FF147B734C330C43D39B2C4A89F29B0F749FEAD,
            s  = 0x6663F27836987EED458582D1F443293A5ED88849B2FC5CD9,
            k  = 0xFA6DE29746BBEB7F8BB1E761F85F7DFB2983169D82FA2F4E
        ),
    }

    # Test from ISO standard
    def test(L):
        res = True
        for name, test in L.items():
            print("[-] ECDSA - Testing: {}".format(name), file = sys.stderr)

            # Get Hash Function
            hfun = test.h
            def H(x):
                h = get_hash(hfun)
                h.update(x)
                return h

            # Curve parameters
            p, a, b, xG, yG, q = test.p, test.a, test.b, test.xG, test.yG, test.q
            C  = Curve("", p, a, b, q, xG, yG)
            G = Point(xG, yG, curve = C)

            # Public point
            x, xP, yP = test.x, test.xP, test.yP
            P = Point(xP, yP, curve = C)
            assert x * G == P

            # Message and signature
            msg = test.m
            sig = (test.r, test.s)
            k = test.k

            sig2, _ = ECDSA_Sign(msg, x, C, H, k = k)
            assert sig == sig2

            # Verify
            res &= ECDSA_Verify(sig, msg, P, C, H)

        return res

    # Test from this package
    def testRandom():
        import os

        res = True
        for name, C in EC.items():
            for hfun in HF:
                print("[-] ECDSA - Testing: (curve = {}, hash = {})".format(name, hfun), file = sys.stderr)

                def H(x):
                    h = get_hash(hfun)
                    h.update(x)
                    return h

                d, P = ECDSA_Keygen(C)
                msg = os.urandom(32)
                sig, _ = ECDSA_Sign(msg, d, C, H)
                res &= ECDSA_Verify(sig, msg, P, C, H)

        return res

    assert test(TestList)
    assert testRandom()
    return True

if __name__ == "__main__":
    ECDSA_check()
