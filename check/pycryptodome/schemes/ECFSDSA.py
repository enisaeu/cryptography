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

class ECFSDSA_Error(Exception):
    def __init__(self, msg):
        self.msg = msg

##
## EC-FSDSA Key Generation
##   - The signing key is d in [1..q-1]
##   - The verification key P = d * G
##
def ECFSDSA_Keygen(curve):
    d = randrange(1, curve.q)
    P = d * curve.G
    return d, P

##
## EC-FSDSA Signature algorithm
##
def ECFSDSA_Sign(msg, d, curve, H, k = 0, optimized = False):

    # Get curve parameters
    G = curve.G
    p = curve.p
    q = curve.q
    alpha = p.bit_length()
    beta = q.bit_length()
    alpha_ = 8 * math.ceil(alpha / 8)
    beta_ = 8 * math.ceil(beta / 8)

    # Get hash parameters
    gamma = 8 * H(b"").digest_size

    while True:
        if k == 0:
            k = randrange(1, q)

        Pi = k * G
        R = long_to_bytes(Pi.x, alpha_ // 8) + long_to_bytes(Pi.y, alpha_ // 8)

        r = bytes_to_long(H(R + msg).digest()) % q
        if r == 0:
            continue

        s = (k + d * r) % q
        if s == 0:
            continue
        return (bytes_to_long(R), s), k

##
## EC-FSDSA Verification Algorithm
##
def ECFSDSA_Verify(sig, msg, Q, curve, H, optimized = False):

    # Unpack signature
    r, s = sig

    # Get curve parameters
    q = curve.q
    p = curve.p
    G = curve.G
    alpha = p.bit_length()
    beta = q.bit_length()
    alpha_ = 8 * math.ceil(alpha / 8)
    beta_ = 8 * math.ceil(beta / 8)

    # Get hash parameters
    gamma = 8 * H(b"").digest_size

    # validate Q, r, s (Q should be validated in constructor of Point already but double check)
    if not curve.is_point_on_curve((Q.x, Q.y)):
        raise ECFSDSA_Error('Invalid public key, point is not on curve {}'.format(curve.name))
    elif s >= q or s < 1:
        raise ECFSDSA_Error('Invalid Signature: s is not a positive integer smaller than the curve order')

    rr = long_to_bytes(sig[0], 2 * alpha_ // 8)
    xR = bytes_to_long(rr[:alpha_ // 8])
    yR = bytes_to_long(rr[alpha_ // 8:])
    if not curve.is_point_on_curve((xR, yR)):
        raise ECFSDSA_Error('Invalid signature, point corresponding to R is not on curve {}'.format(curve.name))

    R = Point(xR, yR, curve = curve)
    r = bytes_to_long(H(rr + msg).digest()) % q
    if r >= q or r < 1:
        raise ECFSDSA_Error('Invalid Signature: r is not a positive integer smaller than the curve order')

    Pi = s * G - r * Q
    if Pi._is_identity():
        raise ECFSDSA_Error('Invalid Signature: The intermediate point is the point at infinity.')

    return (Pi == R)


def ECFSDSA_check():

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
            x  = 0xACCA7F0DD3AC535F489B340F6BD7F50361B0EE095AE6A2289A6AB329238123E5,
            xP = 0xB54E30D372FFB75C0A5E495C59A036BEABB5413400F0ADF3C2B5B160BA959578,
            yP = 0x58F8505E1673AA6451F84C37BF338519108AA89E33AEA9915168D6F1E3B67E13,
            m  = b"abc",
            r  = 0xAF312FBD7792125C5CDFBA69E6D369900ACE9A70BA653FFFBD9140E00079FAE8B7CEC57016A0B97AA069D54E0DA95E45FB50B6771FB69F53FEF00FC8B00E1FEC,
            s  = 0x258470402304BC2DB44F3B2A20C08FF2A64F566BAA2EB7BF37E1619B6AE09844,
            k  = 0x894DEAB44D88450FE8DAC663F0E5865031E875BA224C06013C53D0E30109C207
        ),
        "iso14883_2": Test(
            h  = "sha384",
            p  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
            a  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
            b  = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
            xG = 0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
            yG = 0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
            q  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
            x  = 0x95A4D257A7298C6610A37558785036DE6F9FB997735C076B8C8A18B2AAAC3142507A25603D7C95F9E5F0307EC5A56D7E,
            xP = 0x75E4FB35F5FBBE885AC414BA51C2F9F757D071F854A839A5840311584A0559A72CDC563E29D752AB4D5118827489F434,
            yP = 0x2A693A172EC9F108BE3485288695EF4E6B20971F69859E9D13044881FCD76224C6369A09B96DF4154592ADB3083A2005,
            m  = b"abc",
            r  = 0x29B785AB7FAC1F80F64CE2F2D88ABA8FE6103B2565FEB5AE82FB6CF58F8CE1E73F7A8D683BEABD24B7EA78F6013C9F70DE94FAD17281F4A60AA25423E9D87122965402195239B839FCD44CDF545BF74E1300C9F57FFC830DEFD97B66D57E9D07,
            s  = 0xD1858062C5504E2178523926423FDD8399A8BA2B85BF45853F8E04BF20441516E71A78B09C7A7EE620B7F537E6C1DEEE,
            k  = 0x51C5B8B2E59CF78F54E77CDB0B2E2669B66B32848B7B537801483DE2394227456F4930C853FBFF6C58FA6E1CC5D97466
        ),
    }

    # Test from ISO standard
    def test(L):
        res = True
        for name, test in L.items():
            print("[-] ECFSDSA - Testing: {}".format(name), file = sys.stderr)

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

            sig2, _ = ECFSDSA_Sign(msg, x, C, H, k = k)
            assert sig == sig2

            # Verify
            res &= ECFSDSA_Verify(sig, msg, P, C, H)

        return res

    # Test from this package
    def testRandom():
        import os

        res = True
        for name, C in EC.items():
            for hfun in HF:
                print("[-] ECFSDSA - Testing: (curve = {}, hash = {})".format(name, hfun), file = sys.stderr)

                def H(x):
                    h = get_hash(hfun)
                    h.update(x)
                    return h

                d, P = ECFSDSA_Keygen(C)
                msg = os.urandom(32)
                sig, _ = ECFSDSA_Sign(msg, d, C, H)
                res &= ECFSDSA_Verify(sig, msg, P, C, H)

        return res

    assert test(TestList)
    assert testRandom()
    return True

if __name__ == "__main__":
    ECFSDSA_check()

