import math
import sys
sys.path.append('../') # to import common.*
from common.hash import HF, get_hash
from common.MODP import Group, Groups
from Crypto.Random.random import randrange
from Crypto.Util.number import bytes_to_long, long_to_bytes
from collections import namedtuple


class SDSA_Error(Exception):
    def __init__(self, msg):
        self.msg = msg

##
## SDSA Key Generation
##   - The signing key is d in [1..q-1]
##   - The verification key P = d * G
##
def SDSA_Keygen(G):
    x = randrange(1, G.q)
    y = pow(G.g, x, G.p)
    return x, y

##
## SDSA Signature algorithm
##
def SDSA_Sign(msg, x, G, H, k = 0):

    # Group parameters: (p, q, g)
    p = G.p
    q = G.q
    g = G.g
    alpha = p.bit_length()
    beta = q.bit_length()
    alpha_ = 8 * math.ceil(alpha / 8)
    beta_ = 8 * math.ceil(beta / 8)

    # Get hash parameters
    gamma = 8 * H(b"").digest_size

    while True:
        if k == 0:
            k = randrange(1, q)

        pi = pow(g, k, p)
        R = H(long_to_bytes(pi, alpha_ // 8) + msg).digest()
        r = bytes_to_long(R) % q
        if r == 0:
            continue

        s = (k + x * r) % q
        if s == 0:
            continue
        return (r, s), k

##
## SDSA Verification Algorithm
##
def SDSA_Verify(sig, msg, y, G, H):

    # Unpack signature
    r, s = sig

    # Group parameters: (p, q, g)
    p = G.p
    q = G.q
    g = G.g
    alpha = p.bit_length()
    beta = q.bit_length()
    beta_ = 8 * math.ceil(q.bit_length() / 8)

    # Get hash parameters
    gamma = 8 * H(b"").digest_size

    # validate r, s
    if r >= q or r < 1:
        raise SDSA_Error('Invalid Signature: r is not a positive integer smaller than the group order')
    elif s >= q or s < 1:
        raise SDSA_Error('Invalid Signature: s is not a positive integer smaller than the group order')


    pi = pow(g, s, p) * pow(y, -r, p) % p
    if pi == 1:
        raise SDSA_Error('Invalid Signature: The intermediate element is the identity.')

    R = H(long_to_bytes(pi, alpha // 8) + msg).digest()
    v = bytes_to_long(R) % q
    return (v == r)

def SDSA_check():

    Test = namedtuple('Test', ['h', 'p', 'q', 'g', 'x', 'y', 'm', 'r', 's', 'k'])

    TestList = {
        "iso14883_1": Test(
            h = "sha224",
            p = 0xAD107E1E9123A9D0D660FAA79559C51FA20D64E5683B9FD1B54B1597B61D0A75E6FA141DF95A56DBAF9A3C407BA1DF15EB3D688A309C180E1DE6B85A1274A0A66D3F8152AD6AC2129037C9EDEFDA4DF8D91E8FEF55B7394B7AD5B7D0B6C12207C9F98D11ED34DBF6C6BA0B2C8BBC27BE6A00E0A0B9C49708B3BF8A317091883681286130BC8985DB1602E714415D9330278273C7DE31EFDC7310F7121FD5A07415987D9ADC0A486DCDF93ACC44328387315D75E198C641A480CD86A1B9E587E8BE60E69CC928B2B9C52172E413042E9B23F10B0E16E79763C9B53DCF4BA80A29E3FB73C16B8E75B97EF363E2FFA31F71CF9DE5384E71B81C0AC4DFFE0C10E64F,
            q = 0x801C0D34C58D93FE997177101F80535A4738CEBCBF389A99B36371EB,
            g = 0xAC4032EF4F2D9AE39DF30B5C8FFDAC506CDEBE7B89998CAF74866A08CFE4FFE3A6824A4E10B9A6F0DD921F01A70C4AFAAB739D7700C29F52C57DB17C620A8652BE5E9001A8D66AD7C17669101999024AF4D027275AC1348BB8A762D0521BC98AE247150422EA1ED409939D54DA7460CDB5F6C6B250717CBEF180EB34118E98D119529A45D6F834566E3025E316A330EFBB77A86F0C1AB15B051AE3D428C8F8ACB70A8137150B8EEB10E183EDD19963DDD9E263E4770589EF6AA21E7F5F2FF381B539CCE3409D13CD566AFBB48D6C019181E1BCFE94B30269EDFE72FE9B6AA4BD7B5A0F1C71CFFF4C19C418E1F6EC017981BC087F2A7065B384B890D3191F2BFA,
            x = 0x602FE73680BEFCB2A8B4677935FF652B21A3F4DE46725D07D7D371A9,
            y = 0xA7DBB446FD8C4B8261BE026D94FA984774B17110CABC094414AD20132EFC8B7D7C7FF05DD0B902C4EF73683161C1F9A39D60E7ABE3BD9FE2B458A96DF47834080AA93CAF09673967F434548D44B278E04C1FA6D5E0C41990CEF3794066015ED4748DAD56429596DD9259C45C21B71A5EA4EF099A06DAC7378958A107B11B3E57384118E019897C48E734F069E717E23ADD202405823A2AE7A08AFA5109D2CF6A0FF546FA38A8735D1CE715E06AC08EB093EB331FEBEC88D61DF546E2DC9E846510B63F6A5BA73FE36995BD171B9D7D359EEB3D7DB801F3821D582280DF71A27D5191E4AB42BE27A31180F537CABAC0D12EBF1698B18846979EDCA15DDC8F86DC,
            m = b"abc",
            k = 0x7BFA2DD56B31BB27FFC0D1AE1ABAA90FA0BB937908A542A15EFD1E15,
            r = 0x4bfd1eddacf98f68aec2eb712e76ce8b9279d7944e5f59397e076496,
            s = 0x4C7766999F9D52E152B47F29335E548FA3B90625C55FC9A4FE2D5F1F
        ),
        "iso14883_2": Test(
            h = "sha256",
            p = 0x87A8E61DB4B6663CFFBBD19C651959998CEEF608660DD0F25D2CEED4435E3B00E00DF8F1D61957D4FAF7DF4561B2AA3016C3D91134096FAA3BF4296D830E9A7C209E0C6497517ABD5A8A9D306BCF67ED91F9E6725B4758C022E0B1EF4275BF7B6C5BFC11D45F9088B941F54EB1E59BB8BC39A0BF12307F5C4FDB70C581B23F76B63ACAE1CAA6B7902D52526735488A0EF13C6D9A51BFA4AB3AD8347796524D8EF6A167B5A41825D967E144E5140564251CCACB83E6B486F6B3CA3F7971506026C0B857F689962856DED4010ABD0BE621C3A3960A54E710C375F26375D7014103A4B54330C198AF126116D2276E11715F693877FAD7EF09CADB094AE91E1A1597,
            q = 0x8CF83642A709A097B447997640129DA299B1A47D1EB3750BA308B0FE64F5FBD3,
            g = 0x3FB32C9B73134D0B2E77506660EDBD484CA7B18F21EF205407F4793A1A0BA12510DBC15077BE463FFF4FED4AAC0BB555BE3A6C1B0C6B47B1BC3773BF7E8C6F62901228F8C28CBB18A55AE31341000A650196F931C77A57F2DDF463E5E9EC144B777DE62AAAB8A8628AC376D282D6ED3864E67982428EBC831D14348F6F2F9193B5045AF2767164E1DFC967C1FB3F2E55A4BD1BFFE83B9C80D052B985D182EA0ADB2A3B7313D3FE14C8484B1E052588B9B7D2BBD2DF016199ECD06E1557CD0915B3353BBB64E0EC377FD028370DF92B52C7891428CDC67EB6184B523D1DB246C32F63078490F00EF8D647D148D47954515E2327CFEF98C582664B4C0F6CC41659,
            x = 0x7301889520D47AA055995BA1D8FCD7016EA62E0918892E07B7DC23AF69006B88,
            y = 0x57A17258D4A3F47C4545AD51F3109C5DB41B787879FCFE538DC1DD5D35CE42FF3A9F225EDE6502126408FCB13AEA223180B149C464E176EBF03BA6510D8206C920F6B1E09392E6C840A05BDB9D6875AB3F4817EC3A65A665B788ECBB447188C7DF2EB4D3D9424E57D964398DBE1C6362659C6BD855C1D3E51D64796CA598480DFDD9580E55085345C15E34D6A33A2F43E222407ACE058972D34952AE2B705C532243BE394B2223296161145EF2927CDBC55BBD564AAE8DE4BA4500A7FA432FE78B0F06891E4080837E761057BC6CB8AC18FD43207582032AFB63C624F32E66B05FC31C5DFFB25FA92D4D00E2B0D4F721E88C417D2E57797B8F55A2FFC6EE4DDB,
            m = b"abc",
            k = 0x2B73E8FF3A7C01686CA556E0FABFD74AC8D1FDA4AD3D503F23B8EB8AEEC63305,
            r = 0x40b45ce7ce862f36ca0cff8dbd76819f61a26c4ebf1ed1e833d25be87bf76d9b,
            s = 0x3505AEA2E039E18FDDC6580AE89E15DF0103FB45C1BB763EDA4EE6F5F01783CE
        ),
    }

    # Test from ISO standard
    def test(L):
        res = True
        for name, test in L.items():
            print("[-] SDSA - Testing: {}".format(name), file = sys.stderr)
            # Hash function
            hfun = test.h

            # Group parameters
            p, q, g = test.p, test.q, test.g
            G = Group(p = p, q = q, g = g)

            def H(x):
                h = get_hash(hfun)
                h.update(x)
                return h

            # Get public/private key
            x, y = test.x, test.y
            assert pow(g, x, p) == y

            # Resign the test to compare the signatures (with given randomness k)
            m, k = test.m, test.k

            # Expected signature stored
            sig = (test.r, test.s)

            sig2, _ = SDSA_Sign(m, x, G, H, k = k)
            assert sig == sig2

            res &= SDSA_Verify(sig, m, y, G, H)

        return res

    # Test from this package
    def testRandom():
        import os

        res = True
        for name, G in Groups.items():
            for hfun in HF:
                print("[-] SDSA - Testing: (group = {}, hash = {})".format(name, hfun), file = sys.stderr)

                def H(x):
                    h = get_hash(hfun)
                    h.update(x)
                    return h

                for _ in range(4):
                    x, y = SDSA_Keygen(G)
                    m = os.urandom(32)
                    sig, _ = SDSA_Sign(m, x, G, H)
                    res &= SDSA_Verify(sig, m, y, G, H)

        return res

    assert test(TestList)
    assert testRandom()
    return True

if __name__ == "__main__":
    SDSA_check()
