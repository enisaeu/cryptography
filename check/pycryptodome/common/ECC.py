from fastecdsa.curve import Curve
from fastecdsa.point import Point
from fastecdsa.ecdsa import EcdsaError

EC = {
    "brainpool_p256r1": Curve(
        "brainpool_p256r1",
        0xA9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377, # p
        0x7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9, # a
        0x26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6, # b
        0xA9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7, # q
        0x8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262, # G.x
        0x547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997, # G.y
    ),
    "brainpool_p384r1": Curve(
        "brainpool_p384r1",
        0x8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53, # p
        0x7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826, # a
        0x04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11, # b
        0x8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565, # q
        0x1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E, # G.x
        0x8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315, # G.y
    ),
    "brainpool_p512r1": Curve(
        "brainpool_p512r1",
        0xAADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3, # p
        0x7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA, # a
        0x3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723, # b
        0xAADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069, # q
        0x81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822, # G.x
        0x7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892, # G.y
    ),
    "FRP256v1": Curve(
        "FRP256v1",
        0xF1FD178C0B3AD58F10126DE8CE42435B3961ADBCABC8CA6DE8FCF353D86E9C03, # p
        0xF1FD178C0B3AD58F10126DE8CE42435B3961ADBCABC8CA6DE8FCF353D86E9C00, # a
        0xEE353FCA5428A9300D4ABA754A44C00FDFEC0C9AE4B1A1803075ED967B7BB73F, # b
        0xF1FD178C0B3AD58F10126DE8CE42435B53DC67E140D2BF941FFDD459C6D655E1, # q
        0xB6B3D4C356C139EB31183D4749D423958C27D2DCAF98B70164C97A2DD98F5CFF, # G.x
        0x6142E0F7C8B204911F9271F0F3ECEF8C2701C307E8E4C9E183115A1554062CFB, # G.y
    ),
    "secp256r1": Curve(
        "secp256r1",
        0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff, # p
        -3, # a
        0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b, # b
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551, # q
        0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296, # G.x
        0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5, # G.y
    ),
    "secp384r1": Curve(
        "secp384r1",
        0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff, # p
        -3, # a
        0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef, # b
        0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973, # q
        0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760aB7, # G.x
        0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5F, # G.y
    ),
    "secp521r1": Curve(
        "secp521r1",
        0x000001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff, # p
        -3, # a
        0x00000051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00, # b
        0x000001fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409, # q
        0x000000c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66, # G.x
        0x0000011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650, # G.y
    ),
}

def get_ecdsa_key(dic, curve):
    # flattened dictionary
    if 'private_key' not in dic:
        raise Exception('Missing signing key')
    if 'public_key' not in dic:
        raise Exception('Missing verifying key')

    signKey = int(dic['private_key']['d'], 16)
    verifKey = signKey * curve.G

    xQ = int(dic['public_key']['Q']['xQ'], 16)
    yQ = int(dic['public_key']['Q']['yQ'], 16)
    # Q = curve.G
    # Q.x, Q.y = xQ, yQ
    Q = Point(xQ, yQ, curve = curve)
    if Q != verifKey:
        raise ECDSA_Error('Inconsistent verifying key')
    return signKey, verifKey

def get_ecgdsa_key(dic, curve):
    # flattened dictionary
    if 'private_key' not in dic:
        raise Exception('Missing signing key')
    if 'public_key' not in dic:
        raise Exception('Missing verifying key')

    signKey = int(dic['private_key']['d'], 16)
    verifKey = pow(signKey, -1, curve.q) * curve.G

    xQ = int(dic['public_key']['Q']['xQ'], 16)
    yQ = int(dic['public_key']['Q']['yQ'], 16)
    Q = Point(xQ, yQ, curve = curve)
    if Q != verifKey:
        raise ECGDSA_Error('Inconsistent verifying key')

    return signKey, verifKey

def get_ecsdsa_key(dic, curve):
    # flattened dictionary
    if 'private_key' not in dic:
        raise Exception('Missing signing key')
    if 'public_key' not in dic:
        raise Exception('Missing verifying key')

    signKey = int(dic['private_key']['d'], 16)
    verifKey = signKey * curve.G

    xQ = int(dic['public_key']['Q']['xQ'], 16)
    yQ = int(dic['public_key']['Q']['yQ'], 16)
    Q = Point(xQ, yQ, curve = curve)
    if Q != verifKey:
        raise ECSDSA_Error('Inconsistent verifying key')

    return signKey, verifKey

def get_ecfsdsa_key(dic, curve):
    # flattened dictionary
    if 'private_key' not in dic:
        raise Exception('Missing signing key')
    if 'public_key' not in dic:
        raise Exception('Missing verifying key')

    signKey = int(dic['private_key']['d'], 16)
    verifKey = signKey * curve.G

    xQ = int(dic['public_key']['Q']['xQ'], 16)
    yQ = int(dic['public_key']['Q']['yQ'], 16)
    Q = Point(xQ, yQ, curve = curve)
    if Q != verifKey:
        raise ECFSDSA_Error('Inconsistent verifying key')

    return signKey, verifKey

def get_eckcdsa_key(dic, curve):
    # flattened dictionary
    if 'private_key' not in dic:
        raise Exception('Missing signing key')
    if 'public_key' not in dic:
        raise Exception('Missing verifying key')

    signKey = int(dic['private_key']['d'], 16)
    verifKey = pow(signKey, -1, curve.q) * curve.G

    xQ = int(dic['public_key']['Q']['xQ'], 16)
    yQ = int(dic['public_key']['Q']['yQ'], 16)
    Q = Point(xQ, yQ, curve = curve)
    if Q != verifKey:
        raise ECKCDSA_Error('Inconsistent verifying key')

    z = bytes.fromhex(dic["public_key"]["z"])

    return signKey, verifKey, z

