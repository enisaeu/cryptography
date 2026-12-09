import os
import os.path
import sys
import json
import gmpy2
from random import randint
from fastecdsa.curve import Curve
from fastecdsa.point import Point
from Crypto.Util.number import long_to_bytes, bytes_to_long
from fastecdsa.encoding.sec1 import SEC1Encoder

# Custom dependencies
from common.CurveGF2 import CurveGF2, PointGF2 # Curve with Short Weierstrass equation over GF(2^k)
from common.hash import get_hash
from common.utils import flatten, LogFilename, LogTestResult
from pyfinite import ffield

# HKDF with counter encoded on 4 bytes, 
# while Crypto.Protocol.KDF.HKDF encodes it on a single byte
def HKDF1(H, input, length):
	r = b""
	cnt = 0
	while len(r) < length:
		r += H(input + long_to_bytes(cnt, 4)).digest()
		cnt += 1
	return r[:length]

################################################################################
### ECIES-KEM
################################################################################
def check_file(filename):

	fn = os.path.basename(filename)

	# Parse filename to recover information
	if fn[-5:] != '.json':
		print("[!] Bad filename suffix.")
		return

	t = fn[:-5].split('-')

	scheme = t[0]
	if scheme not in ['ecies_kem']:
		print("[!] Bad scheme: {} ({}).".format(scheme, fn))
		return

	group = t[1]
	tt = group.split("_")
	if tt[0] != "group" or tt[1] not in ["modp", "ecmodp", "ecgf2"]:
		print("[!] Bad group: {} ({}).".format(scheme, fn))
		return
	group_type = tt[1]

	# # Get EC used
	# curve = t[2]
	# if curve not in ["brainpool_p256r1", "brainpool_p384r1", "brainpool_p512r1", "FRP256v1", "secp256r1", "secp384r1", "secp521r1"]:
	# 	print("[!] Bad curve.")
	# 	return
	# curve = EC[curve]

	# Get hash function
	hfun = t[2]

	# Hash function wrapper
	def H(x):
		h = get_hash(hfun)
		h.update(x)
		return h

	# load file content
	with open(filename) as f:
		cont = json.load(f)
	  
	# Display
	LogFilename(fn)

	# for every test
	for t in cont:

		# flatten dic
		dic = flatten(cont[t], extra = ["group", "public_key", "private_key"])

		# Will contain the result of the test
		res = True

		# how to encapsulate
		CofactorMode = bool(dic["CofactorMode"])
		OldCofactorMode = bool(dic["OldCofactorMode"])
		SingleHashMode = bool(dic["SingleHashMode"])
		keyLength = int(dic["Keylen"])

		# get random used r for that test
		r  = int(dic["r"])
		rr = r

		##
		## Group is regular modp
		##
		if group_type == "modp":

			# group
			p = int(dic["group"]["p"])
			g = int(dic["group"]["g"])
			mu = int(dic["group"]["mu"])
			nu = int(dic["group"]["nu"])
			rr = (r * nu) % mu if OldCofactorMode else r

			# public and private key
			h = int(dic["public_key"]["h"])
			x = int(dic["private_key"]["x"])

			# Basic checks on the parametes
			res &= gmpy2.is_prime(p)
			res &= gmpy2.is_prime(mu)
			res &= (pow(g, mu, p) == 1)
			res &= ((p - 1) % mu == 0)
			res &= ((p - 1) % nu == 0)
			res &= (gmpy2.gcd(mu, nu) == 1)
			res &= (pow(g, x, p) == h)

			# Check the test with random r and rr
			gg = pow(g,  r, p)
			hh = pow(h, rr, p)

			C0 = long_to_bytes(gg, p.bit_length() // 8)

			if SingleHashMode:
				Z = b""
			else:
				Z = C0

			PEH = long_to_bytes(hh, p.bit_length() // 8)

		##
		## Group is EC modp
		## The curve has equation: y^2 = x^3 + a*x + b (mod p)
		##
		elif group_type == "ecmodp":

			# group
			p = int(dic["group"]["p"])
			a = int(dic["group"]["a"])
			b = int(dic["group"]["b"])
			mu = int(dic["group"]["mu"])
			nu = int(dic["group"]["nu"])
			xG = int(dic["group"]["G"]["x"])
			yG = int(dic["group"]["G"]["y"])
			rr = (r * nu) % mu if OldCofactorMode else r

			# public and private keys
			xH = int(dic["public_key"]["H"]["x"])
			yH = int(dic["public_key"]["H"]["y"])
			x  = int(dic["private_key"]["x"])

			# point compression? (SEC1)
			compression = bool(dic["point_compression"])

			# Define the elliptic curve
			E = Curve("", p, a, b, mu, xG, yG)
			Pt_G = Point(xG, yG, curve = E)
			Pt_H = Point(xH, yH, curve = E)

			# Basic checks on the parameters
			res &= gmpy2.is_prime(p)
			res &= E.is_point_on_curve((xH, yH))
			res &= (x*Pt_G == Pt_H)
			res &= ((mu + 1)*Pt_G == Pt_G)

			# Check the test with random r and rr
			Pt_GG =  r * Pt_G
			Pt_HH = rr * Pt_H

			C0 = SEC1Encoder.encode_public_key(Pt_GG, compressed = compression)

			if SingleHashMode:
				Z = b""
			else:
				Z = C0

			PEH = long_to_bytes(Pt_HH.x, p.bit_length() // 8)

		##
		## Group is EC mod GF(2^k)
		## The curve has equation: y^2 + xy = x^3 + a*x^2 + b (mod 2^k)
		##
		elif group_type == "ecgf2":
			# group
			p = int(dic["group"]["p"])
			a = int(dic["group"]["a"])
			b = int(dic["group"]["b"])
			mu = int(dic["group"]["mu"])
			nu = int(dic["group"]["nu"])
			xG = int(dic["group"]["G"]["x"])
			yG = int(dic["group"]["G"]["y"])
			rr = (r * nu) % mu if OldCofactorMode else r

			# public and private keys
			xH = int(dic["public_key"]["H"]["x"])
			yH = int(dic["public_key"]["H"]["y"])
			x  = int(dic["private_key"]["x"])

			# point compression? (SEC1)
			compression = bool(dic["point_compression"])

			K = ffield.FField(p.bit_length() - 1, gen = p)

			E = CurveGF2(K, "", a, b, mu)
			Pt_G = PointGF2(K, xG, yG, curve = E)
			Pt_H = PointGF2(K, xH, yH, curve = E)

			res &= E.is_point_on_curve((xG, yG))
			res &= E.is_point_on_curve((xH, yH))
			res &= (x*Pt_G == Pt_H)

			# Check the test with random r and rr
			Pt_GG =  r * Pt_G
			Pt_HH = rr * Pt_H

			C0 = SEC1Encoder.encode_public_key(Pt_GG, compressed = compression)

			if SingleHashMode:
				Z = b""
			else:
				Z = C0

			PEH = long_to_bytes(Pt_HH.x, (p.bit_length() + 7) // 8)

		# check the test
		K = HKDF1(H, Z + PEH, keyLength)
		expected_outputKey = bytes.fromhex(dic["key"])
		expected_outputC0  = bytes.fromhex(dic["C0"])

		res &= (K == expected_outputKey)
		res &= (C0 == expected_outputC0)

		# display result
		LogTestResult(t, dic['test_description'], res)

################################################################################
### Main
################################################################################
if __name__ == "__main__":
	if len(sys.argv) > 1:
		for file in sys.argv[1:]:
			check_file(file)
	else:
		print("Usage: {} file1.json file2.json...".format(sys.argv[0]))
