import json
import os
import os.path
import sys

from Crypto.Util.asn1 import DerSequence

# Public implementation of DSA  (PyCryptodome)
from Crypto.PublicKey import DSA
from Crypto.Signature import DSS, pss, pkcs1_15

# Custom Python implementations
from schemes.DSA     import     DSA_Verify,     DSA_check,     DSA_Error #     DSA_Sign,     DSA_Keygen
from schemes.SDSA    import    SDSA_Verify,    SDSA_check,    SDSA_Error #    SDSA_Sign,    SDSA_Keygen
from schemes.KCDSA   import   KCDSA_Verify,   KCDSA_check,   KCDSA_Error #   KCDSA_Sign,   KCDSA_Keygen
from schemes.ECDSA   import   ECDSA_Verify,   ECDSA_check,   ECDSA_Error #   ECDSA_Sign,   ECDSA_Keygen
from schemes.ECGDSA  import  ECGDSA_Verify,  ECGDSA_check,  ECGDSA_Error #  ECGDSA_Sign,  ECGDSA_Keygen
from schemes.ECSDSA  import  ECSDSA_Verify,  ECSDSA_check,  ECSDSA_Error #  ECSDSA_Sign,  ECSDSA_Keygen
from schemes.ECFSDSA import ECFSDSA_Verify, ECFSDSA_check, ECFSDSA_Error # ECFSDSA_Sign, ECFSDSA_Keygen
from schemes.ECKCDSA import ECKCDSA_Verify, ECKCDSA_check, ECKCDSA_Error # ECKCDSA_Sign, ECKCDSA_Keygen

# Custom dependencies
from common.RSA import get_rsa_key
from common.MODP import Group, Groups, get_dsa_key, get_kcdsa_key, get_sdsa_key
from common.ECC import EC, get_ecdsa_key, get_ecgdsa_key, get_ecsdsa_key, get_ecfsdsa_key, get_eckcdsa_key
from common.hash import HF, get_hash
from common.utils import flatten, LogFilename, LogTestResult

################################################################################
### Digital Signature
################################################################################
def check_file(filename):

	fn = os.path.basename(filename)

	# Parse filename to recover information
	if fn[-5:] != '.json':
		print("[!] Bad filename suffix.")
		return

	t = fn[:-5].split('-')

	scheme = t[0]
	if scheme not in ['rsa_pss', 'rsa_pkcs1v1_5', 'dsa', 'kcdsa', 'sdsa', 'ecdsa', 'ecgdsa', 'ecsdsa', 'ecfsdsa', 'eckcdsa']:
		print("[!] Bad scheme: {} ({}).".format(scheme, fn))
		return

	tt = t[1].split('_')
	if tt[0] not in ['correct', 'incorrect']:
		print("[!] Bad correctness flag.")
		return

	correctness = (tt[0] == 'correct')
	typ = tt[1]
	if typ not in ['signature']:
		print("[!] Bad result type.")
		return

	# Get EC used
	if scheme in ["ecdsa", "ecgdsa", "ecsdsa", "ecfsdsa", "eckcdsa"]:
		curve = t[2]
		if curve not in EC.keys(): # EC is defined in /common/ECC.py
			print("[!] Bad curve.")
			return
		curve = EC[curve]
	elif scheme in ["dsa", "kcdsa", "sdsa"]: # Regular DSA or KCDSA or SDSA is used
		group = Groups[ t[2] ] # Groups is defined in /commond/MODP.py

	else: # RSA based signature scheme (PSS or PKCS#1 v1.5)
		pass

	# Get hash function
	hfun = t[3]
	if hfun not in HF: # hF is defined in /common/hash.py
		print("[!] Bad hash function.")
		return

	# Wrapper to be used by fastecdsa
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

		res = False

		# flatten dic
		dic = flatten(cont[t], extra = ["group"])

		# get signed data
		data = bytes.fromhex(dic['plaintext'])

		##
		## DSA
		##
		if scheme == "dsa":

			# get signature (r, s)
			sig = ( int(dic['signature']['r'], 16),  int(dic['signature']['s'], 16) )

			# get DSA signing and verifying keys
			key_derivation_failed = False
			try:
				signKey, verifKey, G = get_dsa_key(dic)
			except DSA_Error as e:
				# An exception might be raised if the public key
				# stored in the test does not correspond to the private one
				key_derivation_failed = True
				res = not correctness

			# if the key pair is valid, proceed to checking the test
			if not key_derivation_failed:
				### Verify the signature with PyCryptodome implementation as well
				pycryptodome_verifKey = DSA.construct((verifKey, G.g, G.p, G.q))
				try:
					pycryptodome_verifier = DSS.new(pycryptodome_verifKey, mode = 'fips-186-3', encoding = "der")  # Mode is only used during nonce randomization when signing
				except ValueError as e:
					print(e)
					res = False
				else:
				der_sig = DerSequence(sig).encode()

				if correctness:
					try:
						pycryptodome_verifier.verify(H(data), der_sig)
						res = DSA_Verify(sig, data, verifKey, G, H)
					except (DSA_Error, ValueError) as e:
						res = False
				else:
					try:
						res = not DSA_Verify(sig, data, verifKey, G, H)
						pycryptodome_verifier.verify(H(data), der_sig) # raises an exception in case of failure
					except (DSA_Error, ValueError) as e:
						# If the verification fails, then the test succeeds
						res = True

		##
		## KCDSA
		##
		elif scheme == "kcdsa":

			# get signature (r, s)
			sig = ( int(dic['signature']['r'], 16),  int(dic['signature']['s'], 16) )

			# get KCDSA signing and verifying keys
			key_derivation_failed = False
			try:
				signKey, verifKey, z, G = get_kcdsa_key(dic)
			except KCDSA_Error as e:
				# An exception might be raised if the public key
				# stored in the test does not correspond to the private one
				key_derivation_failed = True
				res = not correctness

			# if the key pair is valid, proceed to checking the test
			if not key_derivation_failed:
				if correctness:
					try:
						res = KCDSA_Verify(sig, data, z, verifKey, G, H)
					except (KCDSA_Error, ValueError) as e:
						res = False
				else:
					try:
						res = not KCDSA_Verify(sig, data, z, verifKey, G, H)
					except (KCDSA_Error, ValueError) as e:
						# If the verification fails, then the test succeeds
						res = True

		##
		## SDSA
		##
		elif scheme == "sdsa":

			# get signature (r, s)
			sig = ( int(dic['signature']['r'], 16),  int(dic['signature']['s'], 16) )

			# get DSA signing and verifying keys
			key_derivation_failed = False
			try:
				signKey, verifKey, G = get_sdsa_key(dic)
			except SDSA_Error as e:
				# An exception might be raised if the public key
				# stored in the test does not correspond to the private one
				key_derivation_failed = True
				res = not correctness

			# if the key pair is valid, proceed to checking the test
			if not key_derivation_failed:
				if correctness:
					try:
						res = SDSA_Verify(sig, data, verifKey, G, H)
					except (SDSA_Error, ValueError) as e:
						res = False
				else:
					try:
						res = not SDSA_Verify(sig, data, verifKey, G, H)
					except (SDSA_Error, ValueError) as e:
						# If the verification fails, then the test succeeds
						res = True

		##
		## EC-DSA
		##
		elif scheme == "ecdsa":

			# get signature (r, s)
			sig = ( int(dic['signature']['r'], 16),  int(dic['signature']['s'], 16) )

			# get EC-DSA signing and verifying keys
			key_derivation_failed = False
			try:
				signKey, verifKey = get_ecdsa_key(dic, curve)
			except (ValueError, ECDSA_Error) as e:
				# An exception might be raised if the public point 
				# stored in the test is not on the curve
				key_derivation_failed = True
				res = not correctness

			# if the point is on the curve, proceed to checking the test
			if not key_derivation_failed:
				if correctness:
					try:
						res = ECDSA_Verify(sig, data, verifKey, curve, H)
					except (ECDSA_Error, ValueError) as e:
						res = False
				else:
					try:
						res = not ECDSA_Verify(sig, data, verifKey, curve, H)
					except (ECDSA_Error, ValueError) as e:
						# If the verification fails, then the test succeeds
						res = True

		##
		## EC-GDSA
		##
		elif scheme == "ecgdsa":

			# get signature (r, s)
			sig = ( int(dic['signature']['r'], 16),  int(dic['signature']['s'], 16) )

			# get EC-GDSA signing and verifying keys
			key_derivation_failed = False
			try:
				signKey, verifKey = get_ecgdsa_key(dic, curve)
			except (ValueError, ECGDSA_Error) as e:
				# An exception might be raised if the public point 
				# stored in the test is not on the curve
				key_derivation_failed = True
				res = not correctness

			# if the point is on the curve, proceed to checking the test
			if not key_derivation_failed:
				if correctness:
					try:
						res = ECGDSA_Verify(sig, data, verifKey, curve, H)
					except ECGDSA_Error as e:
						res = False
				else:
					try:
						res = not ECGDSA_Verify(sig, data, verifKey, curve, H)
					except ECGDSA_Error as e:
						# If the verification fails, then the test succeeds
						res = True

		##
		## EC-SDSA
		##
		elif scheme == "ecsdsa":

			# get signature (r, s)
			sig = ( int(dic['signature']['r'], 16),  int(dic['signature']['s'], 16) )

			# get EC-SDSA signing and verifying keys
			key_derivation_failed = False
			try:
				signKey, verifKey = get_ecsdsa_key(dic, curve)
			except (ValueError, ECSDSA_Error) as e:
				# An exception might be raised if the public point 
				# stored in the test is not on the curve
				key_derivation_failed = True
				res = not correctness

			# if the point is on the curve, proceed to checking the test
			if not key_derivation_failed:
				# Verify the signature
				if correctness:
					try:
						res = ECSDSA_Verify(sig, data, verifKey, curve, H)
					except ECSDSA_Error as e:
						res = False
				else:
					try:
						res = not ECSDSA_Verify(sig, data, verifKey, curve, H)
					except ECSDSA_Error as e:
						# If the verification fails, then the test succeeds
						res = True

		##
		## EC-FSDSA
		##
		elif scheme == "ecfsdsa":

			# get signature (r, s)
			sig = ( int(dic['signature']['r'], 16),  int(dic['signature']['s'], 16) )

			# get EC-FSDSA signing and verifying keys
			key_derivation_failed = False
			try:
				signKey, verifKey = get_ecfsdsa_key(dic, curve)
			except (ValueError, ECFSDSA_Error) as e:
				# An exception might be raised if the public point 
				# stored in the test is not on the curve
				key_derivation_failed = True
				res = not correctness

			# if the point is on the curve, proceed to checking the test
			if not key_derivation_failed:
				if correctness:
					try:
						res = ECFSDSA_Verify(sig, data, verifKey, curve, H)
					except ECFSDSA_Error as e:
						res = False	
				else:
					try:
						res = not ECFSDSA_Verify(sig, data, verifKey, curve, H)
					except ECFSDSA_Error as e:
						# If the verification fails, then the test succeeds
						res = True

		##
		## EC-KCDSA
		##
		elif scheme == "eckcdsa":

			# get signature (r, s)
			sig = ( int(dic['signature']['r'], 16),  int(dic['signature']['s'], 16) )

			# get EC-KCDSA signing and verifying keys
			key_derivation_failed = False
			try:
				signKey, verifKey, z = get_eckcdsa_key(dic, curve)
			except (ValueError, ECKCDSA_Error) as e:
				# An exception might be raised if the public point 
				# stored in the test is not on the curve
				key_derivation_failed = True
				res = not correctness

			# if the point is on the curve, proceed to checking the test
			if not key_derivation_failed:
				if correctness:
					try:
						res = ECKCDSA_Verify(sig, data, z, verifKey, curve, H)
					except ECKCDSA_Error as e:
						res = False
				else:
					try:
						res = not ECKCDSA_Verify(sig, data, z, verifKey, curve, H)
					except ECKCDSA_Error as e:
						# If the verification fails, then the test succeeds
						res = True


		##
		## RSA-PSS
		##
		elif scheme == 'rsa_pss':
			# get rsa key
			key = get_rsa_key(dic)
			# get signature
			sig = bytes.fromhex(dic['signature'])
			# get salt length
			sLen = int(dic['salt_length'])
			# get expected result
			exp_res = (dic['outputs'] == 'correct signature')
			# verify signatyre
			verifier = pss.new(key, salt_bytes=sLen)
			H = get_hash(hfun)
			H.update(data)

			try:
				verifier.verify(H, sig)
				res = True
			except ValueError:
				res = False

			res = (res == exp_res)

		##
		## RSA PKCS#1 v1.5 (signature)
		##
		elif scheme == 'rsa_pkcs1v1_5':
			# get rsa key
			key = get_rsa_key(dic)
			# get signature
			sig = bytes.fromhex(dic['signature'])
			# get expected result
			exp_res = (dic['outputs'] == 'correct signature')
			# verify signatyre
			verifier = pkcs1_15.new(key)
			H = get_hash(hfun)
			H.update(data)

			try:
				verifier.verify(H, sig)
				res = True
			except ValueError:
				res = False

			res = (res == exp_res)

		# display result
		LogTestResult(t, dic['test_description'], res)

################################################################################
### Check implemenation public test vectors
################################################################################
def check():
	print("[-] Checking implementation against public test vectors for: DSA", file = sys.stderr)
	assert DSA_check()

	print("[-] Checking implementation against public test vectors for: KCDSA", file = sys.stderr)
	assert KCDSA_check()

	print("[-] Checking implementation against public test vectors for: SDSA", file = sys.stderr)
	assert SDSA_check()

	print("[-] Checking implementation against public test vectors for: ECDSA", file = sys.stderr)
	assert ECDSA_check()

	print("[-] Checking implementation against public test vectors for: ECGDSA", file = sys.stderr)
	assert ECGDSA_check()

	print("[-] Checking implementation against public test vectors for: ECSDSA", file = sys.stderr)
	assert ECSDSA_check()

	print("[-] Checking implementation against public test vectors for: ECFSDSA", file = sys.stderr)
	assert ECFSDSA_check()

	print("[-] Checking implementation against public test vectors for: ECKCDSA", file = sys.stderr)
	assert ECKCDSA_check()

################################################################################
### Main
################################################################################
if __name__ == "__main__":

	# check()

	if len(sys.argv) > 1:
		for file in sys.argv[1:]:
			check_file(file)
	else:
		print("Usage: {} file1.json file2.json...".format(sys.argv[0]))
