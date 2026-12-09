import os.path
import json
import sys
from Crypto.Hash import HMAC
from Crypto.Protocol.KDF import PBKDF2, HKDF

# Custom dependencies
from common.hash import HF, get_hash
from common.utils import flatten, LogFilename, LogTestResult

################################################################################
### KDF
################################################################################
def check_file(filename):

	fn = os.path.basename(filename)

	# Parse filename to recover information
	if fn[-5:] != '.json':
		print("[!] Bad filename suffix.")
		return

	t = fn[:-5].split('-')

	scheme = t[0]
	if scheme not in ['pbkdf2', 'hkdf']:
		print("[!] Bad scheme: {} ({}).".format(scheme, fn))
		return

	tt = t[1].split('_')
	if tt[0] not in ['correct', 'incorrect']:
		print("[!] Bad correctness flag.")
		return
	correctness = (tt[0] == 'correct')

	typ = tt[1]
	if typ not in ['input']:
		print("[!] Bad result type.")
		return

	prf = t[2]
	tt = prf.split("_")
	mode = tt[0]
	if mode not in ["hmac"]:
		print("[!] Bad PRF mode: {} ({}).".format(mode, fn))
		return

	hf = "_".join(tt[1:]) # hash function can be "sha512_224" or "sha512_256"
	if scheme == "pbkdf2":
		if hf not in ["sha1", "sha224", "sha256", "sha384", "sha3_256", "sha3_384", "sha3_512", "sha512", "sha512_224", "sha512_256"]:
			print("[!] Bad hash functions: {} ({}).".format(hf, fn))
			return
	elif scheme == "hkdf":
		if hf not in ["sha1", "sha256", "sha384", "sha512"]:
			print("[!] Bad hash functions: {} ({}).".format(hf, fn))
			return

	# load file content
	with open(filename) as f:
		cont = json.load(f)
	  
	# Display
	LogFilename(fn)

	# for every test
	for t in cont:

		# flatten dic
		dic = flatten(cont[t])

		##
		## PKKDF2
		##
		if scheme == "pbkdf2":

			# Read inputs
			password = bytes.fromhex(dic['password'])
			salt = bytes.fromhex(dic['salt'])
			c = int(dic['c'])
			dkLen = int(dic['dkLen'])

			# get excepted output
			expected_output = bytes.fromhex(dic['output'])

			# run the text vector
			prf = lambda p, s: HMAC.new(p, s, get_hash(hf)).digest()
			# output = PBKDF2(password, salt, dkLen, c, prf = prf)
			try:
				output = PBKDF2(password, salt, dkLen = dkLen, count = c, prf = prf)
				res = (output == expected_output)
			except:
				res = (not correctness)


		##
		## HKDF
		##
		elif scheme == "hkdf":

			# Read inputs
			ikm  = bytes.fromhex(dic['ikm'])
			salt = bytes.fromhex(dic['salt'])
			info = bytes.fromhex(dic['info'])
			size = int(dic['size']) # in bytes

			# get excepted output
			expected_output = bytes.fromhex(dic['okm'])

			# run the text vector
			try:
				output = HKDF(ikm, size, salt, get_hash(hf), 1, context = info)
				res = (output == expected_output)
			except:
				res = (not correctness)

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
