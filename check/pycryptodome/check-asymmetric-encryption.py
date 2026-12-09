import os
import os.path
import sys
import json
from random import randint
from Crypto.Cipher import PKCS1_OAEP, PKCS1_v1_5

# Custom dependencies
from common.RSA import get_rsa_key
from common.hash import HF, get_hash
from common.utils import flatten, LogFilename, LogTestResult

################################################################################
### RSA
################################################################################
def check_file(filename):

	fn = os.path.basename(filename)

	# Parse filename to recover information
	if fn[-5:] != '.json':
		print("[!] Bad filename suffix.")
		return

	t = fn[:-5].split('-')

	scheme = t[0]
	if scheme not in ['rsa_oaep', 'rsa_pkcs1v1_5']:
		print("[!] Bad scheme: {} ({}).".format(scheme, fn))
		return

	tt = t[1].split('_')
	if tt[0] not in ['correct', 'incorrect']:
		print("[!] Bad correctness flag.")
		return

	typ = tt[1]
	if typ not in ['ciphertext']:
		print("[!] Bad result type.")
		return

	if scheme != 'rsa_pkcs1v1_5' or typ != 'ciphertext':
		hfun = t[3]

	# load file content
	with open(filename) as f:
		cont = json.load(f)
	  
	# Display
	LogFilename(fn)

	# for every test
	for t in cont:
		# flatten dic
		dic = flatten(cont[t])
		# get rsa key
		key = get_rsa_key(dic)

		##
		## RSA-OAEP
		##
		if scheme == 'rsa_oaep':
			# get ciphertext
			ct = bytes.fromhex(dic['ciphertext'])
			# get label
			label = bytes.fromhex(dic['label'])
			# decrypt ciphertext
			cipher = PKCS1_OAEP.new(key, get_hash(hfun, new = False), label = label)

			try:
				dct = cipher.decrypt(ct)
			except ValueError:
				dct = None

			if dct is not None:
				if 'plaintext' not in dic:
					res = False
				else:
					# get plaintext
					pt = bytes.fromhex(dic['plaintext'])
					# compare with plaintext
					res = pt == dct
			else:
				res = 'plaintext' not in dic


		##
		## RSA PKCS#1 v1.5 (decryption)
		##
		elif scheme == 'rsa_pkcs1v1_5' and typ == 'ciphertext':
			# get ciphertext
			ct = bytes.fromhex(dic['ciphertext'])
			# decrypt ciphertext
			cipher = PKCS1_v1_5.new(key)

			try:
				dct = cipher.decrypt(ct, None)
			except ValueError:
				dct = None

			if dct is not None:
				if 'plaintext' not in dic:
					res = False
				else:
					# get plaintext
					pt = bytes.fromhex(dic['plaintext'])
					# compare with plaintext
					res = pt == dct
			else:
				res = 'plaintext' not in dic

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
