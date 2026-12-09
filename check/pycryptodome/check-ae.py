import os
import sys
import json
from Crypto.Cipher import AES, DES3
from Crypto.Util.number import bytes_to_long, long_to_bytes
from common.utils import flatten, LogFilename, LogTestResult

def _DES_add_parity_bits(key):
	k = bytes_to_long(key)
	L = []
	while k:
		L += [k % 128]
		k //= 128
	k = 0
	for b in L[::-1]:
		k = 256*k + 2*b
	key = long_to_bytes(k, 8 * len(key) // 7)
	return DES3.adjust_key_parity(key)

################################################################################
### Symmetric Encryption
################################################################################
def check_file(filename):

	fn = os.path.basename(filename)

	# Parse filename to recover information
	if fn[-5:] != '.json':
		print("[!] Bad filename suffix.")
		return

	t = fn[:-5].split('-')

	mode = t[0]
	if mode not in ['gcm', 'eax', 'ccm']:
		print("[!] Bad mode: {} ({}).".format(mode, fn))
		return

	tt = t[1].split('_')
	if tt[0] not in ['correct', 'incorrect']:
		print("[!] Bad correctness flag.")
		return

	correctness = (tt[0] == 'correct')
	typ = tt[1]
	if typ not in ['ciphertext']:
		print("[!] Bad result type.")
		return

	cipher = t[2]
	if cipher not in ['aes128', 'aes192', 'aes256']:
		print("[!] Bad cipher: {} ({})".format(cipher, fn))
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

		# read test inputs/outputs
		key        = bytes.fromhex(dic["key"])
		iv         = bytes.fromhex(dic["iv"])
		data       = bytes.fromhex(dic["data"])
		ciphertext = bytes.fromhex(dic["ciphertext"])
		tag        = bytes.fromhex(dic["tag"])
		plaintext  = bytes.fromhex(dic["plaintext"])

		if   mode == 'gcm':   E = AES.new(key, AES.MODE_GCM, nonce = iv)
		elif mode == 'eax':   E = AES.new(key, AES.MODE_EAX, nonce = iv)
		elif mode == 'ccm':   E = AES.new(key, AES.MODE_CCM, nonce = iv)

		# Include the associated data
		E = E.update(data)

		# Decrypt the ciphertext
		res = True
		try:
			dec = E.decrypt_and_verify(ciphertext, tag)
			res = correctness and (dec == plaintext)
		except (ValueError, KeyError) as e:
			res = not correctness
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
