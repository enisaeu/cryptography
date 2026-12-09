import os.path
import json
import sys

# Custom dependencies
from common.hash import HF, get_hash
from common.utils import flatten, LogFilename, LogTestResult

################################################################################
### SHA
################################################################################
def check_file(filename):

	fn = os.path.basename(filename)

	# Parse filename to recover information
	if fn[-5:] != '.json':
		print("[!] Bad filename suffix.")
		return

	t = fn[:-5].split('-')

	hf = t[0]
	if hf not in ["sha224", "sha256", "sha384", "sha3_256", "sha3_384", "sha3_512", "sha512", "sha512_224", "sha512_256"]:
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

		text = bytes.fromhex(dic['text'])
		repeat = int(dic['repeat'])

		H = get_hash(hf)
		for i in range(repeat):
			H.update(text)
		digest = H.hexdigest()

		# get excepted output
		expected_digest = dic['digest']

		res = (digest == expected_digest)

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
