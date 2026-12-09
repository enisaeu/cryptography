import os
import sys
import json
from Crypto.Cipher import AES, DES3

# Custom dependencies
from schemes.DRBG import CTRDRBG, HashDRBG, HMACDRBG # Error, ReseedRequired, DRBG
from common.hash import HF, get_hash
from common.utils import flatten, LogFilename, LogTestResult

################################################################################
### *-DRBG
################################################################################
def check_file(filename):

    fn = os.path.basename(filename)

    # Parse filename to recover information
    if fn[-5:] != '.json':
        print("[!] Bad filename suffix.")
        return

    t = fn[:-5].split('-')

    scheme = t[0]
    if scheme not in ['drbg']:
        print("[!] Bad scheme: {} ({}).".format(scheme, fn))
        return

    scheme = t[1]
    if scheme not in ["hash_drbg", "hmac_drbg", "ctr_drbg"]:
        print("[!] Bad DRBG scheme: {} ({}).".format(scheme, fn))
        return

    mode = t[2]
    if mode not in ["no_reseed", "pr_true", "pr_false"]:
        print("[!] Bad mode: {} ({}).".format(mode, fn))
        return

    if scheme != "ctr_drbg":
        hf = t[3]
        # "sha3_256", "sha3_384", "sha3_512", 
        if hf not in HF:#["sha1", "sha224", "sha256", "sha384", "sha512", "sha512_224", "sha512_256"]:
            print("[!] Bad hash functions: {} ({}).".format(hf, fn))
            return
    else:
        # CTR_DRBG
        df = t[3]
        if df not in ["with_df", "without_df"]:
            print("[!] Bad use of derivative function: {} ({}).".format(df, fn))
            return
        use_df = (t[3].split("_")[0] == "with")

        cipher = t[4]
        if cipher not in ["3des168", "aes128", "aes192", "aes256"]:
            print("[!] Bad cipher: {} ({}).".format(cipher, fn))
            return

    # load file content
    with open(filename) as f:
        cont = json.load(f)
      
    # Display
    LogFilename(fn)

    # for every test
    for t in cont:

        #############################################################################
        # flatten dic
        dic = flatten(cont[t])

        # Read inputs (common to all cases)
        EntropyInput = bytes.fromhex(dic['EntropyInput'])
        Nonce = bytes.fromhex(dic['Nonce'])
        PersonalizationString = bytes.fromhex(dic['PersonalizationString'])
        AdditionalInput_1 = bytes.fromhex(dic['AdditionalInput_1'])
        AdditionalInput_2 = bytes.fromhex(dic['AdditionalInput_2'])        
        expected_output = bytes.fromhex(dic['ReturnedBits']) # get the excepted output of the current test
        
        #############################################################################
        ## Hash_DRBG
        if scheme == "hash_drbg":
            # Create a function to be used for hashing during the test
            def H(data = b""):
                h = get_hash(hf)
                h.update(data)
                return h.digest()

            # Create the DRBG
            drbg = HashDRBG(H, EntropyInput, Nonce, PersonalizationString)

        ## HMAC_DRBG
        elif scheme == "hmac_drbg":
            # Get the hash function to be used in HMAC
            H = get_hash(hf)

            # Create the DRBG
            drbg = HMACDRBG(H, EntropyInput, Nonce, PersonalizationString)

        ## CTR_DRBG
        elif scheme == "ctr_drbg":
            # Create the cipher
            if "aes" in cipher:  E, keylen = AES, int(cipher[3:])
            else:                E, keylen = DES3, 168

            # Create the DRBG
            drbg = CTRDRBG(E, keylen, EntropyInput, PersonalizationString, Nonce, use_df)

        #############################################################################
        ## Go over the different reseeding cases
        if mode == "no_reseed":

            # run the text vector
            output_1 = drbg.generate(len(expected_output), AdditionalInput_1)
            output_2 = drbg.generate(len(expected_output), AdditionalInput_2)

        elif mode == "pr_true":

            # Read case-specific inputs
            EntropyInputPR_1 = bytes.fromhex(dic['EntropyInputPR_1'])
            EntropyInputPR_2 = bytes.fromhex(dic['EntropyInputPR_2'])

            # run the text vector
            drbg.reseed(EntropyInputPR_1, AdditionalInput_1)
            output_1 = drbg.generate(len(expected_output))
            drbg.reseed(EntropyInputPR_2, AdditionalInput_2)
            output_2 = drbg.generate(len(expected_output))

        elif mode == "pr_false":

            # Read case-specific inputs
            EntropyInputReseed    = bytes.fromhex(dic['EntropyInputReseed'])
            AdditionalInputReseed = bytes.fromhex(dic['AdditionalInputReseed'])

            # run the text vector
            drbg.reseed(EntropyInputReseed, AdditionalInputReseed)
            output_1 = drbg.generate(len(expected_output), AdditionalInput_1)
            output_2 = drbg.generate(len(expected_output), AdditionalInput_2)

        # outcome of the test
        res = (output_2 == expected_output)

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
