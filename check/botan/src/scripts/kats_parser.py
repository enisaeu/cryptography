"""
Module to parse SOGIS KATs from json into TextBasedTest format (*.vec)

A very simple example:

We have the JSON test file 'ctr-no_padding-correct_ciphertext-3des168.json' with several tests:
(only showing first test)
    {
        "test 0001": {
            "debug_information": {
                "decrypted_blocks": "",
                "test_description": "Message of 0 bytes."
            },
            "inputs": {
                "ciphertext": "",
                "iv": "9a12f79509e87216",
                "key": "f63a9f589b260ae06618d7981bf7d719e00f4867e1"
            },
            "outputs": {
                "plaintext": ""
            }
        },

We define:
    the test parameters mapping (or just mapping)
        {"inputs.key": "Key", "inputs.iv": "Nonce", "inputs.ciphertext": "Out", "outputs.plaintext": "In"}

    the comments items as
        {"debug_information.test_description": "Description",
        "debug_information.decrypted_blocks": "Decrypted blocks"}

With these, the first test would be converted into vec as
    # Description: Message of 0 bytes
    # Decrypted blocks:
    Key = f63a9f589b260ae06618d7981bf7d719e00f4867e1
    Nonce = 9a12f79509e87216
    In =
    Out =

The remaining tests would be written after the first test, separating each test from the other with a new line
"""

import io
import json
import os
import sys
import re
import math
import argparse
from pathlib import Path
from abc import ABC
from types import SimpleNamespace
from typing import Dict, Optional, Type, List, Union, Any, Callable

# ALGORITHM MAPPINGS #

CIPHER_MAP = {
    # check block_cipher.cpp
    "des": "DES",
    "3des112": "TripleDES",
    "3des168": "TripleDES",  # 3DES, DES-EDE
    "aes128": "AES-128",
    "aes192": "AES-192",
    "aes256": "AES-256",
}

CIPHER_BLOCK_LEN_MAP = {  # cipher block len in bytes
    "DES": 8,
    "TripleDES": 8,
    "AES-128": 16,
    "AES-192": 16,
    "AES-256": 16,
}

MODE_MAP = {
    # check cipher_mode.cpp
    "cbc_cs": "CBC-CS",  # CHECK
    "cbc": "CBC",
    "cfb": "CFB",
    "xts": "XTS",

    # check stream_cipher.cpp
    "ctr": "CTR",
    "ctr_be": "CTR-BE",
    "ofb": "OFB",
}
MODE_PACKAGE_MAP = {
    "CBC": "mode",
    "CBC-CS": "mode",
    "CFB": "mode",
    "XTS": "mode",
    "CTR": "stream",
    "OFB": "stream",
}
PADDING_MAP = {
    # check mode_pad.cpp
    "no_padding": "NoPadding",
    "iso7816": "OneAndZeros",
    "pkcs7": "PKCS7",
}

SHA_MAP = {
    # check hash.cpp
    "sha1": "SHA-160",
    "sha3_224": "SHA-3(224)",
    "sha3_256": "SHA-3(256)",
    "sha3_384": "SHA-3(384)",
    "sha3_512": "SHA-3(512)",
    "sha224": "SHA-224",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
    "sha512_224": "SHA-512-224",  # doesn't seem to exist
    "sha512_256": "SHA-512-256",
}

SHA_LEN_MAP = {
    "sha1": 160,
    "sha3_224": 224,
    "sha3_256": 256,
    "sha3_384": 384,
    "sha3_512": 512,
    "sha224": 224,
    "sha256": 256,
    "sha384": 384,
    "sha512": 512,
    "sha512_224": 224, 
    "sha512_256": 256,
}

AEAD_MAP = {
    # check aead.cpp (in modes/aead/)
    "ccm": "CCM",
    "eax": "EAX",
    "gcm": "GCM"
}

MAC_MAP = {
    "cbc_mac": "CBC-MAC",
    "cmac": "CMAC",
    "gmac": "GMAC",
    "hmac": "HMAC"
}

ECC_MAP = {
    "brainpool_p256r1": "brainpool256r1",
    "brainpool_p384r1": "brainpool384r1",
    "brainpool_p512r1": "brainpool512r1",
    "FRP256v1": "frp256v1",
    "secp256r1": "secp256r1",
    "secp384r1": "secp384r1",
    "secp521r1": "secp521r1",
}

ECC_LEN_MAP = {
    "brainpool_p256r1": 256,
    "brainpool_p384r1": 384,
    "brainpool_p512r1": 512,
    "FRP256v1": 256,
    "secp256r1": 256,
    "secp384r1": 384,
    "secp521r1": 521,
}

# CONSTANTS #
KATS_BASE_PATH = "../../../../KATs"
BOTAN_TESTS_DATA_PATH = "../../../../KATs_demo"
DSA_BIT_LEN_LIST = [2048, 3072, 4096, 6144, 8192]
ECDSA_BIT_LEN_LIST = [256, 384, 512, 521]
HASH_BIT_LEN_LIST = [160, 224, 256, 384, 512]


# UTIL FUNCTIONS #

def bit_len_to_nibble_len(bit_len: int) -> int:
    """
    Convert bit length into nibble length (must be always even)
    """
    return 2 * round(math.ceil(bit_len / 4) / 2)


DSA_NIBBLE_LEN_LIST = [bit_len_to_nibble_len(x) for x in DSA_BIT_LEN_LIST]
ECDSA_NIBBLE_LEN_LIST = [bit_len_to_nibble_len(x) for x in ECDSA_BIT_LEN_LIST]
HASH_NIBBLE_LEN_LIST = [bit_len_to_nibble_len(x) for x in HASH_BIT_LEN_LIST]


def add_parity(k: str) -> str:
    """
    Adds parity bits to a hex string of N * 7 bits, where N is a positive integer
    """
    try:
        k_int = int(k, 16)
    except ValueError as e:
        raise ValueError("Cannot add parity. Input is not hex string")
    n_bits = len(k) * 4
    if n_bits % 7 != 0:
        raise ValueError(f"Cannot add parity. Input length in bits must be multiple of 7. {n_bits} was found")
    out_bin = ""
    k_bin = bin(k_int)[2:]
    while len(k_bin) < n_bits:
        k_bin = '0' + k_bin
    for i in range(0, n_bits, 7):
        trim = k_bin[i: i + 7]
        count = trim.count('1')
        if count % 2 == 0:
            out_bin += trim + '0'
        else:
            out_bin += trim + '1'

    final_len_bytes = (n_bits + n_bits // 7) // 8
    out_int = int(out_bin, 2)
    out_hex = ("%0{}x".format(final_len_bytes * 2)) % out_int
    return out_hex


def add_parity_only_des(k: str) -> str:
    if len(k) in (14, 28, 42):
        return add_parity(k)
    return k


def hex2ascii(s: str) -> str:
    """
    Convert input hexadecimal string into ascii
    """
    return bytes.fromhex(s).decode("ASCII")


def hex2utf8(s: str) -> str:
    """
    Convert input hexadecimal string into UTF-8
    """
    return bytes.fromhex(s).decode("UTF-8")


def pad_even(s: str) -> str:
    """
    Check length of input hexadecimal string and add '0' from left if length is not even
    """
    if len(s) % 2 == 0:
        return s
    return '0' + s


def pad_to_closest_int(s: str, len_list: list) -> str:
    """
    Pad input hex string from left with zeroes, to the closest number in the given list
    """
    len_nibbles = len(s)
    if len_nibbles in len_list:
        return s
    closest_dif = math.inf
    closest_len = None
    for ref_len in len_list:
        dif = ref_len - len_nibbles
        if 0 < dif < closest_dif:
            closest_len = ref_len
            closest_dif = dif
    pad_s = s
    if closest_len is None:
        print("pad_to_closest_int warning: trying to pad {} to one of the lengths at {}. But all lengths are lower than"
              "the length of the input".format(s, len_list))
        if (len_nibbles % 2) == 1: #Evitar incompatibilidades con la Botan
            pad_s = '0' + pad_s
        return pad_s
    while len(pad_s) < closest_len:
        pad_s = '0' + pad_s
    return pad_s


def pad_dsa(r: str) -> str:
    """
    Pad r or s for DSA (r or s as hex)
    """
    return pad_to_closest_int(r, DSA_NIBBLE_LEN_LIST)


def pad_ecdsa(r: str, type = None, hash = None) -> str:
    """
    Pad r or s for ECDSA (r or s as hex)
    """
    return pad_to_closest_int(r, [bit_len_to_nibble_len(ECC_LEN_MAP[type])])


def pad_hash(s: str) -> str:
    """
    0-left-pad hex string to a HASH length
    """
    return pad_to_closest_int(s, HASH_NIBBLE_LEN_LIST)


def pad_r_eckcdsa(r: str, type = None, hash = None) -> str:
    """
    Pad r for eckcdsa (length of r is minimum between hash output length and curve order)
    """
    if SHA_LEN_MAP[hash] > ECC_LEN_MAP[type]:
        return pad_to_closest_int(r, [bit_len_to_nibble_len(ECC_LEN_MAP[type])])
    else:
        return pad_to_closest_int(r, [SHA_LEN_MAP[hash] / 4])


def get_PS_from_EM(EM: str ,len_msg = 0) -> str:
    if EM[:4] == "0002":
        return EM[4:(len(EM)-len_msg-2)]
    else:
        return ''

def transform_0x(s: str, type = None, hash = None) -> str:
    """
    Convert hex string to uppercase and prepend it with 0x
    """
    return '0x' + s.upper()


def transform_ec_fmt(c: Any) -> str:
    """
    Convert true/false to compressed/uncompressed for EC point format.
    """
    return "compressed" if c else "uncompressed"


def int2bool_str(i: Any) -> str:
    """
    Convert int to bool string. 0 = "false", non-zero = "true".
    """
    return str(bool(i)).lower()


def parse_output_asymmetric(output: Union[str, dict, SimpleNamespace]) -> str:
    """
    Parses output field of asymmetric test cases. For invalid test cases, output is an informative string. In this case,
    output will be converted into an empty string. For valid test cases, output is a dictionary with key "plaintext",
    and value the expected value for the plaintext after decryption. Output will be converted to the corresponding
    plaintext.
    """
    if isinstance(output, str):
        return ""
    if isinstance(output, (dict, RecursiveNamespace)):
        return output["plaintext"]


def parse_output_symmetric(output: dict) -> str:
    """
    Parses output field of symmetric test cases. For invalid test cases, output is an empty dictionary. In this case,
    output will be converted into an empty string. For valid test cases, output is a dictionary with key "plaintext",
    and value the expected value for the plaintext after decryption. Output will be converted to the corresponding
    plaintext.
    """
    return output.get("plaintext") or ""


# BASE TEST TYPE DEFINITION #

class TestType(ABC):
    """
    Abstract class that represents a test type.
    Declares all data and functions necessary to transform a specific test type from JSON to VEC.
    """
    # Name of the folder where the tests reside inside the SOGIS KATs folder
    sogis_kats_folder: str
    # Name of the folder where Botan expects the .vec files to be found when running this tests. Path relative to
    # src/tests/data
    botan_test_data_folder: str = None
    # Test file name suffix. Needed in cases where more than one test vector is generated from the same json file
    # in order to distinguish the two output files (for instance signature generation and verification)
    filename_suffix: str = None
    # Mapping between JSON dict data keys and VEC keys
    data_keys_mapping: Dict[str, Union[Dict, str]] = {}
    # Mapping between JSON dict comment keys and VEC comments
    comment_keys_mapping: Dict[str, Union[Dict, str]] = {}

    @staticmethod
    def file_filter(filename: str) -> bool:
        """ Takes a test filename as input and decides if the file will be processed. """
        return True

    @staticmethod
    def header_from_filename(filename: str) -> Optional[str]:
        """ Takes a test filename as input and returns the appropriate VEC header. `None` indicates no header."""
        return None

    @staticmethod
    def header_from_filename_and_test(filename: str, test_data: dict) -> Optional[str]:
        """
        Takes a test filename and a test instance and returns the appropriate VEC header.
        `None` indicates no header.
        """
        return None

    @staticmethod
    def global_params_from_filename(filename: str) -> Optional[List[str]]:
        """
        Takes a test filename as input and returns a list of global test parameters.
        `None` indicates no global parameters
        """
        return 
        
    @staticmethod
    def hash_from_filename(filename: str) -> Optional[str]:
        """ Takes a test filename as input and returns the hash. `None` indicates no header."""
        return None

    @staticmethod
    def type_from_filename(filename: str) -> Optional[str]:
        """ Takes a test filename as input and returns the type. `None` indicates no header."""
        return None


# CONVERSION FUNCTIONS #

class RecursiveNamespace(SimpleNamespace):
    """
    Extending SimpleNamespace for Nested Dictionaries.
    Based on: https://dev.to/taqkarim/extending-simplenamespace-for-nested-dictionaries-58e8
    """

    @staticmethod
    def map_entry(entry):
        if isinstance(entry, dict):
            return RecursiveNamespace(**entry)
        return entry

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        for key, val in kwargs.items():
            if type(val) == dict:
                setattr(self, key, RecursiveNamespace(**val))
            elif type(val) == list:
                setattr(self, key, list(map(self.map_entry, val)))

    def __getitem__(self, item: str):
        """
        Try to get item through a string in the format "key1.key2...".
        Raises an exception if the item is not found.
        """
        result = self
        for key in item.split('.'):
            result = getattr(result, key)
        return result

    def get(self, item):
        """
        Same as __getitem__, but returns None if the item is not found instead of raising an exception.
        """
        try:
            return self[item]
        except AttributeError:
            return None


class PropertyNotFoundError(AttributeError):
    """ Exception representing a missing mandatory property from JSON test data. """

    def __init__(self, *args, name=""):
        super().__init__(*args)
        self.name = name


def json_to_vec(path: str, mapping: Dict[str, Union[Dict, str]], comment_items: Dict[str, Union[Dict, str]],
                header: Union[str, Callable] = None, global_params: List[str] = None, override: bool = True,
                output_folder: str = None, output_file_suffix: str = None, class_type=None, hash=None, type=None):
    """
    Convert a single KAT json file into vec

    :param path: path to the json file to be parsed
    :param mapping: mapping between properties in the json file and the corresponding name that they must be given in
                    the vec file. A dict can be provided instead of string, so that both the name in the vec file
                    and a transforming function can be provided
    :param comment_items: elements that should be added as test comments with their corresponding identifiers
    :param header: optional string with a header to be placed at the beginning of the file. If a function is provided,
                   the header will be determined for each test by calling this function, which will take the filename
                   and each test data as inputs
    :param global_params: optional parameter to provide a list of global parameters or variables that apply for all
                          test vectors
    :param override: to override output file if it exists
    :param output_folder: path to the folder where the output vec will be generated
    :param output_file_suffix: optional suffix for the output file filename.
    :param class_type: 
    :param hash:
    :param type:
    """
    path_basename = os.path.basename(path)
    print(f"Processing file {path_basename}")

    if comment_items is None:
        comment_items = {}
    # Check input file exists and is json
    if not os.path.exists(path):
        raise FileNotFoundError(f"JSON to VEC error: file {path} not found")

    if not path.endswith(".json"):
        print(f"Skipping non JSON file {path}")
        return

    # Determine output file path
    out_path_suffix = output_file_suffix if output_file_suffix else ""
    default_out_path = path.replace(".json", out_path_suffix + ".vec")
    if output_folder:
        os.makedirs(output_folder, exist_ok=True)
        out_path = os.path.join(output_folder, path_basename.replace(".json", out_path_suffix + ".vec"))
    else:
        out_path = default_out_path

    # Check override
    if os.path.exists(out_path) and not override:
        print(f"Skipping existing file {out_path}")
        return

    # Load input file json data
    with open(path, 'r') as fin:
        json_data = json.loads(fin.read())

    # Loop over all tests inside file
    # Write global header, if any
    vec_text = ""
    if isinstance(header, str):
        vec_text += f"{header}\n\n"

    # Write global test parameters, if any
    if isinstance(global_params, list):
        vec_text += "\n".join(global_params)
        vec_text += "\n"

    # Loop through the test vectors
    last_test_header = None
    test_num = 1
    for test_id, test_data in json_data.items():
        # Manage test headers
        if callable(header):
            test_header = header(path_basename, test_data)
            if test_header != last_test_header:
                vec_text += f"{test_header}\n\n"
                # Need to rewrite global test parameters for each new header
                if isinstance(global_params, list):
                    vec_text += "\n".join(global_params)
                    vec_text += "\n"
        else:
            test_header = None
        last_test_header = test_header

        # Convert test data to namespace
        test_data_ns = RecursiveNamespace(**test_data)

        # Define function to parse an items dictionary specifying a mapping (supporting optional parameters and
        # transformation of values)
        def get_items(items_dict):
            added_items = {}
            for src, dst in items_dict.items():
                # Check if item to get is specified as dictionary with complex options
                isdict = isinstance(dst, dict)
                # Check if item is optional
                optional = isdict and "optional" in dst and dst["optional"]
                # Get value of item, taking into account that it could be optional
                value = test_data_ns.get(src)
                if value is None:
                    if optional:
                        continue
                    else:
                        raise PropertyNotFoundError(name=src)
                # Transform value of item, if transform function is provided
                if isdict and "transform" in dst and "aux_transform" in dst:
                    if "RSAPKCS" in class_type:                     
                        len_msg = len(dst["aux_transform"](test_data_ns.get(dst["aux_msg"])))
                        value = dst["transform"](value, len_msg)
                if isdict and "transform" in dst and "aux_transform" not in dst:
                    if "ECKCDSA" in class_type or "ECDSA" in class_type or "ECGDSA" in class_type:
                        value = dst["transform"](value, type, hash)
                    else:
                        value = dst["transform"](value)

                # Get destination keyword/s
                if isdict:
                    dst = dst["dest"]

                # Add single or multiple dests
                if isinstance(dst, str):
                    dst = (dst,)
                for single_dst in dst:
                    if single_dst in added_items:
                        added_items[single_dst] += value
                    else:
                        added_items[single_dst] = value
            return added_items

        # Write test number as a comment
        vec_text += f"# Test {test_num}\n"
        test_num += 1

        # Look for target properties
        try:
            # on comment items
            comments = get_items(comment_items)
            for dest, value in comments.items():
                vec_text += f"# {dest}: {value}\n"

            # on mapping
            final_mapping = get_items(mapping)
            for dest, val in final_mapping.items():
                vec_text += f"{dest} = {val}\n"
        except PropertyNotFoundError as e:
            raise PropertyNotFoundError(
                f"Error in file {path_basename}. Mandatory property '{e.name}' of test '{test_id}' was not found "
                f"in test data")
        vec_text += "\n"

    # Write data to output file
    with io.open(out_path, 'w', newline='\n') as fout:
        fout.write(vec_text)


def multiple_json_to_vec(test_type: Type[TestType], override: bool = True, to_botan: bool = False):
    """
    Convert multiple json KATs into vec.

    :param test_type: a TestType derived class with all the required data.
    :param override: override as per json_to_vec.
    :param to_botan: to generate the test vectors directly in the corresponding Botan tests data folder for each test
                     class. If False, generates test vectors in the same folder where the corresponding .json are
                     located.
    """
    if to_botan:
        if test_type.botan_test_data_folder:
            output_folder = os.path.join(BOTAN_TESTS_DATA_PATH, test_type.botan_test_data_folder)
        else:
            print(f"To botan is set, but {test_type} does not have botan_test_data_folder set")
            output_folder = None
    else:
        output_folder = None

    for subdir, dirs, files in os.walk(os.path.join(KATS_BASE_PATH, test_type.sogis_kats_folder)):
        for file in files:
            if not file.endswith(".json"):
                continue
            if test_type.file_filter(file):
                header = test_type.header_from_filename(file)
                if not header:
                    header = test_type.header_from_filename_and_test
                global_params = test_type.global_params_from_filename(file)
                json_to_vec(os.path.join(subdir, file), test_type.data_keys_mapping, test_type.comment_keys_mapping,
                            header, global_params, override, output_folder, test_type.filename_suffix, test_type.__name__, 
                            test_type.hash_from_filename(file), test_type.type_from_filename(file))


# TEST TYPE DEFINITIONS #

class SymmetricEncryptionModeTestType(TestType):
    sogis_kats_folder = "symmetric-encryption"
    botan_test_data_folder = "modes_sogis"
    data_keys_mapping = {
        "inputs.key": {
            "dest": "Key",
            "transform": add_parity_only_des
        },
        "inputs.iv": "Nonce",
        "outputs": {
            "dest": "Plaintext",
            "transform": parse_output_symmetric,
        },
        "inputs.ciphertext": "Ciphertext",

    }
    comment_keys_mapping = {
        "debug_information.test_description": "Description",
        "debug_information.decrypted_blocks": "Decrypted blocks",
    }

    @staticmethod
    def file_filter(filename):
        return "cbc" in filename or "cfb" in filename

    @staticmethod
    def header_from_filename(filename):
        split_filename = filename.replace(".json", "").split("-")
        cipher = CIPHER_MAP[split_filename[-1]]
        mode = MODE_MAP[split_filename[0]]  # This can be cbc_cs,
        padding = PADDING_MAP[split_filename[1]]
        package = MODE_PACKAGE_MAP[mode]
        assert package in ("stream", "mode")
        if package == "stream":  # MODE(CIPHER)
            return f"[{mode}({cipher})]"
        elif package == "mode":  # CIPHER/MODE/[PADDING]
            if mode == "CFB":
                return f"[{cipher}/{mode}(8)]"  # 8 is number of feedback bits
            return f"[{cipher}/{mode}/{padding}]"

    @staticmethod
    def global_params_from_filename(filename):
        if "-correct" in filename:
            return ["Valid = 1"]
        else:
            return ["Valid = 0"]


class SymmetricEncryptionStreamTestType(SymmetricEncryptionModeTestType):
    botan_test_data_folder = "stream_sogis"

    @staticmethod
    def file_filter(filename):
        return "ctr" in filename or "ofb" in filename


class ShaTestType(TestType):
    sogis_kats_folder = "sha"
    botan_test_data_folder = "hash_sogis"
    data_keys_mapping = {
        "inputs.text": "Text",
        "inputs.repeat": "Repeat",
        "outputs.digest": "Digest",
    }
    comment_keys_mapping = {
        "debug_information.test_description": "Description"
    }

    @staticmethod
    def header_from_filename(filename):
        return f"[{SHA_MAP[filename.replace('.json', '')]}]"


class AEADTestType(TestType):
    sogis_kats_folder = "ae"
    botan_test_data_folder = "aead_sogis"
    data_keys_mapping = {
        "inputs.key": "Key",
        "inputs.iv": "Nonce",
        "inputs.data": "AD",  # AD = Associated Data
        "outputs.plaintext": "In",
        "inputs.ciphertext": "Out",
        "inputs.tag": "Out",
    }
    comment_keys_mapping = {
        "debug_information.test_description": "Description"
    }

    @staticmethod
    def header_from_filename_and_test(filename, test_data):
        split_filename = filename.replace(".json", "").split("-")
        aead = AEAD_MAP[split_filename[0]]
        cipher = CIPHER_MAP[split_filename[-1]]

        test_tag = test_data["inputs"]["tag"]
        tag_len_bytes = len(test_tag) // 2

        if tag_len_bytes != CIPHER_BLOCK_LEN_MAP[cipher]:
            aead = aead + "({})".format(tag_len_bytes)

        return f"[{cipher}/{aead}]"

    @staticmethod
    def global_params_from_filename(filename):
        if "-correct" in filename:
            return ["Correct = true"]
        else:
            return ["Correct = false"]


class HKDFTestType(TestType):
    sogis_kats_folder = "kdf"
    botan_test_data_folder = "kdf_sogis"
    data_keys_mapping = {
        "inputs.salt": "Salt",
        "inputs.info": "Label",
        "inputs.ikm": "Secret",
        "inputs.size": "Size",  # Explicitly added by SOGIS tests
        "outputs.okm": "Output"
    }
    comment_keys_mapping = {
        "debug_information.test_description": "Description"
    }

    @staticmethod
    def file_filter(filename):
        return "hkdf" in filename

    @staticmethod
    def header_from_filename(filename):
        algo = filename.split('-')[-1].replace(".json", "")
        sha = SHA_MAP[algo.split('_')[-1]]
        return f"[HKDF(HMAC({sha}))]"

    @staticmethod
    def global_params_from_filename(filename):
        if "-correct" in filename:
            return ["Correct = true"]
        else:
            return ["Correct = false"]


class PBKDFTestType(TestType):
    sogis_kats_folder = "kdf"
    botan_test_data_folder = "pbkdf_sogis"
    data_keys_mapping = {
        "inputs.salt": "Salt",
        "inputs.c": "Iterations",
        # In KATs, password is byte array. In Botan it is introduced as string, and then it is converted into uint8
        # by using function cast_char_ptr_to_uint8 (defined in mem_ops.h)
        "inputs.password": {
            "dest": "Passphrase",
            "transform": hex2utf8
        },
        "inputs.dkLen": "DKLen",  # Explicitly added by SOGIS tests
        "outputs.output": "Output"
    }
    comment_keys_mapping = {
        "debug_information.test_description": "Description"
    }

    @staticmethod
    def file_filter(filename):
        return "pbkdf" in filename

    @staticmethod
    def header_from_filename(filename):
        algo = filename.split('-')[-1].replace(".json", "")
        sha = SHA_MAP[algo.replace("hmac_", "")]
        return f"[PBKDF2(HMAC({sha}))]"


class XTSTestType(TestType):
    sogis_kats_folder = "disk-encryption"
    botan_test_data_folder = "modes_sogis"
    data_keys_mapping = {
        "inputs.key": "Key",
        "inputs.tweak": "Nonce",
        "outputs.plaintext": "Plaintext",
        "inputs.ciphertext": "Ciphertext"
    }
    comment_keys_mapping = {
        "debug_information.test_description": "Description"
    }

    @staticmethod
    def file_filter(filename):
        return filename.startswith("xts")

    @staticmethod
    def header_from_filename(filename):
        aes = CIPHER_MAP[filename.replace(".json", "").split('-')[1]]
        return f"[{aes}/XTS]"


class MACTestType(TestType):
    sogis_kats_folder = "mac"
    botan_test_data_folder = "mac_sogis"
    data_keys_mapping = {
        "inputs.iv": {
            "dest": "IV",
            "optional": True
        },
        "inputs.key": {
            "dest": "Key",
            "transform": add_parity_only_des
        },
        "inputs.message": "In",
        "outputs.tag": "Out"
    }
    comment_keys_mapping = {
        "debug_information.test_description": "Description"
    }

    @staticmethod
    def file_filter(filename):
        return 'hmac' not in filename

    @staticmethod
    def header_from_filename(filename):
        split_filename = filename.replace(".json", "").split('-')
        mac_type = MAC_MAP[split_filename[0]]
        crypto_alg = {**CIPHER_MAP, **SHA_MAP}[split_filename[-1]]
        return f"[{mac_type}({crypto_alg})]"

    @staticmethod
    def global_params_from_filename(filename):
        if "-correct" in filename:
            return ["Correct = true"]
        else:
            return ["Correct = false"]


class HMACTestType(MACTestType):
    data_keys_mapping = {
        "inputs.iv": {
            "dest": "IV",
            "optional": True
        },
        "inputs.key": "Key",
        "inputs.message": "In",
        "outputs.tag": "Out"
    }

    @staticmethod
    def file_filter(filename):
        return 'hmac' in filename


class SignatureDSATestType(TestType):
    sogis_kats_folder = "signature/"
    botan_test_data_folder = "pubkey/dsa_verify_sogis"
    filename_suffix = "_verify"
    data_keys_mapping = {
        "group.p": {
            "dest": "P",
            "transform": transform_0x
        },
        "group.q": {
            "dest": "Q",
            "transform": transform_0x
        },
        "group.g": {
            "dest": "G",
            "transform": transform_0x
        },
        "inputs.public_key.y": {
            "dest": "Y",
            "transform": transform_0x
        },
        "inputs.plaintext": "Msg",
        "inputs.signature.r": {
            "dest": "Signature",
            "transform": pad_dsa
        },
        "inputs.signature.s": {
            "dest": "Signature",
            "transform": pad_dsa
        }
    }

    comment_keys_mapping = {
        "debug_information.test_description": "Description",
        "debug_information.private_key.x": "X",
        "debug_information.k": "K"
    }

    @staticmethod
    def file_filter(filename):
        return re.match(r"^dsa-", filename)

    @staticmethod
    def header_from_filename(filename):
        sha = SHA_MAP[filename.replace(".json", "").split("-")[-1]]
        # EMSA1 is only padding supported with DSA. Check padding.cpp
        return f"[{sha}]"

    @staticmethod
    def global_params_from_filename(filename):
        if "-correct" in filename:
            return ["Valid = 1"]
        else:
            return ["Valid = 0"]

    # @staticmethod
    # def global_params_from_filename(filename):
    #     sha = SHA_MAP[filename.replace(".json", "").split("-")[-1]]
    #     if "-correct" in filename:
    #         return ["Valid = 1", f"Hash = {sha}"]
    #     else:
    #         return ["Valid = 0", f"Hash = {sha}"]


class SignatureECDSATestType(TestType):
    sogis_kats_folder = "signature/"
    botan_test_data_folder = "pubkey/ecdsa_verify_sogis"
    filename_suffix = "_verify"
    data_keys_mapping = {
        "inputs.public_key.Q.xQ": {
            "dest": "Px",
            "transform": transform_0x
        },
        "inputs.public_key.Q.yQ": {
            "dest": "Py",
            "transform": transform_0x
        },
        "inputs.plaintext": "Msg",
        "inputs.signature.r": {
            "dest": "Signature",
            "transform": pad_ecdsa
        },
        "inputs.signature.s": {
            "dest": "Signature",
            "transform": pad_ecdsa
        }
    }

    comment_keys_mapping = {
        "debug_information.test_description": "Description",
        "debug_information.private_key.d": "d",
        "debug_information.k": "k"
    }

    @staticmethod
    def file_filter(filename):
        return re.match(r"^ecdsa-", filename)

    @staticmethod
    def header_from_filename(filename):
        sha = SHA_MAP[filename.replace(".json", "").split("-")[-1]]
        # EMSA1 is only padding supported with DSA. Check padding.cpp
        return f"[{sha}]"

    @staticmethod
    def global_params_from_filename(filename):
        global_params = []
        if "-correct" in filename:
            global_params.append("Valid = 1")
        else:
            global_params.append("Valid = 0")
        curve = ECC_MAP[filename.split('-')[2]]
        global_params.append(f"Group = {curve}")
        return global_params

    @staticmethod
    def type_from_filename(filename):
        curve = filename.split("-")[2]
        return f"{curve}"


class SignatureECGDSATestType(SignatureECDSATestType):
    sogis_kats_folder = "signature/"
    botan_test_data_folder = "pubkey/ecgdsa_verify_sogis"

    @staticmethod
    def file_filter(filename):
        return re.match(r"^ecgdsa-", filename)


class SignatureECKCDSATestType(SignatureECDSATestType):
    sogis_kats_folder = "signature/"
    botan_test_data_folder = "pubkey/eckcdsa_verify_sogis"
    data_keys_mapping = {
        "inputs.public_key.Q.xQ": {
            "dest": "Px",
            "transform": transform_0x
        },
        "inputs.public_key.Q.yQ": {
            "dest": "Py",
            "transform": transform_0x
        },
        "inputs.plaintext": "Msg",
        "inputs.signature.r": {
            "dest": "Signature",
            "transform": pad_r_eckcdsa,
        },
        "inputs.signature.s": {
            "dest": "Signature",
            "transform": pad_ecdsa
        }
    }

    @staticmethod
    def file_filter(filename):
        return re.match(r"^eckcdsa-", filename)

    @staticmethod
    def hash_from_filename(filename):
        sha = filename.replace(".json", "").split("-")[-1]
        return f"{sha}"


class SignatureRSAPKCS1TestType(TestType):
    sogis_kats_folder = "signature/"
    botan_test_data_folder = "pubkey/rsa_verify_sogis"
    filename_suffix = "_verify"
    data_keys_mapping = {
        "inputs.public_key.e": {
            "dest": "E",
            "transform": transform_0x
        },
        "inputs.public_key.n": {
            "dest": "N",
            "transform": transform_0x
        },
        "inputs.plaintext": "Msg",
        "inputs.signature": "Signature",
    }

    comment_keys_mapping = {
        "debug_information.test_description": "Description",
        "debug_information.EM": "EM",
        "debug_information.private_key.p": "P",
        "debug_information.private_key.q": "Q",
        "debug_information.private_key.dp": "DP",
        "debug_information.private_key.dq": "DQ",
        "debug_information.private_key.qinv": "QINV",
        "debug_information.private_key.d": "D",
    }

    @staticmethod
    def file_filter(filename):
        return re.match(r"^rsa_pkcs1v1_5-", filename)

    @staticmethod
    def header_from_filename(filename):
        sha = SHA_MAP[filename.replace(".json", "").split("-")[-1]]
        # Check p11_mechanism.cpp
        return f"[EMSA_PKCS1({sha})]"

    @staticmethod
    def global_params_from_filename(filename):
        if "-correct" in filename:
            return ["Valid = 1"]
        else:
            return ["Valid = 0"]


class SignatureRSAPSSTestType(TestType):
    sogis_kats_folder = "signature/"
    botan_test_data_folder = "pubkey/rsa_verify_sogis"
    filename_suffix = "_verify"
    data_keys_mapping = {
        "inputs.public_key.e": {
            "dest": "E",
            "transform": transform_0x
        },
        "inputs.public_key.n": {
            "dest": "N",
            "transform": transform_0x
        },
        "inputs.plaintext": "Msg",
        "inputs.signature": "Signature",
    }

    comment_keys_mapping = {
        "debug_information.test_description": "Description",
        "inputs.salt_length": "Salt length",
        "debug_information.salt": {
            "dest": "Salt",
            "optional": True,
        },
        "debug_information.M prime": {
            "dest": "M prime",
            "optional": True
        },
        "debug_information.DB": {
            "dest": "DB",
            "optional": True
        },
        "debug_information.EM": "EM",
        "debug_information.private_key.p": "P",
        "debug_information.private_key.q": "Q",
        "debug_information.private_key.dp": "DP",
        "debug_information.private_key.dq": "DQ",
        "debug_information.private_key.qinv": "QINV",
        "debug_information.private_key.d": "D",
    }

    @staticmethod
    def file_filter(filename):
        return re.match(r"^rsa_pss-", filename)

    @staticmethod
    def header_from_filename_and_test(filename, test_data):
        sha = SHA_MAP[filename.replace(".json", "").split("-")[-1]]
        salt_length = test_data["inputs"]["salt_length"]
        # Check p11_mechanism.cpp
        return f"[EMSA4({sha},MGF1,{salt_length})]"

    @staticmethod
    def global_params_from_filename(filename):
        if "-correct" in filename:
            return ["Valid = 1"]
        else:
            return ["Valid = 0"]


class SignatureGenDSATestType(TestType):
    sogis_kats_folder = "signature/"
    botan_test_data_folder = "pubkey/dsa_sign_sogis"
    filename_suffix = "_sign"
    data_keys_mapping = {
        "group.p": {
            "dest": "P",
            "transform": transform_0x
        },
        "group.q": {
            "dest": "Q",
            "transform": transform_0x
        },
        "group.g": {
            "dest": "G",
            "transform": transform_0x
        },
        "debug_information.private_key.x": {
            "dest": "X",
            "transform": transform_0x
        },
        "inputs.plaintext": "Msg",
        "debug_information.k": {
            "dest": "Nonce",
            "transform": pad_dsa
        },
        "inputs.signature.r": {
            "dest": "Signature",
            "transform": pad_dsa
        },
        "inputs.signature.s": {
            "dest": "Signature",
            "transform": pad_dsa
        }
    }
    comment_keys_mapping = {
        "debug_information.test_description": "Description",
        "inputs.public_key.y": "Y",
    }

    @staticmethod
    def file_filter(filename):
        return re.match(r"^dsa-correct", filename)

    @staticmethod
    def header_from_filename(filename):
        sha = SHA_MAP[filename.replace(".json", "").split("-")[-1]]
        # EMSA1 is only padding supported with DSA. Check padding.cpp
        return f"[{sha}]"


class SignatureGenECDSATestType(TestType):
    sogis_kats_folder = "signature/"
    botan_test_data_folder = "pubkey/ecdsa_sign_sogis"
    filename_suffix = "_sign"
    data_keys_mapping = {
        "debug_information.private_key.d": {
            "dest": "X",
            "transform": transform_0x
        },
        "inputs.plaintext": "Msg",
        "debug_information.k": {
            "dest": "Nonce",
            "transform": pad_ecdsa
        },
        "inputs.signature.r": {
            "dest": "Signature",
            "transform": pad_ecdsa
        },
        "inputs.signature.s": {
            "dest": "Signature",
            "transform": pad_ecdsa
        }
    }

    comment_keys_mapping = {
        "debug_information.test_description": "Description",
        "inputs.public_key.Q.xQ": {
            "dest": "Px",
            "transform": transform_0x
        },
        "inputs.public_key.Q.yQ": {
            "dest": "Py",
            "transform": transform_0x
        }
    }

    @staticmethod
    def file_filter(filename):
        return re.match(r"^ecdsa-correct", filename)

    @staticmethod
    def header_from_filename(filename):
        sha = SHA_MAP[filename.replace(".json", "").split("-")[-1]]
        # EMSA1 is only padding supported with DSA. Check padding.cpp
        return f"[{sha}]"

    @staticmethod
    def global_params_from_filename(filename):
        global_params = []
        curve = ECC_MAP[filename.split('-')[2]]
        global_params.append(f"Group = {curve}")
        return global_params

    @staticmethod
    def type_from_filename(filename):
        curve = filename.split("-")[2]
        return f"{curve}"


class SignatureGenECGDSATestType(SignatureGenECDSATestType):
    sogis_kats_folder = "signature/"
    botan_test_data_folder = "pubkey/ecgdsa_sign_sogis"

    @staticmethod
    def file_filter(filename):
        return re.match(r"^ecgdsa-correct", filename)


class SignatureGenECKCDSATestType(SignatureGenECDSATestType):
    sogis_kats_folder = "signature/"
    botan_test_data_folder = "pubkey/eckcdsa_sign_sogis"
    data_keys_mapping = {
        "debug_information.private_key.d": {
            "dest": "X",
            "transform": transform_0x
        },
        "inputs.plaintext": "Msg",
        "debug_information.k": {
            "dest": "Nonce",
            "transform": pad_ecdsa
        },
        "inputs.signature.r": {
            "dest": "Signature",
            "transform": pad_r_eckcdsa
        },
        "inputs.signature.s": {
            "dest": "Signature",
            "transform": pad_ecdsa
        }
    }

    @staticmethod
    def file_filter(filename):
        return re.match(r"^eckcdsa-correct", filename)

    @staticmethod
    def hash_from_filename(filename):
        sha = filename.replace(".json", "").split("-")[-1]
        return f"{sha}"


class SignatureGenRSAPKCS1TestType(TestType):
    sogis_kats_folder = "signature/"
    botan_test_data_folder = "pubkey/rsa_sign_sogis"
    filename_suffix = "_sign"
    data_keys_mapping = {
        "inputs.public_key.e": {
            "dest": "E",
            "transform": transform_0x
        },
        "debug_information.private_key.p": {
            "dest": "P",
            "transform": transform_0x
        },
        "debug_information.private_key.q": {
            "dest": "Q",
            "transform": transform_0x
        },
        "inputs.plaintext": "Msg",
        "inputs.signature": "Signature",
    }

    comment_keys_mapping = {
        "debug_information.test_description": "Description",
        "inputs.public_key.n": {
            "dest": "N",
            "transform": transform_0x
        },
        "debug_information.EM": "EM",
        "debug_information.private_key.dp": "DP",
        "debug_information.private_key.dq": "DQ",
        "debug_information.private_key.qinv": "QINV",
        "debug_information.private_key.d": "D",
    }

    @staticmethod
    def file_filter(filename):
        return re.match(r"^rsa_pkcs1v1_5-correct", filename)

    @staticmethod
    def header_from_filename(filename):
        sha = SHA_MAP[filename.replace(".json", "").split("-")[-1]]
        # Check p11_mechanism.cpp
        return f"[EMSA_PKCS1({sha})]"


class SignatureGenRSAPSSTestType(TestType):
    sogis_kats_folder = "signature/"
    botan_test_data_folder = "pubkey/rsa_sign_sogis"
    filename_suffix = "_sign"
    data_keys_mapping = {
        "inputs.public_key.e": {
            "dest": "E",
            "transform": transform_0x
        },
        "debug_information.private_key.p": {
            "dest": "P",
            "transform": transform_0x
        },
        "debug_information.private_key.q": {
            "dest": "Q",
            "transform": transform_0x
        },
        "inputs.plaintext": "Msg",
        "debug_information.salt": "Nonce",
        "inputs.signature": "Signature"
    }

    comment_keys_mapping = {
        "debug_information.test_description": "Description",
        "inputs.public_key.n": {
            "dest": "N",
            "transform": transform_0x
        },
        "inputs.salt_length": "Salt length",
        "debug_information.M prime": "M prime",
        "debug_information.DB": "DB",
        "debug_information.EM": "EM",
        "debug_information.private_key.dp": "DP",
        "debug_information.private_key.dq": "DQ",
        "debug_information.private_key.qinv": "QINV",
        "debug_information.private_key.d": "D"
    }

    @staticmethod
    def file_filter(filename):
        return re.match(r"^rsa_pss-correct", filename)

    @staticmethod
    def header_from_filename_and_test(filename, test_data):
        sha = SHA_MAP[filename.replace(".json", "").split("-")[-1]]
        salt_length = test_data["inputs"]["salt_length"]
        # Check p11_mechanism.cpp
        return f"[EMSA4({sha},MGF1,{salt_length})]"


class EciesTestType(TestType):
    sogis_kats_folder = "kem"
    botan_test_data_folder = "pubkey/ecies_sogis"
    data_keys_mapping = {
        "inputs.point_compression": {
            "dest": "format",
            "transform": transform_ec_fmt,
        },
        "group.p": "p",
        "group.a": "a",
        "group.b": "b",
        "group.mu": "mu",
        "group.nu": "nu",
        "group.G.x": "gx",
        "group.G.y": "gy",
        "public_key.H.x": "hx",
        "public_key.H.y": "hy",
        "private_key.x": "x",
        "inputs.r": "r",
        "inputs.Keylen": "Keylen",
        "inputs.CofactorMode": {
            "dest": "CofactorMode",
            "transform": int2bool_str,
        },
        "inputs.OldCofactorMode": {
            "dest": "OldCofactorMode",
            "transform": int2bool_str,
        },
        "inputs.SingleHashMode": {
            "dest": "SingleHashMode",
            "transform": int2bool_str,
        },
        "outputs.C0": "C0",
        "outputs.key": "K",
    }

    comment_keys_mapping = {
        "debug_information.test_description": "Description",
    }

    @staticmethod
    def file_filter(filename):
        return filename.startswith("ecies_kem-group_ec")


class DRBGTestType(TestType):
    sogis_kats_folder = "drbg"
    botan_test_data_folder = "rng_sogis"
    data_keys_mapping = {
        "inputs.EntropyInput": "EntropyInput",
        "inputs.Nonce": "Nonce",
        "inputs.PersonalizationString": "PersonalizationString",
        "inputs.AdditionalInput_1": {
            "dest": "AdditionalInput_1",
            "optional": True,
        },
        "inputs.AdditionalInput_2": {
            "dest": "AdditionalInput_2",
            "optional": True,
        },
        "inputs.EntropyInputReseed": {
            "dest": "EntropyInputReseed",
            "optional": True,
        },
        "inputs.AdditionalInputReseed": {
            "dest": "AdditionalInputReseed",
            "optional": True,
        },
        "inputs.EntropyInputPR_1": {
            "dest": "EntropyInputPR_1",
            "optional": True,
        },
        "inputs.EntropyInputPR_2": {
            "dest": "EntropyInputPR_2",
            "optional": True,
        },
        "outputs.ReturnedBits": "ReturnedBits",
    }

    comment_keys_mapping = {
        "debug_information.test_description": "Description",
    }

    @staticmethod
    def file_filter(filename):
        return filename.startswith("drbg-hmac")

    @staticmethod
    def header_from_filename(filename):
        sha_str = filename.replace(".json", "").split("-")[-1]
        sha = SHA_MAP[sha_str]
        return f"[{sha}]"

    @staticmethod
    def global_params_from_filename(filename):
        mode = filename.replace(".json", "").split("-")[-2]
        return [f"Mode = {mode}"]


class RSAOAEPTestType(TestType):
    sogis_kats_folder = "asymmetric-encryption"
    botan_test_data_folder = "pubkey/rsa_encdec_sogis"
    data_keys_mapping = {
        "debug_information.public_key.e": {
            "dest": "E",
            "transform": transform_0x
        },
        "inputs.private_key.p": {
            "dest": "P",
            "transform": transform_0x
        },
        "inputs.private_key.q": {
            "dest": "Q",
            "transform": transform_0x
        },
        "debug_information.seed": {
            "dest": "Nonce",
            "optional": True
        },
        "outputs": {
            "dest": "Msg",
            "transform": parse_output_asymmetric
        },
        "inputs.ciphertext": "Ciphertext"
    }

    comment_keys_mapping = {
        "debug_information.test_description": "Description",
        "inputs.private_key.d": "D",
        "inputs.private_key.dp": "DP",
        "inputs.private_key.dq": "DQ",
        "inputs.private_key.qinv": "QINV",
        "inputs.private_key.n": "N",
        "debug_information.DB": {
            "dest": "DB",
            "optional": True
        },
        "debug_information.EM": "EM"
    }

    @staticmethod
    def file_filter(filename):
        return "rsa_oaep" in filename

    @staticmethod
    def global_params_from_filename(filename):
        if "-correct" in filename:
            return ["Valid = 1"]
        else:
            return ["Valid = 0"]

    @staticmethod
    def header_from_filename_and_test(filename, test_data):
        split_filename = filename.replace(".json", "").split("-")
        sha_str = split_filename[-1]
        sha = SHA_MAP[sha_str]
        # Check p11_mechanism.cpp
        label = hex2ascii(test_data["inputs"]["label"])
        if label:
            return f"[OAEP({sha},MGF1({sha}),{label})]"
        else:
            return f"[OAEP({sha})]"


class RSAPKCSTestType(TestType):
    sogis_kats_folder = "asymmetric-encryption"
    botan_test_data_folder = "pubkey/rsa_encdec_sogis"
    data_keys_mapping = {
        "debug_information.public_key.e": {
            "dest": "E",
            "transform": transform_0x
        },
        "inputs.private_key.p": {
            "dest": "P",
            "transform": transform_0x
        },
        "inputs.private_key.q": {
            "dest": "Q",
            "transform": transform_0x
        },
        "debug_information.EM": {
            "dest": "Nonce",
            "transform": get_PS_from_EM,
            "aux_msg": "outputs",
            "aux_transform": parse_output_asymmetric
        },
        "outputs": {
            "dest": "Msg",
            "transform": parse_output_asymmetric
        },
        "inputs.ciphertext": "Ciphertext"
    }

    comment_keys_mapping = {
        "debug_information.test_description": "Description",
        "inputs.private_key.d": "D",
        "inputs.private_key.dp": "DP",
        "inputs.private_key.dq": "DQ",
        "inputs.private_key.qinv": "QINV",
        "inputs.private_key.n": "N",
        "debug_information.EM": "EM",
    }

    @staticmethod
    def file_filter(filename):
        return "rsa_pkcs1v1_5" in filename

    @staticmethod
    def header_from_filename(filename):
        # p11_mechanism.cpp
        return f"[EME-PKCS1-v1_5]"

    @staticmethod
    def global_params_from_filename(filename):
        if "-correct" in filename:
            return ["Valid = 1"]
        else:
            return ["Valid = 0"]


# MAIN #

def main(args):
    override = True
    to_botan = True
    multiple_json_to_vec(test_type=SymmetricEncryptionModeTestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=SymmetricEncryptionStreamTestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=ShaTestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=AEADTestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=HKDFTestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=PBKDFTestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=XTSTestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=MACTestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=HMACTestType, override=override, to_botan=to_botan)

    multiple_json_to_vec(test_type=SignatureDSATestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=SignatureECDSATestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=SignatureECGDSATestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=SignatureECKCDSATestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=SignatureRSAPKCS1TestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=SignatureRSAPSSTestType, override=override, to_botan=to_botan)

    multiple_json_to_vec(test_type=SignatureGenDSATestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=SignatureGenECDSATestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=SignatureGenECGDSATestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=SignatureGenECKCDSATestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=SignatureGenRSAPKCS1TestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=SignatureGenRSAPSSTestType, override=override, to_botan=to_botan)

    multiple_json_to_vec(test_type=EciesTestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=DRBGTestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=RSAOAEPTestType, override=override, to_botan=to_botan)
    multiple_json_to_vec(test_type=RSAPKCSTestType, override=override, to_botan=to_botan)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Convert json KATs to Botan .vec")
    
    parser.add_argument("--input", default="KATs")
    parser.add_argument("--output", default="KATs_botan_sogis")
    args = parser.parse_args()
    KATS_BASE_PATH = Path(args.input)
    BOTAN_TESTS_DATA_PATH = Path(args.output)

    BOTAN_TESTS_DATA_PATH.mkdir(parents=True, exist_ok=True)

    main(sys.argv)
