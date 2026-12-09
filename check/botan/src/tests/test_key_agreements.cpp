/*
* (C) 2021 dC_CiberSec (equipo desarollo Botan-CCN) <botan-ccn@dccibersec.com>
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"

#if defined(BOTAN_HAS_ECDH)
    #include <botan/ecdh.h>
#endif

#if defined(BOTAN_HAS_ECC_PUBLIC_KEY_CRYPTO)
  #include <botan/ecc_key.h>
#endif

#if defined(BOTAN_HAS_SP800_56A)
    #include <botan/internal/sp800_56a.h>
#endif

#if defined(BOTAN_HAS_MAC)
   #include <botan/mac.h>
#endif

#if defined(BOTAN_HAS_PROCESSOR_RNG)
   #include <botan/processor_rng.h>
#endif

#if defined(BOTAN_HAS_PUBLIC_KEY_CRYPTO)
    #include <botan/pk_algs.h>
    #include <botan/ber_dec.h>
    #include <botan/kdf.h>
    #include <botan/pubkey.h>
#endif

#if defined(BOTAN_HAS_HEX_CODEC)
   #include <botan/hex.h>
#endif

#include <string>
#include <sstream>
#include <iostream>
#include <iomanip>
#include <iterator>

#if defined(BOTAN_HAS_ECDH) && defined(BOTAN_HAS_ECC_PUBLIC_KEY_CRYPTO) \
&& defined(BOTAN_HAS_SP800_56A) && defined(BOTAN_HAS_MAC) && defined(BOTAN_HAS_PROCESSOR_RNG) \
&& defined(BOTAN_HAS_PUBLIC_KEY_CRYPTO) && defined(BOTAN_HAS_HEX_CODEC)

namespace Botan_Tests
{
    namespace
    {
        /**
         * This test basically is the same as the botan ECDH base test. 
         * It was used to observe the behaviour of the internal parameters,
         * and validate the inner workings of the ECC CDH functionality.
         */
        class ECC_CDH_KAT_Tests_Botan final : public Text_Based_Test
        {
        public:
            ECC_CDH_KAT_Tests_Botan()
                : Text_Based_Test(
                    "pubkey/ecdh.vec",
                    "Secret,CounterKey,K",
                    "KDF") {}

            std::unique_ptr<Botan::Private_Key> load_our_key(const std::string &group_id,
                                                             const VarMap &vars)
            {
                Botan::EC_Group group(group_id);
                const Botan::BigInt secret = vars.get_req_bn("Secret");
                std::unique_ptr<Botan::Private_Key> key(new Botan::ECDH_PrivateKey(Test::rng(), group, secret));
                return key;
            }

            std::vector<uint8_t> load_their_key(const VarMap &vars)
            {
                return vars.get_req_bin("CounterKey");
            }

            Test::Result run_one_test(const std::string &curve_name, const VarMap &vars) override
            {
                const std::vector<uint8_t> shared = vars.get_req_bin("K");
                const std::string kdf = vars.get_opt_str("KDF", "Raw");

                Test::Result result(kdf + " " + curve_name + " key agreement");
                
                // Load the keys
                std::unique_ptr<Botan::Private_Key> privkey = load_our_key(curve_name, vars);
                const std::vector<uint8_t> pubkey = load_their_key(vars);

                // Set-up the ECC CDH "kas" component
                std::unique_ptr<Botan::PK_Key_Agreement> kas;
                kas.reset(new Botan::PK_Key_Agreement(*privkey, Test::rng(), kdf));

                // The public key is encoded as a Octet-String to Elliptic Curve Point
                // As defined in 2.3.4 Octet-String-to-Elliptic-Curve-Point Conversion
                // of the SEC 1: Elliptic Curve Cryptography standard.
                // https://www.secg.org/sec1-v2.pdf
                // We can restore the original QCAVSx QCAVSy points of the ECC CDH CAVS test to verify this.
                /*
                Botan::EC_Group group(curve_name);
                Botan::EC_Point publicpoint = group.OS2ECP(load_their_key(vars));
                std::cout << "get_x: " + publicpoint.get_x().to_hex_string() + "\r\n";
                std::cout << "get_y: " + publicpoint.get_y().to_hex_string() + "\r\n";
                */

                // Perform the ECC CDH computation
                auto derived_key = kas->derive_key(0, pubkey).bits_of();

                // Check that the Z is equivalent to the one obtained on the file.
                result.test_eq("agreement", derived_key, shared);

                return result;
            }
        };

        class ECC_CDH_KAT_Tests final : public Text_Based_Test
        {
        public:
            ECC_CDH_KAT_Tests()
                : Text_Based_Test(
                      "pubkey/KAS_ECC_CDH_PrimitiveTest.vec",
                      "QCAVSx,QCAVSy,dIUT,ZIUT",
                      "COUNT,QIUTx,QIUTy") {}

            std::unique_ptr<Botan::Private_Key> load_our_key(const std::string &group_id,
                                                             const VarMap &vars)
            {
                Botan::EC_Group group(group_id);
                const Botan::BigInt secret = Botan::BigInt("0x" + vars.get_req_str("dIUT"));
                std::unique_ptr<Botan::Private_Key> key(new Botan::ECDH_PrivateKey(Test::rng(), group, secret));
                return key;
            }

            std::vector<uint8_t> load_their_key(const std::string &group_id, const VarMap &vars)
            {
                // We need to convert the (Qx,Qy) values into a EC_Point
                Botan::BigInt Qx = Botan::BigInt("0x" + vars.get_req_str("QCAVSx"));
                Botan::BigInt Qy = Botan::BigInt("0x" + vars.get_req_str("QCAVSy"));
                Botan::EC_Group group(group_id);
                Botan::EC_Point publicpoint = Botan::EC_Point(group.get_base_point().get_curve(), Qx, Qy);
                // Once converted into a point, we need to generate the Octet-String representation.
                return publicpoint.encode(Botan::EC_Point_Format::Uncompressed);
            }

            Test::Result run_one_test(const std::string &tag_name, const VarMap &vars) override
            {
                const std::vector<uint8_t> Z = vars.get_req_bin("ZIUT");
                const std::string kdf = "Raw";
                std::string curve_name;

                // Internally map the algorithm name to the recognizable format.
                if (tag_name == "P-192"){
                    curve_name = "secp192r1";
                } else if (tag_name == "P-224"){
                    curve_name = "secp224r1";
                } else if (tag_name == "P-256"){
                    curve_name = "secp256r1";
                } else if (tag_name == "P-384"){
                    curve_name = "secp384r1";
                } else if (tag_name == "P-521"){
                    curve_name = "secp521r1";
                }

                Test::Result result("SP 800-56A R3 - ECC CDH "  + tag_name + " key agreement");
                // Load the keys
                std::unique_ptr<Botan::Private_Key> privkey = load_our_key(curve_name, vars);
                const std::vector<uint8_t> pubkey = load_their_key(curve_name, vars);
                
                // Set-up the ECC CDH "kas" component
                std::unique_ptr<Botan::PK_Key_Agreement> kas;
                kas.reset(new Botan::PK_Key_Agreement(*privkey, Test::rng(), kdf));

                // Perform the ECC CDH computation
                auto derived_key = kas->derive_key(0, pubkey).bits_of();

                // Check that the Z is equivalent to the one obtained on the file.
                result.test_eq("agreement", derived_key, Z);
                return result;
            }
        };

        BOTAN_REGISTER_TEST("pubkey", "ECC_CDH_kat", ECC_CDH_KAT_Tests);
        BOTAN_REGISTER_TEST("pubkey", "ECC_CDH_kat_botan", ECC_CDH_KAT_Tests_Botan);

        class KAS_Validity_Test_ECCFullUnified_KDFConcat_NOKC final : public Text_Based_Test
        {
        public:
            KAS_Validity_Test_ECCFullUnified_KDFConcat_NOKC()
                : Text_Based_Test(
                      "pubkey/KASValidityTest_ECCFullUnified_KDFConcat_NOKC_all_2014_2016.vec",
                      "dsCAVS,QsCAVSx,QsCAVSy,deCAVS,QeCAVSx,QeCAVSy,dsIUT,QsIUTx,QsIUTy,deIUT,QeIUTx,QeIUTy,Z,Nonce,OI,CAVSTag,MacData,DKM,Result",
                      "COUNT") {}

            std::unique_ptr<Botan::Private_Key> load_private(const std::string &group_id,
                                                             const VarMap &vars,
                                                             const std::string &varname)
            {
                Botan::EC_Group group(group_id);
                const Botan::BigInt secret = Botan::BigInt("0x" + vars.get_req_str(varname));
                std::unique_ptr<Botan::Private_Key> key(new Botan::ECDH_PrivateKey(Test::rng(), group, secret));
                return key;
            }

            std::vector<uint8_t> load_public(const std::string &group_id, const VarMap &vars, const std::string &varname)
            {
                // We need to convert the (Qx,Qy) values into a EC_Point
                Botan::BigInt Qx = Botan::BigInt("0x" + vars.get_req_str(varname+"x"));
                Botan::BigInt Qy = Botan::BigInt("0x" + vars.get_req_str(varname+"y"));
                Botan::EC_Group group(group_id);
                Botan::EC_Point publicpoint = Botan::EC_Point(group.get_base_point().get_curve(), Qx, Qy);
                if (!publicpoint.on_the_curve() || publicpoint.is_zero()){
                    throw Botan::Decoding_Error("Point was not on the curve");
                }
                // Once converted into a point, we need to generate the Octet-String representation.
                return publicpoint.encode(Botan::EC_Point_Format::Uncompressed);
            }

            // Code from https://stackoverflow.com/questions/236129/how-do-i-iterate-over-the-words-of-a-string
            // Evan Teran - https://stackoverflow.com/users/13430
            template <typename Out>
            void split(const std::string &s, char delim, Out result) {
                std::istringstream iss(s);
                std::string item;
                while (std::getline(iss, item, delim)) {
                    *result++ = item;
                }
            }

            std::vector<std::string> split(const std::string &s, char delim) {
                std::vector<std::string> elems;
                split(s, delim, std::back_inserter(elems));
                return elems;
            }
            // End external code

            Test::Result run_one_test(const std::string &tag_name, const VarMap &vars) override
            {
                const std::vector<uint8_t> Z = vars.get_req_bin("Z");
                const std::vector<uint8_t> test_DKM = vars.get_req_bin("DKM");
                const std::vector<uint8_t> OI = vars.get_req_bin("OI");
                const std::string OI_str(OI.begin(), OI.end());
                const std::string kdf_name = "Raw";
                std::string curve_name;
                std::string HMAC_name;
                std::string hash_name;
                int HMACKeySize = 0;
                int HMACTagSize = 0;
                const std::string test_result = vars.get_req_str("Result");

                std::vector<uint8_t> MacData = vars.get_req_bin("MacData");
                std::vector<uint8_t> CAVSTag = vars.get_req_bin("CAVSTag");

                /*
                    Unfortunately, some configuration details are backed-in, 
                    as parsing this would be too much of a hassle for a dead format anyways.
                    [EB]
                        [Curve selected:  P-224]
                        [SHA(s) supported (Used in the KDF function):  SHA224 SHA256 SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA512]
                        [HMACKeySize(in bits):  112]
                        [HMAC Tag length(in bits):  112]

                    [EC]
                        [Curve selected:  P-256]
                        [SHA(s) supported (Used in the KDF function):  SHA256 SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA512]
                        [HMACKeySize(in bits):  128]
                        [HMAC Tag length(in bits):  64]

                    [ED]
                        [Curve selected:  P-384]
                        [SHA(s) supported (Used in the KDF function):  SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA384]
                        [HMACKeySize(in bits):  192]
                        [HMAC Tag length(in bits):  192]

                    [EE]
                        [Curve selected:  P-521]
                        [SHA(s) supported (Used in the KDF function): SHA512
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA512]
                        [HMACKeySize(in bits):  256]
                        [HMAC Tag length(in bits):  256]
                */

                // Internally map the algorithm name to the recognizable format.
                if (tag_name.rfind("EB") == 0){
                    curve_name = "secp224r1";
                    HMAC_name = "HMAC(SHA-512)";
                    HMACKeySize = 112/8;
                    HMACTagSize = 112/8;
                } else if (tag_name.rfind("EC") == 0){
                    curve_name = "secp256r1";
                    HMAC_name = "HMAC(SHA-512)";
                    HMACKeySize = 128/8;
                    HMACTagSize = 64/8;
                } else if (tag_name.rfind("ED") == 0){
                    curve_name = "secp384r1";
                    HMAC_name = "HMAC(SHA-384)";
                    HMACKeySize = 192/8;
                    HMACTagSize = 192/8;
                } else if (tag_name.rfind("EE") == 0){
                    curve_name = "secp521r1";
                    HMAC_name = "HMAC(SHA-512)";
                    HMACKeySize = 256/8;
                    HMACTagSize = 256/8;
                }
                std::vector<std::string> str_split = split(tag_name, ' ');
                hash_name = str_split[2];
                if (hash_name == "SHA224"){
                    hash_name = "SHA-224";
                } else if (hash_name == "SHA256"){
                    hash_name = "SHA-256";
                } else if (hash_name == "SHA384"){
                    hash_name = "SHA-384";
                } else if (hash_name == "SHA512"){
                    hash_name = "SHA-512";
                }

                Test::Result result("SP 800-56A R3 - ECC FullUnified KDFConcat Validity (No Key Confirmation) "  + tag_name);

                // Load the private and public key data for U and V
                // (realistically, only one of the sides should be calculated, as based on the CAVP test file name
                // (resp - init (Remember that those values were renamed to U and V))but as we have all the data, 
                // we can fully validate it.) This gives us more test vectors, literally for free.
                // This performs a minor form of PKV (Public Key Verification)

                // Remember: CAVS is U and IUT is V (not that it matters, but it should be consistent)
                // TODO: Check that the validation of the public components is the same than on SP 800-56Ar3
                std::unique_ptr<Botan::Private_Key> privkey_CAVS_static;
                std::vector<uint8_t> pubkey_CAVS_static;
                std::unique_ptr<Botan::Private_Key> privkey_CAVS_ephemeral;
                std::vector<uint8_t> pubkey_CAVS_ephemeral;
                std::unique_ptr<Botan::Private_Key> privkey_IUT_static;
                std::vector<uint8_t> pubkey_IUT_static;
                std::unique_ptr<Botan::Private_Key> privkey_IUT_ephemeral;
                std::vector<uint8_t> pubkey_IUT_ephemeral;
                try {
                    privkey_CAVS_static = load_private(curve_name, vars, "dsCAVS");
                    pubkey_CAVS_static = load_public(curve_name, vars, "QsCAVS");
                } catch (Botan::Exception e){
                    if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                        if (test_result == "F (1 - CAVS's Static public key X fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Static public key X fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                        if (test_result == "F (2 - CAVS's Static public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Static public key Y fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Point was not on the curve", 26) || !strncmp(e.what(), "Cannot convert zero point to affine", 35)){
                        if (test_result == "F (1 - CAVS's Static public key X fails PKV 5.6.2.5)" || 
                                           "F (2 - CAVS's Static public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Static public key fails PKV, but expected the following output: "+test_result);
                        }
                    }
                    return result;
                }
                try {
                    privkey_CAVS_ephemeral = load_private(curve_name, vars, "deCAVS");
                    pubkey_CAVS_ephemeral = load_public(curve_name, vars, "QeCAVS");
                } catch (Botan::Exception e){
                    if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                        if (test_result == "F (3 - CAVS's Ephemeral public key X fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Ephemeral public key X fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                        if (test_result == "F (4 - CAVS's Ephemeral public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Ephemeral public key Y fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Point was not on the curve", 26)){
                        if (test_result == "F (3 - CAVS's Ephemeral public key X fails PKV 5.6.2.5)" || 
                                           "F (4 - CAVS's Ephemeral public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Ephemeral public key fails PKV, but expected the following output: "+test_result);
                        }
                    }
                    return result;
                }
                try {
                    privkey_IUT_static = load_private(curve_name, vars, "dsIUT");
                    pubkey_IUT_static = load_public(curve_name, vars, "QsIUT");
                } catch (Botan::Exception e){
                    if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                        if (test_result == "F (5 - IUT's Static public key X fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("IUT's Static public key X fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                        if (test_result == "F (6 - IUT's Static public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("IUT's Static public key Y fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Point was not on the curve", 26)){
                        if (test_result == "F (5 - IUT's Static public key X fails PKV 5.6.2.5)" || 
                                           "F (6 - IUT's Static public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("IUT's Static public key fails PKV, but expected the following output: "+test_result);
                        }
                    }
                    return result;
                }

                privkey_IUT_ephemeral = load_private(curve_name, vars, "deIUT");
                pubkey_IUT_ephemeral = load_public(curve_name, vars, "QeIUT");


                std::unique_ptr<Botan::PK_Key_Agreement> kas;

                // Calculate Zs (From CAVS (U) side)
                kas.reset(new Botan::PK_Key_Agreement(*privkey_CAVS_static, Test::rng(), kdf_name));
                Botan::secure_vector<uint8_t> Zs_U = kas->derive_key(0, pubkey_IUT_static).bits_of();

                // Calculate Zs (From IUT (V) side)
                kas.reset(new Botan::PK_Key_Agreement(*privkey_IUT_static, Test::rng(), kdf_name));
                Botan::secure_vector<uint8_t> Zs_V = kas->derive_key(0, pubkey_CAVS_static).bits_of();

                // Calculate Ze (From CAVS (U) side)
                kas.reset(new Botan::PK_Key_Agreement(*privkey_CAVS_ephemeral, Test::rng(), kdf_name));
                Botan::secure_vector<uint8_t> Ze_U = kas->derive_key(0, pubkey_IUT_ephemeral).bits_of();

                // Calculate Ze (From IUT (V) side)
                kas.reset(new Botan::PK_Key_Agreement(*privkey_IUT_ephemeral, Test::rng(), kdf_name));
                Botan::secure_vector<uint8_t> Ze_V = kas->derive_key(0, pubkey_CAVS_ephemeral).bits_of();

                // Z = Ze || Zs (From CAVS (U) side)
                Botan::secure_vector<uint8_t> Z_U;
                Z_U.insert( Z_U.end(), Ze_U.begin(), Ze_U.end() );
                Z_U.insert( Z_U.end(), Zs_U.begin(), Zs_U.end() );

                // Z = Ze || Zs (From IUT (V) side)
                Botan::secure_vector<uint8_t> Z_V;
                Z_V.insert( Z_V.end(), Ze_V.begin(), Ze_V.end() );
                Z_V.insert( Z_V.end(), Zs_V.begin(), Zs_V.end() );

                //We need to transform Z securevector in vector to compare them
                std::vector<uint8_t> Z_Uvec(Z_U.begin(), Z_U.end());
                std::vector<uint8_t> Z_Vvec(Z_V.begin(), Z_V.end());
                
                // The calculated Z_U must match Z, and Z_V must match Z (So Z_U == Z_V)
                if (!((Z == Z_Uvec) && (Z == Z_Vvec))){
                    // There was a disagreement on the Z!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (7 - IUT's Static private key d changed-prikey validity)" || test_result == "F (8 - Z changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("Z changed, but expected the following output: "+test_result);
                        result.test_eq("Z_U agreement", Z, Z_U);
                        result.test_eq("Z_V agreement", Z, Z_V);
                    }
                    return result;
                }

                // Use the KDF to derive the secret value.
                std::unique_ptr<Botan::KDF> kdf(Botan::SP800_56A_Hash::create("SP800-56A("+hash_name+")"));
                Botan::secure_vector<uint8_t> DKM = kdf->derive_key(HMACKeySize, Z_U, "", OI_str);

                std::vector<uint8_t> DKMvec(DKM.begin(), DKM.end());
                // DKM must match the test DKM
                if (!(DKMvec == test_DKM)){
                    // There was a disagreement on the DKM!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (9 - DKM changed )" || test_result == "F (10 - OI changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("DKM changed, but expected the following output: "+test_result);
                        result.test_eq("DKM agreement", DKM, test_DKM);
                    }
                    return result;
                }

                // Use the DKM as the HMAC key, and set the HMAC data to be MacData (The "Standard Test Message" + OI(OtherInfo/FixedInfo))
                Botan::secure_vector<uint8_t> IUTTag;
                std::unique_ptr<Botan::MessageAuthenticationCode> m_mac(Botan::MessageAuthenticationCode::create_or_throw(HMAC_name));
                m_mac->set_key(DKM);
                m_mac->update(MacData);
                IUTTag = m_mac->final();
                // Truncate the result to the specified HMACTagSize (a KASVS requirement, there should be no real reason to do this)
                IUTTag.resize(HMACTagSize);

                std::vector<uint8_t> IUTTagvec(IUTTag.begin(), IUTTag.end());

                if (!(IUTTagvec == CAVSTag)){
                    // There was a disagreement on the Tag!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (11 - MACData changed )" || test_result == "F (12 - Tag changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("CAVSTag/IUTTag changed, but expected the following output: "+test_result);
                        result.test_eq("HMAC Tag agreement", IUTTag, CAVSTag);
                    }
                    return result;
                }

                result.test_eq("HMAC Tag agreement", IUTTag, CAVSTag); // The calculated IUTTag must match the CAVSTag
                return result;
            }
        };
        BOTAN_REGISTER_TEST("pubkey", "KAS_ECC_FUM_NOKC", KAS_Validity_Test_ECCFullUnified_KDFConcat_NOKC);




        class KAS_Validity_Test_ECCFullUnified_KDFConcat_KC final : public Text_Based_Test
        {
        public:
            KAS_Validity_Test_ECCFullUnified_KDFConcat_KC()
                : Text_Based_Test(
                      "pubkey/KASValidityTest_ECCFullUnified_KDFConcat_KC_all_2014_2016.vec",
                      "dsCAVS,QsCAVSx,QsCAVSy,deCAVS,QeCAVSx,QeCAVSy,dsIUT,QsIUTx,QsIUTy,deIUT,QeIUTx,QeIUTy,Z,OI,CAVSTag,MacData,DKM,Result",
                      "COUNT") {}

            std::unique_ptr<Botan::Private_Key> load_private(const std::string &group_id,
                                                             const VarMap &vars,
                                                             const std::string &varname)
            {
                Botan::EC_Group group(group_id);
                const Botan::BigInt secret = Botan::BigInt("0x" + vars.get_req_str(varname));
                std::unique_ptr<Botan::Private_Key> key(new Botan::ECDH_PrivateKey(Test::rng(), group, secret));
                return key;
            }

            std::vector<uint8_t> load_public(const std::string &group_id, const VarMap &vars, const std::string &varname)
            {
                // We need to convert the (Qx,Qy) values into a EC_Point
                Botan::BigInt Qx = Botan::BigInt("0x" + vars.get_req_str(varname+"x"));
                Botan::BigInt Qy = Botan::BigInt("0x" + vars.get_req_str(varname+"y"));
                Botan::EC_Group group(group_id);
                Botan::EC_Point publicpoint = Botan::EC_Point(group.get_base_point().get_curve(), Qx, Qy);
                if (!publicpoint.on_the_curve() || publicpoint.is_zero()){
                    throw Botan::Decoding_Error("Point was not on the curve");
                }
                // Once converted into a point, we need to generate the Octet-String representation.
                return publicpoint.encode(Botan::EC_Point_Format::Uncompressed);
            }

            // Code from https://stackoverflow.com/questions/236129/how-do-i-iterate-over-the-words-of-a-string
            // Evan Teran - https://stackoverflow.com/users/13430
            template <typename Out>
            void split(const std::string &s, char delim, Out result) {
                std::istringstream iss(s);
                std::string item;
                while (std::getline(iss, item, delim)) {
                    *result++ = item;
                }
            }

            std::vector<std::string> split(const std::string &s, char delim) {
                std::vector<std::string> elems;
                split(s, delim, std::back_inserter(elems));
                return elems;
            }
            // End external code

            Test::Result run_one_test(const std::string &tag_name, const VarMap &vars) override
            {
                const std::vector<uint8_t> Z = vars.get_req_bin("Z");
                const std::vector<uint8_t> test_DKM = vars.get_req_bin("DKM");
                const std::vector<uint8_t> OI = vars.get_req_bin("OI");
                const std::string OI_str(OI.begin(), OI.end());
                const std::string kdf_name = "Raw";
                std::string curve_name;
                std::string HMAC_name;
                std::string hash_name;
                int HMACKeySize = 0;
                int HMACTagSize = 0;
                const std::string test_result = vars.get_req_str("Result");

                std::vector<uint8_t> MacData = vars.get_req_bin("MacData");
                std::vector<uint8_t> CAVSTag = vars.get_req_bin("CAVSTag");

                /*
                    Unfortunately, some configuration details are backed-in, 
                    as parsing this would be too much of a hassle for a dead format anyways.
                    [EB]
                        [Curve selected:  P-224]
                        [SHA(s) supported (for use in the KDF function):  SHA224 SHA256 SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA224 SHA256 SHA384 SHA512]
                        [HMACKeySize(in bits): 112]
                        [HMAC Tag length(in bits): 64]

                    [EC]
                        [Curve selected:  P-256]
                        [SHA(s) supported (for use in the KDF function):  SHA256 SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA256 SHA384 SHA512]
                        [HMACKeySize(in bits): 128]
                        [HMAC Tag length(in bits): 64]


                    [ED]
                        [Curve selected:  P-384]
                        [SHA(s) supported (for use in the KDF function):  SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA384 SHA512]
                        [HMACKeySize(in bits):  192]
                        [HMAC Tag length(in bits):  192]


                    [EE]
                        [Curve selected:  P-521]
                        [SHA(s) supported (for use in the KDF function):  SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA512]
                        [HMACKeySize(in bits):  256]
                        [HMAC Tag length(in bits):  256]

                    [EB - SHA224 HMAC SHA224]

                */

                // Internally map the algorithm name to the recognizable format.
                if (tag_name.rfind("EB") == 0){
                    curve_name = "secp224r1";
                    HMACKeySize = 112/8;
                    HMACTagSize = 64/8;
                } else if (tag_name.rfind("EC") == 0){
                    curve_name = "secp256r1";
                    HMACKeySize = 128/8;
                    HMACTagSize = 64/8;
                } else if (tag_name.rfind("ED") == 0){
                    curve_name = "secp384r1";
                    HMACKeySize = 192/8;
                    HMACTagSize = 192/8;
                } else if (tag_name.rfind("EE") == 0){
                    curve_name = "secp521r1";
                    HMACKeySize = 256/8;
                    HMACTagSize = 256/8;
                } else if (tag_name.rfind("FA") == 0){
                    curve_name = "brainpool256r1";
                    HMACKeySize = 128/8;
                    HMACTagSize = 64/8;
                } else if (tag_name.rfind("FB") == 0){
                    curve_name = "brainpool384r1";
                    HMACKeySize = 192/8;
                    HMACTagSize = 192/8;
                } else if (tag_name.rfind("FC") == 0){
                    curve_name = "brainpool512r1";
                    HMACKeySize = 256/8;
                    HMACTagSize = 256/8;
                }
                std::vector<std::string> str_split = split(tag_name, ' ');
                hash_name = str_split[2];
                if (hash_name == "SHA224"){
                    hash_name = "SHA-224";
                } else if (hash_name == "SHA256"){
                    hash_name = "SHA-256";
                } else if (hash_name == "SHA384"){
                    hash_name = "SHA-384";
                } else if (hash_name == "SHA512"){
                    hash_name = "SHA-512";
                }

                HMAC_name = str_split[4];
                if (HMAC_name == "SHA224"){
                    HMAC_name = "HMAC(SHA-224)";
                } else if (HMAC_name == "SHA256"){
                    HMAC_name = "HMAC(SHA-256)";
                } else if (HMAC_name == "SHA384"){
                    HMAC_name = "HMAC(SHA-384)";
                } else if (HMAC_name == "SHA512"){
                    HMAC_name = "HMAC(SHA-512)";
                }

                Test::Result result("SP 800-56A R3 - ECC FullUnified KDFConcat Validity (With Key Confirmation) "  + tag_name + " key agreement");

                // Load the private and public key data for U and V
                // (realistically, only one of the sides should be calculated, as based on the CAVP test file name
                // (resp - init (Remember that those values were renamed to U and V))but as we have all the data, 
                // we can fully validate it.) This gives us more test vectors, literally for free.
                // This performs a minor form of PKV (Public Key Verification)

                // Remember: CAVS is U and IUT is V (not that it matters, but it should be consistent)
                // TODO: Check that the validation of the public components is the same than on SP 800-56Ar3
                std::unique_ptr<Botan::Private_Key> privkey_CAVS_static;
                std::vector<uint8_t> pubkey_CAVS_static;
                std::unique_ptr<Botan::Private_Key> privkey_CAVS_ephemeral;
                std::vector<uint8_t> pubkey_CAVS_ephemeral;
                std::unique_ptr<Botan::Private_Key> privkey_IUT_static;
                std::vector<uint8_t> pubkey_IUT_static;
                std::unique_ptr<Botan::Private_Key> privkey_IUT_ephemeral;
                std::vector<uint8_t> pubkey_IUT_ephemeral;
                try {
                    privkey_CAVS_static = load_private(curve_name, vars, "dsCAVS");
                    pubkey_CAVS_static = load_public(curve_name, vars, "QsCAVS");
                } catch (Botan::Exception e){
                    if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                        if (test_result == "F (1 - CAVS's Static public key X fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Static public key X fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                        if (test_result == "F (2 - CAVS's Static public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Static public key Y fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Point was not on the curve", 26) || !strncmp(e.what(), "Cannot convert zero point to affine", 35)){
                        if (test_result == "F (1 - CAVS's Static public key X fails PKV 5.6.2.5)" || 
                                           "F (2 - CAVS's Static public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Static public key fails PKV, but expected the following output: "+test_result);
                        }
                    }
                    return result;
                }
                try {
                    privkey_CAVS_ephemeral = load_private(curve_name, vars, "deCAVS");
                    pubkey_CAVS_ephemeral = load_public(curve_name, vars, "QeCAVS");
                } catch (Botan::Exception e){
                    if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                        if (test_result == "F (3 - CAVS's Ephemeral public key X fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Ephemeral public key X fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                        if (test_result == "F (4 - CAVS's Ephemeral public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Ephemeral public key Y fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Point was not on the curve", 26)){
                        if (test_result == "F (3 - CAVS's Ephemeral public key X fails PKV 5.6.2.5)" || 
                                           "F (4 - CAVS's Ephemeral public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Ephemeral public key fails PKV, but expected the following output: "+test_result);
                        }
                    }
                    return result;
                }
                try {
                    privkey_IUT_static = load_private(curve_name, vars, "dsIUT");
                    pubkey_IUT_static = load_public(curve_name, vars, "QsIUT");
                } catch (Botan::Exception e){
                    if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                        if (test_result == "F (5 - IUT's Static public key X fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("IUT's Static public key X fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                        if (test_result == "F (6 - IUT's Static public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("IUT's Static public key Y fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Point was not on the curve", 26)){
                        if (test_result == "F (5 - IUT's Static public key X fails PKV 5.6.2.5)" || 
                                           "F (6 - IUT's Static public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("IUT's Ephemeral public key fails PKV, but expected the following output: "+test_result);
                        }
                    }
                    return result;
                }

                privkey_IUT_ephemeral = load_private(curve_name, vars, "deIUT");
                pubkey_IUT_ephemeral = load_public(curve_name, vars, "QeIUT");


                std::unique_ptr<Botan::PK_Key_Agreement> kas;

                // Calculate Zs (From CAVS (U) side)
                kas.reset(new Botan::PK_Key_Agreement(*privkey_CAVS_static, Test::rng(), kdf_name));
                Botan::secure_vector<uint8_t> Zs_U = kas->derive_key(0, pubkey_IUT_static).bits_of();

                // Calculate Zs (From IUT (V) side)
                kas.reset(new Botan::PK_Key_Agreement(*privkey_IUT_static, Test::rng(), kdf_name));
                Botan::secure_vector<uint8_t> Zs_V = kas->derive_key(0, pubkey_CAVS_static).bits_of();

                // Calculate Ze (From CAVS (U) side)
                kas.reset(new Botan::PK_Key_Agreement(*privkey_CAVS_ephemeral, Test::rng(), kdf_name));
                Botan::secure_vector<uint8_t> Ze_U = kas->derive_key(0, pubkey_IUT_ephemeral).bits_of();

                // Calculate Ze (From IUT (V) side)
                kas.reset(new Botan::PK_Key_Agreement(*privkey_IUT_ephemeral, Test::rng(), kdf_name));
                Botan::secure_vector<uint8_t> Ze_V = kas->derive_key(0, pubkey_CAVS_ephemeral).bits_of();

                // Z = Ze || Zs (From CAVS (U) side)
                Botan::secure_vector<uint8_t> Z_U;
                Z_U.insert( Z_U.end(), Ze_U.begin(), Ze_U.end() );
                Z_U.insert( Z_U.end(), Zs_U.begin(), Zs_U.end() );

                // Z = Ze || Zs (From IUT (V) side)
                Botan::secure_vector<uint8_t> Z_V;
                Z_V.insert( Z_V.end(), Ze_V.begin(), Ze_V.end() );
                Z_V.insert( Z_V.end(), Zs_V.begin(), Zs_V.end() );

                //We need to transform Z securevector in vector to compare them
                std::vector<uint8_t> Z_Uvec(Z_U.begin(), Z_U.end());
                std::vector<uint8_t> Z_Vvec(Z_V.begin(), Z_V.end());

                // The calculated Z_U must match Z, and Z_V must match Z (So Z_U == Z_V)
                if (!((Z == Z_Uvec) && (Z == Z_Vvec))){
                    // There was a disagreement on the Z!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (7 - IUT's Static private key d changed-prikey validity)" || test_result == "F (8 - Z changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("Z changed, but expected the following output: "+test_result);
                        result.test_eq("Z_U agreement", Z, Z_U);
                        result.test_eq("Z_V agreement", Z, Z_V);
                    }
                    return result;
                }

                // Use the KDF to derive the secret value.
                std::unique_ptr<Botan::KDF> kdf(Botan::SP800_56A_Hash::create("SP800-56A("+hash_name+")"));
                Botan::secure_vector<uint8_t> DKM = kdf->derive_key(HMACKeySize, Z_U, "", OI_str);

                std::vector<uint8_t> DKMvec(DKM.begin(), DKM.end());
                // DKM must match the test DKM
                if (!(DKMvec == test_DKM)){
                    // There was a disagreement on the DKM!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (9 - DKM changed )" || test_result == "F (10 - OI changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("DKM changed, but expected the following output: "+test_result);
                        result.test_eq("DKM agreement", DKM, test_DKM);
                    }
                    return result;
                }

                // Use the DKM as the HMAC key, and set the HMAC data to be MacData (The "Standard Test Message" + the public ephemeral keys concatenated)
                Botan::secure_vector<uint8_t> IUTTag;
                std::unique_ptr<Botan::MessageAuthenticationCode> m_mac(Botan::MessageAuthenticationCode::create_or_throw(HMAC_name));
                m_mac->set_key(DKM);
                m_mac->update(MacData);
                IUTTag = m_mac->final();
                // Truncate the result to the specified HMACTagSize (a KASVS requirement, there should be no real reason to do this)
                IUTTag.resize(HMACTagSize);

                std::vector<uint8_t> IUTTagvec(IUTTag.begin(), IUTTag.end());

                if (!(IUTTagvec == CAVSTag)){
                    // There was a disagreement on the Tag!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (11 - MACData changed )" || test_result == "F (12 - Tag changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("CAVSTag/IUTTag changed, but expected the following output: "+test_result);
                        result.test_eq("HMAC Tag agreement", IUTTag, CAVSTag);
                    }
                    return result;
                }

                result.test_eq("HMAC Tag agreement", IUTTag, CAVSTag); // The calculated IUTTag must match the CAVSTag
                return result;
            }
        };
        BOTAN_REGISTER_TEST("pubkey", "KAS_ECC_FUM_KC", KAS_Validity_Test_ECCFullUnified_KDFConcat_KC);


        class KAS_Validity_Test_ECCOnePassUnified_KDFConcat_NOKC final : public Text_Based_Test
        {
        public:
            KAS_Validity_Test_ECCOnePassUnified_KDFConcat_NOKC()
                : Text_Based_Test(
                      "pubkey/KASValidityTest_ECCOnePassUnified_KDFConcat_NOKC_all_2014_2016.vec",
                      "dsCAVS,QsCAVSx,QsCAVSy,dsIUT,QsIUTx,QsIUTy,Z,Nonce,OI,CAVSTag,MacData,DKM,Result",
                      "COUNT,deIUT,QeIUTx,QeIUTy,deCAVS,QeCAVSx,QeCAVSy") {}

            std::unique_ptr<Botan::Private_Key> load_private(const std::string &group_id,
                                                             const VarMap &vars,
                                                             const std::string &varname)
            {
                Botan::EC_Group group(group_id);
                Botan::BigInt secret = Botan::BigInt("0x" + vars.get_opt_str(varname, "invalid"));
                
                std::unique_ptr<Botan::Private_Key> key(new Botan::ECDH_PrivateKey(Test::rng(), group, secret));
                return key;
            }

            std::vector<uint8_t> load_public(const std::string &group_id, const VarMap &vars, const std::string &varname)
            {
                // We need to convert the (Qx,Qy) values into a EC_Point
                Botan::BigInt Qx = Botan::BigInt("0x" + vars.get_opt_str(varname + "x", "invalid"));
                Botan::BigInt Qy = Botan::BigInt("0x" + vars.get_opt_str(varname + "y", "invalid"));
                
                Botan::EC_Group group(group_id);
                Botan::EC_Point publicpoint = Botan::EC_Point(group.get_base_point().get_curve(), Qx, Qy);
                if (!publicpoint.on_the_curve() || publicpoint.is_zero()){
                    throw Botan::Decoding_Error("Point was not on the curve");
                }
                // Once converted into a point, we need to generate the Octet-String representation.
                return publicpoint.encode(Botan::EC_Point_Format::Uncompressed);
            }

            // Code from https://stackoverflow.com/questions/236129/how-do-i-iterate-over-the-words-of-a-string
            // Evan Teran - https://stackoverflow.com/users/13430
            template <typename Out>
            void split(const std::string &s, char delim, Out result) {
                std::istringstream iss(s);
                std::string item;
                while (std::getline(iss, item, delim)) {
                    *result++ = item;
                }
            }

            std::vector<std::string> split(const std::string &s, char delim) {
                std::vector<std::string> elems;
                split(s, delim, std::back_inserter(elems));
                return elems;
            }
            // End external code


            struct key_data {
                Botan::secure_vector<uint8_t> priv_key;
                std::vector<uint8_t> pub_key;
            };

            void gen_key_data(const std::string curve_name, key_data &key_data_out){
                Botan::Processor_RNG rng;
                std::unique_ptr<Botan::Private_Key> key(Botan::create_private_key("ECDH", rng, curve_name));
                const Botan::PK_Key_Agreement_Key& ka_key = dynamic_cast<const Botan::PK_Key_Agreement_Key&>(*key);
                Botan::BER_Decoder(ka_key.private_key_bits())
                .start_cons(Botan::ASN1_Type::Sequence, Botan::ASN1_Class::Universal)
                    .decode_and_check<size_t>(1, "Unknown value! Expecting Integer (1)")
                    .decode(key_data_out.priv_key, Botan::ASN1_Type::OctetString)
                    .start_cons(Botan::ASN1_Type::Boolean, Botan::ASN1_Class::ExplicitContextSpecific)
                    .decode(key_data_out.pub_key, Botan::ASN1_Type::BitString)
                    .end_cons()
                    .discard_remaining()
                .end_cons();
            }

            std::unique_ptr<Botan::Private_Key> load_private(const std::string &group_id,
                                                             const std::string &priv_data)
            {
                Botan::EC_Group group(group_id);
                const Botan::BigInt secret = Botan::BigInt("0x" + priv_data);
                std::unique_ptr<Botan::Private_Key> key(new Botan::ECDH_PrivateKey(rng(), group, secret));
                return key;
            }

            Test::Result run_one_test(const std::string &tag_name, const VarMap &vars) override
            {
                const std::vector<uint8_t> Z = vars.get_req_bin("Z");
                const std::vector<uint8_t> test_DKM = vars.get_req_bin("DKM");
                const std::vector<uint8_t> OI = vars.get_req_bin("OI");
                const std::string OI_str(OI.begin(), OI.end());
                const std::string kdf_name = "Raw";
                std::string curve_name;
                std::string HMAC_name;
                std::string hash_name;
                int HMACKeySize = 0;
                int HMACTagSize = 0;
                const std::string test_result = vars.get_req_str("Result");

                std::vector<uint8_t> MacData = vars.get_req_bin("MacData");
                std::vector<uint8_t> CAVSTag = vars.get_req_bin("CAVSTag");

                /*
                    Unfortunately, some configuration details are backed-in, 
                    as parsing this would be too much of a hassle for a dead format anyways.
                    [EB]
                        [Curve selected:  P-224]
                        [SHA(s) supported (Used in the KDF function):  SHA224 SHA256 SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA512]
                        [HMACKeySize(in bits):  112]
                        [HMAC Tag length(in bits):  64]

                    [EC]
                        [Curve selected:  P-256]
                        [SHA(s) supported (Used in the KDF function):  SHA256 SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA512]
                        [HMACKeySize(in bits):  128]
                        [HMAC Tag length(in bits):  64]

                    [ED]
                        [Curve selected:  P-384]
                        [SHA(s) supported (Used in the KDF function):  SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA384]
                        [HMACKeySize(in bits):  192]
                        [HMAC Tag length(in bits):  192]

                    [EE]
                        [Curve selected:  P-521]
                        [SHA(s) supported (Used in the KDF function): SHA512
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA512]
                        [HMACKeySize(in bits):  256]
                        [HMAC Tag length(in bits):  256]
                */

                // Internally map the algorithm name to the recognizable format.
                if (tag_name.rfind("EB") == 0){
                    curve_name = "secp224r1";
                    HMAC_name = "HMAC(SHA-512)";
                    HMACKeySize = 112/8;
                    HMACTagSize = 64/8;
                } else if (tag_name.rfind("EC") == 0){
                    curve_name = "secp256r1";
                    HMAC_name = "HMAC(SHA-512)";
                    HMACKeySize = 128/8;
                    HMACTagSize = 64/8;
                } else if (tag_name.rfind("ED") == 0){
                    curve_name = "secp384r1";
                    HMAC_name = "HMAC(SHA-384)";
                    HMACKeySize = 192/8;
                    HMACTagSize = 192/8;
                } else if (tag_name.rfind("EE") == 0){
                    curve_name = "secp521r1";
                    HMAC_name = "HMAC(SHA-512)";
                    HMACKeySize = 256/8;
                    HMACTagSize = 256/8;
                }
                std::vector<std::string> str_split = split(tag_name, ' ');
                hash_name = str_split[2];
                if (hash_name == "SHA224"){
                    hash_name = "SHA-224";
                } else if (hash_name == "SHA256"){
                    hash_name = "SHA-256";
                } else if (hash_name == "SHA384"){
                    hash_name = "SHA-384";
                } else if (hash_name == "SHA512"){
                    hash_name = "SHA-512";
                }

                Test::Result result("SP 800-56A R3 - ECC OnePassUnified KDFConcat Validity (No Key Confirmation) "  + tag_name);

                // Load the private and public key data for U and V
                // (realistically, only one of the sides should be calculated, as based on the CAVP test file name
                // (resp - init (Remember that those values were renamed to U and V))but as we have all the data, 
                // we can fully validate it.) This gives us more test vectors, literally for free.
                // This performs a minor form of PKV (Public Key Verification)

                // Remember: CAVS is U and IUT is V (not that it matters, but it should be consistent)
                // TODO: Check that the validation of the public components is the same than on SP 800-56Ar3
                std::unique_ptr<Botan::Private_Key> privkey_CAVS_static;
                std::vector<uint8_t> pubkey_CAVS_static;
                std::unique_ptr<Botan::Private_Key> privkey_CAVS_ephemeral;
                std::vector<uint8_t> pubkey_CAVS_ephemeral;
                std::unique_ptr<Botan::Private_Key> privkey_IUT_static;
                std::vector<uint8_t> pubkey_IUT_static;
                std::unique_ptr<Botan::Private_Key> privkey_IUT_ephemeral;
                std::vector<uint8_t> pubkey_IUT_ephemeral;

                key_data ephemeral_keys;
                gen_key_data(curve_name, ephemeral_keys);

                bool initiator = true;


                // Let's determine if we are receiving or sending
                if (vars.get_opt_str("deIUT", "").compare("") == 0){
                    // No deIUT (responder, we should have deCAVS)
                    try {
                        privkey_CAVS_ephemeral = load_private(curve_name, vars, "deCAVS");
                        pubkey_CAVS_ephemeral = load_public(curve_name, vars, "QeCAVS");
                    } catch (Botan::Exception e){
                        if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                            if (test_result == "F (3 - CAVS's Ephemeral public key X fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Ephemeral public key X fails PKV, but expected the following output: "+test_result);
                            }
                        } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                            if (test_result == "F (4 - CAVS's Ephemeral public key Y fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Ephemeral public key Y fails PKV, but expected the following output: "+test_result);
                            }
                        } else if (!strncmp(e.what(), "Point was not on the curve", 26)){
                            if (test_result == "F (3 - CAVS's Ephemeral public key X fails PKV 5.6.2.5)" || 
                                            "F (4 - CAVS's Ephemeral public key Y fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Ephemeral public key fails PKV, but expected the following output: "+test_result);
                            }
                        }
                        return result;
                    }
                    privkey_IUT_ephemeral = load_private(curve_name, Botan::hex_encode(ephemeral_keys.priv_key));
                    pubkey_IUT_ephemeral = ephemeral_keys.pub_key;
                    initiator = false;
                } else {
                    // No deCAVS (initiator, we should have deIUT)
                    privkey_CAVS_ephemeral = load_private(curve_name, Botan::hex_encode(ephemeral_keys.priv_key));
                    pubkey_CAVS_ephemeral = ephemeral_keys.pub_key;
                    privkey_IUT_ephemeral = load_private(curve_name, vars, "deIUT");
                    pubkey_IUT_ephemeral = load_public(curve_name, vars, "QeIUT");
                    initiator = true;
                }


                try {
                    privkey_CAVS_static = load_private(curve_name, vars, "dsCAVS");
                    pubkey_CAVS_static = load_public(curve_name, vars, "QsCAVS");
                } catch (Botan::Exception e){
                    if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                        if (test_result == "F (1 - CAVS's Static public key X fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Static public key X fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                        if (test_result == "F (2 - CAVS's Static public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Static public key Y fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Point was not on the curve", 26) || !strncmp(e.what(), "Cannot convert zero point to affine", 35)){
                        if (test_result == "F (1 - CAVS's Static public key X fails PKV 5.6.2.5)" || 
                                           "F (2 - CAVS's Static public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Static public key fails PKV, but expected the following output: "+test_result);
                        }
                    }
                    return result;
                }
                try {
                    privkey_IUT_static = load_private(curve_name, vars, "dsIUT");
                    pubkey_IUT_static = load_public(curve_name, vars, "QsIUT");
                } catch (Botan::Exception e){
                    if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                        if (test_result == "F (5 - IUT's Static public key X fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("IUT's Static public key X fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                        if (test_result == "F (6 - IUT's Static public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("IUT's Static public key Y fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Point was not on the curve", 26)){
                        if (test_result == "F (5 - IUT's Static public key X fails PKV 5.6.2.5)" || 
                                           "F (6 - IUT's Static public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("IUT's Static public key fails PKV, but expected the following output: "+test_result);
                        }
                    }
                    return result;
                }

                std::unique_ptr<Botan::PK_Key_Agreement> kas;

                Botan::secure_vector<uint8_t> Zs_U;
                Botan::secure_vector<uint8_t> Ze_U;
                Botan::secure_vector<uint8_t> Zs_V;
                Botan::secure_vector<uint8_t> Ze_V;

                if (!initiator){
                    // Calculate Zs (From CAVS (U) side)
                    kas.reset(new Botan::PK_Key_Agreement(*privkey_CAVS_static, Test::rng(), kdf_name));
                    Zs_U = kas->derive_key(0, pubkey_IUT_static).bits_of();

                    // Calculate Ze (From CAVS (U) side)
                    kas.reset(new Botan::PK_Key_Agreement(*privkey_CAVS_ephemeral, Test::rng(), kdf_name));
                     Ze_U = kas->derive_key(0, pubkey_IUT_static).bits_of();
                } else {
                    // Calculate Zs (From IUT (V) side)
                    kas.reset(new Botan::PK_Key_Agreement(*privkey_IUT_static, Test::rng(), kdf_name));
                    Zs_V = kas->derive_key(0, pubkey_CAVS_static).bits_of();

                    // Calculate Ze (From IUT (V) side)
                    kas.reset(new Botan::PK_Key_Agreement(*privkey_IUT_ephemeral, Test::rng(), kdf_name));
                    Ze_V = kas->derive_key(0, pubkey_CAVS_static).bits_of();
                }

                Botan::secure_vector<uint8_t> Z_U;
                Botan::secure_vector<uint8_t> Z_V;

                if (!initiator){
                    // Z = Ze || Zs (From CAVS (U) side)
                    Z_U.insert( Z_U.end(), Ze_U.begin(), Ze_U.end() );
                    Z_U.insert( Z_U.end(), Zs_U.begin(), Zs_U.end() );
                } else {
                    // Z = Ze || Zs (From IUT (V) side)
                    Z_V.insert( Z_V.end(), Ze_V.begin(), Ze_V.end() );
                    Z_V.insert( Z_V.end(), Zs_V.begin(), Zs_V.end() );
                }

                //We need to transform Z securevector in vector to compare them
                std::vector<uint8_t> Z_Uvec(Z_U.begin(), Z_U.end());
                std::vector<uint8_t> Z_Vvec(Z_V.begin(), Z_V.end());

                // The calculated Z_U must match Z, and Z_V must match Z (So Z_U == Z_V)
                if ( ((!(Z == Z_Uvec)) && !initiator) || ((!(Z == Z_Vvec)) && initiator) ){
                    // There was a disagreement on the Z!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (7 - IUT's Static private key d changed-prikey validity)" || test_result == "F (8 - Z changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("Z changed, but expected the following output: "+test_result);
                        if (!initiator){
                            result.test_eq("Z_V agreement", Z_U, Z);
                        } else {
                            result.test_eq("Z_U agreement", Z_V, Z);
                        }
                    }
                    return result;
                }

                // Use the KDF to derive the secret value.
                std::unique_ptr<Botan::KDF> kdf(Botan::SP800_56A_Hash::create("SP800-56A("+hash_name+")"));
                Botan::secure_vector<uint8_t> DKM;
                if (!initiator) {
                    DKM = kdf->derive_key(HMACKeySize, Z_U, "", OI_str);
                } else {
                    DKM = kdf->derive_key(HMACKeySize, Z_V, "", OI_str);
                }

                std::vector<uint8_t> DKMvec(DKM.begin(), DKM.end());
                // DKM must match the test DKM
                if (!(DKMvec == test_DKM)){
                    // There was a disagreement on the DKM!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (9 - DKM changed )" || test_result == "F (10 - OI changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("DKM changed, but expected the following output: "+test_result);
                        result.test_eq("DKM agreement", DKM, test_DKM);
                    }
                    return result;
                }


                // Use the DKM as the HMAC key, and set the HMAC data to be MacData (The "Standard Test Message" + OI(OtherInfo/FixedInfo))
                Botan::secure_vector<uint8_t> IUTTag;
                std::unique_ptr<Botan::MessageAuthenticationCode> m_mac(Botan::MessageAuthenticationCode::create_or_throw(HMAC_name));
                m_mac->set_key(DKM);
                m_mac->update(MacData);
                IUTTag = m_mac->final();
                // Truncate the result to the specified HMACTagSize (a KASVS requirement, there should be no real reason to do this)
                IUTTag.resize(HMACTagSize);

                std::vector<uint8_t> IUTTagvec(IUTTag.begin(), IUTTag.end());

                if (!(IUTTagvec == CAVSTag)){
                    // There was a disagreement on the Tag!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (11 - MACData changed )" || test_result == "F (12 - Tag changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("CAVSTag/IUTTag changed, but expected the following output: "+test_result);
                        result.test_eq("HMAC Tag agreement", IUTTag, CAVSTag);
                    }
                    return result;
                }

                result.test_eq("HMAC Tag agreement", IUTTag, CAVSTag); // The calculated IUTTag must match the CAVSTag
                return result;
            }
        };
        BOTAN_REGISTER_TEST("pubkey", "KAS_ECC_OPUM_NOKC", KAS_Validity_Test_ECCOnePassUnified_KDFConcat_NOKC);




        class KAS_Validity_Test_ECCOnePassUnified_KDFConcat_KC final : public Text_Based_Test
        {
        public:
            KAS_Validity_Test_ECCOnePassUnified_KDFConcat_KC()
                : Text_Based_Test(
                      "pubkey/KASValidityTest_ECCOnePassUnified_KDFConcat_KC_all_2014_2016.vec",
                      "dsCAVS,QsCAVSx,QsCAVSy,dsIUT,QsIUTx,QsIUTy,Z,OI,CAVSTag,MacData,DKM,Result",
                      "COUNT,deIUT,QeIUTx,QeIUTy,deCAVS,QeCAVSx,QeCAVSy,NonceEphemCAVS,NonceEphemIUT") {}

            std::unique_ptr<Botan::Private_Key> load_private(const std::string &group_id,
                                                             const VarMap &vars,
                                                             const std::string &varname)
            {
                Botan::EC_Group group(group_id);
                Botan::BigInt secret = Botan::BigInt("0x" + vars.get_opt_str(varname, "invalid"));
                
                std::unique_ptr<Botan::Private_Key> key(new Botan::ECDH_PrivateKey(Test::rng(), group, secret));
                return key;
            }

            std::vector<uint8_t> load_public(const std::string &group_id, const VarMap &vars, const std::string &varname)
            {
                // We need to convert the (Qx,Qy) values into a EC_Point
                Botan::BigInt Qx = Botan::BigInt("0x" + vars.get_opt_str(varname + "x", "invalid"));
                Botan::BigInt Qy = Botan::BigInt("0x" + vars.get_opt_str(varname + "y", "invalid"));
                
                Botan::EC_Group group(group_id);
                Botan::EC_Point publicpoint = Botan::EC_Point(group.get_base_point().get_curve(), Qx, Qy);
                if (!publicpoint.on_the_curve() || publicpoint.is_zero()){
                    throw Botan::Decoding_Error("Point was not on the curve");
                }
                // Once converted into a point, we need to generate the Octet-String representation.
                return publicpoint.encode(Botan::EC_Point_Format::Uncompressed);
            }

            // Code from https://stackoverflow.com/questions/236129/how-do-i-iterate-over-the-words-of-a-string
            // Evan Teran - https://stackoverflow.com/users/13430
            template <typename Out>
            void split(const std::string &s, char delim, Out result) {
                std::istringstream iss(s);
                std::string item;
                while (std::getline(iss, item, delim)) {
                    *result++ = item;
                }
            }

            std::vector<std::string> split(const std::string &s, char delim) {
                std::vector<std::string> elems;
                split(s, delim, std::back_inserter(elems));
                return elems;
            }
            // End external code


            struct key_data {
                Botan::secure_vector<uint8_t> priv_key;
                std::vector<uint8_t> pub_key;
            };

            void gen_key_data(const std::string curve_name, key_data &key_data_out){
                Botan::Processor_RNG rng;
                std::unique_ptr<Botan::Private_Key> key(Botan::create_private_key("ECDH", rng, curve_name));
                const Botan::PK_Key_Agreement_Key& ka_key = dynamic_cast<const Botan::PK_Key_Agreement_Key&>(*key);
                Botan::BER_Decoder(ka_key.private_key_bits())
                .start_cons(Botan::ASN1_Type::Sequence, Botan::ASN1_Class::Universal)
                    .decode_and_check<size_t>(1, "Unknown value! Expecting Integer (1)")
                    .decode(key_data_out.priv_key, Botan::ASN1_Type::OctetString)
                    .start_cons(Botan::ASN1_Type::Boolean, Botan::ASN1_Class::ExplicitContextSpecific)
                    .decode(key_data_out.pub_key, Botan::ASN1_Type::BitString)
                    .end_cons()
                    .discard_remaining()
                .end_cons();
            }

            std::unique_ptr<Botan::Private_Key> load_private(const std::string &group_id,
                                                             const std::string &priv_data)
            {
                Botan::EC_Group group(group_id);
                const Botan::BigInt secret = Botan::BigInt("0x" + priv_data);
                std::unique_ptr<Botan::Private_Key> key(new Botan::ECDH_PrivateKey(rng(), group, secret));
                return key;
            }

            Test::Result run_one_test(const std::string &tag_name, const VarMap &vars) override
            {
                const std::vector<uint8_t> Z = vars.get_req_bin("Z");
                const std::vector<uint8_t> test_DKM = vars.get_req_bin("DKM");
                const std::vector<uint8_t> OI = vars.get_req_bin("OI");
                const std::string OI_str(OI.begin(), OI.end());
                const std::string kdf_name = "Raw";
                std::string curve_name;
                std::string HMAC_name;
                std::string hash_name;
                int HMACKeySize = 0;
                int HMACTagSize = 0;
                const std::string test_result = vars.get_req_str("Result");

                std::vector<uint8_t> MacData = vars.get_req_bin("MacData");
                std::vector<uint8_t> CAVSTag = vars.get_req_bin("CAVSTag");

                /*
                    Unfortunately, some configuration details are backed-in, 
                    as parsing this would be too much of a hassle for a dead format anyways.
                    [EB]
                        [Curve selected:  P-224]
                        [SHA(s) supported (for use in the KDF function):  SHA224 SHA256 SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA224 SHA256 SHA384 SHA512]
                        [HMACKeySize(in bits): 112]
                        [HMAC Tag length(in bits): 64]

                    [EC]
                        [Curve selected:  P-256]
                        [SHA(s) supported (for use in the KDF function):  SHA256 SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA256 SHA384 SHA512]
                        [HMACKeySize(in bits): 128]
                        [HMAC Tag length(in bits): 64]


                    [ED]
                        [Curve selected:  P-384]
                        [SHA(s) supported (for use in the KDF function):  SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA384 SHA512]
                        [HMACKeySize(in bits):  192]
                        [HMAC Tag length(in bits):  192]


                    [EE]
                        [Curve selected:  P-521]
                        [SHA(s) supported (for use in the KDF function):  SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA512]
                        [HMACKeySize(in bits):  256]
                        [HMAC Tag length(in bits):  256]

                */

                // Internally map the algorithm name to the recognizable format.
                if (tag_name.rfind("EB") == 0){
                    curve_name = "secp224r1";
                    HMACKeySize = 112/8;
                    HMACTagSize = 64/8;
                } else if (tag_name.rfind("EC") == 0){
                    curve_name = "secp256r1";
                    HMACKeySize = 128/8;
                    HMACTagSize = 64/8;
                } else if (tag_name.rfind("ED") == 0){
                    curve_name = "secp384r1";
                    HMACKeySize = 192/8;
                    HMACTagSize = 192/8;
                } else if (tag_name.rfind("EE") == 0){
                    curve_name = "secp521r1";
                    HMACKeySize = 256/8;
                    HMACTagSize = 256/8;
                } else if (tag_name.rfind("FA") == 0){
                    curve_name = "brainpool256r1";
                    HMACKeySize = 128/8;
                    HMACTagSize = 64/8;
                } else if (tag_name.rfind("FB") == 0){
                    curve_name = "brainpool384r1";
                    HMACKeySize = 192/8;
                    HMACTagSize = 192/8;
                } else if (tag_name.rfind("FC") == 0){
                    curve_name = "brainpool512r1";
                    HMACKeySize = 256/8;
                    HMACTagSize = 256/8;
                }
                std::vector<std::string> str_split = split(tag_name, ' ');
                hash_name = str_split[2];
                if (hash_name == "SHA224"){
                    hash_name = "SHA-224";
                } else if (hash_name == "SHA256"){
                    hash_name = "SHA-256";
                } else if (hash_name == "SHA384"){
                    hash_name = "SHA-384";
                } else if (hash_name == "SHA512"){
                    hash_name = "SHA-512";
                }

                HMAC_name = str_split[4];
                if (HMAC_name == "SHA224"){
                    HMAC_name = "HMAC(SHA-224)";
                } else if (HMAC_name == "SHA256"){
                    HMAC_name = "HMAC(SHA-256)";
                } else if (HMAC_name == "SHA384"){
                    HMAC_name = "HMAC(SHA-384)";
                } else if (HMAC_name == "SHA512"){
                    HMAC_name = "HMAC(SHA-512)";
                }

                Test::Result result("SP 800-56A R3 - ECC OnePassUnified KDFConcat Validity (With Key Confirmation) "  + tag_name + " key agreement");

                // Load the private and public key data for U and V
                // (realistically, only one of the sides should be calculated, as based on the CAVP test file name
                // (resp - init (Remember that those values were renamed to U and V))but as we have all the data, 
                // we can fully validate it.) This gives us more test vectors, literally for free.
                // This performs a minor form of PKV (Public Key Verification)

                // Remember: CAVS is U and IUT is V (not that it matters, but it should be consistent)
                // TODO: Check that the validation of the public components is the same than on SP 800-56Ar3
                std::unique_ptr<Botan::Private_Key> privkey_CAVS_static;
                std::vector<uint8_t> pubkey_CAVS_static;
                std::unique_ptr<Botan::Private_Key> privkey_CAVS_ephemeral;
                std::vector<uint8_t> pubkey_CAVS_ephemeral;
                std::unique_ptr<Botan::Private_Key> privkey_IUT_static;
                std::vector<uint8_t> pubkey_IUT_static;
                std::unique_ptr<Botan::Private_Key> privkey_IUT_ephemeral;
                std::vector<uint8_t> pubkey_IUT_ephemeral;

                key_data ephemeral_keys;
                gen_key_data(curve_name, ephemeral_keys);

                bool initiator = true;


                // Let's determine if we are receiving or sending
                if (vars.get_opt_str("deIUT", "").compare("") == 0){
                    // No deIUT (responder, we should have deCAVS)
                    try {
                        privkey_CAVS_ephemeral = load_private(curve_name, vars, "deCAVS");
                        pubkey_CAVS_ephemeral = load_public(curve_name, vars, "QeCAVS");
                    } catch (Botan::Exception e){
                        if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                            if (test_result == "F (3 - CAVS's Ephemeral public key X fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Ephemeral public key X fails PKV, but expected the following output: "+test_result);
                            }
                        } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                            if (test_result == "F (4 - CAVS's Ephemeral public key Y fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Ephemeral public key Y fails PKV, but expected the following output: "+test_result);
                            }
                        } else if (!strncmp(e.what(), "Point was not on the curve", 26)){
                            if (test_result == "F (3 - CAVS's Ephemeral public key X fails PKV 5.6.2.5)" || 
                                            "F (4 - CAVS's Ephemeral public key Y fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Ephemeral public key fails PKV, but expected the following output: "+test_result);
                            }
                        }
                        return result;
                    }
                    privkey_IUT_ephemeral = load_private(curve_name, Botan::hex_encode(ephemeral_keys.priv_key));
                    pubkey_IUT_ephemeral = ephemeral_keys.pub_key;
                    initiator = false;
                } else {
                    // No deCAVS (initiator, we should have deIUT)
                    privkey_CAVS_ephemeral = load_private(curve_name, Botan::hex_encode(ephemeral_keys.priv_key));
                    pubkey_CAVS_ephemeral = ephemeral_keys.pub_key;
                    privkey_IUT_ephemeral = load_private(curve_name, vars, "deIUT");
                    pubkey_IUT_ephemeral = load_public(curve_name, vars, "QeIUT");
                    initiator = true;
                }


                try {
                    privkey_CAVS_static = load_private(curve_name, vars, "dsCAVS");
                    pubkey_CAVS_static = load_public(curve_name, vars, "QsCAVS");
                } catch (Botan::Exception e){
                    if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                        if (test_result == "F (1 - CAVS's Static public key X fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Static public key X fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                        if (test_result == "F (2 - CAVS's Static public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Static public key Y fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Point was not on the curve", 26) || !strncmp(e.what(), "Cannot convert zero point to affine", 35)){
                        if (test_result == "F (1 - CAVS's Static public key X fails PKV 5.6.2.5)" || 
                                           "F (2 - CAVS's Static public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("CAVS's Static public key fails PKV, but expected the following output: "+test_result);
                        }
                    }
                    return result;
                }
                try {
                    privkey_IUT_static = load_private(curve_name, vars, "dsIUT");
                    pubkey_IUT_static = load_public(curve_name, vars, "QsIUT");
                } catch (Botan::Exception e){
                    if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                        if (test_result == "F (5 - IUT's Static public key X fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("IUT's Static public key X fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                        if (test_result == "F (6 - IUT's Static public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("IUT's Static public key Y fails PKV, but expected the following output: "+test_result);
                        }
                    } else if (!strncmp(e.what(), "Point was not on the curve", 26)){
                        if (test_result == "F (5 - IUT's Static public key X fails PKV 5.6.2.5)" || 
                                           "F (6 - IUT's Static public key Y fails PKV 5.6.2.5)"){
                            result.test_success();
                        } else {
                            result.test_failure("IUT's Static public key fails PKV, but expected the following output: "+test_result);
                        }
                    }
                    return result;
                }

                std::unique_ptr<Botan::PK_Key_Agreement> kas;

                Botan::secure_vector<uint8_t> Zs_U;
                Botan::secure_vector<uint8_t> Ze_U;
                Botan::secure_vector<uint8_t> Zs_V;
                Botan::secure_vector<uint8_t> Ze_V;

                if (!initiator){
                    // Calculate Zs (From CAVS (U) side)
                    kas.reset(new Botan::PK_Key_Agreement(*privkey_CAVS_static, Test::rng(), kdf_name));
                    Zs_U = kas->derive_key(0, pubkey_IUT_static).bits_of();

                    // Calculate Ze (From CAVS (U) side)
                    kas.reset(new Botan::PK_Key_Agreement(*privkey_CAVS_ephemeral, Test::rng(), kdf_name));
                    Ze_U = kas->derive_key(0, pubkey_IUT_static).bits_of();
                } else {
                    // Calculate Zs (From IUT (V) side)
                    kas.reset(new Botan::PK_Key_Agreement(*privkey_IUT_static, Test::rng(), kdf_name));
                    Zs_V = kas->derive_key(0, pubkey_CAVS_static).bits_of();

                    // Calculate Ze (From IUT (V) side)
                    kas.reset(new Botan::PK_Key_Agreement(*privkey_IUT_ephemeral, Test::rng(), kdf_name));
                    Ze_V = kas->derive_key(0, pubkey_CAVS_static).bits_of();
                }

                Botan::secure_vector<uint8_t> Z_U;
                Botan::secure_vector<uint8_t> Z_V;

                if (!initiator){
                    // Z = Ze || Zs (From CAVS (U) side)
                    Z_U.insert( Z_U.end(), Ze_U.begin(), Ze_U.end() );
                    Z_U.insert( Z_U.end(), Zs_U.begin(), Zs_U.end() );
                } else {
                    // Z = Ze || Zs (From IUT (V) side)
                    Z_V.insert( Z_V.end(), Ze_V.begin(), Ze_V.end() );
                    Z_V.insert( Z_V.end(), Zs_V.begin(), Zs_V.end() );
                }

                //We need to transform Z securevector in vector to compare them
                std::vector<uint8_t> Z_Uvec(Z_U.begin(), Z_U.end());
                std::vector<uint8_t> Z_Vvec(Z_V.begin(), Z_V.end());

                // The calculated Z_U must match Z, and Z_V must match Z (So Z_U == Z_V)
                if ( ((!(Z == Z_Uvec)) && !initiator) || ((!(Z == Z_Vvec)) && initiator) ){
                    // There was a disagreement on the Z!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (7 - IUT's Static private key d changed-prikey validity)" || test_result == "F (8 - Z changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("Z changed, but expected the following output: "+test_result);
                        if (!initiator){
                            result.test_eq("Z_V agreement", Z_U, Z);
                        } else {
                            result.test_eq("Z_U agreement", Z_V, Z);
                        }
                    }
                    return result;
                }

                // Use the KDF to derive the secret value.
                std::unique_ptr<Botan::KDF> kdf(Botan::SP800_56A_Hash::create("SP800-56A("+hash_name+")"));
                Botan::secure_vector<uint8_t> DKM;
                if (!initiator) {
                    DKM = kdf->derive_key(HMACKeySize, Z_U, "", OI_str);
                } else {
                    DKM = kdf->derive_key(HMACKeySize, Z_V, "", OI_str);
                }

                std::vector<uint8_t> DKMvec(DKM.begin(), DKM.end());

                // DKM must match the test DKM
                if (!(DKMvec == test_DKM)){
                    // There was a disagreement on the DKM!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (9 - DKM changed )" || test_result == "F (10 - OI changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("DKM changed, but expected the following output: "+test_result);
                        result.test_eq("DKM agreement", DKM, test_DKM);
                    }
                    return result;
                }


                // Use the DKM as the HMAC key, and set the HMAC data to be MacData (The "Standard Test Message" + OI(OtherInfo/FixedInfo))
                Botan::secure_vector<uint8_t> IUTTag;
                std::unique_ptr<Botan::MessageAuthenticationCode> m_mac(Botan::MessageAuthenticationCode::create_or_throw(HMAC_name));
                m_mac->set_key(DKM);
                m_mac->update(MacData);
                IUTTag = m_mac->final();
                // Truncate the result to the specified HMACTagSize (a KASVS requirement, there should be no real reason to do this)
                IUTTag.resize(HMACTagSize);

                std::vector<uint8_t> IUTTagvec(IUTTag.begin(), IUTTag.end());

                if (!(IUTTagvec == CAVSTag)){
                    // There was a disagreement on the Tag!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (11 - MACData changed )" || test_result == "F (12 - Tag changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("CAVSTag/IUTTag changed, but expected the following output: "+test_result);
                        result.test_eq("HMAC Tag agreement", IUTTag, CAVSTag);
                    }
                    return result;
                }

                result.test_eq("HMAC Tag agreement", IUTTag, CAVSTag); // The calculated IUTTag must match the CAVSTag
                return result;
            }
        };
        BOTAN_REGISTER_TEST("pubkey", "KAS_ECC_OPUM_KC", KAS_Validity_Test_ECCOnePassUnified_KDFConcat_KC);





        class KAS_Validity_Test_ECCOnePassDH_KDFConcat_NOKC final : public Text_Based_Test
        {
        public:
            KAS_Validity_Test_ECCOnePassDH_KDFConcat_NOKC()
                : Text_Based_Test(
                      "pubkey/KASValidityTest_ECCOnePassDH_KDFConcat_NOKC_all_2014_2016.vec",
                      "Z,Nonce,OI,CAVSTag,MacData,DKM,Result",
                      "COUNT,deIUT,QeIUTx,QeIUTy,deCAVS,QeCAVSx,QeCAVSy,dsCAVS,QsCAVSx,QsCAVSy,dsIUT,QsIUTx,QsIUTy") {}

            std::unique_ptr<Botan::Private_Key> load_private(const std::string &group_id,
                                                             const VarMap &vars,
                                                             const std::string &varname)
            {
                Botan::EC_Group group(group_id);
                Botan::BigInt secret = Botan::BigInt("0x" + vars.get_opt_str(varname, "invalid"));

                std::unique_ptr<Botan::Private_Key> key(new Botan::ECDH_PrivateKey(Test::rng(), group, secret));
                return key;
            }

            std::vector<uint8_t> load_public(const std::string &group_id, const VarMap &vars, const std::string &varname)
            {
                // We need to convert the (Qx,Qy) values into a EC_Point
                Botan::BigInt Qx = Botan::BigInt("0x" + vars.get_opt_str(varname + "x", "invalid"));
                Botan::BigInt Qy = Botan::BigInt("0x" + vars.get_opt_str(varname + "y", "invalid"));
                
                Botan::EC_Group group(group_id);
                Botan::EC_Point publicpoint = Botan::EC_Point(group.get_base_point().get_curve(), Qx, Qy);
                if (!publicpoint.on_the_curve() || publicpoint.is_zero()){
                    throw Botan::Decoding_Error("Point was not on the curve");
                }
                // Once converted into a point, we need to generate the Octet-String representation.
                return publicpoint.encode(Botan::EC_Point_Format::Uncompressed);
            }

            // Code from https://stackoverflow.com/questions/236129/how-do-i-iterate-over-the-words-of-a-string
            // Evan Teran - https://stackoverflow.com/users/13430
            template <typename Out>
            void split(const std::string &s, char delim, Out result) {
                std::istringstream iss(s);
                std::string item;
                while (std::getline(iss, item, delim)) {
                    *result++ = item;
                }
            }

            std::vector<std::string> split(const std::string &s, char delim) {
                std::vector<std::string> elems;
                split(s, delim, std::back_inserter(elems));
                return elems;
            }
            // End external code


            struct key_data {
                Botan::secure_vector<uint8_t> priv_key;
                std::vector<uint8_t> pub_key;
            };

            void gen_key_data(const std::string curve_name, key_data &key_data_out){
                Botan::Processor_RNG rng;
                std::unique_ptr<Botan::Private_Key> key(Botan::create_private_key("ECDH", rng, curve_name));
                const Botan::PK_Key_Agreement_Key& ka_key = dynamic_cast<const Botan::PK_Key_Agreement_Key&>(*key);
                Botan::BER_Decoder(ka_key.private_key_bits())
                .start_cons(Botan::ASN1_Type::Sequence, Botan::ASN1_Class::Universal)
                    .decode_and_check<size_t>(1, "Unknown value! Expecting Integer (1)")
                    .decode(key_data_out.priv_key, Botan::ASN1_Type::OctetString)
                    .start_cons(Botan::ASN1_Type::Boolean, Botan::ASN1_Class::ExplicitContextSpecific)
                    .decode(key_data_out.pub_key, Botan::ASN1_Type::BitString)
                    .end_cons()
                    .discard_remaining()
                .end_cons();
            }

            std::unique_ptr<Botan::Private_Key> load_private(const std::string &group_id,
                                                             const std::string &priv_data)
            {
                Botan::EC_Group group(group_id);
                const Botan::BigInt secret = Botan::BigInt("0x" + priv_data);
                std::unique_ptr<Botan::Private_Key> key(new Botan::ECDH_PrivateKey(rng(), group, secret));
                return key;
            }

            Test::Result run_one_test(const std::string &tag_name, const VarMap &vars) override
            {
                const std::vector<uint8_t> Z = vars.get_req_bin("Z");
                const std::vector<uint8_t> test_DKM = vars.get_req_bin("DKM");
                const std::vector<uint8_t> OI = vars.get_req_bin("OI");
                const std::string OI_str(OI.begin(), OI.end());
                const std::string kdf_name = "Raw";
                std::string curve_name;
                std::string HMAC_name;
                std::string hash_name;
                int HMACKeySize = 0;
                int HMACTagSize = 0;
                const std::string test_result = vars.get_req_str("Result");

                std::vector<uint8_t> MacData = vars.get_req_bin("MacData");
                std::vector<uint8_t> CAVSTag = vars.get_req_bin("CAVSTag");

                /*
                    Unfortunately, some configuration details are backed-in, 
                    as parsing this would be too much of a hassle for a dead format anyways.
                    [EB]
                        [Curve selected:  P-224]
                        [SHA(s) supported (Used in the KDF function):  SHA224 SHA256 SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA512]
                        [HMACKeySize(in bits):  112]
                        [HMAC Tag length(in bits):  112]  // The 2016 version decided to use 112 bit tags, instead of 64 bits.
                    
                    [EB_2014]
                        [Curve selected:  P-224]
                        [SHA(s) supported (Used in the KDF function):  SHA224 SHA256 SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA512]
                        [HMACKeySize(in bits):  112]
                        [HMAC Tag length(in bits):  64]

                    [EC]
                        [Curve selected:  P-256]
                        [SHA(s) supported (Used in the KDF function):  SHA256 SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA512]
                        [HMACKeySize(in bits):  128]
                        [HMAC Tag length(in bits):  64]

                    [ED]
                        [Curve selected:  P-384]
                        [SHA(s) supported (Used in the KDF function):  SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA384]
                        [HMACKeySize(in bits):  192]
                        [HMAC Tag length(in bits):  192]

                    [EE]
                        [Curve selected:  P-521]
                        [SHA(s) supported (Used in the KDF function): SHA512
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA512]
                        [HMACKeySize(in bits):  256]
                        [HMAC Tag length(in bits):  256]
                */

                // Internally map the algorithm name to the recognizable format.
                if (tag_name.rfind("EB_2014") == 0){
                    curve_name = "secp224r1";
                    HMAC_name = "HMAC(SHA-512)";
                    HMACKeySize = 112/8;
                    HMACTagSize = 64/8;
                } else if (tag_name.rfind("EB") == 0){
                    curve_name = "secp224r1";
                    HMAC_name = "HMAC(SHA-512)";
                    HMACKeySize = 112/8;
                    HMACTagSize = 112/8;
                } else if (tag_name.rfind("EC") == 0){
                    curve_name = "secp256r1";
                    HMAC_name = "HMAC(SHA-512)";
                    HMACKeySize = 128/8;
                    HMACTagSize = 64/8;
                } else if (tag_name.rfind("ED") == 0){
                    curve_name = "secp384r1";
                    HMAC_name = "HMAC(SHA-512)";
                    HMACKeySize = 192/8;
                    HMACTagSize = 192/8;
                } else if (tag_name.rfind("EE") == 0){
                    curve_name = "secp521r1";
                    HMAC_name = "HMAC(SHA-512)";
                    HMACKeySize = 256/8;
                    HMACTagSize = 256/8;
                }
                std::vector<std::string> str_split = split(tag_name, ' ');
                hash_name = str_split[2];
                if (hash_name == "SHA224"){
                    hash_name = "SHA-224";
                } else if (hash_name == "SHA256"){
                    hash_name = "SHA-256";
                } else if (hash_name == "SHA384"){
                    hash_name = "SHA-384";
                } else if (hash_name == "SHA512"){
                    hash_name = "SHA-512";
                }

                Test::Result result("SP 800-56A R3 - ECC OnePassDH KDFConcat Validity (No Key Confirmation) "  + tag_name);

                // Load the private and public key data for U and V
                // (realistically, only one of the sides should be calculated, as based on the CAVP test file name
                // (resp - init (Remember that those values were renamed to U and V))but as we have all the data, 
                // we can fully validate it.) This gives us more test vectors, literally for free.
                // This performs a minor form of PKV (Public Key Verification)

                // Remember: CAVS is U and IUT is V (not that it matters, but it should be consistent)
                // TODO: Check that the validation of the public components is the same than on SP 800-56Ar3
                std::unique_ptr<Botan::Private_Key> privkey_CAVS_static;
                std::vector<uint8_t> pubkey_CAVS_static;
                std::unique_ptr<Botan::Private_Key> privkey_CAVS_ephemeral;
                std::vector<uint8_t> pubkey_CAVS_ephemeral;
                std::unique_ptr<Botan::Private_Key> privkey_IUT_static;
                std::vector<uint8_t> pubkey_IUT_static;
                std::unique_ptr<Botan::Private_Key> privkey_IUT_ephemeral;
                std::vector<uint8_t> pubkey_IUT_ephemeral;

                key_data ephemeral_keys;
                gen_key_data(curve_name, ephemeral_keys);

                bool initiator = true;


                // Let's determine if we are receiving or sending
                if (vars.get_opt_str("deIUT", "").compare("") == 0){
                    // No deIUT (responder, we should have deCAVS and dsIUT)
                    try {
                        privkey_CAVS_ephemeral = load_private(curve_name, vars, "deCAVS");
                        pubkey_CAVS_ephemeral = load_public(curve_name, vars, "QeCAVS");
                    } catch (Botan::Exception e){
                        if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                            if (test_result == "F (3 - CAVS's Ephemeral public key X fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Ephemeral public key X fails PKV, but expected the following output: "+test_result);
                            }
                        } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                            if (test_result == "F (4 - CAVS's Ephemeral public key Y fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Ephemeral public key Y fails PKV, but expected the following output: "+test_result);
                            }
                        } else if (!strncmp(e.what(), "Point was not on the curve", 26)){
                            if (test_result == "F (3 - CAVS's Ephemeral public key X fails PKV 5.6.2.5)" || 
                                            "F (4 - CAVS's Ephemeral public key Y fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Ephemeral public key fails PKV, but expected the following output: "+test_result);
                            }
                        }
                        return result;
                    }

                    try {
                        privkey_IUT_static = load_private(curve_name, vars, "dsIUT");
                        pubkey_IUT_static = load_public(curve_name, vars, "QsIUT");
                    } catch (Botan::Exception e){
                        if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                            if (test_result == "F (5 - IUT's Static public key X fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("IUT's Static public key X fails PKV, but expected the following output: "+test_result);
                            }
                        } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                            if (test_result == "F (6 - IUT's Static public key Y fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("IUT's Static public key Y fails PKV, but expected the following output: "+test_result);
                            }
                        } else if (!strncmp(e.what(), "Point was not on the curve", 26)){
                            if (test_result == "F (5 - IUT's Static public key X fails PKV 5.6.2.5)" || 
                                            "F (6 - IUT's Static public key Y fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("IUT's Static public key fails PKV, but expected the following output: "+test_result);
                            }
                        }
                        return result;
                    }

                    initiator = false;
                } else {
                    // No deCAVS (initiator, we should have deIUT)
                    privkey_IUT_ephemeral = load_private(curve_name, vars, "deIUT");
                    pubkey_IUT_ephemeral = load_public(curve_name, vars, "QeIUT");

                    try {
                        privkey_CAVS_static = load_private(curve_name, vars, "dsCAVS");
                        pubkey_CAVS_static = load_public(curve_name, vars, "QsCAVS");
                    } catch (Botan::Exception e){
                        if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                            if (test_result == "F (1 - CAVS's Static public key X fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Static public key X fails PKV, but expected the following output: "+test_result);
                            }
                        } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                            if (test_result == "F (2 - CAVS's Static public key Y fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Static public key Y fails PKV, but expected the following output: "+test_result);
                            }
                        } else if (!strncmp(e.what(), "Point was not on the curve", 26) || !strncmp(e.what(), "Cannot convert zero point to affine", 35)){
                            if (test_result == "F (1 - CAVS's Static public key X fails PKV 5.6.2.5)" || 
                                            "F (2 - CAVS's Static public key Y fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Static public key fails PKV, but expected the following output: "+test_result);
                            }
                        }
                        return result;
                    }

                    initiator = true;
                }


                std::unique_ptr<Botan::PK_Key_Agreement> kas;

                Botan::secure_vector<uint8_t> Z_U;
                Botan::secure_vector<uint8_t> Z_V;

                if (!initiator){
                    // Calculate Z (From CAVS (U) side)
                    kas.reset(new Botan::PK_Key_Agreement(*privkey_CAVS_ephemeral, Test::rng(), kdf_name));
                    Z_U = kas->derive_key(0, pubkey_IUT_static).bits_of();

                    // Calculate Z (From IUT (V) side)
                    kas.reset(new Botan::PK_Key_Agreement(*privkey_IUT_static, Test::rng(), kdf_name));
                    Z_V = kas->derive_key(0, pubkey_CAVS_ephemeral).bits_of();
                } else {
                    // Calculate Z (From CAVS (U) side)
                    kas.reset(new Botan::PK_Key_Agreement(*privkey_CAVS_static, Test::rng(), kdf_name));
                    Z_U = kas->derive_key(0, pubkey_IUT_ephemeral).bits_of();

                    // Calculate Z (From IUT (V) side)
                    kas.reset(new Botan::PK_Key_Agreement(*privkey_IUT_ephemeral, Test::rng(), kdf_name));
                    Z_V = kas->derive_key(0, pubkey_CAVS_static).bits_of();
                }

                //We need to transform Z securevector in vector to compare them
                std::vector<uint8_t> Z_Uvec(Z_U.begin(), Z_U.end());
                std::vector<uint8_t> Z_Vvec(Z_V.begin(), Z_V.end());

                // The calculated Z_U must match Z, and Z_V must match Z (So Z_U == Z_V)
                if ( !((Z == Z_Uvec) && (Z == Z_Vvec)) ){
                    // There was a disagreement on the Z!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (7 - IUT's Static private key d changed-prikey validity)" || test_result == "F (8 - Z changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("Z changed, but expected the following output: "+test_result);
                        if (!initiator){
                            result.test_eq("Z_V agreement", Z_U, Z);
                        } else {
                            result.test_eq("Z_U agreement", Z_V, Z);
                        }
                    }
                    return result;
                }

                // Use the KDF to derive the secret value.
                std::unique_ptr<Botan::KDF> kdf(Botan::SP800_56A_Hash::create("SP800-56A("+hash_name+")"));
                Botan::secure_vector<uint8_t> DKM;
                DKM = kdf->derive_key(HMACKeySize, Z_U, "", OI_str);

                std::vector<uint8_t> DKMvec(DKM.begin(), DKM.end());

                // DKM must match the test DKM
                if (!(DKMvec == test_DKM)){
                    // There was a disagreement on the DKM!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (9 - DKM changed )" || test_result == "F (10 - OI changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("DKM changed, but expected the following output: "+test_result);
                        result.test_eq("DKM agreement", DKM, test_DKM);
                    }
                    return result;
                }


                // Use the DKM as the HMAC key, and set the HMAC data to be MacData (The "Standard Test Message" + OI(OtherInfo/FixedInfo))
                Botan::secure_vector<uint8_t> IUTTag;
                std::unique_ptr<Botan::MessageAuthenticationCode> m_mac(Botan::MessageAuthenticationCode::create_or_throw(HMAC_name));
                m_mac->set_key(DKM);
                m_mac->update(MacData);
                IUTTag = m_mac->final();
                // Truncate the result to the specified HMACTagSize (a KASVS requirement, there should be no real reason to do this)
                IUTTag.resize(HMACTagSize);

                std::vector<uint8_t> IUTTagvec(IUTTag.begin(), IUTTag.end());

                if (!(IUTTagvec == CAVSTag)){
                    // There was a disagreement on the Tag!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (11 - MACData changed )" || test_result == "F (12 - Tag changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("CAVSTag/IUTTag changed, but expected the following output: "+test_result);
                        result.test_eq("HMAC Tag agreement", IUTTag, CAVSTag);
                    }
                    return result;
                }

                result.test_eq("HMAC Tag agreement", IUTTag, CAVSTag); // The calculated IUTTag must match the CAVSTag
                return result;
            }
        };
        BOTAN_REGISTER_TEST("pubkey", "KAS_ECC_OPDH_NOKC", KAS_Validity_Test_ECCOnePassDH_KDFConcat_NOKC);




        class KAS_Validity_Test_ECCOnePassDH_KDFConcat_KC final : public Text_Based_Test
        {
        public:
            KAS_Validity_Test_ECCOnePassDH_KDFConcat_KC()
                : Text_Based_Test(
                      "pubkey/KASValidityTest_ECCOnePassDH_KDFConcat_KC_all_2014_2016.vec",
                      "Z,OI,CAVSTag,MacData,DKM,Result",
                      "COUNT,deIUT,dsIUT,QeIUTx,QeIUTy,QsIUTx,QsIUTy,deCAVS,dsCAVS,QeCAVSx,QeCAVSy,QsCAVSx,QsCAVSy,NonceEphemCAVS,NonceEphemIUT") {}

            std::unique_ptr<Botan::Private_Key> load_private(const std::string &group_id,
                                                             const VarMap &vars,
                                                             const std::string &varname)
            {
                Botan::EC_Group group(group_id);
                Botan::BigInt secret = Botan::BigInt("0x" + vars.get_opt_str(varname, "invalid"));
                std::unique_ptr<Botan::Private_Key> key(new Botan::ECDH_PrivateKey(Test::rng(), group, secret));
                return key;
            }

            std::vector<uint8_t> load_public(const std::string &group_id, const VarMap &vars, const std::string &varname)
            {
                // We need to convert the (Qx,Qy) values into a EC_Point
                Botan::BigInt Qx = Botan::BigInt("0x" + vars.get_opt_str(varname + "x", "invalid"));
                Botan::BigInt Qy = Botan::BigInt("0x" + vars.get_opt_str(varname + "y", "invalid"));
                    
                Botan::EC_Group group(group_id);
                Botan::EC_Point publicpoint = Botan::EC_Point(group.get_base_point().get_curve(), Qx, Qy);
                if (!publicpoint.on_the_curve() || publicpoint.is_zero()){
                    throw Botan::Decoding_Error("Point was not on the curve");
                }
                // Once converted into a point, we need to generate the Octet-String representation.
                return publicpoint.encode(Botan::EC_Point_Format::Uncompressed);
            }

            // Code from https://stackoverflow.com/questions/236129/how-do-i-iterate-over-the-words-of-a-string
            // Evan Teran - https://stackoverflow.com/users/13430
            template <typename Out>
            void split(const std::string &s, char delim, Out result) {
                std::istringstream iss(s);
                std::string item;
                while (std::getline(iss, item, delim)) {
                    *result++ = item;
                }
            }

            std::vector<std::string> split(const std::string &s, char delim) {
                std::vector<std::string> elems;
                split(s, delim, std::back_inserter(elems));
                return elems;
            }
            // End external code


            struct key_data {
                Botan::secure_vector<uint8_t> priv_key;
                std::vector<uint8_t> pub_key;
            };

            void gen_key_data(const std::string curve_name, key_data &key_data_out){
                Botan::Processor_RNG rng;
                std::unique_ptr<Botan::Private_Key> key(Botan::create_private_key("ECDH", rng, curve_name));
                const Botan::PK_Key_Agreement_Key& ka_key = dynamic_cast<const Botan::PK_Key_Agreement_Key&>(*key);
                Botan::BER_Decoder(ka_key.private_key_bits())
                .start_cons(Botan::ASN1_Type::Sequence, Botan::ASN1_Class::Universal)
                    .decode_and_check<size_t>(1, "Unknown value! Expecting Integer (1)")
                    .decode(key_data_out.priv_key, Botan::ASN1_Type::OctetString)
                    .start_cons(Botan::ASN1_Type::Boolean, Botan::ASN1_Class::ExplicitContextSpecific)
                    .decode(key_data_out.pub_key, Botan::ASN1_Type::BitString)
                    .end_cons()
                    .discard_remaining()
                .end_cons();
            }

            std::unique_ptr<Botan::Private_Key> load_private(const std::string &group_id,
                                                             const std::string &priv_data)
            {
                Botan::EC_Group group(group_id);
                const Botan::BigInt secret = Botan::BigInt("0x" + priv_data);
                std::unique_ptr<Botan::Private_Key> key(new Botan::ECDH_PrivateKey(rng(), group, secret));
                return key;
            }

            Test::Result run_one_test(const std::string &tag_name, const VarMap &vars) override
            {
                const std::vector<uint8_t> Z = vars.get_req_bin("Z");
                const std::vector<uint8_t> test_DKM = vars.get_req_bin("DKM");
                const std::vector<uint8_t> OI = vars.get_req_bin("OI");
                const std::string OI_str(OI.begin(), OI.end());
                const std::string kdf_name = "Raw";
                std::string curve_name;
                std::string HMAC_name;
                std::string hash_name;
                int HMACKeySize = 0;
                int HMACTagSize = 0;
                const std::string test_result = vars.get_req_str("Result");

                std::vector<uint8_t> MacData = vars.get_req_bin("MacData");
                std::vector<uint8_t> CAVSTag = vars.get_req_bin("CAVSTag");

                /*
                    Unfortunately, some configuration details are backed-in, 
                    as parsing this would be too much of a hassle for a dead format anyways.
                    [EB]
                        [Curve selected:  P-224]
                        [SHA(s) supported (for use in the KDF function):  SHA224 SHA256 SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA224 SHA256 SHA384 SHA512]
                        [HMACKeySize(in bits): 112]
                        [HMAC Tag length(in bits): 64]

                    [EC]
                        [Curve selected:  P-256]
                        [SHA(s) supported (for use in the KDF function):  SHA256 SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA256 SHA384 SHA512]
                        [HMACKeySize(in bits): 128]
                        [HMAC Tag length(in bits): 64]


                    [ED]
                        [Curve selected:  P-384]
                        [SHA(s) supported (for use in the KDF function):  SHA384 SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA384 SHA512]
                        [HMACKeySize(in bits):  192]
                        [HMAC Tag length(in bits):  192]


                    [EE]
                        [Curve selected:  P-521]
                        [SHA(s) supported (for use in the KDF function):  SHA512]
                        [MAC algorithm supported:  HMAC]
                        [HMAC SHAs supported:  SHA512]
                        [HMACKeySize(in bits):  256]
                        [HMAC Tag length(in bits):  256]

                */

                // Internally map the algorithm name to the recognizable format.
                if (tag_name.rfind("EB") == 0){
                    curve_name = "secp224r1";
                    HMACKeySize = 112/8;
                    HMACTagSize = 64/8;
                } else if (tag_name.rfind("EC") == 0){
                    curve_name = "secp256r1";
                    HMACKeySize = 128/8;
                    HMACTagSize = 64/8;
                } else if (tag_name.rfind("ED") == 0){
                    curve_name = "secp384r1";
                    HMACKeySize = 192/8;
                    HMACTagSize = 192/8;
                } else if (tag_name.rfind("EE") == 0){
                    curve_name = "secp521r1";
                    HMACKeySize = 256/8;
                    HMACTagSize = 256/8;
                } else if (tag_name.rfind("FA") == 0){
                    curve_name = "brainpool256r1";
                    HMACKeySize = 128/8;
                    HMACTagSize = 64/8;
                } else if (tag_name.rfind("FB") == 0){
                    curve_name = "brainpool384r1";
                    HMACKeySize = 192/8;
                    HMACTagSize = 192/8;
                } else if (tag_name.rfind("FC") == 0){
                    curve_name = "brainpool512r1";
                    HMACKeySize = 256/8;
                    HMACTagSize = 256/8;
                }
                std::vector<std::string> str_split = split(tag_name, ' ');
                hash_name = str_split[2];
                if (hash_name == "SHA224"){
                    hash_name = "SHA-224";
                } else if (hash_name == "SHA256"){
                    hash_name = "SHA-256";
                } else if (hash_name == "SHA384"){
                    hash_name = "SHA-384";
                } else if (hash_name == "SHA512"){
                    hash_name = "SHA-512";
                }

                HMAC_name = str_split[4];
                if (HMAC_name == "SHA224"){
                    HMAC_name = "HMAC(SHA-224)";
                } else if (HMAC_name == "SHA256"){
                    HMAC_name = "HMAC(SHA-256)";
                } else if (HMAC_name == "SHA384"){
                    HMAC_name = "HMAC(SHA-384)";
                } else if (HMAC_name == "SHA512"){
                    HMAC_name = "HMAC(SHA-512)";
                }

                Test::Result result("SP 800-56A R3 - ECC OnePassDH KDFConcat Validity (With Key Confirmation) "  + tag_name + " key agreement");

                // Load the private and public key data for U and V
                // (realistically, only one of the sides should be calculated, as based on the CAVP test file name
                // (resp - init (Remember that those values were renamed to U and V))but as we have all the data, 
                // we can fully validate it.) This gives us more test vectors, literally for free.
                // This performs a minor form of PKV (Public Key Verification)

                // Remember: CAVS is U and IUT is V (not that it matters, but it should be consistent)
                // TODO: Check that the validation of the public components is the same than on SP 800-56Ar3
                std::unique_ptr<Botan::Private_Key> privkey_CAVS_static;
                std::vector<uint8_t> pubkey_CAVS_static;
                std::unique_ptr<Botan::Private_Key> privkey_CAVS_ephemeral;
                std::vector<uint8_t> pubkey_CAVS_ephemeral;
                std::unique_ptr<Botan::Private_Key> privkey_IUT_static;
                std::vector<uint8_t> pubkey_IUT_static;
                std::unique_ptr<Botan::Private_Key> privkey_IUT_ephemeral;
                std::vector<uint8_t> pubkey_IUT_ephemeral;

                key_data ephemeral_keys;
                gen_key_data(curve_name, ephemeral_keys);

                bool initiator = true;


                // Let's determine if we are receiving or sending
                if (vars.get_opt_str("deIUT", "").compare("") == 0){
                    // No deIUT (responder, we should have deCAVS and dsIUT)
                    try {
                        privkey_CAVS_ephemeral = load_private(curve_name, vars, "deCAVS");
                        pubkey_CAVS_ephemeral = load_public(curve_name, vars, "QeCAVS");
                    } catch (Botan::Exception e){
                        if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                            if (test_result == "F (3 - CAVS's Ephemeral public key X fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Ephemeral public key X fails PKV, but expected the following output: "+test_result);
                            }
                        } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                            if (test_result == "F (4 - CAVS's Ephemeral public key Y fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Ephemeral public key Y fails PKV, but expected the following output: "+test_result);
                            }
                        } else if (!strncmp(e.what(), "Point was not on the curve", 26)){
                            if (test_result == "F (3 - CAVS's Ephemeral public key X fails PKV 5.6.2.5)" || 
                                            "F (4 - CAVS's Ephemeral public key Y fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Ephemeral public key fails PKV, but expected the following output: "+test_result);
                            }
                        }
                        return result;
                    }

                    try {
                        privkey_IUT_static = load_private(curve_name, vars, "dsIUT");
                        pubkey_IUT_static = load_public(curve_name, vars, "QsIUT");
                    } catch (Botan::Exception e){
                        if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                            if (test_result == "F (5 - IUT's Static public key X fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("IUT's Static public key X fails PKV, but expected the following output: "+test_result);
                            }
                        } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                            if (test_result == "F (6 - IUT's Static public key Y fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("IUT's Static public key Y fails PKV, but expected the following output: "+test_result);
                            }
                        } else if (!strncmp(e.what(), "Point was not on the curve", 26)){
                            if (test_result == "F (5 - IUT's Static public key X fails PKV 5.6.2.5)" || 
                                            "F (6 - IUT's Static public key Y fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("IUT's Static public key fails PKV, but expected the following output: "+test_result);
                            }
                        }
                        return result;
                    }

                    initiator = false;
                } else {
                    // No deCAVS (initiator, we should have deIUT)
                    privkey_IUT_ephemeral = load_private(curve_name, vars, "deIUT");
                    pubkey_IUT_ephemeral = load_public(curve_name, vars, "QeIUT");

                    try {
                        privkey_CAVS_static = load_private(curve_name, vars, "dsCAVS");
                        pubkey_CAVS_static = load_public(curve_name, vars, "QsCAVS");
                    } catch (Botan::Exception e){
                        if (!strncmp(e.what(), "Invalid EC_Point affine x", 25)){
                            if (test_result == "F (1 - CAVS's Static public key X fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Static public key X fails PKV, but expected the following output: "+test_result);
                            }
                        } else if (!strncmp(e.what(), "Invalid EC_Point affine y", 25)){
                            if (test_result == "F (2 - CAVS's Static public key Y fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Static public key Y fails PKV, but expected the following output: "+test_result);
                            }
                        } else if (!strncmp(e.what(), "Point was not on the curve", 26) || !strncmp(e.what(), "Cannot convert zero point to affine", 35)){
                            if (test_result == "F (1 - CAVS's Static public key X fails PKV 5.6.2.5)" || 
                                            "F (2 - CAVS's Static public key Y fails PKV 5.6.2.5)"){
                                result.test_success();
                            } else {
                                result.test_failure("CAVS's Static public key fails PKV, but expected the following output: "+test_result);
                            }
                        }
                        return result;
                    }

                    initiator = true;
                }


                std::unique_ptr<Botan::PK_Key_Agreement> kas;

                Botan::secure_vector<uint8_t> Z_U;
                Botan::secure_vector<uint8_t> Z_V;

                if (!initiator){
                    // Calculate Z (From CAVS (U) side)
                    kas.reset(new Botan::PK_Key_Agreement(*privkey_CAVS_ephemeral, Test::rng(), kdf_name));
                    Z_U = kas->derive_key(0, pubkey_IUT_static).bits_of();

                    // Calculate Z (From IUT (V) side)
                    kas.reset(new Botan::PK_Key_Agreement(*privkey_IUT_static, Test::rng(), kdf_name));
                    Z_V = kas->derive_key(0, pubkey_CAVS_ephemeral).bits_of();
                } else {
                    // Calculate Z (From CAVS (U) side)
                    kas.reset(new Botan::PK_Key_Agreement(*privkey_CAVS_static, Test::rng(), kdf_name));
                    Z_U = kas->derive_key(0, pubkey_IUT_ephemeral).bits_of();

                    // Calculate Z (From IUT (V) side)
                    kas.reset(new Botan::PK_Key_Agreement(*privkey_IUT_ephemeral, Test::rng(), kdf_name));
                    Z_V = kas->derive_key(0, pubkey_CAVS_static).bits_of();
                }

                //We need to transform Z securevector in vector to compare them
                std::vector<uint8_t> Z_Uvec(Z_U.begin(), Z_U.end());
                std::vector<uint8_t> Z_Vvec(Z_V.begin(), Z_V.end());

                // The calculated Z_U must match Z, and Z_V must match Z (So Z_U == Z_V)
                if ( !((Z == Z_Uvec) && (Z == Z_Vvec)) ){
                    // There was a disagreement on the Z!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (7 - IUT's Static private key d changed-prikey validity)" || test_result == "F (8 - Z changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("Z changed, but expected the following output: "+test_result);
                        if (!initiator){
                            result.test_eq("Z_V agreement", Z_U, Z);
                        } else {
                            result.test_eq("Z_U agreement", Z_V, Z);
                        }
                    }
                    return result;
                }

                // Use the KDF to derive the secret value.
                std::unique_ptr<Botan::KDF> kdf(Botan::SP800_56A_Hash::create("SP800-56A("+hash_name+")"));
                Botan::secure_vector<uint8_t> DKM;
                DKM = kdf->derive_key(HMACKeySize, Z_U, "", OI_str);

                std::vector<uint8_t> DKMvec(DKM.begin(), DKM.end());

                // DKM must match the test DKM
                if (!(DKMvec == test_DKM)){
                    // There was a disagreement on the DKM!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (9 - DKM changed )" || test_result == "F (10 - OI changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("DKM changed, but expected the following output: "+test_result);
                        result.test_eq("DKM agreement", DKM, test_DKM);
                    }
                    return result;
                }


                // Use the DKM as the HMAC key, and set the HMAC data to be MacData (The "Standard Test Message" + OI(OtherInfo/FixedInfo))
                Botan::secure_vector<uint8_t> IUTTag;
                std::unique_ptr<Botan::MessageAuthenticationCode> m_mac(Botan::MessageAuthenticationCode::create_or_throw(HMAC_name));
                m_mac->set_key(DKM);
                m_mac->update(MacData);
                IUTTag = m_mac->final();
                // Truncate the result to the specified HMACTagSize (a KASVS requirement, there should be no real reason to do this)
                IUTTag.resize(HMACTagSize);

                std::vector<uint8_t> IUTTagvec(IUTTag.begin(), IUTTag.end());

                if (!(IUTTagvec == CAVSTag)){
                    // There was a disagreement on the Tag!
                    // Check out if the expected Result asked for this.
                    if (test_result == "F (11 - MACData changed )" || test_result == "F (12 - Tag changed )"){
                        result.test_success();
                    } else {
                        result.test_failure("CAVSTag/IUTTag changed, but expected the following output: "+test_result);
                        result.test_eq("HMAC Tag agreement", IUTTag, CAVSTag);
                    }
                    return result;
                }

                result.test_eq("HMAC Tag agreement", IUTTag, CAVSTag); // The calculated IUTTag must match the CAVSTag
                return result;
            }
        };
        BOTAN_REGISTER_TEST("pubkey", "KAS_ECC_OPDH_KC", KAS_Validity_Test_ECCOnePassDH_KDFConcat_KC);

    }
}

#endif