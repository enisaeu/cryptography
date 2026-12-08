/*
* (C) 2021 dC_CiberSec (equipo desarollo Botan-CCN) <botan-ccn@dccibersec.com>
* Based in code by:
* (C) 2010,2014,2015,2019 Jack Lloyd
* (C) 2019 Matthias Gierlings
* (C) 2015 René Korthaus
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "cli.h"

#include <botan/auto_rng.h>
#include <botan/ec_group.h>

#if defined(BOTAN_HAS_ECDH)
    #include <botan/ecdh.h>
#endif

#if defined(BOTAN_HAS_PROCESSOR_RNG)
   #include <botan/processor_rng.h>
#endif

#if defined(BOTAN_HAS_PUBLIC_KEY_CRYPTO)
   #include <botan/pk_algs.h>
   #include <botan/ber_dec.h>
   #include <botan/kdf.h>
   #include <botan/pubkey.h>
   #include <botan/base64.h>
   #include <botan/hex.h>
   #include <botan/rng.h>

   #include <botan/pk_keys.h>
   #include <botan/x509_key.h>
   #include <botan/pkcs8.h>
   #include <botan/internal/workfactor.h>
   #include <botan/data_src.h>
#endif

#if defined(BOTAN_HAS_MAC)
   #include <botan/mac.h>
#endif

#if defined(BOTAN_HAS_SP800_56A)
   #include <botan/internal/sp800_56a.h>
#endif

#if defined(BOTAN_HAS_ECC_PUBLIC_KEY_CRYPTO)
   #include <botan/ecc_key.h>
#endif

#include <iostream>
#include <fstream>
#include <algorithm>

#if defined(BOTAN_HAS_PUBLIC_KEY_CRYPTO) && defined(BOTAN_HAS_ECDH) && defined(BOTAN_HAS_PROCESSOR_RNG) \
&& defined(BOTAN_HAS_MAC) && defined(BOTAN_HAS_SP800_56A) && defined(BOTAN_HAS_ECC_PUBLIC_KEY_CRYPTO)

namespace Botan_CLI {

class PK_KAS_Vector_Keygen final : public Command
   {
   public:
      PK_KAS_Vector_Keygen() : Command("kas_vector_keygen --tag_name=all --ammount=1") {}

      std::string group() const override
      {
         return "pubkey";
      }

      std::string description() const override
      {
         return "Generate custom test vectors for KAS";
      }

      struct key_data {
         Botan::secure_vector<uint8_t> priv_key;
         std::vector<uint8_t> pub_key;
      };

      std::unique_ptr<Botan::Private_Key> load_private(const std::string &group_id,
                                                         const std::string &priv_data)
      {
            Botan::EC_Group group(group_id);
            const Botan::BigInt secret = Botan::BigInt("0x" + priv_data);
            std::unique_ptr<Botan::Private_Key> key(new Botan::ECDH_PrivateKey(rng(), group, secret));
            return key;
      }

      void gen_key_data(const std::string curve_name, key_data &key_data_out){
         Botan::Processor_RNG rng;
         std::unique_ptr<Botan::Private_Key> key(Botan::create_private_key("ECDH", rng, curve_name));
         const Botan::PK_Key_Agreement_Key& ka_key = dynamic_cast<const Botan::PK_Key_Agreement_Key&>(*key);
         Botan::BER_Decoder(ka_key.private_key_bits())
         .start_cons(Botan::ASN1_Type::Sequence, Botan::ASN1_Class::Universal)
            .decode_and_check<size_t>(1, "Unknown value! Expecting Integer (1)")
            .decode(key_data_out.priv_key, Botan::ASN1_Type::OctetString)
            .start_cons(Botan::ASN1_Type::Boolean, Botan::ASN1_Class::Private)
               .decode(key_data_out.pub_key, Botan::ASN1_Type::BitString)
            .end_cons()
            .discard_remaining()
         .end_cons();
      }

      void go() override
      {
         const std::string algo = "ECDH";
         const std::string tag_name_arg = get_arg_or("tag_name","EB");
         const uint32_t ammount = get_arg_u32("ammount");
         const std::string kdf_name = "Raw";


         std::string curve_name;
         std::vector<std::string> HMAC_names;
         uint32_t HMACKeySize = 0;
         uint32_t HMACTagSize = 0;
         size_t OISize = 47;
         std::vector<std::string> hash_names;

         std::vector<std::string> tag_names;

         if (tag_name_arg == "all"){
            tag_names = {"EB", "EC", "ED", "EE", "FA", "FB", "FC"};
         } else if (tag_name_arg == "all_nist"){
            tag_names = {"EB", "EC", "ED", "EE"};
         } else if (tag_name_arg == "all_bpool"){
            tag_names = {"FA", "FB", "FC"};
         } else {
            tag_names.push_back(tag_name_arg);
         }

         /*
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

            [FA]
            [Curve selected:  brainpool256r1]
            [SHA(s) supported (for use in the KDF function):  SHA224 SHA256 SHA384 SHA512]
            [MAC algorithm supported:  HMAC]
            [HMAC SHAs supported:  SHA224 SHA256 SHA384 SHA512]
            [HMACKeySize(in bits):  128]
            [HMAC Tag length(in bits):  64]

            [FB]
            [Curve selected:  brainpool384r1]
            [SHA(s) supported (for use in the KDF function):  SHA256 SHA384 SHA512]
            [MAC algorithm supported:  HMAC]
            [HMAC SHAs supported:  SHA256 SHA384 SHA512]
            [HMACKeySize(in bits):  192]
            [HMAC Tag length(in bits):  192]

            [FC]
            [Curve selected:  brainpool512r1]
            [SHA(s) supported (for use in the KDF function):  SHA384 SHA512]
            [MAC algorithm supported:  HMAC]
            [HMAC SHAs supported:  SHA384 SHA512]
            [HMACKeySize(in bits):  256]
            [HMAC Tag length(in bits):  256]
         */

         for(const std::string &tag_name : tag_names){

            if (tag_name.rfind("EB") == 0){
               curve_name = "secp224r1";
               HMAC_names = {"HMAC(SHA-224)", "HMAC(SHA-256)", "HMAC(SHA-384)", "HMAC(SHA-512)"};
               hash_names = {"SHA-224", "SHA-256", "SHA-384", "SHA-512"};
               HMACKeySize = 112/8;
               HMACTagSize = 64/8;
            } else if (tag_name.rfind("EC") == 0){
               curve_name = "secp256r1";
               HMAC_names = {"HMAC(SHA-256)", "HMAC(SHA-384)", "HMAC(SHA-512)"};
               hash_names = {"SHA-256","SHA-384","SHA-512"};
               HMACKeySize = 128/8;
               HMACTagSize = 64/8;
            } else if (tag_name.rfind("ED") == 0){
               curve_name = "secp384r1";
               HMAC_names = {"HMAC(SHA-384)", "HMAC(SHA-512)"};
               hash_names = {"SHA-384","SHA-512"};
               HMACKeySize = 192/8;
               HMACTagSize = 192/8;
            } else if (tag_name.rfind("EE") == 0){
               curve_name = "secp521r1";
               HMAC_names = {"HMAC(SHA-512)"};
               hash_names = {"SHA-512"};
               HMACKeySize = 256/8;
               HMACTagSize = 256/8;
            } else if (tag_name.rfind("FA") == 0){
               curve_name = "brainpool256r1";
               HMAC_names = {"HMAC(SHA-224)", "HMAC(SHA-256)", "HMAC(SHA-384)", "HMAC(SHA-512)"};
               hash_names = {"SHA-224", "SHA-256", "SHA-384", "SHA-512"};
               HMACKeySize = 128/8;
               HMACTagSize = 64/8;
            } else if (tag_name.rfind("FB") == 0){
               curve_name = "brainpool384r1";
               HMAC_names = {"HMAC(SHA-256)", "HMAC(SHA-384)", "HMAC(SHA-512)"};
               hash_names = {"SHA-256","SHA-384","SHA-512"};
               HMACKeySize = 192/8;
               HMACTagSize = 192/8;
            } else if (tag_name.rfind("FC") == 0){
               curve_name = "brainpool512r1";
               HMAC_names = {"HMAC(SHA-384)", "HMAC(SHA-512)"};
               hash_names = {"SHA-384","SHA-512"};
               HMACKeySize = 256/8;
               HMACTagSize = 256/8;
            }

            Botan::Processor_RNG rng;

            std::unique_ptr<Botan::Private_Key> privkey_CAVS_static;
            std::vector<uint8_t> pubkey_CAVS_static;
            std::unique_ptr<Botan::Private_Key> privkey_CAVS_ephemeral;
            std::vector<uint8_t> pubkey_CAVS_ephemeral;
            std::unique_ptr<Botan::Private_Key> privkey_IUT_static;
            std::vector<uint8_t> pubkey_IUT_static;
            std::unique_ptr<Botan::Private_Key> privkey_IUT_ephemeral;
            std::vector<uint8_t> pubkey_IUT_ephemeral;

            
            for(const std::string &HMAC_name : HMAC_names){
               for(const std::string &hash_name : hash_names){
                  // Sample: [EB - SHA224 HMAC SHA224]
                  std::string CAVS_hash_name = hash_name;
                  CAVS_hash_name.erase(std::remove(CAVS_hash_name.begin(), CAVS_hash_name.end(), '-'), CAVS_hash_name.end());
                  std::string CAVS_HMAC_name = HMAC_name;
                  CAVS_HMAC_name.erase(std::remove(CAVS_HMAC_name.begin(), CAVS_HMAC_name.end(), '-'), CAVS_HMAC_name.end());
                  CAVS_HMAC_name = CAVS_HMAC_name.substr(5,6);
                  std::cout << "[" + tag_name +" - "+ CAVS_hash_name +" HASH " + CAVS_HMAC_name +"]" << std::endl;
                  for (uint32_t i = 0; i < ammount; i++ ){

                     Botan::EC_Group ec_group(curve_name);

                     key_data CAVS_static_keys;
                     gen_key_data(curve_name, CAVS_static_keys);
                     key_data CAVS_ephemeral_keys;
                     gen_key_data(curve_name, CAVS_ephemeral_keys);
                     key_data IUT_static_keys;
                     gen_key_data(curve_name, IUT_static_keys);
                     key_data IUT_ephemeral_keys;
                     gen_key_data(curve_name, IUT_ephemeral_keys);

                     privkey_CAVS_static     = load_private(curve_name, Botan::hex_encode(CAVS_static_keys.priv_key));
                     privkey_CAVS_ephemeral  = load_private(curve_name, Botan::hex_encode(CAVS_ephemeral_keys.priv_key));
                     privkey_IUT_static      = load_private(curve_name, Botan::hex_encode(IUT_static_keys.priv_key));
                     privkey_IUT_ephemeral   = load_private(curve_name, Botan::hex_encode(IUT_ephemeral_keys.priv_key));
                     
                     pubkey_CAVS_static      = CAVS_static_keys.pub_key;
                     pubkey_CAVS_ephemeral   = CAVS_ephemeral_keys.pub_key;
                     pubkey_IUT_static       = IUT_static_keys.pub_key;
                     pubkey_IUT_ephemeral    = IUT_ephemeral_keys.pub_key;

                     std::cout << "dsCAVS = " + Botan::hex_encode(CAVS_static_keys.priv_key) + "\n";
                     std::cout << "QsCAVSx = " + ec_group.OS2ECP(CAVS_static_keys.pub_key).get_x().to_hex_string() + "\n";
                     std::cout << "QsCAVSy = " + ec_group.OS2ECP(CAVS_static_keys.pub_key).get_y().to_hex_string() + "\n";

                     std::cout << "deCAVS = " + Botan::hex_encode(CAVS_ephemeral_keys.priv_key) + "\n";
                     std::cout << "QeCAVSx = " + ec_group.OS2ECP(CAVS_ephemeral_keys.pub_key).get_x().to_hex_string() + "\n";
                     std::cout << "QeCAVSy = " + ec_group.OS2ECP(CAVS_ephemeral_keys.pub_key).get_y().to_hex_string() + "\n";
                     
                     std::string QeCAVSx = ec_group.OS2ECP(CAVS_ephemeral_keys.pub_key).get_x().to_hex_string();
                     std::string QeCAVSy = ec_group.OS2ECP(CAVS_ephemeral_keys.pub_key).get_y().to_hex_string();

                     std::cout << "dsIUT = " + Botan::hex_encode(IUT_static_keys.priv_key) + "\n";
                     std::cout << "QsIUTx = " + ec_group.OS2ECP(IUT_static_keys.pub_key).get_x().to_hex_string() + "\n";
                     std::cout << "QsIUTy = " + ec_group.OS2ECP(IUT_static_keys.pub_key).get_y().to_hex_string() + "\n";

                     std::cout << "deIUT = " + Botan::hex_encode(IUT_ephemeral_keys.priv_key) + "\n";
                     std::cout << "QeIUTx = " + ec_group.OS2ECP(IUT_ephemeral_keys.pub_key).get_x().to_hex_string() + "\n";
                     std::cout << "QeIUTy = " + ec_group.OS2ECP(IUT_ephemeral_keys.pub_key).get_y().to_hex_string() + "\n";

                     std::string QeIUTx = ec_group.OS2ECP(IUT_ephemeral_keys.pub_key).get_x().to_hex_string();
                     std::string QeIUTy = ec_group.OS2ECP(IUT_ephemeral_keys.pub_key).get_y().to_hex_string();

                     std::unique_ptr<Botan::PK_Key_Agreement> kas;

                     // Calculate Zs (From CAVS (U) side)
                     kas.reset(new Botan::PK_Key_Agreement(*privkey_CAVS_static, rng, kdf_name));
                     Botan::secure_vector<uint8_t> Zs_U = kas->derive_key(0, pubkey_IUT_static).bits_of();

                     // Calculate Zs (From IUT (V) side)
                     kas.reset(new Botan::PK_Key_Agreement(*privkey_IUT_static, rng, kdf_name));
                     Botan::secure_vector<uint8_t> Zs_V = kas->derive_key(0, pubkey_CAVS_static).bits_of();

                     // Calculate Ze (From CAVS (U) side)
                     kas.reset(new Botan::PK_Key_Agreement(*privkey_CAVS_ephemeral, rng, kdf_name));
                     Botan::secure_vector<uint8_t> Ze_U = kas->derive_key(0, pubkey_IUT_ephemeral).bits_of();

                     // Calculate Ze (From IUT (V) side)
                     kas.reset(new Botan::PK_Key_Agreement(*privkey_IUT_ephemeral, rng, kdf_name));
                     Botan::secure_vector<uint8_t> Ze_V = kas->derive_key(0, pubkey_CAVS_ephemeral).bits_of();

                     // Z = Ze || Zs (From CAVS (U) side)
                     Botan::secure_vector<uint8_t> Z_U;
                     Z_U.insert( Z_U.end(), Ze_U.begin(), Ze_U.end() );
                     Z_U.insert( Z_U.end(), Zs_U.begin(), Zs_U.end() );

                     // Z = Ze || Zs (From IUT (V) side)
                     Botan::secure_vector<uint8_t> Z_V;
                     Z_V.insert( Z_V.end(), Ze_V.begin(), Ze_V.end() );
                     Z_V.insert( Z_V.end(), Zs_V.begin(), Zs_V.end() );

                     // The calculated Z_U must match Z, and Z_V must match Z (So Z_U == Z_V)
                     if (Z_U != Z_V){
                        throw Botan::Decoding_Error("Z_U != Z_V");
                     }

                     std::cout << "Z = " + Botan::hex_encode(Botan::unlock(Z_U)) + "\n";

                     const std::vector<uint8_t> OI_str_raw = Botan::unlock(rng.random_vec(OISize));
                     const std::string OI_str_hex = Botan::hex_encode(OI_str_raw);
                     std::cout << "OI = " + OI_str_hex + "\n";
                     const std::string OI_str(OI_str_raw.begin(), OI_str_raw.end());

                     const std::vector<uint8_t> MacData = Botan::hex_decode("4b435f325f55a1b2c3d4e5434156536964"+QeIUTx+QeIUTy+QeCAVSx+QeCAVSy); // "Standard Test Message" + the public ephemeral keys concatenated
                     std::cout << "MacData = " + Botan::hex_encode(MacData) + "\n";

                     // Use the KDF to derive the secret value.
                     std::unique_ptr<Botan::KDF> kdf(Botan::SP800_56A_Hash::create("SP800-56A("+hash_name+")"));
                     Botan::secure_vector<uint8_t> DKM = kdf->derive_key(HMACKeySize, Z_U, "", OI_str);
                     std::cout << "DKM = " + Botan::hex_encode(Botan::unlock(DKM)) + "\n";

                     // Use the DKM as the HMAC key, and set the HMAC data to be MacData (The "Standard Test Message" + the public ephemeral keys concatenated)
                     Botan::secure_vector<uint8_t> CAVSTag;
                     std::unique_ptr<Botan::MessageAuthenticationCode> m_mac(Botan::MessageAuthenticationCode::create_or_throw(HMAC_name));
                     m_mac->set_key(DKM);
                     m_mac->update(MacData);
                     CAVSTag = m_mac->final();
                     // Truncate the result to the specified HMACTagSize (a KASVS requirement, there should be no real reason to do this)
                     CAVSTag.resize(HMACTagSize);
                     std::cout << "CAVSTag = " + Botan::hex_encode(Botan::unlock(CAVSTag)) + "\n";
                     std::cout << "Result = P (0 - Correct)\n";
                     std::cout << "\n\n\n";
                  }
               }
            }
         }
      }
   };

BOTAN_REGISTER_COMMAND("kas_vector_keygen", PK_KAS_Vector_Keygen);

}

#endif