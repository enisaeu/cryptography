/*
* ECDSA Tests
*
* (C) 2007 Falko Strenzke
*     2007 Manuel Hartl
*     2008,2015 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"
#include <botan/hex.h>
#include <numeric>
#include <iostream>
#include <botan/internal/rounding.h>
#include <botan/internal/point_mul.h>
#include <botan/reducer.h>

#if defined(BOTAN_HAS_ECDSA)
   #include <botan/data_src.h>
   #include <botan/ec_group.h>
   #include <botan/ecdsa.h>
   #include <botan/hash.h>
   #include <botan/pkcs8.h>
   #include <botan/pubkey.h>
#endif

#if defined(BOTAN_HAS_X509_CERTIFICATES)
   #include <botan/x509cert.h>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_ECDSA)

/**
* Tests whether the signing routine will work correctly in case
* the integer e that is constructed from the message (thus the hash
* value) is larger than n, the order of the base point.  Tests the
* signing function of the pk signer object
*/
Test::Result test_hash_larger_than_n() {
   Test::Result result("ECDSA Unit");

   Botan::EC_Group dom_pars("secp160r1");

   // n = 0x0100000000000000000001f4c8f927aed3ca752257 (21 bytes)

   Botan::ECDSA_PrivateKey priv_key(Test::rng(), dom_pars);

   std::vector<uint8_t> message(20);
   std::iota(message.begin(), message.end(), static_cast<uint8_t>(0));

#if defined(BOTAN_HAS_SHA1) || defined(BOTAN_HAS_SHA1_FOR_NON_CRYPTO)
#if defined(BOTAN_HAS_SHA1)
   auto sha1 = Botan::HashFunction::create("SHA-1");
#else
#if defined(BOTAN_HAS_SHA1_FOR_NON_CRYPTO)
   auto sha1 = Botan::HashFunction::create("FOR-NON-CRYPTO-USAGE-ONLY-SHA-1");
#endif
#endif
#endif
   auto sha224 = Botan::HashFunction::create("SHA-224");

#if defined(BOTAN_HAS_SHA1) || defined(BOTAN_HAS_SHA1_FOR_NON_CRYPTO)
   if(!sha1) {
      result.test_note("Skipping due to missing SHA-1");
      return result;
   }
#endif

   if(!sha224) {
      result.test_note("Skipping due to missing SHA-224");
      return result;
   }

#if defined(BOTAN_HAS_SHA1) || defined(BOTAN_HAS_SHA1_FOR_NON_CRYPTO)
#if defined(BOTAN_HAS_SHA1)
   Botan::PK_Signer pk_signer_160(priv_key, Test::rng(), "SHA-1");
   Botan::PK_Verifier pk_verifier_160(priv_key, "SHA-1");
#else
#if defined(BOTAN_HAS_SHA1_FOR_NON_CRYPTO)
   Botan::PK_Signer pk_signer_160(priv_key, Test::rng(), "FOR-NON-CRYPTO-USAGE-ONLY-SHA-1");
   Botan::PK_Verifier pk_verifier_160(priv_key, "FOR-NON-CRYPTO-USAGE-ONLY-SHA-1");
#endif
#endif

   // Verify we can sign and verify with SHA-1
   std::vector<uint8_t> signature_160 = pk_signer_160.sign_message(message, Test::rng());
   result.test_eq("message verifies", pk_verifier_160.verify_message(message, signature_160), true);
#endif

   // Verify we can sign and verify with SHA-224
   Botan::PK_Signer pk_signer(priv_key, Test::rng(), "SHA-224");
   std::vector<uint8_t> signature = pk_signer.sign_message(message, Test::rng());
   Botan::PK_Verifier pk_verifier(priv_key, "SHA-224");
   result.test_eq("message verifies", pk_verifier.verify_message(message, signature), true);

   return result;
}

   #if defined(BOTAN_HAS_X509_CERTIFICATES) && defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)
Test::Result test_decode_ecdsa_X509() {
   Test::Result result("ECDSA Unit");
   Botan::X509_Certificate cert(Test::data_file("x509/ecc/CSCA.CSCA.csca-germany.1.crt"));

   result.test_eq("correct signature oid", cert.signature_algorithm().oid().to_formatted_string(), "ECDSA/SHA-224");

   result.test_eq("serial number", cert.serial_number(), Botan::hex_decode("01"));
   result.test_eq("authority key id", cert.authority_key_id(), cert.subject_key_id());
   result.test_eq("key fingerprint",
                  cert.fingerprint("SHA-256"),
                  "3B:6C:99:1C:D6:5A:51:FC:EB:17:E3:AA:F6:3C:1A:DA:14:1F:82:41:30:6F:64:EE:FF:63:F3:1F:D6:07:14:9F");

   auto pubkey = cert.subject_public_key();
   result.test_eq("verify self-signed signature", cert.check_signature(*pubkey), true);

   return result;
}

Test::Result test_decode_ver_link_SHA256() {
   Test::Result result("ECDSA Unit");
   Botan::X509_Certificate root_cert(Test::data_file("x509/ecc/root2_SHA256.cer"));
   Botan::X509_Certificate link_cert(Test::data_file("x509/ecc/link_SHA256.cer"));

   auto pubkey = root_cert.subject_public_key();
   result.confirm("verified self-signed signature", link_cert.check_signature(*pubkey));
   return result;
}

#if defined(BOTAN_HAS_SHA1) || defined(BOTAN_HAS_SHA1_FOR_NON_CRYPTO)
Test::Result test_decode_ver_link_SHA1() {
   Botan::X509_Certificate root_cert(Test::data_file("x509/ecc/root_SHA1.163.crt"));
   Botan::X509_Certificate link_cert(Test::data_file("x509/ecc/link_SHA1.166.crt"));

   Test::Result result("ECDSA Unit");
   auto pubkey = root_cert.subject_public_key();

#if defined(BOTAN_HAS_SHA1)
   auto sha1 = Botan::HashFunction::create("SHA-1");
   if(!sha1) {
      result.confirm("verification of self-signed signature failed due to missing SHA-1",
                     !link_cert.check_signature(*pubkey));
      return result;
   }
#endif //BOTAN_HAS_SHA1
   result.confirm("verified self-signed signature", link_cert.check_signature(*pubkey));
   return result;
}
#endif //BOTAN_HAS_SHA1 OR SHA1_NON_CRYPTO
#endif

Test::Result test_sign_then_ver() {
   Test::Result result("ECDSA Unit");

   Botan::EC_Group dom_pars("secp160r1");
   Botan::ECDSA_PrivateKey ecdsa(Test::rng(), dom_pars);

   Botan::PK_Signer signer(ecdsa, Test::rng(), "SHA-256");

   auto msg = Botan::hex_decode("12345678901234567890abcdef12");
   std::vector<uint8_t> sig = signer.sign_message(msg, Test::rng());

   Botan::PK_Verifier verifier(ecdsa, "SHA-256");

   result.confirm("signature verifies", verifier.verify_message(msg, sig));

   result.confirm("invalid signature rejected", !verifier.verify_message(msg, Test::mutate_vec(sig)));

   return result;
}

Test::Result test_ec_sign() {
   Test::Result result("ECDSA Unit");

   try {
      Botan::EC_Group dom_pars("secp160r1");
      Botan::ECDSA_PrivateKey priv_key(Test::rng(), dom_pars);
      Botan::PK_Signer signer(priv_key, Test::rng(), "SHA-224");
      Botan::PK_Verifier verifier(priv_key, "SHA-224");

      for(size_t i = 0; i != 256; ++i) {
         signer.update(static_cast<uint8_t>(i));
      }
      std::vector<uint8_t> sig = signer.signature(Test::rng());

      for(size_t i = 0; i != 256; ++i) {
         verifier.update(static_cast<uint8_t>(i));
      }

      result.test_eq("ECDSA signature valid", verifier.check_signature(sig), true);

      // now check valid signature, different input
      for(size_t i = 1; i != 256; ++i)  //starting from 1
      {
         verifier.update(static_cast<uint8_t>(i));
      }

      result.test_eq("invalid ECDSA signature invalid", verifier.check_signature(sig), false);

      // now check with original input, modified signature

      sig[sig.size() / 2]++;
      for(size_t i = 0; i != 256; ++i) {
         verifier.update(static_cast<uint8_t>(i));
      }

      result.test_eq("invalid ECDSA signature invalid", verifier.check_signature(sig), false);
   } catch(std::exception& e) {
      result.test_failure("test_ec_sign", e.what());
   }

   return result;
}

Test::Result test_ecdsa_create_save_load() {
   Test::Result result("ECDSA Unit");

   std::string ecc_private_key_pem;
   const std::vector<uint8_t> msg = Botan::hex_decode("12345678901234567890abcdef12");
   std::vector<uint8_t> msg_signature;

   try {
      Botan::EC_Group dom_pars("secp160r1");
      Botan::ECDSA_PrivateKey key(Test::rng(), dom_pars);

      Botan::PK_Signer signer(key, Test::rng(), "SHA-256");
      msg_signature = signer.sign_message(msg, Test::rng());

      ecc_private_key_pem = Botan::PKCS8::PEM_encode(key);
   } catch(std::exception& e) {
      result.test_failure("create_pkcs8", e.what());
   }

   Botan::DataSource_Memory pem_src(ecc_private_key_pem);
   auto loaded_key = Botan::PKCS8::load_key(pem_src);
   Botan::ECDSA_PrivateKey* loaded_ec_key = dynamic_cast<Botan::ECDSA_PrivateKey*>(loaded_key.get());
   result.confirm("the loaded key could be converted into an ECDSA_PrivateKey", loaded_ec_key != nullptr);

   if(loaded_ec_key) {
      result.confirm("the loaded key produces equal encoding",
                     (ecc_private_key_pem == Botan::PKCS8::PEM_encode(*loaded_ec_key)));
      Botan::PK_Verifier verifier(*loaded_ec_key, "SHA-256");
      result.confirm("generated signature valid", verifier.verify_message(msg, msg_signature));
   }

   return result;
}

Test::Result test_unusual_curve() {
   Test::Result result("ECDSA Unit");

   //calc a curve which is not in the registry
   const Botan::BigInt p(
      "2117607112719756483104013348936480976596328609518055062007450442679169492999007105354629105748524349829824407773719892437896937279095106809");
   const Botan::BigInt a(
      "0x0a377dede6b523333d36c78e9b0eaa3bf48ce93041f6d4fc34014d08f6833807498deedd4290101c5866e8dfb589485d13357b9e78c2d7fbe9fe");
   const Botan::BigInt b(
      "0x0a9acf8c8ba617777e248509bcb4717d4db346202bf9e352cd5633731dd92a51b72a4dc3b3d17c823fcc8fbda4da08f25dea89046087342595a7");
   const Botan::BigInt order_g("0x0e1a16196e6000000000bc7f1618d867b15bb86474418f");
   const Botan::BigInt cofactor = Botan::BigInt::one();

   const BigInt Gx(
      "1503931002566715881584977704503341991763310127581173321974500299341775226206001860606586625324214456299149080935147329869147994265934715820");
   const BigInt Gy(
      "1774988776970033741491814582357926984496972046739476148938345272681378523636129776486407268230155403536112014267092770854858769258781598199");

   Botan::EC_Group dom_params(p, a, b, Gx, Gy, order_g, cofactor);

   Botan::EC_Point p_G = dom_params.point(Gx, Gy);

   if(!result.confirm("G is on curve", p_G.on_the_curve())) {
      return result;
   }

   Botan::ECDSA_PrivateKey key_odd_curve(Test::rng(), dom_params);
   std::string key_odd_curve_str = Botan::PKCS8::PEM_encode(key_odd_curve);

   Botan::DataSource_Memory key_data_src(key_odd_curve_str);
   auto loaded_key = Botan::PKCS8::load_key(key_data_src);

   result.confirm("reloaded key", loaded_key != nullptr);

   return result;
}

Test::Result test_encoding_options() {
   Test::Result result("ECDSA Unit");

   Botan::EC_Group group("secp256r1");
   Botan::ECDSA_PrivateKey key(Test::rng(), group);

   result.confirm("Default encoding is uncompressed", key.point_encoding() == Botan::EC_Point_Format::Uncompressed);

   const std::vector<uint8_t> enc_uncompressed = key.public_key_bits();

   key.set_point_encoding(Botan::EC_Point_Format::Compressed);

   result.confirm("set_point_encoding works", key.point_encoding() == Botan::EC_Point_Format::Compressed);

   const std::vector<uint8_t> enc_compressed = key.public_key_bits();

   result.test_lt("Comprssed points are smaller", enc_compressed.size(), enc_uncompressed.size());

   size_t size_diff = enc_uncompressed.size() - enc_compressed.size();

   result.test_gte("Compressed points smaller by group size", size_diff, 32);

   key.set_point_encoding(Botan::EC_Point_Format::Hybrid);

   result.confirm("set_point_encoding works", key.point_encoding() == Botan::EC_Point_Format::Hybrid);

   const std::vector<uint8_t> enc_hybrid = key.public_key_bits();

   result.test_eq("Hybrid point same size as uncompressed", enc_uncompressed.size(), enc_hybrid.size());

   #if !defined(BOTAN_HAS_SANITIZER_UNDEFINED)
   auto invalid_format = static_cast<Botan::EC_Point_Format>(99);

   result.test_throws("Invalid point format throws", "Invalid point encoding for EC_PublicKey", [&] {
      key.set_point_encoding(invalid_format);
   });
   #endif

   return result;
}

   #if defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)

Test::Result test_read_pkcs8() {
   Test::Result result("ECDSA Unit");

   const std::vector<uint8_t> msg = Botan::hex_decode("12345678901234567890abcdef12");

   try {
      Botan::DataSource_Stream key_stream(Test::data_file("x509/ecc/nodompar_private.pkcs8.pem"));
      auto loaded_key_nodp = Botan::PKCS8::load_key(key_stream);
      // anew in each test with unregistered domain-parameters
      Botan::ECDSA_PrivateKey* ecdsa_nodp = dynamic_cast<Botan::ECDSA_PrivateKey*>(loaded_key_nodp.get());
      if(!ecdsa_nodp) {
         throw Test_Error("Unable to load valid PKCS8 ECDSA key");
      }

      result.confirm("EC_Group is marked as explicit encoding", ecdsa_nodp->domain().used_explicit_encoding());

      Botan::PK_Signer signer(*ecdsa_nodp, Test::rng(), "SHA-256");
      Botan::PK_Verifier verifier(*ecdsa_nodp, "SHA-256");

      std::vector<uint8_t> signature_nodp = signer.sign_message(msg, Test::rng());

      result.confirm("signature valid", verifier.verify_message(msg, signature_nodp));

      try {
         Botan::DataSource_Stream key_stream2(Test::data_file("x509/ecc/withdompar_private.pkcs8.pem"));
         auto should_fail = Botan::PKCS8::load_key(key_stream2);
         result.test_failure("loaded key with unknown OID");
      } catch(std::exception&) {
         result.test_note("rejected key with unknown OID");
      }
   } catch(std::exception& e) {
      result.test_failure("read_pkcs8", e.what());
   }

   return result;
}

Test::Result test_ecc_key_with_rfc5915_extensions() {
   Test::Result result("ECDSA Unit");

   try {
      Botan::DataSource_Stream key_stream(Test::data_file("x509/ecc/ecc_private_with_rfc5915_ext.pem"));
      auto pkcs8 = Botan::PKCS8::load_key(key_stream);

      result.confirm("loaded RFC 5915 key", pkcs8 != nullptr);
      result.test_eq("key is ECDSA", pkcs8->algo_name(), "ECDSA");
      result.confirm("key type is ECDSA", dynamic_cast<Botan::ECDSA_PrivateKey*>(pkcs8.get()) != nullptr);
   } catch(std::exception& e) {
      result.test_failure("load_rfc5915_ext", e.what());
   }

   return result;
}

Test::Result test_ecc_key_with_rfc5915_parameters() {
   Test::Result result("ECDSA Unit");

   try {
      Botan::DataSource_Stream key_stream(Test::data_file("x509/ecc/ecc_private_with_rfc5915_parameters.pem"));
      auto pkcs8 = Botan::PKCS8::load_key(key_stream);

      result.confirm("loaded RFC 5915 key", pkcs8 != nullptr);
      result.test_eq("key is ECDSA", pkcs8->algo_name(), "ECDSA");
      result.confirm("key type is ECDSA", dynamic_cast<Botan::ECDSA_PrivateKey*>(pkcs8.get()) != nullptr);
   } catch(std::exception& e) {
      result.test_failure("load_rfc5915_params", e.what());
   }

   return result;
}

   #endif

Test::Result test_curve_registry() {
   Test::Result result("ECDSA Unit");

   for(const std::string& group_name : Botan::EC_Group::known_named_groups()) {
      try {
         Botan::EC_Group group(group_name);
         Botan::ECDSA_PrivateKey ecdsa(Test::rng(), group);

         Botan::PK_Signer signer(ecdsa, Test::rng(), "SHA-256");
         Botan::PK_Verifier verifier(ecdsa, "SHA-256");

         const std::vector<uint8_t> msg = Botan::hex_decode("12345678901234567890abcdef12");
         const std::vector<uint8_t> sig = signer.sign_message(msg, Test::rng());

         result.confirm("verified signature", verifier.verify_message(msg, sig));
      } catch(Botan::Invalid_Argument& e) {
         result.test_failure("testing " + group_name + ": " + e.what());
      }
   }

   return result;
}

class ECDSA_Unit_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

   #if defined(BOTAN_TARGET_OS_HAS_FILESYSTEM)
         results.push_back(test_read_pkcs8());
         results.push_back(test_ecc_key_with_rfc5915_extensions());
         results.push_back(test_ecc_key_with_rfc5915_parameters());

#if defined(BOTAN_HAS_X509_CERTIFICATES)
#if defined(BOTAN_HAS_SHA1) || defined(BOTAN_HAS_SHA1_FOR_NON_CRYPTO)
         results.push_back(test_decode_ecdsa_X509());
#endif
         results.push_back(test_decode_ver_link_SHA256());
#if defined(BOTAN_HAS_SHA1) || defined(BOTAN_HAS_SHA1_FOR_NON_CRYPTO)
         results.push_back(test_decode_ver_link_SHA1());
#endif
#endif

   #endif

         results.push_back(test_hash_larger_than_n());
         results.push_back(test_sign_then_ver());
         results.push_back(test_ec_sign());
         results.push_back(test_ecdsa_create_save_load());
         results.push_back(test_unusual_curve());
         results.push_back(test_curve_registry());
         results.push_back(test_encoding_options());
         return results;
      }
};

BOTAN_REGISTER_TEST("pubkey", "ecdsa_unit", ECDSA_Unit_Tests);




class ECDLog_Scalar_Multiplication_SOGIS_MonteCarlo_Tests final : public Text_Based_Test
   {
   public:
      ECDLog_Scalar_Multiplication_SOGIS_MonteCarlo_Tests() : Text_Based_Test("ECDLog_sm_mc_sogis.vec", "d,P,n_input,n_key,output") {}

      // the following algorithm, that requieres: a point on the elliptic curve
      // Note: we also need to pass on the curve q prime!
      Botan::BigInt encode_key(Botan::EC_Point point, Botan::BigInt q){
         // convert the x coordinate of output as an integer and set it to tmp0
         const Botan::BigInt tmp0 = point.get_affine_x();
         // convert the y coordinate of output as an integer and set it to tmp1
         const Botan::BigInt tmp1 = point.get_affine_y();
         // We setup the Barrett Modular Reducer for performing the q modulo.
         Botan::Modular_Reducer mod_q(q);
         // return tmp0 + tmp1 mod(q)
         return mod_q.reduce(tmp0 + tmp1);
      }

      Botan::EC_Point encode_input(Botan::EC_Point output){
         // the identity function
         return output;
      }

      bool skip_this_test(const std::string& /*header*/,
          const VarMap& /*vars*/) override
      {
          return Test::run_long_tests() == false;
      }

      Test::Result run_one_test(const std::string& curve_name, const VarMap& vars) override
         {
         const Botan::BigInt        first_d = vars.get_req_bn("d"); // key (in bigint format)
         const std::vector<uint8_t> first_P = vars.get_req_bin("P"); // point (in OS2SEC format)
         const int                  N_input = vars.get_req_u32("n_input");
         const int                  N_key = vars.get_req_u32("n_key");
         const std::vector<uint8_t> expected_output = vars.get_req_bin("output"); // point (in OS2SEC format)

         Test::Result result("SOG-IS HCEP ECDLog (Scalar Multiplication) Monte Carlo " + curve_name);

         // Initialize the required variables.
         Botan::BigInt d = first_d;
         // We need to load the EC_Group, from the name.
         // For making error handling easier down the line, lets drop empty names.
         // That way, we either are able to load correct curve data, or we fail completely.
         if (curve_name == "") {
            result.test_failure("The curve name cannot be empty!");
            // Panic out.
            return result;
         }
         Botan::EC_Group ec_group = Botan::EC_Group(curve_name);

         // As the EC_group is now loaded, we need to read the point in the curve.
         // Lets assume the vector is contiguous (else we will probably crash, hard)
         Botan::EC_Point P = ec_group.OS2ECP(&first_P[0], first_P.size());

         Botan::EC_Point output; // nb_for_key / nb_for_input = 1. We do not need a sliding buffer.

         // This is shared across runs to reduce overhead
         static std::vector<Botan::BigInt> ws(Botan::EC_Point::WORKSPACE_SIZE);

         int ctr = 0;
         // do N_key times
         for (int k = 0; k < N_key; k++){
            // do N_input times
            for (int i = 0; i < N_input; i++){
               // debug print, stating the content of the input that will be calculated
               if (Test::options().verbose()){
                  std::cerr << "update ["+std::to_string(ctr)+"]\r\nd:" + d.to_hex_string() + 
                               "\r\nP(x):" + P.get_affine_x().to_hex_string () + "\r\nP(y):" + P.get_affine_y().to_hex_string() +"\r\n";
               }
               // EC scalar multiplication
               // We need to use the "anti-side-channel" variant, as no other variant exists
               // Thus the RNG, and the workspace.
               output = ec_group.blinded_var_point_multiply(P, d, Test::rng(), ws);
               // input = encode_input()
               P = encode_input(output);
               if (Test::options().verbose()){
                  std::cerr << "output ["+std::to_string(ctr)+"] output(x):" + P.get_affine_x().to_hex_string() + 
                               "\r\noutput(y):" + P.get_affine_y().to_hex_string() + "\r\n";
               }
               ctr = ctr + 1;
            }
            // k = encode_key...
            d = encode_key(output, ec_group.get_p());
         }
         result.test_eq(" ECDLog (Scalar Multiplication) MCT output", output.encode(Botan::EC_Point_Format::Uncompressed), expected_output);
         return result;
      }
   };
BOTAN_REGISTER_TEST("pubkey", "ecdlog_sm_sogis_mct", ECDLog_Scalar_Multiplication_SOGIS_MonteCarlo_Tests);



class ECDLog_Base_Point_Scalar_Multiplication_SOGIS_MonteCarlo_Tests final : public Text_Based_Test
   {
   public:
      ECDLog_Base_Point_Scalar_Multiplication_SOGIS_MonteCarlo_Tests() : Text_Based_Test("ECDLog_basepoint_sm_sogis.vec", "d,n_key,output") {}

      // NOTE: The encode_key has not been determined on the SOG-IS HECP document. Assuming the same input.
      Botan::BigInt encode_key(Botan::BigInt q){
         // the identity function
         return q;
      }

      Botan::EC_Point encode_input(Botan::EC_Point output){
         // the identity function
         return output;
      }

      Test::Result run_one_test(const std::string& curve_name, const VarMap& vars) override
         {
         const Botan::BigInt        first_d = vars.get_req_bn("d"); // key (in bigint format)
         const int                  N_input = 1;
         const int                  N_key = vars.get_req_u32("n_key");
         const Botan::BigInt        expected_output = vars.get_req_bn("output"); // point (in OS2SEC format)

         Test::Result result("SOG-IS HCEP ECDLog (Base Point Scalar Multiplication) Monte Carlo " + curve_name);

         // debug print, for detecting a new test case, when generating the validation vectors.
         if (Test::options().sogis_reference()){
            std::cerr << "newop\r\n";
         }

         // Initialize the required variables.
         Botan::BigInt d = first_d;
         // We need to load the EC_Group, from the name.
         // For making error handling easier down the line, lets drop empty names.
         // That way, we either are able to load correct curve data, or we fail completely.
         if (curve_name == "") {
            result.test_failure("The curve name cannot be empty!");
            // Panic out.
            return result;
         }
         Botan::EC_Group ec_group = Botan::EC_Group(curve_name);

         // As the EC_group is now loaded, we need to read the point in the curve.
         // Lets assume the vector is contiguous (else we will probably crash, hard)

         Botan::BigInt output; // nb_for_key / nb_for_input = 1. We do not need a sliding buffer.

         // This is shared across runs to reduce overhead
         static std::vector<Botan::BigInt> ws(Botan::EC_Point::WORKSPACE_SIZE);

         int ctr = 0;
         // do N_key times
         for (int k = 0; k < N_key; k++){
            // do N_input times
            for (int i = 0; i < N_input; i++){
               // debug print, stating the content of the input that will be calculated
               if (Test::options().verbose()){
                  std::cerr << "update ["+std::to_string(ctr)+"] d:" + d.to_hex_string() + "\r\n";
               }
               // EC scalar multiplication
               // We need to use the "anti-side-channel" variant, as no other variant exists
               // Thus the RNG, and the workspace.
               output = ec_group.blinded_base_point_multiply_x(d, Test::rng(), ws);
               // input = encode_input()
               if (Test::options().verbose()){
                  std::cerr << "output ["+std::to_string(ctr)+"] output:" + output.to_hex_string() + "\r\n";
               }
               ctr = ctr + 1;
            }
            // k = encode_key...
            d = encode_key(output);
         }
         // debug print, for retrieving the expected output, when we are calculating the vectors.
         if (Test::options().sogis_reference()){
            std::cerr << "expected: " + output.to_hex_string() + "\r\n";
         }
         result.test_eq(" ECDLog (Base Point Scalar Multiplication) MCT output", output, expected_output);
         return result;
      }
   };
BOTAN_REGISTER_TEST("pubkey", "ecdlog_basepoint_sm_sogis_mct", ECDLog_Base_Point_Scalar_Multiplication_SOGIS_MonteCarlo_Tests);



class ECDLog_Multi_Scalar_Multiplication_SOGIS_MonteCarlo_Tests final : public Text_Based_Test
   {
   public:
      ECDLog_Multi_Scalar_Multiplication_SOGIS_MonteCarlo_Tests() : Text_Based_Test("ECDLog_multism_mc_sogis.vec", "u,v,S,T,first_outputs,n_input,n_key,output") {}

      // the following algorithm, that requieres: a point on the elliptic curve
      // Note: we also need to pass on the curve q prime!
      std::deque<Botan::BigInt> encode_key(Botan::EC_Point point, Botan::BigInt q){
         // convert the x coordinate of output as an integer and set it to tmp0
         const Botan::BigInt tmp0 = point.get_affine_x();
         // convert the y coordinate of output as an integer and set it to tmp1
         const Botan::BigInt tmp1 = point.get_affine_y();
         // We setup the Barrett Modular Reducer for performing the q modulo.
         Botan::Modular_Reducer mod_q(q);
         std::deque<Botan::BigInt> output;
         output.resize(2);
         output[0] = mod_q.reduce(tmp0);
         output[1] = mod_q.reduce(tmp1);
         // return (tmp0 mod(q), tmp1 mod(q))
         return output;
      }

      // the construction of the pair (S,T) given two outputs of f
      // NOTE: It is not clear which component should correspond to which point.
      // We will go for output-1=S; output=T
      std::deque<Botan::EC_Point> encode_input(std::deque<Botan::EC_Point> output){
         // As no calculation is taking place, lets allow this to be optimized by the compiler.
         return output;
      }

      bool skip_this_test(const std::string& /*header*/,
          const VarMap& /*vars*/) override
      {
          return Test::run_long_tests() == false;
      }

      Test::Result run_one_test(const std::string& curve_name, const VarMap& vars) override
         {
         const Botan::BigInt        first_u = vars.get_req_bn("u"); // key U (in bigint format)
         const Botan::BigInt        first_v = vars.get_req_bn("v"); // key V (in bigint format)
         const std::vector<uint8_t> first_S = vars.get_req_bin("S"); // point S (in OS2SEC format)
         const std::vector<uint8_t> first_T = vars.get_req_bin("T"); // point T (in OS2SEC format)
         const std::vector<uint8_t> first_outputs = vars.get_req_bin("first_outputs"); // point (first_outputs) (in OS2SEC format)
         const int                  N_input = vars.get_req_u32("n_input");
         const int                  N_key = vars.get_req_u32("n_key");
         const std::vector<uint8_t> expected_output = vars.get_req_bin("output"); // point (in OS2SEC format)

         Test::Result result("SOG-IS HCEP ECDLog (Scalar Multiplication) Monte Carlo " + curve_name);

         // Initialize the required variables.
         Botan::BigInt u = first_u;
         Botan::BigInt v = first_v;
         // We need to load the EC_Group, from the name.
         // For making error handling easier down the line, lets drop empty names.
         // That way, we either are able to load correct curve data, or we fail completely.
         if (curve_name == "") {
            result.test_failure("The curve name cannot be empty!");
            // Panic out.
            return result;
         }
         Botan::EC_Group ec_group = Botan::EC_Group(curve_name);

         // As the EC_group is now loaded, we need to read the point in the curve.
         // Lets assume the vector is contiguous (else we will probably crash, hard)
         Botan::EC_Point S = ec_group.OS2ECP(&first_S[0], first_S.size());
         Botan::EC_Point T = ec_group.OS2ECP(&first_T[0], first_T.size());
         Botan::EC_Point first_outputs_tmp = ec_group.OS2ECP(&first_outputs[0], first_outputs.size());

         std::deque<Botan::EC_Point> output; // nb_for_input = 2. We need a sliding buffer.
         output.resize(2);
         output.push_back(first_outputs_tmp);
         output.pop_front();

         // This is shared across runs to reduce overhead
         static std::vector<Botan::BigInt> ws(Botan::EC_Point::WORKSPACE_SIZE);

         int ctr = 0;
         // do N_key times
         for (int k = 0; k < N_key; k++){
            // do N_input times
            for (int i = 0; i < N_input; i++){
               // debug print, stating the content of the input that will be calculated
               if (Test::options().verbose()){
                  std::cerr << "update ["+std::to_string(ctr)+"]\r\nu:" + u.to_hex_string() + 
                               "\r\nv:" + v.to_hex_string() + 
                               "\r\nS(x):" + S.get_affine_x().to_hex_string() +
                               "\r\nS(y):" + S.get_affine_y().to_hex_string() + 
                               "\r\nT(x):" + T.get_affine_x().to_hex_string() +
                               "\r\nT(y):" + T.get_affine_y().to_hex_string() +"\r\n";
               }
               // EC scalar multiplication
               // The multi_exponentiate method code uses multi_exp in point_mul.cpp,
               // which is the same method used to calculate R as sued in the ECDSA verification.
               Botan::EC_Point output_tmp = Botan::multi_exponentiate(S, u, T, v);
               // The output[ctr] is then stored on the output sliding buffer.
               output.push_back(output_tmp);
               // And the old data is pruned.
               output.pop_front();
               // input = encode_input()
               std::deque<Botan::EC_Point> input_tmp = encode_input(output);
               S = input_tmp[0];
               T = input_tmp[1];

               if (Test::options().verbose()){
                  std::cerr << "output ["+std::to_string(ctr)+"]\r\noutput(x):" + output[1].get_affine_x().to_hex_string() + 
                               "\r\noutput(y):" + output[1].get_affine_y().to_hex_string() + "\r\n";
               }
               ctr = ctr + 1;
            }
            // k = encode_key...
            std::deque<Botan::BigInt> key_tmp = encode_key(output[1], ec_group.get_p());
            u = key_tmp[0];
            v = key_tmp[1];
         }
         result.test_eq(" ECDLog (Scalar Multiplication) MCT output", output[1].encode(Botan::EC_Point_Format::Uncompressed), expected_output);
         return result;
      }
   };
BOTAN_REGISTER_TEST("pubkey", "ecdlog_multism_sogis_mct", ECDLog_Multi_Scalar_Multiplication_SOGIS_MonteCarlo_Tests);

#endif

}  // namespace

}  // namespace Botan_Tests
