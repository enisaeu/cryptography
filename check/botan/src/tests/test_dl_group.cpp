/*
* (C) 2016 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"
#include <iostream>
#include <botan/internal/ghash.h>
#include <iomanip>

#if defined(BOTAN_HAS_DL_GROUP)
   #include <botan/dl_group.h>
   #include <botan/internal/workfactor.h>
#endif

namespace Botan_Tests {

#if defined(BOTAN_HAS_DL_GROUP)

namespace {

class DL_Group_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         std::vector<Test::Result> results;

         results.push_back(test_dl_encoding());
         results.push_back(test_dl_errors());

         return results;
      }

   private:
      static Test::Result test_dl_errors() {
         Test::Result result("DL_Group errors");
         result.test_throws("Uninitialized", "DL_Group uninitialized", []() {
            Botan::DL_Group dl;
            dl.get_p();
         });

   #if !defined(BOTAN_HAS_SANITIZER_UNDEFINED)
         result.test_throws("Bad generator param", "DL_Group unknown PrimeType", []() {
            auto invalid_type = static_cast<Botan::DL_Group::PrimeType>(9);
            Botan::DL_Group dl(Test::rng(), invalid_type, 1024);
         });
   #endif

         return result;
      }

      static Test::Result test_dl_encoding() {
         Test::Result result("DL_Group encoding");
#if defined(BOTAN_NON_SOGIS_APPROVED_DLFF_GROUPS)
         const Botan::DL_Group orig("modp/ietf/1024");
#else
         const Botan::DL_Group orig("modp/ietf/4096");
#endif
         const std::string pem1 = orig.PEM_encode(Botan::DL_Group_Format::ANSI_X9_42);
         const std::string pem2 = orig.PEM_encode(Botan::DL_Group_Format::ANSI_X9_57);
         const std::string pem3 = orig.PEM_encode(Botan::DL_Group_Format::PKCS_3);

         Botan::DL_Group group1(pem1);

         result.test_eq("Same p in X9.42 decoding", group1.get_p(), orig.get_p());
         result.test_eq("Same q in X9.42 decoding", group1.get_q(), orig.get_q());
         result.test_eq("Same g in X9.42 decoding", group1.get_g(), orig.get_g());

         Botan::DL_Group group2(pem2);

         result.test_eq("Same p in X9.57 decoding", group2.get_p(), orig.get_p());
         result.test_eq("Same q in X9.57 decoding", group2.get_q(), orig.get_q());
         result.test_eq("Same g in X9.57 decoding", group2.get_g(), orig.get_g());

         Botan::DL_Group group3(pem3);

         result.test_eq("Same p in X9.57 decoding", group3.get_p(), orig.get_p());
         // no q in PKCS #3 format
         result.test_eq("Same g in X9.57 decoding", group3.get_g(), orig.get_g());

         return result;
      }
};

BOTAN_REGISTER_TEST("pubkey", "dl_group", DL_Group_Tests);

class DL_Generate_Group_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("DL_Group generate");

         result.start_timer();

         auto& rng = Test::rng();

         Botan::DL_Group dh1050(rng, Botan::DL_Group::Prime_Subgroup, 1050, 175);
         result.test_eq("DH p size", dh1050.get_p().bits(), 1050);
         result.test_eq("DH q size", dh1050.get_q().bits(), 175);
         result.test_lte("DH g size", dh1050.get_g().bits(), 1050);
         result.test_eq("DH group verifies", dh1050.verify_group(rng, false), true);

         Botan::DL_Group dh_implicit_q(rng, Botan::DL_Group::Prime_Subgroup, 1040);
         result.test_eq("DH p size", dh_implicit_q.get_p().bits(), 1040);
         result.test_eq("DH q size", dh_implicit_q.get_q().bits(), Botan::dl_exponent_size(1040));
         result.test_lte("DH g size", dh_implicit_q.get_g().bits(), 1040);
         result.test_eq("DH group verifies", dh_implicit_q.verify_group(rng, false), true);

         if(Test::run_long_tests()) {
            Botan::DL_Group dh_strong(rng, Botan::DL_Group::Strong, 1025);
            result.test_eq("DH p size", dh_strong.get_p().bits(), 1025);
            result.test_eq("DH q size", dh_strong.get_q().bits(), 1024);
            result.test_eq("DH group verifies", dh_strong.verify_group(rng, false), true);
         }

   #if defined(BOTAN_HAS_SHA1)
         Botan::DL_Group dsa1024(rng, Botan::DL_Group::DSA_Kosherizer, 1024);
         result.test_eq("DSA p size", dsa1024.get_p().bits(), 1024);
         result.test_eq("DSA q size", dsa1024.get_q().bits(), 160);
         result.test_lte("DSA g size", dsa1024.get_g().bits(), 1024);
         result.test_eq("DSA group verifies", dsa1024.verify_group(rng, false), true);

         const std::vector<uint8_t> short_seed(16);
         const std::vector<uint8_t> invalid_seed(20);
         const std::vector<uint8_t> working_seed = Botan::hex_decode("0000000000000000000000000000000000000021");

         result.test_throws("DSA seed does not generate group",
                            "DL_Group: The seed given does not generate a DSA group",
                            [&rng, &invalid_seed]() { Botan::DL_Group dsa(rng, invalid_seed, 1024, 160); });

         result.test_throws(
            "DSA seed is too short",
            "Generating a DSA parameter set with a 160 bit long q requires a seed at least as many bits long",
            [&rng, &short_seed]() { Botan::DL_Group dsa(rng, short_seed, 1024, 160); });

         // From FIPS 186-3 test data
         const std::vector<uint8_t> seed = Botan::hex_decode("1F5DA0AF598EEADEE6E6665BF880E63D8B609BA2");

         result.test_throws("invalid params", [&]() { Botan::DL_Group invalid(rng, seed, 1024, 224); });
         result.test_throws("invalid params", [&]() { Botan::DL_Group invalid(rng, seed, 3072, 224); });
         result.test_throws("invalid params", [&]() { Botan::DL_Group invalid(rng, seed, 2048, 256); });

         Botan::DL_Group dsa_from_seed(rng, seed, 1024, 160);

         result.test_eq(
            "DSA q from seed", dsa_from_seed.get_q(), Botan::BigInt("0xAB1A788BCE3C557A965A5BFA6908FAA665FDEB7D"));

         // Modulo just to avoid embedding entire 1024-bit P in src file
         result.test_eq("DSA p from seed", static_cast<size_t>(dsa_from_seed.get_p() % 4294967291), size_t(2513712339));

         result.test_eq("DSA group from seed verifies", dsa_from_seed.verify_group(rng, false), true);
   #endif

         result.end_timer();

         return {result};
      }
};

BOTAN_REGISTER_TEST("pubkey", "dl_group_gen", DL_Generate_Group_Tests);

class DL_Named_Group_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         const std::vector<std::string> dl_named = {
#if defined(BOTAN_NON_SOGIS_APPROVED_DLFF_GROUPS)
            "modp/ietf/1024",
            "modp/ietf/1536",
            "modp/ietf/2048",
#endif
            "modp/ietf/3072",
            "modp/ietf/4096",
            "modp/ietf/6144",
            "modp/ietf/8192",

#if defined(BOTAN_NON_SOGIS_APPROVED_DLFF_GROUPS)
            "modp/srp/1024",
            "modp/srp/1536",
            "modp/srp/2048",
#endif
            "modp/srp/3072",
            "modp/srp/4096",
            "modp/srp/6144",
            "modp/srp/8192",

#if defined(BOTAN_NON_SOGIS_APPROVED_DLFF_GROUPS)
            "dsa/jce/1024",
            "dsa/botan/2048",
            "dsa/botan/3072",

            "ffdhe/ietf/2048",
            "ffdhe/ietf/3072",
            "ffdhe/ietf/4096",
            "ffdhe/ietf/6144",
            "ffdhe/ietf/8192",
#endif
         };

         Test::Result result("DL_Group named");
         result.start_timer();

         for(const std::string& name : dl_named) {
            // Confirm we can load every group we expect
            Botan::DL_Group group(name);

            result.test_ne("DL_Group p is set", group.get_p(), 0);
            result.test_ne("DL_Group g is set", group.get_g(), 0);

            const size_t strength = group.estimated_strength();

            // 8192 bit ~~ 2**202 strength
            result.confirm("Plausible strength", strength >= 80 && strength < 210);

            result.confirm("Expected source", group.source() == Botan::DL_Group_Source::Builtin);

            if(name.find("modp/srp/") == std::string::npos) {
               result.test_ne("DL_Group q is set", group.get_q(), 0);
            } else {
               result.test_eq("DL_Group q is not set for SRP groups", group.get_q(), 0);
            }

            if(group.p_bits() <= 1536 || Test::run_long_tests()) {
               result.test_eq(name + " verifies", group.verify_group(Test::rng()), true);
            }
         }
         result.end_timer();

         return {result};
      }
};

BOTAN_REGISTER_TEST("pubkey", "dl_group_named", DL_Named_Group_Tests);




class FFDLog_SOGIS_MonteCarlo_Tests final : public Text_Based_Test
   {
   public:
      FFDLog_SOGIS_MonteCarlo_Tests() : Text_Based_Test("ffdlog_mc_sogis.vec", "b,a,p,n_input,n_key,output") {}

      // takes the last output where the least significant bit is set to one
       Botan::BigInt encode_key(Botan::BigInt output){
         output.conditionally_set_bit((size_t)0,true);
         return output;
      }

      Botan::BigInt encode_input(Botan::BigInt output){
         // the identity function
         return output;
      }

      bool skip_this_test(const std::string& /*header*/,
          const VarMap& /*vars*/) override
      {
          return Test::run_long_tests() == false;
      }

      Test::Result run_one_test(const std::string& algo, const VarMap& vars) override
         {
         // b (key) = exponent
         const Botan::BigInt first_b = vars.get_req_bn("b");
         // a (input) = g = generator / base
         const Botan::BigInt first_a = vars.get_req_bn("a");
         // p (modulus) = prime
         const Botan::BigInt first_p = vars.get_req_bn("p");
         const Botan::BigInt expected_output = vars.get_req_bn("output");
         const int N_input = vars.get_req_u32("n_input");
         const int N_key = vars.get_req_u32("n_key");

         Test::Result result("SOG-IS HCEP FFDLog Monte Carlo " + algo);

         // Initialize the required variables.
         Botan::BigInt b = first_b;
         Botan::BigInt a = first_a;
         Botan::BigInt p = first_p;

         Botan::BigInt output; // nb_for_key / nb_for_input = 1. We do not need a sliding buffer.
         output.resize(1); // nb_for_key / nb_for_input

         int ctr = 0;
         // do N_key times
         for (int k = 0; k < N_key; k++){
            // do N_input times
            for (int i = 0; i < N_input; i++){
               // debug print, stating the content of the input that will be calculated
               if (Test::options().verbose()){
                  std::cerr << "update ["+std::to_string(ctr)+"]\r\np:"+p.to_hex_string()+"\r\na:"+a.to_hex_string()+"\r\nb:"+b.to_hex_string()+"\r\n";
               }
               // output [ctr] = f (a^b mod(p))
               output = Botan::DL_Group(p, a).power_g_p(b);
               // input = encode_input()
               a = encode_input(output);
               if (Test::options().verbose()){
                  std::cerr << "output ["+std::to_string(ctr)+"] output:"+output.to_hex_string()+"\r\n";
               }
               ctr = ctr + 1;
            }
            // input = first_input
            a = first_a;

            // k = encode_key...
            b = encode_key(output);
         }
         result.test_eq(" FFDLog MCT output",  output, expected_output);
         return result;
      }
   };
BOTAN_REGISTER_TEST("pubkey", "ffdlog_sogis_mct", FFDLog_SOGIS_MonteCarlo_Tests);

class GHASH_GCM_MUL_SOGIS_MonteCarlo_Tests final : public Text_Based_Test
   {
   public:
      GHASH_GCM_MUL_SOGIS_MonteCarlo_Tests() : Text_Based_Test("ghash_gcm_mul_mc_sogis.vec", "a,b,first_outputs,n_input,n_key,key,output") {}

      /*
      * Converts an uint8_t vector to a std::string, with filler blanks.
      * Code based off: https://stackoverflow.com/a/26503864
      */
      std::string uint8_vector_to_hex_string(const std::vector<uint8_t>& v) {
         std::stringstream ss;
         ss << std::hex << std::setfill('0');
         std::vector<uint8_t>::const_iterator it;

         for (it = v.begin(); it != v.end(); it++) {
            ss << " " << std::setw(2) << static_cast<unsigned>(*it);
         }
         return ss.str();
      }

      std::vector<uint8_t> encode_key(std::deque<std::vector<uint8_t>> output){
         // for encoding the next key, we use the latest output value.
         // key = output[-1]
         return output[output.size()-1];
      }

      std::deque<std::vector<uint8_t>> encode_input(std::deque<std::vector<uint8_t>> output){
         //Identity function
         return output;
      }

      Test::Result run_one_test(const std::string& algo, const VarMap& vars) override
         {
         const std::vector<uint8_t> expected_output = vars.get_req_bin("output"); // contains one element
         const std::vector<uint8_t> first_a = vars.get_req_bin("a"); // The penultimate output (the element b of the previous iteration)
         const std::vector<uint8_t> first_b = vars.get_req_bin("b"); // The last output
         const std::vector<uint8_t> first_outputs = vars.get_req_bin("first_outputs"); // The last output
         const int N_input = vars.get_req_u32("n_input"); // variables for the iteration and encode_input
         const int N_key = vars.get_req_u32("n_key"); // variables for the iteration and encode_input
         const std::vector<uint8_t> first_key = vars.get_req_bin("key"); // key initialized to zero

         //variable to call ghas multiply function
         Botan::GHASH operate;

         Test::Result result("SOG-IS HCEP GHASH (GCM Multiplication) Monte Carlo " + algo);

         // we need to keep track of the latest 2 ouptuts, in order to simulate the virtual output array.
         // we do not make use of the full memory allocation of the array due to memory contraints in embedded systems.
         std::deque<std::vector<uint8_t>> output;
         output.resize(2);
         // and we populate the first output with the 
         output[1] = first_outputs;

         std::vector<uint8_t> a = first_a;
         std::vector<uint8_t> b = first_b;
         std::vector<uint8_t> key = first_key;
         
         // do N_key times
         for (int k = 0; k < N_key; k++){
            // Initialize the key scheduling
            operate.key_schedule(key);
            // do N_input times
            for (int i = 0; i < N_input; i++){
               // debug print, stating the content of the input that will be calculated
               if (Test::options().verbose()){
                  std::cerr << "update ["+std::to_string(i)+"] a:"+uint8_vector_to_hex_string(a)+"\r\nb:"+uint8_vector_to_hex_string(b)+"\r\n";
               }
               // convert from vector to a secure vector
               Botan::secure_vector<uint8_t> a_secure = Botan::secure_vector<uint8_t>(a.begin(), a.end());

               // input: a pair of two elements to do the GF(2^128)
               // The multiplication of the two elements of the pair with the respective update every iteration
               operate.ghash_multiply(a_secure,b,b.size()/16);

               // The output is then stored on the output sliding buffer.
               output.push_back(std::vector<uint8_t>(a_secure.begin(),a_secure.end()));
               // And the old data is pruned.
               output.pop_front();

               if (Test::options().verbose()){
                  std::cerr << "output ["+std::to_string(i)+"]: "+uint8_vector_to_hex_string(output[1])+"\r\n";
               }
               //The construction of a pair (a,b).At each iteration, a is the element b of the previous
               // iteration and b is the output of the last iteration
               std::deque<std::vector<uint8_t>> tmp = encode_input(output);
               a = tmp[0];
               b = tmp[1];
            }
            // input = first_input
            a = first_a;
            // k = encode_key(...)
            key = encode_key(output);
         }
         result.test_eq(" HCEP GHASH (GCM Multiplication) MCT output",  output[output.size()-1], expected_output);
         return result;
      }
   };
BOTAN_REGISTER_TEST("pubkey", "ghash_gcm_mul_sogis_mct", GHASH_GCM_MUL_SOGIS_MonteCarlo_Tests);

}  // namespace
#endif

}  // namespace Botan_Tests
