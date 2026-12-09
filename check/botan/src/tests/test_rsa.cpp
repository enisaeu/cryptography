/*
* (C) 2014,2015 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "test_rng.h"
#include "tests.h"
#include <iostream>
#include <iomanip>
#include <botan/rng.h>

#if defined(BOTAN_HAS_RSA)
   #include "test_pubkey.h"
   #include <botan/rsa.h>
#endif

namespace Botan_Tests {

namespace {

#if defined(BOTAN_HAS_RSA)

std::unique_ptr<Botan::Private_Key> load_rsa_private_key(const VarMap& vars) {
   const BigInt p = vars.get_req_bn("P");
   const BigInt q = vars.get_req_bn("Q");
   const BigInt e = vars.get_req_bn("E");

   return std::make_unique<Botan::RSA_PrivateKey>(p, q, e);
}

std::unique_ptr<Botan::Public_Key> load_rsa_public_key(const VarMap& vars) {
   const BigInt n = vars.get_req_bn("N");
   const BigInt e = vars.get_req_bn("E");

   return std::make_unique<Botan::RSA_PublicKey>(n, e);
}

class RSA_ES_KAT_Tests final : public PK_Encryption_Decryption_Test {
   public:
      RSA_ES_KAT_Tests() : PK_Encryption_Decryption_Test("RSA", "pubkey/rsaes.vec", "E,P,Q,Msg,Ciphertext", "Nonce") {}

      std::unique_ptr<Botan::Private_Key> load_private_key(const VarMap& vars) override {
         return load_rsa_private_key(vars);
      }
};

class SOGIS_RSA_ES_KAT_Tests final : public PK_Test
{
public:
    SOGIS_RSA_ES_KAT_Tests()
        : PK_Test(
            "RSA",
            "pubkey/rsa_encdec_sogis",
            "Valid,E,P,Q,Msg,Ciphertext",
            "Nonce") {}

    std::unique_ptr<Botan::Private_Key> load_private_key(const VarMap& vars)
    {
        return load_rsa_private_key(vars);
    }

    bool clear_between_callbacks() const override
    {
        return false;
    }

    bool skip_this_test(const std::string& /*header*/,
        const VarMap& vars) override
    {
        const bool valid_ciphertext = (vars.get_opt_sz("Valid", 1) == 1);
        // Invalid test vectors are much bigger than valid test vectors
        return (!Test::run_long_tests() && !valid_ciphertext);
    }

    std::string default_padding(const VarMap&) const override
    {
        return "Raw";
    }

    Botan::RandomNumberGenerator* test_rng(const std::vector<uint8_t>& nonce) const
    {
        return new Fixed_Output_RNG(nonce);
    }
    Test::Result run_one_test(const std::string& pad_hdr, const VarMap& vars) override
    {
        const std::vector<uint8_t> plaintext = vars.get_req_bin("Msg");
        const std::vector<uint8_t> ciphertext = vars.get_req_bin("Ciphertext");
        const bool valid_ciphertext = (vars.get_opt_sz("Valid", 1) == 1);
        const std::string padding = choose_padding(vars, pad_hdr);

        Test::Result result(algo_name() + (padding.empty() ? padding : "/" + padding) + " encryption");

        std::unique_ptr<Botan::Private_Key> privkey = load_private_key(vars);

        // instead slice the private key to work around elgamal test inputs
        //std::unique_ptr<Botan::Public_Key> pubkey(Botan::X509::load_key(Botan::X509::BER_encode(*privkey)));
        Botan::Public_Key* pubkey = privkey.get();

        std::vector<std::unique_ptr<Botan::PK_Decryptor>> decryptors;

        for (auto const& dec_provider : possible_providers(algo_name()))
        {
            std::unique_ptr<Botan::PK_Decryptor> decryptor;

            try
            {
                decryptor.reset(new Botan::PK_Decryptor_EME(*privkey, Test::rng(), padding, dec_provider));
            }
            catch (Botan::Lookup_Error&)
            {
                continue;
            }

            Botan::secure_vector<uint8_t> decrypted;

            if (valid_ciphertext) {
                try
                {
                    decrypted = decryptor->decrypt(ciphertext);

                    result.test_lte("Plaintext within length",
                        decrypted.size(),
                        decryptor->plaintext_length(ciphertext.size()));
                }
                catch (Botan::Exception& e)
                {
                    result.test_failure("Failed to decrypt KAT ciphertext", e.what());
                }
                result.test_eq(dec_provider, "decryption of KAT", decrypted, plaintext);
                check_invalid_ciphertexts(result, *decryptor, plaintext, ciphertext);
            }
            else {
                result.test_throws("decryption of KAT", [&]() { decryptor->decrypt(ciphertext); });
            }
        }

        if (valid_ciphertext) {
            for (auto const& enc_provider : possible_providers(algo_name()))
            {
                std::unique_ptr<Botan::PK_Encryptor> encryptor;

                try
                {
                    encryptor.reset(new Botan::PK_Encryptor_EME(*pubkey, Test::rng(), padding, enc_provider));
                }
                catch (Botan::Lookup_Error&)
                {
                    continue;
                }

                std::unique_ptr<Botan::RandomNumberGenerator> kat_rng;
                if (vars.has_key("Nonce"))
                {
                    kat_rng.reset(test_rng(vars.get_req_bin("Nonce")));
                }

                if (padding == "Raw")
                {
                    /*
                    Hack for RSA with no padding since sometimes one more bit will fit in but maximum_input_size
                    rounds down to nearest byte
                    */
                    result.test_lte("Input within accepted bounds",
                        plaintext.size(), encryptor->maximum_input_size() + 1);
                }
                else
                {
                    result.test_lte("Input within accepted bounds",
                        plaintext.size(), encryptor->maximum_input_size());
                }

                const std::vector<uint8_t> generated_ciphertext =
                    encryptor->encrypt(plaintext, kat_rng ? *kat_rng : Test::rng());

                result.test_lte("Ciphertext within length",
                    generated_ciphertext.size(),
                    encryptor->ciphertext_length(plaintext.size()));

                if (enc_provider == "base")
                {
                    result.test_eq(enc_provider, "generated ciphertext matches KAT",
                        generated_ciphertext, ciphertext);
                }
                else if (generated_ciphertext != ciphertext)
                {
                    for (std::unique_ptr<Botan::PK_Decryptor>& dec : decryptors)
                    {
                        result.test_eq("decryption of generated ciphertext",
                            dec->decrypt(generated_ciphertext), plaintext);
                    }
                }

            }
        }

        return result;
    }
};

class RSA_Decryption_KAT_Tests final : public PK_Decryption_Test {
   public:
      RSA_Decryption_KAT_Tests() : PK_Decryption_Test("RSA", "pubkey/rsa_decrypt.vec", "E,P,Q,Ciphertext,Msg") {}

      bool clear_between_callbacks() const override { return false; }

      std::unique_ptr<Botan::Private_Key> load_private_key(const VarMap& vars) override {
         return load_rsa_private_key(vars);
      }
};

class RSA_KEM_Tests final : public PK_KEM_Test {
   public:
      RSA_KEM_Tests() : PK_KEM_Test("RSA", "pubkey/rsa_kem.vec", "E,P,Q,R,C0,KDF,K") {}

      std::unique_ptr<Botan::Private_Key> load_private_key(const VarMap& vars) override {
         return load_rsa_private_key(vars);
      }
};

class RSA_Signature_KAT_Tests final : public PK_Signature_Generation_Test {
   public:
      RSA_Signature_KAT_Tests() :
            PK_Signature_Generation_Test("RSA", "pubkey/rsa_sig.vec", "E,P,Q,Msg,Signature", "Nonce") {}

      std::string default_padding(const VarMap& /*unused*/) const override { return "Raw"; }

      std::unique_ptr<Botan::Private_Key> load_private_key(const VarMap& vars) override {
         return load_rsa_private_key(vars);
      }
};

class SOGIS_RSA_Signature_KAT_Tests final : public PK_Signature_Generation_Test {
   public:
      SOGIS_RSA_Signature_KAT_Tests()
        : PK_Signature_Generation_Test(
            "RSA",
            "pubkey/rsa_sign_sogis",
            "E,P,Q,Msg,Signature",
            "Nonce") {}

    std::string default_padding(const VarMap&) const override
    {
        return "Raw";
    }

    std::unique_ptr<Botan::Private_Key> load_private_key(const VarMap& vars) override
    {
        return load_rsa_private_key(vars);
    }
};

class RSA_PSS_KAT_Tests final : public PK_Signature_Generation_Test {
   public:
      RSA_PSS_KAT_Tests() :
            PK_Signature_Generation_Test("RSA", "pubkey/rsa_pss.vec", "P,Q,E,Hash,Nonce,Msg,Signature", "") {}

      std::string default_padding(const VarMap& vars) const override {
         const std::string hash_name = vars.get_req_str("Hash");
         const size_t salt_size = vars.get_req_bin("Nonce").size();
         return "PSSR(" + hash_name + ",MGF1," + std::to_string(salt_size) + ")";
      }

      bool clear_between_callbacks() const override { return false; }

      std::unique_ptr<Botan::Private_Key> load_private_key(const VarMap& vars) override {
         return load_rsa_private_key(vars);
      }
};

class RSA_PSS_Raw_KAT_Tests final : public PK_Signature_Generation_Test {
   public:
      RSA_PSS_Raw_KAT_Tests() :
            PK_Signature_Generation_Test("RSA", "pubkey/rsa_pss_raw.vec", "P,Q,E,Hash,Nonce,Msg,Signature", "") {}

      std::string default_padding(const VarMap& vars) const override {
         const std::string hash_name = vars.get_req_str("Hash");
         const size_t salt_size = vars.get_req_bin("Nonce").size();
         return "PSSR_Raw(" + hash_name + ",MGF1," + std::to_string(salt_size) + ")";
      }

      bool clear_between_callbacks() const override { return false; }

      std::unique_ptr<Botan::Private_Key> load_private_key(const VarMap& vars) override {
         return load_rsa_private_key(vars);
      }
};

class RSA_Signature_Verify_Tests final : public PK_Signature_Verification_Test {
   public:
      RSA_Signature_Verify_Tests() :
            PK_Signature_Verification_Test("RSA", "pubkey/rsa_verify.vec", "E,N,Msg,Signature") {}

      std::string default_padding(const VarMap& /*unused*/) const override { return "Raw"; }

      std::unique_ptr<Botan::Public_Key> load_public_key(const VarMap& vars) override {
         return load_rsa_public_key(vars);
      }
};

class SOGIS_RSA_Signature_Verify_Tests final : public PK_Signature_Verification_Test {
   public:
      SOGIS_RSA_Signature_Verify_Tests()
        : PK_Signature_Verification_Test(
            "RSA",
            "pubkey/rsa_verify_sogis",
            "Valid,E,N,Msg,Signature") {}

    bool clear_between_callbacks() const override
    {
        return false;
    }

    std::string default_padding(const VarMap&) const override
    {
        return "Raw";
    }

    std::unique_ptr<Botan::Public_Key> load_public_key(const VarMap& vars) override
    {
        return load_rsa_public_key(vars);
    }

    bool test_random_invalid_sigs() const override { return false; }
};

class RSA_Signature_Verify_Invalid_Tests final : public PK_Signature_NonVerification_Test {
   public:
      RSA_Signature_Verify_Invalid_Tests() :
            PK_Signature_NonVerification_Test("RSA", "pubkey/rsa_invalid.vec", "E,N,Msg,InvalidSignature") {}

      std::string default_padding(const VarMap& /*unused*/) const override { return "Raw"; }

      std::unique_ptr<Botan::Public_Key> load_public_key(const VarMap& vars) override {
         return load_rsa_public_key(vars);
      }
};

class RSA_Keygen_Tests final : public PK_Key_Generation_Test {
   public:
      std::vector<std::string> keygen_params() const override { return {"1024", "1280"}; }

      std::string algo_name() const override { return "RSA"; }
};

class RSA_Keygen_Stability_Tests final : public PK_Key_Generation_Stability_Test {
   public:
      RSA_Keygen_Stability_Tests() : PK_Key_Generation_Stability_Test("RSA", "pubkey/rsa_keygen.vec") {}
};

class RSA_Keygen_Bad_RNG_Test final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("RSA keygen with bad RNG");

         /*
         We don't need to count requests here; actually this test
         is relying on the fact that the Request_Counting_RNG outputs
         repeating 808080...
         */
         Request_Counting_RNG rng;

         try {
            Botan::RSA_PrivateKey rsa(rng, 1024);
            result.test_failure("Generated a key with a bad RNG");
         } catch(Botan::Internal_Error& e) {
            result.test_success("Key generation with bad RNG failed");
            result.test_eq("Expected message", e.what(), "Internal error: RNG failure during RSA key generation");
         }

         return {result};
      }
};

class RSA_Blinding_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("RSA blinding");

         /* This test makes only sense with the base provider, else skip it. */
         if(provider_filter({"base"}).empty()) {
            result.note_missing("base provider");
            return std::vector<Test::Result>{result};
         }

#if !defined(BOTAN_RNG_DEFAULT_DRBG_MIN_LENGTH)
#if defined(BOTAN_HAS_EMSA_RAW) || defined(BOTAN_HAS_EME_RAW)
         Botan::RSA_PrivateKey rsa(Test::rng(), 1024);
         Botan::Null_RNG null_rng;
   #endif

   #if defined(BOTAN_HAS_EMSA_RAW)

         /*
         * The blinder chooses a new starting point BOTAN_BLINDING_REINIT_INTERVAL
         * so sign several times that with a single key.
         *
         * Very small values (padding/hashing disabled, only low byte set on input)
         * are used as an additional test on the blinders.
         */

         Botan::PK_Signer signer(
            rsa, Test::rng(), "Raw", Botan::Signature_Format::Standard, "base");  // don't try this at home
         Botan::PK_Verifier verifier(rsa, "Raw", Botan::Signature_Format::Standard, "base");

         for(size_t i = 1; i <= BOTAN_BLINDING_REINIT_INTERVAL * 6; ++i) {
            std::vector<uint8_t> input(16);
            input[input.size() - 1] = static_cast<uint8_t>(i | 1);

            signer.update(input);

            // assert RNG is not called in this situation
            std::vector<uint8_t> signature = signer.signature(null_rng);

            result.test_eq("Signature verifies", verifier.verify_message(input, signature), true);
         }
   #endif

   #if defined(BOTAN_HAS_EME_RAW)

         /*
         * The blinder chooses a new starting point BOTAN_BLINDING_REINIT_INTERVAL
         * so decrypt several times that with a single key.
         *
         * Very small values (padding/hashing disabled, only low byte set on input)
         * are used as an additional test on the blinders.
         */

         Botan::PK_Encryptor_EME encryptor(rsa, Test::rng(), "Raw", "base");  // don't try this at home

         /*
         Test blinding reinit interval

         Seed Fixed_Output_RNG only with enough bytes for the initial
         blinder initialization plus the exponent blinding bits which
         is 2*64 bits per operation.
         */
         const size_t rng_bytes = rsa.get_n().bytes() + (2 * 8 * BOTAN_BLINDING_REINIT_INTERVAL);

         Botan_Tests::Fixed_Output_RNG fixed_rng(Test::rng(), rng_bytes);
         Botan::PK_Decryptor_EME decryptor(rsa, fixed_rng, "Raw", "base");

         for(size_t i = 1; i <= BOTAN_BLINDING_REINIT_INTERVAL; ++i) {
            std::vector<uint8_t> input(16);
            input[input.size() - 1] = static_cast<uint8_t>(i);

            std::vector<uint8_t> ciphertext = encryptor.encrypt(input, null_rng);

            std::vector<uint8_t> plaintext = Botan::unlock(decryptor.decrypt(ciphertext));
            plaintext.insert(plaintext.begin(), input.size() - 1, 0);

            result.test_eq("Successful decryption", plaintext, input);
         }

         result.test_eq("RNG is no longer seeded", fixed_rng.is_seeded(), false);

         // one more decryption should trigger a blinder reinitialization
         result.test_throws("RSA blinding reinit",
                            "Test error Fixed output RNG ran out of bytes, test bug?",
                            [&decryptor, &encryptor, &null_rng]() {
                               std::vector<uint8_t> ciphertext =
                                  encryptor.encrypt(std::vector<uint8_t>(16, 5), null_rng);
                               decryptor.decrypt(ciphertext);
                            });

#endif
#endif
         return std::vector<Test::Result> {result};
      }
};

BOTAN_REGISTER_TEST("pubkey", "rsa_encrypt", RSA_ES_KAT_Tests);
BOTAN_REGISTER_TEST("pubkey", "rsa_encdec_sogis", SOGIS_RSA_ES_KAT_Tests);
BOTAN_REGISTER_TEST("pubkey", "rsa_decrypt", RSA_Decryption_KAT_Tests);
BOTAN_REGISTER_TEST("pubkey", "rsa_sign", RSA_Signature_KAT_Tests);
BOTAN_REGISTER_TEST("pubkey", "rsa_sign_sogis", SOGIS_RSA_Signature_KAT_Tests);
BOTAN_REGISTER_TEST("pubkey", "rsa_pss", RSA_PSS_KAT_Tests);
BOTAN_REGISTER_TEST("pubkey", "rsa_pss_raw", RSA_PSS_Raw_KAT_Tests);
BOTAN_REGISTER_TEST("pubkey", "rsa_verify", RSA_Signature_Verify_Tests);
BOTAN_REGISTER_TEST("pubkey", "rsa_verify_sogis", SOGIS_RSA_Signature_Verify_Tests);
BOTAN_REGISTER_TEST("pubkey", "rsa_verify_invalid", RSA_Signature_Verify_Invalid_Tests);
BOTAN_REGISTER_TEST("pubkey", "rsa_kem", RSA_KEM_Tests);
BOTAN_REGISTER_TEST("pubkey", "rsa_keygen", RSA_Keygen_Tests);
BOTAN_REGISTER_TEST("pubkey", "rsa_keygen_stability", RSA_Keygen_Stability_Tests);
BOTAN_REGISTER_TEST("pubkey", "rsa_keygen_badrng", RSA_Keygen_Bad_RNG_Test);
BOTAN_REGISTER_TEST("pubkey", "rsa_blinding", RSA_Blinding_Tests);



class RSA_Private_CRT_SOGIS_MonteCarlo_Tests final : public Text_Based_Test
   {
   public:
      RSA_Private_CRT_SOGIS_MonteCarlo_Tests() : Text_Based_Test("rsa_mc_sogis_priv_crt.vec", "p,q,d,e,a,n_input,n_key,output") {}

      // takes the penultimate output and the last output where the most and least significant bit is set to one, to produce the pair (b,n)
      std::deque<Botan::BigInt> encode_key(std::deque<Botan::BigInt> output){
         std::deque<Botan::BigInt> tmp = output;
         // as the nb_for_key value is 2, we need to iterate that many times.
         for(int i=0; i<2; i++){
            tmp[i].conditionally_set_bit((size_t)(output[i].bytes()*8)-1,true);
            tmp[i].conditionally_set_bit((size_t)0,true);
         }
         return tmp;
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
         uint64_t start = Test::timestamp();
         // debug print, for detecting a new test case, when generating the validation vectors.
         if (Test::options().sogis_reference()){
            std::cerr << "newop\r\n";
         }
         const Botan::BigInt first_p = vars.get_req_bn("p"); // p (prime1)
         const Botan::BigInt first_q = vars.get_req_bn("q"); // q (prime2) 
         const Botan::BigInt first_d = vars.get_req_bn("d"); // d (private_exponent) 
         const Botan::BigInt first_e = vars.get_req_bn("e"); // e (exponent) 
         const Botan::BigInt first_a = vars.get_req_bn("a"); // a (input) = msg
         const Botan::BigInt expected_output = vars.get_req_bn("output");
         const int N_input = vars.get_req_u32("n_input");
         const int N_key = vars.get_req_u32("n_key");

         Test::Result result("SOG-IS HCEP Modular Exponentiation (CRT Private P1(p),P2(q) Variant) Monte Carlo " + algo);

         // Initialize the required variables.
         Botan::BigInt p = first_p;
         Botan::BigInt q = first_q;
         Botan::BigInt d = first_d;
         Botan::BigInt e = first_e;
         Botan::BigInt a = first_a;

         // Prepare both of the classes that take care of managing the private key content, and operating on an input
         // As Botan makes use of RSA in CRT mode (Barrett reduction + CRT + Garner Alg), the operation uses a key with p & q.
         // dP,dQ and qInv are calculated from the original p qnd q parameters.
         Botan::RSA_PrivateKey key = Botan::RSA_PrivateKey(p, q, e, d, p*q);
         // The RNG is exclusively used for the blinding functions.
         Botan::RSA_Private_Operation* op = (new Botan::RSA_Private_Operation(key, Test::rng()));

         // we need to keep track of the latest 2 ouptuts, in order to simulate the virtual output array.
         // we do not make use of the full memory allocation of the array due to memory contraints in embedded systems.
         // we should only need a single output, but until feedback from the CCN has been received, we will keep the 2-element buffer.
         std::deque<Botan::BigInt> output;
         output.resize(2);

         int ctr = 0;
         // do N_key times
         for (int k = 0; k < N_key; k++){
            // do N_input times
            for (int i = 0; i < N_input; i++){
               // debug print, stating the content of the input that will be calculated
               if (Test::options().verbose()){
                  //std::cerr << "update ["+std::to_string(ctr)+"] a (input):"+a.to_hex_string()+"\r\n";
               }
               // output [ctr] = f (a^b mod(p))
               BigInt tmp = op->rsa_private_op(a);

               // The output[ctr] is then stored on the output sliding buffer.
               output.push_back(tmp);
               // And the old data is pruned.
               output.pop_front();
               
               // input = encode_input(output [ctr])
               a = encode_input(tmp);
               if (Test::options().verbose()){
                  std::cerr << "output ["+std::to_string(ctr)+"] output(b16):"+tmp.to_hex_string()+"\r\noutput(b10):"+tmp.to_dec_string()+"\r\n";
               }
               ctr = ctr + 1;
            }
            // input = first_input
            a = first_a;
            std::deque<Botan::BigInt> tmp;
            // k = encode_key(...)
            tmp = encode_key(output);
            if (Test::options().verbose()){
               //std::cerr << "newkey ["+std::to_string(ctr)+"] exp(b16):"+tmp[1].to_hex_string()+"\r\nexp(b10):"+tmp[1].to_dec_string()+"\r\n";
            }
            // we update the key with the new exponent, based of the last output (with the required values changed)
            key = Botan::RSA_PrivateKey(p, q, e, tmp[1], p*q);
            if (key.check_key(Test::rng(), true) && Test::options().verbose()){
               std::cerr << "the new key is not valid\r\n";
            }
            // and update the operation class, with the new key (in order to perfor the montgomery computation)
            op = (new Botan::RSA_Private_Operation(key, Test::rng()));
         }
         // debug print, for retrieving the expected output, when we are calculating the vectors.
         if (Test::options().sogis_reference()){
            std::cerr << "expected: "+output[output.size()-1].to_hex_string()+"\r\n";
         }
         result.test_eq(" RSA Modular Exponentiation (CRT Private P1(p),P2(q) Variant) MCT output",  output[output.size()-1], expected_output);
         result.set_ns_consumed(Test::timestamp() - start);
         if(result.tests_failed())
         {
         std::ostringstream oss;
         oss << "Test failed in rsa_mc_sogis_priv_crt.";
         result.test_note(oss.str());
         }
         return result;
      }
   };
BOTAN_REGISTER_TEST("pubkey", "rsa_mc_sogis_priv_crt", RSA_Private_CRT_SOGIS_MonteCarlo_Tests);


class RSA_Private_EXP_SOGIS_MonteCarlo_Tests final : public Text_Based_Test
   {
   public:
      RSA_Private_EXP_SOGIS_MonteCarlo_Tests() : Text_Based_Test("rsa_mc_sogis_priv_exp.vec", "b,a,n,n_input,n_key,output") {}
      // takes the penultimate output and the last output where the most and least significant bit is set to one, to produce the pair (b,n)
      std::deque<Botan::BigInt> encode_key(std::deque<Botan::BigInt> output){
         std::deque<Botan::BigInt> tmp = output;
         // as the nb_for_key value is 2, we need to iterate that many times.
         for(int i=0; i<2; i++){
            tmp[i].conditionally_set_bit((size_t)(output[i].bytes()*8)-1,true);
            tmp[i].conditionally_set_bit((size_t)0,true);
         } 
         return tmp;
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
         uint64_t start = Test::timestamp();
         // debug print, for detecting a new test case, when generating the validation vectors.
         if (Test::options().sogis_reference()){
            std::cerr << "newop\r\n";
         }
         const Botan::BigInt first_b = vars.get_req_bn("b"); // b (key) = private_exponent
         const Botan::BigInt first_a = vars.get_req_bn("a"); // a (input) = msg
         const Botan::BigInt first_n = vars.get_req_bn("n"); // n (modulus) = p*q in the CRT variant
         const Botan::BigInt expected_output = vars.get_req_bn("output");
         const int N_input = vars.get_req_u32("n_input");
         const int N_key = vars.get_req_u32("n_key");

         // the operation for the private exponenciation is an exponenciation, which is the same as the public operation.
         // create the RSA public key from the n (modulus) and b (exponent) components
         Botan::RSA_Public_Data key = Botan::RSA_Public_Data(first_n,first_b);

         Test::Result result("SOG-IS HCEP Modular Exponentiation (Private Exp. Variant) RSA Monte Carlo " + algo);

         // Initialize the required variables.
         Botan::BigInt b = first_b;
         Botan::BigInt a = first_a;
         Botan::BigInt n = first_n;

         // we need to keep track of the latest 2 ouptuts, in order to simulate the virtual output array.
         // we do not make use of the full memory allocation of the array due to memory contraints in embedded systems.
         std::deque<Botan::BigInt> output; 
         output.resize(2);

         int ctr = 0;
         // do N_key times
         for (int k = 0; k < N_key; k++){
            // do N_input times
            for (int i = 0; i < N_input; i++){
               // debug print, stating the content of the input that will be calculated
               if (Test::options().verbose()){
                  std::cerr << "update ["+std::to_string(ctr)+"]\r\nn:"+n.to_hex_string()+"\r\na:"+a.to_hex_string()+"\r\nb:"+b.to_hex_string()+"\r\n";
               }
               // output [ctr] = f (a^b mod(p))
               BigInt tmp = key.public_op(a);

               // The output[ctr] is then stored on the output sliding buffer.
               output.push_back(tmp);
               // And the old data is pruned.
               output.pop_front();

               // input = encode_input(output [ctr])
               a = encode_input(tmp);
               if (Test::options().verbose()){
                  std::cerr << "output ["+std::to_string(ctr)+"] output:"+tmp.to_hex_string()+"\r\n";
               }
               ctr = ctr + 1;
            }
            // input = first_input
            a = first_a;
            std::deque<Botan::BigInt> tmp;
            // k = encode_key(...)
            tmp = encode_key(output);
            if (Test::options().verbose()){
               std::cerr << "newkey ["+std::to_string(ctr)+"] exp:"+tmp[0].to_hex_string()+"\r\nmodulus:"+tmp[1].to_hex_string()+"\r\n";
            }
            key = Botan::RSA_Public_Data(tmp[0],tmp[1]);
         }
         // debug print, for retrieving the expected output, when we are calculating the vectors.
         if (Test::options().sogis_reference()){
            std::cerr << "expected: "+output[output.size()-1].to_hex_string()+"\r\n";
         }
         result.test_eq(" RSA Modular Exponentiation (Private Exp. Variant) MCT output",  output[output.size()-1], expected_output);
         result.set_ns_consumed(Test::timestamp() - start);
         if(result.tests_failed())
         {
         std::ostringstream oss;
         oss << "Test failed in rsa_mc_sogis_priv_exp.";
         result.test_note(oss.str());
         }
         return result;
      }
   };
BOTAN_REGISTER_TEST("pubkey", "rsa_mc_sogis_priv_exp", RSA_Private_EXP_SOGIS_MonteCarlo_Tests);


class RSA_Public_SOGIS_MonteCarlo_Tests final : public Text_Based_Test
   {
   public:
      RSA_Public_SOGIS_MonteCarlo_Tests() : Text_Based_Test("rsa_mc_sogis_pub.vec", "b,a,n,n_input,n_key,output") {}

      // takes the penultimate output and the last output where the most and least significant bit is set to one, to produce the pair (b,n)
      std::deque<Botan::BigInt> encode_key(std::deque<Botan::BigInt> output){
         std::deque<Botan::BigInt> tmp = output;
         // as the nb_for_key value is 2, we need to iterate that many times.
         for(int i=0; i<2; i++){
            tmp[i].conditionally_set_bit((size_t)(output[i].bytes()*8)-1,true);
            tmp[i].conditionally_set_bit((size_t)0,true);
         } 
         return tmp;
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
         uint64_t start = Test::timestamp();
         // debug print, for detecting a new test case, when generating the validation vectors.
         if (Test::options().sogis_reference()){
            std::cerr << "newop\r\n";
         }
         const Botan::BigInt first_b = vars.get_req_bn("b"); // b (key) = exponent
         const Botan::BigInt first_a = vars.get_req_bn("a"); // a (input) = msg
         const Botan::BigInt first_n = vars.get_req_bn("n"); // n (modulus) 
         const Botan::BigInt expected_output = vars.get_req_bn("output");
         const int N_input = vars.get_req_u32("n_input");
         const int N_key = vars.get_req_u32("n_key");

         // create the RSA public key from the n (modulus) and b (exponent) components
         Botan::RSA_Public_Data key = Botan::RSA_Public_Data(first_n,first_b);

         Test::Result result("SOG-IS HCEP RSA Modular Exponentiation (Public Exp. Variant) RSA Monte Carlo " + algo);

         // Initialize the required variables.
         Botan::BigInt b = first_b;
         Botan::BigInt a = first_a;
         Botan::BigInt n = first_n;

         // we need to keep track of the latest 2 ouptuts, in order to simulate the virtual output array.
         // we do not make use of the full memory allocation of the array due to memory contraints in embedded systems.
         std::deque<Botan::BigInt> output; 
         output.resize(2);
         
         int ctr = 0;
         // do N_key times
         for (int k = 0; k < N_key; k++){
            // do N_input times
            for (int i = 0; i < N_input; i++){
               // debug print, stating the content of the input that will be calculated
               if (Test::options().verbose()){
                  std::cerr << "update ["+std::to_string(ctr)+"]\r\nn:"+n.to_hex_string()+"\r\na:"+a.to_hex_string()+"\r\nb:"+b.to_hex_string()+"\r\n";
               }
               // output [ctr] = f (a^b mod(p))
               BigInt tmp = key.public_op(a);

               // The output[ctr] is then stored on the output sliding buffer.
               output.push_back(tmp);
               // And the old data is pruned.
               output.pop_front();
               
               // input = encode_input(output [ctr])
               a = encode_input(tmp);
               if (Test::options().verbose()){
                  std::cerr << "output ["+std::to_string(ctr)+"] output:"+tmp.to_hex_string()+"\r\n";
               }
               ctr = ctr + 1;
            }
            // input = first_input
            a = first_a;
            std::deque<Botan::BigInt> tmp;
            // k = encode_key(...)
            tmp = encode_key(output);
            if (Test::options().verbose()){
               std::cerr << "newkey ["+std::to_string(ctr)+"] exp:"+tmp[0].to_hex_string()+"\r\nmodulus:"+tmp[1].to_hex_string()+"\r\n";
            }
            key = Botan::RSA_Public_Data(tmp[0],tmp[1]);
         }
         // debug print, for retrieving the expected output, when we are calculating the vectors.
         if (Test::options().sogis_reference()){
            std::cerr << "expected: "+output[output.size()-1].to_hex_string()+"\r\n";
         }
         result.test_eq(" RSA Modular Exponentiation (Public Exp. Variant) MCT output",  output[output.size()-1], expected_output);
         result.set_ns_consumed(Test::timestamp() - start);
         if(result.tests_failed())
         {
         std::ostringstream oss;
         oss << "Test failed in rsa_mc_sogis_pub.";
         result.test_note(oss.str());
         }
         return result;
      }
   };
BOTAN_REGISTER_TEST("pubkey", "rsa_mc_sogis_pub", RSA_Public_SOGIS_MonteCarlo_Tests);


class RSA_ModExponenciation_65537_SOGIS_MonteCarlo_Tests final : public Text_Based_Test
   {
   public:
      RSA_ModExponenciation_65537_SOGIS_MonteCarlo_Tests() : Text_Based_Test("rsa_mc_sogis_65537.vec", "a,n,n_input,n_key,output") {}

      // takes the penultimate output and the last output where the most and least significant bit is set to one, to produce the pair (b,n)
      Botan::BigInt encode_key(Botan::BigInt output){
         output.conditionally_set_bit((size_t)(output.bytes()*8)-1,true);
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
         // debug print, for detecting a new test case, when generating the validation vectors.
         if (Test::options().sogis_reference()){
            std::cerr << "newop\r\n";
         }
         const Botan::BigInt first_a            = vars.get_req_bn("a");       // a = msg
         const Botan::BigInt first_n            = vars.get_req_bn("n");       // n (modulus, key)
         const Botan::BigInt expected_output    = vars.get_req_bn("output");
         const int N_input                      = vars.get_req_u32("n_input");
         const int N_key                        = vars.get_req_u32("n_key");

         Test::Result result("SOG-IS HCEP Modular Exponentiation (65537 fixed exponent) RSA Monte Carlo " + algo);

         // Initialize the required variables.
         Botan::BigInt a = first_a;
         Botan::BigInt n = first_n;

         // create the RSA public key from the n (modulus) and 65537 exponent components
         Botan::RSA_Public_Data key = Botan::RSA_Public_Data(n,(Botan::BigInt)65537);

         // nb_for_input is 1, therefor we do not need the sliding buffer.
         Botan::BigInt output; 
         
         int ctr = 0;
         // do N_key times
         for (int k = 0; k < N_key; k++){
            // do N_input times
            for (int i = 0; i < N_input; i++){
               // debug print, stating the content of the input that will be calculated
               if (Test::options().verbose()){
                  std::cerr << "update ["+std::to_string(ctr)+"]\r\na:"+a.to_hex_string()+"\r\nn:"+n.to_hex_string()+"\r\n";
               }
               // output [ctr] = f (f_input^65537 mod(p))
               output = key.public_op(a);
               
               // input = encode_input(output [ctr])
               a = encode_input(output);

               // debug print, stating the content of the input that will be calculated
               if (Test::options().verbose()){
                  std::cerr << "output ["+std::to_string(ctr)+"] output:"+output.to_hex_string()+"\r\n";
               }
               ctr = ctr + 1;
            }
            // input = first_input
            a = first_a;
            // k = encode_key(...)
            output = encode_key(output);
            key = Botan::RSA_Public_Data(output,(Botan::BigInt)65537);

            // debug print, stating the content of the input that will be calculated
            if (Test::options().verbose()){
               std::cerr << "newkey ["+std::to_string(ctr)+"] \r\nmodulus:"+output.to_hex_string()+"\r\n";
            }
         }
         // debug print, for retrieving the expected output, when we are calculating the vectors.
         if (Test::options().sogis_reference()){
            std::cerr << "expected: "+output.to_hex_string()+"\r\n";
         }
         result.test_eq(" RSA Modular Exponentiation (65537 fixed exponent) MCT output",  output, expected_output);
         return result;
      }
   };
BOTAN_REGISTER_TEST("pubkey", "rsa_mc_sogis_65537", RSA_ModExponenciation_65537_SOGIS_MonteCarlo_Tests);


#endif

}  // namespace

}  // namespace Botan_Tests
