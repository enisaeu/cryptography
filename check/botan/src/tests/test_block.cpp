/*
* (C) 2014,2015 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"
#include <iostream>
#include <iomanip>

#if defined(BOTAN_HAS_BLOCK_CIPHER)
   #include <botan/block_cipher.h>
   #include <botan/internal/fmt.h>
#endif

namespace Botan_Tests {

#if defined(BOTAN_HAS_BLOCK_CIPHER)

class Block_Cipher_Tests final : public Text_Based_Test {
   public:
      Block_Cipher_Tests() : Text_Based_Test("block", "Key,In,Out", "Tweak,Iterations") {}

      std::vector<std::string> possible_providers(const std::string& algo) override {
         return provider_filter(Botan::BlockCipher::providers(algo));
      }

      Test::Result run_one_test(const std::string& algo, const VarMap& vars) override {
         const std::vector<uint8_t> key = vars.get_req_bin("Key");
         const std::vector<uint8_t> input = vars.get_req_bin("In");
         const std::vector<uint8_t> expected = vars.get_req_bin("Out");
         const std::vector<uint8_t> tweak = vars.get_opt_bin("Tweak");
         const size_t iterations = vars.get_opt_sz("Iterations", 1);

         Test::Result result(algo);

         if(iterations > 1 && run_long_tests() == false) {
            return result;
         }

         const std::vector<std::string> providers = possible_providers(algo);

         if(providers.empty()) {
            result.note_missing("block cipher " + algo);
            return result;
         }

         for(const auto& provider_ask : providers) {
            auto cipher = Botan::BlockCipher::create(algo, provider_ask);

            if(!cipher) {
               result.test_failure(Botan::fmt("Cipher {} supported by {} but not found", algo, provider_ask));
               continue;
            }

            const std::string provider(cipher->provider());
            result.test_is_nonempty("provider", provider);
            result.test_eq(provider, cipher->name(), algo);
            result.test_gte(provider, cipher->parallelism(), 1);
            result.test_gte(provider, cipher->block_size(), 8);
            result.test_gte(provider, cipher->parallel_bytes(), cipher->block_size() * cipher->parallelism());

            result.test_eq("no key set", cipher->has_keying_material(), false);

            // Test that trying to encrypt or decrypt with no key set throws Botan::Invalid_State
            try {
               std::vector<uint8_t> block(cipher->block_size());
               cipher->encrypt(block);
               result.test_failure("Was able to encrypt without a key being set");
            } catch(Botan::Invalid_State&) {
               result.test_success("Trying to encrypt with no key set fails");
            }

            try {
               std::vector<uint8_t> block(cipher->block_size());
               cipher->decrypt(block);
               result.test_failure("Was able to decrypt without a key being set");
            } catch(Botan::Invalid_State&) {
               result.test_success("Trying to encrypt with no key set fails");
            }

            // Test to make sure clear() resets what we need it to
            cipher->set_key(Test::rng().random_vec(cipher->key_spec().maximum_keylength()));
            Botan::secure_vector<uint8_t> garbage = Test::rng().random_vec(cipher->block_size());
            cipher->encrypt(garbage);
            cipher->clear();

            /*
            * Different providers may have additional restrictions on key sizes.
            * Avoid testing the cipher with a key size that it does not natively support.
            */
            if(!cipher->valid_keylength(key.size())) {
               result.test_note("Skipping test with provider " + provider + " as it does not support key length " +
                                std::to_string(key.size()));
               continue;
            }

            cipher->set_key(key);
            result.test_eq("key set", cipher->has_keying_material(), true);

            if(!tweak.empty()) {
               Botan::Tweakable_Block_Cipher* tbc = dynamic_cast<Botan::Tweakable_Block_Cipher*>(cipher.get());
               if(tbc == nullptr) {
                  result.test_failure("Tweak set in test data but cipher is not a Tweakable_Block_Cipher");
               } else {
                  tbc->set_tweak(tweak.data(), tweak.size());
               }
            }

            // Test that clone works and does not affect parent object
            auto clone = cipher->new_object();
            result.confirm("Clone has different pointer", cipher.get() != clone.get());
            result.test_eq("Clone has same name", cipher->name(), clone->name());
            clone->set_key(Test::rng().random_vec(cipher->maximum_keylength()));

            // have called set_key on clone: process input values
            std::vector<uint8_t> buf = input;

            for(size_t i = 0; i != iterations; ++i) {
               cipher->encrypt(buf);
            }

            result.test_eq(provider, "encrypt", buf, expected);

            // always decrypt expected ciphertext vs what we produced above
            buf = expected;

            for(size_t i = 0; i != iterations; ++i) {
               cipher->decrypt(buf);
            }

            result.test_eq(provider, "decrypt", buf, input);

            // Now test misaligned buffers
            const size_t blocks = input.size() / cipher->block_size();
            buf.resize(input.size() + 1);
            Botan::copy_mem(buf.data() + 1, input.data(), input.size());

            for(size_t i = 0; i != iterations; ++i) {
               cipher->encrypt_n(buf.data() + 1, buf.data() + 1, blocks);
            }

            result.test_eq(provider.c_str(),
                           "encrypt misaligned",
                           buf.data() + 1,
                           buf.size() - 1,
                           expected.data(),
                           expected.size());

            // always decrypt expected ciphertext vs what we produced above
            Botan::copy_mem(buf.data() + 1, expected.data(), expected.size());

            for(size_t i = 0; i != iterations; ++i) {
               cipher->decrypt_n(buf.data() + 1, buf.data() + 1, blocks);
            }

            result.test_eq(
               provider.c_str(), "decrypt misaligned", buf.data() + 1, buf.size() - 1, input.data(), input.size());

            result.test_eq("key set", cipher->has_keying_material(), true);
            cipher->clear();
            result.test_eq("key set", cipher->has_keying_material(), false);

            try {
               std::vector<uint8_t> block(cipher->block_size());
               cipher->encrypt(block);
               result.test_failure("Was able to encrypt without a key being set");
            } catch(Botan::Invalid_State&) {
               result.test_success("Trying to encrypt with no key set (after clear) fails");
            }

            try {
               std::vector<uint8_t> block(cipher->block_size());
               cipher->decrypt(block);
               result.test_failure("Was able to decrypt without a key being set");
            } catch(Botan::Invalid_State&) {
               result.test_success("Trying to decrypt with no key set (after clear) fails");
            }
         }

         return result;
      }
};

BOTAN_REGISTER_SERIALIZED_SMOKE_TEST("block", "block_ciphers", Block_Cipher_Tests);




class AES_SOGIS_MonteCarlo_Tests final : public Text_Based_Test
   {
   public:
      AES_SOGIS_MonteCarlo_Tests() : Text_Based_Test("aes_mc_sogis.vec", "first_key,first_input,nb_for_key,n_input,n_key,output", "operation") {}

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

      std::vector<std::string> possible_providers(const std::string& algo) override
         {
         return provider_filter(Botan::BlockCipher::providers(algo));
         }

       std::vector<uint8_t> encode_key(int nb_for_key,
                                       size_t f_key_size,
                                       std::deque<std::vector<uint8_t>> output){
         std::vector<uint8_t> new_key;
         new_key.resize(0);
         // we concatenate the latest nb_for_key outputs, starting from the most recent
         // data to the oldest data, to ensure freshness on the input (as the least significatn bytes may be truncated)
         for (int i = nb_for_key - 1; i >= 0; i--){
            new_key.insert(new_key.end(), output[i].begin(), output[i].end() );
         }
         // and truncate the output so that it matches the function key size
         // std::vector::resize will truncate the bytes (uint8_t) exceeding the ohsize of the function.
         // http://www.cplusplus.com/reference/vector/vector/resize/
         new_key.resize(f_key_size);
         return new_key;
      }

      std::vector<uint8_t> encode_input(int ctr,
                                        std::vector<std::vector<uint8_t>> output){
         // the identity function
         return output[ctr];
      }

      Test::Result run_one_test(const std::string& algo, const VarMap& vars) override
         {
         const std::vector<uint8_t> first_input = vars.get_req_bin("first_input");
         const std::vector<uint8_t> expected_output = vars.get_req_bin("output");
         const std::vector<uint8_t> first_key = vars.get_req_bin("first_key");
         const int N_input = vars.get_req_u32("n_input");
         const int N_key = vars.get_req_u32("n_key");
         const int nb_for_key = vars.get_req_u32("nb_for_key");
         // If no operation is declared, we default to the encryption variant.
         const std::string operation = vars.get_opt_str("operation","Encrypt");

         Test::Result result("SOG-IS HCEP Monte Carlo " + algo);

         const std::vector<std::string> providers = possible_providers(algo);

         // Notify a missing algorithm. Usually triggered due to a missing (non-compiled) module.
         if(providers.empty()){
            result.test_failure("AES not identified: " + algo);
            return result;
         }

         for(auto const& provider_ask : providers){
            std::unique_ptr<Botan::BlockCipher> AES(Botan::BlockCipher::create(algo, provider_ask));

            // Notify an error related to an internal mismatch in which a provider failed to provide an implementation.
            if(!AES){
               result.test_failure("AES " + algo + " supported by " + provider_ask + " but not found");
               continue;
            }

            const std::string provider(AES->provider());

            // We select the operation that we want to test.
            bool operation_encrypt = 0;
            if ( operation.compare("Encrypt")==0 ) {
               operation_encrypt = 1;
            } else if ( operation.compare("Decrypt")==0 ) {
               operation_encrypt = 0; // Provided for legibility.
            } else {
               result.test_failure("Unrecognized operation '" + operation + "'!");
               continue;
            }

            // Initialize the required variables.
            std::vector<uint8_t> input = first_input;
            std::vector<uint8_t> key = first_key;
            std::deque<std::vector<uint8_t>> output;
            // We use a sliding buffer for the output, to simulate the output[ctr] positions, without consuming excessive memory.
            output.resize(nb_for_key);

            if(!AES->valid_keylength(key.size())){
                  result.test_failure("Skipping test with provider " + provider +
                                " as it does not support key length " + std::to_string(key.size()));
                  continue;
            }

            // We use maximum_keylength, which is interchangeable with mininum_keylength().
            size_t key_length = AES->maximum_keylength();
            AES->set_key(key); 

            int ctr = 0;
            // do N_key times
            for (int k = 0; k < N_key; k++){
               // do N_input times
               for (int i = 0; i < N_input; i++){
                  // debug print, stating the content of the input that will be calculated
                  if (Test::options().verbose()){
                     std::cerr << "update ["+std::to_string(ctr)+"]: " + uint8_vector_to_hex_string(input) + " ("+std::to_string(input.size())+")\r\n";
                  }
                  // output [ctr] = f (k, input)
                  // we need to perform the required operation (either encryption or decryption)
                  // In order to minimize the memory usage, we use the input buffer to store the output, instead of relying on an intermediate buffer.
                  if (operation_encrypt) {
                     AES->encrypt(input);
                  } else {
                     AES->decrypt(input);
                  }
                  // The output[ctr] is then stored on the output sliding buffer.
                  output.push_back(input);
                  // And the old data is pruned.
                  output.pop_front();

                  // here, virtually output = input has been aplied.
                  // as encode input would then require to perform input = output, we can just leave the input data as is.
                  // debug print, stating the content of the output that was calculated
                  if (Test::options().verbose()){
                     std::cerr << "final ["+std::to_string(ctr)+"]: " + uint8_vector_to_hex_string(input) + " ("+std::to_string(input.size())+")\r\n";
                  }
                  ctr = ctr + 1;
               }
               // input = first_input
               input = first_input;

               // k = encode_key...
               key = encode_key(nb_for_key, key_length, output);
               if (Test::options().verbose()){
                  std::cerr << "key ["+std::to_string(ctr)+"]: " + uint8_vector_to_hex_string(key) + " ("+std::to_string(key.size())+")\r\n";
               }
               AES->set_key(key);
            }
            result.test_eq(" MCT output",  output[output.size()-1], expected_output);
         }
         return result;
      }
   };
BOTAN_REGISTER_TEST("block", "aes_sogis_mc", AES_SOGIS_MonteCarlo_Tests);


#endif

}  // namespace Botan_Tests
