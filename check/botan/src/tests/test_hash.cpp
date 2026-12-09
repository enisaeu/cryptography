/*
* (C) 2014,2015,2018,2019 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include "tests.h"
#include <iomanip>
#include <iostream>

#if defined(BOTAN_HAS_HASH)
   #include <botan/hash.h>
   #include <botan/internal/fmt.h>
#endif

namespace Botan_Tests {

#if defined(BOTAN_HAS_HASH)

namespace {

class Invalid_Hash_Name_Tests final : public Test {
   public:
      std::vector<Test::Result> run() override {
         Test::Result result("Invalid HashFunction names");
         test_invalid_name(result, "NonExistentHash");
         test_invalid_name(result, "Blake2b(9)", "Bad output bits size for BLAKE2b");
         test_invalid_name(result, "Comb4P(MD5,MD5)", "Comb4P: Must use two distinct hashes");
         test_invalid_name(result, "Comb4P(MD5,SHA-256)", "Comb4P: Incompatible hashes MD5 and SHA-256");
         test_invalid_name(result, "Keccak-1600(160)", "Keccak_1600: Invalid output length 160");
         test_invalid_name(result, "SHA-3(160)", "SHA_3: Invalid output length 160");

         return {result};
      }

   private:
      static void test_invalid_name(Result& result, const std::string& name, const std::string& expected_msg = "") {
         try {
            auto hash = Botan::HashFunction::create_or_throw(name);
            result.test_failure("Was successfully able to create " + name);
         } catch(Botan::Invalid_Argument& e) {
            const std::string msg = e.what();
            const std::string full_msg = "" + expected_msg;
            result.test_eq("expected error message", msg, full_msg);
         } catch(Botan::Lookup_Error& e) {
            const std::string algo_not_found_msg = "Unavailable Hash " + name;
            const std::string msg = e.what();
            result.test_eq("expected error message", msg, algo_not_found_msg);
         } catch(std::exception& e) {
            result.test_failure("some unknown exception", e.what());
         } catch(...) {
            result.test_failure("some unknown exception");
         }
      }
};

BOTAN_REGISTER_TEST("hash", "invalid_name_hash", Invalid_Hash_Name_Tests);

class Hash_Function_Tests final : public Text_Based_Test {
   public:
      Hash_Function_Tests() : Text_Based_Test("hash", "In,Out") {}

      std::vector<std::string> possible_providers(const std::string& algo) override {
         return provider_filter(Botan::HashFunction::providers(algo));
      }

      Test::Result run_one_test(const std::string& algo, const VarMap& vars) override {
         const std::vector<uint8_t> input = vars.get_req_bin("In");
         const std::vector<uint8_t> expected = vars.get_req_bin("Out");

         Test::Result result(algo);

         const std::vector<std::string> providers = possible_providers(algo);

         if(providers.empty()) {
            result.note_missing("hash " + algo);
            return result;
         }

         for(const auto& provider_ask : providers) {
            auto hash = Botan::HashFunction::create(algo, provider_ask);

            if(!hash) {
               result.test_failure(Botan::fmt("Hash {} supported by {} but not found", algo, provider_ask));
               continue;
            }

            auto clone = hash->new_object();

            const std::string provider(hash->provider());
            result.test_is_nonempty("provider", provider);
            result.test_eq(provider, hash->name(), algo);
            result.test_eq(provider, hash->name(), clone->name());

            for(size_t i = 0; i != 3; ++i) {
               hash->update(input);
               result.test_eq(provider, "hashing", hash->final(), expected);
            }

            clone->update(input);
            result.test_eq(provider, "hashing (clone)", clone->final(), expected);

            // Test to make sure clear() resets what we need it to
            hash->update("some discarded input");
            hash->clear();
            hash->update(nullptr, 0);  // this should be effectively ignored
            hash->update(input);

            result.test_eq(provider, "hashing after clear", hash->final(), expected);

            // Test that misaligned inputs work

            if(!input.empty()) {
               std::vector<uint8_t> misaligned = input;
               const size_t current_alignment = reinterpret_cast<uintptr_t>(misaligned.data()) % 16;

               const size_t bytes_to_misalign = 15 - current_alignment;

               for(size_t i = 0; i != bytes_to_misalign; ++i) {
                  misaligned.insert(misaligned.begin(), 0x23);
               }

               hash->update(&misaligned[bytes_to_misalign], input.size());
               result.test_eq(provider, "hashing misaligned data", hash->final(), expected);
            }

            if(input.size() > 5) {
               hash->update(input[0]);

               auto fork = hash->copy_state();
               // verify fork copy doesn't affect original computation
               fork->update(&input[1], input.size() - 2);

               size_t so_far = 1;
               while(so_far < input.size()) {
                  size_t take = Test::rng().next_byte() % (input.size() - so_far);

                  if(input.size() - so_far == 1) {
                     take = 1;
                  }

                  hash->update(&input[so_far], take);
                  so_far += take;
               }
               result.test_eq(provider, "hashing split", hash->final(), expected);

               fork->update(&input[input.size() - 1], 1);
               result.test_eq(provider, "hashing split", fork->final(), expected);
            }

            if(hash->hash_block_size() > 0) {
               // GOST-34.11 uses 32 byte block
               result.test_gte("If hash_block_size is set, it is large", hash->hash_block_size(), 32);
            }
         }

         return result;
      }
};

BOTAN_REGISTER_SERIALIZED_SMOKE_TEST("hash", "hash_algos", Hash_Function_Tests);


class Hash_SOGIS_KAT_Tests final : public Text_Based_Test {
   public:
      Hash_SOGIS_KAT_Tests() : Text_Based_Test("hash_sogis", "Text,Repeat,Digest") {}

      std::vector<std::string> possible_providers(const std::string& algo) override
      {
         return provider_filter(Botan::HashFunction::providers(algo));
      }

      bool skip_this_test(const std::string& /*header*/,
          const VarMap& /*vars*/) override
      {
          return Test::run_long_tests() == false;
      }

      Test::Result run_one_test(const std::string& algo, const VarMap& vars) override
      {
          

         // Init variables
         const std::vector<uint8_t> text = vars.get_req_bin("Text");
         const size_t repeat = vars.get_req_sz("Repeat");
         const std::vector<uint8_t> expected = vars.get_req_bin("Digest");
         Test::Result result("SOG-IS KAT " + algo);

         // Build input message
         const size_t input_len = text.size() * repeat;
         std::vector<uint8_t> input;
         input.reserve(input_len);
         for (size_t i = 0; i < repeat; i++) {
            input.insert(input.end(), text.begin(), text.end());
         }

         // Get providers
         const std::vector<std::string> providers = possible_providers(algo);

         if (providers.empty())
         {
            result.note_missing("hash " + algo);
            return result;
         }

         // Execute test for each provider
         for (auto const& provider_ask : providers)
         {
            std::unique_ptr<Botan::HashFunction> hash(Botan::HashFunction::create(algo, provider_ask));

            if (!hash)
            {
               result.test_failure("Hash " + algo + " supported by " + provider_ask + " but not found");
               continue;
            }
            
            hash->update(input);
            result.test_eq(provider_ask, "hashing", hash->final(), expected);
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("hash", "hash_sogis_kat", Hash_SOGIS_KAT_Tests);


/*
 * Auxiliary function used for decoding an std::vector into an hexadecimal string.
 * Code based of: https://stackoverflow.com/a/26503864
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


class Hash_SOGIS_MonteCarlo_Tests final : public Text_Based_Test
   {
   public:
      Hash_SOGIS_MonteCarlo_Tests() : Text_Based_Test("hash_mc_sogis.vec", "first_input,n_input,nb_for_input,output", "first_outputs") {}

      std::vector<std::string> possible_providers(const std::string& algo) override
         {
         return provider_filter(Botan::HashFunction::providers(algo));
         }

      /*
       * The SOG-IS HCEP defined encode_input function for the Hash tests.
       * Based on the [HashFunctions-ConformanceTesting-2] definition.
       */
      std::vector<uint8_t> encode_input(int nb_for_input,
                                        size_t f_block_size,
                                        std::deque<std::vector<uint8_t>> output){
         std::vector<uint8_t> new_input;
         new_input.resize(0);
         // we concatenate the latest nb_for_input outputs, starting from the most recent
         // data to the oldest data, to ensure freshness on the input (as the least significatn bytes may be truncated)
         for (int i = nb_for_input-1; i >= 0; i--){
            new_input.insert(new_input.end(), output[i].begin(), output[i].end() );
         }
         // and truncate the output so that it matches the function block size
         // std::vector::resize will truncate the bytes (uint8_t) exceeding the size of the function.
         // http://www.cplusplus.com/reference/vector/vector/resize/
         new_input.resize(f_block_size);
         return new_input;
      }

      Test::Result run_one_test(const std::string& algo, const VarMap& vars) override
         {
         const std::vector<uint8_t> first_input = vars.get_req_bin("first_input");
         const int N_Input = vars.get_req_u32("n_input");
         const int nb_for_input = vars.get_req_u32("nb_for_input");
         const std::vector<uint8_t> expected_output = vars.get_req_bin("output");

         // The first_outputs will be left as an optional argument, for quickly generating an all null (0x00) first_outputs vector
         const std::vector<uint8_t> first_outputs = vars.get_opt_bin("first_outputs");

         Test::Result result("SOG-IS HCEP (Hash) Monte Carlo " + algo);

         const std::vector<std::string> providers = possible_providers(algo);

         // Notify a missing algorithm. Usually triggered due to a missing (non-compiled) module.
         if(providers.empty())
            {
            result.test_failure("hash not identified: " + algo);
            return result;
            }

         for(auto const& provider_ask : providers)
            {
            std::unique_ptr<Botan::HashFunction> hash(Botan::HashFunction::create(algo, provider_ask));

            // Notify an error related to an internal mismatch in which a provider failed to provide an implementation.
            if(!hash)
               {
               result.test_failure("Hash " + algo + " supported by " + provider_ask + " but not found");
               continue;
               }
            
            // we read the algorithm block size data (in bytes) from the implementation. (512 for SHA-256, 1024 for SHA-512, etc...)
            size_t hash_block_size = hash->hash_block_size();
            // we read the algorithm output length (in bytes) from the implementation. (256 for SHA-256, 224 for SHA-224, etc...)
            size_t hash_output_size = hash->output_length();

            // A sanity check for reviewing the length of the data received from the vector file.
            // We need to prepopulate input with first_input, as to contain the data for calculating the next output. Therefore, first_input must match the function block size.
            // So, for example, for sha-512 (which has a block size of 1024 bits), we need 1024 bits of data.
            if (first_input.size() != hash_block_size){
               result.test_failure("The hash first_input (seed) length (" + std::to_string(first_input.size())
                                   + ") does not correspond to the expected size (" + std::to_string(hash_block_size) + " - ("+
                                   std::to_string(hash_block_size*8) + " bits)).");
               continue;
            }

            // 
            // The basic algorithm can be observed in the following diagram (adapted to SHA-256)
            // the first_outputs array is used to populate output[0], ..., output[nb_for_input-1].
            // first_input (with the size being equal to the hash block size) is used as the input[0] (the 1st input). The result will be stored as output[nb_for_input].
            // encode_input is used to concatenate the output data (output[nb_for_input], ..., output[0]), and to populate the input[1]
            // In the implementation, in order to reduce memory size:
            //  * input will be used as a single array containing the encode_input (or first_input for the 1st iteration)data
            //  * output will be limited to nb_for_input components (sizeof(output) = nb_for_input), containing arrays with the output length (sizeof(output[n]) = output_length)
            /*
                                            +------------------------------+
                                            | first_input(hash_block_size) |
                                            |           input[0]           |
                                            +--------------+---------------+
                                                           |
            +--------------------------------+             |
            |  output[0] (first_outputs[0])  |       +-----v-----+
            +-------------------+------------+       | SHA2(256) |
                                |                    +-----+-----+
                                |                          |
                                |                          |
                                |                    +-----v-------+    +-------------+
                                |                    |  output[1]  |    |  output[2]  +---------------+
                                |                    +------+--+---+    +---^---------+               |
                                |                           |  |            |                         |
                                |   +----------------+      |  |            |      +----------------+ |
                                +--->  encode_input  <------+  +------------------->  encode_input  <-+
                                    +---------+------+                      |      +--------+-------+
                                              |                             |               |
                                              |    +----------+    +--------+--+       +----v-----+      +-----------+
                                              +----> input[1] +----> SHA2(256) |       | input[2] +------> SHA2(256) +------>  output[3], etc...
                                                   +----------+    +-----------+       +----------+      +-----------+
            */

            // We initalize the output vector to the expected size (based on nb_for_input, as this will allow us to keep the lowest usage of memory).
            // However, instead of using nb_for_input as the size, we use nb_for_input-1. This allows us to populate the latest output with the data of the 1st
            // iteration that is outputed (the result of hashing first_input / input[0])
            std::deque<std::vector<uint8_t>> output;
            output.resize((size_t)nb_for_input-1);

            // We also initialize the input array with first_input
            std::vector<uint8_t> input = first_input;


            // if there is data on first_outputs, we use it to populate the output arrays. Otherwise we skip this process (therefore, they will remain nulled (0x00))
            if (first_outputs.size() != 0){
               // Code based of: https://www.techiedelight.com/split-vector-into-subvectors-cpp/
               // we need to split the vector into split_ammount sub-vectors
               size_t split_ammount = (size_t)nb_for_input - 1;

               // Sanity check to verify if the first_outputs size is either bigger or smaller than what we expect
               // otherwise, we will capture garbage from the file when preparing the output array if the first_outputs is smaller,
               // or ignore part of the first_outputs if it is too large. In any case, this kind of uncontrolled scenario is undesirable.
               if (hash_output_size * (nb_for_input - 1) != first_outputs.size()){
                  result.test_failure("The length of the expected first_outputs blocks (" + std::to_string(hash_output_size * (nb_for_input - 1))
                                    + ") did not match the length found (" + std::to_string(first_outputs.size()) + ").");
                  continue;
               }
               for (size_t k = 0; k < split_ammount; ++k)
               {
                  // for each subvector, we use the first available hash_output_size bytes.
                  auto start_itr = std::next(first_outputs.cbegin(), k*hash_output_size);
                  auto end_itr = std::next(first_outputs.cbegin(), k*hash_output_size + hash_output_size);
                  // we allocate memory for the copy
                  std::vector<uint8_t> subvect;
                  subvect.resize(hash_output_size);
                  // and proceed with the copy, taking k*hash_output_size elements from the input range to the sub-vector
                  std::copy(start_itr, end_itr, subvect.begin());
                  output[k] = subvect;
               }
               if (Test::options().verbose()){
                  for (size_t i = 0; i < output.size(); i++){
                     std::cerr << "output["+std::to_string(i) +"]: " + uint8_vector_to_hex_string(output[i]) + " (" + std::to_string(output[i].size()) + ")\r\n";
                  }
               }
            } else {
               result.test_note("Proceeding with an empty (0x00) first_outputs array (expected "+ std::to_string(hash->output_length() * (nb_for_input - 1))+" bytes of content).");
            }
            
            // temporary buffer used to hold the algorithm output.
            std::vector<uint8_t> output_buf;
            // main unkeyed loop
            for (int ctr = 0; ctr < N_Input; ctr++){
               // debug print, stating the content of the input that will be calculated
               // it can be used to verify the encode_input function calculus, as the latest outputs can be observed concatenated.
               if (Test::options().verbose()){
                  std::cerr << "update [" + std::to_string(ctr) + "]: " + uint8_vector_to_hex_string(input) + " (" + std::to_string(input.size()) + ")\r\n";
               }
               // apply the hash function over the input data
               hash->update(input);
               // and store the output on the output block
               hash->final(output_buf);
               // store the latest result on the back of the buffer
               output.push_back(output_buf);
               if (ctr!=0){
                  // displace the output buffer, to simulate the buffer movement and prune old data (from output[0] to [1], and so on...)
                  // we skip the 1st iteration (output was created with nb_for_input-1, we need that last output to have the required data)
                  output.pop_front();
               }

               // debug print, stating the output content of the function that was obtained.
               // it can be used to verify the encode_input function calculus, as the latest outputs can be observed concatenated.
               if (Test::options().verbose()){
                  std::cerr << "final [" + std::to_string(ctr) + "]: " + uint8_vector_to_hex_string(output_buf) + " ("+std::to_string(output_buf.size())+")\r\n";
               }
               // ensure the internal hash status is reset, so that the output is not dependant on the previous input
               // (hash[input0], hash[input1], hash[input2] and so on,  vs  hash[input0], hash[input0+input1], hash[input0+input1+input2]...)
               hash->clear();
               // we update the input, by making use of the encode_input function.
               input = encode_input(nb_for_input, hash->hash_block_size(), output);
            }
            result.test_eq(" MCT output", output[output.size()-1], expected_output);
         }
         return result;
         }
   };
BOTAN_REGISTER_TEST("hash", "hash_sogis_mc", Hash_SOGIS_MonteCarlo_Tests);


class Hash_NIST_MonteCarlo_Tests final : public Text_Based_Test {
   public:
      Hash_NIST_MonteCarlo_Tests() : Text_Based_Test("hash_mc.vec", "Seed,Count,Output") {}

      std::vector<std::string> possible_providers(const std::string& algo) override {
         return provider_filter(Botan::HashFunction::providers(algo));
      }

      Test::Result run_one_test(const std::string& algo, const VarMap& vars) override {
         const std::vector<uint8_t> seed = vars.get_req_bin("Seed");
         const size_t count = vars.get_req_sz("Count");
         const std::vector<uint8_t> expected = vars.get_req_bin("Output");

         Test::Result result("NIST Monte Carlo " + algo);

         const std::vector<std::string> providers = possible_providers(algo);

         if(providers.empty()) {
            result.note_missing("hash " + algo);
            return result;
         }

         for(const auto& provider_ask : providers) {
            auto hash = Botan::HashFunction::create(algo, provider_ask);

            if(!hash) {
               result.test_failure(Botan::fmt("Hash {} supported by {} but not found", algo, provider_ask));
               continue;
            }

            std::vector<std::vector<uint8_t>> input;
            input.push_back(seed);
            input.push_back(seed);
            input.push_back(seed);

            std::vector<uint8_t> buf(hash->output_length());

            for(size_t j = 0; j <= count; ++j) {
               for(size_t i = 3; i != 1003; ++i) {
                  hash->update(input[0]);
                  hash->update(input[1]);
                  hash->update(input[2]);

                  hash->final(input[0].data());
                  input[0].swap(input[1]);
                  input[1].swap(input[2]);
               }

               if(j < count) {
                  input[0] = input[2];
                  input[1] = input[2];
               }
            }

            result.test_eq("Output is expected", input[2], expected);
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("hash", "hash_nist_mc", Hash_NIST_MonteCarlo_Tests);

class Hash_LongRepeat_Tests final : public Text_Based_Test {
   public:
      Hash_LongRepeat_Tests() : Text_Based_Test("hash_rep.vec", "Input,TotalLength,Digest") {}

      std::vector<std::string> possible_providers(const std::string& algo) override {
         return provider_filter(Botan::HashFunction::providers(algo));
      }

      // repeating the output several times reduces buffering overhead during processing
      static std::vector<uint8_t> expand_input(const std::vector<uint8_t>& input, size_t min_len) {
         std::vector<uint8_t> output;
         output.reserve(min_len);

         while(output.size() < min_len) {
            output.insert(output.end(), input.begin(), input.end());
         }

         return output;
      }

      Test::Result run_one_test(const std::string& algo, const VarMap& vars) override {
         const std::vector<uint8_t> input = expand_input(vars.get_req_bin("Input"), 256);
         const size_t total_len = vars.get_req_sz("TotalLength");
         const std::vector<uint8_t> expected = vars.get_req_bin("Digest");

         Test::Result result("Long input " + algo);

         const std::vector<std::string> providers = possible_providers(algo);

         if(total_len > 1000000 && Test::run_long_tests() == false) {
            return result;
         }

         if(providers.empty()) {
            result.note_missing("hash " + algo);
            return result;
         }

         for(const auto& provider_ask : providers) {
            auto hash = Botan::HashFunction::create(algo, provider_ask);

            if(!hash) {
               result.test_failure(Botan::fmt("Hash {} supported by {} but not found", algo, provider_ask));
               continue;
            }

            const size_t full_inputs = total_len / input.size();
            const size_t leftover = total_len % input.size();

            for(size_t i = 0; i != full_inputs; ++i) {
               hash->update(input);
            }

            if(leftover > 0) {
               hash->update(input.data(), leftover);
            }

            std::vector<uint8_t> output(hash->output_length());
            hash->final(output.data());
            result.test_eq("Output is expected", output, expected);
         }

         return result;
      }
};

BOTAN_REGISTER_TEST("hash", "hash_rep", Hash_LongRepeat_Tests);

   #if defined(BOTAN_HAS_TRUNCATED_HASH) && defined(BOTAN_HAS_SHA2_32)

/// negative tests for Truncated_Hash, positive tests are implemented in hash/truncated.vec
Test::Result hash_truncation_negative_tests() {
   Test::Result result("hash truncation parameter validation");
   result.test_throws<Botan::Invalid_Argument>("truncation to zero",
                                               [] { Botan::HashFunction::create("Truncated(SHA-256,0)"); });
   result.test_throws<Botan::Invalid_Argument>("cannot output more bits than the underlying hash",
                                               [] { Botan::HashFunction::create("Truncated(SHA-256,257)"); });
   auto unobtainable = Botan::HashFunction::create("Truncated(NonExistentHash-256,128)");
   result.confirm("non-existent hashes are not created", unobtainable == nullptr);
   return result;
}

BOTAN_REGISTER_TEST_FN("hash", "hash_truncation", hash_truncation_negative_tests);

   #endif

}  // namespace

#endif

}  // namespace Botan_Tests
