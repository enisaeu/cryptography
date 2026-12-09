/*
* CBC-MAC
* (C) 1999-2007 Jack Lloyd
*
* Botan is released under the Simplified BSD License (see license.txt)
*/

#include <botan/internal/cbc_mac.h>

namespace Botan {

/*
* Update an CBC-MAC Calculation
*/
void CBC_MAC::add_data(const uint8_t input[], size_t length) {
   assert_key_material_set();

   size_t xored = std::min(output_length() - m_position, length);
   xor_buf(&m_state[m_position], input, xored);
   m_position += xored;
   if(m_position < output_length()) {
      return;
   }
   m_cipher->encrypt(m_state);
   input += xored;
   length -= xored;
   while(length >= output_length()) {
      xor_buf(m_state, input, output_length());
      m_cipher->encrypt(m_state);
      input += output_length();
      length -= output_length();
   }
   xor_buf(m_state, input, length);
   m_position = length;
}

void CBC_MAC::add_data(std::span<const uint8_t> input) {
   add_data(input.data(), input.size());
}

/*
* Finalize an CBC-MAC Calculation
*/
void CBC_MAC::final_result(uint8_t mac[]) {
   assert_key_material_set();

   if(m_position) {
      m_cipher->encrypt(m_state);
   }
   copy_mem(mac, m_state.data(), m_state.size());

   zeroise(m_state);
   m_position = 0;
}

void CBC_MAC::final_result(std::span<uint8_t> input) {
   final_result(input.data());
}

bool CBC_MAC::has_keying_material() const {
   return m_cipher->has_keying_material();
}

/*
* CBC-MAC Key Schedule
*/
void CBC_MAC::key_schedule(const uint8_t key[], size_t length)
   {
   m_state.resize(m_cipher->block_size());
   m_cipher->set_key(key, length);
}

void CBC_MAC::key_schedule(std::span<const uint8_t> key) {
   key_schedule(key.data(), key.size());
}

/*
* Clear memory of sensitive data
*/
void CBC_MAC::clear()
   {
   m_cipher->clear();
   zap(m_state);
   m_position = 0;
   }

/*
* Return the name of this type
*/
std::string CBC_MAC::name() const
   {
   return "CBC-MAC(" + m_cipher->name() + ")";
   }

/*
* Return a new_object of this object
*/
   std::unique_ptr<MessageAuthenticationCode> CBC_MAC::new_object() const {
   return std::make_unique<CBC_MAC>(m_cipher->new_object());
   }

/*
* CBC-MAC Constructor
*/
   CBC_MAC::CBC_MAC(std::unique_ptr<BlockCipher> cipher) : m_cipher(std::move(cipher)) {
   }

}
