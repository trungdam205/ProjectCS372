import time
from crypto_algorithms import des_encrypt, des_decrypt

def generate_partial_key(key_value, key_length_bits):
    full_key = bytearray(8)
    for i in range(8):
        shift = (7 - i) * 8
        if shift < key_length_bits:
            full_key[i] = (key_value >> shift) & 0xFF
        else:
            full_key[i] = 0
    return bytes(full_key)

def brute_force_des(target_key_int, key_length_bits, plaintext):
    real_key = generate_partial_key(target_key_int, key_length_bits)
    encrypted_data = des_encrypt(plaintext, real_key)
    ciphertext = encrypted_data.ciphertext
    iv = encrypted_data.iv

    total_keys = 2 ** key_length_bits
    print(f"--- Running Real DES Brute-force with {key_length_bits}-bit key space ---")
    print(f"Total possibilities: {total_keys:,}")

    start_time = time.time()

    for current_key_int in range(total_keys):
        test_key = generate_partial_key(current_key_int, key_length_bits)
        try:
            decrypted_text = des_decrypt(ciphertext, test_key, iv)
            if decrypted_text == plaintext:
                end_time = time.time()
                elapsed_time = end_time - start_time
                keys_per_sec = (current_key_int + 1) / elapsed_time if elapsed_time > 0 else 0
                print(f"[SUCCESS] Key found: {current_key_int}")
                print(f"Execution time: {elapsed_time:.6f} seconds")
                print(f"Average Speed: {keys_per_sec:,.2f} keys/sec")
                return elapsed_time, keys_per_sec
        except Exception:
            continue

    print("[FAILED] Key not found!")
    return None, None

def extrapolate_time(keys_per_sec, target_bits):
    total_keys = 2 ** target_bits
    seconds = total_keys / keys_per_sec
    years = seconds / (365.25 * 24 * 3600)
    return seconds, years

if __name__ == "__main__":
    test_plaintext = b"Hello, HUST IT Troy!"
    
    print("=== TEST 1: 8-BIT KEY SPACE ===")
    brute_force_des(target_key_int=200, key_length_bits=8, plaintext=test_plaintext)
    
    print("\n" + "="*50 + "\n")
    
    print("=== TEST 2: 16-BIT KEY SPACE ===")
    elapsed_16, speed_16 = brute_force_des(target_key_int=50000, key_length_bits=16, plaintext=test_plaintext)

    print("\n" + "="*50 + "\n")

    print("=== TEST 3: 20-BIT KEY SPACE ===")
    elapsed_20, speed_20 = brute_force_des(target_key_int=1000000, key_length_bits=20, plaintext=test_plaintext)

    if speed_20:
        print("\n" + "="*50)
        print("=== EXTRAPOLATION RESULTS (Based on 20-bit test speed) ===")
        
        sec_des, years_des = extrapolate_time(speed_20, 56)
        print(f"DES (56-bit):   {years_des:,.2f} years")
        
        sec_3des, years_3des = extrapolate_time(speed_20, 112)
        print(f"3DES (112-bit): {years_3des:,.2e} years")
        
        sec_aes, years_aes = extrapolate_time(speed_20, 128)
        print(f"AES (128-bit):  {years_aes:,.2e} years")