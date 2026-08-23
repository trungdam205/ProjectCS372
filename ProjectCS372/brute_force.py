import time
import csv
from Crypto.Cipher import DES3
from crypto_algorithms import (
    des_encrypt, des_decrypt,
    triple_des_encrypt, triple_des_decrypt,
    aes_encrypt, aes_decrypt,
    generate_3des_key
)


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def key_bits_to_bytes(key_value_int, total_bytes, key_bits):
    return key_value_int.to_bytes(total_bytes, byteorder='big')


def is_valid_3des_key(key_bytes):
    try:
        # PyCryptodome sẽ kiểm tra và raise nếu không hợp lệ
        DES3.adjust_key_parity(key_bytes)
        return True
    except ValueError:
        return False


def brute_force_attack(
        algo_name,
        encrypt_func,
        decrypt_func,
        key_size_bytes,
        key_bits_list,
        plaintext
):
    results = {}
    print(f"\n{'=' * 80}")
    print(f"BRUTE-FORCE ATTACK: {algo_name}")
    print(f"{'=' * 80}")
    print(f"Plaintext: {plaintext}")
    print(f"Key size: {key_size_bytes} bytes\n")

    three_des_base_key = None
    if algo_name == '3DES':
        three_des_base_key = generate_3des_key()

    for key_bits in key_bits_list:
        total_keys = 2 ** key_bits

        # FIX (Issue 4): secret key must scale with key space size.
        # Old code used `12345 % (2**key_bits)`, which is a no-op once
        # key_bits >= 14 (since 12345 < 2**14) — the "secret" key stayed
        # pinned at index 12345 for both the 16-bit and 20-bit tests, so
        # keys_tested (and therefore elapsed time) barely changed between
        # them even though the 20-bit space is 16x larger than the 16-bit
        # space. That made "Time (s)" in Table 6.1 meaningless as a function
        # of key_bits, even though "Speed (keys/sec)" was still valid.
        #
        # Placing the secret key at the MIDDLE of the space (total_keys // 2)
        # makes brute_force_attack measure the average-case search time
        # (expected ~half the space must be tried before a match), which is
        # also what Section 3.4 of the report defines as the theoretical
        # average-case complexity (2^(k-1)). This keeps the empirical
        # methodology consistent with the theory section.
        secret_key_int = (2 ** key_bits) // 2 if key_bits > 0 else 0

        if algo_name == '3DES':
            base_key_bytes = three_des_base_key
            base_key_int = int.from_bytes(base_key_bytes, 'big')

            secret_key_int_masked = base_key_int ^ (secret_key_int << (192 - key_bits))
            secret_key_bytes = secret_key_int_masked.to_bytes(24, 'big')
        else:
            secret_key_bytes = key_bits_to_bytes(secret_key_int, key_size_bytes, key_bits)

        try:
            encryption_result = encrypt_func(plaintext, secret_key_bytes)
            ciphertext = encryption_result.ciphertext
            iv = encryption_result.iv
        except (ValueError, TypeError) as e:
            print(f"  [{key_bits:2d}-bit] ❌ Encryption error: {e}")
            continue

        print(f"  [{key_bits:2d}-bit] Total keys: {total_keys:>15,}")
        print(f"  [{key_bits:2d}-bit] Secret key (int): {secret_key_int}")

        start_time = time.time()
        found = False
        keys_tested = 0

        # Với 3DES, chuẩn bị base key cho XOR
        if algo_name == '3DES':
            brute_force_base_int = int.from_bytes(base_key_bytes, 'big')

        for current_key_int in range(total_keys):
            keys_tested = current_key_int + 1

            if algo_name == '3DES':
                # 3DES: XOR candidate vào base key
                current_key_int_masked = brute_force_base_int ^ (current_key_int << (192 - key_bits))
                current_key_bytes = current_key_int_masked.to_bytes(24, 'big')
            else:
                # DES, AES: zero-padding bình thường
                current_key_bytes = key_bits_to_bytes(current_key_int, key_size_bytes, key_bits)

            try:
                # Giải mã với khóa thử
                decrypted_text = decrypt_func(ciphertext, current_key_bytes, iv)

                # Kiểm tra nếu khớp plaintext
                if decrypted_text == plaintext:
                    end_time = time.time()
                    elapsed_time = end_time - start_time
                    keys_per_sec = keys_tested / elapsed_time if elapsed_time > 0 else 0

                    results[key_bits] = {
                        'time': elapsed_time,
                        'speed': keys_per_sec,
                        'key_index': current_key_int,
                        'keys_tested': keys_tested
                    }

                    print(f"  [{key_bits:2d}-bit] ✓ Found at index {current_key_int:>12,}")
                    print(f"  [{key_bits:2d}-bit] Time: {elapsed_time:>18.6f} seconds")
                    print(f"  [{key_bits:2d}-bit] Speed: {keys_per_sec:>18,.2f} keys/sec")

                    found = True
                    break

            except (ValueError, TypeError):
                # Bỏ qua lỗi decrypt hoặc key validation
                continue

        if not found:
            print(f"  [{key_bits:2d}-bit] ❌ Key not found!")

    return results


def extrapolate_full_strength(algo_name, speed_keys_per_sec, key_bits_full):
    """
    Ngoại suy thời gian phá khóa full-strength (AVERAGE-CASE)

    FIX (Issue 2): the report's theory section (3.4) defines the
    average-case brute-force complexity as T_average = 2^(k-1), since an
    attacker is expected to find the key after searching half the key
    space on average. The old formula here used 2^k (worst-case: the key
    happens to be the very last one tried), which contradicted Section 3.4
    and made the AES-128 estimate look far more crackable than it really
    is. Using 2^(k-1) keeps Section 6.2's numbers consistent with the
    theory in Section 3.4.

    T(n) = 2^(n-1) / v
    """
    total_possibilities = 2 ** (key_bits_full - 1)
    seconds = total_possibilities / speed_keys_per_sec
    years = seconds / (365.25 * 24 * 3600)

    return {
        'algorithm': algo_name,
        'key_bits': key_bits_full,
        'total_keys': total_possibilities,
        'seconds': seconds,
        'years': years
    }


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    plaintext = b"Hello, HUST IT Troy!"
    test_key_bits = [8, 16, 20]

    print(f"\n{'#' * 80}")
    print(f"# BRUTE-FORCE ATTACK: DES, 3DES, AES")
    print(f"# Member 2 (Nhi) - Week 2-3")
    print(f"{'#' * 80}")

    # ========== RUN BRUTE-FORCE FOR EACH ALGORITHM ==========
    all_results = {}

    # DES (8 bytes)
    des_results = brute_force_attack(
        'DES', des_encrypt, des_decrypt, 8, test_key_bits, plaintext
    )
    all_results['DES'] = des_results

    # 3DES (24 bytes)
    triple_des_results = brute_force_attack(
        '3DES', triple_des_encrypt, triple_des_decrypt, 24, test_key_bits, plaintext
    )
    all_results['3DES'] = triple_des_results

    # AES (16 bytes)
    aes_results = brute_force_attack(
        'AES', aes_encrypt, aes_decrypt, 16, test_key_bits, plaintext
    )
    all_results['AES'] = aes_results

    # ========== PRINT SUMMARY ==========
    print(f"\n{'=' * 80}")
    print("SUMMARY - MEASURED DATA (8, 16, 20-bit)")
    print(f"{'=' * 80}\n")

    print(f"{'Algorithm':<12} {'Key Bits':<12} {'Time (sec)':<18} {'Speed (keys/sec)':<20}")
    print("-" * 80)

    measured_data = []

    for algo_name in ['DES', '3DES', 'AES']:
        results = all_results[algo_name]
        for kb in [8, 16, 20]:
            if kb in results:
                time_sec = results[kb]['time']
                speed = results[kb]['speed']
                measured_data.append({
                    'algorithm': algo_name,
                    'key_bits': kb,
                    'time_seconds': time_sec,
                    'speed_keys_per_sec': speed,
                    'type': 'measured'
                })
                print(f"{algo_name:<12} {kb:<12} {time_sec:<18.6f} {speed:<20,.2f}")

    # ========== EXTRAPOLATION FOR FULL-STRENGTH KEYS ==========
    print(f"\n{'=' * 80}")
    print("EXTRAPOLATION - FULL-STRENGTH KEYS (từ 20-bit baseline)")
    print(f"{'=' * 80}\n")

    # DES: 56-bit
    des_extrap = None
    if 20 in all_results['DES']:
        des_extrap = extrapolate_full_strength('DES', all_results['DES'][20]['speed'], 56)

    # 3DES: 112-bit
    triple_des_extrap = None
    if 20 in all_results['3DES']:
        triple_des_extrap = extrapolate_full_strength('3DES', all_results['3DES'][20]['speed'], 112)

    # AES: 128-bit
    aes_extrap = None
    if 20 in all_results['AES']:
        aes_extrap = extrapolate_full_strength('AES', all_results['AES'][20]['speed'], 128)

    extrapolation_list = [des_extrap, triple_des_extrap, aes_extrap]

    print(f"{'Algorithm':<12} {'Key Bits':<12} {'Years (Extrap)':<25} {'Feasibility':<20}")
    print("-" * 80)

    extrapolated_data = []

    for extrap in extrapolation_list:
        if extrap:
            algo = extrap['algorithm']
            bits = extrap['key_bits']
            years = extrap['years']

            if years < 1000:
                feasibility = "❌ NOT SAFE"
            elif years < 1e15:
                feasibility = "⚠️  CONDITIONAL"
            else:
                feasibility = "✅ SECURE"

            print(f"{algo:<12} {bits:<12} {years:<25.2e} {feasibility:<20}")

            extrapolated_data.append({
                'algorithm': algo,
                'key_bits': bits,
                'time_seconds': extrap['seconds'],
                'speed_keys_per_sec': all_results[algo][20]['speed'],
                'time_years': years,
                'type': 'extrapolated'
            })

    # ========== EXPORT TO CSV ==========
    csv_filename = 'brute_force_results.csv'

    with open(csv_filename, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=[
            'algorithm', 'key_bits', 'time_seconds',
            'speed_keys_per_sec', 'time_years', 'type'
        ])
        writer.writeheader()

        # Write measured data
        for data in measured_data:
            writer.writerow({
                'algorithm': data['algorithm'],
                'key_bits': data['key_bits'],
                'time_seconds': data['time_seconds'],
                'speed_keys_per_sec': data['speed_keys_per_sec'],
                'time_years': '',
                'type': data['type']
            })

        # Write extrapolated data
        for data in extrapolated_data:
            writer.writerow({
                'algorithm': data['algorithm'],
                'key_bits': data['key_bits'],
                'time_seconds': data['time_seconds'],
                'speed_keys_per_sec': data['speed_keys_per_sec'],
                'time_years': data['time_years'],
                'type': data['type']
            })

    print(f"\n{'=' * 80}")
    print(f"✓ CSV exported: {csv_filename}")
    print(f"{'=' * 80}\n")