"""
Vẽ biểu đồ từ brute_force_results.csv
Biểu đồ 1: Time vs Key Length (log scale)
Biểu đồ 2: Algorithm Comparison (bar chart)
Biểu đồ 3: Attack Speed (measured)
"""

import csv
import matplotlib.pyplot as plt
import numpy as np



measured_data = {}  # {algo: [(bits, time, speed), ...]}
extrapolated_data = {}  # {algo: [(bits, time_sec, speed), ...]}

import os

script_dir = os.path.dirname(os.path.abspath(__file__))
csv_path = os.path.join(script_dir, 'brute_force_results.csv')

with open(csv_path, 'r', encoding='utf-8') as f:
    reader = csv.DictReader(f)
    for row in reader:
        algo = row['algorithm']
        bits = int(row['key_bits'])
        time_sec = float(row['time_seconds'])
        speed = float(row['speed_keys_per_sec'])
        data_type = row['type']
        
        if data_type == 'measured':
            if algo not in measured_data:
                measured_data[algo] = []
            measured_data[algo].append((bits, time_sec, speed))
        
        elif data_type == 'extrapolated':
            if algo not in extrapolated_data:
                extrapolated_data[algo] = []
            time_years = float(row['time_years'])
            extrapolated_data[algo].append((bits, time_sec, speed, time_years))

print("✓ CSV loaded")
print(f"Measured data: {list(measured_data.keys())}")
print(f"Extrapolated data: {list(extrapolated_data.keys())}")

# ============================================================
# CHART 1: Time vs Key Length (Log Scale)
# ============================================================

fig, ax = plt.subplots(figsize=(12, 7))

colors = {'DES': '#2E86AB', '3DES': '#F18F01', 'AES': '#06A77D'}
markers = {'DES': 'o', '3DES': 's', 'AES': '^'}

for algo in ['DES', '3DES', 'AES']:
    # Measured data
    if algo in measured_data:
        bits_list = [x[0] for x in measured_data[algo]]
        times_list = [x[1] for x in measured_data[algo]]
        ax.scatter(bits_list, times_list, 
                  s=100, color=colors[algo], marker=markers[algo],
                  label=f'{algo} (measured)', edgecolors='black', linewidth=1.5, zorder=3)
    
    # Extrapolated data
    if algo in extrapolated_data:
        extrap = extrapolated_data[algo][0]  # Chỉ có 1 giá trị extrapolated
        bits_extrap = extrap[0]
        time_sec_extrap = extrap[1]
        
        if algo in measured_data:
            last_bits = measured_data[algo][-1][0]
            last_time = measured_data[algo][-1][1]
            ax.plot([last_bits, bits_extrap], [last_time, time_sec_extrap],
                   'r--', linewidth=2, alpha=0.7)
        
        ax.scatter([bits_extrap], [time_sec_extrap],
                  s=150, color=colors[algo], marker=markers[algo],
                  label=f'{algo} (extrapolated)', edgecolors='red', linewidth=2.5, zorder=3)

ax.set_yscale('log')
ax.set_xlabel('Key Length (bits)', fontsize=12, fontweight='bold')
ax.set_ylabel('Time to Crack (seconds, log scale)', fontsize=12, fontweight='bold')
ax.set_title('Brute-Force Attack Time Complexity: DES vs 3DES vs AES', 
            fontsize=14, fontweight='bold', pad=15)
ax.grid(True, which='both', alpha=0.3, linestyle=':')
ax.legend(loc='upper left', fontsize=10, framealpha=0.95)

plt.tight_layout()
plt.savefig('figure_1_time_complexity.png', dpi=300, bbox_inches='tight')
print("✓ Figure 1 saved: figure_1_time_complexity.png")

# ============================================================
# CHART 2: Algorithm Comparison (Bar Chart)
# ============================================================

fig, ax = plt.subplots(figsize=(10, 7))

algorithms = ['DES', '3DES', 'AES']
key_bits_full = [56, 112, 128]
times_years = []

for algo in algorithms:
    if algo in extrapolated_data:
        times_years.append(extrapolated_data[algo][0][3])  # time_years

colors_bar = ['#E63946', '#F18F01', '#06A77D']
bars = ax.bar(algorithms, times_years, color=colors_bar, edgecolor='black', 
             linewidth=1.5, alpha=0.85, width=0.6)

ax.set_yscale('log')
ax.set_ylabel('Time to Crack (years, log scale)', fontsize=12, fontweight='bold')
ax.set_title('Cryptographic Security Strength Comparison', 
            fontsize=14, fontweight='bold', pad=15)
ax.grid(True, axis='y', which='both', alpha=0.3, linestyle=':')

# Annotate
for i, (bar, algo, years) in enumerate(zip(bars, algorithms, times_years)):
    height = bar.get_height()
    ax.text(bar.get_x() + bar.get_width()/2., height,
           f'{years:.2e}\nyears', ha='center', va='bottom', 
           fontsize=10, fontweight='bold')

# Thêm ghi chú an toàn
ax.text(0, 1e15, 'NOT SAFE', ha='center', fontsize=10, 
       color='red', fontweight='bold',
       bbox=dict(boxstyle='round,pad=0.5', facecolor='yellow', alpha=0.7))

ax.text(1, 1e23, 'SECURE', ha='center', fontsize=10,
       color='green', fontweight='bold',
       bbox=dict(boxstyle='round,pad=0.5', facecolor='lightgreen', alpha=0.7))

ax.text(2, 1e24, 'SECURE', ha='center', fontsize=10,
       color='green', fontweight='bold',
       bbox=dict(boxstyle='round,pad=0.5', facecolor='lightgreen', alpha=0.7))

plt.tight_layout()
plt.savefig('figure_2_algorithm_comparison.png', dpi=300, bbox_inches='tight')
print("✓ Figure 2 saved: figure_2_algorithm_comparison.png")

# ============================================================
# CHART 3: Attack Speed (Measured)
# ============================================================

fig, ax = plt.subplots(figsize=(12, 6))

for algo in ['DES', '3DES', 'AES']:
    if algo in measured_data:
        bits_list = [x[0] for x in measured_data[algo]]
        speeds_list = [x[2] for x in measured_data[algo]]
        ax.plot(bits_list, speeds_list, marker=markers[algo], markersize=10,
               linewidth=2.5, label=algo, color=colors[algo])

ax.set_xlabel('Key Length (bits)', fontsize=12, fontweight='bold')
ax.set_ylabel('Keys Tested per Second', fontsize=12, fontweight='bold')
ax.set_title('Brute-Force Attack Speed: DES vs 3DES vs AES', 
            fontsize=14, fontweight='bold', pad=15)
ax.grid(True, alpha=0.3, linestyle=':')
ax.legend(fontsize=11, loc='best', framealpha=0.95)

# Format y-axis
ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda x, p: f'{x:,.0f}'))

plt.tight_layout()
plt.savefig('figure_3_attack_speed.png', dpi=300, bbox_inches='tight')
print("✓ Figure 3 saved: figure_3_attack_speed.png")

print("\n" + "="*70)
print("✓ All figures generated successfully!")
print("="*70)