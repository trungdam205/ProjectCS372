import matplotlib.pyplot as plt
import numpy as np

key_bits_measured = [8, 16, 20]
times_measured = [0.000000, 0.814488, 16.343272]

key_bits_full = [56, 112, 128]
times_years_full = [39934.82, 2.88e21, 1.89e26]

times_seconds_full = [y * 365.25 * 24 * 3600 for y in times_years_full]

fig, ax = plt.subplots(figsize=(12, 7))

ax.scatter(key_bits_measured, times_measured, 
          s=150, color='#2E86AB', label='Measured (Real Test)',
          marker='o', edgecolors='black', linewidth=1.5, zorder=3)

line_x = [20] + key_bits_full
line_y = [times_measured[-1]] + times_seconds_full

ax.plot(line_x, line_y, 'r--', linewidth=2.5, 
       label='Extrapolation (Linear)', alpha=0.7, zorder=2)

ax.set_yscale('log')

ax.set_xlabel('Key Length (bits)', fontsize=12, fontweight='bold')
ax.set_ylabel('Time to Crack (seconds, log scale)', fontsize=12, fontweight='bold')
ax.set_title('Brute-Force Attack: Time Complexity vs Key Length', 
            fontsize=14, fontweight='bold', pad=15)

ax.grid(True, which='both', alpha=0.3, linestyle=':')
ax.legend(loc='upper left', fontsize=11, framealpha=0.95)

for bit, time in zip(key_bits_measured, times_measured):
    if time > 0:
        ax.annotate(f'{time:.3f}s', xy=(bit, time), xytext=(5, 5), 
                   textcoords='offset points', fontsize=9,
                   bbox=dict(boxstyle='round,pad=0.3', 
                             facecolor='yellow', alpha=0.6))

ax.set_xlim(5, 135)

plt.tight_layout()
plt.savefig('chart_1_keylength_vs_time.png', dpi=300, bbox_inches='tight')
print("chart 1:done")
plt.show()