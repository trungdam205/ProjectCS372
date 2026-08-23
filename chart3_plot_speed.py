import matplotlib.pyplot as plt

key_bits = [16, 20]
speed_keys_per_sec = [61075.18, 57177.35]

fig, ax = plt.subplots(figsize=(10, 6))

ax.plot(key_bits, speed_keys_per_sec, 
       marker='o', markersize=12, linewidth=2.5, 
       color='#457B9D', label='Attack Speed', zorder=3)

ax.fill_between(key_bits, speed_keys_per_sec, alpha=0.2, color='#457B9D')

ax.set_xlabel('Key Length (bits)', fontsize=12, fontweight='bold')
ax.set_ylabel('Keys Tested per Second', fontsize=12, fontweight='bold')
ax.set_title('Brute-Force Attack Speed by Key Length', 
            fontsize=14, fontweight='bold', pad=15)

ax.grid(True, alpha=0.3, linestyle=':')

ax.legend(fontsize=11, loc='upper right', framealpha=0.95)

for bit, speed in zip(key_bits, speed_keys_per_sec):
    ax.annotate(f'{speed:,.0f}', xy=(bit, speed), xytext=(0, 10),
               textcoords='offset points', ha='center', fontsize=10, fontweight='bold',
               bbox=dict(boxstyle='round,pad=0.4', facecolor='lightblue', alpha=0.8))

ax.set_xlim(14, 22)
ax.set_xticks([16, 20])

plt.tight_layout()
plt.savefig('chart_3_attack_speed.png', dpi=300, bbox_inches='tight')
print("Chart 3: done")
plt.show()