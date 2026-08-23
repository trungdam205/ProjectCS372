import matplotlib.pyplot as plt

algorithms = ['DES\n(56-bit)', '3DES\n(112-bit)', 'AES\n(128-bit)']
years_to_crack = [39934.82, 2.88e21, 1.89e26]
colors = ['#E63946', '#F1FAEE', '#A8DADC']

fig, ax = plt.subplots(figsize=(10, 7))

bars = ax.bar(algorithms, years_to_crack, 
              color=colors, edgecolor='black', linewidth=1.5, 
              alpha=0.85, width=0.6)

ax.set_yscale('log')

ax.set_ylabel('Time to Crack (years, log scale)', fontsize=12, fontweight='bold')
ax.set_title('Cryptographic Security Strength Comparison', 
            fontsize=14, fontweight='bold', pad=15)

ax.grid(True, axis='y', which='both', alpha=0.3, linestyle=':')

for bar, year in zip(bars, years_to_crack):
    height = bar.get_height()
    if year < 1e20:
        label_text = f'{year:,.0f} years'
    else:
        label_text = f'{year:.2e} years'
    
    ax.text(bar.get_x() + bar.get_width()/2., height,
            label_text, ha='center', va='bottom', 
            fontsize=10, fontweight='bold')

ax.text(0, 10, 'NOT SAFE', ha='center', fontsize=9, 
        color='red', fontweight='bold',
        bbox=dict(boxstyle='round,pad=0.4', facecolor='yellow', alpha=0.7))

ax.text(1, 1e20, 'CONDITIONAL', ha='center', fontsize=9,
        color='orange', fontweight='bold',
        bbox=dict(boxstyle='round,pad=0.4', facecolor='lightyellow', alpha=0.7))

ax.text(2, 1e25, 'SECURE', ha='center', fontsize=9,
        color='green', fontweight='bold',
        bbox=dict(boxstyle='round,pad=0.4', facecolor='lightgreen', alpha=0.7))

plt.tight_layout()
plt.savefig('chart_2_algorithm_comparison.png', dpi=300, bbox_inches='tight')
print("Chart 2: done")
plt.show()