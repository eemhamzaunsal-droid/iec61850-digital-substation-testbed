import sys

with open('digital_substation.py', 'r', encoding='utf-8') as f:
    code = f.read()

code = code.replace("fig.patch.set_facecolor('#1e1e1e')", "fig.patch.set_facecolor('white')")
code = code.replace("ax.set_facecolor('#1e1e1e')", "ax.set_facecolor('white')")
code = code.replace("color_inst = '#f1c40f'", "color_inst = '#d35400'")
code = code.replace("color_text = 'white'", "color_text = 'black'")

code = code.replace("color='white', fill=True", "facecolor='white', edgecolor='black', fill=True")
code = code.replace("color='white', va='center'", "color='black', va='center'")
code = code.replace("color='white', ha='center'", "color='black', ha='center'")
code = code.replace("color='white', fontsize=16", "color='black', fontsize=16")
code = code.replace("color='white', fontsize=14", "color='black', fontsize=14")
code = code.replace("color='white'", "color='black'")

code = code.replace("color='#2ecc71', fontsize=10, bbox=dict(facecolor='black', alpha=0.5", "color='black', fontsize=10, bbox=dict(facecolor='white', alpha=0.9")
code = code.replace("facecolor='#1e1e1e'", "facecolor='white'")

code = code.replace("ax1.set_facecolor('#2c3e50')", "ax1.set_facecolor('#f0f0f0')")
code = code.replace("ax2.set_facecolor('#2c3e50')", "ax2.set_facecolor('#f0f0f0')")
code = code.replace("ax3.set_facecolor('#2c3e50')", "ax3.set_facecolor('#f0f0f0')")

with open('digital_substation.py', 'w', encoding='utf-8') as f:
    f.write(code)
print("Colors updated successfully.")
