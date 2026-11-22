import matplotlib.pyplot as plt
import matplotlib.patches as patches
import os

output_path = r"C:\Users\hamza\.gemini\antigravity-ide\brain\e88497f8-5b6f-402a-854e-cc7d3413dce6\IEEE14_Full_System_Plot.png"

fig, ax = plt.subplots(figsize=(10, 14))
ax.set_xlim(0, 10)
ax.set_ylim(0, 16)
ax.axis('off')

# Başlık
plt.text(5, 15.5, "Dijital Trafo Merkezi Kontrol ve İzleme Diyagramı\n(IEEE 14-Bus Sistemine Uyarlanmış)", 
         fontsize=16, fontfamily='sans-serif', ha='center', va='center', fontweight='bold')

# EXT GRID (Bara 1 - Slack) - Kırmızı Kutu
rect_ext = patches.Rectangle((4.5, 13.5), 1, 0.5, linewidth=1, edgecolor='#e74c3c', facecolor='#e74c3c')
ax.add_patch(rect_ext)
plt.text(5, 14.3, "BARA 1 (SLACK)\nEXT GRID", fontsize=11, color='#e74c3c', ha='center', fontweight='bold')

# Bara 1'den Ana Baraya inen hat
plt.plot([5, 5], [13.5, 10], color='#3498db', linewidth=2)

# ANA BARA (Bara 2) - Kalın Mavi Çizgi
plt.plot([1.5, 8.5], [10, 10], color='#3498db', linewidth=6)
plt.text(5, 10.3, "MAIN BUSBAR (BARA 2) - 135 kV", fontsize=12, fontweight='bold', color='#2980b9', ha='center')

# Ana Baradan Fider 1'e inen hat
plt.plot([5, 5], [10, 4], color='#3498db', linewidth=2)

# CB1 Kesici - Siyah Kare
cb1 = patches.Rectangle((4.75, 8.5), 0.5, 0.5, linewidth=1, edgecolor='black', facecolor='black')
ax.add_patch(cb1)
plt.text(5.5, 8.75, "CB1", fontsize=12, fontweight='bold', va='center')

# CT1 Akım Trafosu - Kesişen Turuncu Halkalar
circle1 = patches.Circle((5, 7.2), 0.25, linewidth=2, edgecolor='#e67e22', facecolor='white', zorder=4)
circle2 = patches.Circle((5, 6.8), 0.25, linewidth=2, edgecolor='#e67e22', facecolor='white', zorder=4)
ax.add_patch(circle1)
ax.add_patch(circle2)
plt.text(5.5, 7, "CT1", fontsize=12, color='#d35400', fontweight='bold', va='center')

# Alt Bara (Bara 5)
plt.plot([4, 6], [4, 4], color='#3498db', linewidth=6)
plt.text(5, 4.3, "BARA 5", fontsize=12, fontweight='bold', color='#2980b9', ha='center')

# Yük Oku
plt.arrow(5, 4, 0, -2, head_width=0.4, head_length=0.4, fc='#3498db', ec='#3498db', linewidth=3)
plt.text(5, 1.2, "LOAD 1", fontsize=12, fontweight='bold', ha='center')

# Sistem Durumu Kutusu (Sol Üst)
box = patches.Rectangle((0, 12), 3.5, 3, linewidth=1, edgecolor='#2ecc71', facecolor='#f9fcf8')
ax.add_patch(box)
plt.text(0.2, 14.5, "SİSTEM DURUMU:", fontsize=11, fontweight='bold', color='#27ae60')
status_text = (
    "Frekans: 50.00 Hz\n"
    "Gerilim (Bara 1): 135.0 kV\n"
    "Gerilim (Bara 2): 135.0 kV\n\n"
    "Fider 1 (CT1): 47.0 A\n"
    "Fider 1 (CB1): KAPALI\n"
    "Yük 1: Devrede"
)
plt.text(0.2, 12.3, status_text, fontsize=11, va='bottom', color='#2c3e50')

plt.savefig(output_path, dpi=300, bbox_inches='tight')
print("Sadelestirilmis temiz SLD cizildi.")
