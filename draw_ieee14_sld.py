import matplotlib.pyplot as plt
import matplotlib.patches as patches
import os

# Görselin kaydedileceği dizin
output_dir = r"C:\Users\hamza\.gemini\antigravity-ide\brain\e88497f8-5b6f-402a-854e-cc7d3413dce6"
output_path = os.path.join(output_dir, "IEEE14_Fider1_SLD.png")

fig, ax = plt.subplots(figsize=(10, 12))
ax.set_xlim(0, 10)
ax.set_ylim(0, 15)
ax.axis('off')

# Başlık
plt.text(5, 14.5, "IEEE 14-Bus Test Şebekesi Kontrol ve İzleme Diyagramı\n(Fider 1 Özel Çizimi)", 
         fontsize=16, fontfamily='sans-serif', ha='center', va='center')

# SİSTEM DURUMU Kutusu
rect = patches.Rectangle((0, 11), 3.2, 2.5, linewidth=1, edgecolor='#2ecc71', facecolor='#f4fdf8')
ax.add_patch(rect)
plt.text(0.2, 13.1, "SİSTEM DURUMU:", fontsize=10, fontfamily='sans-serif', fontweight='bold', color='#2c3e50')
status_text = (
    "Frekans: 50.00 Hz\n"
    "Bara 2 Gerilimi: 135.0 kV\n"
    "Bara 5 Gerilimi: 135.0 kV\n"
    "Hat 4 (Fider 1) Akımı: 47.0 A\n\n"
    "Yük 1: Devrede"
)
plt.text(0.2, 11.2, status_text, fontsize=10, fontfamily='sans-serif', va='bottom', color='#34495e')

# BARA 2 (Üst Bara)
plt.plot([2, 8], [10, 10], color='#3498db', linewidth=6, solid_capstyle='round')
plt.text(8.3, 10, "BARA 2 (135 kV)", fontsize=11, fontweight='bold', color='#3498db', fontfamily='sans-serif', va='center')

# BARA 2'den aşağı inen hat (Fider 1 başlangıcı)
plt.plot([5, 5], [10, 5], color='#3498db', linewidth=2, zorder=1)

# CB1 (Devre Kesici)
cb1 = patches.Rectangle((4.8, 8.5), 0.4, 0.4, linewidth=1, edgecolor='black', facecolor='black', zorder=3)
ax.add_patch(cb1)
plt.text(5.5, 8.7, "CB1", fontsize=10, fontfamily='sans-serif', va='center')

# CT1 (Akım Trafosu - Kesişen Turuncu Çemberler)
circle1 = patches.Circle((4.85, 7.0), 0.2, linewidth=2, edgecolor='#e67e22', facecolor='white', zorder=4)
circle2 = patches.Circle((5.15, 7.0), 0.2, linewidth=2, edgecolor='#e67e22', facecolor='white', zorder=4)
ax.add_patch(circle1)
ax.add_patch(circle2)
plt.text(5.6, 7.0, "CT1", fontsize=10, color='#e67e22', fontfamily='sans-serif', va='center')

# BARA 5 (Alt Bara)
plt.plot([2, 8], [5, 5], color='#3498db', linewidth=6, solid_capstyle='round')
plt.text(8.3, 5, "BARA 5 (135 kV)", fontsize=11, fontweight='bold', color='#3498db', fontfamily='sans-serif', va='center')

# BARA 5'ten Yüke inen hat
plt.plot([5, 5], [5, 2.5], color='#3498db', linewidth=2, zorder=1)

# LOAD 1 (Yük Oku)
plt.arrow(5, 2.5, 0, -1.0, head_width=0.5, head_length=0.4, fc='#3498db', ec='#3498db', linewidth=2)
plt.text(5, 0.5, "LOAD 1\n(Arıza Noktası)", fontsize=11, fontweight='bold', fontfamily='sans-serif', ha='center')

# Şemayı Kaydet
plt.savefig(output_path, dpi=300, bbox_inches='tight')
print(f"Başarıyla kaydedildi: {output_path}")
