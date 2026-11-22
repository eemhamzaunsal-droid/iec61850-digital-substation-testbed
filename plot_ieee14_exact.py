import pandapower as pp
import pandapower.networks as pn
import pandapower.plotting as plot
import matplotlib.pyplot as plt
import pandas as pd
import os

output_path = r"C:\Users\hamza\.gemini\antigravity-ide\brain\e88497f8-5b6f-402a-854e-cc7d3413dce6\IEEE14_Full_System_Plot.png"

net = pn.case14()
target_line_idx = 4
source_bus = net.line.at[target_line_idx, 'from_bus']
target_bus = net.line.at[target_line_idx, 'to_bus']

# CB1 Kesicisini Ekle
pp.create_switch(net, bus=source_bus, element=target_line_idx, et="l", closed=True, type="CB", name="CB1")

# Orijinal resme (IEEE 14 standart SLD) uygun Manuel Koordinatlar
# Baralar 0-indexed oldugu icin 0'dan 13'e kadar
coordinates = {
    0: (0, 5),     # Bus 1
    1: (2, 1),     # Bus 2
    2: (8, 1),     # Bus 3
    3: (7, 5),     # Bus 4
    4: (3, 4),     # Bus 5
    5: (3, 6),     # Bus 6
    6: (7, 6),     # Bus 7
    7: (8.5, 7),   # Bus 8
    8: (7, 7),     # Bus 9
    9: (6, 7),     # Bus 10
    10: (5, 7.5),  # Bus 11
    11: (1.5, 8.5),# Bus 12
    12: (3, 9.5),  # Bus 13
    13: (5, 8.5)   # Bus 14
}

# Geodata'yı net'e yükle
geo_df = pd.DataFrame.from_dict(coordinates, orient='index', columns=['x', 'y'])
net.bus_geodata = geo_df

fig, ax = plt.subplots(figsize=(14, 10))

# Koleksiyonlari Olustur (Resimdeki stile tam uygun)
bus_col = plot.create_bus_collection(net, buses=net.bus.index, color="black", size=0.1, zorder=10)
line_col = plot.create_line_collection(net, lines=net.line.index, color="blue", linewidths=2, use_bus_geodata=True)
trafo_col = plot.create_trafo_collection(net, color="blue", linewidths=2)
gen_col = plot.create_gen_collection(net, size=0.3)
load_col = plot.create_load_collection(net, size=0.3)
ext_grid_col = plot.create_ext_grid_collection(net, size=0.4)

# Cizdir
plot.draw_collections([bus_col, line_col, trafo_col, gen_col, load_col, ext_grid_col], ax=ax)

# Bara Isimlerini Ekle
for b in net.bus.index:
    x, y = coordinates[b]
    ax.text(x - 0.2, y + 0.2, f"Bus {b+1}", fontsize=11, fontweight='bold', fontfamily='sans-serif')

# Fider 1'i ve CT1/CB1'i Vurgula
x1, y1 = coordinates[source_bus]
x2, y2 = coordinates[target_bus]
# Kirmizi kalin cizgi
ax.plot([x1, x2], [y1, y2], color='red', linewidth=4, zorder=5)

# CT1 isareti (turuncu)
mid_x, mid_y = (x1 + x2) / 2, (y1 + y2) / 2
circle = plt.Circle((mid_x, mid_y), 0.15, color='#e67e22', fill=False, linewidth=2, zorder=6)
ax.add_patch(circle)
ax.text(mid_x + 0.2, mid_y, "CT1", color='#d35400', fontweight='bold', fontsize=12)

# CB1 isareti (siyah kare kirmizi hat ustunde)
cb_rect = plt.Rectangle((x1 + (x2-x1)*0.2 - 0.1, y1 + (y2-y1)*0.2 - 0.1), 0.2, 0.2, color='black', zorder=6)
ax.add_patch(cb_rect)
ax.text(x1 + (x2-x1)*0.2 + 0.15, y1 + (y2-y1)*0.2, "CB1", color='black', fontweight='bold', fontsize=12)

plt.title("IEEE 14-Bus System: Dijital Trafo Merkezi Entegrasyonu (Fider 1)", fontsize=16, fontweight='bold', pad=20)
plt.axis('off')

plt.savefig(output_path, dpi=300, bbox_inches='tight')
print("Tam istenilen stilde gorsel olusturuldu.")
