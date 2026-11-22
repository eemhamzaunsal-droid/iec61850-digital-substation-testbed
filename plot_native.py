import pandapower as pp
import pandapower.networks as pn
import pandapower.plotting as plot
import matplotlib.pyplot as plt
import pandas as pd
import os

output_path = r"C:\Users\hamza\.gemini\antigravity-ide\brain\e88497f8-5b6f-402a-854e-cc7d3413dce6\Pandapower_Native_Plot.png"

# Sistemi Yükle
net = pn.case14()

# IEEE 14 Klasik Düğüm Koordinatları (Pandapower simple_plot'un düzgün çizebilmesi için)
coordinates = {
    0: (0, 5),     
    1: (2, 1),     
    2: (8, 1),     
    3: (7, 5),     
    4: (3, 4),     
    5: (3, 6),     
    6: (7, 6),     
    7: (8.5, 7),   
    8: (7, 7),     
    9: (6, 7),     
    10: (5, 7.5),  
    11: (1.5, 8.5),
    12: (3, 9.5),  
    13: (5, 8.5)   
}

# Koordinatları Geodata olarak Pandapower'a tanıtıyoruz
geo_df = pd.DataFrame.from_dict(coordinates, orient='index', columns=['x', 'y'])
net.bus_geodata = geo_df

fig, ax = plt.subplots(figsize=(12, 10))

# Doğrudan Pandapower'ın Kendi Fonksiyonunu Kullanıyoruz
plot.simple_plot(net, ax=ax, show_plot=False, plot_loads=True, plot_gens=True, plot_sgens=True, bus_size=0.1, line_width=2.0)

# SADE ETİKETLEME (Sadece Metin, Kutusuz)
# Baraların Numaraları
for b in net.bus.index:
    x, y = coordinates[b]
    ax.text(x + 0.15, y + 0.15, f"Bara {b+1}", fontsize=10, color='black', fontweight='bold')

# Yük Numaraları
for i, load in net.load.iterrows():
    b = load.bus
    x, y = coordinates[b]
    ax.text(x - 0.3, y - 0.5, f"Yük {i+1}", fontsize=10, color='darkgreen', fontweight='bold')

plt.title("Pandapower Orijinal simple_plot(): IEEE 14-Bus (Sade Etiketli)", fontsize=16)
plt.savefig(output_path, dpi=300, bbox_inches='tight')
print("Pandapower simple_plot sade etiketlerle calistirildi.")
