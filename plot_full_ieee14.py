import pandapower.networks as pn
import networkx as nx
import matplotlib.pyplot as plt
import os

output_path = r"C:\Users\hamza\.gemini\antigravity-ide\brain\e88497f8-5b6f-402a-854e-cc7d3413dce6\IEEE14_Full_System_Plot.png"

net = pn.case14()
target_line_idx = 4
source_bus = net.line.at[target_line_idx, 'from_bus']
target_bus = net.line.at[target_line_idx, 'to_bus']

# NetworkX grafigini olustur
G = nx.Graph()
for idx, bus in net.bus.iterrows():
    G.add_node(idx, label=f"Bara {idx+1}")

for idx, line in net.line.iterrows():
    G.add_edge(line.from_bus, line.to_bus, weight=1, line_idx=idx)

for idx, trafo in net.trafo.iterrows():
    G.add_edge(trafo.hv_bus, trafo.lv_bus, weight=1, type="trafo")

# Algoritmik Yerlesim (Kamada-Kawai)
pos = nx.kamada_kawai_layout(G)

fig, ax = plt.subplots(figsize=(16, 12))

# Tum sistemi gri olarak ciz
nx.draw_networkx_nodes(G, pos, node_color='#bdc3c7', node_size=600, ax=ax)
nx.draw_networkx_edges(G, pos, ax=ax, edge_color='#95a5a6', width=2)
nx.draw_networkx_labels(G, pos, labels={n: G.nodes[n]['label'] for n in G.nodes}, ax=ax, font_size=10, font_weight='bold')

# Fider 1'i (Proje alanını) Kırmızı vurgula
nx.draw_networkx_edges(G, pos, edgelist=[(source_bus, target_bus)], edge_color='#e74c3c', width=5, ax=ax)
nx.draw_networkx_nodes(G, pos, nodelist=[source_bus, target_bus], node_color='#e74c3c', node_size=1000, ax=ax)

# Etiket Ekle
mid_x = (pos[source_bus][0] + pos[target_bus][0]) / 2
mid_y = (pos[source_bus][1] + pos[target_bus][1]) / 2
ax.text(mid_x, mid_y + 0.1, "PROJE ALANI\n(Fider 1: CT1 & CB1)", color='#c0392b', fontsize=12, fontweight='bold',
        ha="center", va="center", bbox=dict(boxstyle="round,pad=0.3", fc="#fdf2e9", ec="#e67e22", lw=2))

plt.title("IEEE 14-Bus Test Şebekesi Tam Topolojisi\n(Düğüm/Bağlantı Haritası)", fontsize=18, pad=20, fontweight='bold')
plt.axis('off')

plt.savefig(output_path, dpi=300, bbox_inches='tight')
print("Gorsel olusturuldu.")
