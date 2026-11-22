import pandapower.plotting as plot
import matplotlib.pyplot as plt
from digital_substation import create_digital_substation_net

# Sistemi oluştur
net = create_digital_substation_net()

# Basit pandapower çizimini oluştur
# draw_custom_diagram yerine matplotlib ile kaydedilebilir bir çizim yapalım
fig, ax = plt.subplots(figsize=(10, 8))
plot.simple_plot(net, ax=ax, show_plot=False)
plt.title("IEEE 14-Bus Test System (with Fider 1 modifications)")

# Resmi kaydet
plt.savefig("ieee14_topology.png", dpi=300, bbox_inches='tight')
print("Görsel başarıyla ieee14_topology.png olarak kaydedildi!")
