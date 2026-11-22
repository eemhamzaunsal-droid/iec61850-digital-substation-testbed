import pandapower.networks as pn
import pandapower as pp
import pandas as pd

# Pandas'ın tabloyu tam olarak ekrana basması için ayarlar
pd.set_option('display.max_rows', None)
pd.set_option('display.max_columns', None)
pd.set_option('display.width', 1000)

print("=== IEEE 14-BUS GUC AKISI (POWER FLOW) HESAPLANIYOR ===")
net = pn.case14()
pp.runpp(net) # Newton-Raphson ile güç akışı denklemleri çözülür

print("\n" + "="*60)
print(" 1. BARA SONUÇLARI [net.res_bus]")
print(" (vm_pu: Voltaj, va_degree: Açı, p_mw: Güç, q_mvar: Reaktif)")
print("="*60)
print(net.res_bus[['vm_pu', 'va_degree', 'p_mw', 'q_mvar']].round(3))

print("\n" + "="*60)
print(" 2. HAT SONUÇLARI [net.res_line]")
print(" (i_ka: Akım, loading_percent: Yüklenme(%), pl_mw: Kayıp)")
print("="*60)
print(net.res_line[['i_ka', 'loading_percent', 'pl_mw', 'ql_mvar']].round(3))
