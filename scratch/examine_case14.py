import pandapower.networks as pn
import pandapower as pp

net = pn.case14()
print("--- BUSES ---")
print(net.bus[['name', 'vn_kv']].head(5))

print("\n--- LINES ---")
print(net.line[['name', 'from_bus', 'to_bus', 'length_km']].head(5))

print("\n--- LOADS ---")
print(net.load[['name', 'bus', 'p_mw', 'q_mvar']].head(5))

# Test adding a switch to line 0
pp.create_switch(net, bus=net.line.at[0, 'from_bus'], element=0, et='l', closed=True, type='CB', name='CB1')
print("\n--- SWITCHES ---")
print(net.switch)

pp.runpp(net)
print("\n--- LINE 0 RESULTS ---")
print("Current (kA):", net.res_line.i_ka.at[0])
print("Loading (%):", net.res_line.loading_percent.at[0])
