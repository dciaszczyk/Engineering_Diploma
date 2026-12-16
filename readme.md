stawianie hotspot:
'''
sudo nmcli dev disconnect wlo1 2>/dev/null || true
sudo ip link set wlo1 down
sudo ./lnxrouter --ap wlo1 MojaSiec -p MojeHaslo123 -6 --p6 2001:fd8:0:6::
'''
wymaga lnxrouter: 
'''
wget https://raw.githubusercontent.com/garywill/linux-router/master/lnxrouter
chmod +x lnxrouter
'''

monitorowanie sieci:

'''
sudo wireshark
'''

i ogladanie 