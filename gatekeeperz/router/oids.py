"""SNMP object identifiers read from the router."""

OID_IFNAME = "1.3.6.1.2.1.31.1.1.1.1"
OID_IF_HCIN = "1.3.6.1.2.1.31.1.1.1.6"
OID_IF_HCOUT = "1.3.6.1.2.1.31.1.1.1.10"
OID_IP_IFINDEX = "1.3.6.1.2.1.4.20.1.2"      # ipAdEntIfIndex; the IP address is the OID suffix
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_HR_CPU = "1.3.6.1.2.1.25.3.3.1.2"             # hrProcessorLoad
OID_HR_STORAGE = "1.3.6.1.2.1.25.2.3.1"           # hrStorageEntry (3 descr, 4 units, 5 size, 6 used)
OID_MT_BOARD_TEMP = "1.3.6.1.4.1.14988.1.1.3.10.0"   # mtxrHlTemperature (0.1 C)
OID_MT_CPU_TEMP = "1.3.6.1.4.1.14988.1.1.3.11.0"     # mtxrHlProcessorTemperature (0.1 C)
OID_MT_VERSION = "1.3.6.1.4.1.14988.1.1.4.4.0"        # mtxrLicVersion: the installed RouterOS version
OID_ARP_MAC = "1.3.6.1.2.1.4.22.1.2"             # ipNetToMediaPhysAddress.<ifIndex>.<ip>
OID_IF_TYPE = "1.3.6.1.2.1.2.2.1.3"
OID_IF_ADMIN = "1.3.6.1.2.1.2.2.1.7"
OID_IF_OPER = "1.3.6.1.2.1.2.2.1.8"
OID_IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"
OID_IF_PKTS_IN, OID_IF_PKTS_OUT = "1.3.6.1.2.1.31.1.1.1.7", "1.3.6.1.2.1.31.1.1.1.11"      # ifHCInUcastPkts, ifHCOutUcastPkts
