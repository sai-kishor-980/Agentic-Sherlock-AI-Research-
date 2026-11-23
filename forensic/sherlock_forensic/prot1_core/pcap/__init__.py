import logging

# Suppress harmless Scapy offline Windows warning regarding live-capture libpcap provider
logging.getLogger("scapy.loading").setLevel(logging.ERROR)
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
