# Snort-IDS-Intrusion-Detection-Lab
 Deploy Snort IDS on Kali Linux to detect network intrusions against a simulated Ubuntu victim machine.
**Objective:** Deploy Snort IDS on Kali Linux to detect network intrusions against a simulated Ubuntu victim machine.

**Environment:**
- Kali Linux VM: Snort IDS + attack tools
- Ubuntu Linux VM: Victim services (SSH, FTP, Apache)
- VirtualBox bridged networking

**What I built:**
- Configured Ubuntu victim with SSH, vsftpd, and Apache services
- Deployed Snort in Network IDS mode on Kali Linux
- Wrote and tested custom detection rules for port scans, service probes, and flood attacks
- Analyzed alert logs to identify intrusion patterns

**Sample Snort Rules Written:**

```snort
# Detect ICMP flood
alert icmp any any -> $HOME_NET any (msg:"ICMP Flood Detected"; threshold:type both, track by_src, count 100, seconds 1; sid:1000001;)

# Detect SSH brute force
alert tcp any any -> $HOME_NET 22 (msg:"SSH Brute Force Attempt"; threshold:type both, track by_src, count 5, seconds 60; sid:1000002;)

# Detect FTP login attempts
alert tcp any any -> $HOME_NET 21 (msg:"FTP Login Attempt"; content:"USER"; nocase; sid:1000003;)

# Detect port scan
alert tcp any any -> $HOME_NET any (msg:"Port Scan Detected"; flags:S; threshold:type both, track by_src, count 20, seconds 3; sid:1000004;)
```

**Snort modes used:**
- Sniffer mode → Packet capture and display
- Packet logger mode → Log to disk for analysis
- NIDS mode → Rule-based alerting

**Tools:** Snort, Kali Linux, Ubuntu, VirtualBox
