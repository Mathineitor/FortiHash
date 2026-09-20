"""
Base de datos exhaustiva de puertos conocidos.
Cubre servicios comunes en Windows y Linux.
"""

KNOWN_PORTS = {
    # ========== WEB ==========
    80:    {"proto": "tcp", "cat": "web",   "risk": "safe",    "desc": "HTTP — Servidor web no cifrado",            "os": "both"},
    443:   {"proto": "tcp", "cat": "web",   "risk": "safe",    "desc": "HTTPS — Servidor web seguro (TLS)",          "os": "both"},
    8080:  {"proto": "tcp", "cat": "web",   "risk": "safe",    "desc": "HTTP-Alt — Proxy / Dev web",                "os": "both"},
    8443:  {"proto": "tcp", "cat": "web",   "risk": "safe",    "desc": "HTTPS-Alt — Panel admin web",               "os": "both"},
    8000:  {"proto": "tcp", "cat": "web",   "risk": "safe",    "desc": "Django / Dev web (alternativa 80)",         "os": "both"},
    8008:  {"proto": "tcp", "cat": "web",   "risk": "safe",    "desc": "HTTP-Alt (Google / Dev)",                  "os": "both"},
    8888:  {"proto": "tcp", "cat": "web",   "risk": "safe",    "desc": "Jupyter / Dev web alternativo",             "os": "both"},
    3000:  {"proto": "tcp", "cat": "dev",   "risk": "safe",    "desc": "Node.js / React dev server",                "os": "both"},
    4200:  {"proto": "tcp", "cat": "dev",   "risk": "safe",    "desc": "Angular dev server",                       "os": "both"},
    5000:  {"proto": "tcp", "cat": "dev",   "risk": "safe",    "desc": "Flask / Python dev server",                "os": "both"},
    5173:  {"proto": "tcp", "cat": "dev",   "risk": "safe",    "desc": "Vite dev server",                          "os": "both"},
    9000:  {"proto": "tcp", "cat": "web",   "risk": "safe",    "desc": "PHP-FPM / MinIO / SonarQube",              "os": "both"},

    # ========== BASES DE DATOS ==========
    3306:  {"proto": "tcp", "cat": "database", "risk": "review", "desc": "MySQL / MariaDB",                       "os": "both"},
    5432:  {"proto": "tcp", "cat": "database", "risk": "review", "desc": "PostgreSQL",                            "os": "both"},
    1433:  {"proto": "tcp", "cat": "database", "risk": "review", "desc": "Microsoft SQL Server",                  "os": "windows"},
    1521:  {"proto": "tcp", "cat": "database", "risk": "review", "desc": "Oracle DB",                             "os": "both"},
    27017: {"proto": "tcp", "cat": "database", "risk": "review", "desc": "MongoDB",                               "os": "both"},
    6379:  {"proto": "tcp", "cat": "database", "risk": "review", "desc": "Redis",                                 "os": "both"},
    9200:  {"proto": "tcp", "cat": "database", "risk": "review", "desc": "Elasticsearch",                         "os": "both"},
    5984:  {"proto": "tcp", "cat": "database", "risk": "review", "desc": "CouchDB",                               "os": "both"},
    8529:  {"proto": "tcp", "cat": "database", "risk": "review", "desc": "ArangoDB",                              "os": "both"},
    9042:  {"proto": "tcp", "cat": "database", "risk": "review", "desc": "Cassandra",                             "os": "both"},
    11211: {"proto": "tcp", "cat": "database", "risk": "review", "desc": "Memcached",                             "os": "both"},

    # ========== ACCESO REMOTO / SSH / RDP ==========
    22:    {"proto": "tcp", "cat": "remote",   "risk": "safe",   "desc": "SSH — Acceso remoto seguro Linux",       "os": "linux"},
    23:    {"proto": "tcp", "cat": "remote",   "risk": "danger", "desc": "Telnet — INSEGURO, no debería estar activo", "os": "both"},
    3389:  {"proto": "tcp", "cat": "remote",   "risk": "review", "desc": "RDP — Escritorio remoto Windows",      "os": "windows"},
    5900:  {"proto": "tcp", "cat": "remote",   "risk": "review", "desc": "VNC — Escritorio remoto",              "os": "both"},
    5985:  {"proto": "tcp", "cat": "remote",   "risk": "safe",   "desc": "WinRM HTTP (Admin remoto)",            "os": "windows"},
    5986:  {"proto": "tcp", "cat": "remote",   "risk": "safe",   "desc": "WinRM HTTPS (Admin remoto)",           "os": "windows"},
    2222:  {"proto": "tcp", "cat": "remote",   "risk": "safe",   "desc": "SSH alternativo",                      "os": "both"},

    # ========== DNS / DHCP / NTP ==========
    53:    {"proto": "both", "cat": "system",  "risk": "safe",   "desc": "DNS — Resolución de nombres",          "os": "both"},
    67:    {"proto": "udp", "cat": "system",   "risk": "safe",   "desc": "DHCP Server",                          "os": "both"},
    68:    {"proto": "udp", "cat": "system",   "risk": "safe",   "desc": "DHCP Client",                          "os": "both"},
    123:   {"proto": "udp", "cat": "system",   "risk": "safe",   "desc": "NTP — Sincronización de hora",         "os": "both"},

    # ========== SISTEMA WINDOWS ==========
    135:   {"proto": "tcp", "cat": "system",   "risk": "review", "desc": "RPC — Microsoft RPC",                  "os": "windows"},
    139:   {"proto": "tcp", "cat": "file_share", "risk": "review", "desc": "NetBIOS — Red Windows legacy",     "os": "windows"},
    445:   {"proto": "tcp", "cat": "file_share", "risk": "danger", "desc": "SMB — Compartir archivos (vector de ransomware)", "os": "windows"},
    137:   {"proto": "udp", "cat": "system",   "risk": "review", "desc": "NetBIOS Name Service",                 "os": "windows"},
    138:   {"proto": "udp", "cat": "system",   "risk": "review", "desc": "NetBIOS Datagram",                     "os": "windows"},
    389:   {"proto": "tcp", "cat": "system",   "risk": "review", "desc": "LDAP — Active Directory",              "os": "windows"},
    636:   {"proto": "tcp", "cat": "system",   "risk": "review", "desc": "LDAPS — AD sobre TLS",                 "os": "windows"},
    3268:  {"proto": "tcp", "cat": "system",   "risk": "review", "desc": "Global Catalog (AD)",                  "os": "windows"},
    88:    {"proto": "tcp", "cat": "system",   "risk": "review", "desc": "Kerberos (AD)",                        "os": "windows"},

    # ========== CORREO ==========
    25:    {"proto": "tcp", "cat": "mail",     "risk": "safe",   "desc": "SMTP — Envío de correo",               "os": "both"},
    110:   {"proto": "tcp", "cat": "mail",     "risk": "review", "desc": "POP3 — Recepción correo",              "os": "both"},
    143:   {"proto": "tcp", "cat": "mail",     "risk": "review", "desc": "IMAP — Recepción correo",              "os": "both"},
    465:   {"proto": "tcp", "cat": "mail",     "risk": "safe",   "desc": "SMTPS — SMTP sobre TLS",               "os": "both"},
    587:   {"proto": "tcp", "cat": "mail",     "risk": "safe",   "desc": "SMTP Submission",                      "os": "both"},
    993:   {"proto": "tcp", "cat": "mail",     "risk": "safe",   "desc": "IMAPS — IMAP sobre TLS",               "os": "both"},
    995:   {"proto": "tcp", "cat": "mail",     "risk": "safe",   "desc": "POP3S — POP3 sobre TLS",               "os": "both"},

    # ========== MENSAJERÍA / COLAS ==========
    1883:  {"proto": "tcp", "cat": "messaging", "risk": "safe",   "desc": "MQTT — IoT messaging",                "os": "both"},
    5672:  {"proto": "tcp", "cat": "messaging", "risk": "safe",   "desc": "RabbitMQ AMQP",                       "os": "both"},
    15672: {"proto": "tcp", "cat": "messaging", "risk": "review", "desc": "RabbitMQ Management UI",              "os": "both"},
    9092:  {"proto": "tcp", "cat": "messaging", "risk": "safe",   "desc": "Kafka Broker",                        "os": "both"},
    4222:  {"proto": "tcp", "cat": "messaging", "risk": "safe",   "desc": "NATS messaging",                      "os": "both"},

    # ========== VPN / PROXY ==========
    1080:  {"proto": "tcp", "cat": "vpn",       "risk": "danger", "desc": "SOCKS proxy (común en malware)",       "os": "both"},
    1194:  {"proto": "udp", "cat": "vpn",       "risk": "safe",   "desc": "OpenVPN",                             "os": "both"},
    1723:  {"proto": "tcp", "cat": "vpn",       "risk": "review", "desc": "PPTP VPN (legacy)",                   "os": "both"},
    4500:  {"proto": "udp", "cat": "vpn",       "risk": "safe",   "desc": "IPSec NAT-T",                         "os": "both"},
    51820: {"proto": "udp", "cat": "vpn",       "risk": "safe",   "desc": "WireGuard",                           "os": "both"},
    8123:  {"proto": "tcp", "cat": "vpn",       "risk": "safe",   "desc": "Polipo proxy",                        "os": "both"},

    # ========== VOIP / STREAMING ==========
    5060:  {"proto": "udp", "cat": "voip",      "risk": "safe",   "desc": "SIP (VoIP)",                          "os": "both"},
    5061:  {"proto": "tcp", "cat": "voip",      "risk": "safe",   "desc": "SIP-TLS (VoIP)",                      "os": "both"},
    554:   {"proto": "tcp", "cat": "voip",      "risk": "safe",   "desc": "RTSP (streaming)",                    "os": "both"},
    1935:  {"proto": "tcp", "cat": "voip",      "risk": "safe",   "desc": "RTMP (streaming)",                    "os": "both"},

    # ========== MONITORING / DEV ==========
    9090:  {"proto": "tcp", "cat": "monitoring","risk": "safe",   "desc": "Prometheus / Cockpit Web",             "os": "both"},
    9100:  {"proto": "tcp", "cat": "monitoring","risk": "safe",   "desc": "Node Exporter (Prometheus)",          "os": "both"},
    3001:  {"proto": "tcp", "cat": "dev",       "risk": "safe",   "desc": "Grafana",                             "os": "both"},
    5601:  {"proto": "tcp", "cat": "monitoring","risk": "review", "desc": "Kibana",                              "os": "both"},
    8086:  {"proto": "tcp", "cat": "monitoring","risk": "review", "desc": "InfluxDB",                            "os": "both"},
    5044:  {"proto": "tcp", "cat": "monitoring","risk": "safe",   "desc": "Logstash Beats",                      "os": "both"},

    # ========== SEGURIDAD / ANTIVIRUS ==========
    4433:  {"proto": "tcp", "cat": "security",  "risk": "safe",   "desc": "OpenVAS",                             "os": "linux"},
    8834:  {"proto": "tcp", "cat": "security",  "risk": "safe",   "desc": "Nessus",                              "os": "both"},
    8081:  {"proto": "tcp", "cat": "security",  "risk": "review", "desc": "DefectDojo",                          "os": "both"},

    # ========== CONTAINERS / K8s ==========
    2375:  {"proto": "tcp", "cat": "dev",       "risk": "danger", "desc": "Docker API sin TLS — EXPONERLO ES VULNERABLE", "os": "both"},
    2376:  {"proto": "tcp", "cat": "dev",       "risk": "review", "desc": "Docker API con TLS",                  "os": "both"},
    6443:  {"proto": "tcp", "cat": "dev",       "risk": "review", "desc": "Kubernetes API Server",               "os": "both"},
    10250: {"proto": "tcp", "cat": "dev",       "risk": "review", "desc": "Kubelet API",                         "os": "both"},
    10255: {"proto": "tcp", "cat": "dev",       "risk": "danger", "desc": "Kubelet read-only (info leak)",       "os": "both"},

    # ========== GAMING / STREAM ==========
    25565: {"proto": "tcp", "cat": "gaming",    "risk": "safe",   "desc": "Minecraft Server",                    "os": "both"},
    27015: {"proto": "udp", "cat": "gaming",    "risk": "safe",   "desc": "Source Engine (CS/TF2/etc.)",         "os": "both"},
    3074:  {"proto": "udp", "cat": "gaming",    "risk": "safe",   "desc": "Xbox Live",                           "os": "windows"},
    3478:  {"proto": "udp", "cat": "gaming",    "risk": "safe",   "desc": "PSN / STUN",                          "os": "both"},

    # ========== P2P (sospechosos por defecto) ==========
    6881:  {"proto": "tcp", "cat": "p2p",       "risk": "danger", "desc": "BitTorrent tracker",                  "os": "both"},
    6882:  {"proto": "tcp", "cat": "p2p",       "risk": "danger", "desc": "BitTorrent",                          "os": "both"},
    6889:  {"proto": "tcp", "cat": "p2p",       "risk": "danger", "desc": "BitTorrent",                          "os": "both"},
    51413: {"proto": "tcp", "cat": "p2p",       "risk": "danger", "desc": "BitTorrent",                          "os": "both"},

    # ========== BACKDOORS / MALWARE CONOCIDOS ==========
    4444:  {"proto": "tcp", "cat": "suspicious","risk": "danger", "desc": "Metasploit default / posible backdoor", "os": "both"},
    5555:  {"proto": "tcp", "cat": "suspicious","risk": "danger", "desc": "ADB (Android Debug Bridge) / troyano", "os": "both"},
    6667:  {"proto": "tcp", "cat": "suspicious","risk": "danger", "desc": "IRC (común en botnets)",               "os": "both"},
    6697:  {"proto": "tcp", "cat": "suspicious","risk": "danger", "desc": "IRC TLS (botnets)",                    "os": "both"},
    1337:  {"proto": "tcp", "cat": "suspicious","risk": "danger", "desc": "Asociado a backdoors en CTFs/malware", "os": "both"},
    31337: {"proto": "tcp", "cat": "suspicious","risk": "danger", "desc": "elite / backdoor histórico",           "os": "both"},
    12345: {"proto": "tcp", "cat": "suspicious","risk": "danger", "desc": "NetBus trojan / Malware conocido",     "os": "both"},
    27374: {"proto": "tcp", "cat": "suspicious","risk": "danger", "desc": "SubSeven trojan",                     "os": "both"},
    4950:  {"proto": "tcp", "cat": "suspicious","risk": "danger", "desc": "BackDoor.Lupathy",                    "os": "both"},

    # ========== IMPRESIÓN ==========
    515:   {"proto": "tcp", "cat": "system",     "risk": "safe",   "desc": "LPD print",                            "os": "both"},
    631:   {"proto": "tcp", "cat": "system",     "risk": "safe",   "desc": "IPP (CUPS)",                           "os": "linux"},

    # ========== LDAP / AUTH ==========
    1812:  {"proto": "udp", "cat": "security",   "risk": "safe",   "desc": "RADIUS Auth",                          "os": "both"},
    1813:  {"proto": "udp", "cat": "security",   "risk": "safe",   "desc": "RADIUS Acct",                          "os": "both"},

    # ========== IoT / UPnP ==========
    1900:  {"proto": "udp", "cat": "iot",        "risk": "review", "desc": "UPnP / SSDP (riesgo de exposición)",   "os": "both"},
    5353:  {"proto": "udp", "cat": "iot",        "risk": "review", "desc": "mDNS / Bonjour",                       "os": "both"},
    5683:  {"proto": "udp", "cat": "iot",        "risk": "safe",   "desc": "CoAP (IoT)",                           "os": "both"},

    # ========== DESARROLLO / MICROSERVICIOS ==========
    8500:  {"proto": "tcp", "cat": "dev",        "risk": "safe",   "desc": "Consul UI",                            "os": "both"},
    8600:  {"proto": "tcp", "cat": "dev",        "risk": "safe",   "desc": "Consul DNS",                           "os": "both"},
    4040:  {"proto": "tcp", "cat": "dev",        "risk": "safe",   "desc": "Spark UI",                             "os": "both"},
    8088:  {"proto": "tcp", "cat": "dev",        "risk": "safe",   "desc": "Hadoop NameNode",                      "os": "both"},
    10000: {"proto": "tcp", "cat": "dev",        "risk": "safe",   "desc": "Webmin",                               "os": "linux"},
    50070: {"proto": "tcp", "cat": "dev",        "risk": "safe",   "desc": "Hadoop NameNode Web UI",               "os": "linux"},

    # ========== OTROS COMUNES ==========
    69:    {"proto": "udp", "cat": "system",     "risk": "review", "desc": "TFTP",                                 "os": "both"},
    161:   {"proto": "udp", "cat": "monitoring", "risk": "safe",   "desc": "SNMP",                                 "os": "both"},
    162:   {"proto": "udp", "cat": "monitoring", "risk": "safe",   "desc": "SNMP Trap",                            "os": "both"},
    514:   {"proto": "udp", "cat": "system",     "risk": "safe",   "desc": "Syslog",                               "os": "both"},
    873:   {"proto": "tcp", "cat": "system",     "risk": "review", "desc": "rsync",                                "os": "linux"},
    2049:  {"proto": "tcp", "cat": "file_share", "risk": "review", "desc": "NFS",                                  "os": "linux"},
}

CATEGORY_LABELS = {
    "web":        "🌐 Web",
    "database":   "🗄️ Base de datos",
    "remote":     "🔐 Acceso remoto",
    "mail":       "📧 Correo",
    "system":     "⚙️ Sistema",
    "dev":        "🛠️ Desarrollo",
    "messaging":  "📨 Mensajería",
    "file_share": "📁 Archivos compartidos",
    "voip":       "📞 VoIP/Streaming",
    "vpn":        "🛡️ VPN/Proxy",
    "monitoring": "📊 Monitoring",
    "security":   "🔒 Seguridad",
    "gaming":     "🎮 Gaming",
    "iot":        "📡 IoT",
    "p2p":        "⛔ P2P/Torrent",
    "suspicious": "🚨 Sospechoso / Malware conocido",
    "other":      "❓ Otro",
}

RISK_LABELS = {
    "safe":   ("✅ Seguro",     "emerald"),
    "review": ("⚠️ Revisar",    "amber"),
    "danger": ("🚨 Crítico",    "red"),
}