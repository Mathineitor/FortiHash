"""
Test standalone del analizador.
Ejecuta: sudo python -m port_analyzer.test_analyzer
o:      cd port_analyzer && sudo python test_analyzer.py
"""

from port_analyzer import scan_listening_ports, detect_unused_files
from port_analyzer.heuristics import evaluate_port
from port_analyzer.known_ports import KNOWN_PORTS

print("=" * 70)
print("  FORTIHASH PORT ANALYZER")
print("=" * 70)

print(f"\n📚 Base de datos: {len(KNOWN_PORTS)} puertos catalogados")

# Test heurística
print("\n🧪 Test heurística (casos simulados):")
tests = [
    (4444, KNOWN_PORTS[4444], "unknown.exe", "C:/Users/Downloads/random.exe"),
    (3389, KNOWN_PORTS[3389], "svchost.exe", "C:/Windows/System32/svchost.exe"),
    (99999, {}, "python.exe", "/tmp/server.py"),  # nosec B108
    (4444, KNOWN_PORTS[4444], "lsass.exe", "C:/Users/Public/lsass.exe"),
    (80, KNOWN_PORTS[80], "nginx", "/usr/sbin/nginx"),
]
for port, info, proc, path in tests:
    r = evaluate_port(port, info, proc, path)
    print(f"   Puerto {port:>5} | {proc:<15} | verdict={r['verdict']:<10} | score={r['score']:>3}")

# Escaneo real
print("\n🔍 Escaneando servidores reales en tu sistema...")
result = scan_listening_ports()

if result["status"] == "error":
    print(f"❌ {result['detail']}")
    print("   Ejecuta con sudo (Linux) o como Administrador (Windows).")
else:
    dbg = result.get("debug", {})
    print(f"   SO detectado: {result['os']}")
    print(f"   Conexiones totales del sistema: {dbg.get('total_connections', '?')}")
    print(f"   Filtradas (clientes/efímeras):  {dbg.get('filtered_out', '?')}")
    print(f"   → Servidores reales:             {dbg.get('real_servers', result['total_listening'])}")
    print()
    print(f"   ✅ Legítimos: {result['stats']['legit']}")
    print(f"   ⚠️ Sospechosos: {result['stats']['suspicious']}")
    print(f"   🚨 Criticos: {result['stats']['critical']}")

    if result["alerts"]:
        print(f"\n🚨 {len(result['alerts'])} ALERTAS:")
        for a in result["alerts"][:10]:
            print(f"   [{a['level'].upper():>8}] {a['summary'][:120]}")

    print(f"\n📋 Puertos detectados:")
    for p in result["ports"]:
        flag = {"legit": "✅", "suspicious": "⚠️ ", "critical": "🚨"}[p["verdict"]]
        proc = (p['process'] or 'N/A')[:25]
        print(f"   {flag} {p['port']:>5} | {p['protocol']:<3} | {proc:<25} | {p['description'][:40]}")

# Archivos sospechosos
print("\n📁 Archivos en zonas temporales:")
files = detect_unused_files()
if files:
    for f in files[:5]:
        print(f"   ⚠️ {f['name']} — {f['reasons'][0]}")
else:
    print("   ✅ Nada raro.")