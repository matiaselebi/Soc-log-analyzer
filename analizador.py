import re
import sqlite3
import json
from collections import defaultdict

with open("config.json", "r") as f:
    config = json.load(f)

conexion = sqlite3.connect("alertas.db")
cursor = conexion.cursor()
cursor.execute("CREATE TABLE IF NOT EXISTS bloqueos (ip TEXT, intentos INTEGER)")

intentos_por_ip = defaultdict(int)
patron_ip = r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"

with open(config["archivo_log"], "r") as log:
    for linea in log:
        if "Failed password" in linea:
            ip_encontrada = re.search(patron_ip, linea)
            if ip_encontrada:
                ip = ip_encontrada.group(1)
                intentos_por_ip[ip] += 1

for ip, cantidad in intentos_por_ip.items():
    if cantidad >= config["limite_fallos"]:
        cursor.execute("INSERT INTO bloqueos (ip, intentos) VALUES (?, ?)", (ip, cantidad))
        print(f"Alerta: IP maliciosa {ip} bloqueada por {cantidad} fallos.")

conexion.commit()
conexion.close()
print("Analisis terminado correctamente.")