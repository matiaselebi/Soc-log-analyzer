import re
import sqlite3
import json
import time
from collections import defaultdict

with open("config.json", "r") as f:
    config = json.load(f)

conexion = sqlite3.connect("alertas.db")
cursor = conexion.cursor()
cursor.execute("CREATE TABLE IF NOT EXISTS bloqueos (ip TEXT, intentos INTEGER)")

intentos_por_ip = defaultdict(int)
patron_ip = r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"

def alertar_telegram(ip, fallos):
    print(f"Simulando mensaje a Telegram: La IP {ip} ataco {fallos} veces")

def analizar_linea(linea):
    if "Failed password" in linea:
        ip_encontrada = re.search(patron_ip, linea)
        if ip_encontrada:
            ip = ip_encontrada.group(1)
            intentos_por_ip[ip] += 1
            if intentos_por_ip[ip] == config["limite_fallos"]:
                cursor.execute("INSERT INTO bloqueos (ip, intentos) VALUES (?, ?)", (ip, intentos_por_ip[ip]))
                conexion.commit()
                print(f"Nueva amenaza detectada y guardada: {ip}")
                alertar_telegram(ip, intentos_por_ip[ip])

print("Analizador SOC")
print("1 Escaneo rapido")
print("2 Monitoreo en tiempo real")
opcion = input("Elegi una opcion: ")

with open(config["archivo_log"], "r") as log:
    if opcion == "1":
        print("Iniciando escaneo rapido...")
        for linea in log:
            analizar_linea(linea)
        print("Escaneo rapido finalizado.")
    elif opcion == "2":
        print("Monitoreando en tiempo real. Presiona Ctrl C para salir.")
        while True:
            linea = log.readline()
            if not linea:
                time.sleep(2)
                continue
            analizar_linea(linea)
    else:
        print("Opcion no valida.")