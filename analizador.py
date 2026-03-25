import re
import sqlite3
import json
import time
import requests
from collections import defaultdict

with open("config.json", "r") as f:
    config = json.load(f)

conexion = sqlite3.connect("alertas.db")
cursor = conexion.cursor()
cursor.execute("CREATE TABLE IF NOT EXISTS bloqueos (ip TEXT, intentos INTEGER, score_abuso INTEGER)")

intentos_por_ip = defaultdict(int)
patron_ip = r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"

def consultar_abuso(ip):
    url = "https://api.abuseipdb.com/api/v2/check"
    querystring = {"ipAddress": ip, "maxAgeInDays": "90"}
    headers = {"Accept": "application/json", "Key": config["api_key_abuse"]}
    try:
        response = requests.get(url, headers=headers, params=querystring)
        if response.status_code == 200:
            return response.json()["data"]["abuseConfidenceScore"]
    except:
        return 0
    return 0

def alertar_telegram(ip, fallos, score):
    print(f"Simulando mensaje a Telegram: IP {ip} ataco {fallos} veces. Peligrosidad: {score}%")

def analizar_linea(linea):
    if "Failed password" in linea:
        ip_encontrada = re.search(patron_ip, linea)
        if ip_encontrada:
            ip = ip_encontrada.group(1)
            intentos_por_ip[ip] += 1
            if intentos_por_ip[ip] == config["limite_fallos"]:
                score = consultar_abuso(ip)
                cursor.execute("INSERT INTO bloqueos (ip, intentos, score_abuso) VALUES (?, ?, ?)", (ip, intentos_por_ip[ip], score))
                conexion.commit()
                
                print(f"Nueva amenaza detectada: {ip} (Score: {score}%)")
                print(f"Comando sugerido: netsh advfirewall firewall add rule name='Bloqueo_{ip}' dir=in action=block remoteip={ip}")
                alertar_telegram(ip, intentos_por_ip[ip], score)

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
        log.seek(0, 2) 
        while True:
            linea = log.readline()
            if not linea:
                time.sleep(2)
                continue
            analizar_linea(linea)
    else:
        print("Opcion no valida.")