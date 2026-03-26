import re
import sqlite3
import json
import time
import requests
from collections import defaultdict
from datetime import datetime

with open("config.json", "r") as f:
    config = json.load(f)

conexion = sqlite3.connect("alertas.db")
cursor = conexion.cursor()
cursor.execute("CREATE TABLE IF NOT EXISTS bloqueos (fecha TEXT, ip TEXT, intentos INTEGER, score_abuso INTEGER, pais TEXT)")

intentos_por_ip = defaultdict(int)
patron_ip = r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"

def consultar_abuso(ip):
    url = "https://api.abuseipdb.com/api/v2/check"
    querystring = {"ipAddress": ip, "maxAgeInDays": "90"}
    headers = {"Accept": "application/json", "Key": config["api_key_abuse"]}
    try:
        response = requests.get(url, headers=headers, params=querystring)
        if response.status_code == 200:
            datos = response.json()["data"]
            return datos["abuseConfidenceScore"], datos.get("countryCode", "Desconocido")
    except:
        return 0, "Error"
    return 0, "Desconocido"

def alertar_telegram(ip, fallos, score, pais):
    token = config.get("telegram_token")
    chat_id = config.get("telegram_chat_id")
    
    if not token or not chat_id:
        print("Aviso: Faltan datos de Telegram en el config.json. No se envio la alerta.")
        return
        
    mensaje = f"Alerta SOC: La IP {ip} ({pais}) fallo {fallos} veces. Score de abuso: {score}%"
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = {"chat_id": chat_id, "text": mensaje}
    
    try:
        requests.post(url, json=payload)
        print("Alerta enviada a Telegram con exito.")
    except:
        print("Error al enviar el mensaje de Telegram.")

def analizar_linea(linea):
    if "Failed password" in linea:
        ip_encontrada = re.search(patron_ip, linea)
        if ip_encontrada:
            ip = ip_encontrada.group(1)
            intentos_por_ip[ip] += 1
            if intentos_por_ip[ip] == config["limite_fallos"]:
                score, pais = consultar_abuso(ip)
                fecha_actual = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                
                cursor.execute("INSERT INTO bloqueos (fecha, ip, intentos, score_abuso, pais) VALUES (?, ?, ?, ?, ?)", (fecha_actual, ip, intentos_por_ip[ip], score, pais))
                conexion.commit()
                
                print(f"\n[{fecha_actual}] Nueva amenaza detectada: {ip} de {pais} (Score: {score}%)")
                print(f"Comando sugerido: netsh advfirewall firewall add rule name='Bloqueo_{ip}' dir=in action=block remoteip={ip}")
                alertar_telegram(ip, intentos_por_ip[ip], score, pais)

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