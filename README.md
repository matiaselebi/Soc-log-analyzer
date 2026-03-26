SOC LOG ANALYZER

Herramienta en Python para analistas SOC que detecta ataques de fuerza bruta en logs de servidores, consulta la reputacion de IPs y genera alertas automaticas.

FUNCIONALIDADES
Deteccion automatica de fallos de inicio de sesion por IP.
Consulta a la API de AbuseIPDB para obtener nivel de amenaza y pais de origen.
Alertas en tiempo real integradas con Telegram.
Registro de incidentes con fecha y hora en base de datos local SQLite.
Generacion automatica de comandos para bloqueo en Firewall de Windows.

REQUISITOS
Instalar la libreria externa con: pip install requests
Crear un archivo config.json basandose en config_ejemplo.json con las credenciales de las APIs.

USO
Ejecutar el programa con: python analizador.py
Seleccionar el modo de escaneo rapico o monitoreo en tiempo real.