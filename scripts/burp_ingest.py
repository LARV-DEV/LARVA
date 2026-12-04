#!/usr/bin/env python3
"""
LARVA - Burp Suite Traffic Ingestion Script
===========================================
Imports HTTP requests and responses from Burp Suite into LARVA.

Usage:
  1. Export traffic from Burp Suite:
     - Select requests in Burp (Proxy -> HTTP history / Target)
     - Right click -> Save items -> save as burp_export.xml (keep Base64 encoding checked)
  
  2. Run this script:
     python3 burp_ingest.py burp_export.xml --password "tu_contraseña"
     
Options:
  --url       LARVA backend URL (default: http://127.0.0.1:8787)
  --user      Username (default: LARVA)
  --password  Password for LARVA account
  --token     Direct JWT token (optional, bypasses login)
"""

import argparse
import base64
import json
import os
import sys
import xml.etree.ElementTree as ET
import urllib.request
import urllib.error

BATCH_SIZE = 50

def login(base_url, username, password):
    login_url = f"{base_url.rstrip('/')}/api/auth/login"
    payload = json.dumps({"username": username, "password": password}).encode("utf-8")
    req = urllib.request.Request(login_url, data=payload, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("token")
    except urllib.error.HTTPError as e:
        print(f"[-] Error al autenticar en LARVA ({e.code}): {e.read().decode('utf-8')}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"[-] Error conectando a {login_url}: {e}", file=sys.stderr)
        sys.exit(1)

def parse_headers_and_body(raw_bytes):
    # Splits HTTP raw message into headers dict and body string
    if not raw_bytes:
        return {}, ""
    try:
        raw_text = raw_bytes.decode("utf-8", errors="replace")
    except Exception:
        raw_text = str(raw_bytes)
    
    parts = raw_text.split("\r\n\r\n", 1)
    if len(parts) == 1:
        parts = raw_text.split("\n\n", 1)
    
    header_section = parts[0]
    body = parts[1] if len(parts) > 1 else ""
    
    headers = {}
    lines = header_section.splitlines()
    for line in lines[1:]: # Skip request line (e.g. GET / HTTP/1.1 or HTTP/1.1 200 OK)
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
            
    return headers, body

def parse_burp_xml(xml_file):
    print(f"[*] Parseando archivo XML de Burp Suite: {xml_file}")
    tree = ET.parse(xml_file)
    root = tree.getroot()
    
    exchanges = []
    items = root.findall(".//item")
    print(f"[*] Encontrados {len(items)} registros de tráfico.")
    
    for item in items:
        url = item.findtext("url", "").strip()
        method = item.findtext("method", "GET").strip()
        status_text = item.findtext("status", "200").strip()
        try:
            status = int(status_text)
        except ValueError:
            status = 200
            
        req_elem = item.find("request")
        resp_elem = item.find("response")
        
        req_bytes = b""
        if req_elem is not None and req_elem.text:
            is_b64 = req_elem.attrib.get("base64") == "true"
            req_bytes = base64.b64decode(req_elem.text) if is_b64 else req_elem.text.encode("utf-8")
            
        resp_bytes = b""
        if resp_elem is not None and resp_elem.text:
            is_b64 = resp_elem.attrib.get("base64") == "true"
            resp_bytes = base64.b64decode(resp_elem.text) if is_b64 else resp_elem.text.encode("utf-8")
            
        req_headers, req_body = parse_headers_and_body(req_bytes)
        resp_headers, resp_body = parse_headers_and_body(resp_bytes)
        
        exchanges.append({
            "method": method,
            "url": url,
            "status": status,
            "requestHeaders": req_headers,
            "requestBody": req_body[:256 * 1024], # 256KB cap
            "responseHeaders": resp_headers,
            "responseBody": resp_body[:256 * 1024]
        })
        
    return exchanges

def send_batches(base_url, token, exchanges):
    ingest_url = f"{base_url.rstrip('/')}/api/traffic/ingest"
    total = len(exchanges)
    total_ingested = 0
    total_failed = 0
    
    for i in range(0, total, BATCH_SIZE):
        batch = exchanges[i : i + BATCH_SIZE]
        payload = json.dumps({"exchanges": batch}).encode("utf-8")
        req = urllib.request.Request(
            ingest_url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}"
            }
        )
        try:
            with urllib.request.urlopen(req) as resp:
                res = json.loads(resp.read().decode("utf-8"))
                total_ingested += res.get("ingested", 0)
                total_failed += res.get("failed", 0)
                print(f"[+] Enviado lote {i//BATCH_SIZE + 1}/{(total + BATCH_SIZE - 1)//BATCH_SIZE}: {res.get('ingested', 0)} ingestados, {res.get('failed', 0)} fallidos.")
        except urllib.error.HTTPError as e:
            print(f"[-] Error enviando lote {i//BATCH_SIZE + 1} ({e.code}): {e.read().decode('utf-8')}", file=sys.stderr)
        except Exception as e:
            print(f"[-] Error de conexión: {e}", file=sys.stderr)
            
    print(f"\n[✓] Ingesta completada: {total_ingested} paquetes guardados en LARVA (Fallidos: {total_failed}).")

def main():
    parser = argparse.ArgumentParser(description="Importar tráfico de Burp Suite a LARVA")
    parser.add_argument("xml_file", help="Ruta al archivo XML exportado desde Burp Suite")
    parser.add_argument("--url", default="http://127.0.0.1:8787", help="URL de LARVA (default: http://127.0.0.1:8787)")
    parser.add_argument("--user", default="LARVA", help="Usuario de LARVA (default: LARVA)")
    parser.add_argument("--password", help="Contraseña de LARVA (o variable de entorno LARVA_PASSWORD)")
    parser.add_argument("--token", help="Token JWT directo de LARVA (opcional)")
    
    args = parser.parse_args()
    
    if not os.path.isfile(args.xml_file):
        print(f"[-] Archivo no encontrado: {args.xml_file}", file=sys.stderr)
        sys.exit(1)
        
    token = args.token
    if not token:
        pwd = args.password or os.getenv("LARVA_PASSWORD")
        if not pwd:
            print("[-] Debe proporcionar --password o --token para autenticarse en LARVA.", file=sys.stderr)
            sys.exit(1)
        print(f"[*] Autenticando usuario '{args.user}' en {args.url}...")
        token = login(args.url, args.user, pwd)
        print("[+] Autenticación exitosa.")
        
    exchanges = parse_burp_xml(args.xml_file)
    if not exchanges:
        print("[!] No se encontraron peticiones válidas para importar.")
        return
        
    send_batches(args.url, token, exchanges)

if __name__ == "__main__":
    main()
