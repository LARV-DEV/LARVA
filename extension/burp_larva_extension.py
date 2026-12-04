# -*- coding: utf-8 -*-
"""
LARVA - Burp Suite Extension
============================
Burp Suite Jython Extension to send selected HTTP traffic directly into LARVA.

Installation in Burp Suite:
  1. Open Burp Suite -> Extensions -> Options (or Extensions Settings).
  2. Set the Python Environment (Jython Standalone JAR path).
  3. Go to Extensions -> Installed -> Add:
     - Extension Type: Python
     - Extension file: Select this burp_larva_extension.py
  4. Right click any request in Proxy / Target / Repeater:
     - Click "Send to LARVA (AI Analyzer)"
"""

from burp import IBurpExtender, IContextMenuFactory
from javax.swing import JMenuItem, JOptionPane
import json
import urllib2

LARVA_DEFAULT_URL = "http://127.0.0.1:8787"
LARVA_DEFAULT_USER = "LARVA"

class BurpExtender(IBurpExtender, IContextMenuFactory):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("LARVA AI Bridge")
        callbacks.registerContextMenuFactory(self)
        
        self.larva_url = LARVA_DEFAULT_URL
        self.username = LARVA_DEFAULT_USER
        self.token = ""
        
        print("[+] LARVA AI Bridge extension loaded successfully.")
        print("[+] Right-click on any HTTP message to send it to LARVA.")

    def createMenuItems(self, invocation):
        self._context = invocation
        menu = []
        menu.append(JMenuItem("Send to LARVA (AI Analyzer)", actionPerformed=self.sendToLarva))
        menu.append(JMenuItem("Configure LARVA Bridge (URL / User / Token)", actionPerformed=self.configureSettings))
        return menu

    def configureSettings(self, event):
        new_url = JOptionPane.showInputDialog(None, "LARVA Backend URL:", self.larva_url)
        if new_url and new_url.strip():
            self.larva_url = new_url.strip().rstrip("/")
            self.token = ""
        new_user = JOptionPane.showInputDialog(None, "LARVA Username:", self.username)
        if new_user and new_user.strip():
            self.username = new_user.strip()
            self.token = ""
        new_tok = JOptionPane.showInputDialog(None, "Optional JWT Token (leave blank to prompt for password):", self.token)
        if new_tok is not None and new_tok.strip():
            self.token = new_tok.strip()
        JOptionPane.showMessageDialog(
            None,
            "LARVA Bridge updated:\nURL: " + self.larva_url + "\nUser: " + self.username,
            "LARVA Bridge",
            JOptionPane.INFORMATION_MESSAGE,
        )

    def promptCredentials(self):
        pwd = JOptionPane.showInputDialog(None, "Enter LARVA password for user '" + self.username + "':", "LARVA Login", JOptionPane.QUESTION_MESSAGE)
        if not pwd:
            return False
            
        try:
            req = urllib2.Request(
                self.larva_url.rstrip("/") + "/api/auth/login",
                data=json.dumps({"username": self.username, "password": pwd}),
                headers={"Content-Type": "application/json"}
            )
            resp = urllib2.urlopen(req)
            data = json.loads(resp.read())
            self.token = data.get("token", "")
            return bool(self.token)
        except Exception as e:
            JOptionPane.showMessageDialog(None, "Error logging in to LARVA: " + str(e), "LARVA Error", JOptionPane.ERROR_MESSAGE)
            return False

    def sendToLarva(self, event):
        if not self.token:
            if not self.promptCredentials():
                return
                
        messages = self._context.getSelectedMessages()
        if not messages:
            return
            
        exchanges = []
        for msg in messages:
            try:
                # Request
                req_bytes = msg.getRequest()
                req_info = self._helpers.analyzeRequest(msg)
                url = str(req_info.getUrl())
                method = req_info.getMethod()
                
                req_headers = {}
                for h in req_info.getHeaders()[1:]:
                    if ":" in h:
                        k, v = h.split(":", 1)
                        req_headers[k.strip().lower()] = v.strip()
                
                req_body_offset = req_info.getBodyOffset()
                req_body = self._helpers.bytesToString(req_bytes[req_body_offset:]) if req_bytes else ""

                # Response
                resp_bytes = msg.getResponse()
                status = 200
                resp_headers = {}
                resp_body = ""
                
                if resp_bytes:
                    resp_info = self._helpers.analyzeResponse(resp_bytes)
                    status = resp_info.getStatusCode()
                    for h in resp_info.getHeaders()[1:]:
                        if ":" in h:
                            k, v = h.split(":", 1)
                            resp_headers[k.strip().lower()] = v.strip()
                    resp_body_offset = resp_info.getBodyOffset()
                    resp_body = self._helpers.bytesToString(resp_bytes[resp_body_offset:])

                exchanges.append({
                    "method": method,
                    "url": url,
                    "status": status,
                    "requestHeaders": req_headers,
                    "requestBody": req_body[:256 * 1024],
                    "responseHeaders": resp_headers,
                    "responseBody": resp_body[:256 * 1024]
                })
            except Exception as e:
                print("[-] Error parsing message: " + str(e))

        if not exchanges:
            return

        # Send to LARVA in batches of 50
        ingest_url = self.larva_url.rstrip("/") + "/api/traffic/ingest"
        ingested = 0
        try:
            for i in range(0, len(exchanges), 50):
                batch = exchanges[i : i + 50]
                req = urllib2.Request(
                    ingest_url,
                    data=json.dumps({"exchanges": batch}),
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": "Bearer " + self.token
                    }
                )
                resp = urllib2.urlopen(req)
                res = json.loads(resp.read())
                ingested += res.get("ingested", 0)

            JOptionPane.showMessageDialog(None, "Successfully sent " + str(ingested) + " HTTP exchange(s) to LARVA!", "LARVA Bridge", JOptionPane.INFORMATION_MESSAGE)
        except Exception as e:
            # Token might be expired
            self.token = ""
            JOptionPane.showMessageDialog(None, "Failed to send traffic to LARVA: " + str(e), "LARVA Error", JOptionPane.ERROR_MESSAGE)
