"""Believable answers of the well-known services malware asks before doing its job.

Without them many samples stop early: a stealer that gets "NetLens" from ip-api.com instead of "false" (not a
datacenter) or no "ok" from the Telegram API never reaches the part that sends the stolen data. The answers
describe an ordinary home connection; nothing here reaches the real services.
"""
from __future__ import annotations

import json
import urllib.parse

PUBLIC_IP = "93.45.120.17"
GEO = {"country": "Italy", "countryCode": "IT", "region": "25", "regionName": "Lombardy", "city": "Milan",
       "zip": "20121", "lat": 45.4642, "lon": 9.19, "timezone": "Europe/Rome", "isp": "Telecom Italia",
       "org": "Telecom Italia S.p.A.", "as": "AS3269 Telecom Italia S.p.A.", "asname": "ASN-IBSNAZ",
       "continent": "Europe", "continentCode": "EU", "currency": "EUR", "query": PUBLIC_IP, "status": "success",
       "mobile": False, "proxy": False, "hosting": False, "reverse": "", "district": "", "offset": 3600}

J = "application/json; charset=utf-8"
T = "text/plain; charset=utf-8"


def answer(host: str, method: str, path: str, body: bytes = b"", dns=None) -> tuple[int, str, bytes] | None:
    """(status, content type, body) for a known service, or None."""
    host = (host or "").split(":")[0].lower()
    u = urllib.parse.urlsplit(path)
    p, q = u.path.lower(), urllib.parse.parse_qs(u.query)

    def j(obj, status=200):
        return status, J, json.dumps(obj).encode()

    # DNS over HTTPS (any server): answered by the fake DNS, so the name still gets a fake address
    if dns is not None and (p.endswith("/dns-query") or p.endswith("/resolve")):
        import base64
        wire = body if method == "POST" and body else b""
        if not wire and "dns" in q:
            v = q["dns"][0]
            wire = base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))
        if wire:
            ans = dns.answer(wire)
            if ans:
                return 200, "application/dns-message", ans
        name = (q.get("name") or [""])[0]
        if name:
            qtype = (q.get("type") or ["A"])[0].upper()
            answers = [{"name": name, "type": 1, "TTL": 60, "data": dns.ip_for(name)}] if qtype in ("A", "1") else []
            return 200, "application/dns-json", json.dumps(
                {"Status": 0, "TC": False, "RD": True, "RA": True, "AD": False, "CD": False,
                 "Question": [{"name": name, "type": 1}], "Answer": answers}).encode()

    if host.endswith("ip-api.com"):
        fields = (q.get("fields", [""])[0] or "").split(",")
        fields = [f for f in fields if f] or ["status", "country", "countryCode", "region", "regionName", "city",
                                             "zip", "lat", "lon", "timezone", "isp", "org", "as", "query"]
        if p.startswith("/line"):
            vals = []
            for f in fields:
                v = GEO.get(f, "")
                vals.append(("true" if v else "false") if isinstance(v, bool) else str(v))
            return 200, T, ("\n".join(vals) + "\n").encode()
        if p.startswith("/xml"):
            body = "".join(f"<{f}>{GEO.get(f, '')}</{f}>" for f in fields)
            return 200, "application/xml", f'<?xml version="1.0" encoding="UTF-8"?><query>{body}</query>'.encode()
        return j({f: GEO.get(f, "") for f in fields})
    if host in ("api.ipify.org", "api64.ipify.org", "api4.ipify.org"):
        return j({"ip": PUBLIC_IP}) if "json" in u.query else (200, T, PUBLIC_IP.encode())
    if host in ("icanhazip.com", "ipv4.icanhazip.com", "ifconfig.me", "ifconfig.co", "ipecho.net", "ident.me",
                "v4.ident.me", "checkip.amazonaws.com", "myexternalip.com", "wtfismyip.com", "ip.sb", "api.ip.sb",
                "ipinfo.io" if p in ("/ip", "/ip/") else "-", "ipapi.co" if p in ("/ip", "/ip/") else "-"):
        if host == "wtfismyip.com" and "json" in p:
            return j({"YourFuckingIPAddress": PUBLIC_IP, "YourFuckingCountryCode": "IT"})
        return 200, T, (PUBLIC_IP + "\n").encode()
    if host.startswith("checkip.dyndns."):
        return 200, "text/html", (f"<html><head><title>Current IP Check</title></head><body>Current IP Address: "
                                  f"{PUBLIC_IP}</body></html>\r\n").encode()
    if host.endswith("reallyfreegeoip.org") or host.endswith("freegeoip.app") or host.endswith("freegeoip.live"):
        if "/xml" in p:
            return 200, "application/xml", (
                f"<Response><IP>{PUBLIC_IP}</IP><CountryCode>IT</CountryCode><CountryName>Italy</CountryName>"
                f"<RegionCode>25</RegionCode><RegionName>Lombardy</RegionName><City>Milan</City>"
                f"<ZipCode>20121</ZipCode><TimeZone>Europe/Rome</TimeZone><Latitude>45.4642</Latitude>"
                f"<Longitude>9.19</Longitude><MetroCode>0</MetroCode></Response>").encode()
        return j({"ip": PUBLIC_IP, "country_code": "IT", "country_name": "Italy", "region_name": "Lombardy",
                  "city": "Milan", "zip_code": "20121", "time_zone": "Europe/Rome", "latitude": 45.4642,
                  "longitude": 9.19})
    if host.endswith("ipinfo.io"):
        if p.rstrip("/") == "/country":
            return 200, T, b"IT\n"
        return j({"ip": PUBLIC_IP, "city": "Milan", "region": "Lombardy", "country": "IT", "loc": "45.4642,9.1900",
                  "org": GEO["as"], "postal": "20121", "timezone": "Europe/Rome"})
    if host.endswith("ipwho.is") or host.endswith("ipwhois.app"):
        return j({"ip": PUBLIC_IP, "success": True, "type": "IPv4", "country": "Italy", "country_code": "IT",
                  "region": "Lombardy", "city": "Milan", "timezone": {"id": "Europe/Rome"},
                  "connection": {"asn": 3269, "org": GEO["org"], "isp": GEO["isp"]}})
    if host.endswith("ipapi.co"):
        if "/country" in p:
            return 200, T, b"IT"
        return j({"ip": PUBLIC_IP, "city": "Milan", "region": "Lombardy", "country": "IT", "country_name": "Italy",
                  "country_code": "IT", "timezone": "Europe/Rome", "org": GEO["org"], "asn": "AS3269"})
    if host.endswith("geoplugin.net"):
        return j({"geoplugin_request": PUBLIC_IP, "geoplugin_status": 200, "geoplugin_city": "Milan",
                  "geoplugin_region": "Lombardy", "geoplugin_countryCode": "IT", "geoplugin_countryName": "Italy",
                  "geoplugin_timezone": "Europe/Rome", "geoplugin_currencyCode": "EUR"})
    if host == "api.myip.com":
        return j({"ip": PUBLIC_IP, "country": "Italy", "cc": "IT"})
    if host.endswith("ip-info.ff.avast.com"):
        return j({"ip": PUBLIC_IP, "country": "Italy", "countryCode": "IT", "city": "Milan"})
    # check-ins of common families that stop at the first unexpected answer
    if method == "POST" and body[:8] == b"act=life":
        return 200, "text/html; charset=UTF-8", b"ok"            # Lumma: then it asks for its configuration
    if method == "POST" and body[:16] in (b"act=recive_messa", b"act=receive_mess"):
        # Lumma's configuration is encrypted with the build key: a fake one makes it crash, and an HTTP error
        # makes it quit. The connection is dropped instead, as by a dead server: it goes on to the next C2
        # (each one showing its build ID) and then to its dead drops.
        return 0, "", b""    # exfiltration / C2 through well-known APIs: say "done" so the sample goes on
    if host == "api.telegram.org":
        return j({"ok": True, "result": {"message_id": 1, "date": 0, "chat": {"id": 1, "type": "private"},
                                         "id": 1, "is_bot": True, "first_name": "bot", "username": "bot"}})
    if host in ("discord.com", "discordapp.com", "canary.discord.com", "ptb.discord.com") and "/webhooks/" in p:
        return 204, T, b""
    if host == "hooks.slack.com":
        return 200, T, b"ok"
    return None
