"""
core/enrichment.py
Threat intelligence enrichment: VirusTotal, AbuseIPDB.
All functions return empty dicts gracefully when API keys are missing.
"""
import os
import logging
import asyncio
import httpx

logger = logging.getLogger(__name__)

VT_API_KEY    = os.getenv("VT_API_KEY", "")
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "")


async def vt_hash_lookup(file_hash: str) -> dict:
    if not VT_API_KEY or len(file_hash) < 32:
        return {}
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.get(f"https://www.virustotal.com/api/v3/files/{file_hash}",
                            headers={"x-apikey": VT_API_KEY})
            if r.status_code == 200:
                d = r.json().get("data", {}).get("attributes", {})
                stats = d.get("last_analysis_stats", {})
                return {"source": "virustotal", "malicious": stats.get("malicious", 0),
                        "suspicious": stats.get("suspicious", 0),
                        "name": d.get("meaningful_name", ""), "tags": d.get("tags", [])}
    except Exception as e:
        logger.error(f"VT hash lookup: {e}")
    return {}


async def vt_ip_lookup(ip: str) -> dict:
    if not VT_API_KEY:
        return {}
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                            headers={"x-apikey": VT_API_KEY})
            if r.status_code == 200:
                d = r.json().get("data", {}).get("attributes", {})
                stats = d.get("last_analysis_stats", {})
                return {"source": "virustotal", "malicious": stats.get("malicious", 0),
                        "country": d.get("country", ""), "asn": d.get("asn", ""),
                        "as_owner": d.get("as_owner", ""), "network": d.get("network", "")}
    except Exception as e:
        logger.error(f"VT IP lookup: {e}")
    return {}


async def abuseipdb_lookup(ip: str) -> dict:
    if not ABUSEIPDB_KEY:
        return {}
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.get("https://api.abuseipdb.com/api/v2/check",
                            params={"ipAddress": ip, "maxAgeInDays": 90},
                            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"})
            if r.status_code == 200:
                d = r.json().get("data", {})
                return {"source": "abuseipdb",
                        "abuse_score": d.get("abuseConfidenceScore", 0),
                        "country": d.get("countryCode", ""), "isp": d.get("isp", ""),
                        "domain": d.get("domain", ""),
                        "total_reports": d.get("totalReports", 0),
                        "is_tor": d.get("isTor", False)}
    except Exception as e:
        logger.error(f"AbuseIPDB lookup: {e}")
    return {}


async def geoip_lookup(ip: str) -> dict:
    """Free geo-IP lookup via ipapi.co — no key required."""
    try:
        async with httpx.AsyncClient(timeout=8) as c:
            r = await c.get(f"https://ipapi.co/{ip}/json/")
            if r.status_code == 200:
                d = r.json()
                if "error" not in d:
                    return {"ip": ip, "city": d.get("city", ""), "region": d.get("region", ""),
                            "country": d.get("country_name", ""), "country_code": d.get("country_code", ""),
                            "lat": d.get("latitude"), "lon": d.get("longitude"),
                            "org": d.get("org", ""), "asn": d.get("asn", "")}
    except Exception as e:
        logger.error(f"GeoIP lookup: {e}")
    return {}


async def enrich_ip(ip: str) -> dict:
    vt, abuse, geo = await asyncio.gather(
        vt_ip_lookup(ip), abuseipdb_lookup(ip), geoip_lookup(ip),
        return_exceptions=True)
    result = {"ip": ip, "configured": bool(VT_API_KEY or ABUSEIPDB_KEY)}
    if isinstance(vt, dict) and vt:
        result["virustotal"] = vt
    if isinstance(abuse, dict) and abuse:
        result["abuseipdb"] = abuse
    if isinstance(geo, dict) and geo:
        result["geoip"] = geo
    return result


async def enrich_hash(file_hash: str) -> dict:
    vt = await vt_hash_lookup(file_hash)
    return {"hash": file_hash, "virustotal": vt, "configured": bool(VT_API_KEY)}
