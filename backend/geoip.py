"""
GeoIP & Cloud Provider Region Resolver.
Maps source IPs to geographic coordinates, cloud providers (Azure/AWS/GCP),
and datacenter regions for 3D globe visualization.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Optional
import httpx


@dataclass
class GeoLocation:
    ip: str
    lat: float
    lon: float
    city: str
    country: str
    country_code: str
    provider: str
    region_label: str
    asn: str


# Known Azure / Cloud demo & exhibition region catalog
AZURE_REGIONS: dict[str, dict] = {
    "eastus": {
        "lat": 37.3719,
        "lon": -79.8164,
        "city": "Virginia",
        "country": "United States",
        "country_code": "US",
        "provider": "Microsoft Azure",
        "region_label": "Azure East US",
        "asn": "AS8075 Microsoft Corporation",
    },
    "westeurope": {
        "lat": 52.3676,
        "lon": 4.9041,
        "city": "Amsterdam",
        "country": "Netherlands",
        "country_code": "NL",
        "provider": "Microsoft Azure",
        "region_label": "Azure West Europe",
        "asn": "AS8075 Microsoft Corporation",
    },
    "centralindia": {
        "lat": 18.5204,
        "lon": 73.8567,
        "city": "Pune",
        "country": "India",
        "country_code": "IN",
        "provider": "Microsoft Azure",
        "region_label": "Azure Central India",
        "asn": "AS8075 Microsoft Corporation",
    },
    "japaneast": {
        "lat": 35.6762,
        "lon": 139.6503,
        "city": "Tokyo",
        "country": "Japan",
        "country_code": "JP",
        "provider": "Microsoft Azure",
        "region_label": "Azure Japan East",
        "asn": "AS8075 Microsoft Corporation",
    },
    "brazilsouth": {
        "lat": -23.5505,
        "lon": -46.6333,
        "city": "Sao Paulo",
        "country": "Brazil",
        "country_code": "BR",
        "provider": "Microsoft Azure",
        "region_label": "Azure Brazil South",
        "asn": "AS8075 Microsoft Corporation",
    },
    "uksouth": {
        "lat": 51.5074,
        "lon": -0.1278,
        "city": "London",
        "country": "United Kingdom",
        "country_code": "GB",
        "provider": "Microsoft Azure",
        "region_label": "Azure UK South",
        "asn": "AS8075 Microsoft Corporation",
    },
    "australiaeast": {
        "lat": -33.8688,
        "lon": 151.2093,
        "city": "Sydney",
        "country": "Australia",
        "country_code": "AU",
        "provider": "Microsoft Azure",
        "region_label": "Azure Australia East",
        "asn": "AS8075 Microsoft Corporation",
    },
    "southeastasia": {
        "lat": 1.3521,
        "lon": 103.8198,
        "city": "Singapore",
        "country": "Singapore",
        "country_code": "SG",
        "provider": "Microsoft Azure",
        "region_label": "Azure Southeast Asia",
        "asn": "AS8075 Microsoft Corporation",
    },
}

# Default honeypot sensor target location (can be configured via env/API)
DEFAULT_HONEYPOT_LOCATION = {
    "name": "Sentinel Honeypot (T-Pot / Cowrie / CandyJar)",
    "city": "New Delhi",
    "country": "India",
    "lat": 28.6139,
    "lon": 77.2090,
    "ip": "10.0.0.10",
}


class GeoIPResolver:
    def __init__(self) -> None:
        self._cache: dict[str, GeoLocation] = {}

    def resolve_from_region(self, ip: str, region_key: str) -> GeoLocation:
        info = AZURE_REGIONS.get(region_key.lower(), AZURE_REGIONS["eastus"])
        return GeoLocation(
            ip=ip,
            lat=info["lat"],
            lon=info["lon"],
            city=info["city"],
            country=info["country"],
            country_code=info["country_code"],
            provider=info["provider"],
            region_label=info["region_label"],
            asn=info["asn"],
        )

    async def resolve(
        self,
        ip: str,
        azure_region: Optional[str] = None,
    ) -> GeoLocation:
        if azure_region and azure_region.lower() in AZURE_REGIONS:
            return self.resolve_from_region(ip, azure_region)

        if ip in self._cache:
            return self._cache[ip]

        # Private / loopback IPs map to a local lab sensor label
        try:
            ip_obj = ipaddress.ip_address(ip)
            if ip_obj.is_private or ip_obj.is_loopback:
                loc = GeoLocation(
                    ip=ip,
                    lat=18.5204,
                    lon=73.8567,
                    city="Local Lab Network",
                    country="Internal",
                    country_code="IN",
                    provider="Local Terraform / Docker",
                    region_label="Local Lab Runner",
                    asn="AS64512 Private Lab",
                )
                self._cache[ip] = loc
                return loc
        except ValueError:
            pass

        # Live lookup via ip-api.com (no API key required, free tier)
        try:
            async with httpx.AsyncClient(timeout=2.5) as client:
                resp = await client.get(
                    f"http://ip-api.com/json/{ip}",
                    params={"fields": "status,country,countryCode,city,lat,lon,isp,org,as"},
                )
                data = resp.json()
                if data.get("status") == "success":
                    isp = data.get("isp") or data.get("org") or "Unknown ISP"
                    org = data.get("org") or isp
                    is_azure = "microsoft" in isp.lower() or "azure" in org.lower()
                    provider = "Microsoft Azure" if is_azure else isp
                    region_label = (
                        f"Azure ({data.get('city', 'Cloud')})"
                        if is_azure
                        else f"{data.get('city', 'Unknown')}, {data.get('countryCode', 'XX')}"
                    )
                    loc = GeoLocation(
                        ip=ip,
                        lat=float(data.get("lat", 0.0)),
                        lon=float(data.get("lon", 0.0)),
                        city=data.get("city", "Unknown"),
                        country=data.get("country", "Unknown"),
                        country_code=data.get("countryCode", "XX"),
                        provider=provider,
                        region_label=region_label,
                        asn=data.get("as", "Unknown ASN"),
                    )
                    self._cache[ip] = loc
                    return loc
        except Exception:
            pass

        # Fallback if offline
        return self.resolve_from_region(ip, "eastus")
