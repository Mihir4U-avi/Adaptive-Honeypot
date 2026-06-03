import random
from typing import Optional, List
from infra.settings import DeceptionProfile
from services.fake_ports_open import TemplateEngine
from services.honeytokens import HoneytokenManager


class VulnerabilityDB:
    """Extended vulnerability database for services"""
    VULNS = {
        21: ["CVE-2015-3306", "ProFTPD 1.3.5 backdoor", "CVE-2019-12815"],
        22: ["CVE-2023-38408", "CVE-2021-28041", "CVE-2020-15778"],
        23: ["CVE-2005-2930", "CVE-2001-0554"],
        25: ["CVE-2021-39921", "CVE-2020-8794"],
        53: ["CVE-2022-3602", "CVE-2021-24119"],
        80: ["CVE-2021-41773", "CVE-2021-42013", "Apache 2.4.49 Path Traversal"],
        110: ["CVE-2005-2930", "CVE-2004-1305"],
        443: ["CVE-2014-0160 (Heartbleed)", "CVE-2014-3566 (POODLE)"],
        445: ["CVE-2017-0143 (EternalBlue)", "CVE-2017-0144"],
        1433: ["CVE-2020-0618", "CVE-2019-0604", "MS SQL Server RCE"],
        3306: ["CVE-2023-21980", "CVE-2022-21245", "MySQL UDF Exploit"],
        3389: ["CVE-2019-0708 (BlueKeep)", "CVE-2020-0609"],
        5432: ["CVE-2021-32027", "CVE-2020-25694", "PostgreSQL SQL Injection"],
        6379: ["CVE-2022-0543", "Redis RCE", "CVE-2021-32786"],
        27017: ["CVE-2021-20329", "MongoDB NoSQL Injection", "CVE-2020-13944"],
        9200: ["CVE-2021-22911", "Elasticsearch RCE", "CVE-2020-7014"],
        5900: ["CVE-2019-8287", "VNC Buffer Overflow", "CVE-2018-20020"],
        8080: ["CVE-2021-41773", "Tomcat Path Traversal"],
        8443: ["CVE-2021-21985", "vCenter RCE"],
    }
    
    @classmethod
    def get_vulnerabilities(cls, port: int, profile: str) -> List[str]:
        vulns = cls.VULNS.get(port, [])
        if profile == 'LOW': return []
        elif profile == 'MEDIUM': return vulns[:1] if vulns else []
        else: return vulns

class BannerLibrary:
    """Comprehensive banner variants for 20+ services."""
    SSH_BANNERS = {
        'modern': ["SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"],
        'outdated': ["SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7\r\n"],
        'deprecated': ["SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2\r\n"]
    }
    HTTP_BANNERS = {
        'modern': ["HTTP/1.1 200 OK\r\nServer: nginx/1.22.1\r\nContent-Type: text/html\r\nContent-Length: 612\r\nConnection: keep-alive\r\n\r\n"],
        'outdated': ["HTTP/1.1 200 OK\r\nServer: Apache/2.4.29 (Ubuntu)\r\nX-Powered-By: PHP/7.2.24\r\nContent-Length: 452\r\n\r\n"],
        'deprecated': ["HTTP/1.0 200 OK\r\nServer: Apache/2.2.22 (Ubuntu)\r\nX-Powered-By: PHP/5.3.10-1\r\n\r\n"]
    }
    FTP_BANNERS = {
        'modern': ["220 ProFTPD 1.3.7a Server ready\r\n"],
        'outdated': ["220 ProFTPD 1.3.5 Server (Debian)\r\n"],
        'deprecated': ["220 vsFTPd 2.3.4 (Backdoor version)\r\n"]
    }
    TELNET_BANNERS = {
        'modern': ["Trying 127.0.0.1...\r\nConnected.\r\nEscape character is '^]'.\r\nUbuntu 22.04 LTS\r\nlogin: "],
        'outdated': ["Ubuntu 18.04.6 LTS\r\nlogin: "],
        'deprecated': ["Ubuntu 14.04.6 LTS\r\nlogin: "]
    }
    MYSQL_BANNERS = {
        'modern': [b"\x4a\x00\x00\x00\x0a8.0.31\x00"],
        'outdated': [b"\x4a\x00\x00\x00\x0a5.7.33-0ubuntu0.16.04.1\x00"],
        'deprecated': [b"\x4a\x00\x00\x00\x0a5.5.62-0ubuntu0.14.04.1\x00"]
    }
    
    SILENT_RESPONSES = {
        'echo': b"", 'discard': b"", 'http-proxy': b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n", 'closed': b""
    }
    
    @classmethod
    def get_banner(cls, service: str, profile: str) -> str:
        banner_map = {
            'ssh': cls.SSH_BANNERS, 'http': cls.HTTP_BANNERS, 'ftp': cls.FTP_BANNERS, 'telnet': cls.TELNET_BANNERS, 'mysql': cls.MYSQL_BANNERS
        }
        if service in banner_map:
            variants = banner_map[service].get(profile, banner_map[service]['modern'])
            return random.choice(variants)
        if service in cls.SILENT_RESPONSES:
            return cls.SILENT_RESPONSES[service]
        return b""
    
    @classmethod
    def get_silent_response(cls, service: str) -> bytes:
        if service in cls.SILENT_RESPONSES:
            resp = cls.SILENT_RESPONSES[service]
            return resp if isinstance(resp, bytes) else resp.encode()
        return b""

class DeceptionServiceEngine:
    """Core deception engine, combines components together for realistic emulation."""
    
    def __init__(self):
        self.banner_lib = BannerLibrary()
        self.template_engine = TemplateEngine()
        self.honeytoken_mgr = HoneytokenManager()
        self.vuln_db = VulnerabilityDB()
    
    def get_response(self, port: int, tier: str, profile: DeceptionProfile, data_received: Optional[bytes] = None) -> Optional[bytes]:
        if tier == "HIGH":
            return self._get_high_tier_response(port, profile, data_received)
        elif tier == "MEDIUM":
            return self._get_medium_tier_response(port, profile, data_received)
        else:
            return self._get_low_tier_response(port, data_received)
    
    def _get_high_tier_response(self, port: int, profile: DeceptionProfile, data_received: Optional[bytes]) -> bytes:
                
        service = self._identify_service(port)
        banner = self.banner_lib.get_banner(service, profile.banner_type)
        response = banner
        
        if profile.show_vulnerability:
            vulns = self.vuln_db.get_vulnerabilities(port, profile.name)
            if vulns:
                if profile.name == 'HIGH':
                    response += f"\n[SYSTEM] Known vulnerabilities: {', '.join(vulns[:2])}\n"
                else:
                    response += f"\n[INFO] Security notice available\n"
        
        if profile.show_honeytoken and random.random() < profile.honeytoken_probability:
            response += self._get_honeytoken(port)
        
        return response.encode() if isinstance(response, str) else response
    
    def _get_medium_tier_response(self, port: int, profile: DeceptionProfile, data_received: Optional[bytes]) -> bytes:
        template = self.template_engine.get_template(port)
        return template.encode()
    
    def _get_low_tier_response(self, port: int, data_received: Optional[bytes]) -> Optional[bytes]:
        service = self._identify_service(port)
        return self.banner_lib.get_silent_response(service)
    
    def _identify_service(self, port: int) -> str:
        EXACT_MAP = {
            22: 'ssh', 2222: 'ssh', 21: 'ftp', 23: 'telnet', 80: 'http', 443: 'https', 8080: 'http', 3306: 'mysql'
        }
        if port in EXACT_MAP:
            return EXACT_MAP[port]
        if 8000 <= port <= 8099: return 'http'
        return 'closed'
    
    def _get_honeytoken(self, port: int) -> str:
        if port in [22, 23, 2222]:
            user, pwd = self.honeytoken_mgr.get_credential_pair()
            return f"\n[HINT] Try: {user}:{pwd}\n"
        elif port in [3306, 5432, 27017]:
            db = self.honeytoken_mgr.get_database_name()
            return f"\n[INFO] Database: {db}\n"
        elif port in [80, 443, 8080]:
            api_key = self.honeytoken_mgr.get_api_key()
            return f"\n<!-- API-Key: {api_key} -->\n"
        return ""
