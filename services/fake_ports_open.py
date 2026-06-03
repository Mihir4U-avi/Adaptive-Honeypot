import random
from infra.settings import HIGH_TIER_PORTS, MEDIUM_TIER_PORTS

class PortTierManager:
    """Manages port tiering and determines behavior per port based on priority levels."""
    
    @staticmethod
    def get_tier(port: int) -> str:
        if port in HIGH_TIER_PORTS:
            return "HIGH"
        elif port in MEDIUM_TIER_PORTS:
            return "MEDIUM"
        else:
            return "LOW"
    
    @staticmethod
    def should_respond(tier: str) -> bool:
        """30% no-response for LOW tier (Remaining ports)"""
        if tier == "LOW":
            return random.random() > 0.3  # 70% respond, 30% drop
        return True

class TemplateEngine:
    """
    Template-based responses for medium/remaining tier ports.
    
    FIXED: Previously used `port % 10` which randomly assigned protocols
    to ports with no relation to reality. Now uses explicit port-range 
    mapping to return protocol-appropriate templates.
    """
    
    TEMPLATES = {
        'web': [
            "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nContent-Type: text/html\r\n\r\n",
            "HTTP/1.1 403 Forbidden\r\nServer: Apache/2.4.54\r\n\r\nForbidden",
            "HTTP/1.1 404 Not Found\r\nServer: nginx\r\n\r\nNot Found",
        ],
        'database': [
            "Authentication required\r\n",
            "Access denied\r\n",
            "Protocol mismatch\r\n",
        ],
        'auth': [
            "Login: ",
            "Username: ",
            "Password: ",
        ],
        'silent': [
            "",   # Empty response — most realistic for unknown ports
        ]
    }
    
    # Port ranges commonly associated with specific service categories
    WEB_PORTS = set(range(8000, 8100)) | set(range(9000, 9100)) | set(range(80, 90))
    DB_PORTS = {1433, 1434, 3306, 3307, 5432, 6379, 9200, 9300, 27017, 28017, 11211}
    AUTH_PORTS = {22, 23, 513, 514, 2222, 3389, 5900, 5901}
    
    @classmethod
    def get_template(cls, port: int) -> str:
        """
        Returns a protocol-appropriate template based on the actual port number,
        not random modulo math. Unknown ports get a silent response.
        """
        if port in cls.WEB_PORTS:
            return random.choice(cls.TEMPLATES['web'])
        elif port in cls.DB_PORTS:
            return random.choice(cls.TEMPLATES['database'])
        elif port in cls.AUTH_PORTS:
            return random.choice(cls.TEMPLATES['auth'])
        
        # For all other ports: stay SILENT instead of sending identifiable banners
        # This prevents Nmap from mis-fingerprinting unknown services as AChat
        return ""
