import time
import random
from collections import defaultdict
from typing import Tuple

class HoneytokenManager:
    """Track and manage honeytokens for all services"""
    
    def __init__(self):
        self.tokens = {
            'usernames': ['admin', 'root', 'administrator', 'dbadmin', 'webadmin',
                         'test', 'guest', 'operator', 'user', 'support'],
            'passwords': ['password123', 'admin123', 'root', 'P@ssw0rd', '12345',
                         'qwerty', 'letmein', 'welcome', 'admin', 'password'],
            'databases': ['users_db', 'production', 'customer_data', 'financial_records',
                         'admin_db', 'main_db', 'backup_db', 'test_db'],
            'api_keys': self._generate_api_keys(),
        }
        self.usage_log = defaultdict(list)
    
    @staticmethod
    def _generate_api_keys():
        keys = []
        for _ in range(5):
            key = 'sk_live_' + ''.join(random.choices('0123456789abcdef', k=32))
            keys.append(key)
        return keys
    
    def get_credential_pair(self) -> Tuple[str, str]:
        user = random.choice(self.tokens['usernames'])
        pwd = random.choice(self.tokens['passwords'])
        token_id = f"{user}:{pwd}"
        self.usage_log[token_id].append(time.time())
        return user, pwd
    
    def get_database_name(self) -> str:
        db = random.choice(self.tokens['databases'])
        self.usage_log[f"db:{db}"].append(time.time())
        return db
    
    def get_api_key(self) -> str:
        key = random.choice(self.tokens['api_keys'])
        self.usage_log[f"api:{key}"].append(time.time())
        return key
