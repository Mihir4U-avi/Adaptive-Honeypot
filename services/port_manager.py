import socket
import threading
import time
import random
from infra.settings import PROFILES, HOST
from infra.logger import log_connection
from infra.rate_limiter import RateLimiter
from ai.ai_detection_logic import AIDetectionEngine
from services.fake_services import DeceptionServiceEngine
from services.fake_ports_open import PortTierManager

_rate_limiter = RateLimiter()

def handle_connection(client_socket, client_address, port, tier, ai_engine: AIDetectionEngine, deception_engine: DeceptionServiceEngine):
    ip = client_address[0]
    
    # Rate limit check for active ports
    if tier in ["HIGH", "MEDIUM"] and not _rate_limiter.allow(ip):
        try: client_socket.close()
        except: pass
        return
        
    # Drop mechanics for LOW tier
    if tier == "LOW" and not PortTierManager.should_respond(tier):
        try: client_socket.close()
        except: pass
        return

    try:
        client_socket.settimeout(1)
        try:
            data = client_socket.recv(1024)
        except:
            data = None
        
        behaviors, threat_level, profile_name = ai_engine.analyze(ip, port, data)
        profile = PROFILES[profile_name]
        
        # Log to background database seamlessly
        log_connection(ip, port, tier, threat_level, profile_name, behaviors)
        
        # Delay with jitter
        delay = random.uniform(profile.delay_min, profile.delay_max) + random.uniform(0, 0.5)
        time.sleep(delay)
        
        response = deception_engine.get_response(port, tier, profile, data)
        
        if response:
            try:
                client_socket.send(response)
            except:
                pass
                
    except Exception as e:
        pass
    finally:
        try:
            client_socket.close()
        except:
            pass

def start_listener(port: int, tier: str, ai_engine: AIDetectionEngine, deception_engine: DeceptionServiceEngine):
    """Start TCP listener for a port dynamically based on tier."""
    try:
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((HOST, port))
        server_socket.listen(10)
        
        while True:
            try:
                client_socket, client_address = server_socket.accept()
                thread = threading.Thread(
                    target=handle_connection,
                    args=(client_socket, client_address, port, tier, ai_engine, deception_engine),
                    daemon=True
                )
                thread.start()
            except:
                pass
    except:
        pass
