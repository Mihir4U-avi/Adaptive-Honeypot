import socket
from infra.settings import HOST

def handle_udp_dns(port: int):
    """Handle DNS UDP responses"""
    try:
        udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_socket.bind((HOST, port))
        
        while True:
            try:
                data, addr = udp_socket.recvfrom(1024)
                # Minimal DNS response
                response = b'\x00\x00\x84\x00\x00\x00\x00\x00\x00\x00\x00\x00'
                udp_socket.sendto(response, addr)
            except:
                pass
    except:
        pass

def handle_udp_ntp(port: int):
    """Handle NTP UDP responses"""
    try:
        udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_socket.bind((HOST, port))
        
        while True:
            try:
                data, addr = udp_socket.recvfrom(1024)
                # Minimal NTP response (48 bytes)
                response = b'\x24' + b'\x00' * 47
                udp_socket.sendto(response, addr)
            except:
                pass
    except:
        pass

def handle_udp_snmp(port: int):
    """Handle SNMP UDP responses"""
    try:
        udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_socket.bind((HOST, port))
        
        while True:
            try:
                data, addr = udp_socket.recvfrom(1024)
                # Minimal SNMP response
                response = b'\x30\x00'
                udp_socket.sendto(response, addr)
            except:
                pass
    except:
        pass
