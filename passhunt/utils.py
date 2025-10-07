#!/usr/bin/env python3
"""
Enhanced utility functions for PassHunt
"""

import socket
import subprocess
import os
import ipaddress
from typing import List, Dict, Any
import json
import re
import platform

def get_local_network_advanced() -> str:
    """Get local network range with mobile data support"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        ip_parts = local_ip.split('.')
        return f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
    except:
        return "192.168.1.0/24"

def ping_host_advanced(ip: str) -> bool:
    """Advanced host reachability check"""
    try:
        if platform.system().lower() == "windows":
            cmd = f"ping -n 1 -w 2000 {ip}"
        else:
            cmd = f"ping -c 1 -W 2 {ip}"
        
        result = subprocess.run(cmd, shell=True, capture_output=True, timeout=3)
        return result.returncode == 0
    except:
        return False

def check_port_advanced(ip: str, port: int, timeout: int = 3) -> bool:
    """Enhanced port checking"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            return result == 0
    except:
        return False

def load_enhanced_config() -> Dict[str, Any]:
    """Load enhanced configuration with French and English passwords"""
    enhanced_config = {
        "scan_options": {
            "max_threads": 25,
            "timeout": 5,
            "delay": 0.1,
            "mobile_data_scan": True
        },
        "password_database": {
            "routers": [
                {"user": "admin", "pass": "admin"},
                {"user": "admin", "pass": "password"},
                {"user": "admin", "pass": "1234"},
                {"user": "admin", "pass": ""},
                {"user": "root", "pass": "admin"},
                {"user": "admin", "pass": "default"},
                {"user": "admin", "pass": "123456"},
                {"user": "admin", "pass": "admin123"},
            ],
            
            "cameras": [
                {"user": "admin", "pass": "admin"},
                {"user": "admin", "pass": "12345"},
                {"user": "admin", "pass": "111111"},
                {"user": "admin", "pass": "123456"},
                {"user": "admin", "pass": "888888"},
            ],
            
            "databases": [
                {"user": "root", "pass": ""},
                {"user": "root", "pass": "root"},
                {"user": "admin", "pass": "admin"},
                {"user": "sa", "pass": ""},
                {"user": "postgres", "pass": "postgres"},
            ],
            
            "french_common": [
                {"user": "admin", "pass": "motdepasse"},
                {"user": "admin", "pass": "bonjour"},
                {"user": "admin", "pass": "soleil"},
                {"user": "admin", "pass": "chocolat"},
                {"user": "admin", "pass": "azerty"},
                {"user": "admin", "pass": "marseille"},
                {"user": "admin", "pass": "paris"},
                {"user": "admin", "pass": "france"},
                {"user": "admin", "pass": "merci"},
                {"user": "admin", "pass": "au revoir"},
                {"user": "admin", "pass": "café"},
                {"user": "admin", "pass": "fromage"},
                {"user": "admin", "pass": "baguette"},
                {"user": "admin", "pass": "vin"},
                {"user": "admin", "pass": "amour"},
            ],
            
            "english_common": [
                {"user": "admin", "pass": "password"},
                {"user": "admin", "pass": "123456"},
                {"user": "admin", "pass": "password123"},
                {"user": "admin", "pass": "admin123"},
                {"user": "admin", "pass": "welcome"},
                {"user": "admin", "pass": "monkey"},
                {"user": "admin", "pass": "letmein"},
                {"user": "admin", "pass": "qwerty"},
                {"user": "admin", "pass": "baseball"},
                {"user": "admin", "pass": "football"},
                {"user": "admin", "pass": "hello"},
                {"user": "admin", "pass": "iloveyou"},
                {"user": "admin", "pass": "sunshine"},
                {"user": "admin", "pass": "princess"},
                {"user": "admin", "pass": "starwars"},
            ],
            
            "iot_devices": [
                {"user": "admin", "pass": "admin"},
                {"user": "admin", "pass": "password"},
                {"user": "root", "pass": "root"},
                {"user": "user", "pass": "user"},
                {"user": "guest", "pass": "guest"},
            ]
        }
    }
    
    return enhanced_config

def get_service_name_advanced(port: int) -> str:
    """Enhanced service name detection"""
    services = {
        21: "FTP", 22: "SSH", 23: "Telnet", 
        80: "HTTP", 443: "HTTPS", 8080: "HTTP-Alt",
        8443: "HTTPS-Alt", 8000: "HTTP-Alt2", 3000: "HTTP-Alt3",
        3389: "RDP", 5900: "VNC", 5432: "PostgreSQL",
        3306: "MySQL", 27017: "MongoDB", 1433: "MSSQL",
        1521: "Oracle", 6379: "Redis", 1883: "MQTT",
        8883: "MQTT/SSL", 5683: "CoAP", 8081: "HTTP-Alt4",
        631: "IPP", 9100: "JetDirect", 554: "RTSP",
        25: "SMTP", 110: "POP3", 143: "IMAP", 993: "IMAPS",
        995: "POP3S", 587: "SMTP-submission"
    }
    return services.get(port, f"Port {port}")

def check_root_access() -> bool:
    """Check if running with root privileges"""
    try:
        if os.name == 'posix':
            return os.geteuid() == 0
        else:
            # Windows - check for admin
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except:
        return False

def get_network_interfaces() -> List[Dict[str, str]]:
    """Get list of network interfaces"""
    interfaces = []
    try:
        if platform.system().lower() == "windows":
            result = subprocess.run(['ipconfig'], capture_output=True, text=True)
            # Parse Windows ipconfig output
            lines = result.stdout.split('\n')
            current_interface = None
            for line in lines:
                if 'adapter' in line.lower() and ':' in line:
                    current_interface = line.split(':')[0].strip()
                elif 'ipv4' in line.lower() and current_interface:
                    ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                    if ip_match:
                        interfaces.append({
                            'name': current_interface,
                            'ip': ip_match.group(1)
                        })
        else:
            # Linux/Unix
            result = subprocess.run(['ip', 'addr', 'show'], capture_output=True, text=True)
            lines = result.stdout.split('\n')
            current_interface = None
            for line in lines:
                if line and not line.startswith(' '):
                    if_match = re.match(r'^\d+:\s+(\w+):', line)
                    if if_match:
                        current_interface = if_match.group(1)
                elif 'inet ' in line and current_interface:
                    ip_match = re.search(r'inet (\d+\.\d+\.\d+\.\d+)/', line)
                    if ip_match and ip_match.group(1) != '127.0.0.1':
                        interfaces.append({
                            'name': current_interface,
                            'ip': ip_match.group(1)
                        })
    except:
        pass
    
    return interfaces

def validate_ip_address(ip: str) -> bool:
    """Validate IP address format"""
    try:
        ipaddress.ip_address(ip)
        return True
    except:
        return False

def validate_network_range(network: str) -> bool:
    """Validate network range format"""
    try:
        ipaddress.ip_network(network, strict=False)
        return True
    except:
        return False

def generate_password_variations(base_password: str) -> List[str]:
    """Generate common password variations"""
    variations = [base_password]
    
    # Common substitutions
    substitutions = {
        'a': ['@', '4'],
        'e': ['3'],
        'i': ['1', '!'],
        'o': ['0'],
        's': ['5', '$'],
        'l': ['1'],
        't': ['7']
    }
    
    # Generate some common variations
    if base_password:
        # Add numbers
        for i in range(10):
            variations.append(base_password + str(i))
            variations.append(str(i) + base_password)
        
        # Common suffixes/prefixes
        common_additions = ['123', '!', '1', '2023', '2024']
        for addition in common_additions:
            variations.append(base_password + addition)
            variations.append(addition + base_password)
    
    return list(set(variations))  # Remove duplicates