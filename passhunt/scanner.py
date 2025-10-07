#!/usr/bin/env python3
"""
Advanced scanner class for PassHunt with enhanced capabilities
"""

import socket
import requests
import time
import ipaddress
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import List, Dict, Any, Optional
import urllib3
import json
import re
import ssl
import os


# Disable SSL warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class AdvancedPassHuntScanner:
    def __init__(self, config_file: Optional[str] = None):
        self.config = self.load_enhanced_config()
        self.found_passwords = {}
        self.scan_stats = {
            'devices_scanned': 0,
            'passwords_found': 0,
            'weak_passwords': 0,
            'default_passwords': 0,
            'services_found': 0
        }
        
        # Enhanced service configurations
        self.service_ports = {
            'web': [80, 443, 8080, 8443, 8000, 3000, 5000, 9000],
            'ssh': [22, 2222, 22222],
            'ftp': [21, 2121],
            'telnet': [23, 2323],
            'database': [3306, 5432, 27017, 1433, 1521, 6379],
            'remote': [3389, 5900, 5800, 5901],
            'iot': [1883, 8883, 5683, 8081],
            'printer': [631, 9100],
            'camera': [554, 8554]
        }
        
        self.common_paths = [
            '/', '/admin', '/login', '/webadmin', '/cpanel',
            '/administrator', '/phpmyadmin', '/wp-admin',
            '/manager', '/system', '/config', '/setup',
            '/router', '/cam', '/viewer', '/video',
            '/db', '/mysql', '/sql', '/web'
        ]
        
        # Enhanced form patterns
        self.form_patterns = [
            {'username': None, 'password': None},
            {'user': None, 'pass': None},
            {'email': None, 'password': None},
            {'login': None, 'password': None},
            {'uname': None, 'pwd': None},
            {'auth_user': None, 'auth_pass': None},
            {'admin_user': None, 'admin_pass': None}
        ]

    def load_enhanced_config(self):
        """Load enhanced configuration with French and English passwords"""
        default_config = {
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
        
        return default_config

    def scan_network_advanced(self, network_range: Optional[str] = None, max_hosts: int = 100) -> List[str]:
        """Advanced network scanning with multiple detection methods"""
        if not network_range:
            network_range = self.get_local_network_advanced()
        
        print(f"🔍 Advanced scanning: {network_range}")
        
        active_hosts = []
        try:
            network = ipaddress.ip_network(network_range, strict=False)
        except:
            print("❌ Invalid network range")
            return active_hosts
        
        # Generate IPs to scan
        ips_to_scan = [str(network[i]) for i in range(1, min(max_hosts + 1, 255))]
        
        with ThreadPoolExecutor(max_workers=self.config['scan_options']['max_threads']) as executor:
            futures = {executor.submit(self.ping_host_advanced, ip): ip for ip in ips_to_scan}
            
            for future in as_completed(futures):
                ip = futures[future]
                if future.result():
                    print(f"   🟢 Active: {ip}")
                    active_hosts.append(ip)
        
        print(f"✅ Found {len(active_hosts)} active devices")
        return active_hosts

    def ping_host_advanced(self, ip: str) -> bool:
        """Advanced host detection with multiple methods"""
        # Method 1: Traditional ping
        try:
            if os.name == 'nt':
                cmd = f"ping -n 1 -w 1500 {ip}"
            else:
                cmd = f"ping -c 1 -W 2 {ip}"
            
            result = subprocess.run(cmd, shell=True, capture_output=True, timeout=3)
            if result.returncode == 0:
                return True
        except:
            pass
        
        # Method 2: TCP connect
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(2)
                result = sock.connect_ex((ip, 80))
                if result == 0:
                    return True
        except:
            pass
        
        # Method 3: ARP ping (requires root)
        try:
            if os.name != 'nt':
                cmd = f"arping -c 1 -W 1 {ip}"
                result = subprocess.run(cmd, shell=True, capture_output=True, timeout=3)
                if result.returncode == 0:
                    return True
        except:
            pass
        
        return False

    def get_local_network_advanced(self) -> str:
        """Get local network with mobile data support"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            
            # Check if it's a mobile data IP
            ip_parts = local_ip.split('.')
            first_octet = int(ip_parts[0])
            
            # Mobile data ranges
            if (first_octet == 10 or 
                (first_octet == 100 and 64 <= int(ip_parts[1]) <= 127) or
                (first_octet == 172 and 16 <= int(ip_parts[1]) <= 31) or
                first_octet == 192 and int(ip_parts[1]) == 168):
                
                return f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
            else:
                # Public IP, scan common private ranges
                return "192.168.1.0/24"
                
        except:
            return "192.168.1.0/24"

    def scan_ports_advanced(self, target_ip: str, custom_ports: Optional[List[int]] = None) -> Dict[int, str]:
        """Advanced port scanning with service detection"""
        if custom_ports:
            ports_to_scan = custom_ports
        else:
            # Combine all service ports
            ports_to_scan = []
            for service_ports in self.service_ports.values():
                ports_to_scan.extend(service_ports)
            ports_to_scan = list(set(ports_to_scan))
        
        print(f"🔍 Advanced port scan on {target_ip}...")
        
        open_ports = {}
        
        def scan_port(port):
            if self.check_port_advanced(target_ip, port):
                service = self.get_service_name_advanced(port)
                banner = self.get_service_banner(target_ip, port)
                open_ports[port] = {
                    'service': service,
                    'banner': banner
                }
                print(f"   🔓 Port {port}/tcp open - {service}")
                if banner:
                    print(f"        📝 Banner: {banner[:100]}...")
                return port, service
            return None
        
        with ThreadPoolExecutor(max_workers=30) as executor:
            list(executor.map(scan_port, ports_to_scan))
        
        return open_ports

    def check_port_advanced(self, ip: str, port: int, timeout: int = 3) -> bool:
        """Enhanced port checking with banner grabbing"""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                result = sock.connect_ex((ip, port))
                return result == 0
        except:
            return False

    def get_service_banner(self, ip: str, port: int, timeout: int = 3) -> str:
        """Grab service banner"""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect((ip, port))
                
                # Send probe for HTTP services
                if port in [80, 443, 8080, 8443]:
                    sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                
                banner = sock.recv(1024).decode('utf-8', errors='ignore')
                return banner.strip()
        except:
            return ""

    def get_service_name_advanced(self, port: int) -> str:
        """Enhanced service name detection"""
        services = {
            21: "FTP", 22: "SSH", 23: "Telnet", 
            80: "HTTP", 443: "HTTPS", 8080: "HTTP-Alt",
            8443: "HTTPS-Alt", 8000: "HTTP-Alt2", 3000: "HTTP-Alt3",
            3389: "RDP", 5900: "VNC", 5432: "PostgreSQL",
            3306: "MySQL", 27017: "MongoDB", 1433: "MSSQL",
            1521: "Oracle", 6379: "Redis", 1883: "MQTT",
            8883: "MQTT/SSL", 5683: "CoAP", 8081: "HTTP-Alt4",
            631: "IPP", 9100: "JetDirect", 554: "RTSP"
        }
        return services.get(port, f"Port {port}")

    def test_http_auth_advanced(self, target_ip: str, port: int) -> List[Dict[str, Any]]:
        """Advanced HTTP authentication testing"""
        found = []
        protocol = "https" if port in [443, 8443] else "http"
        
        print(f"   🌐 Advanced HTTP auth testing on {target_ip}:{port}")
        
        for path in self.common_paths:
            url = f"{protocol}://{target_ip}:{port}{path}"
            
            # Test all credential types
            for cred_type, creds in self.config['password_database'].items():
                if isinstance(creds, list) and creds and isinstance(creds[0], dict):
                    for cred in creds:
                        try:
                            response = requests.get(
                                url,
                                auth=(cred['user'], cred['pass']),
                                timeout=self.config['scan_options']['timeout'],
                                verify=False,
                                allow_redirects=True
                            )
                            
                            if response.status_code == 200 and self._is_successful_login_advanced(response, cred_type):
                                print(f"      🎉 {cred_type.upper()} ACCESS: {cred['user']}:{cred['pass']}")
                                found.append({
                                    'service': 'http_auth',
                                    'credential_type': cred_type,
                                    'url': url,
                                    'username': cred['user'],
                                    'password': cred['pass'],
                                    'port': port,
                                    'banner': self.get_service_banner(target_ip, port)
                                })
                                self.scan_stats['passwords_found'] += 1
                                break
                        except:
                            pass
                        
                        time.sleep(self.config['scan_options']['delay'])
        
        return found

    def test_web_forms_advanced(self, target_ip: str, port: int) -> List[Dict[str, Any]]:
        """Advanced web form login testing"""
        found = []
        protocol = "https" if port in [443, 8443] else "http"
        base_url = f"{protocol}://{target_ip}:{port}"
        
        print(f"   📝 Advanced web form testing on {target_ip}:{port}")
        
        login_endpoints = [
            "/login", "/admin/login", "/wp-login.php", 
            "/administrator/index.php", "/user/login",
            "/auth", "/signin", "/account/login",
            "/admin/auth", "/console/login"
        ]
        
        for endpoint in login_endpoints:
            login_url = base_url + endpoint
            
            for form_pattern in self.form_patterns:
                for cred_type, creds in self.config['password_database'].items():
                    if isinstance(creds, list) and creds and isinstance(creds[0], dict):
                        for cred in creds:
                            try:
                                payload = {}
                                for key, value in form_pattern.items():
                                    if value is None:
                                        if 'user' in key or 'login' in key or 'email' in key or 'uname' in key:
                                            payload[key] = cred['user']
                                        elif 'pass' in key or 'pwd' in key:
                                            payload[key] = cred['pass']
                                    else:
                                        payload[key] = value
                                
                                # Common form fields
                                payload.update({
                                    'submit': 'Login',
                                    'login': 'Login',
                                    'action': 'login',
                                    'form_id': 'login_form'
                                })
                                
                                headers = {
                                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                                    'Content-Type': 'application/x-www-form-urlencoded'
                                }
                                
                                response = requests.post(
                                    login_url,
                                    data=payload,
                                    timeout=self.config['scan_options']['timeout'],
                                    verify=False,
                                    allow_redirects=True,
                                    headers=headers
                                )
                                
                                if self._is_successful_login_advanced(response, cred_type):
                                    print(f"      🎉 WEB FORM: {cred['user']}:{cred['pass']}")
                                    found.append({
                                        'service': 'web_form',
                                        'credential_type': cred_type,
                                        'url': login_url,
                                        'username': cred['user'],
                                        'password': cred['pass'],
                                        'port': port,
                                        'form_data': payload
                                    })
                                    self.scan_stats['passwords_found'] += 1
                                    break
                                
                            except:
                                pass
                            
                            time.sleep(self.config['scan_options']['delay'])
        
        return found

    def _is_successful_login_advanced(self, response, cred_type: str) -> bool:
        """Advanced login success detection"""
        try:
            content_lower = response.text.lower()
            status = response.status_code
            final_url = response.url
            
            # Enhanced success indicators
            success_indicators = [
                'dashboard', 'welcome', 'logout', 'admin panel',
                'control panel', 'configuration', 'settings',
                'status', 'monitor', 'overview', 'main page',
                'success', 'logged in', 'my account'
            ]
            
            # Enhanced failure indicators
            failure_indicators = [
                'invalid', 'error', 'incorrect', 'failed', 'denied',
                'login failed', 'access denied', 'wrong password',
                'try again', 'unauthorized', '401', '403'
            ]
            
            success_count = sum(1 for indicator in success_indicators if indicator in content_lower)
            failure_count = sum(1 for indicator in failure_indicators if indicator in content_lower)
            
            # URL-based detection
            url_success = any(indicator in final_url.lower() for indicator in ['dashboard', 'admin', 'welcome'])
            
            # Status code analysis
            status_success = status in [200, 301, 302]
            
            return (success_count > failure_count and status_success) or url_success
            
        except:
            return False

    def scan_device_advanced(self, target_ip: str) -> List[Dict[str, Any]]:
        """Advanced comprehensive device scanning"""
        print(f"\n🎯 Advanced scanning: {target_ip}")
        print("-" * 50)
        
        self.scan_stats['devices_scanned'] += 1
        device_results = []
        
        # Advanced port scan
        open_ports = self.scan_ports_advanced(target_ip)
        
        if not open_ports:
            print("   ℹ️  No open ports found")
            return device_results
        
        self.scan_stats['services_found'] += len(open_ports)
        
        # Test each open port with advanced methods
        for port, port_info in open_ports.items():
            service_lower = port_info['service'].lower()
            
            if any(http in service_lower for http in ['http', 'web']):
                # Test HTTP authentication
                http_results = self.test_http_auth_advanced(target_ip, port)
                device_results.extend(http_results)
                
                # Test web forms
                form_results = self.test_web_forms_advanced(target_ip, port)
                device_results.extend(form_results)
            
            # Service-specific testing
            elif 'ssh' in service_lower:
                ssh_results = self.test_ssh_auth(target_ip, port)
                device_results.extend(ssh_results)
        
        return device_results

    def test_ssh_auth(self, target_ip: str, port: int) -> List[Dict[str, Any]]:
        """Test SSH authentication (basic)"""
        found = []
        print(f"   🔐 Testing SSH on {target_ip}:{port}")
        
        # Note: Full SSH testing requires paramiko and is more complex
        # This is a basic placeholder
        for cred_type, creds in self.config['password_database'].items():
            if cred_type in ['routers', 'english_common']:
                for cred in creds[:3]:  # Limit for speed
                    # Basic connection test
                    try:
                        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                            sock.settimeout(3)
                            sock.connect((target_ip, port))
                            banner = sock.recv(1024).decode('utf-8', errors='ignore')
                            
                            if 'ssh' in banner.lower():
                                print(f"      💡 SSH Service: {cred['user']}:{cred['pass']} (Manual test required)")
                    except:
                        pass
        
        return found

    def generate_advanced_report(self, all_results: Dict[str, List[Dict[str, Any]]]):
        """Generate advanced security report"""
        print(f"\n" + "="*80)
        print(f"🔑 ADVANCED PASSHUNT SECURITY REPORT")
        print("="*80)
        
        total_passwords = sum(len(results) for results in all_results.values())
        
        print(f"\n📊 SCAN SUMMARY:")
        print(f"   Devices Scanned: {self.scan_stats['devices_scanned']}")
        print(f"   Services Found: {self.scan_stats['services_found']}")
        print(f"   Passwords Found: {total_passwords}")
        print(f"   Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
        if total_passwords == 0:
            print(f"\n🎉 EXCELLENT! No weak passwords found!")
            return
        
        # Categorize and analyze results
        print(f"\n🚨 VULNERABILITY ANALYSIS:")
        
        vulnerability_count = {
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0
        }
        
        for device, results in all_results.items():
            if results:
                print(f"\n📱 Device: {device}")
                for result in results:
                    risk = self.assess_risk_level(result)
                    vulnerability_count[risk] += 1
                    
                    risk_icon = "🔴" if risk == 'critical' else "🟠" if risk == 'high' else "🟡" if risk == 'medium' else "🟢"
                    print(f"   {risk_icon} {risk.upper()} - {result['service']}")
                    print(f"      🌐 URL: {result['url']}")
                    print(f"      👤 Username: {result['username']}")
                    print(f"      🔑 Password: {result['password']}")
                    print(f"      📍 Port: {result['port']}")
                    print(f"      🏷️ Type: {result['credential_type']}")
        
        print(f"\n📈 RISK DISTRIBUTION:")
        for risk, count in vulnerability_count.items():
            if count > 0:
                print(f"   {risk.title()}: {count} vulnerabilities")
        
        print(f"\n💡 SECURITY RECOMMENDATIONS:")
        print(f"1. 🔄 CHANGE all default passwords immediately")
        print(f"2. 🔒 Use strong, unique passwords (12+ characters with mix)")
        print(f"3. 📱 Update device firmware regularly")
        print(f"4. 🌐 Enable HTTPS and disable unused services")
        print(f"5. 🔍 Conduct regular security audits")
        print(f"6. 🛡️ Implement account lockout policies")
        print(f"7. 📊 Monitor for unauthorized access")

    def assess_risk_level(self, result: Dict[str, Any]) -> str:
        """Assess risk level of found vulnerability"""
        password = result['password']
        username = result['username']
        service = result['service']
        
        # Critical: Empty password or admin:admin
        if password == '' or (username == 'admin' and password == 'admin'):
            return 'critical'
        
        # High: Common defaults
        if password in ['password', '1234', '12345', '123456']:
            return 'high'
        
        # Medium: Weak but not extremely common
        if len(password) < 6 or password.isnumeric():
            return 'medium'
        
        # Low: Everything else
        return 'low'

    def save_advanced_report(self, all_results: Dict[str, List[Dict[str, Any]]], filename: str = None):
        """Save advanced report to file"""
        if not filename:
            filename = f"advanced_passhunt_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write("ADVANCED PASSHUNT SECURITY REPORT\n")
            f.write("=" * 60 + "\n\n")
            
            f.write("SCAN SUMMARY:\n")
            f.write(f"Devices Scanned: {self.scan_stats['devices_scanned']}\n")
            f.write(f"Services Found: {self.scan_stats['services_found']}\n")
            f.write(f"Passwords Found: {sum(len(results) for results in all_results.values())}\n")
            f.write(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            
            f.write("VULNERABILITIES FOUND:\n")
            f.write("=" * 50 + "\n\n")
            
            for device, results in all_results.items():
                if results:
                    f.write(f"DEVICE: {device}\n")
                    f.write("-" * 40 + "\n")
                    for result in results:
                        risk = self.assess_risk_level(result)
                        f.write(f"Risk: {risk.upper()}\n")
                        f.write(f"Service: {result['service']}\n")
                        f.write(f"URL: {result['url']}\n")
                        f.write(f"Username: {result['username']}\n")
                        f.write(f"Password: {result['password']}\n")
                        f.write(f"Port: {result['port']}\n")
                        f.write(f"Type: {result['credential_type']}\n")
                        f.write("\n")
        
        print(f"💾 Advanced report saved: {filename}")