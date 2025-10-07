#!/data/data/com.termux/files/usr/bin/python3
"""
Advanced PassHunt for Termux - Enhanced Mobile Password Security Scanner
With root capabilities and mobile data support
"""

import socket
import requests
import time
import ipaddress
import os
import subprocess
import sqlite3
import hashlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import urllib3
import re
import ssl
import random
import sys
import shutil



# Disable SSL warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class AdvancedTermuxPassHunt:
    def __init__(self):
        self.found_passwords = {}
        self.scan_stats = {
            'devices_scanned': 0,
            'passwords_found': 0,
            'services_found': 0
        }
        
        # Enhanced password database with French and English passwords
        self.password_database = self.load_enhanced_passwords()
        
        # Service-specific credentials
        self.service_credentials = {
            'router': self.password_database['routers'],
            'camera': self.password_database['cameras'], 
            'database': self.password_database['databases'],
            'web_admin': self.password_database['web_admin'],
            'iot': self.password_database['iot_devices'],
            'french': self.password_database['french_common'],
            'english': self.password_database['english_common']
        }
        
        # Initialize database for results
        self.init_database()

    def load_enhanced_passwords(self):
        """Load extensive password database in French and English"""
        return {
            'routers': [
                {"user": "admin", "pass": "admin", "type": "router"},
                {"user": "admin", "pass": "password", "type": "router"},
                {"user": "admin", "pass": "1234", "type": "router"},
                {"user": "admin", "pass": "", "type": "router"},
                {"user": "root", "pass": "admin", "type": "router"},
                {"user": "admin", "pass": "default", "type": "router"},
                {"user": "admin", "pass": "123456", "type": "router"},
                {"user": "admin", "pass": "admin123", "type": "router"},
                {"user": "admin", "pass": "password1", "type": "router"},
                {"user": "admin", "pass": "12345", "type": "router"},
            ],
            
            'cameras': [
                {"user": "admin", "pass": "admin", "type": "camera"},
                {"user": "admin", "pass": "12345", "type": "camera"},
                {"user": "admin", "pass": "111111", "type": "camera"},
                {"user": "admin", "pass": "123456", "type": "camera"},
                {"user": "admin", "pass": "888888", "type": "camera"},
                {"user": "admin", "pass": "666666", "type": "camera"},
            ],
            
            'databases': [
                {"user": "root", "pass": "", "type": "database"},
                {"user": "root", "pass": "root", "type": "database"},
                {"user": "admin", "pass": "admin", "type": "database"},
                {"user": "sa", "pass": "", "type": "database"},
                {"user": "postgres", "pass": "postgres", "type": "database"},
            ],
            
            'web_admin': [
                {"user": "admin", "pass": "admin", "type": "web_admin"},
                {"user": "administrator", "pass": "password", "type": "web_admin"},
                {"user": "admin", "pass": "123456", "type": "web_admin"},
                {"user": "test", "pass": "test", "type": "web_admin"},
                {"user": "demo", "pass": "demo", "type": "web_admin"},
            ],
            
            'iot_devices': [
                {"user": "admin", "pass": "admin", "type": "iot"},
                {"user": "admin", "pass": "password", "type": "iot"},
                {"user": "root", "pass": "root", "type": "iot"},
                {"user": "user", "pass": "user", "type": "iot"},
            ],
            
            'french_common': [
                {"user": "admin", "pass": "motdepasse", "type": "french"},
                {"user": "admin", "pass": "bonjour", "type": "french"},
                {"user": "admin", "pass": "soleil", "type": "french"},
                {"user": "admin", "pass": "chocolat", "type": "french"},
                {"user": "admin", "pass": "password", "type": "french"},
                {"user": "admin", "pass": "azerty", "type": "french"},
                {"user": "admin", "pass": "123456789", "type": "french"},
                {"user": "admin", "pass": "marseille", "type": "french"},
                {"user": "admin", "pass": "paris", "type": "french"},
                {"user": "admin", "pass": "france", "type": "french"},
                {"user": "admin", "pass": "merci", "type": "french"},
                {"user": "admin", "pass": "au revoir", "type": "french"},
                {"user": "admin", "pass": "café", "type": "french"},
                {"user": "admin", "pass": "fromage", "type": "french"},
                {"user": "admin", "pass": "baguette", "type": "french"},
                {"user": "admin", "pass": "vin", "type": "french"},
                {"user": "admin", "pass": "amour", "type": "french"},
                {"user": "admin", "pass": "liberté", "type": "french"},
                {"user": "admin", "pass": "égalité", "type": "french"},
                {"user": "admin", "pass": "fraternité", "type": "french"},
            ],
            
            'english_common': [
                {"user": "admin", "pass": "password", "type": "english"},
                {"user": "admin", "pass": "123456", "type": "english"},
                {"user": "admin", "pass": "password123", "type": "english"},
                {"user": "admin", "pass": "admin123", "type": "english"},
                {"user": "admin", "pass": "welcome", "type": "english"},
                {"user": "admin", "pass": "monkey", "type": "english"},
                {"user": "admin", "pass": "letmein", "type": "english"},
                {"user": "admin", "pass": "qwerty", "type": "english"},
                {"user": "admin", "pass": "baseball", "type": "english"},
                {"user": "admin", "pass": "football", "type": "english"},
                {"user": "admin", "pass": "hello", "type": "english"},
                {"user": "admin", "pass": "iloveyou", "type": "english"},
                {"user": "admin", "pass": "sunshine", "type": "english"},
                {"user": "admin", "pass": "princess", "type": "english"},
                {"user": "admin", "pass": "starwars", "type": "english"},
                {"user": "admin", "pass": "master", "type": "english"},
                {"user": "admin", "pass": "superman", "type": "english"},
                {"user": "admin", "pass": "trustno1", "type": "english"},
                {"user": "admin", "pass": "dragon", "type": "english"},
                {"user": "admin", "pass": "mustang", "type": "english"},
            ]
        }

    def init_database(self):
        """Initialize SQLite database for storing results"""
        try:
            conn = sqlite3.connect('/data/data/com.termux/files/home/passhunt_results.db')
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS scan_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    ip_address TEXT,
                    port INTEGER,
                    service TEXT,
                    username TEXT,
                    password TEXT,
                    credential_type TEXT,
                    url TEXT
                )
            ''')
            conn.commit()
            conn.close()
            print("✅ Database initialized")
        except Exception as e:
            print(f"❌ Database error: {e}")

    def save_to_database(self, result):
        """Save successful login to database"""
        try:
            conn = sqlite3.connect('/data/data/com.termux/files/home/passhunt_results.db')
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO scan_results 
                (timestamp, ip_address, port, service, username, password, credential_type, url)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                datetime.now().isoformat(),
                result['ip'],
                result['port'],
                result['service'],
                result['username'],
                result['password'],
                result['type'],
                result['url']
            ))
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"❌ Database save error: {e}")

    def check_root_access(self):
        """Check if we have root access"""
        try:
            result = subprocess.run(['su', '-c', 'id'], capture_output=True, text=True)
            return 'uid=0' in result.stdout
        except:
            return False

    def get_network_info_advanced(self):
        """Advanced network detection with root and mobile data support"""
        networks = []
        
        # Try to get WiFi network
        try:
            if self.check_root_access():
                # Root method for detailed network info
                result = subprocess.run(['su', '-c', 'ip route'], capture_output=True, text=True)
                for line in result.stdout.split('\n'):
                    if 'scope link' in line:
                        parts = line.split()
                        if len(parts) > 0:
                            network = parts[0]
                            if '/' in network and not network.startswith('127.'):
                                networks.append(network)
            else:
                # Non-root method
                result = subprocess.run(['ip', 'route'], capture_output=True, text=True)
                for line in result.stdout.split('\n'):
                    if 'default via' in line:
                        parts = line.split()
                        if len(parts) > 2:
                            gateway = parts[2]
                            ip_parts = gateway.split('.')
                            networks.append(f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24")
        except:
            pass

        # Add mobile data interface detection
        try:
            result = subprocess.run(['ip', 'addr', 'show'], capture_output=True, text=True)
            for line in result.stdout.split('\n'):
                if 'inet ' in line and 'scope global' in line:
                    ip_match = re.search(r'inet (\d+\.\d+\.\d+\.\d+/\d+)', line)
                    if ip_match:
                        networks.append(ip_match.group(1))
        except:
            pass

        # Remove duplicates and return
        unique_networks = list(set(networks))
        return unique_networks if unique_networks else ["192.168.1.0/24", "192.168.0.0/24"]

    def scan_mobile_data_network(self):
        """Scan mobile data network ranges"""
        print("📱 Scanning Mobile Data Network...")
        
        # Common mobile network ranges
        mobile_ranges = [
            "10.0.0.0/8",
            "100.64.0.0/10",
            "172.16.0.0/12",
            "192.168.0.0/16"
        ]
        
        active_hosts = []
        
        for network in mobile_ranges:
            print(f"🔍 Scanning {network}...")
            try:
                network_obj = ipaddress.ip_network(network, strict=False)
                # Sample first 20 IPs for mobile networks
                ips_to_scan = [str(network_obj[i]) for i in range(1, 21)]
                
                with ThreadPoolExecutor(max_workers=10) as executor:
                    futures = {executor.submit(self.ping_host, ip): ip for ip in ips_to_scan}
                    
                    for future in as_completed(futures):
                        result = future.result()
                        if result:
                            ip = futures[future]
                            print(f"   🟢 Mobile Host: {ip}")
                            active_hosts.append(ip)
            except:
                pass
        
        return active_hosts

    def ping_host(self, ip):
        """Enhanced ping with multiple methods"""
        methods = [
            f"ping -c 1 -W 2 {ip}",
            f"timeout 2 ping -c 1 {ip}",
            f"busybox ping -c 1 -W 2 {ip}"
        ]
        
        for cmd in methods:
            try:
                result = subprocess.run(cmd, shell=True, capture_output=True, timeout=3)
                if result.returncode == 0:
                    return True
            except:
                continue
        return False

    def check_port_advanced(self, ip, port, timeout=2):
        """Enhanced port checking"""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                result = sock.connect_ex((ip, port))
                return result == 0
        except:
            return False

    def test_service_login(self, ip, port, service_type):
        """Test logins for specific service types"""
        found = []
        protocol = "https" if port in [443, 8443] else "http"
        
        print(f"   🔐 Testing {service_type} on {ip}:{port}")
        
        # Service-specific paths
        service_paths = {
            'router': ['/', '/admin', '/login', '/webadmin', '/router'],
            'camera': ['/', '/viewer', '/camera', '/webcam'],
            'database': ['/phpmyadmin', '/adminer', '/mysql'],
            'web_admin': ['/admin', '/administrator', '/wp-admin'],
            'iot': ['/', '/admin', '/config']
        }
        
        paths = service_paths.get(service_type, ['/'])
        
        for path in paths:
            url = f"{protocol}://{ip}:{port}{path}"
            
            credentials = self.service_credentials.get(service_type, [])
            for cred in credentials:
                try:
                    response = requests.get(
                        url,
                        auth=(cred['user'], cred['pass']),
                        timeout=3,
                        verify=False,
                        allow_redirects=True
                    )
                    
                    if self.is_successful_login(response, service_type):
                        print(f"      🎉 {service_type.upper()} ACCESS: {cred['user']}:{cred['pass']}")
                        result = {
                            'ip': ip,
                            'port': port,
                            'url': url,
                            'username': cred['user'],
                            'password': cred['pass'],
                            'type': service_type,
                            'service': f"{service_type}_{port}"
                        }
                        found.append(result)
                        self.save_to_database(result)
                        self.scan_stats['passwords_found'] += 1
                        break
                        
                except Exception as e:
                    continue
                
                time.sleep(0.1)  # Rate limiting
        
        return found

    def is_successful_login(self, response, service_type):
        """Determine if login was successful based on response"""
        try:
            content_lower = response.text.lower()
            status = response.status_code
            
            # Success indicators
            success_indicators = [
                'dashboard', 'welcome', 'logout', 'admin', 'control panel',
                'configuration', 'settings', 'status', 'monitor'
            ]
            
            # Failure indicators
            failure_indicators = [
                'invalid', 'error', 'incorrect', 'failed', 'denied',
                'login failed', 'access denied'
            ]
            
            success_count = sum(1 for indicator in success_indicators if indicator in content_lower)
            failure_count = sum(1 for indicator in failure_indicators if indicator in content_lower)
            
            # For successful login, we expect more success indicators
            return success_count > failure_count and status in [200, 301, 302]
            
        except:
            return False

    def comprehensive_scan(self):
        """Comprehensive network scan with all features"""
        print("🚀 Starting Comprehensive Scan...")
        
        # Get all available networks
        networks = self.get_network_info_advanced()
        all_hosts = []
        
        # Scan each detected network
        for network in networks:
            print(f"🌐 Scanning network: {network}")
            try:
                network_obj = ipaddress.ip_network(network, strict=False)
                ips_to_scan = [str(network_obj[i]) for i in range(1, min(100, network_obj.num_addresses))]
                
                with ThreadPoolExecutor(max_workers=15) as executor:
                    futures = {executor.submit(self.ping_host, ip): ip for ip in ips_to_scan}
                    
                    for future in as_completed(futures):
                        if future.result():
                            ip = futures[future]
                            print(f"   🟢 Active: {ip}")
                            all_hosts.append(ip)
            except:
                continue
        
        # Add mobile data scan if no WiFi networks found
        if not all_hosts:
            print("📡 No WiFi hosts found, trying mobile data...")
            all_hosts = self.scan_mobile_data_network()
        
        if not all_hosts:
            print("❌ No active devices found")
            return
        
        print(f"✅ Found {len(all_hosts)} active devices")
        
        # Scan each host comprehensively
        for host in all_hosts:
            print(f"\n🎯 Scanning {host}...")
            self.scan_stats['devices_scanned'] += 1
            
            # Check common ports
            common_ports = [21, 22, 23, 80, 443, 8080, 8443, 8000, 3000, 3306, 5432, 3389]
            
            for port in common_ports:
                if self.check_port_advanced(host, port):
                    print(f"   🔓 Service found on port {port}")
                    self.scan_stats['services_found'] += 1
                    
                    # Test all service types
                    for service_type in self.service_credentials.keys():
                        results = self.test_service_login(host, port, service_type)
                        if results:
                            if host not in self.found_passwords:
                                self.found_passwords[host] = []
                            self.found_passwords[host].extend(results)
        
        self.show_advanced_results()

    def show_advanced_results(self):
        """Display comprehensive results"""
        if not self.found_passwords:
            print("\n✅ No vulnerabilities found!")
            return
        
        print(f"\n" + "="*70)
        print("🚨 ADVANCED SCAN RESULTS")
        print("="*70)
        
        print(f"\n📊 SCAN STATISTICS:")
        print(f"   Devices Scanned: {self.scan_stats['devices_scanned']}")
        print(f"   Services Found: {self.scan_stats['services_found']}")
        print(f"   Passwords Found: {self.scan_stats['passwords_found']}")
        
        print(f"\n🔓 VULNERABILITIES FOUND:")
        for ip, results in self.found_passwords.items():
            print(f"\n📱 Device: {ip}")
            for result in results:
                risk_level = "🔴 CRITICAL" if result['password'] in ['', 'admin', 'password'] else "🟡 MEDIUM"
                print(f"   {risk_level} {result['type'].upper()}")
                print(f"      🌐 URL: {result['url']}")
                print(f"      👤 Username: {result['username']}")
                print(f"      🔑 Password: {result['password']}")
                print(f"      🚪 Port: {result['port']}")
        
        print(f"\n💡 SECURITY RECOMMENDATIONS:")
        print("1. 🔄 CHANGE all default passwords immediately!")
        print("2. 🔒 Use strong, unique passwords (12+ characters)")
        print("3. 📱 Update device firmware regularly")
        print("4. 🌐 Enable HTTPS and disable unused services")
        print("5. 🔍 Conduct regular security audits")
        
        print(f"\n💾 Results saved to database: passhunt_results.db")

    def interactive_menu(self):
        """Enhanced interactive menu"""
        while True:
            print(f"\n🔑 ADVANCED TERMUX PASSHUNT")
            print("=" * 50)
            print("1. 🚀 Comprehensive Network Scan")
            print("2. 🏠 Quick Router Scan")
            print("3. 📱 Mobile Data Scan")
            print("4. 🎯 Scan Specific IP/Range")
            print("5. 🔍 Service-Specific Scan")
            print("6. 📊 View Scan Results")
            print("7. 💾 Database Management")
            print("8. ⚙️ System Info")
            print("9. 🚪 Exit")
            
            try:
                choice = input("\nChoose option: ").strip()
                
                if choice == '1':
                    self.comprehensive_scan()
                elif choice == '2':
                    self.quick_router_scan()
                elif choice == '3':
                    hosts = self.scan_mobile_data_network()
                    if hosts:
                        for host in hosts:
                            print(f"🎯 Scanning {host}...")
                            for port in [80, 443, 8080]:
                                if self.check_port_advanced(host, port):
                                    for service_type in ['router', 'iot']:
                                        results = self.test_service_login(host, port, service_type)
                                        if results:
                                            if host not in self.found_passwords:
                                                self.found_passwords[host] = []
                                            self.found_passwords[host].extend(results)
                        self.show_advanced_results()
                elif choice == '4':
                    target = input("Enter IP or range (e.g., 192.168.1.1 or 192.168.1.0/24): ").strip()
                    if '/' in target:
                        # Network range
                        try:
                            network = ipaddress.ip_network(target, strict=False)
                            ips = [str(network[i]) for i in range(1, min(50, network.num_addresses))]
                            for ip in ips:
                                if self.ping_host(ip):
                                    print(f"🎯 Scanning {ip}...")
                                    for port in [80, 443, 8080]:
                                        if self.check_port_advanced(ip, port):
                                            for service_type in self.service_credentials.keys():
                                                results = self.test_service_login(ip, port, service_type)
                                                if results:
                                                    if ip not in self.found_passwords:
                                                        self.found_passwords[ip] = []
                                                    self.found_passwords[ip].extend(results)
                        except:
                            print("❌ Invalid network range")
                    else:
                        # Single IP
                        for port in [21, 22, 80, 443, 8080, 3306]:
                            if self.check_port_advanced(target, port):
                                for service_type in self.service_credentials.keys():
                                    results = self.test_service_login(target, port, service_type)
                                    if results:
                                        if target not in self.found_passwords:
                                            self.found_passwords[target] = []
                                        self.found_passwords[target].extend(results)
                        self.show_advanced_results()
                elif choice == '5':
                    print("🔧 Service-specific scan")
                    print("1. Routers 2. Cameras 3. Databases 4. Web Admin 5. IoT")
                    service_choice = input("Choose service: ").strip()
                    services = ['router', 'camera', 'database', 'web_admin', 'iot']
                    if service_choice in ['1','2','3','4','5']:
                        service_type = services[int(service_choice)-1]
                        self.targeted_service_scan(service_type)
                elif choice == '6':
                    self.show_advanced_results()
                elif choice == '7':
                    self.database_management()
                elif choice == '8':
                    self.show_system_info()
                elif choice == '9':
                    print("🔒 Stay secure! Goodbye!")
                    break
                else:
                    print("❌ Invalid choice")
            
            except KeyboardInterrupt:
                print("\n👋 Operation cancelled!")
                break
            except Exception as e:
                print(f"❌ Error: {e}")

    def quick_router_scan(self):
        """Enhanced router scanning"""
        print("🏠 Quick Router Scan")
        
        common_routers = [
            "192.168.1.1", "192.168.0.1", "192.168.88.1",
            "10.0.0.1", "10.0.1.1", "192.168.2.1",
            "192.168.1.254", "192.168.100.1"
        ]
        
        for router in common_routers:
            print(f"🔍 Checking {router}...")
            if self.check_port_advanced(router, 80) or self.check_port_advanced(router, 443):
                print(f"   ✅ Router found at {router}")
                results = self.test_service_login(router, 80, 'router')
                if not results:
                    results = self.test_service_login(router, 443, 'router')
                if results:
                    self.found_passwords[router] = results
                    self.show_advanced_results()
                    return
        
        print("❌ No vulnerable routers found at common addresses")

    def targeted_service_scan(self, service_type):
        """Scan for specific service type"""
        print(f"🎯 Scanning for {service_type} devices...")
        networks = self.get_network_info_advanced()
        
        for network in networks:
            try:
                network_obj = ipaddress.ip_network(network, strict=False)
                ips_to_scan = [str(network_obj[i]) for i in range(1, 50)]
                
                for ip in ips_to_scan:
                    if self.ping_host(ip):
                        for port in [80, 443, 8080, 8443]:
                            if self.check_port_advanced(ip, port):
                                results = self.test_service_login(ip, port, service_type)
                                if results:
                                    if ip not in self.found_passwords:
                                        self.found_passwords[ip] = []
                                    self.found_passwords[ip].extend(results)
            except:
                continue
        
        self.show_advanced_results()

    def database_management(self):
        """Manage scan results database"""
        print("\n💾 DATABASE MANAGEMENT")
        print("1. View All Results")
        print("2. Clear Results")
        print("3. Export Results")
        print("4. Back")
        
        choice = input("Choose option: ").strip()
        
        if choice == '1':
            self.view_database_results()
        elif choice == '2':
            if input("Clear all results? (y/N): ").lower() == 'y':
                self.clear_database()
        elif choice == '3':
            self.export_results()

    def view_database_results(self):
        """View all results from database"""
        try:
            conn = sqlite3.connect('/data/data/com.termux/files/home/passhunt_results.db')
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM scan_results ORDER BY timestamp DESC")
            results = cursor.fetchall()
            
            if not results:
                print("No results in database")
                return
            
            print(f"\n📋 STORED RESULTS ({len(results)} total):")
            for row in results:
                print(f"📅 {row[1]} | 🌐 {row[2]}:{row[3]} | 👤 {row[5]} | 🔑 {row[6]}")
            
            conn.close()
        except Exception as e:
            print(f"❌ Database error: {e}")

    def clear_database(self):
        """Clear all results from database"""
        try:
            conn = sqlite3.connect('/data/data/com.termux/files/home/passhunt_results.db')
            cursor = conn.cursor()
            cursor.execute("DELETE FROM scan_results")
            conn.commit()
            conn.close()
            print("✅ Database cleared")
        except Exception as e:
            print(f"❌ Database error: {e}")

    def export_results(self):
        """Export results to file"""
        try:
            conn = sqlite3.connect('/data/data/com.termux/files/home/passhunt_results.db')
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM scan_results")
            results = cursor.fetchall()
            
            filename = f"passhunt_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
            with open(filename, 'w') as f:
                f.write("PASSHUNT EXPORT REPORT\n")
                f.write("=" * 50 + "\n\n")
                for row in results:
                    f.write(f"Time: {row[1]}\n")
                    f.write(f"IP: {row[2]}:{row[3]}\n")
                    f.write(f"Service: {row[4]}\n")
                    f.write(f"Username: {row[5]}\n")
                    f.write(f"Password: {row[6]}\n")
                    f.write(f"Type: {row[7]}\n")
                    f.write(f"URL: {row[8]}\n")
                    f.write("-" * 30 + "\n")
            
            conn.close()
            print(f"✅ Results exported to: {filename}")
        except Exception as e:
            print(f"❌ Export error: {e}")

    def show_system_info(self):
        """Display system information"""
        print("\n⚙️ SYSTEM INFORMATION")
        
        # Root access
        root_status = "✅ ROOT ACCESS" if self.check_root_access() else "❌ NO ROOT ACCESS"
        print(f"Privileges: {root_status}")
        
        # Network info
        networks = self.get_network_info_advanced()
        print(f"Detected Networks: {', '.join(networks)}")
        
        # Python info
        print(f"Python: {sys.version.split()[0]}")
        
        # Storage
        try:
            total, used, free = shutil.disk_usage("/")
            print(f"Storage: {free // (2**30)}GB free of {total // (2**30)}GB")
        except:
            pass

def main():
    print("🔑 ADVANCED PASSHUNT FOR TERMUX")
    print("=" * 60)
    print("Enhanced Mobile Password Security Scanner")
    print("WITH ROOT CAPABILITIES & MOBILE DATA SUPPORT")
    print("=" * 60)
    print("⚠️  ONLY USE ON NETWORKS YOU OWN OR HAVE PERMISSION TO SCAN!")
    print("=" * 60)
    
    # Check network connectivity
    try:
        socket.create_connection(("8.8.8.8", 53), timeout=3)
        print("✅ Network connection: OK")
    except:
        print("❌ No network connection detected")
        print("Connect to WiFi or mobile data and try again")
        return
    
    # Get consent
    consent = input("\nDo you have permission to scan this network? (y/N): ")
    if consent.lower() != 'y':
        print("❌ Scan cancelled - Permission required")
        return
    
    scanner = AdvancedTermuxPassHunt()
    scanner.interactive_menu()

if __name__ == "__main__":
    main()