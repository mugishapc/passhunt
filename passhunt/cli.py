#!/usr/bin/env python3
"""
Enhanced command-line interface for PassHunt
"""

import click
import sys
import os
from typing import Optional

from .scanner import AdvancedPassHuntScanner

@click.group()
def cli():
    """Advanced PassHunt - Network Password Security Scanner"""
    pass

@cli.command()
@click.option('--network', '-n', help='Network range (e.g., 192.168.1.0/24)')
@click.option('--max-hosts', '-m', default=100, help='Maximum hosts to scan')
@click.option('--output', '-o', help='Output file for report')
@click.option('--mobile-data', is_flag=True, help='Enable mobile data scanning')
def scan(network: Optional[str], max_hosts: int, output: Optional[str], mobile_data: bool):
    """Advanced network scan for weak passwords"""
    
    print("🔑 Advanced PassHunt - Network Password Security Scanner")
    print("=" * 60)
    print("WITH ROOT CAPABILITIES & MOBILE DATA SUPPORT")
    print("=" * 60)
    print("ONLY USE ON NETWORKS YOU OWN OR HAVE PERMISSION TO SCAN!")
    print("=" * 60)
    
    if not click.confirm("Do you have permission to scan this network?"):
        print("❌ Scan cancelled.")
        return
    
    scanner = AdvancedPassHuntScanner()
    
    try:
        # Enhanced network scanning
        if mobile_data:
            print("📱 Mobile data scanning enabled")
            scanner.config['scan_options']['mobile_data_scan'] = True
        
        hosts = scanner.scan_network_advanced(network, max_hosts)
        
        if not hosts:
            print("❌ No active hosts found")
            return
        
        # Scan each host with advanced methods
        all_results = {}
        for host in hosts:
            results = scanner.scan_device_advanced(host)
            if results:
                all_results[host] = results
        
        # Generate advanced report
        scanner.generate_advanced_report(all_results)
        
        # Save report if requested
        if output:
            scanner.save_advanced_report(all_results, output)
            
    except KeyboardInterrupt:
        print("\n⚠️  Scan interrupted by user")
    except Exception as e:
        print(f"❌ Error during scan: {e}")

@cli.command()
@click.argument('target')
@click.option('--output', '-o', help='Output file for report')
@click.option('--ports', '-p', help='Custom ports (comma-separated)')
def target(target: str, output: Optional[str], ports: Optional[str]):
    """Advanced scan of a specific target"""
    
    print(f"🎯 Advanced target scan: {target}")
    
    scanner = AdvancedPassHuntScanner()
    
    try:
        if '/' in target:
            # Network range scan
            print(f"🌐 Scanning network range: {target}")
            hosts = scanner.scan_network_advanced(target, 50)
            all_results = {}
            for host in hosts:
                results = scanner.scan_device_advanced(host)
                if results:
                    all_results[host] = results
            
            if all_results:
                scanner.generate_advanced_report(all_results)
                if output:
                    scanner.save_advanced_report(all_results, output)
            else:
                print(f"✅ No vulnerabilities found in {target}")
        else:
            # Single target scan
            custom_ports = None
            if ports:
                custom_ports = [int(p.strip()) for p in ports.split(',')]
            
            if custom_ports:
                print(f"🔍 Scanning custom ports: {ports}")
                open_ports = scanner.scan_ports_advanced(target, custom_ports)
            else:
                open_ports = scanner.scan_ports_advanced(target)
            
            if not open_ports:
                print(f"❌ No open ports found on {target}")
                return
            
            # Test services on open ports
            results = []
            for port, port_info in open_ports.items():
                service_lower = port_info['service'].lower()
                
                if any(http in service_lower for http in ['http', 'web']):
                    http_results = scanner.test_http_auth_advanced(target, port)
                    results.extend(http_results)
                    
                    form_results = scanner.test_web_forms_advanced(target, port)
                    results.extend(form_results)
            
            if results:
                scanner.generate_advanced_report({target: results})
                if output:
                    scanner.save_advanced_report({target: results}, output)
            else:
                print(f"✅ No weak passwords found on {target}")
            
    except Exception as e:
        print(f"❌ Error scanning target: {e}")

@cli.command()
@click.option('--output', '-o', help='Output file for report')
def quick(output: Optional[str]):
    """Enhanced quick scan of common devices"""
    
    print("🚀 Enhanced Quick Scan")
    print("Scanning common routers, cameras, and IoT devices...")
    
    common_targets = [
        "192.168.1.1", "192.168.0.1", "192.168.2.1",
        "10.0.0.1", "10.0.1.1", "192.168.88.1",
        "192.168.1.254", "192.168.100.1"
    ]
    
    scanner = AdvancedPassHuntScanner()
    all_results = {}
    
    for target in common_targets:
        print(f"\n🔍 Checking {target}...")
        results = scanner.scan_device_advanced(target)
        if results:
            all_results[target] = results
    
    if all_results:
        scanner.generate_advanced_report(all_results)
        if output:
            scanner.save_advanced_report(all_results, output)
    else:
        print("✅ No vulnerable devices found at common addresses")

@cli.command()
@click.option('--service', '-s', type=click.Choice(['router', 'camera', 'database', 'iot', 'web']), 
              help='Service type to scan for')
@click.option('--network', '-n', help='Network range to scan')
@click.option('--output', '-o', help='Output file for report')
def service(service: str, network: Optional[str], output: Optional[str]):
    """Scan for specific service types"""
    
    print(f"🎯 Service-specific scan: {service}")
    
    scanner = AdvancedPassHuntScanner()
    
    try:
        hosts = scanner.scan_network_advanced(network, 50)
        
        if not hosts:
            print("❌ No active hosts found")
            return
        
        all_results = {}
        for host in hosts:
            print(f"\n🔍 Scanning {host} for {service}...")
            
            # Get open ports
            open_ports = scanner.scan_ports_advanced(host)
            
            # Test each open port for the specific service
            for port, port_info in open_ports.items():
                service_lower = port_info['service'].lower()
                target_service = service.lower()
                
                # Match service type
                if ((target_service == 'router' and any(x in service_lower for x in ['http', 'https'])) or
                    (target_service == 'camera' and any(x in service_lower for x in ['http', 'rtsp'])) or
                    (target_service == 'database' and any(x in service_lower for x in ['mysql', 'postgres', 'mongo'])) or
                    (target_service == 'iot' and any(x in service_lower for x in ['http', 'mqtt'])) or
                    (target_service == 'web' and any(x in service_lower for x in ['http', 'https']))):
                    
                    results = scanner.test_http_auth_advanced(host, port)
                    if not results:
                        results = scanner.test_web_forms_advanced(host, port)
                    
                    if results:
                        if host not in all_results:
                            all_results[host] = []
                        all_results[host].extend(results)
        
        if all_results:
            scanner.generate_advanced_report(all_results)
            if output:
                scanner.save_advanced_report(all_results, output)
        else:
            print(f"✅ No {service} vulnerabilities found")
            
    except Exception as e:
        print(f"❌ Error during service scan: {e}")

@cli.command()
def mobile():
    """Scan mobile data network ranges"""
    
    print("📱 Mobile Data Network Scan")
    print("Scanning common mobile and carrier-grade NAT ranges...")
    
    mobile_ranges = [
        "10.0.0.0/8",
        "100.64.0.0/10",
        "172.16.0.0/12", 
        "192.168.0.0/16"
    ]
    
    scanner = AdvancedPassHuntScanner()
    all_results = {}
    
    for network in mobile_ranges:
        print(f"\n🌐 Scanning {network}...")
        try:
            hosts = scanner.scan_network_advanced(network, 20)
            
            for host in hosts:
                results = scanner.scan_device_advanced(host)
                if results:
                    all_results[host] = results
        except:
            continue
    
    if all_results:
        scanner.generate_advanced_report(all_results)
    else:
        print("✅ No vulnerabilities found in mobile data ranges")

@cli.command()
def version():
    """Show version information"""
    from . import __version__
    print(f"Advanced PassHunt version {__version__}")

@cli.command()
def info():
    """Show system and network information"""
    from .utils import check_root_access, get_network_interfaces
    
    print("⚙️ SYSTEM INFORMATION")
    print("=" * 40)
    
    # Root access
    root_status = "✅ ROOT ACCESS" if check_root_access() else "❌ NO ROOT ACCESS"
    print(f"Privileges: {root_status}")
    
    # Network interfaces
    interfaces = get_network_interfaces()
    print(f"\n🌐 NETWORK INTERFACES:")
    for iface in interfaces:
        print(f"   {iface['name']}: {iface['ip']}")
    
    # Python info
    print(f"\n🐍 PYTHON: {sys.version.split()[0]}")
    
    # Current directory
    print(f"📁 WORKING DIR: {os.getcwd()}")

def main():
    """Main entry point"""
    try:
        cli()
    except KeyboardInterrupt:
        print("\n⚠️  Operation cancelled by user")
    except Exception as e:
        print(f"❌ Error: {e}")

if __name__ == "__main__":
    main()