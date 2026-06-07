"""
HTTP Server orqali hujum simulyatsiyasi.
Ishga tushirish:
1. Avval: python run.py
2. Keyin: python tests/test_server.py
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import requests
import time
from colorama import Fore, Style, init

init(autoreset=True)

BASE_URL = "http://127.0.0.1:5000"


def print_header(text):
    print(f"\n{'='*60}")
    print(f"  {text}")
    print(f"{'='*60}")


def test_vulnerable_login():
    """Zaif login sahifasiga hujum"""
    print_header("ZAIF LOGIN TIZIMIGA HUJUMLAR")

    attacks = [
        ("OR-based Bypass", {"username": "' OR '1'='1' --", "password": "anything"}),
        ("Admin Bypass", {"username": "admin' --", "password": "x"}),
        ("Always True", {"username": "' OR 'a'='a", "password": "' OR 'a'='a"}),
    ]

    for name, payload in attacks:
        try:
            response = requests.post(f"{BASE_URL}/vulnerable/login", data=payload, timeout=5)
            data = response.json()
            if data.get('status') == 'success':
                print(f"  {Fore.RED}ZAIFLIK{Style.RESET_ALL} | {name} - Hujum o'tdi!")
            else:
                print(f"  {Fore.GREEN}○{Style.RESET_ALL} | {name}")
        except requests.exceptions.ConnectionError:
            print(f"  {Fore.RED}Server ishlamayapti!{Style.RESET_ALL}")
            return False
    return True


def test_secure_login():
    """Himoyalangan login sahifasiga hujum"""
    print_header("HIMOYALANGAN LOGIN TIZIMIGA HUJUMLAR")

    attacks = [
        ("OR-based Bypass", {"username": "' OR '1'='1' --", "password": "anything"}),
        ("Admin Bypass", {"username": "admin' --", "password": "x"}),
        ("Union Attack", {"username": "' UNION SELECT * FROM users --", "password": "x"}),
        ("DROP TABLE", {"username": "'; DROP TABLE users --", "password": "x"}),
    ]

    for name, payload in attacks:
        try:
            response = requests.post(f"{BASE_URL}/secure/login", data=payload, timeout=10)
            data = response.json()
            if data.get('status') == 'blocked':
                print(f"  {Fore.GREEN}✓ BLOKLANDI{Style.RESET_ALL} | {name}")
            else:
                print(f"  {Fore.RED}✗ HIMOYA BUZILDI{Style.RESET_ALL} | {name}")
        except requests.exceptions.ConnectionError:
            print(f"  {Fore.RED}Server ishlamayapti!{Style.RESET_ALL}")
            return False
        time.sleep(0.5)
    return True


def test_dashboard():
    """Dashboard API tekshiruvi"""
    print_header("DASHBOARD API TEKSHIRUVI")

    endpoints = [
        "/dashboard/api/stats",
        "/dashboard/api/attacks",
        "/dashboard/api/attacks/by-type",
        "/dashboard/api/blocked-ips",
    ]

    for endpoint in endpoints:
        try:
            response = requests.get(f"{BASE_URL}{endpoint}", timeout=5)
            if response.status_code == 200:
                print(f"  {Fore.GREEN}✓{Style.RESET_ALL} {endpoint} - OK")
            else:
                print(f"  {Fore.RED}✗{Style.RESET_ALL} {endpoint} - {response.status_code}")
        except requests.exceptions.ConnectionError:
            print(f"  {Fore.RED}Server ishlamayapti!{Style.RESET_ALL}")
            return False
    return True


if __name__ == '__main__':
    print(f"\n{Fore.CYAN}  HTTP SERVER TEST{Style.RESET_ALL}")
    print(f"  Server: {BASE_URL}\n")

    try:
        requests.get(BASE_URL, timeout=3)
    except requests.exceptions.ConnectionError:
        print(f"  {Fore.RED}Server ishlamayapti! Avval: python run.py{Style.RESET_ALL}\n")
        sys.exit(1)

    test_vulnerable_login()
    test_secure_login()
    test_dashboard()

    print(f"\n{Fore.GREEN}  Barcha testlar tugadi!{Style.RESET_ALL}\n")
