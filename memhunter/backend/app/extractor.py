import random
import json

def mock_volatility_extraction(file_path: str):
    """
    Simulates Volatility 3 extraction. 
    Returns a JSON structure with processes and network connections.
    """
    print(f"[*] Simulating Volatility 3 analysis on {file_path}...")
    
    # Generate mock processes
    processes = []
    # Core system processes
    system_procs = [
        {"pid": 4, "name": "System", "parent_pid": 0},
        {"pid": 300, "name": "smss.exe", "parent_pid": 4},
        {"pid": 400, "name": "csrss.exe", "parent_pid": 300},
        {"pid": 500, "name": "wininit.exe", "parent_pid": 300},
        {"pid": 600, "name": "services.exe", "parent_pid": 500},
        {"pid": 700, "name": "lsass.exe", "parent_pid": 500},
        {"pid": 800, "name": "svchost.exe", "parent_pid": 600},
        {"pid": 1200, "name": "explorer.exe", "parent_pid": 1100} # User init
    ]
    processes.extend(system_procs)
    
    # Random normal processes
    for i in range(5):
        pid = 2000 + i*100
        processes.append({
            "pid": pid,
            "name": "chrome.exe",
            "parent_pid": 1200
        })

    # Malicious process (Fileless malware simulation)
    mal_pid = 6666
    processes.append({
        "pid": mal_pid,
        "name": "powershell.exe", 
        "parent_pid": 1200 # Spawned by explorer (suspicious but possible)
    })
    
    # Generate mock network connections
    connections = []
    # Legitimate connections
    connections.append({"pid": 2000, "src_ip": "192.168.1.10", "dst_ip": "172.217.16.142", "port": 443}) # Google
    connections.append({"pid": 800, "src_ip": "192.168.1.10", "dst_ip": "13.107.4.50", "port": 443}) # MS Update

    # Malicious connection (C2)
    connections.append({"pid": mal_pid, "src_ip": "192.168.1.10", "dst_ip": "45.33.2.1", "port": 4444})

    return {
        "processes": processes,
        "connections": connections
    }
