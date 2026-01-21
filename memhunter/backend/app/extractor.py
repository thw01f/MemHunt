import subprocess
import json
import os

def run_volatility_plugin(file_path: str, plugin: str) -> list:
    """
    Executes a Volatility 3 plugin using the JSON renderer and parses the output.
    """
    try:
        # Use local vol.py script from sibling directory
        vol_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '../../volatility3/vol.py'))
        command = ["python3", vol_path, "-f", file_path, "-r", "json", plugin]
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        return json.loads(result.stdout)
    except (subprocess.CalledProcessError, json.JSONDecodeError, FileNotFoundError) as e:
        print(f"[-] Error executing Volatility plugin '{plugin}': {e}")
        return []

def volatility_extraction(file_path: str) -> dict:
    """
    Performs actual Volatility 3 analysis on the provided memory dump.
    Returns a structured dictionary containing processes and network connections.
    """
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Memory dump file not found: {file_path}")

    print(f"[*] Starting Volatility 3 analysis on {file_path}...")
    
    # Extract Process List
    ps_data = run_volatility_plugin(file_path, "windows.pslist.PsList")
    processes = [
        {
            "pid": item.get("PID"),
            "name": item.get("ImageFileName"),
            "parent_pid": item.get("PPID")
        }
        for item in ps_data
    ]

    # Extract Network Connections
    net_data = run_volatility_plugin(file_path, "windows.netscan.NetScan")
    connections = [
        {
            "pid": item.get("PID"),
            "src_ip": item.get("LocalAddr"),
            "dst_ip": item.get("RemoteAddr"),
            "port": item.get("RemotePort")
        }
        for item in net_data
    ]

    return {
        "processes": processes,
        "connections": connections
    }
