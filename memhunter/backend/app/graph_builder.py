import torch
from torch_geometric.data import HeteroData
import networkx as nx

def json_to_hetero_data(json_data):
    """
    Converts extracted JSON to a PyTorch HeteroData object.
    
    Nodes:
    - process (Features: [One-Hot encoding of 'known' names for MVP])
    - network (Features: [Dummy feature for IP])

    Edges:
    - (process, creates, process)
    - (process, connects, network)
    """
    data = HeteroData()
    
    processes = json_data['processes']
    connections = json_data['connections']
    
    # 1. Map entities to global IDs
    pid_to_idx = {p['pid']: i for i, p in enumerate(processes)}
    
    # Identify unique IPs
    unique_ips = set()
    for c in connections:
        unique_ips.add(c['dst_ip'])
    
    ip_to_idx = {ip: i for i, ip in enumerate(unique_ips)}
    
    # 2. Node Features
    # PROCESSES: Simple feature - is it a system process? (Mock heuristic)
    # real world: Entropy, handle count, etc.
    process_feats = []
    known_sys_procs = ["System", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "explorer.exe"]
    
    for p in processes:
        is_sys = 1.0 if p['name'] in known_sys_procs else 0.0
        # Dummy embedding size 16
        feat = [is_sys] + [0.0] * 15 
        process_feats.append(feat)
        
    data['process'].x = torch.tensor(process_feats, dtype=torch.float)
    
    # NETWORK: Dummy features
    network_feats = []
    for _ in range(len(unique_ips)):
        network_feats.append([1.0] * 16) # Placeholder
    
    if len(network_feats) > 0:
        data['network'].x = torch.tensor(network_feats, dtype=torch.float)
    else:
        # Handle case with no network connections
        data['network'].x = torch.zeros((0, 16), dtype=torch.float)

    # 3. Edges
    # Process-Creates-Process
    src_creates = []
    dst_creates = []
    for p in processes:
        if p['parent_pid'] in pid_to_idx:
            src = pid_to_idx[p['parent_pid']]
            dst = pid_to_idx[p['pid']]
            src_creates.append(src)
            dst_creates.append(dst)
            
    if src_creates:
        data['process', 'creates', 'process'].edge_index = torch.tensor([src_creates, dst_creates], dtype=torch.long)
    else:
        data['process', 'creates', 'process'].edge_index = torch.empty((2, 0), dtype=torch.long)

    # Process-Connects-Network
    src_connects = []
    dst_connects = []
    for c in connections:
        if c['pid'] in pid_to_idx and c['dst_ip'] in ip_to_idx:
            src = pid_to_idx[c['pid']]
            dst = ip_to_idx[c['dst_ip']]
            src_connects.append(src)
            dst_connects.append(dst)
            
    if src_connects:
        data['process', 'connects', 'network'].edge_index = torch.tensor([src_connects, dst_connects], dtype=torch.long)
    else:
        data['process', 'connects', 'network'].edge_index = torch.empty((2, 0), dtype=torch.long)

    # Provide metadata for mapping back results
    data.metadata_map = {
        'pid_to_idx': pid_to_idx,
        'ip_to_idx': ip_to_idx,
        'processes': processes
    }

    return data
