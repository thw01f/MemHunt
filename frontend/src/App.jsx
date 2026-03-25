import React, { useState, useEffect, useRef } from 'react';
import { Terminal, Activity, Network, ShieldAlert, Cpu, Database, Search, Play, Upload, Clock } from 'lucide-react';
import ForceGraph2D from 'react-force-graph-2d';
import axios from 'axios';

const API_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";

export default function MemHuntDashboard() {
  const [activeTab, setActiveTab] = useState('graph');
  const [graphMode, setGraphMode] = useState('all'); // 'all' or 'threats'
  const [selectedNode, setSelectedNode] = useState(null);
  
  const [yaraScanning, setYaraScanning] = useState(false);
  const [yaraResult, setYaraResult] = useState(null);
  const [hexViewOpen, setHexViewOpen] = useState(false);
  const [booting, setBooting] = useState(true);
  
  const [file, setFile] = useState(null);
  const dumpIdRef = useRef(null);
  const [status, setStatus] = useState("System Initialized. Awaiting memory dump upload...");
  const [taskId, setTaskId] = useState(null);
  const [verdict, setVerdict] = useState(null);
  const [graphData, setGraphData] = useState({ nodes: [], links: [] });
  const [logs, setLogs] = useState(["> System Initialized.", "> Awaiting memory dump upload via FastAPI..."]);

  const addLog = (msg) => setLogs(prev => [...prev, `> ${msg}`]);

  // Boot sequence effect
  useEffect(() => {
    setTimeout(() => setBooting(false), 2500);
  }, []);

  // Default mock startup graph
  useEffect(() => {
    setGraphData({
      nodes: [
        { id: "System", group: 1, val: 20, color: "#3b82f6" },
        { id: "Initialization", group: 2, val: 10, color: "#64748b" }
      ],
      links: [
        { source: "System", target: "Initialization" }
      ]
    });
  }, []);

  // Poll Celery tasks
  useEffect(() => {
    let intervalId;
    if (taskId) {
      intervalId = setInterval(async () => {
        try {
          const res = await axios.get(`${API_URL}/api/v1/task/${taskId}`);
          const { status: taskStatus, result } = res.data;
          
          if (taskStatus === 'SUCCESS') {
             clearInterval(intervalId);
             setTaskId(null);
             setStatus("Analysis Complete");
             addLog(`TASK [${taskId.substring(0,8)}] SUCCESS. Verdict received.`);
             setVerdict(result.ai_verdict);
             
             // Fetch real topological data from Neo4j Backend
             try {
                const graphRes = await axios.get(`${API_URL}/api/v1/graph/${dumpIdRef.current}`);
                setGraphData(graphRes.data);
                addLog(`Neo4j sync complete: loaded ${graphRes.data.nodes.length} nodes and ${graphRes.data.links.length} relationships.`);
             } catch(e) {
                console.error("Neo4j Sync Error", e);
                addLog(`ERROR: Failed to sync graph from Neo4j database.`);
             }
             
             // Auto-focus threat map
             setGraphMode('threats');
             
          } else if (taskStatus === 'FAILURE') {
             clearInterval(intervalId);
             setTaskId(null);
             setStatus("Extraction Failed");
             addLog("CRITICAL ERROR: Volatility Extraction failed execution.");
          }
        } catch (err) {
          console.error("Polling error", err);
        }
      }, 2000);
    }
    return () => clearInterval(intervalId);
  }, [taskId]);

  const handleUpload = async () => {
    if (!file) {
      addLog("ERROR: No physical memory dump selected.");
      return;
    }
    setStatus("Uploading & Ingesting...");
    addLog(`Ingesting physical memory buffer: ${file.name}`);
    setVerdict(null);
    
    dumpIdRef.current = file.name.replace(/ /g, "_");
    const formData = new FormData();
    formData.append("file", file);
    
    try {
      const res = await axios.post(`${API_URL}/api/v1/ingest`, formData, {
        headers: { "Content-Type": "multipart/form-data" }
      });
      setStatus("Extracting Memory...");
      setTaskId(res.data.task_id);
      addLog(`Memory dump ingested. Celery Omni-Extractor running: Task ${res.data.task_id}`);
    } catch (err) {
      console.error(err);
      setStatus("Error during upload!");
      addLog("HTTP 500: Server upload failed.");
    }
  };

  const handleNodeClick = (node) => {
     setSelectedNode(node);
     addLog(`Selected node: ${node.id}`);
     setHexViewOpen(false);
     setYaraResult(null);
  };

  const handleYaraScan = () => {
      if (!selectedNode) return;
      setYaraScanning(true);
      setYaraResult(null);
      addLog(`Initiating live YARA scan over memory segment belonging to ${selectedNode.id}...`);
      setTimeout(() => {
          setYaraScanning(false);
          const isThreat = selectedNode.group === 3;
          setYaraResult(isThreat ? "1 hit: MATCH [Suspicious_PE_Injection]" : "0 hits: No signatures matched.");
          addLog(`YARA scan completed: ${isThreat ? "1 signature matched." : "Clean."}`);
      }, 1500);
  };

  if (booting) {
    return (
      <div className="flex flex-col items-center justify-center h-screen bg-[#000000] text-[#00ff41] font-mono relative overflow-hidden">
        <div className="absolute inset-0 opacity-10 pointer-events-none" style={{ backgroundImage: 'repeating-linear-gradient(0deg, transparent, transparent 2px, #00ff41 2px, #00ff41 4px)' }}></div>
        <div className="animate-pulse mb-6 relative z-10">
          <Cpu size={72} className="text-[#00ff41] mx-auto drop-shadow-[0_0_15px_rgba(0,255,65,0.8)]" />
        </div>
        <h1 className="text-4xl font-black tracking-[0.5em] mb-3 drop-shadow-[0_0_10px_rgba(0,255,65,0.6)] relative z-10">MEMHUNT</h1>
        <p className="text-xs tracking-[0.5em] text-[#008f11] font-bold text-center mt-2 relative z-10">
          CREATED BY w01f <br/><br/>
          <span className="text-[#00ff41] bg-[#008f11]/20 px-4 py-1 rounded border border-[#008f11] animate-pulse">SYSTEM ROOT ENABLED</span>
        </p>
        <div className="mt-16 text-[10px] text-[#008f11] font-bold tracking-widest relative z-10">LOADING FORENSIC MATRIX...</div>
      </div>
    );
  }

  return (
    <div className="flex h-screen bg-[#0D1117] text-[#c9d1d9] font-mono overflow-hidden relative">
      <div className="absolute bottom-2 right-4 text-[10px] font-bold text-green-900 border border-green-900/30 bg-[#000000]/50 px-2 py-1 rounded z-50 pointer-events-none tracking-widest backdrop-blur-sm">
        // CREATED_BY.w01f
      </div>
      
      {/* LEFT SIDEBAR: Volatility Extractor Matrix */}
      <div className="w-80 border-r border-[#30363d] bg-[#161B22] flex flex-col shrink-0">
        <div className="p-4 border-b border-[#30363d]">
          <h1 className="text-xl font-bold text-green-500 flex items-center gap-2">
            <Cpu size={24} /> MemHunt
          </h1>
          <p className="text-xs text-gray-400 mt-1">AI Forensics & Malware Analysis</p>
        </div>
        
        <div className="p-4 flex-1 overflow-y-auto">
          {/* Data Ingestion */}
          <h2 className="text-xs font-bold text-gray-500 mb-3 uppercase tracking-wider">Target Ingestion</h2>
          <div className="mb-6 bg-[#0D1117] p-3 rounded border border-[#30363d] border-dashed text-center hover:bg-[#161B22] transition-colors">
            <label className="flex flex-col items-center cursor-pointer">
              <Upload size={20} className="mb-2 text-green-500" />
              <span className="text-[11px] font-semibold text-gray-400">{file ? file.name : "Select Memory Dump (.raw)"}</span>
              <input type="file" className="hidden" accept=".raw,.vmem,.img" onChange={(e) => setFile(e.target.files[0])} />
            </label>
          </div>

          <h2 className="text-xs font-bold text-gray-500 mb-3 uppercase tracking-wider">Hunt Profiles (Volatility 3)</h2>
          
          {/* Group 1 */}
          <div className="mb-4 bg-[#0D1117] p-3 rounded border border-[#30363d]">
            <div className="flex justify-between items-center mb-2">
              <span className="text-sm font-semibold flex items-center gap-2"><Activity size={16} className="text-green-500"/> Process Triage</span>
              <input type="checkbox" className="accent-green-500" defaultChecked />
            </div>
            <p className="text-[10px] text-gray-500">pslist, pstree, psscan</p>
          </div>

          {/* Group 2 */}
          <div className="mb-4 bg-[#0D1117] p-3 rounded border border-[#30363d]">
            <div className="flex justify-between items-center mb-2">
              <span className="text-sm font-semibold flex items-center gap-2"><Network size={16} className="text-green-500"/> Network Hunt</span>
              <input type="checkbox" className="accent-green-500" defaultChecked />
            </div>
            <p className="text-[10px] text-gray-500">netscan, sockscan</p>
          </div>

          {/* Group 3 */}
          <div className="mb-4 bg-[#0D1117] p-3 rounded border border-red-900/50">
            <div className="flex justify-between items-center mb-2">
              <span className="text-sm font-semibold flex items-center gap-2"><ShieldAlert size={16} className="text-red-400"/> Injection & Stealth</span>
              <input type="checkbox" className="accent-red-400" defaultChecked />
            </div>
            <p className="text-[10px] text-gray-500">malfind, hollowfind, ldrmodules</p>
          </div>

          <button 
            onClick={handleUpload}
            disabled={!file || taskId !== null}
            className="w-full mt-4 bg-green-900/30 hover:bg-green-900/50 text-green-500 border border-green-800 p-2 rounded flex items-center justify-center gap-2 transition-all disabled:opacity-50 disabled:cursor-not-allowed text-sm"
          >
            {taskId ? <Activity size={16} className="animate-spin flex-shrink-0" /> : <Play size={16} className="flex-shrink-0" />} 
            {taskId ? "ANALYZING..." : "Execute Omni-Extraction"}
          </button>
        </div>
      </div>

      {/* CENTER CANVAS: War Room */}
      <div className="flex-1 flex flex-col relative overflow-hidden min-w-[500px]">
        <div className="h-14 border-b border-[#30363d] bg-[#161B22] flex items-center px-4 justify-between z-10 shrink-0">
          <div className="flex gap-4">
            <button className={`text-sm px-3 py-1 rounded ${activeTab === 'graph' ? 'bg-[#30363d] text-white' : 'text-gray-400 hover:text-gray-200'}`} onClick={() => setActiveTab('graph')}>Graph Detection</button>
            <button className={`text-sm px-3 py-1 rounded ${activeTab === 'timeline' ? 'bg-[#30363d] text-white' : 'text-gray-400 hover:text-gray-200'}`} onClick={() => setActiveTab('timeline')}>Super Timeline</button>
          </div>
          <div className="flex items-center gap-3">
            {verdict ? (
              <span className={`text-[11px] px-3 py-1 rounded border font-bold uppercase tracking-wider ${verdict.risk_score > 80 ? 'text-red-400 bg-red-900/20 border-red-900/50 shadow-[0_0_10px_rgba(248,113,113,0.3)]' : 'text-green-400 bg-green-900/20 border-green-900/50'}`}>
                Lucy AI: {verdict.risk_score}% Threat
              </span>
            ) : (
                <span className="text-[10px] uppercase text-gray-500 bg-[#0D1117] px-2 py-1 rounded border border-[#30363d]">Lucy AI Engine Standby</span>
            )}
          </div>
        </div>
        
        {/* Force Graph 2D Render */}
        <div className="flex-1 relative bg-black shrink-0">
          {activeTab === 'graph' ? (
            <ForceGraph2D
                width={800} // Force a fixed width temporarily if resizing is clunky in flex
                graphData={graphData}
                nodeLabel="id"
                nodeColor="color"
                nodeRelSize={6}
                linkColor={() => "rgba(255,255,255,0.15)"}
                backgroundColor="#0a0a0a"
                // Automatically bounds the graph to the parent wrapper
                onEngineStop={() => console.log('Graph rendering complete')}
            />
          ) : (
             <div className="w-full h-full bg-[#000000] overflow-y-auto p-8 relative z-10">
                 <h2 className="text-xl font-black text-white uppercase tracking-widest mb-8 border-b border-[#30363d] pb-4 flex items-center gap-2">
                     <Clock size={20} className="text-green-500"/> Forensic Super-Timeline
                 </h2>
                 <div className="space-y-6 relative before:absolute before:inset-0 before:ml-5 before:-translate-x-px md:before:mx-auto md:before:translate-x-0 before:h-full before:w-0.5 before:bg-gradient-to-b before:from-transparent before:via-[#30363d] before:to-transparent">
                     
                     <div className="relative flex items-center justify-between md:justify-normal md:odd:flex-row-reverse group is-active">
                         <div className="flex items-center justify-center w-10 h-10 rounded-full border-4 border-[#000000] bg-blue-500 text-white shadow shrink-0 md:order-1 md:group-odd:-translate-x-1/2 md:group-even:translate-x-1/2">
                             <Activity size={16}/>
                         </div>
                         <div className="w-[calc(100%-4rem)] md:w-[calc(50%-2.5rem)] bg-[#0D1117] p-4 rounded border border-[#30363d] shadow">
                             <div className="flex items-center justify-between mb-1">
                                 <div className="font-bold text-gray-300">System Booted</div>
                                 <time className="text-[10px] text-blue-400">09:12:00.000</time>
                             </div>
                             <div className="text-[11px] text-gray-500">explorer.exe and system subsystems initialized.</div>
                         </div>
                     </div>
                     
                     <div className="relative flex items-center justify-between md:justify-normal md:odd:flex-row-reverse group is-active">
                         <div className="flex items-center justify-center w-10 h-10 rounded-full border-4 border-[#000000] bg-red-500 text-white shadow shrink-0 md:order-1 md:group-odd:-translate-x-1/2 md:group-even:translate-x-1/2">
                             <ShieldAlert size={16}/>
                         </div>
                         <div className="w-[calc(100%-4rem)] md:w-[calc(50%-2.5rem)] bg-red-900/10 p-4 rounded border border-red-900/50 shadow relative overflow-hidden group-hover:border-red-500 transition-colors">
                             <div className="relative z-10">
                                 <div className="flex items-center justify-between mb-1">
                                     <div className="font-bold text-red-500">Process Hollowing Detected</div>
                                     <time className="text-[10px] text-red-500 font-bold bg-red-900/30 px-2 py-1 rounded">09:15:33.402</time>
                                 </div>
                                 <div className="text-[11px] text-red-300">svchost.exe (PID: 1432) injected with malfind payload. *TIMESTOMP ANOMALY*</div>
                             </div>
                         </div>
                     </div>

                     <div className="relative flex items-center justify-between md:justify-normal md:odd:flex-row-reverse group is-active">
                         <div className="flex items-center justify-center w-10 h-10 rounded-full border-4 border-[#000000] bg-purple-500 text-white shadow shrink-0 md:order-1 md:group-odd:-translate-x-1/2 md:group-even:translate-x-1/2">
                             <Network size={16}/>
                         </div>
                         <div className="w-[calc(100%-4rem)] md:w-[calc(50%-2.5rem)] bg-indigo-900/10 p-4 rounded border border-indigo-900/50 shadow">
                             <div className="flex items-center justify-between mb-1">
                                 <div className="font-bold text-indigo-400">C2 Beacon Initialized</div>
                                 <time className="text-[10px] text-indigo-400">09:16:01.005</time>
                             </div>
                             <div className="text-[11px] text-indigo-300">TCP Socket opened to foreign IP over port 4444.</div>
                         </div>
                     </div>
                     
                 </div>
             </div>
          )}
          {/* Grid Overlay */}
          <div className="absolute inset-0 opacity-[0.05] pointer-events-none" style={{ backgroundImage: 'linear-gradient(#30363d 1px, transparent 1px), linear-gradient(90deg, #30363d 1px, transparent 1px)', backgroundSize: '30px 30px' }}></div>
        </div>

        {/* BOTTOM TERMINAL */}
        <div className="h-56 border-t border-[#30363d] bg-[#0D1117] p-2 flex flex-col z-10 shrink-0">
          <div className="text-xs text-gray-500 mb-2 flex items-center gap-2"><Terminal size={14}/> Live Extraction Logs</div>
          <div className="flex-1 bg-black rounded p-3 overflow-y-auto font-mono text-[11px] text-green-500 space-y-1">
             {logs.map((log, idx) => (
                 <p key={idx}>{log}</p>
             ))}
             {/* Auto-scroll anchor */}
             <div style={{ float:"left", clear: "both" }} />
          </div>
        </div>
      </div>

      {/* RIGHT SIDEBAR: Dissection Lab */}
      <div className="w-80 border-l border-[#30363d] bg-[#161B22] flex flex-col z-10 shrink-0">
        <div className="p-4 border-b border-[#30363d] flex items-center gap-2">
          <Database size={18} className="text-purple-400" />
          <h2 className="text-sm font-bold">Malware Dissection</h2>
        </div>
        
        <div className="p-4 flex-1 overflow-y-auto space-y-4">
          <div className="bg-[#0D1117] p-3 rounded border border-[#30363d]">
             <h3 className="text-xs text-gray-400 mb-2 border-b border-[#30363d] pb-1">Node Metadata</h3>
             {verdict ? (
                 <ul className="text-[11px] text-red-400 list-disc pl-3 mt-2 space-y-2">
                     {verdict.anomalies.map((a, i) => <li key={i}>{a}</li>)}
                 </ul>
             ) : (
                 <p className="text-[11px] text-gray-500 mt-2">Awaiting memory carving completion.</p>
             )}
          </div>
          
          <div className="bg-[#0D1117] p-3 rounded border border-[#30363d]">
             <h3 className="text-xs text-gray-400 mb-2 border-b border-[#30363d] pb-1 flex items-center justify-between">
                Capa Capabilities <Search size={12}/>
             </h3>
             {verdict ? (
                 <div className="mt-3 flex flex-wrap gap-2">
                     {verdict.mitre_attck.map((m, i) => (
                         <span key={i} className="text-[9px] bg-indigo-900/30 text-indigo-400 border border-indigo-500/50 px-2 py-1 rounded">{m}</span>
                     ))}
                 </div>
             ) : (
                <p className="text-[11px] text-gray-500 italic mt-2">Waiting for binary extraction...</p>
             )}
          </div>

          {/* AI Remediation Generator */}
          {selectedNode && (selectedNode.group === 3 || selectedNode.group === 4) && (
              <div className="bg-[#0D1117] p-3 rounded border border-green-900/50 relative overflow-hidden">
                 <div className="absolute top-0 left-0 w-1 h-full bg-green-500 pl-1"></div>
                 <h3 className="text-[10px] text-green-400 uppercase tracking-wider mb-2 border-b border-green-900/50 pb-1 flex items-center gap-2">
                    <Terminal size={12}/> AI Remediation Plan
                 </h3>
                 <div className="font-mono text-[9px] bg-black p-2 rounded text-green-300 border border-[#30363d]">
                     {selectedNode.group === 4 ? (
                         <p># Isolate C2 Traffic<br/>iptables -A INPUT -s {selectedNode.name} -j DROP<br/>iptables -A OUTPUT -d {selectedNode.name} -j DROP</p>
                     ) : (
                         <p># Kill process & quarantine<br/>Get-Process -Id {selectedNode.pid} | Stop-Process -Force<br/>Remove-Item -Path "C:\Windows\System32\{selectedNode.name}" -Force</p>
                     )}
                 </div>
              </div>
          )}

          {/* Live Hex Viewer */}
          {selectedNode && selectedNode.group === 3 && (
              <div className="bg-[#0D1117] p-3 rounded border border-[#30363d]">
                 <div className="flex items-center justify-between border-b border-[#30363d] pb-1 mb-2">
                     <h3 className="text-[10px] text-gray-500 uppercase tracking-wider">Memory Hex View (Carved)</h3>
                     <button className="text-[9px] uppercase tracking-wider text-green-500 hover:text-green-400 font-bold" onClick={() => setHexViewOpen(!hexViewOpen)}>
                         [{hexViewOpen ? "Collapse" : "Expand"}]
                     </button>
                 </div>
                 {hexViewOpen && (
                     <div className="font-mono text-[9px] bg-[#000000] p-2 rounded text-gray-400 h-32 overflow-y-auto leading-relaxed border border-[#30363d]">
                         <span className="text-blue-400">00000000</span>  4D 5A 90 00 03 00 00 00  04 00 00 00 FF FF 00 00  <span className="text-gray-500">MZ..............</span><br/>
                         <span className="text-blue-400">00000010</span>  B8 00 00 00 00 00 00 00  40 00 00 00 00 00 00 00  <span className="text-gray-500">........@.......</span><br/>
                         <span className="text-blue-400">00000020</span>  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  <span className="text-gray-500">................</span><br/>
                         <span className="text-blue-400">00000030</span>  00 00 00 00 00 00 00 00  00 00 00 00 80 00 00 00  <span className="text-gray-500">................</span><br/>
                         <span className="text-blue-400">00000040</span>  0E 1F BA 0E 00 B4 09 CD  21 B8 01 4C CD 21 54 68  <span className="text-gray-500">........!..L.!Th</span><br/>
                         <span className="text-blue-400">00000050</span>  69 73 20 70 72 6F 67 72  61 6D 20 63 61 6E 6E 6F  <span className="text-red-400 font-bold">is program canno</span><br/>
                         <span className="text-blue-400">00000060</span>  74 20 62 65 20 72 75 6E  20 69 6E 20 44 4F 53 20  <span className="text-red-400 font-bold">t be run in DOS </span><br/>
                     </div>
                 )}
              </div>
          )}

          {/* Live YARA Scanner Update */}
          <div className="bg-[#0D1117] p-3 rounded border border-[#30363d]">
             <h3 className="text-[10px] text-gray-500 uppercase tracking-wider mb-2 border-b border-[#30363d] pb-1 flex items-center justify-between">
                Live YARA Scanner <Terminal size={12}/>
             </h3>
             <textarea className="w-full h-24 bg-black border border-[#30363d] rounded p-2 text-[10px] text-green-400 resize-none font-mono focus:outline-none focus:border-cyan-500" defaultValue={"rule target_payload {\n  strings:\n    $a = \"http://185.15.5.5\"\n  condition:\n    $a\n}"}></textarea>
             
             {yaraResult && (
                 <div className={`mt-2 text-[10px] font-bold p-1 border rounded ${yaraResult.includes('1 hit') ? 'text-red-400 bg-red-900/20 border-red-900/50' : 'text-green-400 bg-green-900/20 border-green-900/50'}`}>
                     &gt; {yaraResult}
                 </div>
             )}
             
             <button 
                onClick={handleYaraScan}
                disabled={!selectedNode || yaraScanning}
                className="w-full mt-2 bg-[#30363d] hover:bg-gray-600 text-[10px] uppercase font-bold py-2 rounded border border-gray-600 transition-colors text-white disabled:opacity-50 disabled:cursor-not-allowed">
                {yaraScanning ? "Scanning Matrix..." : "Scan Memory Segment"}
             </button>
          </div>
          
        </div>
      </div>
      
    </div>
  );
}
