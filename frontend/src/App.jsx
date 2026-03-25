import React, { useState, useEffect, useRef } from 'react';
import { Terminal, Activity, Network, ShieldAlert, Cpu, Database, Search, Play, Upload } from 'lucide-react';
import ForceGraph2D from 'react-force-graph-2d';
import axios from 'axios';

const API_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";

export default function MemHuntDashboard() {
  const [activeTab, setActiveTab] = useState('graph');
  const [graphMode, setGraphMode] = useState('all'); // 'all' or 'threats'
  const [selectedNode, setSelectedNode] = useState(null);
  
  const [file, setFile] = useState(null);
  const dumpIdRef = useRef(null);
  const [status, setStatus] = useState("System Initialized. Awaiting memory dump upload...");
  const [taskId, setTaskId] = useState(null);
  const [verdict, setVerdict] = useState(null);
  const [graphData, setGraphData] = useState({ nodes: [], links: [] });
  const [logs, setLogs] = useState(["> System Initialized.", "> Awaiting memory dump upload via FastAPI..."]);

  const addLog = (msg) => setLogs(prev => [...prev, `> ${msg}`]);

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

  return (
    <div className="flex h-screen bg-[#0D1117] text-[#c9d1d9] font-mono overflow-hidden">
      
      {/* LEFT SIDEBAR: Volatility Extractor Matrix */}
      <div className="w-80 border-r border-[#30363d] bg-[#161B22] flex flex-col shrink-0">
        <div className="p-4 border-b border-[#30363d]">
          <h1 className="text-xl font-bold text-cyan-400 flex items-center gap-2">
            <Cpu size={24} /> MemHunt
          </h1>
          <p className="text-xs text-gray-400 mt-1">AI Forensics & Malware Analysis</p>
        </div>
        
        <div className="p-4 flex-1 overflow-y-auto">
          {/* Data Ingestion */}
          <h2 className="text-xs font-bold text-gray-500 mb-3 uppercase tracking-wider">Target Ingestion</h2>
          <div className="mb-6 bg-[#0D1117] p-3 rounded border border-[#30363d] border-dashed text-center hover:bg-[#161B22] transition-colors">
            <label className="flex flex-col items-center cursor-pointer">
              <Upload size={20} className="mb-2 text-cyan-400" />
              <span className="text-[11px] font-semibold text-gray-400">{file ? file.name : "Select Memory Dump (.raw)"}</span>
              <input type="file" className="hidden" accept=".raw,.vmem,.img" onChange={(e) => setFile(e.target.files[0])} />
            </label>
          </div>

          <h2 className="text-xs font-bold text-gray-500 mb-3 uppercase tracking-wider">Hunt Profiles (Volatility 3)</h2>
          
          {/* Group 1 */}
          <div className="mb-4 bg-[#0D1117] p-3 rounded border border-[#30363d]">
            <div className="flex justify-between items-center mb-2">
              <span className="text-sm font-semibold flex items-center gap-2"><Activity size={16} className="text-cyan-400"/> Process Triage</span>
              <input type="checkbox" className="accent-cyan-400" defaultChecked />
            </div>
            <p className="text-[10px] text-gray-500">pslist, pstree, psscan</p>
          </div>

          {/* Group 2 */}
          <div className="mb-4 bg-[#0D1117] p-3 rounded border border-[#30363d]">
            <div className="flex justify-between items-center mb-2">
              <span className="text-sm font-semibold flex items-center gap-2"><Network size={16} className="text-cyan-400"/> Network Hunt</span>
              <input type="checkbox" className="accent-cyan-400" defaultChecked />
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
            className="w-full mt-4 bg-cyan-900/30 hover:bg-cyan-900/50 text-cyan-400 border border-cyan-800 p-2 rounded flex items-center justify-center gap-2 transition-all disabled:opacity-50 disabled:cursor-not-allowed text-sm"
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
             <div className="w-full h-full flex items-center justify-center bg-[#0a0a0a]">
                <p className="text-gray-600 animate-pulse text-sm">Super Timeline View Loading...</p>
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
          
          <div className="bg-[#0D1117] p-3 rounded border border-[#30363d]">
             <h3 className="text-xs text-gray-400 mb-2 border-b border-[#30363d] pb-1 flex items-center justify-between">
                Live YARA Scanner <Terminal size={12}/>
             </h3>
             <textarea className="w-full h-24 bg-black border border-[#30363d] rounded p-2 text-[10px] text-green-400 resize-none font-mono focus:outline-none focus:border-cyan-500" placeholder="rule custom_yara { ... }"></textarea>
             <button className="w-full mt-2 bg-[#30363d] hover:bg-gray-600 text-xs py-1 rounded border border-gray-600 transition-colors text-gray-300">Scan Memory Segment</button>
          </div>
        </div>
      </div>
      
    </div>
  );
}
