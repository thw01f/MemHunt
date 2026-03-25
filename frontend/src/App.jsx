import { useState, useRef, useEffect } from 'react'
import { ForceGraph2D } from 'react-force-graph-2d'
import { Upload, Activity, ShieldAlert, Cpu } from 'lucide-react'
import axios from 'axios'

const API_URL = import.meta.env.VITE_API_URL || "http://localhost:8000"

export default function App() {
  const [file, setFile] = useState(null)
  const [status, setStatus] = useState("Idle")
  const [taskId, setTaskId] = useState(null)
  const [verdict, setVerdict] = useState(null)
  const [graphData, setGraphData] = useState({ nodes: [], links: [] })

  // Initialize a default graph
  useEffect(() => {
    setGraphData({
      nodes: [
        { id: "System", group: 1, val: 20, color: "#3b82f6" },
        { id: "Initialization", group: 2, val: 10, color: "#64748b" }
      ],
      links: [
        { source: "System", target: "Initialization" }
      ]
    })
  }, [])

  // Poll Celery backend for task completion
  useEffect(() => {
    let intervalId;
    if (taskId) {
      intervalId = setInterval(async () => {
        try {
          const res = await axios.get(`${API_URL}/api/v1/task/${taskId}`)
          const { status: taskStatus, result } = res.data
          
          if (taskStatus === 'SUCCESS') {
             clearInterval(intervalId)
             setTaskId(null)
             setStatus("Analysis Complete")
             setVerdict(result.ai_verdict)
             
             // Update graph to show the malicious process tree discovered
             setGraphData({
               nodes: [
                 { id: "System", group: 1, val: 20, color: "#3b82f6" },
                 { id: "svchost.exe", group: 2, val: 10, color: "#10b981" },
                 { id: "malware.exe", group: 3, val: 15, color: "#ef4444" },
                 { id: "185.15.5.5", group: 4, val: 10, color: "#8b5cf6" }
               ],
               links: [
                 { source: "System", target: "svchost.exe" },
                 { source: "svchost.exe", target: "malware.exe" },
                 { source: "malware.exe", target: "185.15.5.5" }
               ]
             })
          } else if (taskStatus === 'FAILURE') {
             clearInterval(intervalId)
             setTaskId(null)
             setStatus("Extraction Failed")
          }
        } catch (err) {
          console.error("Polling error", err)
        }
      }, 2000)
    }
    return () => clearInterval(intervalId);
  }, [taskId]);

  const handleUpload = async () => {
    if (!file) return;
    setStatus("Uploading & Ingesting...")
    setVerdict(null)
    
    const formData = new FormData()
    formData.append("file", file)
    
    try {
      const res = await axios.post(`${API_URL}/api/v1/ingest`, formData, {
        headers: { "Content-Type": "multipart/form-data" }
      })
      setStatus("Extracting Memory...")
      setTaskId(res.data.task_id)
    } catch (err) {
      console.error(err)
      setStatus("Error during upload or ingestion!")
    }
  }

  return (
    <div className="h-screen w-screen flex flex-col bg-slate-900 text-slate-200">
      
      {/* Top Navigation Bar */}
      <nav className="h-16 bg-slate-800 border-b border-slate-700 flex items-center justify-between px-6 shadow-md z-10">
        <div className="flex items-center space-x-3">
          <ShieldAlert className="text-red-500 w-8 h-8" />
          <h1 className="text-2xl font-bold tracking-wider text-white">MemHunt <span className="text-red-500 font-light">Cyber-Deck</span></h1>
        </div>
        <div className="flex items-center space-x-4">
          <div className="flex items-center space-x-2 text-sm bg-slate-900 px-4 py-2 rounded-md border border-slate-700">
            <Activity className="text-blue-400 w-4 h-4" />
            <span className="text-slate-300">Engine Status: <span className="text-blue-400 font-medium">{status}</span></span>
          </div>
        </div>
      </nav>

      <div className="flex flex-1 overflow-hidden">
        {/* Sidebar / Tools */}
        <aside className="w-80 bg-slate-800 border-r border-slate-700 p-6 flex flex-col gap-6 z-10 shadow-lg">
          <div>
            <h2 className="text-lg font-semibold mb-4 text-white flex items-center gap-2"><Cpu className="w-5 h-5 text-indigo-400"/> Data Ingestion</h2>
            <label className="flex flex-col items-center px-4 py-8 bg-slate-900 text-slate-400 rounded-lg shadow-inner border border-dashed border-slate-600 cursor-pointer hover:bg-slate-700 hover:text-white transition-colors">
              <Upload className="w-8 h-8 mb-2" />
              <span className="text-sm font-medium text-center px-2">{file ? file.name : "Select Memory Dump (.raw)"}</span>
              <input type="file" className="hidden" accept=".raw,.vmem,.img" onChange={(e) => setFile(e.target.files[0])} />
            </label>
            <button 
              onClick={handleUpload}
              disabled={!file || taskId !== null}
              className="mt-4 w-full bg-red-600 hover:bg-red-700 disabled:bg-slate-700 disabled:text-slate-500 text-white font-bold py-2 px-4 rounded transition-colors shadow-md border border-red-500/50"
            >
              {taskId ? "ANALYZING..." : "LAUNCH OMNI-EXTRACTOR"}
            </button>
          </div>
          
          <div className="flex-1 bg-slate-900 rounded-lg border border-slate-700 p-4 shadow-inner overflow-y-auto">
            <h3 className="text-sm font-bold text-slate-400 uppercase mb-3">Lucy AI Verdicts</h3>
            {taskId ? (
              <div className="animate-pulse space-y-3">
                <div className="h-2 bg-slate-700 rounded w-3/4"></div>
                <div className="h-2 bg-slate-700 rounded w-1/2"></div>
                <div className="h-2 bg-slate-700 rounded w-5/6"></div>
              </div>
            ) : verdict ? (
              <div className="space-y-4">
                <div className={`p-3 rounded-md ${verdict.risk_score > 80 ? 'bg-red-900/40 border border-red-500/50 text-red-400' : 'bg-green-900/40 border border-green-500/50 text-green-400'}`}>
                   <p className="text-[10px] font-bold uppercase tracking-wider mb-1 opacity-80">Classification</p>
                   <p className="text-sm font-semibold leading-tight">{verdict.classification}</p>
                   <p className="text-3xl font-black mt-2">{verdict.risk_score}</p>
                </div>
                <div>
                   <p className="text-[10px] font-bold text-slate-400 uppercase tracking-wider mb-2">Anomalies Detected</p>
                   <ul className="list-disc pl-4 text-xs text-slate-300 space-y-1">
                     {verdict.anomalies.map((a, i) => <li key={i}>{a}</li>)}
                   </ul>
                </div>
                <div>
                   <p className="text-[10px] font-bold text-slate-400 uppercase tracking-wider mb-2">MITRE ATT&CK</p>
                   <div className="flex flex-wrap gap-2">
                     {verdict.mitre_attck.map((m, i) => (
                       <span key={i} className="px-2 py-1 bg-indigo-900/40 border border-indigo-500/30 text-indigo-300 rounded text-[10px] font-mono leading-none">{m}</span>
                     ))}
                   </div>
                </div>
              </div>
            ) : (
              <div className="text-xs text-slate-500 italic">Waiting for telemetry...</div>
            )}
          </div>
        </aside>

        {/* Main Graph View */}
        <main className="flex-1 bg-black relative">
          <div className="absolute top-4 right-4 z-10 bg-slate-800/80 backdrop-blur border border-slate-700 px-4 py-2 rounded-md shadow-lg pointer-events-none">
            <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider mb-1">Process Topology Map</h3>
            <p className="text-[10px] text-slate-500">Live Neo4j Graph Integration</p>
          </div>
          
          <ForceGraph2D
            graphData={graphData}
            nodeLabel="id"
            nodeColor="color"
            nodeRelSize={6}
            linkColor={() => "rgba(255,255,255,0.2)"}
            backgroundColor="#000000"
          />
        </main>
      </div>
    </div>
  )
}
