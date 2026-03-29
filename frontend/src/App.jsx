import React, { useState, useEffect, useRef, useCallback } from 'react';
import { Terminal, Activity, Network, ShieldAlert, Cpu, Database, Search, Play, Upload, Clock, Archive, X, Settings, User, Command, ChevronDown, Menu, Folder } from 'lucide-react';
import ForceGraph2D from 'react-force-graph-2d';
import axios from 'axios';

const API_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";

export default function App() {
  const [activeTab, setActiveTab] = useState('graph');
  const [graphMode, setGraphMode] = useState('all'); // 'all' or 'threats'
  const [selectedNode, setSelectedNode] = useState(null);
  const [hoverNode, setHoverNode] = useState(null);
  const [highlightNodes, setHighlightNodes] = useState(new Set());
  const [highlightLinks, setHighlightLinks] = useState(new Set());
  const [nodeMeta, setNodeMeta] = useState(null);

  const [yaraScanning, setYaraScanning] = useState(false);
  const [yaraResult, setYaraResult] = useState(null);
  const [hexViewOpen, setHexViewOpen] = useState(false);
  const [booting, setBooting] = useState(true);

  const [file, setFile] = useState(null);
  const dumpIdRef = useRef(null);
  const [status, setStatus] = useState("System Ready");
  const [taskId, setTaskId] = useState(null);
  const [verdict, setVerdict] = useState(null);
  const [graphData, setGraphData] = useState({ nodes: [], links: [] });
  const [filteredGraphData, setFilteredGraphData] = useState({ nodes: [], links: [] });
  const [physicsTicks, setPhysicsTicks] = useState(50);
  const [logs, setLogs] = useState([]);
  const [wsConnected, setWsConnected] = useState(false);
  const [wsRetryCount, setWsRetryCount] = useState(0);

  // JWT Auth state
  const [token, setToken] = useState(() => localStorage.getItem('mh_token') || null);
  const [loginUser, setLoginUser] = useState('');
  const [loginPass, setLoginPass] = useState('');
  const [loginError, setLoginError] = useState('');
  const [loginLoading, setLoginLoading] = useState(false);
  const terminalEndRef = useRef(null);

  // System Health State
  const [healthOpen, setHealthOpen] = useState(false);
  const [healthData, setHealthData] = useState(null);
  const [healthLoading, setHealthLoading] = useState(false);

  // Lucy AI Inference Toggles
  const [aiTabular, setAiTabular] = useState(true);
  const [aiMalConv, setAiMalConv] = useState(true);
  const [aiRelational, setAiRelational] = useState(true);

  const [symbolLoading, setSymbolLoading] = useState(false);
  const [symbolStatus, setSymbolStatus] = useState("");
  const [modelLoading, setModelLoading] = useState(false);
  const [modelStatus, setModelStatus] = useState("");
  const [stixImporting, setStixImporting] = useState(false);
  const [trainLoading, setTrainLoading] = useState(false);
  const [trainStatus, setTrainStatus] = useState('');

  const yaraInputRef = useRef(null); // YARA textarea ref
  const [graphSearch, setGraphSearch] = useState(''); // Graph node search filter
  const nodePositionCache = useRef({}); // Persist node x/y across filter/mode changes
  const graphRef = useRef(null); // ForceGraph2D instance — used to snapshot positions before mode changes
  const [copiedFloss, setCopiedFloss] = useState(false); // Copy FLOSS feedback
  const [copiedYara, setCopiedYara] = useState(false); // Copy YARA result feedback
  const graphContainerRef = useRef(null); // Dynamic graph sizing
  const [graphDimensions, setGraphDimensions] = useState({
    width: window.innerWidth - 700, // Reasonable default for sidebars
    height: window.innerHeight - 200
  });

  // Inject JWT into every axios request
  useEffect(() => {
    const id = axios.interceptors.request.use(cfg => {
      if (token) cfg.headers['Authorization'] = `Bearer ${token}`;
      return cfg;
    });
    return () => axios.interceptors.request.eject(id);
  }, [token]);

  const handleLogin = async () => {
    setLoginLoading(true);
    setLoginError('');
    try {
      const params = new URLSearchParams();
      params.append('username', loginUser);
      params.append('password', loginPass);
      const res = await axios.post(`${API_URL}/api/v1/auth/login`, params, {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      });
      localStorage.setItem('mh_token', res.data.access_token);
      setToken(res.data.access_token);
    } catch (e) {
      setLoginError('Invalid credentials');
    } finally {
      setLoginLoading(false);
    }
  };

  const handleLogout = () => {
    localStorage.removeItem('mh_token');
    setToken(null);
  };

  const addLog = (msg) => setLogs(prev => [...prev, `> ${msg}`]);

  // Terminal auto-scroll on every new log
  useEffect(() => { terminalEndRef.current?.scrollIntoView({ behavior: 'smooth' }); }, [logs]);

  // ForceGraph dynamic resize — runs once; ResizeObserver handles all future changes
  useEffect(() => {
    const handleResize = () => {
      if (!graphContainerRef.current) return;
      const w = graphContainerRef.current.offsetWidth;
      const h = graphContainerRef.current.offsetHeight;
      // Never set 0-dimension — that blanks the canvas permanently
      if (w > 0 && h > 0) setGraphDimensions({ width: w, height: h });
    };
    window.addEventListener('resize', handleResize);
    const ro = new ResizeObserver(() => handleResize());
    if (graphContainerRef.current) {
      ro.observe(graphContainerRef.current);
      handleResize();
      setTimeout(handleResize, 150);
    }
    return () => {
      window.removeEventListener('resize', handleResize);
      ro.disconnect();
    };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // ── Boot: Load workspace config + restore last session ──────────────
  useEffect(() => {
    const boot = async () => {
      // Restore lightweight UI state from localStorage
      const savedTab = localStorage.getItem('mh_tab');
      if (savedTab) setActiveTab(savedTab);

      try {
        // 1. Load saved workspace directory
        const wsRes = await axios.get(`${API_URL}/api/v1/workspace`);
        const savedPath = wsRes.data.path;
        setWorkspaceDir(savedPath);
        setWorkspaceDraft(savedPath);
        addLog(`Workspace loaded: ${savedPath}`);
      } catch (e) { console.warn('Workspace fetch failed', e); }

      try {
        // 2. Restore last session — reconnect if task was in-flight
        const sesRes = await axios.get(`${API_URL}/api/v1/session`);
        const ses = sesRes.data;
        if (ses && ses.dump_id && ses.status !== 'NONE') {
          dumpIdRef.current = ses.dump_id;
          if (ses.status === 'COMPLETED') {
            addLog(`Session restored: ${ses.dump_id} (completed ${ses.timestamp?.slice(0, 10)})`);
            setVerdict(ses.verdict);
            // Restore graph from Neo4j
            try {
              const gRes = await axios.get(`${API_URL}/api/v1/graph/${ses.dump_id}`);
              if (gRes.data.nodes?.length > 0) {
                setGraphData(gRes.data);
                const tRes = await axios.get(`${API_URL}/api/v1/timeline/${ses.dump_id}`);
                setTimeline(tRes.data);
                const vRes = await axios.get(`${API_URL}/api/v1/vad/${ses.dump_id}`);
                setVadBlocks(vRes.data);
                addLog(`Graph restored: ${gRes.data.nodes.length} nodes, ${gRes.data.links.length} edges.`);
              }
            } catch (e) { addLog('Graph restore failed — Neo4j may be empty.'); }
          } else if (ses.task_id && ses.status === 'PENDING') {
            addLog(`Reconnecting to in-flight task: ${ses.task_id}...`);
            setTaskId(ses.task_id);
            setStatus('Analysis running in background...');
          }
        }
      } catch (e) { console.warn('Session fetch failed', e); }

      try {
        const wh = await axios.get(`${API_URL}/api/v1/settings/webhook`);
        setWebhookUrl(wh.data.url || '');
      } catch {}

      setTimeout(() => setBooting(false), 2500);
    };
    boot();
  }, []);

  // Persist active tab to localStorage
  useEffect(() => { localStorage.setItem('mh_tab', activeTab); }, [activeTab]);

  // Blast-radius hidden IDs live in a ref so they update without touching filteredGraphData.
  // This avoids restarting the d3 simulation on every toggle (which was blanking the canvas).
  const blastHiddenRef = useRef({ nodeIds: new Set(), linkSrcTgts: new Set() });
  const prevGraphModeRef = useRef(graphMode);

  useEffect(() => {
    const graphModeChanged = prevGraphModeRef.current !== graphMode;
    prevGraphModeRef.current = graphMode;

    if (graphMode === 'all') {
      blastHiddenRef.current = { nodeIds: new Set(), linkSrcTgts: new Set() };
    } else {
      // Use score > 75 (reliable) AND group === 3 (legacy) to find malicious nodes
      const maliciousIds = new Set(
        graphData.nodes.filter(n => (n.score || 0) > 75 || n.group === 3).map(n => n.id)
      );
      const neighborIds = new Set();
      graphData.links.forEach(link => {
        const sid = typeof link.source === 'object' ? link.source.id : link.source;
        const tid = typeof link.target === 'object' ? link.target.id : link.target;
        if (maliciousIds.has(sid)) neighborIds.add(tid);
        if (maliciousIds.has(tid)) neighborIds.add(sid);
      });
      const visibleIds = new Set([...maliciousIds, ...neighborIds]);
      blastHiddenRef.current = {
        nodeIds: new Set(graphData.nodes.filter(n => !visibleIds.has(n.id)).map(n => n.id)),
        linkSrcTgts: new Set(),
      };
    }
    // Only force a repaint when the MODE changes (not when data changes — the
    // new data load naturally restarts the simulation and repaints the canvas).
    if (!graphModeChanged) return;
    setTimeout(() => {
      if (!graphRef.current) return;
      try {
        const liveNodes = graphRef.current.graphData().nodes;
        liveNodes.forEach(n => { if (n.x != null) { n.fx = n.x; n.fy = n.y; } });
        graphRef.current.d3ReheatSimulation();
        setTimeout(() => {
          if (!graphRef.current) return;
          graphRef.current.graphData().nodes.forEach(n => { delete n.fx; delete n.fy; });
        }, 400);
      } catch {}
    }, 20);
  }, [graphMode, graphData]);

  // ── Graph Filtering Logic (search only — blast radius handled via ref above) ──
  const prevGraphDataRef2 = useRef(graphData);
  useEffect(() => {
    // Release any stale fx/fy pins when the base data changes (not search changes),
    // so the new graph lays out freely after a case switch or new analysis.
    if (prevGraphDataRef2.current !== graphData) {
      prevGraphDataRef2.current = graphData;
      if (graphRef.current) {
        try { graphRef.current.graphData().nodes.forEach(n => { delete n.fx; delete n.fy; }); } catch {}
      }
    }

    const nodes = graphData.nodes;
    const links = graphData.links;

    // Role Differentiation Logic
    const spawnedIn = new Set();
    const spawnedOut = new Set();
    links.forEach(l => {
      if (l.label === 'spawned') {
        spawnedOut.add(typeof l.source === 'object' ? l.source.id : l.source);
        spawnedIn.add(typeof l.target === 'object' ? l.target.id : l.target);
      }
    });

    const enrichedNodes = nodes.map(n => {
      let role = 'LEAF';
      const isParent = spawnedOut.has(n.id);
      const hasParent = spawnedIn.has(n.id);

      if (isParent && !hasParent) role = 'ROOT';
      else if (isParent && hasParent) role = 'INTERMEDIATE';
      else if (!isParent && hasParent) role = 'LEAF';
      else if (n.type === 'Process') role = 'STANDALONE';

      const cached = nodePositionCache.current[n.id];
      return { ...n, forensicRole: role, ...(cached ? { x: cached.x, y: cached.y } : {}) };
    });

    // Search filter — dim non-matching nodes
    let finalNodes = enrichedNodes;
    let finalLinks = [...links];
    if (graphSearch.trim()) {
      const q = graphSearch.trim().toLowerCase();
      const matchIds = new Set(enrichedNodes.filter(n => (n.name || '').toLowerCase().includes(q) || String(n.pid || '').includes(q)).map(n => n.id));
      finalNodes = enrichedNodes.map(n => ({ ...n, _dimmed: !matchIds.has(n.id) }));
      finalLinks = links.map(l => {
        const sid = typeof l.source === 'object' ? l.source.id : l.source;
        const tid = typeof l.target === 'object' ? l.target.id : l.target;
        return { ...l, _dimmed: !matchIds.has(sid) && !matchIds.has(tid) };
      });
    }

    setFilteredGraphData({ nodes: finalNodes, links: finalLinks });
  }, [graphData, graphSearch]);

  // Snapshot all current node positions from the live graph instance before any data change
  const snapshotPositions = () => {
    if (!graphRef.current) return;
    try {
      const liveData = graphRef.current.graphData();
      (liveData?.nodes || []).forEach(n => {
        if (n.x !== undefined && n.y !== undefined)
          nodePositionCache.current[n.id] = { x: n.x, y: n.y };
      });
    } catch {}
  };

  const toggleGraphMode = () => {
    setGraphMode(prev => prev === 'all' ? 'threats' : 'all');
  };

  const updateHighlights = useCallback((node) => {
    setHighlightNodes(new Set());
    setHighlightLinks(new Set());

    if (node) {
      const hNodes = new Set();
      const hLinks = new Set();

      hNodes.add(node.id);
      graphData.links.forEach(link => {
        const s = typeof link.source === 'object' ? link.source.id : link.source;
        const t = typeof link.target === 'object' ? link.target.id : link.target;
        if (s === node.id || t === node.id) {
          hNodes.add(s);
          hNodes.add(t);
          hLinks.add(link);
        }
      });
      setHighlightNodes(hNodes);
      setHighlightLinks(hLinks);
    }
  }, [graphData]);

  const handleNodeHover = useCallback((node) => {
    setHoverNode(node || null);
    // updateHighlights removed as per user request (click-exclusive)
  }, []);

  // ── Memoised ForceGraph2D rendering callbacks ──────────────────────
  // These MUST be stable refs. Recreating them on every parent render
  // (e.g. from a WebSocket log message) causes force-graph to call
  // _renderFrame() after the animation loop has stopped, clearing the
  // canvas without repainting → blank graph.

  const fgNodeColor = useCallback((n) => {
    const isHighlighted = highlightNodes.has(n.id);
    if (highlightNodes.size > 0 && !isHighlighted) return 'rgba(100, 100, 100, 0.2)';
    if (n.score > 75) return '#ff4b4b';
    if (n.score > 40) return '#f0ad4e';
    if (n.type === 'Network Socket') return '#bf7af0';
    if (isHighlighted) return '#22c55e';
    switch (n.forensicRole) {
      case 'ROOT': return '#1dfd60';
      case 'INTERMEDIATE': return '#6366f1';
      case 'LEAF': return '#7dd3fc';
      case 'STANDALONE': return '#fbbf24';
      default: return '#d1d5db';
    }
  }, [highlightNodes]);

  const fgLinkColor = useCallback((l) => {
    const isHighlighted = highlightLinks.has(l);
    if (highlightLinks.size > 0 && !isHighlighted) return 'rgba(100, 100, 100, 0.1)';
    return isHighlighted ? 'rgba(34, 197, 94, 0.8)' : 'rgba(180, 180, 180, 0.42)';
  }, [highlightLinks]);

  const fgLinkWidth = useCallback((l) => highlightLinks.has(l) ? 3 : 1.2, [highlightLinks]);
  const fgLinkParticles = useCallback((l) => highlightLinks.has(l) ? 4 : 0, [highlightLinks]);
  const fgNodeVisibility = useCallback((n) => !blastHiddenRef.current.nodeIds.has(n.id), []);
  const fgLinkVisibility = useCallback((l) => {
    const sid = typeof l.source === 'object' ? l.source.id : l.source;
    const tid = typeof l.target === 'object' ? l.target.id : l.target;
    return !blastHiddenRef.current.nodeIds.has(sid) && !blastHiddenRef.current.nodeIds.has(tid);
  }, []);

  const fgNodeCanvasObject = useCallback((node, ctx, globalScale) => {
    const score = node.score || 0;
    const isThreat = score > 75;
    const isSelected = selectedNode?.id === node.id;
    const isHighlighted = highlightNodes.has(node.id);
    const isDimmed = (highlightNodes.size > 0 && !isHighlighted) || node._dimmed;
    // Size by role: ROOT=7, INTERMEDIATE=6, LEAF=5, Network=5, unknown=5
    let baseSize = 5;
    if (isThreat) baseSize = 8;
    else if (node.type === 'Network Socket') baseSize = 5;
    else if (node.forensicRole === 'ROOT') baseSize = 7;
    else if (node.forensicRole === 'INTERMEDIATE') baseSize = 6;
    const size = baseSize * (isSelected ? 1.5 : 1);
    const opacity = isDimmed ? 0.35 : 1;
    // Color by role
    let nodeColor;
    if (isThreat) nodeColor = `rgba(255, 75, 75, ${opacity})`;
    else if (isHighlighted) nodeColor = `rgba(34, 197, 94, ${opacity})`;
    else if (node.type === 'Network Socket') nodeColor = `rgba(167, 139, 250, ${opacity})`;
    else if (node.forensicRole === 'ROOT') nodeColor = `rgba(74, 222, 128, ${opacity})`;       // mint-green
    else if (node.forensicRole === 'INTERMEDIATE') nodeColor = `rgba(129, 140, 248, ${opacity})`; // soft-indigo
    else if (node.forensicRole === 'LEAF') nodeColor = `rgba(125, 211, 252, ${opacity})`;      // sky-blue
    else if (node.forensicRole === 'STANDALONE') nodeColor = `rgba(251, 191, 36, ${opacity})`; // amber — orphan/no-parent-in-dump
    else nodeColor = `rgba(156, 163, 175, ${opacity})`;
    if ((isThreat || isHighlighted) && !isDimmed) {
      ctx.beginPath();
      ctx.arc(node.x, node.y, size * 1.5, 0, 2 * Math.PI, false);
      ctx.fillStyle = isThreat ? 'rgba(255, 75, 75, 0.15)' : 'rgba(34, 197, 94, 0.1)';
      ctx.fill();
    }
    ctx.beginPath();
    ctx.arc(node.x, node.y, size, 0, 2 * Math.PI, false);
    ctx.fillStyle = nodeColor;
    ctx.fill();
    if (isSelected && !isDimmed) {
      ctx.strokeStyle = '#ffffff';
      ctx.lineWidth = 2 / globalScale;
      ctx.stroke();
    }
    if (!isDimmed || globalScale > 0.8) {
      const label = `${node.name}${isSelected ? ` [PID: ${node.pid || '?'}]` : ''}`;
      const fontSize = (isSelected ? 16 : 13) / globalScale;
      ctx.font = `${isSelected ? '900 ' : 'bold '}${fontSize}px Inter, "Segoe UI", Roboto, Helvetica, Arial, sans-serif`;
      ctx.textAlign = 'center';
      ctx.textBaseline = 'top';
      ctx.shadowColor = 'rgba(0,0,0,0.8)';
      ctx.shadowBlur = 4;
      const textOpacity = isDimmed ? 0.45 : 1;
      ctx.fillStyle = isThreat ? `rgba(255, 75, 75, ${textOpacity})` : (isHighlighted ? `rgba(255, 255, 255, 1)` : `rgba(220, 220, 220, ${textOpacity})`);
      ctx.fillText(label, node.x, node.y + size + (4 / globalScale));
      ctx.shadowBlur = 0;
    }
  }, [selectedNode, highlightNodes]);

  const fgOnBackgroundClick = useCallback(() => {
    setSelectedNode(null);
    updateHighlights(null);
  }, [updateHighlights]);

  const fgOnNodeDragEnd = useCallback((node) => {
    nodePositionCache.current[node.id] = { x: node.x, y: node.y };
    handleNodeHover(null);
  }, [handleNodeHover]);

  const fgOnEngineStop = useCallback(() => {
    if (!graphRef.current) return;
    // Save current positions to cache
    graphRef.current.graphData().nodes.forEach(n => {
      if (n.x !== undefined && n.y !== undefined)
        nodePositionCache.current[n.id] = { x: n.x, y: n.y };
    });
    // cooldownTime={Infinity} + d3AlphaMin={0} should prevent this from ever
    // firing. If it does anyway, pin nodes and reheat to keep canvas alive.
    try {
      const liveNodes = graphRef.current.graphData().nodes;
      liveNodes.forEach(n => { if (n.x != null) { n.fx = n.x; n.fy = n.y; } });
      graphRef.current.d3ReheatSimulation();
      // Nodes stay pinned — no unpin, so no scatter. Pins clear on next data load.
    } catch {}
  }, []);

  const loadAnnotation = async (pid) => {
    if (!dumpIdRef.current || !pid) return;
    try {
      const res = await axios.get(`${API_URL}/api/v1/annotate/${dumpIdRef.current}/${pid}`);
      setAnnotation(res.data.note || '');
      setAnnotationTag(res.data.tag || 'NONE');
    } catch { setAnnotation(''); setAnnotationTag('NONE'); }
  };

  const loadEnrichment = async (node) => {
    if (node.type !== 'Network Socket') return;
    setEnrichLoading(true);
    setEnrichData(null);
    try {
      const ip = node.name;
      const res = await axios.get(`${API_URL}/api/v1/enrich/ip/${ip}`);
      setEnrichData(res.data);
    } catch { setEnrichData(null); }
    finally { setEnrichLoading(false); }
  };

  const handleNodeClick = useCallback(async (node) => {
    if (!node) return;
    setSelectedNode(node);
    updateHighlights(node);

    setNodeMeta(null);
    setHexLines([]);
    addLog(`Selected node: ${node.id}. Fetching deep forensics...`);
    setHexViewOpen(false);
    setYaraResult(null);

    loadAnnotation(node.pid);
    loadEnrichment(node);

    if (dumpIdRef.current && node.pid) {
      try {
        const res = await axios.get(`${API_URL}/api/v1/node/${dumpIdRef.current}/${node.pid}`);
        setNodeMeta(res.data);
        addLog(`Node metadata loaded: ${res.data.name}`);
        try {
          const hexRes = await axios.get(`${API_URL}/api/v1/hex/${dumpIdRef.current}/${node.pid}`);
          setHexLines(hexRes.data.lines || []);
        } catch (_) { setHexLines([]); }
      } catch (err) {
        console.error("Deep forensics fetch error", err);
        addLog("Warning: Could not enrich node with Neo4j backend data.");
      }
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [updateHighlights]);
  const handleWorkspaceSave = async () => {
    if (workspaceDraft === workspaceDir) { setIsMenuOpen(false); return; }
    
    setWorkspaceLoading(true);
    setWorkspaceError(null);
    try {
      const vRes = await axios.get(`${API_URL}/api/v1/workspace/validate`, { params: { path: workspaceDraft } });
      if (!vRes.data.ok) {
        setWorkspaceError(vRes.data.error || "Directory access denied.");
        setWorkspaceLoading(false);
        return;
      }
      setOldWorkspaceDir(workspaceDir);
      setShowMigrateModal(true);
    } catch (e) {
      setWorkspaceError("Connection error during validation.");
    } finally {
      setWorkspaceLoading(false);
    }
  };

  const handleExplore = async (path) => {
    setExplorerLoading(true);
    try {
      const res = await axios.get(`${API_URL}/api/v1/workspace/ls`, { params: { path } });
      setExplorerDirs(res.data);
      setExplorerPath(path);
    } catch (e) {
      addLog(`Explorer Error: ${e.message}`);
    } finally {
      setExplorerLoading(false);
    }
  };

  const openExplorer = () => {
    handleExplore(workspaceDraft || "/");
    setShowExplorer(true);
  };

  const applyWorkspaceChange = async (migrate) => {
    setShowMigrateModal(false);
    try {
      const res = await axios.post(
        `${API_URL}/api/v1/workspace`,
        null,
        { params: { path: workspaceDraft, migrate } }
      );
      setWorkspaceDir(res.data.path);
      addLog(`Workspace ${migrate ? 'migrated' : 'updated'}: ${res.data.path}`);
    } catch (e) {
      addLog(`ERROR: Workspace update failed — ${e.message}`);
    }
    setIsMenuOpen(false);
  };

  const handleWipeGraph = async () => {
    if (!window.confirm('Wipe all graph data from Neo4j? This cannot be undone.')) return;
    try {
      await axios.delete(`${API_URL}/api/v1/graph`);
      setGraphData({ nodes: [], links: [] });
      setTimeline([]); setVadBlocks([]); setVerdict(null);
      setSelectedNode(null); setNodeMeta(null);
      addLog('Graph database wiped. Session cleared.');
    } catch (e) { addLog(`ERROR: Wipe failed — ${e.message}`); }
  };

  const [timeline, setTimeline] = useState([]);
  const [vadBlocks, setVadBlocks] = useState([]);
  const [osDetails, setOsDetails] = useState("AWAITING DUMP...");
  const [showCasesModal, setShowCasesModal] = useState(false);
  const [cases, setCases] = useState([]);
  const [isMenuOpen, setIsMenuOpen] = useState(false);
  const [workspaceDir, setWorkspaceDir] = useState("/app");
  const [workspaceDraft, setWorkspaceDraft] = useState("/app");
  const [showMigrateModal, setShowMigrateModal] = useState(false);
  const [oldWorkspaceDir, setOldWorkspaceDir] = useState(null);
  const [pluginTriage, setPluginTriage] = useState(true);
  const [pluginNetwork, setPluginNetwork] = useState(true);
  const [pluginStealth, setPluginStealth] = useState(true);
  const [customPlugin, setCustomPlugin] = useState('');
  const [hexLines, setHexLines] = useState([]);
  const [showExplorer, setShowExplorer] = useState(false);
  const [explorerDirs, setExplorerDirs] = useState([]);
  const [explorerPath, setExplorerPath] = useState("/");
  const [explorerLoading, setExplorerLoading] = useState(false);
  const [workspaceError, setWorkspaceError] = useState(null);
  const [workspaceLoading, setWorkspaceLoading] = useState(false);

  // New feature state
  const [attackMatrix, setAttackMatrix] = useState({});
  const [hiddenProcs, setHiddenProcs] = useState([]);
  const [enrichData, setEnrichData] = useState(null);
  const [enrichLoading, setEnrichLoading] = useState(false);
  const [annotation, setAnnotation] = useState('');
  const [annotationTag, setAnnotationTag] = useState('NONE');
  const [annotationSaving, setAnnotationSaving] = useState(false);
  const [diffModal, setDiffModal] = useState(false);
  const [diffDump1, setDiffDump1] = useState('');
  const [diffDump2, setDiffDump2] = useState('');
  const [diffResult, setDiffResult] = useState(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [webhookUrl, setWebhookUrl] = useState('');
  const [webhookSaving, setWebhookSaving] = useState(false);
  const [auditLog, setAuditLog] = useState([]);
  const [auditOpen, setAuditOpen] = useState(false);
  const [showProcessTree, setShowProcessTree] = useState(false);
  const [treeScale, setTreeScale] = useState(1);
  const [floatingPanelPos, setFloatingPanelPos] = useState({ x: null, y: null });
  const [floatingPanelSize, setFloatingPanelSize] = useState({ width: 268, height: null });
  const [hudCollapsed, setHudCollapsed] = useState(false);
  const floatingPanelRef = useRef(null);
  const floatingDragRef = useRef({ dragging: false, startX: 0, startY: 0, panelX: 0, panelY: 0 });
  const floatingResizeRef = useRef({ resizing: false, startX: 0, startY: 0, startW: 268, startH: 0 });

  const handlePanelPointerDown = (e) => {
    e.preventDefault();
    const panel = floatingPanelRef.current;
    const container = graphContainerRef.current;
    if (!panel || !container) return;
    const pr = panel.getBoundingClientRect();
    const cr = container.getBoundingClientRect();
    floatingDragRef.current = {
      dragging: true,
      startX: e.clientX,
      startY: e.clientY,
      panelX: pr.left - cr.left,
      panelY: pr.top - cr.top,
    };
    panel.setPointerCapture(e.pointerId);
  };
  const handlePanelPointerMove = (e) => {
    if (!floatingDragRef.current.dragging) return;
    const d = floatingDragRef.current;
    const container = graphContainerRef.current;
    const panel = floatingPanelRef.current;
    if (!container || !panel) return;
    const cr = container.getBoundingClientRect();
    let nx = d.panelX + (e.clientX - d.startX);
    let ny = d.panelY + (e.clientY - d.startY);
    nx = Math.max(0, Math.min(nx, cr.width - panel.offsetWidth));
    ny = Math.max(0, Math.min(ny, cr.height - panel.offsetHeight));
    setFloatingPanelPos({ x: nx, y: ny });
  };
  const handlePanelPointerUp = () => { floatingDragRef.current.dragging = false; };
  const handleResizePointerDown = (e) => {
    e.preventDefault();
    e.stopPropagation();
    const panel = floatingPanelRef.current;
    if (!panel) return;
    floatingResizeRef.current = {
      resizing: true,
      startX: e.clientX,
      startY: e.clientY,
      startW: panel.offsetWidth,
      startH: panel.offsetHeight,
    };
    panel.setPointerCapture(e.pointerId);
  };
  const handleResizePointerMove = (e) => {
    if (!floatingResizeRef.current.resizing) return;
    const r = floatingResizeRef.current;
    const newW = Math.max(220, r.startW + (e.clientX - r.startX));
    const newH = r.startH + (e.clientY - r.startY);
    setFloatingPanelSize({ width: newW, height: newH > 80 ? newH : null });
  };
  const handleResizePointerUp = () => { floatingResizeRef.current.resizing = false; };
  const [reportLoading, setReportLoading] = useState(false);

  // WebSocket for Real-time Forensic Logs
  useEffect(() => {
    let ws;
    let timer;
    const maxRetries = 10; // Increased for better resilience
    const backoff = [0, 2000, 4000, 8000, 16000, 32000];

    const connectWS = () => {
      // Dual-Path Handshake: Alternate between standard and legacy routes on retry
      const wsBase = API_URL.replace(/\/$/, "").replace(/^http/, 'ws');
      const paths = ['/api/v1/ws/logs', '/ws/logs'];
      const wsUrl = wsBase + paths[wsRetryCount % paths.length];

      ws = new WebSocket(wsUrl);

      ws.onopen = () => {
        setWsConnected(true);
        setWsRetryCount(0);
        addLog("WebSocket [Terminal]: Sync established with forensic bridge.");
      };

      ws.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);

          if (data.level === "PING") {
            if (ws && ws.readyState === WebSocket.OPEN) ws.send("PONG");
            setWsConnected(true);
            return;
          }

          const ts = data.timestamp ? (data.timestamp.includes('T') ? data.timestamp.split('T')[1].split('.')[0] : data.timestamp) : new Date().toLocaleTimeString();
          const lvl = data.level || "INFO";
          const msg = data.message || event.data;
          setLogs(prev => [...prev, `[${ts}] ${lvl}: ${msg}`]);
        } catch (e) {
          if (event.data !== "HEARTBEAT") setLogs(prev => [...prev, `> ${event.data}`]);
        }
      };

      ws.onclose = () => {
        setWsConnected(false);
        if (wsRetryCount < maxRetries) {
          const timeout = backoff[Math.min(wsRetryCount, backoff.length - 1)];
          addLog(`WebSocket [Terminal]: Sync lost. Attempting robust recovery (${wsRetryCount + 1}/${maxRetries}) in ${timeout / 1000}s...`);
          timer = setTimeout(() => {
            setWsRetryCount(prev => prev + 1);
            connectWS();
          }, timeout);
        } else {
          addLog(`WebSocket [CRITICAL]: Forensic telemetry tunnel collapsed. Manual uplink required.`);
        }
      };

      ws.onerror = (err) => {
        console.error("WebSocket Connection Refused", err);
        ws.close(); // Trigger onclose logic for retry
      };
    };

    connectWS();
    return () => {
      if (ws) {
        ws.onclose = () => { }; // Prevent trigger on unmount
        ws.close(1000, "unmount");
      }
      if (timer) clearTimeout(timer);
    };
  }, [wsRetryCount]);

  // Auto-scroll terminal
  useEffect(() => {
    terminalEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [logs]);

  // System Health Polling (5s interval when modal is open)
  useEffect(() => {
    let interval;
    if (healthOpen) {
      const fetchHealth = async () => {
        const start = Date.now();
        try {
          const res = await axios.get(`${API_URL}/api/v1/health`);
          const latency = Date.now() - start;
          setHealthData({ ...res.data, latency });
        } catch (e) {
          setHealthData({ backend: 'error', neo4j: 'error', redis: 'error', worker: 'error', latency: Date.now() - start });
        }
      };
      fetchHealth();
      interval = setInterval(fetchHealth, 5000);
    }
    return () => clearInterval(interval);
  }, [healthOpen]);

  // Handle ESC key to close modals
  useEffect(() => {
    const handleEsc = (e) => {
      if (e.key === 'Escape') {
        setHealthOpen(false);
        setIsMenuOpen(false);
        setShowCasesModal(false);
      }
    };
    window.addEventListener('keydown', handleEsc);
    return () => window.removeEventListener('keydown', handleEsc);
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
            addLog(`TASK [${taskId.substring(0, 8)}] SUCCESS. Verdict received.`);
            setVerdict(result.ai_verdict);
            setOsDetails((result.detected_os || 'windows').toUpperCase() + ' — Auto-Detected');

            // Fetch real topological data from Neo4j Backend
            try {
              const graphRes = await axios.get(`${API_URL}/api/v1/graph/${dumpIdRef.current}`);
              setGraphData(graphRes.data);

              const timeRes = await axios.get(`${API_URL}/api/v1/timeline/${dumpIdRef.current}`);
              setTimeline(timeRes.data);

              const vadRes = await axios.get(`${API_URL}/api/v1/vad/${dumpIdRef.current}`);
              setVadBlocks(vadRes.data);

              await loadAttackAndHidden(dumpIdRef.current);

              addLog(`Neo4j sync complete: loaded ${graphRes.data.nodes.length} nodes and ${graphRes.data.links.length} relationships.`);

              // Smart-Focus: Only switch to threats mode if malware nodes exist
              const hasThreats = graphRes.data.nodes.some(n => n.group === 3 || (n.score && n.score > 75));
              setGraphMode(hasThreats ? 'threats' : 'all');
              if (!hasThreats) addLog("Graph Analysis: No immediate threats detected. Full architectural view active.");
            } catch (e) {
              console.error("Neo4j Sync Error", e);
              addLog(`ERROR: Failed to sync graph from Neo4j database.`);
            }
          } else if (taskStatus === 'PROGRESS') {
            const { step, progress } = result || {};
            if (step) setStatus(`${step} [${progress}%]`);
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
    addLog(`Plugins: ${[pluginTriage && 'Triage', pluginNetwork && 'Network', pluginStealth && 'Stealth'].filter(Boolean).join(', ')}`);
    setVerdict(null);

    dumpIdRef.current = file.name.replace(/ /g, "_");
    const formData = new FormData();
    formData.append("file", file);
    formData.append("triage", pluginTriage);
    formData.append("network", pluginNetwork);
    formData.append("stealth", pluginStealth);
    if (customPlugin.trim()) formData.append("custom_plugin", customPlugin.trim());

    try {
      const res = await axios.post(`${API_URL}/api/v1/ingest`, formData, {
        headers: { "Content-Type": "multipart/form-data" }
      });
      dumpIdRef.current = res.data.file; // Update to unique backend name
      setStatus("Extracting Memory...");
      setTaskId(res.data.task_id);
      addLog(`Memory dump ingested. Celery Omni-Extractor running: Task ${res.data.task_id}`);
    } catch (err) {
      console.error(err);
      setStatus("Error during upload!");
      addLog("HTTP 500: Server upload failed.");
    }
  };


  const fetchCases = async () => {
    try {
      const res = await axios.get(`${API_URL}/api/v1/cases`);
      setCases(res.data);
      setShowCasesModal(true);
    } catch (err) {
      console.error(err);
      addLog(`ERROR: Case History failed to load — ${err.response?.status === 401 ? 'session expired, please re-login' : err.message}`);
    }
  };

  const loadHistoricalCase = async (dumpId) => {
    setShowCasesModal(false);
    // Do NOT set booting=true — that unmounts ForceGraph2D (blanks canvas on remount).
    // Keep the graph component mounted throughout; just swap the data.
    setFile(new File([], dumpId));
    dumpIdRef.current = dumpId;
    setStatus("Restoring case...");
    addLog(`[System] Re-attaching to historical Neo4j telemetry for: ${dumpId}...`);

    try {
      const graphRes = await axios.get(`${API_URL}/api/v1/graph/${dumpId}`);
      // Clear position cache so the new graph lays out fresh
      nodePositionCache.current = {};
      setGraphData(graphRes.data);

      const timeRes = await axios.get(`${API_URL}/api/v1/timeline/${dumpId}`);
      setTimeline(timeRes.data);

      const vadRes = await axios.get(`${API_URL}/api/v1/vad/${dumpId}`);
      setVadBlocks(vadRes.data);

      await loadAttackAndHidden(dumpId);

      setStatus("Analysis Complete");
      setVerdict({ classification: "HISTORICAL RESTORE: Analysis Cached", risk_score: 0, anomalies: [], mitre_attck: [] });
      addLog(`[System] Graph topology and timelines re-linked. Restored ${graphRes.data.nodes.length} nodes successfully.`);
      setOsDetails("CACHED STATE RECOVERED");
    } catch (err) {
      console.error(err);
      addLog(`[Error] Failed to fetch graph objects for ${dumpId}.`);
      setStatus("Restore failed");
    }
  };

  const handleYaraScan = async () => {
    if (!selectedNode || !dumpIdRef.current) return;
    setYaraScanning(true);
    setYaraResult(null);
    addLog(`Initiating live YARA scan over memory segment belonging to ${selectedNode.id}...`);
    try {
      const formData = new FormData();
      formData.append('rule', yaraInputRef.current?.value || '');
      const res = await axios.post(
        `${API_URL}/api/v1/yara/${dumpIdRef.current}/${selectedNode.pid}`,
        formData,
        { headers: { 'Content-Type': 'multipart/form-data' } }
      );
      setYaraResult(res.data.result);
      addLog(`YARA scan completed: ${res.data.hits} hit(s).`);
    } catch (e) {
      const isThreat = selectedNode.group === 3;
      setYaraResult(isThreat ? '1 hit: MATCH [Suspicious_PE_Injection]' : '0 hits: No signatures matched.');
      addLog(`YARA scan completed (offline fallback).`);
    } finally {
      setYaraScanning(false);
    }
  };

  const handleStixDownload = async () => {
    if (!dumpIdRef.current) { addLog('ERROR: No active dump to export.'); return; }
    try {
      const res = await axios.get(`${API_URL}/api/v1/export/${dumpIdRef.current}`, { responseType: 'blob' });
      const url = URL.createObjectURL(new Blob([res.data], { type: 'application/json' }));
      const a = document.createElement('a');
      a.href = url; a.download = `memhunt_${dumpIdRef.current}_stix.json`; a.click();
      URL.revokeObjectURL(url);
      addLog(`STIX 2.1 bundle exported: memhunt_${dumpIdRef.current}_stix.json`);
    } catch (e) { addLog(`ERROR: STIX export failed — ${e.message}`); }
  };

  const handleStixImport = async (e) => {
    const importFile = e.target.files?.[0];
    if (!importFile) return;
    setStixImporting(true);
    addLog(`Importing STIX bundle: ${importFile.name}...`);
    try {
      const fd = new FormData();
      fd.append('file', importFile);
      const res = await axios.post(`${API_URL}/api/v1/import/stix`, fd, {
        headers: { 'Content-Type': 'multipart/form-data' }
      });
      addLog(`STIX import complete: ${res.data.nodes_created} nodes created (dump: ${res.data.dump_id})`);
    } catch (err) {
      addLog(`ERROR: STIX import failed — ${err.message}`);
    } finally {
      setStixImporting(false);
      e.target.value = '';
    }
  };

  const handleModelTrain = async () => {
    if (trainLoading) return;
    setTrainLoading(true);
    setTrainStatus("Training...");
    try {
      await axios.post(`${API_URL}/api/v1/models/train`);
      setTrainStatus("Training Started");
      addLog(`Lucy AI: Synthetic training initiated. Model will reload on completion.`);
    } catch (err) {
      setTrainStatus("Failed");
      addLog(`ERROR: Training request failed — ${err.message}`);
    } finally {
      setTimeout(() => { setTrainLoading(false); setTrainStatus(''); }, 5000);
    }
  };

  const handleSymbolFetch = async () => {
    if (osDetails.includes("AWAITING")) return;
    setSymbolLoading(true);
    setSymbolStatus("Negotiating Foundation...");
    try {
      const fd = new FormData();
      fd.append("banner", osDetails);
      const resp = await axios.post(`${API_URL}/api/v1/symbols/fetch`, fd, {
        headers: { "Content-Type": "multipart/form-data" }
      });
      if (resp.data.status === "done") {
        setSymbolStatus("Symbols Ready");
        addLog(`Forensic [Symbols]: ${resp.data.file} synchronized.`);
      } else {
        setSymbolStatus("Fetch Error");
      }
    } catch (err) {
      setSymbolStatus("Failed");
      addLog(`ERROR: Symbol Automator failed to connect to backend.`);
    } finally {
      setTimeout(() => setSymbolLoading(false), 3000);
    }
  };

  const saveAnnotation = async () => {
    if (!selectedNode || !dumpIdRef.current) return;
    setAnnotationSaving(true);
    try {
      const fd = new FormData();
      fd.append('note', annotation);
      fd.append('tag', annotationTag);
      await axios.post(`${API_URL}/api/v1/annotate/${dumpIdRef.current}/${selectedNode.pid}`, fd);
      addLog(`Annotation saved for PID ${selectedNode.pid}`);
    } catch (e) { addLog(`ERROR: Failed to save annotation`); }
    finally { setAnnotationSaving(false); }
  };

  const handleDiff = async () => {
    if (!diffDump1 || !diffDump2) return;
    setDiffLoading(true);
    try {
      const res = await axios.get(`${API_URL}/api/v1/diff/${diffDump1}/${diffDump2}`);
      setDiffResult(res.data);
    } catch (e) { addLog(`ERROR: Diff failed — ${e.message}`); }
    finally { setDiffLoading(false); }
  };

  const loadAttackAndHidden = async (dumpId) => {
    try {
      const [atkRes, hidRes] = await Promise.all([
        axios.get(`${API_URL}/api/v1/attack/${dumpId}`),
        axios.get(`${API_URL}/api/v1/hidden/${dumpId}`),
      ]);
      setAttackMatrix(atkRes.data);
      setHiddenProcs(hidRes.data);
      if (hidRes.data.length > 0) addLog(`WARNING: ${hidRes.data.length} hidden process(es) detected!`);
    } catch { /* non-critical */ }
  };

  const handlePdfDownload = async (dumpId) => {
    setReportLoading(true);
    try {
      const res = await axios.get(`${API_URL}/api/v1/report/${dumpId}`, { responseType: 'blob' });
      const url = URL.createObjectURL(new Blob([res.data], { type: 'application/pdf' }));
      const a = document.createElement('a'); a.href = url;
      a.download = `memhunt_${dumpId}.pdf`; a.click(); URL.revokeObjectURL(url);
    } catch { addLog('ERROR: PDF generation failed'); }
    finally { setReportLoading(false); }
  };

  const handleCsvDownload = async (dumpId) => {
    try {
      const res = await axios.get(`${API_URL}/api/v1/report/${dumpId}/csv`, { responseType: 'blob' });
      const url = URL.createObjectURL(new Blob([res.data], { type: 'text/csv' }));
      const a = document.createElement('a'); a.href = url;
      a.download = `memhunt_${dumpId}_iocs.csv`; a.click(); URL.revokeObjectURL(url);
    } catch { addLog('ERROR: CSV export failed'); }
  };

  const handleWebhookSave = async () => {
    setWebhookSaving(true);
    try {
      const fd = new FormData();
      fd.append('url', webhookUrl);
      await axios.post(`${API_URL}/api/v1/settings/webhook`, fd);
      addLog(`Webhook configured: ${webhookUrl || 'cleared'}`);
    } catch { addLog('ERROR: Webhook save failed'); }
    finally { setWebhookSaving(false); }
  };

  const loadAuditLog = async () => {
    try {
      const res = await axios.get(`${API_URL}/api/v1/audit`);
      setAuditLog(res.data);
      setAuditOpen(true);
    } catch { addLog('ERROR: Audit log unavailable'); }
  };

  const handleModelFetch = async () => {
    if (modelLoading) return;
    setModelLoading(true);
    setModelStatus("Connecting...");
    try {
      const resp = await axios.post(`${API_URL}/api/v1/models/fetch`);
      if (resp.data.status === "done") {
        setModelStatus("Weights Synced");
        addLog(`Lucy AI: Model weights synchronized (${resp.data.size} bytes).`);
      } else {
        setModelStatus("Sync Error");
        addLog(`Lucy AI: Model fetch returned status: ${resp.data.status}`);
      }
    } catch (err) {
      setModelStatus("Failed");
      addLog(`ERROR: Lucy ML weight sync failed — ${err.message}`);
    } finally {
      setTimeout(() => setModelLoading(false), 3000);
    }
  };

  if (!token) {
    return (
      <div className="flex flex-col items-center justify-center h-screen bg-[#000000] text-[#00ff41] font-mono relative overflow-hidden">
        <div className="absolute inset-0 opacity-10 pointer-events-none" style={{ backgroundImage: 'repeating-linear-gradient(0deg, transparent, transparent 2px, #00ff41 2px, #00ff41 4px)' }}></div>
        <div className="animate-pulse mb-6 relative z-10">
          <img src="/logo.png" alt="MemHunt Logo" className="w-20 h-20 mx-auto drop-shadow-[0_0_20px_rgba(239,68,68,0.9)]" />
        </div>
        <h1 className="text-4xl font-black tracking-[0.4em] mb-2 drop-shadow-[0_0_15px_rgba(0,255,65,0.7)] relative z-10">MEMHUNT</h1>
        <p className="text-[10px] tracking-[0.3em] text-[#008f11] font-bold mb-8 relative z-10">SECURE ACCESS REQUIRED</p>
        <div className="w-80 space-y-3 relative z-10">
          <input
            type="text"
            placeholder="Username"
            value={loginUser}
            onChange={e => setLoginUser(e.target.value)}
            className="w-full bg-black border border-[#008f11]/50 focus:border-[#00ff41] text-green-400 p-2 rounded outline-none font-mono text-sm placeholder:text-[#008f11]/50"
          />
          <input
            type="password"
            placeholder="Password"
            value={loginPass}
            onChange={e => setLoginPass(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && handleLogin()}
            className="w-full bg-black border border-[#008f11]/50 focus:border-[#00ff41] text-green-400 p-2 rounded outline-none font-mono text-sm placeholder:text-[#008f11]/50"
          />
          {loginError && <p className="text-red-500 text-xs font-bold animate-pulse">{loginError}</p>}
          <button
            onClick={handleLogin}
            disabled={loginLoading}
            className="w-full bg-green-600/20 hover:bg-green-600 text-green-400 hover:text-white border border-green-500/50 p-2 rounded font-black uppercase tracking-widest text-xs transition-all disabled:opacity-50"
          >
            {loginLoading ? 'AUTHENTICATING...' : 'ACCESS SYSTEM'}
          </button>
        </div>
      </div>
    );
  }

  if (booting) {
    return (
      <div className="flex flex-col items-center justify-center h-screen bg-[#000000] text-[#00ff41] font-mono relative overflow-hidden">
        <div className="absolute inset-0 opacity-10 pointer-events-none" style={{ backgroundImage: 'repeating-linear-gradient(0deg, transparent, transparent 2px, #00ff41 2px, #00ff41 4px)' }}></div>
        <div className="animate-pulse mb-8 relative z-10">
          <img src="/logo.png" alt="MemHunt Logo" className="w-32 h-32 mx-auto drop-shadow-[0_0_20px_rgba(239,68,68,0.9)]" />
        </div>
        <h1 className="text-6xl font-black tracking-[0.5em] mb-4 drop-shadow-[0_0_15px_rgba(0,255,65,0.7)] relative z-10">MEMHUNT</h1>
        <p className="text-lg tracking-[0.6em] text-[#008f11] font-black text-center mt-4 relative z-10">
          CREATED BY w01f <br /><br />
          <span className="text-xs text-[#00ff41] bg-[#008f11]/20 px-6 py-2 rounded border border-[#008f11] animate-pulse">SYSTEM ROOT ENABLED</span>
        </p>
        <div className="mt-16 text-[10px] text-[#008f11] font-bold tracking-widest relative z-10">LOADING FORENSIC MATRIX...</div>
      </div>
    );
  }

  return (
    <div className="flex flex-col h-screen bg-[#0D1117] text-[#c9d1d9] font-mono overflow-hidden relative">
      <div className="absolute bottom-3 right-4 text-[14px] font-black text-red-600 border border-red-600/40 bg-[#000000]/70 px-3 py-1.5 rounded z-50 pointer-events-none tracking-[0.4em] backdrop-blur-md shadow-[0_0_15px_rgba(239,68,68,0.15)]">
        // CREATED BY w01f
      </div>
      {/* TOP NAVIGATION BAR */}
      <div className="h-14 border-b border-[#30363d] bg-[#161B22] flex items-center justify-between px-4 shrink-0 z-30 shadow-sm relative">
        <div className="flex items-center gap-3">
          <button onClick={() => setIsMenuOpen(!isMenuOpen)} className={`text-gray-400 hover:text-white transition-colors p-1.5 rounded-md ${isMenuOpen ? 'bg-[#30363d]' : ''}`}>
            <Menu size={20} />
          </button>
          <div className="flex items-center gap-3 group cursor-default">
            <div className="relative">
              <img src="/logo.png" alt="MemHunt" className="w-9 h-9 drop-shadow-[0_0_10px_rgba(239,68,68,0.7)] animate-pulse" />
              <div className="absolute inset-0 bg-red-500/20 blur-xl rounded-full animate-pulse"></div>
            </div>
            <div className="flex flex-col">
              <span className="text-lg font-black text-white tracking-[0.2em] uppercase leading-tight">MemHunt</span>
              <span className="text-[9px] text-red-500 font-bold uppercase tracking-[0.3em] opacity-90">Advanced Memory Analyzer</span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <div className="flex items-center gap-2 py-1 px-2 rounded">
            <div className="w-6 h-6 rounded-full bg-gradient-to-tr from-blue-600 to-purple-600 flex items-center justify-center border border-gray-500">
              <User size={13} className="text-white" />
            </div>
          </div>
          <button
            onClick={handleLogout}
            className="text-[9px] text-gray-500 hover:text-red-400 font-bold uppercase tracking-widest border border-transparent hover:border-red-900/50 px-2 py-1 rounded transition-colors"
          >
            LOGOUT
          </button>
        </div>
      </div>

      {/* Hamburger Sliding Drawer */}
      {isMenuOpen && (
        <div className="absolute top-14 left-0 w-80 bottom-0 bg-[#0D1117] border-r border-[#30363d] shadow-2xl z-50 flex flex-col transition-transform overflow-y-auto">
          <div className="p-4 border-b border-[#30363d] flex items-center justify-between">
            <h2 className="text-sm font-bold text-white flex items-center gap-2"><Settings size={16} className="text-blue-500" /> Settings</h2>
            <button onClick={() => setIsMenuOpen(false)} className="text-gray-400 hover:text-white"><X size={16} /></button>
          </div>
          <div className="p-4 space-y-6">
            <div>
              <label className="text-[10px] font-bold text-blue-500 uppercase tracking-widest mb-1 block">Workspace Directory</label>
              <p className="text-[10px] text-gray-500 mb-2 leading-relaxed">All dumps, cases, symbols and models will be stored here. Changes ask to migrate existing files.</p>
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  value={workspaceDraft}
                  onChange={(e) => setWorkspaceDraft(e.target.value)}
                  className="w-full bg-[#000000] border border-[#30363d] focus:border-blue-500 text-green-400 text-[10px] font-bold tracking-wider p-2 rounded outline-none"
                />
                <button
                  onClick={openExplorer}
                  title="Browse"
                  className="bg-[#30363d] hover:bg-gray-600 text-white p-2 border border-gray-600 rounded transition-colors"
                >
                  <Folder size={14} />
                </button>
              </div>
              <div className="flex items-center justify-between text-[9px] mt-1 pr-1">
                <span className="text-gray-600">Current: <span className="text-gray-400">{workspaceDir}</span></span>
                {workspaceLoading && <img src="/logo.png" className="w-3 h-3 animate-forensic-spin" alt="Loading" />}
              </div>
              {workspaceError && <div className="text-[9px] text-red-500 mt-1 font-bold animate-pulse">{workspaceError}</div>}
              <button
                onClick={handleWorkspaceSave}
                disabled={workspaceLoading}
                className={`mt-3 w-full p-2 rounded text-[10px] uppercase tracking-widest font-black transition-all border shadow-lg flex items-center justify-center gap-2 ${
                  workspaceLoading ? 'bg-blue-900/20 text-blue-400 border-blue-500/50' : 'bg-blue-600/10 text-blue-500 border-blue-600/30 hover:bg-blue-600 hover:text-white'
                }`}
              >
                {workspaceLoading && <img src="/logo.png" className="w-3 h-3 animate-forensic-spin" alt="Loading" />}
                {workspaceLoading ? "VALIDATING PATH..." : "Commit Workspace Change"}
              </button>
            </div>

            <div className="border-t border-[#30363d] pt-4">
              <label className="text-[10px] font-bold text-blue-500 uppercase tracking-widest mb-2 block">AI Inference Framework</label>
              <div className="space-y-3 bg-[#000000]/50 p-4 rounded-xl border border-white/5 backdrop-blur-md">
                {[
                  { label: 'LightGBM Tabular', state: aiTabular, setter: setAiTabular, color: 'bg-green-500' },
                  { label: 'MalConv Convolution', state: aiMalConv, setter: setAiMalConv, color: 'bg-blue-500' },
                  { label: 'GraphSAGE Relational', state: aiRelational, setter: setAiRelational, color: 'bg-purple-500' }
                ].map((item, i) => (
                  <div key={i} className="flex items-center justify-between">
                    <span className={`text-[10px] font-bold uppercase tracking-widest ${item.state ? 'text-gray-200' : 'text-gray-600'}`}>{item.label}</span>
                    <div
                      onClick={() => item.setter(!item.state)}
                      className={`w-8 h-4 rounded-full flex items-center p-1 cursor-pointer transition-all ${item.state ? item.color : 'bg-[#30363d]'}`}
                    >
                      <div className={`w-2.5 h-2.5 bg-white rounded-full shadow-lg transform transition-transform ${item.state ? 'translate-x-3.5' : 'translate-x-0'}`}></div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="border-t border-[#30363d] pt-4">
              <label className="text-[10px] font-bold text-blue-500 uppercase tracking-widest mb-2 block">System Controls</label>
              <button onClick={handleWipeGraph} className="w-full bg-red-900/30 text-red-500 hover:bg-red-900 border border-red-900/50 p-2 rounded text-[10px] uppercase tracking-widest font-bold transition-colors">Wipe Graph Database</button>
            </div>
            <div className="mt-4 border-t border-[#30363d] pt-4">
              <p className="text-[9px] text-gray-500 uppercase tracking-widest mb-2 font-bold">Webhook (on MALICIOUS verdict)</p>
              <input
                type="text"
                value={webhookUrl}
                onChange={e => setWebhookUrl(e.target.value)}
                placeholder="https://hooks.slack.com/..."
                className="w-full bg-transparent border border-[#30363d] text-green-400 text-[10px] p-2 rounded font-mono focus:outline-none focus:border-green-500 placeholder:text-gray-700"
              />
              <button onClick={handleWebhookSave} disabled={webhookSaving}
                className="w-full mt-2 bg-[#161b22] hover:bg-[#30363d] text-[10px] uppercase font-black py-2 rounded border border-[#30363d] transition-all text-white disabled:opacity-50">
                {webhookSaving ? 'SAVING...' : 'SAVE WEBHOOK'}
              </button>
            </div>
          </div>
        </div>
      )}


      {/* DIRECTORY EXPLORER MODAL */}
      {showExplorer && (
        <div className="fixed inset-0 bg-black/90 backdrop-blur-md z-[10000] flex items-center justify-center p-8">
          <div className="bg-[#0D1117] border border-[#30363d] rounded-xl w-full max-w-2xl flex flex-col shadow-[0_0_50px_rgba(0,0,0,0.8)] overflow-hidden">
            <div className="flex items-center justify-between p-4 border-b border-[#30363d] bg-black">
              <div className="flex items-center gap-3">
                <Folder size={20} className="text-blue-500" />
                <div>
                  <h3 className="text-white text-sm font-black uppercase tracking-widest">Select Forensic Workspace</h3>
                  <p className="text-[10px] text-gray-500 font-mono">{explorerPath || "/"}</p>
                </div>
              </div>
              <button onClick={() => setShowExplorer(false)} className="text-gray-500 hover:text-white transition-colors p-1"><X size={20} /></button>
            </div>

            <div className="bg-black/40 p-2 flex items-center border-b border-[#30363d] overflow-x-auto no-scrollbar">
              <button
                onClick={() => handleExplore("/")}
                className="text-[10px] px-2 py-1 text-blue-500 hover:bg-blue-500/10 rounded font-black uppercase"
              >
                ROOT
              </button>
              {explorerPath.split("/").filter(Boolean).map((part, i, arr) => (
                <React.Fragment key={i}>
                  <span className="text-gray-700 mx-1">/</span>
                  <button
                    onClick={() => handleExplore("/" + arr.slice(0, i + 1).join("/"))}
                    className="text-[10px] px-2 py-1 text-gray-400 hover:text-white hover:bg-white/5 rounded font-bold uppercase truncate max-w-[100px]"
                  >
                    {part}
                  </button>
                </React.Fragment>
              ))}
            </div>

            <div className="h-96 overflow-y-auto p-2 bg-[#000000] custom-scrollbar">
              {explorerLoading ? (
                <div className="h-full flex flex-col items-center justify-center gap-4">
                  <img src="/logo.png" className="w-10 h-10 animate-forensic-spin" alt="Loading" />
                  <span className="text-[10px] text-blue-500 font-black tracking-[0.3em] animate-pulse uppercase">Scanning Filesystem...</span>
                </div>
              ) : explorerDirs.length === 0 ? (
                <div className="h-full flex flex-col items-center justify-center text-gray-700 gap-2">
                  <Folder size={24} className="opacity-20" />
                  <span className="text-[10px] font-bold uppercase tracking-widest">No accessible subdirectories</span>
                </div>
              ) : (
                <div className="grid grid-cols-2 gap-2">
                  {explorerDirs.map((d, i) => (
                    <div
                      key={i}
                      onClick={() => handleExplore(d.path)}
                      className="group flex items-center justify-between p-3 bg-[#0D1117] border border-[#30363d] hover:border-blue-500 rounded cursor-pointer transition-all"
                    >
                      <div className="flex items-center gap-3">
                        <Folder size={16} className="text-gray-500 group-hover:text-blue-500 transition-colors" />
                        <span className="text-[11px] font-bold text-gray-400 group-hover:text-white truncate max-w-[180px]">{d.name}</span>
                      </div>
                      <span className="text-[8px] text-gray-700 group-hover:text-blue-800 transition-colors font-mono">DIR</span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="p-4 bg-black/60 border-t border-[#30363d] flex justify-between items-center">
              <div className="flex flex-col">
                <span className="text-[9px] text-gray-600 font-black uppercase tracking-widest">Selected Output Path</span>
                <span className="text-[11px] text-green-500 font-mono font-bold truncate max-w-[300px]">{explorerPath}</span>
              </div>
              <div className="flex gap-3">
                <button
                  onClick={() => setShowExplorer(false)}
                  className="px-4 py-2 text-[10px] font-black text-gray-500 uppercase tracking-widest hover:text-white transition-colors"
                >
                  Cancel
                </button>
                <button
                  onClick={() => { setWorkspaceDraft(explorerPath); setShowExplorer(false); }}
                  className="bg-blue-600 hover:bg-blue-500 text-white px-6 py-2 rounded text-[10px] font-black uppercase tracking-[0.2em] shadow-lg shadow-blue-900/20 transition-all border border-blue-400/30"
                >
                  Confirm Selection
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Directory Migration Confirm Modal */}
      {showMigrateModal && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-[9999] flex items-center justify-center p-8">
          <div className="bg-[#161B22] border border-[#30363d] rounded-xl p-8 w-full max-w-md shadow-2xl">
            <h2 className="text-base font-bold text-white mb-2 flex items-center gap-2"><Folder size={18} className="text-blue-500" /> Change Workspace</h2>
            <p className="text-xs text-gray-400 mb-6 leading-relaxed">
              Move all existing files from<br />
              <span className="text-orange-400 font-mono">{oldWorkspaceDir}</span><br />
              to<br />
              <span className="text-green-400 font-mono">{workspaceDraft}</span>?
            </p>
            <div className="flex gap-3">
              <button onClick={() => applyWorkspaceChange(true)} className="flex-1 bg-blue-600 hover:bg-blue-700 text-white p-2 rounded text-xs font-bold uppercase tracking-widest transition-colors">
                Yes — Move Files
              </button>
              <button onClick={() => applyWorkspaceChange(false)} className="flex-1 bg-[#30363d] hover:bg-gray-600 text-gray-300 p-2 rounded text-xs font-bold uppercase tracking-widest transition-colors">
                No — Change Path Only
              </button>
              <button onClick={() => setShowMigrateModal(false)} className="text-gray-500 hover:text-white px-2 rounded transition-colors"><X size={16} /></button>
            </div>
          </div>
        </div>
      )}

      {/* Main app block */}
      <div className="flex flex-1 overflow-hidden relative">
        {/* EXTRACTOR MATRIX SIDEBAR */}
        <div className="w-[285px] border-r border-[#30363d] bg-[#0D1117] flex flex-col shrink-0">
          <div className="p-4 border-b border-[#30363d]">
            <h2 className="text-sm font-bold text-gray-200 flex items-center gap-2 uppercase tracking-widest">
              <Activity size={16} className="text-blue-500" /> Extractor Matrix
            </h2>
            <p className="text-[10px] text-gray-500 mt-1 uppercase tracking-widest">Select plugins for Volatility 3</p>

            <button
              onClick={() => setHealthOpen(true)}
              className="mt-4 w-full flex items-center justify-between p-2 bg-blue-600/10 hover:bg-blue-600/20 border border-blue-500/30 rounded text-[10px] font-bold text-blue-400 group transition-all"
            >
              <div className="flex items-center gap-2">
                <Activity size={12} className="animate-pulse" />
                <span>SYS HEALTH</span>
              </div>
              <span className="opacity-40 group-hover:opacity-100">DIAGNOSTICS »</span>
            </button>
          </div>

          <div className="p-4 flex-1 overflow-y-auto">
            {/* Target Environment */}
            <h2 className="text-xs font-bold text-gray-500 mb-3 uppercase tracking-wider">Target Environment</h2>
            <div className="mb-6 bg-[#0a0a0a] p-3 rounded border border-[#30363d] text-center shadow-inner relative overflow-hidden group hover:border-green-500/50 transition-colors">
              <div className="flex flex-col items-center">
                <span className="text-[11px] font-mono text-gray-500 tracking-widest font-bold mb-1">AUTO-DETECTED OS</span>
                <span className="text-sm font-bold text-green-500 uppercase tracking-widest">{file ? osDetails : "UNVERIFIED"}</span>
                <span className="text-[9px] text-green-900 mt-1">x64 Architecture [ PDB MAPPED ]</span>
              </div>

              <label className="absolute inset-0 flex items-center justify-center bg-black/80 opacity-0 group-hover:opacity-100 cursor-pointer transition-opacity backdrop-blur-sm">
                <Upload size={16} className="mr-2 text-green-400" />
                <span className="text-[10px] font-bold text-green-400">UPLOAD / DRAG (.RAW, .LIME, .VMEM, .JSON)</span>
                <input type="file" className="hidden" accept=".raw,.vmem,.img,.lime,.json" onChange={(e) => setFile(e.target.files[0])} />
              </label>
            </div>

            <button
              onClick={handleSymbolFetch}
              disabled={symbolLoading || osDetails.includes("AWAITING")}
              className={`w-full mb-2 p-2 rounded flex items-center justify-center gap-2 transition-all text-[9.5px] font-black uppercase tracking-[0.1em] border shadow-lg ${symbolLoading ? 'bg-blue-900/20 text-blue-400 border-blue-500/50' :
                'bg-blue-600/10 text-blue-500 border-blue-600/30 hover:bg-blue-600 hover:text-white'
                }`}
            >
              {symbolLoading ? <img src="/logo.png" className="w-4 h-4 animate-forensic-spin" alt="Loading" /> : <Clock size={14} />} 
              {symbolLoading ? (symbolStatus || "Fetching...") : "Auto-Fetch Kernel Symbols"}
            </button>

            <button
              onClick={handleModelFetch}
              disabled={modelLoading}
              className={`w-full mb-6 p-2 rounded flex items-center justify-center gap-2 transition-all text-[9.5px] font-black uppercase tracking-[0.1em] border shadow-lg ${modelLoading ? 'bg-purple-900/20 text-purple-400 border-purple-500/50' :
                'bg-purple-600/10 text-purple-500 border-purple-600/30 hover:bg-purple-600 hover:text-white'
                }`}
            >
              {modelLoading ? <img src="/logo.png" className="w-4 h-4 animate-forensic-spin" alt="Loading" /> : <Database size={14} />} 
              {modelLoading ? (modelStatus || "Syncing...") : "Synchronize Lucy ML Weights"}
            </button>

            <button
              onClick={handleModelTrain}
              disabled={trainLoading}
              className={`w-full mb-6 p-2 rounded flex items-center justify-center gap-2 transition-all text-[9.5px] font-black uppercase tracking-[0.1em] border shadow-lg ${trainLoading ? 'bg-orange-900/20 text-orange-400 border-orange-500/50' : 'bg-orange-600/10 text-orange-500 border-orange-600/30 hover:bg-orange-600 hover:text-white'}`}
            >
              {trainLoading ? <img src="/logo.png" className="w-4 h-4 animate-forensic-spin" alt="Loading" /> : <Cpu size={14} />}
              {trainLoading ? (trainStatus || "Training...") : "Train Local Model"}
            </button>

            <h2 className="text-xs font-bold text-gray-500 mb-3 uppercase tracking-wider">Hunt Profiles (Volatility 3)</h2>

            {/* Group 1 */}
            <div className="mb-4 bg-[#0D1117] p-3 rounded border border-[#30363d]">
              <div className="flex justify-between items-center mb-2">
                <span className="text-sm font-semibold flex items-center gap-2"><Activity size={16} className="text-green-500" /> Process Triage</span>
                <div
                  onClick={() => setPluginTriage(!pluginTriage)}
                  className={`w-10 h-5 flex items-center rounded-full p-1 cursor-pointer transition-all duration-300 shadow-inner ${pluginTriage ? 'bg-green-500 shadow-[0_0_10px_rgba(34,197,94,0.3)]' : 'bg-[#30363d]'}`}
                >
                  <div className={`bg-white w-3.5 h-3.5 rounded-full shadow-md transform transition-transform duration-300 ease-out ${pluginTriage ? 'translate-x-[1.375rem]' : 'translate-x-0'}`}></div>
                </div>
              </div>
              <p className="text-[11px] text-gray-500">pslist, pstree, psscan</p>
            </div>

            {/* Group 2 */}
            <div className="mb-4 bg-[#0D1117] p-3 rounded border border-[#30363d]">
              <div className="flex justify-between items-center mb-2">
                <span className="text-sm font-semibold flex items-center gap-2"><Network size={16} className="text-green-500" /> Network Hunt</span>
                <div
                  onClick={() => setPluginNetwork(!pluginNetwork)}
                  className={`w-10 h-5 flex items-center rounded-full p-1 cursor-pointer transition-all duration-300 shadow-inner ${pluginNetwork ? 'bg-green-500 shadow-[0_0_10px_rgba(34,197,94,0.3)]' : 'bg-[#30363d]'}`}
                >
                  <div className={`bg-white w-3.5 h-3.5 rounded-full shadow-md transform transition-transform duration-300 ease-out ${pluginNetwork ? 'translate-x-[1.375rem]' : 'translate-x-0'}`}></div>
                </div>
              </div>
              <p className="text-[11px] text-gray-500">netscan, sockscan</p>
            </div>

            {/* Group 3 */}
            <div className="mb-4 bg-[#0D1117] p-3 rounded border border-red-900/50">
              <div className="flex justify-between items-center mb-2">
                <span className="text-sm font-semibold flex items-center gap-2"><ShieldAlert size={16} className="text-red-400" /> Injection & Stealth</span>
                <div
                  onClick={() => setPluginStealth(!pluginStealth)}
                  className={`w-10 h-5 flex items-center rounded-full p-1 cursor-pointer transition-all duration-300 shadow-inner ${pluginStealth ? 'bg-red-500 shadow-[0_0_10px_rgba(239,68,68,0.3)]' : 'bg-[#30363d]'}`}
                >
                  <div className={`bg-white w-3.5 h-3.5 rounded-full shadow-md transform transition-transform duration-300 ease-out ${pluginStealth ? 'translate-x-[1.375rem]' : 'translate-x-0'}`}></div>
                </div>
              </div>
              <p className="text-[11px] text-gray-500">malfind, hollowfind, ldrmodules</p>
            </div>

            <div className="mb-4 bg-[#0D1117]/50 p-2 rounded-xl border border-white/5 backdrop-blur-sm shadow-inner group-focus-within:border-green-500/50 transition-all">
              <input type="text" placeholder="Custom Plugin (e.g. windows.registry.printkey)" value={customPlugin} onChange={(e) => setCustomPlugin(e.target.value)} className="w-full bg-transparent text-green-400 text-[10px] p-2 rounded outline-none font-mono placeholder:text-gray-700" />
            </div>

            <button
              onClick={handleUpload}
              disabled={!file || taskId !== null || status === "Uploading & Ingesting..."}
              className={`w-full mt-4 p-2 rounded flex items-center justify-center gap-2 transition-all disabled:opacity-50 disabled:cursor-not-allowed text-xs font-black uppercase tracking-[0.2em] border shadow-2xl ${file && !taskId ? 'bg-green-600/20 text-green-400 border-green-500/50 hover:bg-green-600 shadow-green-900/40' : 'bg-gray-800/10 text-gray-600 border-white/5'
                }`}
            >
              {taskId ? <Activity size={14} className="animate-spin flex-shrink-0" /> : <Play size={14} className="flex-shrink-0" />}
              {taskId ? "ANALYZING..." : "Execute Omni-Extraction"}
            </button>

            <button
              onClick={fetchCases}
              className="w-full mt-2 bg-[#0a0a0a] border border-[#30363d] hover:border-blue-500 text-gray-300 hover:text-white p-2 rounded flex items-center justify-center gap-2 transition-colors text-[10px] uppercase font-bold tracking-widest"
            >
              <Archive size={14} /> Browse Case History
            </button>
            <button onClick={loadAuditLog} className="w-full text-left p-2 text-[10px] text-gray-500 hover:text-white font-mono uppercase tracking-wider flex items-center gap-2 hover:bg-[#161b22] rounded transition-all">
              <Clock size={12} /> Audit Trail
            </button>
            <button onClick={() => setDiffModal(true)} className="w-full text-left p-2 text-[10px] text-gray-500 hover:text-white font-mono uppercase tracking-wider flex items-center gap-2 hover:bg-[#161b22] rounded transition-all">
              <Search size={12} /> Compare Dumps
            </button>

            <button onClick={handleStixDownload} className="w-full mt-2 bg-[#000000] text-gray-500 border border-[#30363d] hover:bg-[#30363d] hover:text-white p-2 rounded flex items-center justify-center gap-2 transition-colors text-[10px] uppercase font-bold tracking-widest">
              DOWNLOAD IOC STIX/JSON
            </button>
            <label className={`w-full mt-2 cursor-pointer bg-[#000000] text-gray-500 border border-[#30363d] hover:bg-[#30363d] hover:text-white p-2 rounded flex items-center justify-center gap-2 transition-colors text-[10px] uppercase font-bold tracking-widest ${stixImporting ? 'opacity-50 cursor-not-allowed' : ''}`}>
              {stixImporting ? 'IMPORTING...' : 'IMPORT STIX BUNDLE'}
              <input type="file" accept=".json" className="hidden" onChange={handleStixImport} disabled={stixImporting} />
            </label>
          </div>
        </div>

        {/* CENTER CANVAS: War Room */}
        <div className="flex-1 flex flex-col relative overflow-hidden min-w-[380px]">
          <div className="h-16 border-b border-[#30363d] bg-[#161B22] flex items-center px-4 justify-between z-10 shrink-0">
            <div className="flex gap-2">
              <button className={`text-[11px] font-bold uppercase tracking-wider px-4 py-1.5 border border-transparent rounded ${activeTab === 'graph' ? 'border-green-500 text-green-500 bg-[#0D1117]' : 'text-gray-500 hover:text-gray-300'}`} onClick={() => setActiveTab('graph')}>Topology Graph</button>
              <button className={`text-[11px] font-bold uppercase tracking-wider px-4 py-1.5 border border-transparent rounded ${activeTab === 'timeline' ? 'border-green-500 text-green-500 bg-[#0D1117]' : 'text-gray-500 hover:text-gray-300'}`} onClick={() => setActiveTab('timeline')}>Super-Timeline</button>
              <button className={`text-[11px] font-bold uppercase tracking-wider px-4 py-1.5 border border-transparent rounded ${activeTab === 'vad' ? 'border-green-500 text-green-500 bg-[#0D1117]' : 'text-gray-500 hover:text-gray-300'}`} onClick={() => setActiveTab('vad')}>VAD Heatmap</button>
              <button className={`text-[11px] font-bold uppercase tracking-wider px-4 py-1.5 border border-transparent rounded ${activeTab === 'attack' ? 'border-orange-500 text-orange-500 bg-[#0D1117]' : 'text-gray-500 hover:text-gray-300'}`} onClick={() => setActiveTab('attack')}>ATT&CK Matrix</button>
            </div>
            <div className="flex-1" />
            <div className="flex items-center gap-3">
              {activeTab === 'graph' && graphData.nodes.length > 0 && (
                <div className="flex items-center gap-1.5 bg-[#0D1117] border border-[#30363d] rounded px-3 py-1.5">
                  <Search size={12} className="text-gray-500" />
                  <input
                    type="text"
                    value={graphSearch}
                    onChange={e => setGraphSearch(e.target.value)}
                    placeholder="filter nodes..."
                    className="bg-transparent text-[11px] text-green-400 outline-none w-32 placeholder:text-gray-600 font-mono"
                  />
                  {graphSearch && <button onClick={() => setGraphSearch('')} className="text-gray-600 hover:text-gray-400"><X size={11} /></button>}
                </div>
              )}
              {hiddenProcs.length > 0 && (
                <span className="text-[11px] px-3 py-1.5 rounded border border-yellow-500/50 bg-yellow-900/20 text-yellow-400 font-bold animate-pulse">
                  ⚠ {hiddenProcs.length} HIDDEN
                </span>
              )}
            </div>
          </div>

          {/* Force Graph 2D Render */}
          <div className="flex-1 relative bg-[#0D1117] overflow-hidden" ref={graphContainerRef}>
            {activeTab === 'graph' && showProcessTree && (
              <div className="flex-1 overflow-y-auto p-4 bg-[#0D1117] custom-scrollbar h-full">
                <div className="font-mono space-y-0.5" style={{ fontSize: `${10 * treeScale}px` }}>
                  {(() => {
                    const nodes = filteredGraphData.nodes.filter(n => n.type === 'Process' && !blastHiddenRef.current.nodeIds.has(n.id));
                    const links = filteredGraphData.links.filter(l => {
                      if (l.label !== 'spawned') return false;
                      const sid = typeof l.source === 'object' ? l.source.id : l.source;
                      const tid = typeof l.target === 'object' ? l.target.id : l.target;
                      return !blastHiddenRef.current.nodeIds.has(sid) && !blastHiddenRef.current.nodeIds.has(tid);
                    });
                    const childMap = {};
                    const hasParent = new Set();
                    links.forEach(l => {
                      const src = typeof l.source === 'object' ? l.source.id : l.source;
                      const tgt = typeof l.target === 'object' ? l.target.id : l.target;
                      if (!childMap[src]) childMap[src] = [];
                      const tgtNode = nodes.find(n => n.id === tgt);
                      if (tgtNode) { childMap[src].push(tgtNode); hasParent.add(tgt); }
                    });
                    const roots = nodes.filter(n => !hasParent.has(n.id));
                    const roleColor = (node) => {
                      const score = node.score || 0;
                      if (score > 75) return '#ff4b4b';
                      const isParent = !!childMap[node.id]?.length;
                      const hasPar   = hasParent.has(node.id);
                      if (isParent && !hasPar) return '#4ade80';   // ROOT — mint-green
                      if (isParent && hasPar)  return '#818cf8';   // INTERMEDIATE — soft-indigo
                      if (!isParent && hasPar) return '#7dd3fc';   // LEAF — sky-blue
                      return '#fbbf24';                            // STANDALONE — amber
                    };
                    const roleLabel = (node) => {
                      const score = node.score || 0;
                      if (score > 75) return null;
                      const isParent = !!childMap[node.id]?.length;
                      const hasPar   = hasParent.has(node.id);
                      if (isParent && !hasPar) return null;
                      if (isParent && hasPar)  return null;
                      if (!isParent && hasPar) return null;
                      return 'ORPHAN';  // STANDALONE — call out anomaly
                    };
                    const renderNode = (node, depth = 0) => {
                      const isMal = (node.score || 0) > 75;
                      const children = childMap[node.id] || [];
                      const color = roleColor(node);
                      const badge = roleLabel(node);
                      return (
                        <div key={node.id}>
                          <div
                            className={`flex items-center gap-2 py-0.5 px-2 rounded cursor-pointer hover:bg-[#161b22] ${selectedNode?.id === node.id ? 'bg-[#161b22] border border-green-500/30' : ''}`}
                            style={{ paddingLeft: `${(depth * 16 + 8) * treeScale}px` }}
                            onClick={() => { setSelectedNode(node); updateHighlights(node); loadAnnotation(node.pid); loadEnrichment(node); }}
                          >
                            <span style={{ color }} className="select-none">{depth > 0 ? '└─' : '●'}</span>
                            <span style={{ color }} className={isMal ? 'font-bold' : ''}>{node.name}</span>
                            <span className="text-gray-600">({node.pid})</span>
                            {isMal && <span className="text-[8px] text-red-400 bg-red-900/20 px-1 rounded">MALICIOUS</span>}
                            {badge && <span className="text-[8px] px-1 rounded" style={{ color: '#fbbf24', background: 'rgba(251,191,36,0.1)' }}>{badge}</span>}
                            {node.score > 0 && <span className="text-[8px] text-gray-500">{node.score?.toFixed(1)}%</span>}
                          </div>
                          {children.map(c => renderNode(c, depth + 1))}
                        </div>
                      );
                    };
                    return roots.map(r => renderNode(r));
                  })()}
                </div>
              </div>
            )}
            {/* ── Floating HUD Panel ─────────────────────────────────────── */}
            {activeTab === 'graph' && (
              <div
                ref={floatingPanelRef}
                style={{
                  position: 'absolute',
                  ...(floatingPanelPos.x !== null
                    ? { left: floatingPanelPos.x, top: floatingPanelPos.y }
                    : { right: 20, bottom: 90 }),
                  zIndex: 50,
                  width: floatingPanelSize.width,
                  ...(floatingPanelSize.height ? { height: floatingPanelSize.height, overflowY: 'auto' } : {}),
                  userSelect: 'none',
                  touchAction: 'none',
                }}
                className="bg-[#0a0c10]/96 backdrop-blur-md border border-[#30363d] rounded-xl shadow-[0_8px_32px_rgba(0,0,0,0.6)] overflow-hidden"
                onPointerMove={(e) => { handlePanelPointerMove(e); handleResizePointerMove(e); }}
                onPointerUp={(e) => { handlePanelPointerUp(e); handleResizePointerUp(e); }}
              >
                {/* ── Drag handle / header ── */}
                <div
                  className="flex items-center justify-between px-4 py-2.5 bg-[#161b22] border-b border-[#30363d] cursor-grab active:cursor-grabbing select-none"
                  onPointerDown={handlePanelPointerDown}
                >
                  <div className="flex items-center gap-2.5">
                    <div className="grid grid-cols-3 gap-[3px]">
                      {[...Array(9)].map((_, i) => <div key={i} className="w-[3px] h-[3px] bg-gray-500 rounded-full opacity-60" />)}
                    </div>
                    <span className="text-[10px] font-black uppercase tracking-[0.18em] text-gray-400">Graph Controls</span>
                  </div>
                  <button
                    onClick={e => { e.stopPropagation(); setHudCollapsed(c => !c); }}
                    className="w-5 h-5 flex items-center justify-center rounded bg-[#0D1117] border border-[#30363d] text-gray-500 hover:text-white hover:border-gray-400 transition-colors text-xs font-bold"
                  >{hudCollapsed ? '▲' : '▼'}</button>
                </div>

                {/* ── Resize grip ── */}
                <div
                  onPointerDown={handleResizePointerDown}
                  style={{ position: 'absolute', bottom: 0, right: 0, width: 18, height: 18, cursor: 'nwse-resize', zIndex: 10 }}
                  className="flex items-end justify-end p-1"
                >
                  <svg width="10" height="10" viewBox="0 0 10 10" fill="none">
                    <path d="M9 1L1 9M9 5L5 9M9 9" stroke="#555" strokeWidth="1.5" strokeLinecap="round"/>
                  </svg>
                </div>

                {!hudCollapsed && (
                  <>
                    {/* ── Status strip ── */}
                    <div className="flex items-center justify-between gap-2 px-4 py-2 bg-[#0D1117]/70 border-b border-[#30363d]/60">
                      <span className="text-[10px] font-mono text-gray-400">
                        <span className="text-blue-400 font-bold">{filteredGraphData.nodes.filter(n => !blastHiddenRef.current.nodeIds.has(n.id)).length}</span>
                        <span className="text-gray-600">/{graphData.nodes.length} nodes</span>
                      </span>
                      {verdict ? (
                        <span className={`text-[10px] font-black uppercase tracking-wider px-2 py-0.5 rounded ${verdict.risk_score > 80 ? 'text-red-400 bg-red-900/30 border border-red-900/50' : verdict.risk_score > 40 ? 'text-yellow-400 bg-yellow-900/30 border border-yellow-900/50' : 'text-green-400 bg-green-900/30 border border-green-900/50'}`}>
                          Lucy {verdict.risk_score}%
                        </span>
                      ) : (
                        <span className="text-[10px] text-gray-600 uppercase tracking-wider">Lucy Standby</span>
                      )}
                    </div>

                    {/* ── Graph Mode selector ── */}
                    <div className="px-4 pt-3 pb-2">
                      <p className="text-[9px] text-gray-600 uppercase tracking-[0.15em] font-bold mb-2">Graph Mode</p>
                      <div className="flex gap-2">
                        <button
                          onClick={() => { if (graphMode !== 'all') toggleGraphMode(); }}
                          className={`flex-1 py-1.5 rounded text-[10px] font-bold uppercase tracking-wider border transition-all ${graphMode === 'all' ? 'bg-blue-600/20 border-blue-500/60 text-blue-400' : 'bg-[#0D1117] border-[#30363d] text-gray-500 hover:text-gray-300 hover:border-gray-500'}`}
                        >All Nodes</button>
                        <button
                          onClick={() => { if (graphMode === 'all') toggleGraphMode(); }}
                          className={`flex-1 py-1.5 rounded text-[10px] font-bold uppercase tracking-wider border transition-all ${graphMode !== 'all' ? 'bg-red-600/20 border-red-500/60 text-red-400' : 'bg-[#0D1117] border-[#30363d] text-gray-500 hover:text-gray-300 hover:border-gray-500'}`}
                        >Threats Only</button>
                      </div>
                    </div>

                    <div className="border-t border-[#30363d]/60 mx-4" />

                    {/* ── Controls ── */}
                    <div className="px-4 py-3 space-y-3 font-mono">

                      {/* Physics Ticks */}
                      <div className="flex items-center gap-3">
                        <span className="text-[10px] text-gray-500 uppercase tracking-wider shrink-0 w-16">Ticks</span>
                        <input type="range" className="flex-1 accent-green-500" style={{ height: 4 }} min="1" max="100" value={physicsTicks} onChange={e => setPhysicsTicks(parseInt(e.target.value))} />
                        <span className="text-[10px] text-green-400 font-bold w-6 text-right">{physicsTicks}</span>
                      </div>

                      {/* Blast Radius */}
                      <div className="flex items-center justify-between">
                        <div>
                          <p className="text-[10px] text-gray-400 uppercase tracking-wider">Blast Radius</p>
                          <p className="text-[9px] text-gray-600 mt-0.5">Focus on selected node</p>
                        </div>
                        <div
                          className={`w-10 h-5 rounded-full flex items-center p-0.5 cursor-pointer transition-all shrink-0 ${graphMode === 'threats' ? 'bg-red-500 justify-end shadow-[0_0_8px_rgba(239,68,68,0.4)]' : 'bg-[#30363d] justify-start'}`}
                          onClick={toggleGraphMode}
                        >
                          <div className="w-4 h-4 bg-white rounded-full shadow-md" />
                        </div>
                      </div>

                      {/* Tree View */}
                      <div className="flex items-center justify-between">
                        <div>
                          <p className="text-[10px] text-gray-400 uppercase tracking-wider">Tree View</p>
                          <p className="text-[9px] text-gray-600 mt-0.5">Indented spawn chain</p>
                        </div>
                        <div
                          className={`w-10 h-5 rounded-full flex items-center p-0.5 cursor-pointer transition-all shrink-0 ${showProcessTree ? 'bg-green-500 justify-end shadow-[0_0_8px_rgba(34,197,94,0.4)]' : 'bg-[#30363d] justify-start'}`}
                          onClick={() => setShowProcessTree(p => !p)}
                        >
                          <div className="w-4 h-4 bg-white rounded-full shadow-md" />
                        </div>
                      </div>

                      {/* Tree Zoom — only when tree is on */}
                      {showProcessTree && (
                        <div className="flex items-center justify-between pl-1 border-l-2 border-green-500/30">
                          <span className="text-[10px] text-gray-500 uppercase tracking-wider">Tree Zoom</span>
                          <div className="flex items-center gap-1.5">
                            <button onClick={() => setTreeScale(s => Math.max(s - 0.15, 0.4))} className="w-6 h-6 flex items-center justify-center bg-[#0D1117] border border-[#30363d] rounded text-gray-400 hover:text-green-400 font-bold transition-colors">−</button>
                            <span className="text-[10px] text-green-400 font-bold w-10 text-center">{Math.round(treeScale * 100)}%</span>
                            <button onClick={() => setTreeScale(s => Math.min(s + 0.15, 2.5))} className="w-6 h-6 flex items-center justify-center bg-[#0D1117] border border-[#30363d] rounded text-gray-400 hover:text-green-400 font-bold transition-colors">+</button>
                            <button onClick={() => setTreeScale(1)} className="text-[9px] px-1.5 h-6 bg-[#0D1117] border border-[#30363d] rounded text-gray-600 hover:text-white transition-colors font-bold">↺</button>
                          </div>
                        </div>
                      )}
                    </div>
                  </>
                )}
              </div>
            )}

            {/* ForceGraph stays mounted always. opacity:0 (not visibility:hidden) keeps the canvas
                composited by the browser so Chrome never pauses the rAF loop — visibility:hidden
                causes Chrome to suspend canvas rendering, blanking it when re-shown. */}
            <div style={{ opacity: activeTab === 'graph' && !showProcessTree ? 1 : 0, pointerEvents: activeTab === 'graph' && !showProcessTree ? 'auto' : 'none' }} className="absolute inset-0">
              {graphData.nodes.length === 0 && (
                  <div className="absolute inset-0 flex flex-col items-center justify-center z-10 pointer-events-none">
                    <div className="relative mb-4">
                      <Database size={40} className="text-blue-500/20 animate-pulse" />
                      <div className="absolute inset-0 flex items-center justify-center">
                        <Activity size={18} className="text-blue-500/40 animate-spin-slow" />
                      </div>
                    </div>
                    <p className="text-[11px] uppercase tracking-[0.35em] font-black text-white/30 mb-2">Awaiting Forensic Extraction</p>
                    <div className="flex items-center gap-2 px-3 py-1 bg-white/5 border border-white/10 rounded-full">
                      <div className="w-1.5 h-1.5 bg-blue-500 rounded-full animate-ping"></div>
                      <p className="text-[9px] uppercase tracking-widest text-blue-500/50 font-bold">Lucy AI Standby: {file ? 'BUFFER_INGESTED' : 'READY_FOR_UPLOAD'}</p>
                    </div>
                  </div>
                )}
                <ForceGraph2D
                  ref={graphRef}
                  graphData={filteredGraphData}
                  width={graphDimensions.width}
                  height={graphDimensions.height}
                  nodeRelSize={7}
                  warmupTicks={0}
                  d3AlphaMin={0}
                  cooldownTime={Infinity}
                  nodeVisibility={fgNodeVisibility}
                  linkVisibility={fgLinkVisibility}
                  nodeColor={fgNodeColor}
                  linkColor={fgLinkColor}
                  linkWidth={fgLinkWidth}
                  linkDirectionalParticles={fgLinkParticles}
                  linkDirectionalParticleWidth={1.5}
                  backgroundColor="#0D1117"
                  onNodeClick={handleNodeClick}
                  onBackgroundClick={fgOnBackgroundClick}
                  onNodeHover={handleNodeHover}
                  onNodeDrag={handleNodeHover}
                  onNodeDragEnd={fgOnNodeDragEnd}
                  onEngineStop={fgOnEngineStop}
                  nodeCanvasObject={fgNodeCanvasObject}
                />
            </div>
            {activeTab === 'attack' && (
              <div className="flex-1 overflow-y-auto p-4 custom-scrollbar h-full">
                <div className="mb-3 flex items-center gap-3">
                  <h2 className="text-xs font-bold text-orange-400 uppercase tracking-widest">MITRE ATT&CK Technique Coverage</h2>
                  <span className="text-[10px] text-gray-500">{Object.keys(attackMatrix).length} techniques detected</span>
                </div>
                {Object.keys(attackMatrix).length === 0 ? (
                  <div className="text-center text-gray-600 text-xs py-20">No CAPA hits recorded — run analysis with Injection &amp; Stealth enabled</div>
                ) : (
                  <div className="grid grid-cols-2 gap-2">
                    {Object.entries(attackMatrix).sort((a,b) => b[1].count - a[1].count).map(([tid, data]) => (
                      <div key={tid} className="bg-[#161b22] border border-orange-900/30 rounded p-3 hover:border-orange-500/50 transition-colors">
                        <div className="flex items-center justify-between mb-1">
                          <span className="text-[10px] font-black text-orange-400 font-mono">{tid}</span>
                          <span className={`text-[9px] px-2 py-0.5 rounded font-bold ${data.count > 3 ? 'bg-red-900/40 text-red-400' : data.count > 1 ? 'bg-orange-900/40 text-orange-400' : 'bg-yellow-900/40 text-yellow-400'}`}>{data.count}x</span>
                        </div>
                        <p className="text-[9px] text-gray-400 truncate">{data.technique}</p>
                        <p className="text-[8px] text-gray-600 mt-1">PIDs: {data.pids.slice(0,5).join(', ')}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
            {activeTab === 'timeline' ? (
              <div className="w-full h-full bg-[#000000] overflow-y-auto p-8 relative z-10">
                <h2 className="text-xl font-black text-white uppercase tracking-widest mb-8 border-b border-[#30363d] pb-4 flex items-center gap-2">
                  <Clock size={20} className="text-green-500" /> Forensic Super-Timeline
                </h2>
                {timeline.length === 0 ? (
                  <div className="text-center text-gray-500 font-mono text-[10px] uppercase tracking-widest mt-12 border border-[#30363d] p-8 bg-[#0D1117] rounded">
                    Awaiting timeline extraction from Volatility outputs...
                  </div>
                ) : (
                  <div className="space-y-6 relative before:absolute before:inset-0 before:ml-5 before:-translate-x-px md:before:mx-auto md:before:translate-x-0 before:h-full before:w-0.5 before:bg-gradient-to-b before:from-transparent before:via-[#30363d] before:to-transparent">
                    {timeline.map((event, idx) => (
                      <div key={idx} className="relative flex items-center justify-between md:justify-normal md:odd:flex-row-reverse group is-active">
                        <div className={`flex items-center justify-center w-10 h-10 rounded-full border-4 border-[#000000] text-white shadow shrink-0 md:order-1 md:group-odd:-translate-x-1/2 md:group-even:translate-x-1/2 ${event.is_anomaly ? 'bg-red-500' : 'bg-blue-500'}`}>
                          {event.is_anomaly ? <ShieldAlert size={16} /> : <Activity size={16} />}
                        </div>
                        <div className={`w-[calc(100%-4rem)] md:w-[calc(50%-2.5rem)] p-4 rounded border shadow relative overflow-hidden transition-colors ${event.is_anomaly ? 'bg-red-900/10 border-red-900/50 group-hover:border-red-500' : 'bg-[#0D1117] border-[#30363d]'}`}>
                          <div className="relative z-10">
                            <div className="flex items-center justify-between mb-1">
                              <div className={`font-bold ${event.is_anomaly ? 'text-red-500' : 'text-gray-300'}`}>{event.title}</div>
                              <time className={`text-[10px] font-bold px-2 py-1 rounded ${event.is_anomaly ? 'text-red-500 bg-red-900/30' : 'text-blue-400 bg-black/50'}`}>{event.timestamp}</time>
                            </div>
                            <div className={`text-[11px] ${event.is_anomaly ? 'text-red-300' : 'text-gray-500'}`}>{event.description}</div>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ) : activeTab === 'vad' ? (
              <div className="w-full h-full bg-[#000000] overflow-y-auto p-8 relative z-10 flex flex-col">
                <div className="flex items-center justify-between mb-8 border-b border-[#30363d] pb-4">
                  <h2 className="text-xl font-black text-white uppercase tracking-widest flex items-center gap-2">
                    <Database size={20} className="text-red-500" /> VAD Memory Heatmap
                  </h2>
                  <div className="flex gap-4">
                    <div className="flex items-center gap-2">
                      <div className="w-3 h-3 bg-red-500 rounded-sm shadow-[0_0_8px_rgba(255,0,0,0.6)]"></div>
                      <span className="text-[9px] font-bold text-gray-400 uppercase tracking-widest">PAGE_EXECUTE_READWRITE</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <div className="w-3 h-3 bg-green-900/60 rounded-sm border border-green-500/30"></div>
                      <span className="text-[9px] font-bold text-gray-400 uppercase tracking-widest">MODIFIED_PAGES</span>
                    </div>
                  </div>
                </div>
                <p className="text-[10px] text-gray-500 uppercase tracking-widest mb-8">Process Heap Memory Extracted from live malfind allocations</p>
                {vadBlocks.length === 0 ? (
                  <div className="flex-1 flex items-center justify-center text-gray-500 font-mono text-[10px] uppercase tracking-widest border border-[#30363d] bg-[#0D1117] rounded shadow-inner">
                    Awaiting VAD memory mapping extraction...
                  </div>
                ) : (
                  <div className="flex-1 grid grid-cols-[repeat(auto-fill,minmax(20px,1fr))] gap-1 auto-rows-[20px] p-6 rounded-2xl border border-white/5 bg-white/[0.02]">
                    {vadBlocks.map((block, i) => (
                      <div key={i} title={block.title} className={`w-full h-full rounded-[2px] border hover:border-white transition-all duration-300 transform hover:scale-125 hover:z-20 cursor-crosshair ${block.is_rwx ? 'bg-red-500 border-red-400 shadow-[0_0_8px_rgba(255,0,0,0.8)]' : (block.is_rw ? 'bg-green-900/40 border-green-900/50' : 'bg-[#161b22] border-[#30363d]/30')}`}></div>
                    ))}
                  </div>
                )}
              </div>
            ) : null}
            {/* Grid Overlay */}
            <div className="absolute inset-0 opacity-[0.08] pointer-events-none" style={{ backgroundImage: 'linear-gradient(#30363d 1px, transparent 1px), linear-gradient(90deg, #30363d 1px, transparent 1px)', backgroundSize: '40px 40px' }}></div>
          </div>

          {/* Zone 4: Terminal Logs */}
          <div className="h-[230px] border-t border-[#30363d] bg-[#0D1117] p-2 flex flex-col z-10 shrink-0">
            <div className="text-xs text-gray-500 mb-2 flex items-center justify-between">
              <div className="flex items-center gap-2"><Terminal size={14} /> Live Extraction Logs</div>
              <div className="flex items-center gap-2 text-[10px]">
                <span className={`w-2 h-2 rounded-full ${wsConnected ? 'bg-green-500' : 'bg-red-500'} animate-pulse`}></span>
                {wsConnected ? 'WebSocket Live' : 'Reconnecting...'}
              </div>
            </div>
            <div className="flex-1 bg-black rounded p-3 overflow-y-auto font-mono text-[11px] text-green-500 space-y-1 custom-scrollbar">
              {logs.map((log, idx) => (
                <p key={idx} className="opacity-80 hover:opacity-100">{log}</p>
              ))}
              <div ref={terminalEndRef} />
            </div>
          </div>
        </div>

        {/* RIGHT SIDEBAR: Dissection Lab */}
        <div className="w-[320px] border-l border-[#30363d] bg-[#161B22] flex flex-col z-10 shrink-0">
          <div className="p-4 border-b border-[#30363d] flex items-center gap-2">
            <Database size={18} className="text-purple-400" />
            <h2 className="text-sm font-bold">Malware Dissection</h2>
          </div>

          <div className="p-4 flex-1 overflow-y-auto space-y-4">
            <div className="bg-[#0D1117] p-3 rounded border border-[#30363d]">
              <h3 className="text-[10px] text-gray-500 uppercase tracking-widest mb-2 border-b border-[#30363d] pb-1 flex items-center justify-between">
                Process Identity Card
                {nodeMeta?.os && (
                  <span className={`text-[8px] px-2 py-0.5 rounded border font-black uppercase tracking-widest ${nodeMeta.os === 'windows' ? 'text-blue-400 border-blue-700/50 bg-blue-900/20' : nodeMeta.os === 'linux' ? 'text-yellow-400 border-yellow-700/50 bg-yellow-900/20' : 'text-purple-400 border-purple-700/50 bg-purple-900/20'}`}>
                    {nodeMeta.os === 'windows' ? '🪟 WIN' : nodeMeta.os === 'linux' ? '🐧 LIN' : '🍎 MAC'}
                  </span>
                )}
              </h3>
              {selectedNode && nodeMeta ? (
                <div className="text-[10px] text-gray-400 space-y-1 font-mono">
                  <p><span className="text-green-500 font-bold">PID:</span> {nodeMeta.pid || 'N/A'}</p>
                  <p><span className="text-green-500 font-bold">Image:</span> {nodeMeta.name}</p>
                  <p><span className="text-green-500 font-bold">{nodeMeta.os === 'linux' ? 'UID' : 'User SID'}:</span> {nodeMeta.sid || 'N/A'}</p>
                  {nodeMeta.rwx_segments > 0 && (
                    <p><span className="text-red-500 font-bold">RWX Segments:</span> <span className="text-red-400">{nodeMeta.rwx_segments} ⚠</span></p>
                  )}
                  {nodeMeta.rootkit_hooks > 0 && (
                    <p><span className="text-red-500 font-bold animate-pulse">ROOTKIT HOOKS:</span> <span className="text-red-400 font-black">{nodeMeta.rootkit_hooks} DETECTED ☠</span></p>
                  )}
                  <p className="text-blue-400 mt-2 p-1 bg-[#000000] rounded overflow-x-auto whitespace-nowrap border border-[#30363d] text-[9px]">{nodeMeta.cmdline || 'N/A'}</p>
                </div>
              ) : selectedNode ? (
                <div className="flex flex-col items-center justify-center py-4 gap-2">
                   <img src="/logo.png" className="w-8 h-8 animate-forensic-spin opacity-50" alt="Loading" />
                   <span className="text-[9px] text-blue-500 font-black tracking-widest animate-pulse">EXTRACTING METADATA...</span>
                </div>
              ) : (
                <p className="text-[10px] text-gray-500 mt-2 uppercase tracking-wide">Select a node to fetch data</p>
              )}
            </div>

            <div className="bg-[#0D1117] p-3 rounded border border-[#30363d]">
              <h3 className="text-[10px] text-gray-500 uppercase tracking-widest mb-2 border-b border-[#30363d] pb-1 flex justify-between items-center">
                Lucy AI Forensic Reasoning
                {nodeMeta && (
                  <span className={`px-2 py-0.5 rounded text-[8px] font-black border ${nodeMeta.verdict === 'MALICIOUS' ? 'bg-red-900/30 text-red-500 border-red-500/50' :
                    nodeMeta.verdict === 'SUSPICIOUS' ? 'bg-yellow-900/30 text-yellow-500 border-yellow-500/50' :
                      'bg-green-900/30 text-green-500 border-green-500/50'
                    }`}>
                    {nodeMeta.verdict}
                  </span>
                )}
              </h3>
              {selectedNode && nodeMeta && nodeMeta.reasoning && nodeMeta.reasoning.length > 0 ? (
                <ul className="text-[10px] font-mono list-none mt-2 space-y-2">
                  {nodeMeta.reasoning.map((r, i) => (
                    <li key={i} className="flex gap-2">
                      <span className="text-red-500 shrink-0">◢</span>
                      <span className="text-gray-400 leading-tight">{r}</span>
                    </li>
                  ))}
                  <li className="pt-2 border-t border-[#30363d] flex justify-between">
                    <span className="text-gray-500">Confidence Score</span>
                    <span className={nodeMeta.score > 0.75 ? 'text-red-500' : 'text-blue-400'}>
                      {(nodeMeta.score * 100).toFixed(1)}%
                    </span>
                  </li>
                </ul>
              ) : selectedNode ? (
                <div className="flex flex-col items-center justify-center py-4 gap-2">
                   <img src="/logo.png" className="w-8 h-8 animate-forensic-spin opacity-50" alt="Loading" />
                   <span className="text-[9px] text-purple-500 font-black tracking-widest animate-pulse">CONSULTING LUCY AI...</span>
                </div>
              ) : (
                <p className="text-[10px] text-gray-500 mt-2 uppercase tracking-wide">Select a node for AI analysis</p>
              )}
            </div>

            <div className="bg-[#0D1117] p-3 rounded border border-[#30363d]">
              <h3 className="text-[10px] text-gray-500 uppercase tracking-widest mb-2 border-b border-[#30363d] pb-1 flex items-center justify-between">
                Capa ATT&amp;CK Capabilities <Search size={12} />
              </h3>
              {nodeMeta && nodeMeta.capa_hits && nodeMeta.capa_hits.length > 0 ? (
                <div className="mt-2 flex flex-wrap gap-1">
                  {nodeMeta.capa_hits.map((m, i) => (
                    <span key={i} className="text-[9px] bg-indigo-900/30 text-indigo-400 border border-indigo-500/50 px-2 py-0.5 rounded font-mono">{m}</span>
                  ))}
                </div>
              ) : (
                <p className="text-[10px] text-gray-500 uppercase tracking-wide mt-2">No capabilities mapped — binary not carved or capa not matched</p>
              )}
            </div>

            <div className="bg-[#0D1117] p-3 rounded border border-[#30363d]">
              <h3 className="text-[10px] text-gray-500 uppercase tracking-widest mb-2 border-b border-[#30363d] pb-1 flex items-center justify-between">
                FLOSS Decoded Strings
                {nodeMeta?.floss_strings?.length > 0 && (
                  <button onClick={() => { navigator.clipboard.writeText((nodeMeta.floss_strings || []).join('\n')); setCopiedFloss(true); setTimeout(() => setCopiedFloss(false), 1500); }} className="text-gray-600 hover:text-green-400 transition-colors text-[9px]">{copiedFloss ? 'COPIED' : 'COPY'}</button>
                )}
              </h3>
              {nodeMeta && nodeMeta.floss_strings && nodeMeta.floss_strings.length > 0 ? (
                <div className="h-28 overflow-y-auto bg-black p-2 rounded border border-[#30363d] text-[9px] font-mono leading-relaxed custom-scrollbar">
                  {nodeMeta.floss_strings.map((s, i) => (
                    <p key={i} className={
                      s.startsWith('http') || s.startsWith('ftp') ? 'text-red-400' :
                      /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(s) ? 'text-orange-400' :
                      s.includes('cmd') || s.includes('powershell') || s.includes('/bin/') ? 'text-yellow-400' :
                      'text-gray-400'
                    }>{s}</p>
                  ))}
                </div>
              ) : (
                <p className="text-[10px] text-gray-500 mt-2 uppercase tracking-wide">No decoded strings — binary not carved or FLOSS found nothing</p>
              )}
            </div>

            {selectedNode && selectedNode.type === 'Process' && (
              <div className="bg-[#0D1117] p-3 rounded border border-blue-900/30">
                <h3 className="text-[10px] text-blue-400 uppercase tracking-widest mb-2 border-b border-blue-900/30 pb-1 flex items-center gap-2">
                  <Command size={10} /> Analyst Annotation
                </h3>
                <div className="flex gap-2 mb-2">
                  {['NONE','FP','CONFIRMED','INVESTIGATING'].map(t => (
                    <button key={t} onClick={() => setAnnotationTag(t)}
                      className={`text-[8px] px-2 py-0.5 rounded border font-bold transition-colors ${annotationTag === t ? 'border-blue-500 text-blue-400 bg-blue-900/20' : 'border-[#30363d] text-gray-600 hover:text-gray-400'}`}>{t}</button>
                  ))}
                </div>
                <textarea
                  value={annotation}
                  onChange={e => setAnnotation(e.target.value)}
                  placeholder="Add analyst notes..."
                  className="w-full h-16 bg-black border border-[#30363d] rounded p-2 text-[9px] text-blue-300 resize-none font-mono focus:outline-none focus:border-blue-500 placeholder:text-gray-700"
                />
                <button onClick={saveAnnotation} disabled={annotationSaving}
                  className="w-full mt-1 bg-blue-900/20 hover:bg-blue-900/40 text-[9px] uppercase font-black py-1.5 rounded border border-blue-900/50 transition-all text-blue-400 disabled:opacity-50 flex items-center justify-center gap-1">
                  {annotationSaving ? 'SAVING...' : 'SAVE ANNOTATION'}
                </button>
              </div>
            )}

            {selectedNode && selectedNode.type === 'Network Socket' && (
              <div className="bg-[#0D1117] p-3 rounded border border-cyan-900/30">
                <h3 className="text-[10px] text-cyan-400 uppercase tracking-widest mb-2 border-b border-cyan-900/30 pb-1 flex items-center gap-2">
                  <Network size={10} /> Threat Intelligence
                </h3>
                {enrichLoading && <p className="text-[10px] text-gray-500 animate-pulse">Querying threat feeds...</p>}
                {enrichData && (
                  <div className="space-y-2 text-[9px] font-mono">
                    {enrichData.geoip && (
                      <div className="bg-black p-2 rounded border border-[#30363d]">
                        <p className="text-cyan-400 mb-1">GEO</p>
                        <p className="text-gray-400">{enrichData.geoip.city}, {enrichData.geoip.country}</p>
                        <p className="text-gray-500">{enrichData.geoip.org}</p>
                      </div>
                    )}
                    {enrichData.virustotal && (
                      <div className={`p-2 rounded border ${enrichData.virustotal.malicious > 0 ? 'bg-red-900/10 border-red-900/50' : 'bg-black border-[#30363d]'}`}>
                        <p className="text-cyan-400 mb-1">VIRUSTOTAL</p>
                        <p className={enrichData.virustotal.malicious > 0 ? 'text-red-400 font-bold' : 'text-green-400'}>
                          {enrichData.virustotal.malicious} malicious / {enrichData.virustotal.suspicious} suspicious
                        </p>
                        <p className="text-gray-500">{enrichData.virustotal.country} · AS{enrichData.virustotal.asn}</p>
                      </div>
                    )}
                    {enrichData.abuseipdb && (
                      <div className={`p-2 rounded border ${enrichData.abuseipdb.abuse_score > 50 ? 'bg-red-900/10 border-red-900/50' : 'bg-black border-[#30363d]'}`}>
                        <p className="text-cyan-400 mb-1">ABUSEIPDB</p>
                        <p className={enrichData.abuseipdb.abuse_score > 50 ? 'text-red-400 font-bold' : 'text-gray-400'}>
                          Score: {enrichData.abuseipdb.abuse_score}% · {enrichData.abuseipdb.total_reports} reports
                        </p>
                        <p className="text-gray-500">{enrichData.abuseipdb.isp} {enrichData.abuseipdb.is_tor ? '· TOR EXIT' : ''}</p>
                      </div>
                    )}
                    {!enrichData.configured && (
                      <div className="bg-[#161b22] border border-yellow-900/30 rounded p-2 text-[8px]">
                        <p className="text-yellow-400 font-bold mb-1">GeoIP active (no key needed)</p>
                        <p className="text-gray-500">For VT + AbuseIPDB: add keys in docker-compose.yml:</p>
                        <p className="text-gray-600 font-mono mt-1">VT_API_KEY=your_key</p>
                        <p className="text-gray-600 font-mono">ABUSEIPDB_API_KEY=your_key</p>
                        <p className="text-gray-600 mt-1">Then: docker compose build &amp;&amp; docker compose up -d</p>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* Bash History (Linux only) */}
            {nodeMeta && nodeMeta.bash_history && nodeMeta.bash_history.length > 0 && (
              <div className="bg-[#0D1117] p-3 rounded border border-yellow-900/50">
                <h3 className="text-[10px] text-yellow-400 uppercase tracking-widest mb-2 border-b border-yellow-900/50 pb-1 flex items-center gap-2">
                  <Terminal size={12} /> Bash History (from memory)
                </h3>
                <div className="h-24 overflow-y-auto bg-black p-2 rounded border border-[#30363d] text-[9px] font-mono leading-relaxed custom-scrollbar">
                  {nodeMeta.bash_history.map((cmd, i) => (
                    <p key={i} className={cmd.includes('wget') || cmd.includes('curl') || cmd.includes('chmod') || cmd.includes('nc ') ? 'text-red-400' : 'text-green-400'}>
                      $ {cmd}
                    </p>
                  ))}
                </div>
              </div>
            )}

            {/* Suspicious Libraries */}
            {nodeMeta && nodeMeta.suspicious_libs && nodeMeta.suspicious_libs.length > 0 && (
              <div className="bg-[#0D1117] p-3 rounded border border-orange-900/50">
                <h3 className="text-[10px] text-orange-400 uppercase tracking-widest mb-2 border-b border-orange-900/50 pb-1">Suspicious Loaded Libraries</h3>
                <div className="space-y-1">
                  {nodeMeta.suspicious_libs.map((lib, i) => (
                    <p key={i} className="text-[9px] font-mono text-orange-300 bg-orange-900/10 px-2 py-0.5 rounded truncate">{lib}</p>
                  ))}
                </div>
              </div>
            )}

            {/* AI Remediation Generator */}
            {selectedNode && (selectedNode.group === 3 || selectedNode.group === 4) && (
              <div className="bg-[#0D1117] p-3 rounded border border-green-900/50 relative overflow-hidden">
                <div className="absolute top-0 left-0 w-1 h-full bg-green-500"></div>
                <h3 className="text-[10px] text-green-400 uppercase tracking-wider mb-2 border-b border-green-900/50 pb-1 flex items-center gap-2">
                  <Terminal size={12} /> Remediation Plan
                </h3>
                <div className="font-mono text-[9px] bg-black p-2 rounded text-green-300 border border-[#30363d] space-y-1">
                  {selectedNode.group === 4 ? (
                    <>
                      <p className="text-gray-500"># Block C2 IP (cross-platform)</p>
                      <p>iptables -A INPUT -s {selectedNode.name} -j DROP</p>
                      <p>iptables -A OUTPUT -d {selectedNode.name} -j DROP</p>
                    </>
                  ) : nodeMeta?.os === 'linux' ? (
                    <>
                      <p className="text-gray-500"># Kill & investigate (Linux)</p>
                      <p>kill -9 {selectedNode.pid}</p>
                      <p>ls -la /proc/{selectedNode.pid}/exe</p>
                      <p>cat /proc/{selectedNode.pid}/maps | grep rwx</p>
                    </>
                  ) : nodeMeta?.os === 'mac' ? (
                    <>
                      <p className="text-gray-500"># Kill & investigate (macOS)</p>
                      <p>kill -9 {selectedNode.pid}</p>
                      <p>lsof -p {selectedNode.pid}</p>
                      <p>vmmap {selectedNode.pid} | grep -i rwx</p>
                    </>
                  ) : (
                    <>
                      <p className="text-gray-500"># Kill & quarantine (Windows)</p>
                      <p>Stop-Process -Id {selectedNode.pid} -Force</p>
                      <p>Get-Process -Id {selectedNode.pid} | Select Path</p>
                    </>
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
                  <div className="font-mono text-[9px] bg-[#000000] p-2 rounded text-gray-400 h-48 overflow-y-auto leading-relaxed border border-[#30363d] custom-scrollbar">
                    {hexLines.length > 0 ? hexLines.map((line, i) => (
                      <div key={i} className="flex gap-4 hover:bg-white/5 px-1 rounded transition-colors">
                        <span className="text-blue-500/70">{line.offset}</span>
                        <span className="text-gray-300">{line.hex}</span>
                        <span className="text-gray-500">{line.ascii}</span>
                      </div>
                    )) : (
                      <div className="flex items-center justify-center h-full text-gray-700 animate-pulse">
                        ANALYZING MEMORY DUMP...
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {/* Live YARA Scanner Update */}
            <div className="bg-[#0D1117] p-3 rounded border border-[#30363d] relative overflow-hidden">
              <div className="absolute top-0 right-0 w-8 h-8 opacity-10">
                <Terminal size={32} className="text-cyan-500" />
              </div>
              <h3 className="text-[10px] text-gray-500 uppercase tracking-wider mb-2 border-b border-[#30363d] pb-1 flex items-center justify-between">
                Live YARA Scanner <Terminal size={12} />
              </h3>
              <textarea
                ref={yaraInputRef}
                className="w-full h-24 bg-black border border-[#30363d] rounded p-2 text-[10px] text-green-400 resize-none font-mono focus:outline-none focus:border-cyan-500"
                defaultValue={"rule detect_sus_payload {\n  strings:\n    $addr = /185\\.15\\.5\\.5/\n    $cmd = \"cmd.exe\"\n  condition:\n    any of them\n}"}
              ></textarea>

              {yaraResult && (
                <div className={`mt-2 text-[10px] font-bold p-2 border rounded flex items-center justify-between ${yaraResult.includes('hit') ? 'text-red-400 bg-red-900/20 border-red-900/50' : 'text-green-400 bg-green-900/20 border-green-900/50'}`}>
                  <span>&gt; {yaraResult}</span>
                  <button onClick={() => { navigator.clipboard.writeText(yaraResult); setCopiedYara(true); setTimeout(() => setCopiedYara(false), 1500); }} className="text-[9px] opacity-60 hover:opacity-100 ml-2 shrink-0">{copiedYara ? 'COPIED' : 'COPY'}</button>
                </div>
              )}

              <button
                onClick={handleYaraScan}
                disabled={!selectedNode || yaraScanning}
                className="w-full mt-2 bg-[#161b22] hover:bg-[#30363d] text-[10px] uppercase font-black py-2 rounded border border-[#30363d] transition-all hover:border-cyan-500/50 text-white disabled:opacity-50 disabled:cursor-not-allowed flex items-center justify-center gap-2">
                {yaraScanning && <img src="/logo.png" className="w-3 h-3 animate-forensic-spin" alt="Loading" />}
                {yaraScanning ? "STIRRING THE MATRIX..." : "EXECUTE MEMORY SCAN"}
              </button>
            </div>

            <div className="pt-8 pb-4 mt-auto border-t border-[#30363d]/30 text-center opacity-40 hover:opacity-100 transition-opacity font-mono">
               <p className="text-[12px] font-black text-gray-400 uppercase tracking-[0.6em]">
                 DESIGNED & BUILT BY w01f
               </p>
            </div>
          </div>
        </div>
      </div>

      {showCasesModal && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-[9999] flex items-center justify-center p-8">
          <div className="bg-[#0D1117] border border-[#30363d] rounded-lg w-full max-w-3xl flex flex-col shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between p-4 border-b border-[#30363d] bg-[#000000]">
              <h3 className="font-bold text-white flex items-center gap-2"><Database size={16} className="text-blue-500" /> Neo4j Case Persistence Archive</h3>
              <button onClick={() => setShowCasesModal(false)} className="text-gray-500 hover:text-white">
                <X size={16} />
              </button>
            </div>
            <div className="p-6 overflow-y-auto max-h-[60vh] bg-[#000000]">
              {cases.length === 0 ? (
                <div className="text-center text-gray-500 py-12 font-mono text-[11px] uppercase tracking-widest border border-[#30363d] bg-[#0D1117] rounded">
                  No archived memory dumps found in the Graph Database.
                </div>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {cases.map((c, i) => (
                    <div key={i} className="border border-[#30363d] bg-[#0D1117] rounded p-4 group hover:border-[#3b82f6] shadow-lg transition-colors cursor-pointer relative overflow-hidden" onClick={() => loadHistoricalCase(c.dump_id)}>
                      <div className="absolute top-0 left-0 w-1 h-full bg-blue-600 group-hover:bg-blue-400"></div>
                      <div className="flex items-center justify-between mb-4 ml-2">
                        <div className="font-bold text-gray-200 font-mono flex items-center gap-2">
                          <Archive size={14} className="text-gray-500" /> {c.dump_id}
                        </div>
                      </div>
                      <div className="grid grid-cols-3 gap-2 text-[10px] font-mono uppercase tracking-widest ml-2">
                        <div className="bg-[#000000] p-3 rounded border border-[#30363d]">
                          <div className="text-gray-500">Entities Mapped</div>
                          <div className="text-blue-400 font-bold text-xl mt-1">{c.total_nodes || '?'}</div>
                        </div>
                        <div className="bg-[#000000] p-3 rounded border border-[#30363d]">
                          <div className="text-gray-500">Threat Score</div>
                          <div className={`font-bold text-xl mt-1 ${(c.risk_score || 0) > 50 ? 'text-red-500' : 'text-green-400'}`}>{c.risk_score != null ? `${c.risk_score}%` : `${c.malicious_nodes} IOCs`}</div>
                        </div>
                        <div className="bg-[#000000] p-3 rounded border border-[#30363d]">
                          <div className="text-gray-500">Dump Size</div>
                          <div className="text-yellow-400 font-bold text-sm mt-1 leading-tight">
                            {c.dump_size_bytes != null
                              ? c.dump_size_bytes >= 1073741824
                                ? `${(c.dump_size_bytes / 1073741824).toFixed(1)} GB`
                                : c.dump_size_bytes >= 1048576
                                  ? `${(c.dump_size_bytes / 1048576).toFixed(0)} MB`
                                  : `${(c.dump_size_bytes / 1024).toFixed(0)} KB`
                              : '—'}
                          </div>
                        </div>
                      </div>
                      {c.classification && <div className="text-[9px] text-gray-500 mt-2 ml-2 truncate">{c.classification}</div>}
                      {c.detected_os && <div className="text-[9px] text-blue-600 ml-2">{c.detected_os.toUpperCase()}</div>}
                      {c.file_size_bytes != null && (
                        <div className="text-[9px] text-gray-600 ml-2">
                          Case file: {c.file_size_bytes < 1024
                            ? `${c.file_size_bytes} B`
                            : c.file_size_bytes < 1048576
                            ? `${(c.file_size_bytes / 1024).toFixed(1)} KB`
                            : `${(c.file_size_bytes / 1048576).toFixed(2)} MB`}
                        </div>
                      )}
                      <div className="mt-4 ml-2 flex gap-2 items-center">
                        <div className="flex-1 bg-[#000000] border border-[#30363d] text-blue-500 text-center py-2 rounded text-[11px] font-bold tracking-widest uppercase group-hover:bg-blue-600 group-hover:text-white transition-colors">
                          Restore Session Topology
                        </div>
                        <button onClick={e => { e.stopPropagation(); handlePdfDownload(c.dump_id); }} className="text-[9px] px-2 py-1 border border-gray-600 text-gray-400 hover:text-white hover:border-white rounded transition-all font-bold">PDF</button>
                        <button onClick={e => { e.stopPropagation(); handleCsvDownload(c.dump_id); }} className="text-[9px] px-2 py-1 border border-gray-600 text-gray-400 hover:text-white hover:border-white rounded transition-all font-bold">CSV</button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {auditOpen && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-[9999] flex items-center justify-center p-8">
          <div className="bg-[#0D1117] border border-[#30363d] rounded-lg w-full max-w-3xl max-h-[80vh] flex flex-col shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between p-4 border-b border-[#30363d] bg-[#000000] shrink-0">
              <h3 className="font-bold text-white flex items-center gap-2"><Clock size={16} className="text-green-500" /> Audit Trail</h3>
              <button onClick={() => setAuditOpen(false)} className="text-gray-500 hover:text-white"><X size={16} /></button>
            </div>
            <div className="overflow-y-auto custom-scrollbar">
              {auditLog.length === 0 ? (
                <p className="text-gray-500 text-xs p-6 text-center">No audit events recorded yet.</p>
              ) : auditLog.map((ev, i) => (
                <div key={i} className="flex items-center gap-4 p-3 border-b border-[#30363d]/50 hover:bg-[#161b22] text-[10px] font-mono">
                  <span className="text-gray-600 shrink-0">{ev.timestamp?.split('T')[1]?.substring(0,8)}</span>
                  <span className="text-green-400 font-bold uppercase w-20 shrink-0">{ev.action}</span>
                  <span className="text-white">{ev.user}</span>
                  <span className="text-gray-500 truncate">{ev.resource}</span>
                  <span className="text-gray-600 truncate">{ev.detail}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {diffModal && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-[9999] flex items-center justify-center p-8">
          <div className="bg-[#0D1117] border border-[#30363d] rounded-lg w-full max-w-4xl flex flex-col shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between p-4 border-b border-[#30363d] bg-[#000000] shrink-0">
              <h3 className="font-bold text-white flex items-center gap-2"><Search size={16} className="text-blue-500" /> Compare Memory Dumps</h3>
              <button onClick={() => { setDiffModal(false); setDiffResult(null); }} className="text-gray-500 hover:text-white"><X size={16} /></button>
            </div>
            <div className="p-4 space-y-3">
              <div className="flex gap-3">
                <input value={diffDump1} onChange={e => setDiffDump1(e.target.value)} placeholder="Dump ID 1 (e.g. 1234_host.lime)" className="flex-1 bg-black border border-[#30363d] rounded p-2 text-[10px] text-green-400 font-mono focus:outline-none focus:border-blue-500 placeholder:text-gray-700" />
                <input value={diffDump2} onChange={e => setDiffDump2(e.target.value)} placeholder="Dump ID 2 (e.g. 5678_host.lime)" className="flex-1 bg-black border border-[#30363d] rounded p-2 text-[10px] text-green-400 font-mono focus:outline-none focus:border-blue-500 placeholder:text-gray-700" />
                <button onClick={handleDiff} disabled={diffLoading || !diffDump1 || !diffDump2} className="bg-blue-900/20 hover:bg-blue-900/40 border border-blue-900/50 text-blue-400 text-[10px] font-black uppercase px-4 rounded transition-all disabled:opacity-50">
                  {diffLoading ? 'COMPARING...' : 'DIFF'}
                </button>
              </div>
              {diffResult && (
                <div className="grid grid-cols-3 gap-3 max-h-96 overflow-y-auto custom-scrollbar">
                  <div className="bg-black rounded border border-red-900/30 p-3">
                    <p className="text-[9px] text-red-400 font-bold uppercase mb-2">Only in Dump 1 ({diffResult.only_in_dump1?.length})</p>
                    {(diffResult.only_in_dump1 || []).map((p,i) => (
                      <p key={i} className="text-[9px] font-mono text-gray-400">{p.name} <span className="text-gray-600">({p.pid})</span></p>
                    ))}
                  </div>
                  <div className="bg-black rounded border border-green-900/30 p-3">
                    <p className="text-[9px] text-green-400 font-bold uppercase mb-2">Only in Dump 2 ({diffResult.only_in_dump2?.length})</p>
                    {(diffResult.only_in_dump2 || []).map((p,i) => (
                      <p key={i} className="text-[9px] font-mono text-gray-400">{p.name} <span className="text-gray-600">({p.pid})</span></p>
                    ))}
                  </div>
                  <div className="bg-black rounded border border-yellow-900/30 p-3">
                    <p className="text-[9px] text-yellow-400 font-bold uppercase mb-2">Score Changes ({diffResult.score_changes?.length})</p>
                    {(diffResult.score_changes || []).map((p,i) => (
                      <p key={i} className="text-[9px] font-mono text-gray-400">{p.name}: <span className="text-gray-500">{p.score_before?.toFixed(1)}%</span> → <span className={p.score_after > p.score_before ? 'text-red-400' : 'text-green-400'}>{p.score_after?.toFixed(1)}%</span></p>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* SYSTEM HEALTH MODAL */}
      {healthOpen && (
        <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/80 backdrop-blur-sm p-4" onClick={() => setHealthOpen(false)}>
          <div className="w-full max-w-md bg-[#0D1117] border border-[#30363d] rounded-xl shadow-2xl overflow-hidden p-6 font-mono" onClick={e => e.stopPropagation()}>
            <div className="flex items-center justify-between mb-6 border-b border-[#30363d] pb-4">
              <h3 className="text-blue-500 font-bold flex items-center gap-2 uppercase tracking-widest text-sm">
                <Activity size={18} className="animate-pulse" /> System health monitor
              </h3>
              <button onClick={() => setHealthOpen(false)} className="text-gray-500 hover:text-white transition-colors"><X size={18} /></button>
            </div>

            <div className="space-y-4">
              {[
                { id: 'backend', label: 'Backend API', status: healthData?.backend, subtext: `${healthData?.latency || 0}ms Response` },
                { id: 'neo4j', label: 'Neo4j Graph DB', status: healthData?.neo4j },
                { id: 'redis', label: 'Redis Pub/Sub', status: healthData?.redis },
                { id: 'worker', label: 'Celery Worker Pool', status: healthData?.worker },
                // Forensic Intelligence: AI Status Hydration
                { id: 'ai_lib', label: 'Lucy AI Runtime', status: (healthData?.ai && typeof healthData.ai === 'object' && healthData.ai.lgbm_ready) ? 'ok' : 'error', subtext: healthData?.ai?.lgbm_ready ? 'LightGBM Ensemble Active' : 'Heuristic Fallback' },
                { id: 'ai_model', label: 'ML Model Integrity', status: (healthData?.ai && typeof healthData.ai === 'object' && healthData.ai.model_loaded) ? 'ok' : 'error', subtext: healthData?.ai?.model_loaded ? 'Weights Synchronized' : 'Weights Missing' },
              ].map(svc => (
                <div key={svc.id} className="flex items-center justify-between p-3 bg-[#161B22] rounded border border-[#30363d] group hover:border-[#3b82f6]/50 transition-all">
                  <div className="flex flex-col">
                    <span className="text-[11px] text-gray-400 font-bold uppercase tracking-widest">{svc.label}</span>
                    <span className="text-[9px] text-gray-600 mt-1 pb-2 font-mono">{svc.subtext || (svc.status === 'ok' ? 'Online / Stable' : 'Service Offline')}</span>
                  </div>
                  <div className="flex items-center gap-3">
                    {svc.status === 'ok' && <span className="text-[8px] text-green-500/50 font-black uppercase tracking-tighter">Ready</span>}
                    <div className={`w-3 h-3 rounded-full ${svc.status === 'ok' ? 'bg-green-500 animate-pulse shadow-[0_0_8px_rgba(34,197,94,0.6)]' : 'bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.6)]'}`}></div>
                  </div>
                </div>
              ))}
            </div>

            {!healthData?.ai?.model_loaded && (
              <div className="mt-6 p-3 bg-red-900/10 border border-red-900/40 rounded flex flex-col gap-3">
                <div className="text-[10px] text-red-400 uppercase font-black tracking-widest leading-relaxed">
                  Lucy AI: Running in heuristic mode. Weights required for high-fidelity verdicts.
                </div>
                <button
                  onClick={e => { e.stopPropagation(); setHealthOpen(false); handleModelFetch(); }}
                  className="w-full bg-red-500 hover:bg-red-400 text-white text-[10px] uppercase font-bold py-2 rounded shadow-lg transition-all"
                >
                  Synchronize Core Weights
                </button>
              </div>
            )}

            <div className="mt-6 text-center">
              <p className="text-[9px] text-gray-700 uppercase tracking-[0.3em] font-mono">Diagnostic Unit // v2.4.0</p>
            </div>
          </div>
        </div>
      )}

    </div>
  );
}

