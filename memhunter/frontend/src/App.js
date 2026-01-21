import React, { useState } from 'react';
import api from './api';
import GraphView from './GraphView';
import './index.css';

function App() {
    const [file, setFile] = useState(null);
    const [graphData, setGraphData] = useState({ nodes: [], links: [] });
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState(null);

    const handleFileChange = (e) => {
        setFile(e.target.files[0]);
    };

    const handleAnalyze = async () => {
        if (!file) return;

        setLoading(true);
        setError(null);
        const formData = new FormData();
        formData.append('file', file);

        try {
            const response = await api.post('/analyze', formData);
            setGraphData(response.data);
        } catch (err) {
            console.error(err);
            setError("Failed to analyze memory dump. Check backend.");
        } finally {
            setLoading(false);
        }
    };

    return (
        <div className="app-container">
            <header className="app-header">
                <h1>MEMHUNTER <span className="gnn-tag">GNN</span></h1>
                <p className="subtitle">AI-POWERED MEMORY FORENSICS</p>
            </header>

            <main className="main-content">
                <div className="controls-panel">
                    <div className="upload-box">
                        <input type="file" onChange={handleFileChange} id="file-upload" className="hidden-input" />
                        <label htmlFor="file-upload" className="upload-btn">
                            {file ? file.name : "Select RAM Dump"}
                        </label>
                        <button onClick={handleAnalyze} disabled={!file || loading} className="analyze-btn">
                            {loading ? "SCANNING..." : "INITIATE SCAN"}
                        </button>
                    </div>

                    {error && <div className="error-msg">{error}</div>}

                    <div className="stats-panel">
                        <h3>Session Stats</h3>
                        <div className="stat-item">
                            <span>Nodes:</span> <span>{graphData.nodes.length}</span>
                        </div>
                        <div className="stat-item">
                            <span>Links:</span> <span>{graphData.links.length}</span>
                        </div>
                        <div className="stat-item">
                            <span>Threats:</span> <span className="threat-count">
                                {graphData.nodes.filter(n => n.anomaly_score > 0.8).length}
                            </span>
                        </div>
                    </div>
                </div>

                <div className="graph-panel">
                    <GraphView graphData={graphData} />
                </div>
            </main>
        </div>
    );
}

export default App;
