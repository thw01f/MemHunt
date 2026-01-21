import React, { useRef, useEffect } from 'react';
import ForceGraph2D from 'react-force-graph-2d';

const GraphView = ({ graphData }) => {
    const fgRef = useRef();

    useEffect(() => {
        if (fgRef.current && graphData.nodes.length > 0) {
            fgRef.current.d3Force('charge').strength(-300);
            fgRef.current.zoomToFit(400);
        }
    }, [graphData]);

    const paintNode = (node, ctx, globalScale) => {
        // Colors
        const PROCESS_COLOR = '#00f0ff'; // Cyber Blue
        const IP_COLOR = '#ffa500';      // Orange
        const MALICIOUS_COLOR = '#ff003c'; // Cyber Red

        let color = node.type === 'process' ? PROCESS_COLOR : IP_COLOR;
        let isMalicious = node.anomaly_score > 0.8;

        if (isMalicious) {
            color = MALICIOUS_COLOR;
        }

        const label = node.name;
        const fontSize = 12 / globalScale;
        const radius = node.type === 'process' ? 5 : 3;

        // Pulse effect for malicious nodes
        if (isMalicious) {
            const time = new Date().getTime();
            const pulse = Math.sin(time / 200) * 2 + 2; // Pulse variance
            ctx.beginPath();
            ctx.arc(node.x, node.y, radius + pulse, 0, 2 * Math.PI, false);
            ctx.fillStyle = 'rgba(255, 0, 60, 0.3)';
            ctx.fill();
        }

        // Draw Node
        ctx.beginPath();
        ctx.arc(node.x, node.y, radius, 0, 2 * Math.PI, false);
        ctx.fillStyle = color;
        ctx.fill();

        // Text Label
        ctx.font = `${fontSize}px Sans-Serif`;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillStyle = 'rgba(255, 255, 255, 0.8)';
        ctx.fillText(label, node.x, node.y + radius + 4);
    };

    return (
        <div style={{ border: '1px solid #333', borderRadius: '8px', overflow: 'hidden' }}>
            <ForceGraph2D
                ref={fgRef}
                width={800}
                height={600}
                graphData={graphData}
                backgroundColor="#050510" // Dark background
                nodeCanvasObject={paintNode}
                linkColor={() => 'rgba(255, 255, 255, 0.2)'}
                nodeLabel="details" // Tooltip
            />
        </div>
    );
};

export default GraphView;
