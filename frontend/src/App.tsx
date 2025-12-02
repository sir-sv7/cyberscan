/**
 * CyberScan - Automated Penetration Testing Tool
 * Main Application Component
 */

import React, { useState, useEffect, useRef } from 'react';
import { Terminal, Shield, CheckCircle, Activity, Play, Server, Globe, ChevronDown, ChevronUp, AlertTriangle, X } from 'lucide-react';

// Configuration
const API_BASE = 'http://localhost:8000';
const WS_URL = 'ws://localhost:8000/ws/logs';

// Type Definitions
interface Log {
  type: string;
  message: string;
  level: string;
}

interface ScanResult {
  name: string;
  severity: string;
  description: string;
  evidence: string;
  endpoint: string;
  full_list?: string[];
}

interface ResultsState {
  recon: ScanResult[];
  vulns: ScanResult[];
  info: ScanResult[];
}

interface StatCardProps {
  title: string;
  count: number | string;
  icon: React.ReactNode;
  color: string;
  isText?: boolean;
}

interface ResultGroupProps {
  title: string;
  items: ScanResult[];
  color: string;
  icon: React.ReactNode;
}

/**
 * Validate and format target URL or IP
 */
function formatTarget(input: string): string {
  const ipPattern = /^(\d{1,3}\.){3}\d{1,3}$/;
  let formatted = input.trim();

  if (ipPattern.test(formatted)) {
    return `http://${formatted}`;
  } else if (!formatted.startsWith('http://') && !formatted.startsWith('https://')) {
    return `https://${formatted}`;
  }

  return formatted;
}

/**
 * Security Disclaimer Modal
 */
function DisclaimerModal({ onClose }: { onClose: () => void }) {
  return (
    <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 animate-in fade-in duration-300">
      <div className="bg-[#0a0a0a] border-2 border-hacker-green rounded-lg max-w-2xl w-full shadow-[0_0_50px_rgba(0,255,65,0.3)] animate-in zoom-in duration-300">
        {/* Header */}
        <div className="bg-gradient-to-r from-red-950/50 to-orange-950/50 border-b border-red-900/50 p-6 flex items-center gap-3">
          <AlertTriangle className="w-8 h-8 text-red-500" />
          <div className="flex-1">
            <h2 className="text-xl font-bold text-white">Security Disclaimer</h2>
            <p className="text-sm text-gray-400">Please read carefully before using this tool</p>
          </div>
          <button
            onClick={onClose}
            className="text-gray-500 hover:text-white transition-colors"
          >
            <X className="w-6 h-6" />
          </button>
        </div>

        {/* Content */}
        <div className="p-6 space-y-4 text-gray-300">
          <div className="bg-red-950/20 border border-red-900/50 rounded p-4">
            <h3 className="font-bold text-red-400 mb-2 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4" />
              Legal Warning
            </h3>
            <ul className="text-sm space-y-2 list-disc list-inside text-gray-400">
              <li>Only scan targets you have explicit permission to test</li>
              <li>Unauthorized scanning may be illegal in your jurisdiction</li>
              <li>You are solely responsible for your actions</li>
              <li>This tool is for educational and authorized testing only</li>
            </ul>
          </div>

          <div className="bg-blue-950/20 border border-blue-900/50 rounded p-4">
            <h3 className="font-bold text-blue-400 mb-2">About CyberScan</h3>
            <p className="text-sm text-gray-400">
              CyberScan is an automated reconnaissance and security scanning tool designed for
              security professionals and ethical hackers. It performs various security checks
              including DNS lookup, subdomain enumeration, port scanning, and more.
            </p>
          </div>

          <div className="bg-green-950/20 border border-green-900/50 rounded p-4">
            <h3 className="font-bold text-hacker-green mb-2">Developer</h3>
            <p className="text-sm text-gray-400">
              Developed by <span className="text-hacker-green font-bold">@sir-sv7</span>
            </p>
            <p className="text-xs text-gray-500 mt-1">
              For educational purposes and authorized security testing
            </p>
          </div>
        </div>

        {/* Footer */}
        <div className="border-t border-gray-800 p-6 flex justify-end gap-3">
          <button
            onClick={onClose}
            className="px-6 py-2 bg-hacker-green text-black font-bold rounded hover:bg-[#00cc33] transition-all hover:shadow-[0_0_20px_rgba(0,255,65,0.5)]"
          >
            I Understand & Agree
          </button>
        </div>
      </div>
    </div>
  );
}

/**
 * Main Application Component
 */
function App() {
  // State Management
  const [target, setTarget] = useState<string>('');
  const [scanning, setScanning] = useState<boolean>(false);
  const [logs, setLogs] = useState<Log[]>([]);
  const [results, setResults] = useState<ResultsState>({
    recon: [],
    vulns: [],
    info: []
  });
  const [wsConnected, setWsConnected] = useState(false);
  const [showDisclaimer, setShowDisclaimer] = useState(true);
  const logEndRef = useRef<HTMLDivElement>(null);

  /**
   * WebSocket Connection Management
   */
  useEffect(() => {
    let ws: WebSocket;

    const connectWs = () => {
      ws = new WebSocket(WS_URL);

      ws.onopen = () => {
        setWsConnected(true);
        setLogs(prev => [...prev, {
          type: 'log',
          message: 'System connected to scan engine',
          level: 'SUCCESS'
        }]);
      };

      ws.onclose = () => {
        setWsConnected(false);
        setLogs(prev => [...prev, {
          type: 'log',
          message: 'Connection lost. Attempting to reconnect...',
          level: 'ERROR'
        }]);
        setTimeout(connectWs, 3000);
      };

      ws.onerror = () => {
        setWsConnected(false);
      };

      ws.onmessage = (event) => {
        const data = JSON.parse(event.data);
        if (data.type === 'log') {
          setLogs(prev => [...prev, data]);

          if (data.message.includes('completed successfully') ||
            data.message.includes('Scan completed')) {
            setScanning(false);
          }
        } else if (data.type === 'result') {
          handleResult(data.data);
        }
      };
    };

    connectWs();

    return () => {
      if (ws) ws.close();
    };
  }, []);

  /**
   * Auto-scroll logs to bottom
   */
  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [logs]);

  /**
   * Handle incoming scan results - prevent duplicates
   */
  const handleResult = (result: ScanResult) => {
    setResults(prev => {
      const isDuplicate = prev.recon.some(
        r => r.name === result.name && r.endpoint === result.endpoint
      );

      if (isDuplicate) {
        return prev;
      }

      return { ...prev, recon: [...prev.recon, result] };
    });
  };

  /**
   * Start a new scan
   */
  const startScan = async () => {
    if (!target || !wsConnected) return;

    const formattedTarget = formatTarget(target);

    setScanning(true);
    setLogs([]);
    setResults({ recon: [], vulns: [], info: [] });

    try {
      const response = await fetch(
        `${API_BASE}/scan/start?target=${encodeURIComponent(formattedTarget)}`,
        { method: 'POST' }
      );

      if (!response.ok) {
        throw new Error('Failed to start scan');
      }

    } catch (e) {
      setLogs(prev => [...prev, {
        type: 'log',
        message: 'Failed to start scan command',
        level: 'ERROR'
      }]);
      setScanning(false);
    }
  };

  /**
   * Handle Enter key press
   */
  const handleKeyPress = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && !scanning && target && wsConnected) {
      startScan();
    }
  };

  return (
    <div className="min-h-screen bg-[#050505] text-gray-300 font-mono selection:bg-hacker-green selection:text-black relative overflow-hidden">
      <div className="scanline"></div>

      {/* Disclaimer Modal */}
      {showDisclaimer && <DisclaimerModal onClose={() => setShowDisclaimer(false)} />}

      {/* Navigation Bar */}
      <nav className="border-b border-gray-900 bg-black/50 backdrop-blur-sm sticky top-0 z-50">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="relative">
              <Shield className="w-8 h-8 text-hacker-green animate-pulse" />
              <div className="absolute inset-0 bg-hacker-green blur-lg opacity-20"></div>
            </div>
            <h1 className="text-xl font-bold tracking-widest text-white">
              CYBER<span className="text-hacker-green">SCAN</span>
              <span className="text-[10px] ml-2 text-gray-500 border border-gray-800 px-1 rounded">v1.0</span>
            </h1>
          </div>
          <div className="flex items-center gap-2">
            <div className={`w-2 h-2 rounded-full transition-all ${wsConnected
              ? 'bg-hacker-green shadow-[0_0_10px_#00ff41]'
              : 'bg-red-500 animate-pulse'
              }`}></div>
          </div>
        </div>
      </nav>

      {/* Main Content */}
      <main className="max-w-7xl mx-auto p-6 grid grid-cols-1 lg:grid-cols-12 gap-6">

        {/* Left Panel: Controls & Terminal */}
        <div className="lg:col-span-4 space-y-6">

          {/* Target Input */}
          <div className="bg-[#0a0a0a] border border-gray-800 rounded-lg p-1 shadow-2xl relative group">
            <div className="absolute -inset-0.5 bg-gradient-to-r from-hacker-green to-blue-600 rounded-lg opacity-20 group-hover:opacity-40 transition duration-500 blur"></div>
            <div className="relative bg-black p-5 rounded-lg">
              <label className="text-xs font-bold text-gray-500 mb-3 block flex items-center gap-2">
                <Globe className="w-3 h-3" /> TARGET
              </label>
              <input
                type="text"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                onKeyPress={handleKeyPress}
                placeholder="192.168.1.1 or example.com"
                className="w-full bg-[#111] border border-gray-800 rounded px-4 py-3 mb-3 text-white focus:outline-none focus:border-hacker-green focus:ring-1 focus:ring-hacker-green/50 transition-all font-mono text-sm placeholder:text-gray-700"
                disabled={scanning}
              />
              <button
                onClick={startScan}
                disabled={scanning || !wsConnected || !target}
                className={`w-full px-6 py-3 font-bold text-sm tracking-wider flex items-center justify-center gap-2 transition-all rounded ${scanning || !target || !wsConnected
                  ? 'bg-gray-800 text-gray-500 cursor-not-allowed border border-gray-800'
                  : 'bg-hacker-green text-black hover:bg-[#00cc33] hover:shadow-[0_0_20px_rgba(0,255,65,0.5)] border border-hacker-green'
                  }`}
              >
                {scanning ? (
                  <>
                    <Activity className="w-4 h-4 animate-spin" />
                    <span>SCANNING...</span>
                  </>
                ) : (
                  <>
                    <Play className="w-4 h-4" />
                    <span>START SCAN</span>
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Terminal */}
          <div className="bg-black border border-gray-800 rounded-lg overflow-hidden flex flex-col h-[600px] shadow-2xl relative">
            <div className="bg-[#111] px-4 py-2 border-b border-gray-800 flex items-center justify-between">
              <div className="flex items-center gap-2 text-gray-400 text-xs font-bold">
                <Terminal className="w-3 h-3" />
                <span>/scan-engine</span>
              </div>
              <div className="flex items-center gap-2">
                <div className={`w-2 h-2 rounded-full ${wsConnected ? 'bg-hacker-green' : 'bg-red-500'
                  }`}></div>
                <span className={`text-[10px] ${wsConnected ? 'text-hacker-green' : 'text-red-500'
                  }`}>
                  {wsConnected ? 'ONLINE' : 'OFFLINE'}
                </span>
              </div>
            </div>
            <div className="flex-1 p-4 overflow-y-auto font-mono text-xs space-y-1 scrollbar-thin bg-black/90">
              {logs.length === 0 && (
                <div className="text-gray-600 italic mt-2">
                  <span className="text-gray-700">$</span> Waiting for commands...
                </div>
              )}
              {logs.map((log, i) => (
                <div key={i} className="flex gap-2 animate-in fade-in slide-in-from-left-2 duration-300">
                  <span className={`w-1 h-4 rounded-full shrink-0 mt-0.5 ${log.level === 'ERROR' ? 'bg-red-500' :
                    log.level === 'SUCCESS' ? 'bg-hacker-green' :
                      log.level === 'WARNING' ? 'bg-yellow-500' :
                        'bg-blue-500'
                    }`}></span>
                  <span className="text-gray-600 shrink-0 select-none">
                    [{new Date().toLocaleTimeString()}]
                  </span>
                  <span className={`${log.level === 'ERROR' ? 'text-red-400' :
                    log.level === 'SUCCESS' ? 'text-hacker-green' :
                      log.level === 'WARNING' ? 'text-yellow-400' :
                        'text-gray-300'
                    }`}>
                    {log.message}
                  </span>
                </div>
              ))}
              {scanning && <div className="text-hacker-green terminal-cursor">_</div>}
              <div ref={logEndRef} />
            </div>
          </div>

        </div>

        {/* Right Panel: Dashboard */}
        <div className="lg:col-span-8 space-y-6">

          {/* Stats Row */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <StatCard
              title="Total Findings"
              count={results.recon.length}
              icon={<Activity className="w-5 h-5 text-hacker-green" />}
              color="green"
            />
            <StatCard
              title="System Status"
              count={scanning ? "Active" : "Ready"}
              icon={scanning ?
                <Activity className="w-5 h-5 text-blue-400 animate-spin" /> :
                <CheckCircle className="w-5 h-5 text-hacker-green" />
              }
              color={scanning ? "blue" : "green"}
              isText={true}
            />
            <StatCard
              title="Active Modules"
              count={7}
              icon={<Server className="w-5 h-5 text-gray-400" />}
              color="gray"
            />
          </div>

          {/* Results Area */}
          <div className="space-y-6">
            {results.recon.length > 0 && (
              <ResultGroup
                title="Reconnaissance Results"
                items={results.recon}
                color="blue"
                icon={<Globe className="w-4 h-4" />}
              />
            )}

            {results.recon.length === 0 && !scanning && (
              <div className="h-64 border border-dashed border-gray-800 rounded-lg flex flex-col items-center justify-center text-gray-600">
                <Activity className="w-12 h-12 mb-4 opacity-20" />
                <p className="text-sm">No scan results yet. Enter a target and click START SCAN.</p>
                <p className="text-xs mt-2 text-gray-700">
                  Modules: DNS • WHOIS • Subdomains • Ports • Services • WAF • Tech
                </p>
              </div>
            )}

            {scanning && results.recon.length === 0 && (
              <div className="h-64 border border-gray-800 rounded-lg flex flex-col items-center justify-center text-gray-500">
                <Activity className="w-12 h-12 mb-4 animate-spin text-hacker-green" />
                <p className="text-sm">Scanning in progress...</p>
                <p className="text-xs mt-2 text-gray-700">Please wait while we analyze the target</p>
              </div>
            )}
          </div>

        </div>

      </main>
    </div>
  );
}

/**
 * Stat Card Component
 */
function StatCard({ title, count, icon, color, isText = false }: StatCardProps) {
  const colorClasses: Record<string, string> = {
    red: "border-red-900/30 bg-red-950/10",
    blue: "border-blue-900/30 bg-blue-950/10",
    gray: "border-gray-800 bg-gray-900/20",
    green: "border-green-900/30 bg-green-950/10"
  };

  return (
    <div className={`p-5 rounded-lg border ${colorClasses[color]} backdrop-blur-sm transition-all hover:border-opacity-50 hover:shadow-lg`}>
      <div className="flex justify-between items-start mb-2">
        <span className="text-xs font-bold text-gray-500 uppercase tracking-widest">{title}</span>
        {icon}
      </div>
      <div className={`${isText ? 'text-xl' : 'text-3xl'} font-bold text-white`}>{count}</div>
    </div>
  );
}

/**
 * Result Item Component with Smart Show More/Less
 */
function ResultItem({ item }: { item: ScanResult }) {
  const [expanded, setExpanded] = useState(false);

  const hasFullList = item.full_list && item.full_list.length > 0;
  const isLongEvidence = item.evidence && item.evidence.length > 100;
  const shouldShowToggle = hasFullList || isLongEvidence;

  const getDisplayText = () => {
    if (expanded && hasFullList && item.full_list) {
      return item.full_list.join(', ');
    }
    return item.evidence;
  };

  return (
    <div className="p-5 hover:bg-white/5 transition-colors group">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-2 mb-2">
        <h4 className="font-bold text-gray-200 group-hover:text-white transition-colors">
          {item.name}
        </h4>
        <span className={`text-[10px] font-bold px-2 py-1 rounded border uppercase tracking-wider w-fit ${getSeverityBadge(item.severity)}`}>
          {item.severity}
        </span>
      </div>
      <p className="text-sm text-gray-400 mb-3 leading-relaxed">{item.description}</p>

      <div className="bg-[#050505] border border-gray-800 rounded p-3 font-mono text-xs text-gray-500 overflow-x-auto">
        <span className="text-gray-600 select-none">$ </span>
        <span className={!expanded && isLongEvidence ? 'line-clamp-2' : ''}>
          {getDisplayText()}
        </span>
      </div>

      {shouldShowToggle && (
        <button
          onClick={() => setExpanded(!expanded)}
          className="mt-2 text-xs text-hacker-green hover:text-[#00cc33] flex items-center gap-1 transition-colors font-bold"
        >
          {expanded ? (
            <>
              <ChevronUp className="w-3 h-3" />
              <span>Show Less</span>
            </>
          ) : (
            <>
              <ChevronDown className="w-3 h-3" />
              <span>
                {hasFullList && item.full_list
                  ? `Show All (${item.full_list.length} items)`
                  : 'Show More'}
              </span>
            </>
          )}
        </button>
      )}
    </div>
  );
}

/**
 * Result Group Component
 */
function ResultGroup({ title, items, color, icon }: ResultGroupProps) {
  const colors: Record<string, string> = {
    red: "border-red-500/20 shadow-[0_0_20px_rgba(220,38,38,0.05)]",
    blue: "border-blue-500/20 shadow-[0_0_20px_rgba(59,130,246,0.05)]",
    gray: "border-gray-800"
  };

  const headerColors: Record<string, string> = {
    red: "text-red-400",
    blue: "text-blue-400",
    gray: "text-gray-400"
  };

  return (
    <div className={`rounded-lg border ${colors[color]} bg-black/40 overflow-hidden`}>
      <div className="px-6 py-3 border-b border-gray-800/50 bg-white/5 flex items-center gap-2">
        <span className={headerColors[color]}>{icon}</span>
        <h3 className="font-bold text-sm tracking-wider text-gray-200">{title}</h3>
        <span className="ml-auto text-xs bg-gray-800 px-2 py-0.5 rounded text-gray-400">{items.length}</span>
      </div>
      <div className="divide-y divide-gray-800/50">
        {items.map((item: ScanResult, i: number) => (
          <ResultItem key={`${item.name}-${i}`} item={item} />
        ))}
      </div>
    </div>
  );
}

/**
 * Get severity badge styling
 */
function getSeverityBadge(severity: string): string {
  switch (severity?.toLowerCase()) {
    case 'high':
      return 'bg-red-950/30 text-red-400 border-red-900/50';
    case 'medium':
      return 'bg-yellow-950/30 text-yellow-400 border-yellow-900/50';
    case 'low':
      return 'bg-blue-950/30 text-blue-400 border-blue-900/50';
    default:
      return 'bg-gray-900 text-gray-500 border-gray-800';
  }
}

export default App;
