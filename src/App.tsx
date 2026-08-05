import React, { useState, useRef, useMemo, useEffect } from "react";
import { 
  Shield, 
  Upload, 
  Download, 
  Search, 
  Server, 
  Layers, 
  AlertTriangle, 
  FileText, 
  Sliders, 
  CheckCircle, 
  X, 
  TrendingUp, 
  Building, 
  ChevronDown, 
  ChevronUp, 
  Info,
  Calendar,
  Sparkles,
  RefreshCw,
  Clock,
  ExternalLink,
  Lock,
  User,
  Key,
  LogOut,
  ShieldCheck
} from "lucide-react";
import { 
  ResponsiveContainer, 
  AreaChart, 
  Area, 
  LineChart, 
  Line, 
  XAxis, 
  YAxis, 
  CartesianGrid, 
  Tooltip, 
  Legend 
} from "recharts";
import { Severity, Asset, Vulnerability, HistoricalTrendPoint } from "./types";
import { 
  parseNessusXML, 
  getMockInitialAssets, 
  generateHistoricalTrends, 
  calculateBusinessUnits, 
  generateSampleNessusXMLString 
} from "./utils/nessusParser";
import { 
  generatePDFReport, 
  generatePresentationReport 
} from "./utils/reportGenerator";

export default function App() {
  // State Initialization
  const [assets, setAssets] = useState<Asset[]>(() => getMockInitialAssets());
  const [selectedAssetIp, setSelectedAssetIp] = useState<string | null>(null);
  
  // Filters
  const [searchQuery, setSearchQuery] = useState("");
  const [buFilter, setBuFilter] = useState("All");
  const [ownerFilter, setOwnerFilter] = useState("All");
  const [trendRange, setTrendRange] = useState<"weekly" | "monthly" | "quarterly">("monthly");
  
  // XML Upload State
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploadSuccess, setUploadSuccess] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Authentication State
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [isAuthModalOpen, setIsAuthModalOpen] = useState(false);
  const [usernameInput, setUsernameInput] = useState("");
  const [passwordInput, setPasswordInput] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);
  const [pendingUpload, setPendingUpload] = useState(false);

  // Generate historical trend data from assets
  const trends = useMemo(() => generateHistoricalTrends(assets), [assets]);
  
  // Get active trends list based on selector
  const activeTrendData = useMemo(() => {
    switch (trendRange) {
      case "weekly": return trends.weekly;
      case "quarterly": return trends.quarterly;
      case "monthly":
      default:
        return trends.monthly;
    }
  }, [trends, trendRange]);

  // Aggregate stats
  const totalAssets = assets.length;
  
  const vulnCounts = useMemo(() => {
    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    
    assets.forEach(a => {
      a.vulnerabilities.forEach(v => {
        if (v.severity === Severity.CRITICAL) critical++;
        else if (v.severity === Severity.HIGH) high++;
        else if (v.severity === Severity.MEDIUM) medium++;
        else if (v.severity === Severity.LOW) low++;
      });
    });
    
    return { critical, high, medium, low, total: critical + high + medium + low };
  }, [assets]);

  // Organization-wide Risk score (average of all assets)
  const orgRiskScore = useMemo(() => {
    if (assets.length === 0) return 0;
    const scoreSum = assets.reduce((sum, a) => sum + a.riskScore, 0);
    return Math.round(scoreSum / assets.length);
  }, [assets]);

  // Risk Rating Label for Org
  const orgRiskLabel = useMemo(() => {
    if (orgRiskScore <= 10) return { text: "Minimal Risk", color: "text-emerald-400", bg: "bg-emerald-500/10", border: "border-emerald-500/20" };
    if (orgRiskScore <= 20) return { text: "Low Risk", color: "text-green-400", bg: "bg-green-500/10", border: "border-green-500/20" };
    if (orgRiskScore <= 50) return { text: "Moderate Risk", color: "text-amber-400", bg: "bg-amber-500/10", border: "border-amber-500/20" };
    if (orgRiskScore <= 80) return { text: "High Risk", color: "text-orange-400", bg: "bg-orange-500/10", border: "border-orange-500/20" };
    return { text: "Critical Risk", color: "text-red-400", bg: "bg-red-500/10", border: "border-red-500/20" };
  }, [orgRiskScore]);

  // Unique Server Owners available in current assets
  const serverOwners = useMemo(() => {
    const ownersSet = new Set<string>();
    assets.forEach(a => { if (a.ownerName) ownersSet.add(a.ownerName); });
    return Array.from(ownersSet);
  }, [assets]);

  // Unique Business Units
  const businessUnits = useMemo(() => calculateBusinessUnits(assets), [assets]);

  // Filtered Assets
  const filteredAssets = useMemo(() => {
    return assets.filter(asset => {
      const matchesSearch = 
        asset.ip.toLowerCase().includes(searchQuery.toLowerCase()) ||
        asset.hostname.toLowerCase().includes(searchQuery.toLowerCase()) ||
        asset.os.toLowerCase().includes(searchQuery.toLowerCase());
      
      const matchesBU = buFilter === "All" || asset.businessUnit === buFilter;
      const matchesOwner = ownerFilter === "All" || asset.ownerName === ownerFilter;
      
      return matchesSearch && matchesBU && matchesOwner;
    });
  }, [assets, searchQuery, buFilter, ownerFilter]);

  // Set document title
  useEffect(() => {
    document.title = "Nessus Vulnerability Scanner";
  }, []);

  // Handle Nessus File Upload
  const handleFileUpload = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;

    // Strict authentication check BEFORE reading or parsing file
    if (!isAuthenticated) {
      setAuthError("Admin authentication required. Please log in with admin / admin to upload Nessus XML files.");
      setUsernameInput("");
      setPasswordInput("");
      setPendingUpload(true);
      setIsAuthModalOpen(true);
      if (event.target) event.target.value = "";
      return;
    }

    const reader = new FileReader();
    reader.onload = (e) => {
      try {
        const text = e.target?.result as string;
        const parsed = parseNessusXML(text);
        
        // Success! Merge or overwrite assets
        setAssets(parsed);
        setUploadError(null);
        setUploadSuccess(`Successfully parsed ${parsed.length} assets with standard Nessus scheduled mappings.`);
        
        // Clear success message after 5 seconds
        setTimeout(() => setUploadSuccess(null), 5000);
      } catch (err: any) {
        setUploadError(err.message || "Failed to parse Nessus XML. Please make sure it is a valid XML report.");
        setUploadSuccess(null);
      }
    };
    reader.readAsText(file);
    // Reset file input so same file can be uploaded again
    if (event.target) event.target.value = "";
  };

  // Trigger manual click on file input (with authentication check)
  const triggerFileSelect = () => {
    if (!isAuthenticated) {
      setAuthError(null);
      setUsernameInput("");
      setPasswordInput("");
      setPendingUpload(true);
      setIsAuthModalOpen(true);
    } else {
      fileInputRef.current?.click();
    }
  };

  // Handle Authentication submit
  const handleAuthSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (usernameInput.trim() === "admin" && passwordInput.trim() === "admin") {
      setIsAuthenticated(true);
      setIsAuthModalOpen(false);
      setAuthError(null);
      if (pendingUpload) {
        setPendingUpload(false);
        setTimeout(() => {
          fileInputRef.current?.click();
        }, 150);
      }
    } else {
      setAuthError("Authentication failed. Invalid username or password (Default: admin / admin).");
    }
  };

  // Download Sample Nessus XML
  const downloadSampleNessus = () => {
    const xmlText = generateSampleNessusXMLString();
    const blob = new Blob([xmlText], { type: "text/xml" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "sample_nessus_scan.xml";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  // Simulate scheduled scan upload (adds random CVE or modifies scores to show updates)
  const simulateScheduledScanUpdate = () => {
    setAssets(prev => {
      return prev.map(asset => {
        // randomly toggle a vulnerability or alter scores slightly
        const updatedVulns = [...asset.vulnerabilities];
        if (Math.random() > 0.6) {
          if (updatedVulns.length > 0) {
            // resolve one
            updatedVulns.pop();
          } else {
            // add a simulated vulnerability
            updatedVulns.push({
              id: `sim-${Date.now()}`,
              pluginId: "190522",
              pluginName: "Simulated Scheduled Scan Advisory: TLS v1.0 Deprecation",
              severity: Severity.MEDIUM,
              cvssScore: 5.8,
              cve: "CVE-2026-TLS10",
              description: "The remote service supports TLSv1.0. This protocol version is outdated and vulnerable to various cryptographic attacks.",
              solution: "Update the server configuration to only support TLSv1.2 or TLSv1.3 protocols.",
              port: "443",
              protocol: "tcp",
              synopsis: "The server supports weak SSL/TLS handshakes."
            });
          }
        }
        
        let score = 0;
        updatedVulns.forEach(v => {
          if (v.severity === Severity.CRITICAL) score += 15;
          else if (v.severity === Severity.HIGH) score += 8;
          else if (v.severity === Severity.MEDIUM) score += 3;
          else if (v.severity === Severity.LOW) score += 1;
        });

        return {
          ...asset,
          vulnerabilities: updatedVulns,
          riskScore: Math.min(100, score)
        };
      });
    });

    setUploadSuccess("Scheduled scan cycle simulated! Historical curves and averages updated.");
    setTimeout(() => setUploadSuccess(null), 4000);
  };

  // Render Risk Level indicators
  const getRiskColor = (score: number) => {
    if (score <= 20) return { text: "text-emerald-400", bg: "bg-emerald-950/20", fill: "bg-emerald-500" };
    if (score <= 50) return { text: "text-amber-400", bg: "bg-amber-950/20", fill: "bg-amber-500" };
    if (score <= 80) return { text: "text-orange-400", bg: "bg-orange-950/20", fill: "bg-orange-500" };
    return { text: "text-red-400", bg: "bg-red-950/20", fill: "bg-red-500" };
  };

  const getSeverityBadge = (sev: Severity) => {
    switch (sev) {
      case Severity.CRITICAL:
        return <span className="px-2 py-0.5 text-[10px] font-bold tracking-wide rounded bg-red-950/40 text-red-400 border border-red-900/30">CRITICAL</span>;
      case Severity.HIGH:
        return <span className="px-2 py-0.5 text-[10px] font-bold tracking-wide rounded bg-orange-950/40 text-orange-400 border border-orange-900/30">HIGH</span>;
      case Severity.MEDIUM:
        return <span className="px-2 py-0.5 text-[10px] font-bold tracking-wide rounded bg-yellow-950/40 text-yellow-400 border border-yellow-900/30">MEDIUM</span>;
      case Severity.LOW:
        return <span className="px-2 py-0.5 text-[10px] font-bold tracking-wide rounded bg-slate-800 text-slate-300 border border-slate-700">LOW</span>;
      default:
        return <span className="px-2 py-0.5 text-[10px] font-bold tracking-wide rounded bg-slate-800 text-slate-400 border border-slate-700">INFO</span>;
    }
  };

  return (
    <div id="vulnerability-management-app" className="min-h-screen bg-[#0f1115] font-sans text-slate-300 selection:bg-indigo-500 selection:text-white">
      
      {/* Executive Header */}
      <header className="sticky top-0 z-40 border-b border-[#2d333b] bg-[#161b22]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-4 sm:px-6 lg:px-8">
          
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#21262d] border border-[#30363d] text-white shadow-md">
              <Shield className="h-5.5 w-5.5 text-indigo-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold tracking-tight text-slate-100">Nessus Vulnerability Scanner</h1>
              <p className="text-xs text-slate-400 font-mono">Nessus Continuous Scheduled Compliance Adaptor</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            
            {/* Download sample XML utility */}
            <button 
              id="btn-download-sample"
              onClick={downloadSampleNessus}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#30363d] bg-[#21262d] px-3 py-2 text-xs font-semibold text-slate-200 shadow-sm hover:bg-[#30363d] focus:outline-none transition-colors"
              title="Download realistic Nessus scan file to test uploading"
            >
              <Download className="h-3.5 w-3.5" />
              Get Sample Nessus.xml
            </button>

            {/* Scheduled scan mock trigger */}
            <button 
              id="btn-simulate-scan"
              onClick={simulateScheduledScanUpdate}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#30363d] bg-[#21262d] px-3 py-2 text-xs font-semibold text-slate-200 shadow-sm hover:bg-[#30363d] focus:outline-none transition-colors"
              title="Simulate scheduled Nessus vulnerability discovery/remediation cycle"
            >
              <RefreshCw className="h-3.5 w-3.5 text-slate-400" />
              Simulate Scan Cycle
            </button>

            {/* Hidden file input */}
            <input 
              type="file" 
              ref={fileInputRef} 
              onChange={handleFileUpload} 
              accept=".xml" 
              className="hidden" 
            />

            {/* Auth Status / Login Badge */}
            {isAuthenticated ? (
              <div className="flex items-center gap-2">
                <span className="inline-flex items-center gap-1 rounded-md bg-emerald-950/40 border border-emerald-800/50 px-2.5 py-1.5 text-xs font-semibold text-emerald-300">
                  <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                  Admin Authenticated
                </span>
                <button
                  onClick={() => setIsAuthenticated(false)}
                  className="inline-flex items-center gap-1 rounded-lg border border-[#30363d] bg-[#21262d] px-2.5 py-1.5 text-xs text-slate-400 hover:text-slate-200 hover:bg-[#30363d] transition-colors"
                  title="Log out from admin session"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  Logout
                </button>
              </div>
            ) : (
              <button
                onClick={() => {
                  setAuthError(null);
                  setUsernameInput("");
                  setPasswordInput("");
                  setPendingUpload(false);
                  setIsAuthModalOpen(true);
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#30363d] bg-[#21262d] px-3 py-2 text-xs font-semibold text-slate-200 shadow-sm hover:bg-[#30363d] transition-colors"
              >
                <Lock className="h-3.5 w-3.5 text-slate-400" />
                Admin Login
              </button>
            )}

            {/* Real Parser Loader */}
            <button 
              id="btn-upload-nessus"
              onClick={triggerFileSelect}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 border border-indigo-500 px-3.5 py-2 text-xs font-bold text-white shadow-sm hover:bg-indigo-500 focus:outline-none transition-colors"
            >
              <Upload className="h-3.5 w-3.5" />
              Upload Nessus XML
            </button>
          </div>
        </div>
      </header>

      {/* Main Container */}
      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-8 space-y-6">
        
        {/* Status Messages */}
        {uploadError && (
          <div id="status-error" className="flex items-start gap-3 rounded-lg border border-red-900/30 bg-red-950/20 p-4 text-red-200 shadow-sm animate-fade-in">
            <AlertTriangle className="h-5 w-5 text-red-400 shrink-0 mt-0.5" />
            <div className="text-sm">
              <span className="font-semibold text-red-100">Parse Error:</span> {uploadError}
            </div>
            <button onClick={() => setUploadError(null)} className="ml-auto text-red-400 hover:text-red-200">
              <X className="h-4 w-4" />
            </button>
          </div>
        )}

        {uploadSuccess && (
          <div id="status-success" className="flex items-start gap-3 rounded-lg border border-emerald-900/30 bg-emerald-950/20 p-4 text-emerald-300 shadow-sm">
            <CheckCircle className="h-5 w-5 text-emerald-400 shrink-0 mt-0.5" />
            <div className="text-sm">
              <span className="font-semibold text-emerald-100">Scan Loaded Successfully:</span> {uploadSuccess}
            </div>
            <button onClick={() => setUploadSuccess(null)} className="ml-auto text-emerald-400 hover:text-emerald-200">
              <X className="h-4 w-4" />
            </button>
          </div>
        )}

        {/* 1. THREE-TIER RISK MEASUREMENT PANELS */}
        <section id="section-risk-assessment" className="grid grid-cols-1 gap-6 md:grid-cols-3">
          
          {/* A. Organization-Level Risk Indicator */}
          <div id="card-org-risk" className="flex flex-col justify-between rounded-2xl border border-[#2d333b] bg-[#161b22] p-6 shadow-sm">
            <div>
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-500">Corporate Risk Metric</span>
                <span className="font-mono text-[10px] text-slate-500">Level 1 of 3</span>
              </div>
              <h3 className="mt-1 text-lg font-bold text-slate-100">Enterprise Cybersecurity Score</h3>
              <p className="text-xs text-slate-400">Weighted average of all audited business systems.</p>
            </div>

            <div className="my-6 flex items-baseline gap-4">
              <div className="text-6xl font-extrabold tracking-tight text-slate-100">{orgRiskScore}</div>
              <div className="space-y-1">
                <div className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold border ${orgRiskLabel.bg} ${orgRiskLabel.color} ${orgRiskLabel.border}`}>
                  {orgRiskLabel.text}
                </div>
                <div className="text-[10px] text-slate-500 font-mono">Index scale: 0-100</div>
              </div>
            </div>

            {/* Simple visual gauge bar */}
            <div className="space-y-2">
              <div className="relative h-2 w-full rounded-full bg-[#2d333b] overflow-hidden">
                <div 
                  className="absolute left-0 top-0 h-full rounded-full bg-gradient-to-r from-emerald-500 via-amber-400 to-red-500 transition-all duration-1000"
                  style={{ width: `${orgRiskScore}%` }}
                />
              </div>
              <div className="flex justify-between text-[10px] text-slate-500 font-mono">
                <span>0 (Compliant)</span>
                <span>50 (Moderate)</span>
                <span>100 (Exposed)</span>
              </div>
            </div>
          </div>

          {/* B. Business Unit Risk Levels */}
          <div id="card-bu-risk" className="flex flex-col justify-between rounded-2xl border border-[#2d333b] bg-[#161b22] p-6 shadow-sm col-span-1 md:col-span-2">
            <div>
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-500">Operational Divisions</span>
                <span className="font-mono text-[10px] text-slate-500">Level 2 of 3</span>
              </div>
              <h3 className="mt-1 text-lg font-bold text-slate-100">Business Unit Risk Metrics</h3>
              <p className="text-xs text-slate-400">Vulnerabilities categorized by respective operational business divisions.</p>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4 my-5">
              {businessUnits.map((bu) => {
                const colors = getRiskColor(bu.riskScore);
                return (
                  <div 
                    key={bu.name} 
                    id={`bu-card-${bu.name.toLowerCase().replace(/\s+/g, "-")}`}
                    className="rounded-xl border border-[#2d333b] bg-[#1b212a] p-3 flex flex-col justify-between hover:border-[#3a424e] transition-colors"
                  >
                    <div>
                      <h4 className="text-xs font-bold text-slate-200 line-clamp-2 min-h-[32px]">{bu.name}</h4>
                      <p className="text-[10px] text-slate-500 mt-0.5">Manager: {bu.manager.split(" ")[0]}</p>
                    </div>

                    <div className="mt-4 flex items-baseline justify-between">
                      <span className={`text-xl font-extrabold ${colors.text}`}>{bu.riskScore}</span>
                      <span className="text-[9px] font-mono text-slate-400">{bu.assetCount} Asset(s)</span>
                    </div>

                    {/* Simple stacked progress visualizer for severity */}
                    <div className="mt-2 grid grid-cols-4 h-1.5 rounded-full overflow-hidden bg-[#2d333b]">
                      <div className="bg-red-500" style={{ width: bu.criticalCount ? "100%" : "0%" }} title={`${bu.criticalCount} Critical`} />
                      <div className="bg-orange-500" style={{ width: bu.highCount ? "100%" : "0%" }} title={`${bu.highCount} High`} />
                      <div className="bg-amber-500" style={{ width: bu.mediumCount ? "100%" : "0%" }} title={`${bu.mediumCount} Medium`} />
                      <div className="bg-slate-400" style={{ width: bu.lowCount ? "100%" : "0%" }} title={`${bu.lowCount} Low`} />
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="flex justify-between items-center text-[10px] text-slate-500 border-t border-[#2d333b] pt-3">
              <span className="flex items-center gap-1">
                <Building className="h-3.5 w-3.5" />
                Individual Business Unit risks are averages of their respective subnet IPs.
              </span>
            </div>
          </div>

        </section>

        {/* 2. TREND OVERVIEW SECTION (Scheduled Scan 12-Month Retention) */}
        <section id="section-trends" className="rounded-2xl border border-[#2d333b] bg-[#161b22] p-6 shadow-sm">
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h3 className="text-lg font-bold text-slate-100">Historical Cybersecurity Trends</h3>
              <p className="text-xs text-slate-400">Scheduled Nessus telemetry over 12 months with 12-month automated compliance retention.</p>
            </div>

            {/* Range Toggles */}
            <div className="inline-flex rounded-lg border border-[#30363d] bg-[#21262d] p-1">
              <button 
                id="btn-range-weekly"
                onClick={() => setTrendRange("weekly")}
                className={`rounded-md px-3 py-1.5 text-xs font-semibold focus:outline-none transition-all ${trendRange === "weekly" ? "bg-[#30363d] text-indigo-400 shadow-sm" : "text-slate-400 hover:text-slate-200"}`}
              >
                Weekly Trend
              </button>
              <button 
                id="btn-range-monthly"
                onClick={() => setTrendRange("monthly")}
                className={`rounded-md px-3 py-1.5 text-xs font-semibold focus:outline-none transition-all ${trendRange === "monthly" ? "bg-[#30363d] text-indigo-400 shadow-sm" : "text-slate-400 hover:text-slate-200"}`}
              >
                Monthly Trend
              </button>
              <button 
                id="btn-range-quarterly"
                onClick={() => setTrendRange("quarterly")}
                className={`rounded-md px-3 py-1.5 text-xs font-semibold focus:outline-none transition-all ${trendRange === "quarterly" ? "bg-[#30363d] text-indigo-400 shadow-sm" : "text-slate-400 hover:text-slate-200"}`}
              >
                Quarterly Trend
              </button>
            </div>
          </div>

          {/* The Chart Panels */}
          <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-3">
            
            {/* Finding Count Trend Chart */}
            <div id="chart-findings-container" className="lg:col-span-2 h-72 border border-[#2d333b] rounded-xl p-3 bg-[#0d1117]/50">
              <p className="text-xs font-semibold text-slate-200 mb-3 px-2 flex items-center gap-1">
                <TrendingUp className="h-3.5 w-3.5 text-indigo-400" />
                Vulnerabilities by Severity ({trendRange === "weekly" ? "52 Weeks" : trendRange === "monthly" ? "12 Months" : "4 Quarters"})
              </p>
              <ResponsiveContainer width="100%" height="88%">
                <AreaChart data={activeTrendData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                  <defs>
                    <linearGradient id="colorCrit" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#ef4444" stopOpacity={0.2}/>
                      <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
                    </linearGradient>
                    <linearGradient id="colorHigh" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#f97316" stopOpacity={0.15}/>
                      <stop offset="95%" stopColor="#f97316" stopOpacity={0}/>
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#2d333b" />
                  <XAxis dataKey="date" stroke="#8b949e" fontSize={9} tickLine={false} axisLine={false} />
                  <YAxis stroke="#8b949e" fontSize={9} tickLine={false} axisLine={false} />
                  <Tooltip 
                    contentStyle={{ backgroundColor: "#161b22", borderRadius: "8px", border: "1px solid #30363d", color: "#c9d1d9", fontSize: "11px" }}
                    labelStyle={{ fontWeight: "bold", color: "#f0f6fc", marginStyle: "0 0 4px 0" }}
                  />
                  <Legend iconSize={8} iconType="circle" wrapperStyle={{ fontSize: "10px", marginTop: "5px" }} />
                  <Area type="monotone" dataKey="criticalCount" name="Critical" stroke="#ef4444" strokeWidth={1.5} fillOpacity={1} fill="url(#colorCrit)" stackId="1" />
                  <Area type="monotone" dataKey="highCount" name="High" stroke="#f97316" strokeWidth={1.5} fillOpacity={1} fill="url(#colorHigh)" stackId="1" />
                  <Area type="monotone" dataKey="mediumCount" name="Medium" stroke="#eab308" strokeWidth={1} fillOpacity={0.05} fill="#eab308" stackId="1" />
                  <Area type="monotone" dataKey="lowCount" name="Low" stroke="#64748b" strokeWidth={1} fillOpacity={0.02} fill="#64748b" stackId="1" />
                </AreaChart>
              </ResponsiveContainer>
            </div>

            {/* Risk Index Trend Chart */}
            <div id="chart-risk-container" className="h-72 border border-[#2d333b] rounded-xl p-3 bg-[#0d1117]/50">
              <p className="text-xs font-semibold text-slate-200 mb-3 px-2 flex items-center gap-1">
                <Sliders className="h-3.5 w-3.5 text-rose-400" />
                Enterprise Risk Index Trend
              </p>
              <ResponsiveContainer width="100%" height="88%">
                <LineChart data={activeTrendData} margin={{ top: 10, right: 10, left: -25, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#2d333b" />
                  <XAxis dataKey="date" stroke="#8b949e" fontSize={9} tickLine={false} axisLine={false} />
                  <YAxis stroke="#8b949e" fontSize={9} domain={[0, 100]} tickLine={false} axisLine={false} />
                  <Tooltip 
                    contentStyle={{ backgroundColor: "#161b22", borderRadius: "8px", border: "1px solid #30363d", color: "#c9d1d9", fontSize: "11px" }}
                    labelStyle={{ fontWeight: "bold", color: "#f0f6fc" }}
                  />
                  <Line type="monotone" dataKey="riskScore" name="Risk Score Index" stroke="#818cf8" strokeWidth={2.5} activeDot={{ r: 6 }} dot={{ r: 2 }} />
                </LineChart>
              </ResponsiveContainer>
            </div>

          </div>
        </section>

        {/* 3. ASSET & OWNER COMPLIANCE REPORTS FOR DOWNLOADING */}
        <section id="section-compliance-reports" className="grid grid-cols-1 gap-6 md:grid-cols-3">
          
          {/* Executive download explanation card */}
          <div className="rounded-2xl border border-[#2d333b] bg-[#161b22] p-6 shadow-sm col-span-1 md:col-span-1 flex flex-col justify-between">
            <div>
              <span className="text-xs font-bold uppercase tracking-wider text-slate-500">Security Deliverables</span>
              <h3 className="mt-1 text-lg font-bold text-slate-100">Compliance Reporting</h3>
              <p className="text-xs text-slate-400 mt-1">
                Automated compliance deliverables available for system remediation and C-suite briefings. 
              </p>
              
              <div className="mt-4 border-l-2 border-indigo-500 pl-3 space-y-2 py-1">
                <div className="text-xs font-semibold text-slate-300">Audit Formats:</div>
                <div className="text-xs text-slate-400">• <span className="font-bold text-slate-200">Executive PDF Document</span> with strict risk analysis and action items.</div>
                <div className="text-xs text-slate-400">• <span className="font-bold text-slate-200">Slide Deck Presentation</span> for stakeholder reporting.</div>
              </div>
            </div>

            <div className="mt-6 text-[11px] text-slate-400 bg-[#0d1117] p-2.5 rounded-lg border border-[#2d333b] font-mono">
              Use the owner filters to produce targeted sub-reports specifically for individual system leads.
            </div>
          </div>

          {/* Report download controller card */}
          <div id="card-report-download" className="rounded-2xl border border-[#2d333b] bg-[#161b22] p-6 shadow-sm col-span-1 md:col-span-2 flex flex-col justify-between">
            <div>
              <h3 className="text-lg font-bold text-slate-100">Download Reports by Server Owner</h3>
              <p className="text-xs text-slate-400">Generate and package reports targeting specific scope boundaries.</p>

              <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
                
                {/* PDF Generation Card */}
                <div className="rounded-xl border border-[#2d333b] bg-[#1b212a] p-4 flex flex-col justify-between hover:border-[#3a424e] transition-colors">
                  <div>
                    <div className="flex items-center gap-2">
                      <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-red-950/40 text-red-400 border border-red-900/30">
                        <FileText className="h-4 w-4" />
                      </div>
                      <span className="text-xs font-bold text-slate-200">Formal PDF Audit</span>
                    </div>
                    <p className="text-[11px] text-slate-400 mt-2">
                      A complete written catalog of host metrics, OS parameters, owner directories, and remediation guides.
                    </p>
                  </div>
                  
                  <button 
                    id="btn-download-pdf"
                    onClick={() => generatePDFReport(assets, "Nessus Compliance Audit", new Date().toLocaleDateString(), ownerFilter)}
                    className="mt-4 inline-flex items-center justify-center gap-1.5 w-full rounded-lg border border-[#30363d] bg-[#21262d] px-3 py-2 text-xs font-bold text-slate-200 hover:bg-[#30363d] hover:text-white transition-colors"
                  >
                    <Download className="h-3.5 w-3.5" />
                    {ownerFilter === "All" ? "Download Global Audit PDF" : `Download Owner PDF (${ownerFilter})`}
                  </button>
                </div>

                {/* Slides PPTX Generation Card */}
                <div className="rounded-xl border border-[#2d333b] bg-[#1b212a] p-4 flex flex-col justify-between hover:border-[#3a424e] transition-colors">
                  <div>
                    <div className="flex items-center gap-2">
                      <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-amber-950/40 text-amber-400 border border-amber-900/30">
                        <Calendar className="h-4 w-4" />
                      </div>
                      <span className="text-xs font-bold text-slate-200">Executive Slide Deck</span>
                    </div>
                    <p className="text-[11px] text-slate-400 mt-2">
                      Modern 16:9 presentation slides containing risk matrices, statistical tiles, and business unit scorecards.
                    </p>
                  </div>

                  <button 
                    id="btn-download-pptx"
                    onClick={() => generatePresentationReport(assets, "Security Vulnerability Deck", new Date().toLocaleDateString(), ownerFilter)}
                    className="mt-4 inline-flex items-center justify-center gap-1.5 w-full rounded-lg border border-[#30363d] bg-[#21262d] px-3 py-2 text-xs font-bold text-slate-200 hover:bg-[#30363d] hover:text-white transition-colors"
                  >
                    <Download className="h-3.5 w-3.5" />
                    {ownerFilter === "All" ? "Download Executive Deck" : `Download Owner Slides (${ownerFilter})`}
                  </button>
                </div>

              </div>
            </div>

            <div className="mt-4 border-t border-[#2d333b] pt-3 flex flex-wrap gap-2 items-center justify-between text-xs text-slate-500">
              <span>Selected Scope: <strong className="text-indigo-400">{ownerFilter === "All" ? "Entire Enterprise" : `Lead: ${ownerFilter}`}</strong></span>
              <span className="font-mono text-[10px] text-slate-500">Libraries: jsPDF | PptxGenJS</span>
            </div>
          </div>

        </section>

        {/* 4. IP LEVEL ASSET MATRIX INVENTORY (Level 3 of 3) */}
        <section id="section-inventory" className="rounded-2xl border border-[#2d333b] bg-[#161b22] p-6 shadow-sm">
          
          {/* Section Header */}
          <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between border-b border-[#2d333b] pb-4">
            <div>
              <div className="flex items-center gap-2">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-500">Inventory Level 3</span>
                <span className="inline-flex h-2 w-2 rounded-full bg-emerald-500 animate-pulse" />
              </div>
              <h3 className="text-lg font-bold text-slate-100">IP-Level Vulnerability & Risk Inventory</h3>
              <p className="text-xs text-slate-400">Deep-dive into individual asset risk profiles, vulnerability counts, and ownership vectors.</p>
            </div>

            {/* Quick interactive search/filter toolbar */}
            <div className="flex flex-wrap items-center gap-2">
              
              {/* Search */}
              <div className="relative">
                <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-slate-500" />
                <input 
                  id="input-search"
                  type="text" 
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search IP, Host, OS..."
                  className="rounded-lg border border-[#30363d] bg-[#0d1117] text-slate-200 placeholder-slate-500 pl-8 pr-3 py-2 text-xs outline-none focus:bg-[#161b22] focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 w-44 sm:w-56"
                />
              </div>

              {/* BU Filter */}
              <div className="flex items-center gap-1">
                <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 shrink-0">BU:</span>
                <select 
                  id="select-bu"
                  value={buFilter}
                  onChange={(e) => setBuFilter(e.target.value)}
                  className="rounded-lg border border-[#30363d] bg-[#0d1117] text-slate-200 px-2 py-2 text-xs outline-none focus:bg-[#161b22] focus:border-indigo-500 cursor-pointer max-w-[130px]"
                >
                  <option value="All">All Divisions</option>
                  <option value="Finance & Payment Systems">Finance</option>
                  <option value="Engineering & Infrastructure">Engineering</option>
                  <option value="Corporate IT & Active Directory">Corporate IT</option>
                  <option value="Customer Support & CRM">Customer Support</option>
                </select>
              </div>

              {/* Owner Filter */}
              <div className="flex items-center gap-1">
                <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 shrink-0">Lead:</span>
                <select 
                  id="select-owner"
                  value={ownerFilter}
                  onChange={(e) => setOwnerFilter(e.target.value)}
                  className="rounded-lg border border-[#30363d] bg-[#0d1117] text-slate-200 px-2 py-2 text-xs outline-none focus:bg-[#161b22] focus:border-indigo-500 cursor-pointer"
                >
                  <option value="All">All Leads</option>
                  {serverOwners.map(owner => (
                    <option key={owner} value={owner}>{owner.split(" ")[0]}</option>
                  ))}
                </select>
              </div>

            </div>
          </div>

          {/* Grid Layout of Assets */}
          {filteredAssets.length === 0 ? (
            <div id="no-assets-view" className="flex flex-col items-center justify-center py-12 text-center bg-[#0d1117] border border-[#2d333b] rounded-xl mt-6">
              <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-[#21262d] text-slate-400 mb-3">
                <Search className="h-6 w-6" />
              </div>
              <h4 className="text-sm font-bold text-slate-200">No Assets Match Filters</h4>
              <p className="text-xs text-slate-400 mt-1 max-w-sm">Try modifying your search text, reset the Business Unit filter, or upload a custom Nessus XML.</p>
              <button 
                id="btn-reset-filters"
                onClick={() => { setSearchQuery(""); setBuFilter("All"); setOwnerFilter("All"); }}
                className="mt-4 text-xs font-bold text-indigo-400 hover:text-indigo-300"
              >
                Reset All Filters
              </button>
            </div>
          ) : (
            <div id="assets-grid" className="mt-6 space-y-4">
              {filteredAssets.map((asset) => {
                const colors = getRiskColor(asset.riskScore);
                const isExpanded = selectedAssetIp === asset.ip;
                
                // Count vulnerability levels
                let crit = 0; let high = 0; let med = 0; let low = 0;
                asset.vulnerabilities.forEach(v => {
                  if (v.severity === Severity.CRITICAL) crit++;
                  else if (v.severity === Severity.HIGH) high++;
                  else if (v.severity === Severity.MEDIUM) med++;
                  else if (v.severity === Severity.LOW) low++;
                });

                return (
                  <div 
                    key={asset.ip} 
                    id={`asset-row-${asset.ip.replace(/\./g, "-")}`}
                    className={`rounded-xl border overflow-hidden transition-all duration-200 ${isExpanded ? "border-[#3a424e] bg-[#1b212a] shadow-lg shadow-[#0a0c0f]" : "border-[#2d333b] bg-[#161b22] hover:border-[#3a424e] hover:shadow-sm"}`}
                  >
                    
                    {/* Collapsed Header */}
                    <div 
                      onClick={() => setSelectedAssetIp(isExpanded ? null : asset.ip)}
                      className="p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between cursor-pointer"
                    >
                      
                      <div className="flex items-start gap-3">
                        <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-[#0d1117] text-slate-400 shrink-0 mt-0.5">
                          <Server className="h-4 w-4" />
                        </div>
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="text-sm font-bold text-slate-100">{asset.ip}</span>
                            <span className="text-[11px] font-mono text-slate-400 font-semibold truncate max-w-[150px] sm:max-w-[250px]" title={asset.hostname}>
                              {asset.hostname}
                            </span>
                          </div>
                          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 mt-1 text-[10px] text-slate-400">
                            <span className="font-semibold px-1.5 py-0.5 rounded bg-[#21262d] border border-[#30363d] text-slate-300">{asset.businessUnit}</span>
                            <span>•</span>
                            <span>OS: {asset.os || "Unknown"}</span>
                            <span>•</span>
                            <span>Owner: {asset.ownerName}</span>
                          </div>
                        </div>
                      </div>

                      <div className="flex items-center justify-between sm:justify-end gap-4 border-t border-[#2d333b] pt-3 sm:border-0 sm:pt-0">
                        
                        {/* Summary Badges of findings */}
                        <div className="flex items-center gap-1">
                          {crit > 0 && <span className="px-1.5 py-0.5 text-[9px] font-bold rounded bg-red-950/40 text-red-400 border border-red-900/30">{crit} Crit</span>}
                          {high > 0 && <span className="px-1.5 py-0.5 text-[9px] font-bold rounded bg-orange-950/40 text-orange-400 border border-orange-900/30">{high} High</span>}
                          {med > 0 && <span className="px-1.5 py-0.5 text-[9px] font-bold rounded bg-yellow-950/40 text-yellow-400 border border-yellow-900/30">{med} Med</span>}
                          {crit === 0 && high === 0 && med === 0 && (
                            <span className="px-2 py-0.5 text-[9px] font-bold rounded bg-emerald-950/40 text-emerald-400 border border-emerald-900/30 flex items-center gap-1">
                              <CheckCircle className="h-3 w-3" />
                              Secure
                            </span>
                          )}
                        </div>

                        {/* Calculated Risk Index Score badge */}
                        <div className="flex items-center gap-3">
                          <div className="text-right">
                            <div className="text-xs font-bold text-slate-500">Risk Score</div>
                            <div className={`text-sm font-extrabold ${colors.text}`}>{asset.riskScore} <span className="text-[10px] text-slate-500 font-normal">/ 100</span></div>
                          </div>
                          <div className="text-slate-500">
                            {isExpanded ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                          </div>
                        </div>

                      </div>
                    </div>

                    {/* Expanded Vulnerability Detail View */}
                    {isExpanded && (
                      <div id={`asset-expanded-${asset.ip.replace(/\./g, "-")}`} className="border-t border-[#2d333b] bg-[#111419] p-5 space-y-4">
                        
                        <div className="flex items-center justify-between border-b border-[#2d333b] pb-2.5">
                          <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1">
                            <AlertTriangle className="h-4 w-4 text-amber-500" />
                            Active Vulnerability Breakdown ({asset.vulnerabilities.length})
                          </h4>
                          <span className="text-[11px] text-slate-400 font-mono">Scope lead: {asset.ownerEmail}</span>
                        </div>

                        {asset.vulnerabilities.length === 0 ? (
                          <div className="flex flex-col items-center justify-center py-6 bg-[#0d1117] rounded-xl border border-dashed border-[#2d333b] text-center">
                            <CheckCircle className="h-8 w-8 text-emerald-500 mb-2" />
                            <h5 className="text-xs font-bold text-slate-200">Perfect Host Compliance Score</h5>
                            <p className="text-[10px] text-slate-400 mt-1 max-w-xs">No known vulnerability definitions found for this IP. Hardening and active patches are up to date.</p>
                          </div>
                        ) : (
                          <div className="space-y-4">
                            {asset.vulnerabilities.map((vuln) => (
                              <div 
                                key={vuln.id} 
                                className="group relative border border-[#2d333b] rounded-xl p-4 hover:border-[#3a424e] hover:bg-[#161b22] transition-colors"
                              >
                                
                                {/* Severity Header and info */}
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <div className="flex items-center gap-2">
                                    {getSeverityBadge(vuln.severity)}
                                    <span className="text-xs font-bold text-slate-200 group-hover:text-indigo-400 transition-colors">
                                      {vuln.pluginName}
                                    </span>
                                  </div>
                                  <div className="flex items-center gap-2 text-[10px] text-slate-500 font-mono">
                                    {vuln.cve && vuln.cve !== "N/A" ? (
                                      <a 
                                        href={`https://nvd.nist.gov/vuln/detail/${vuln.cve}`}
                                        target="_blank"
                                        rel="noopener noreferrer"
                                        className="text-indigo-400 hover:text-indigo-300 hover:underline inline-flex items-center gap-0.5"
                                      >
                                        {vuln.cve}
                                        <ExternalLink className="h-2.5 w-2.5" />
                                      </a>
                                    ) : (
                                      <span>Local Finding</span>
                                    )}
                                    <span>•</span>
                                    <span>Port {vuln.port}/{vuln.protocol}</span>
                                    <span>•</span>
                                    <span>CVSS: {vuln.cvssScore ? vuln.cvssScore.toFixed(1) : "N/A"}</span>
                                  </div>
                                </div>

                                {/* Synopsis / Summary */}
                                <div className="mt-2 text-xs font-semibold text-slate-300 italic">
                                  "{vuln.synopsis}"
                                </div>

                                {/* Description */}
                                <div className="mt-1.5 text-xs text-slate-300 leading-relaxed bg-[#0d1117] p-2.5 rounded-lg border border-[#2d333b]">
                                  <strong className="text-slate-200 block mb-0.5 font-sans text-[10px] tracking-wide uppercase">Vulnerability Description:</strong>
                                  {vuln.description}
                                </div>

                                {/* Recommendation / Solution */}
                                <div className="mt-2.5 text-xs text-indigo-200 leading-relaxed bg-indigo-950/25 p-2.5 rounded-lg border border-indigo-900/30">
                                  <strong className="text-indigo-300 block mb-0.5 font-sans text-[10px] tracking-wide uppercase">Remediation Action Required:</strong>
                                  {vuln.solution}
                                </div>

                              </div>
                            ))}
                          </div>
                        )}

                        <div className="flex items-center justify-between text-[10px] text-slate-500 font-mono bg-[#0d1117] p-2.5 rounded-lg border border-[#2d333b]">
                          <span>Nessus Plugin ID references are standard.</span>
                          <span>Audit: Scheduled Core compliance</span>
                        </div>

                      </div>
                    )}

                  </div>
                );
              })}
            </div>
          )}

        </section>

        {/* 5. APP COMPLIANCE PROTOCOL & DOCUMENTATION FOOTER */}
        <footer id="app-footer" className="rounded-2xl border border-[#2d333b] bg-[#161b22] p-6 shadow-sm">
          <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
            
            <div className="space-y-3">
              <h4 className="text-sm font-bold text-slate-100 uppercase tracking-wider flex items-center gap-1.5">
                <Info className="h-4.5 w-4.5 text-slate-500" />
                Vulnerability Risk Scoring Methodology
              </h4>
              <p className="text-xs text-slate-400 leading-relaxed">
                The application computes continuous cybersecurity posture metrics by parsing scheduled Nessus reports. High-priority findings are weighted as follows to calculate the threat score at the IP, Business Unit, and corporate scales:
              </p>
              
              <div className="grid grid-cols-4 gap-2 text-[10px] font-mono">
                <div className="bg-red-950/40 text-red-400 p-2 rounded border border-red-900/30">
                  <span className="font-bold block">Critical</span>
                  <span>Weight: 15</span>
                </div>
                <div className="bg-orange-950/40 text-orange-400 p-2 rounded border border-orange-900/30">
                  <span className="font-bold block">High</span>
                  <span>Weight: 8</span>
                </div>
                <div className="bg-yellow-950/40 text-yellow-400 p-2 rounded border border-yellow-900/30">
                  <span className="font-bold block">Medium</span>
                  <span>Weight: 3</span>
                </div>
                <div className="bg-slate-950/40 text-slate-400 p-2 rounded border border-slate-900/30">
                  <span className="font-bold block">Low</span>
                  <span>Weight: 1</span>
                </div>
              </div>
            </div>

            <div className="space-y-3 flex flex-col justify-between">
              <div>
                <h4 className="text-sm font-bold text-slate-100 uppercase tracking-wider flex items-center gap-1.5">
                  <Clock className="h-4.5 w-4.5 text-slate-500" />
                  12-Month Scheduled Telemetry Retention
                </h4>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Scheduled scan sweeps of active server interfaces are maintained for an automated 12-month trailing index window. Historical remediation charts update dynamically whenever compliance engineers upload fresh reports or simulate scan discovery cycles.
                </p>
              </div>

              <div className="text-[10px] text-slate-500 text-right border-t border-[#2d333b] pt-3 flex justify-between items-center">
                <span>Compliance Level: <strong>SOC2 / ISO27001 Mapping</strong></span>
                <span>Vulnerability Risk Manager v1.0.0</span>
              </div>
            </div>

          </div>
        </footer>

      </main>

      {/* Authentication Modal */}
      {isAuthModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4 animate-fade-in">
          <div className="w-full max-w-md rounded-2xl border border-[#2d333b] bg-[#161b22] p-6 shadow-2xl space-y-5">
            <div className="flex items-center justify-between border-b border-[#2d333b] pb-3">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-indigo-950/60 border border-indigo-800/40 text-indigo-400">
                  <Lock className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-slate-100">Upload Authentication</h3>
                  <p className="text-xs text-slate-400">Admin credentials required to upload XML scans</p>
                </div>
              </div>
              <button 
                onClick={() => setIsAuthModalOpen(false)}
                className="text-slate-400 hover:text-slate-200 p-1 rounded-lg hover:bg-[#21262d] transition-colors"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="rounded-lg border border-indigo-900/30 bg-indigo-950/20 p-3 text-xs text-indigo-300 flex items-start gap-2">
              <Info className="h-4 w-4 text-indigo-400 shrink-0 mt-0.5" />
              <div>
                <span className="font-semibold block text-indigo-200">System Credentials:</span>
                Log in using <code className="bg-[#0d1117] px-1.5 py-0.5 rounded text-amber-300 font-mono">username: admin</code> and <code className="bg-[#0d1117] px-1.5 py-0.5 rounded text-amber-300 font-mono">password: admin</code>.
              </div>
            </div>

            {authError && (
              <div className="rounded-lg border border-red-900/40 bg-red-950/30 p-3 text-xs text-red-300 flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-red-400 shrink-0" />
                <span>{authError}</span>
              </div>
            )}

            <form onSubmit={handleAuthSubmit} className="space-y-4">
              <div className="space-y-1.5">
                <label className="text-xs font-semibold text-slate-300 uppercase tracking-wider flex items-center gap-1.5">
                  <User className="h-3.5 w-3.5 text-slate-400" />
                  Username
                </label>
                <input 
                  type="text"
                  required
                  value={usernameInput}
                  onChange={(e) => setUsernameInput(e.target.value)}
                  placeholder="Enter username (admin)"
                  className="w-full rounded-lg border border-[#30363d] bg-[#0d1117] px-3.5 py-2 text-xs text-slate-100 placeholder-slate-500 outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500"
                  autoFocus
                />
              </div>

              <div className="space-y-1.5">
                <label className="text-xs font-semibold text-slate-300 uppercase tracking-wider flex items-center gap-1.5">
                  <Key className="h-3.5 w-3.5 text-slate-400" />
                  Password
                </label>
                <input 
                  type="password"
                  required
                  value={passwordInput}
                  onChange={(e) => setPasswordInput(e.target.value)}
                  placeholder="Enter password (admin)"
                  className="w-full rounded-lg border border-[#30363d] bg-[#0d1117] px-3.5 py-2 text-xs text-slate-100 placeholder-slate-500 outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#2d333b]">
                <button
                  type="button"
                  onClick={() => setIsAuthModalOpen(false)}
                  className="rounded-lg border border-[#30363d] bg-[#21262d] px-4 py-2 text-xs font-semibold text-slate-300 hover:bg-[#30363d] transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="rounded-lg bg-indigo-600 border border-indigo-500 px-4 py-2 text-xs font-bold text-white shadow-sm hover:bg-indigo-500 transition-colors flex items-center gap-1.5"
                >
                  <Lock className="h-3.5 w-3.5" />
                  Authenticate & Upload
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
