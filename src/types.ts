export enum Severity {
  INFO = "Info",
  LOW = "Low",
  MEDIUM = "Medium",
  HIGH = "High",
  CRITICAL = "Critical"
}

export interface Vulnerability {
  id: string; // Unique vulnerability finding id
  pluginId: string;
  pluginName: string;
  severity: Severity;
  cvssScore: number;
  cve: string; // E.g., "CVE-2023-1234"
  description: string;
  solution: string;
  port: string;
  protocol: string;
  synopsis: string;
}

export interface Asset {
  ip: string;
  hostname: string;
  businessUnit: string;
  ownerName: string; // E.g., "Sarah Jenkins"
  ownerEmail: string; // E.g., "sarah.jenkins@org.com"
  os: string; // E.g., "Linux Kernel 5.15", "Windows Server 2019"
  vulnerabilities: Vulnerability[];
  riskScore: number; // calculated scale (0 to 100)
}

export interface BusinessUnit {
  name: string;
  manager: string;
  email: string;
  assetCount: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  riskScore: number; // Average of asset scores or weighted score
}

export interface HistoricalTrendPoint {
  date: string; // format YYYY-MM-DD or Month name
  timestamp: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  riskScore: number; // Org risk score or Asset-specific risk score at that point in time
}

// Full report config
export interface SecurityReport {
  id: string;
  title: string;
  dateGenerated: string;
  orgRiskScore: number;
  scannedAssetsCount: number;
  totalVulnerabilitiesCount: number;
  assets: Asset[];
}
