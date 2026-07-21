import { Severity, Vulnerability, Asset, BusinessUnit, HistoricalTrendPoint } from "../types";

// Helper to map severity integers to the Severity Enum
export function mapSeverity(sevStr: string | null): Severity {
  if (!sevStr) return Severity.INFO;
  const num = parseInt(sevStr, 10);
  switch (num) {
    case 4: return Severity.CRITICAL;
    case 3: return Severity.HIGH;
    case 2: return Severity.MEDIUM;
    case 1: return Severity.LOW;
    default: return Severity.INFO;
  }
}

// Map IP to Business Unit and Server Owner
export interface OwnerInfo {
  businessUnit: string;
  ownerName: string;
  ownerEmail: string;
}

export function getAssetOwnerInfo(ip: string): OwnerInfo {
  if (ip.startsWith("10.10.10.")) {
    return {
      businessUnit: "Finance & Payment Systems",
      ownerName: "Sarah Jenkins",
      ownerEmail: "sarah.jenkins@org-secure.com"
    };
  } else if (ip.startsWith("10.20.20.")) {
    return {
      businessUnit: "Engineering & Infrastructure",
      ownerName: "Alex Chen",
      ownerEmail: "alex.chen@org-secure.com"
    };
  } else if (ip.startsWith("10.30.30.")) {
    return {
      businessUnit: "Corporate IT & Active Directory",
      ownerName: "Marcus Brody",
      ownerEmail: "marcus.brody@org-secure.com"
    };
  } else if (ip.startsWith("10.40.40.")) {
    return {
      businessUnit: "Customer Support & CRM",
      ownerName: "Elena Rostova",
      ownerEmail: "elena.rostova@org-secure.com"
    };
  }
  // Default fallback for uploaded IPs
  return {
    businessUnit: "General Operations",
    ownerName: "Vulnerability Management Team",
    ownerEmail: "security-ops@org-secure.com"
  };
}

// Calculate Risk Score for an Asset
// Scale of 0 - 100
export function calculateAssetRiskScore(vulns: Vulnerability[]): number {
  if (vulns.length === 0) return 0;
  
  let score = 0;
  vulns.forEach(v => {
    switch (v.severity) {
      case Severity.CRITICAL:
        score += 15;
        break;
      case Severity.HIGH:
        score += 8;
        break;
      case Severity.MEDIUM:
        score += 3;
        break;
      case Severity.LOW:
        score += 1;
        break;
      default:
        break;
    }
  });

  // Cap at 100
  return Math.min(100, score);
}

// Parse standard Nessus XML content using client-side DOMParser
export function parseNessusXML(xmlContent: string): Asset[] {
  const parser = new DOMParser();
  const xmlDoc = parser.parseFromString(xmlContent, "text/xml");
  
  // Check parsing error
  const parserError = xmlDoc.getElementsByTagName("parsererror");
  if (parserError.length > 0) {
    throw new Error("Invalid XML format. Unable to parse Nessus report.");
  }

  const reportHosts = xmlDoc.getElementsByTagName("ReportHost");
  if (reportHosts.length === 0) {
    throw new Error("No hosts found in the Nessus report. Please check if the file format is standard Nessus V2 XML.");
  }

  const parsedAssets: Asset[] = [];

  for (let i = 0; i < reportHosts.length; i++) {
    const hostNode = reportHosts[i];
    const rawName = hostNode.getAttribute("name") || "Unknown IP";
    
    // Resolve Host Properties
    let ip = rawName;
    let hostname = rawName;
    let os = "Unknown Operating System";

    const hostProperties = hostNode.getElementsByTagName("HostProperties")[0];
    if (hostProperties) {
      const tags = hostProperties.getElementsByTagName("tag");
      for (let j = 0; j < tags.length; j++) {
        const tag = tags[j];
        const tagName = tag.getAttribute("name");
        const tagVal = tag.textContent?.trim() || "";
        
        if (tagName === "host-ip") {
          ip = tagVal;
        } else if (tagName === "host-rdns" || tagName === "netbios-name") {
          hostname = tagVal;
        } else if (tagName === "operating-system" || tagName === "os") {
          os = tagVal;
        }
      }
    }

    // Resolve Vulnerabilities
    const reportItems = hostNode.getElementsByTagName("ReportItem");
    const vulnerabilities: Vulnerability[] = [];

    for (let k = 0; k < reportItems.length; k++) {
      const itemNode = reportItems[k];
      const pluginId = itemNode.getAttribute("pluginID") || "";
      const pluginName = itemNode.getAttribute("pluginName") || "Unknown Plugin";
      const port = itemNode.getAttribute("port") || "0";
      const protocol = itemNode.getAttribute("protocol") || "tcp";
      const severityStr = itemNode.getAttribute("severity");
      const severity = mapSeverity(severityStr);

      const description = itemNode.getElementsByTagName("description")[0]?.textContent?.trim() || "No description provided.";
      const solution = itemNode.getElementsByTagName("solution")[0]?.textContent?.trim() || "No solution provided.";
      const synopsis = itemNode.getElementsByTagName("synopsis")[0]?.textContent?.trim() || "No synopsis available.";
      
      const cvssText = itemNode.getElementsByTagName("cvss_base_score")[0]?.textContent?.trim() || "";
      const cvssScore = cvssText ? parseFloat(cvssText) : 0.0;
      
      const cve = itemNode.getElementsByTagName("cve")[0]?.textContent?.trim() || "N/A";

      vulnerabilities.push({
        id: `${pluginId}-${port}-${protocol}-${k}`,
        pluginId,
        pluginName,
        severity,
        cvssScore,
        cve,
        description,
        solution,
        port,
        protocol,
        synopsis
      });
    }

    const ownerInfo = getAssetOwnerInfo(ip);

    parsedAssets.push({
      ip,
      hostname,
      businessUnit: ownerInfo.businessUnit,
      ownerName: ownerInfo.ownerName,
      ownerEmail: ownerInfo.ownerEmail,
      os,
      vulnerabilities,
      riskScore: calculateAssetRiskScore(vulnerabilities)
    });
  }

  return parsedAssets;
}

// Generate an XML sample to let user download and see how it parses
export function generateSampleNessusXMLString(): string {
  return `<?xml version="1.0" ?>
<NessusClientData_v2>
  <Report name="Internal Infrastructure Scheduled Scan">
    <ReportHost name="10.10.10.11">
      <HostProperties>
        <tag name="host-ip">10.10.10.11</tag>
        <tag name="host-rdns">prod-db-master.finance.internal</tag>
        <tag name="os">Red Hat Enterprise Linux 8.6</tag>
        <tag name="operating-system">Red Hat Enterprise Linux 8.6</tag>
      </HostProperties>
      <ReportItem port="3306" svc_name="mysql" protocol="tcp" severity="4" pluginID="103452" pluginName="MySQL Remote Code Execution (CVE-2023-38401)">
        <synopsis>The remote MySQL database server is vulnerable to remote code execution.</synopsis>
        <description>The version of MySQL installed on the remote host is affected by a heap-based buffer overflow vulnerability. An unauthenticated remote attacker can exploit this to execute arbitrary code with privileges of the database service.</description>
        <solution>Upgrade to the latest version of MySQL or apply the database vendor patches immediately.</solution>
        <cvss_base_score>9.8</cvss_base_score>
        <cve>CVE-2023-38401</cve>
      </ReportItem>
      <ReportItem port="22" svc_name="ssh" protocol="tcp" severity="2" pluginID="10821" pluginName="SSH Weak Key Exchange Algorithms Enabled">
        <synopsis>The remote SSH server supports weak encryption or key exchange algorithms.</synopsis>
        <description>The remote SSH server supports key exchange algorithms that are cryptographically weak or vulnerable to eavesdropping attacks.</description>
        <solution>Disable diffie-hellman-group1-sha1 and other 1024-bit key exchange methods in sshd_config.</solution>
        <cvss_base_score>5.3</cvss_base_score>
        <cve>CVE-2016-2183</cve>
      </ReportItem>
    </ReportHost>

    <ReportHost name="10.20.20.21">
      <HostProperties>
        <tag name="host-ip">10.20.20.21</tag>
        <tag name="host-rdns">k8s-master-01.prod.internal</tag>
        <tag name="os">Ubuntu Server 20.04 LTS</tag>
        <tag name="operating-system">Ubuntu Server 20.04 LTS</tag>
      </HostProperties>
      <ReportItem port="6443" svc_name="kubernetes" protocol="tcp" severity="3" pluginID="120392" pluginName="Kubernetes API Server Privilege Escalation">
        <synopsis>The remote Kubernetes API server is susceptible to privilege escalation.</synopsis>
        <description>An authenticated cluster user with basic access can send a malicious payload to the API server to elevate their privileges to cluster-admin.</description>
        <solution>Upgrade your cluster to Kubernetes version 1.25.4 or higher.</solution>
        <cvss_base_score>8.8</cvss_base_score>
        <cve>CVE-2023-2721</cve>
      </ReportItem>
    </ReportHost>

    <ReportHost name="10.30.30.10">
      <HostProperties>
        <tag name="host-ip">10.30.30.10</tag>
        <tag name="host-rdns">ad-primary.corp.internal</tag>
        <tag name="os">Windows Server 2019 Standard</tag>
        <tag name="operating-system">Windows Server 2019 Standard</tag>
      </HostProperties>
      <ReportItem port="445" svc_name="microsoft-ds" protocol="tcp" severity="4" pluginID="97994" pluginName="MS17-010: EternalBlue SMB Vulnerability (Remote Code Execution)">
        <synopsis>The remote Windows host is affected by multiple severe vulnerabilities in its SMB v1 server.</synopsis>
        <description>An unauthenticated, remote attacker can exploit these vulnerabilities to run arbitrary code on the target system by sending crafted SMB v1 requests.</description>
        <solution>Disable SMBv1 and apply the Microsoft MS17-010 security patch.</solution>
        <cvss_base_score>10.0</cvss_base_score>
        <cve>CVE-2017-0144</cve>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;
}

// Generate the high-fidelity mock assets for standard state
export function getMockInitialAssets(): Asset[] {
  // Let's build a solid, realistic set of 15 assets with various vulnerabilities
  const assets: Asset[] = [
    // Finance BU
    {
      ip: "10.10.10.11",
      hostname: "prod-db-master.finance.internal",
      businessUnit: "Finance & Payment Systems",
      ownerName: "Sarah Jenkins",
      ownerEmail: "sarah.jenkins@org-secure.com",
      os: "Red Hat Enterprise Linux 8.6",
      vulnerabilities: [
        {
          id: "fn-01",
          pluginId: "152341",
          pluginName: "PostgreSQL Remote Privilege Escalation",
          severity: Severity.CRITICAL,
          cvssScore: 9.8,
          cve: "CVE-2023-3405",
          description: "An authorization flaw was found in PostgreSQL. An attacker with standard SQL access could elevate their privileges to superuser.",
          solution: "Upgrade to PostgreSQL 15.3 or later.",
          port: "5432",
          protocol: "tcp",
          synopsis: "The remote database server allows unauthorized admin privilege escalation."
        },
        {
          id: "fn-02",
          pluginId: "10821",
          pluginName: "SSH Weak Key Exchange Algorithms Enabled",
          severity: Severity.LOW,
          cvssScore: 3.5,
          cve: "CVE-2016-2183",
          description: "The remote SSH server supports 1024-bit Diffie-Hellman groups or vulnerable ciphers.",
          solution: "Configure sshd_config to use modern elliptic curve KEX algorithms.",
          port: "22",
          protocol: "tcp",
          synopsis: "The SSH server supports weak encryption negotiation."
        }
      ],
      riskScore: 16 // 15 + 1
    },
    {
      ip: "10.10.10.12",
      hostname: "payment-gateway-01.finance.internal",
      businessUnit: "Finance & Payment Systems",
      ownerName: "Sarah Jenkins",
      ownerEmail: "sarah.jenkins@org-secure.com",
      os: "Alpine Linux 3.17",
      vulnerabilities: [
        {
          id: "fn-03",
          pluginId: "172401",
          pluginName: "OpenSSL Denial of Service Vulnerability",
          severity: Severity.HIGH,
          cvssScore: 7.5,
          cve: "CVE-2023-0286",
          description: "A type confusion vulnerability exists in X.509 GeneralName comparison which can cause a denial of service.",
          solution: "Upgrade to OpenSSL 3.0.8 or newer.",
          port: "443",
          protocol: "tcp",
          synopsis: "The web gateway is vulnerable to crash-based Denial of Service via malicious certificates."
        }
      ],
      riskScore: 8 // 8
    },
    {
      ip: "10.10.10.13",
      hostname: "ledger-web-app.finance.internal",
      businessUnit: "Finance & Payment Systems",
      ownerName: "Sarah Jenkins",
      ownerEmail: "sarah.jenkins@org-secure.com",
      os: "Ubuntu 22.04 LTS",
      vulnerabilities: [
        {
          id: "fn-04",
          pluginId: "119283",
          pluginName: "Apache Tomcat Information Disclosure",
          severity: Severity.MEDIUM,
          cvssScore: 5.9,
          cve: "CVE-2022-29885",
          description: "An encryption issue in Tomcat can expose sensitive database connection parameters during session replication.",
          solution: "Configure cluster secure transport and upgrade Tomcat to version 9.0.63.",
          port: "8080",
          protocol: "tcp",
          synopsis: "The server is disclosing internal configuration details."
        }
      ],
      riskScore: 3 // 3
    },

    // Engineering BU
    {
      ip: "10.20.20.21",
      hostname: "k8s-master-01.prod.internal",
      businessUnit: "Engineering & Infrastructure",
      ownerName: "Alex Chen",
      ownerEmail: "alex.chen@org-secure.com",
      os: "Ubuntu Server 20.04 LTS",
      vulnerabilities: [
        {
          id: "eg-01",
          pluginId: "163111",
          pluginName: "Kubernetes API Server Arbitrary Path Traversal",
          severity: Severity.CRITICAL,
          cvssScore: 9.1,
          cve: "CVE-2023-2721",
          description: "A flaw in Kubernetes kube-apiserver allows writing files to arbitrary paths on host filesystem under certain conditions.",
          solution: "Apply official Kubernetes cluster upgrade (v1.26.1).",
          port: "6443",
          protocol: "tcp",
          synopsis: "An attacker can write unauthorized files on the cluster control plane."
        },
        {
          id: "eg-02",
          pluginId: "12311",
          pluginName: "Docker Engine Container Escape",
          severity: Severity.HIGH,
          cvssScore: 8.6,
          cve: "CVE-2024-21626",
          description: "A file descriptor leak allows an attacker to gain control of the host system filesystem when initiating a container run.",
          solution: "Upgrade to Docker Engine 25.0.3 or higher.",
          port: "2375",
          protocol: "tcp",
          synopsis: "Malicious containers can break sandboxing and run commands on the host."
        }
      ],
      riskScore: 23 // 15 + 8
    },
    {
      ip: "10.20.20.22",
      hostname: "k8s-node-01.prod.internal",
      businessUnit: "Engineering & Infrastructure",
      ownerName: "Alex Chen",
      ownerEmail: "alex.chen@org-secure.com",
      os: "Ubuntu Server 20.04 LTS",
      vulnerabilities: [
        {
          id: "eg-03",
          pluginId: "155431",
          pluginName: "Linux Kernel Local Privilege Escalation (DirtyPipe)",
          severity: Severity.HIGH,
          cvssScore: 7.8,
          cve: "CVE-2022-0847",
          description: "A vulnerability in the way page cache writes are handled in the Linux kernel allowed unprivileged local users to modify read-only files.",
          solution: "Reboot and upgrade kernel to v5.16.11 or above.",
          port: "0",
          protocol: "local",
          synopsis: "Local users can gain full root rights instantly."
        }
      ],
      riskScore: 8 // 8
    },
    {
      ip: "10.20.20.23",
      hostname: "k8s-node-02.prod.internal",
      businessUnit: "Engineering & Infrastructure",
      ownerName: "Alex Chen",
      ownerEmail: "alex.chen@org-secure.com",
      os: "Ubuntu Server 20.04 LTS",
      vulnerabilities: [],
      riskScore: 0
    },
    {
      ip: "10.20.20.24",
      hostname: "gitlab-runner-01.prod.internal",
      businessUnit: "Engineering & Infrastructure",
      ownerName: "Alex Chen",
      ownerEmail: "alex.chen@org-secure.com",
      os: "Debian GNU/Linux 11",
      vulnerabilities: [
        {
          id: "eg-04",
          pluginId: "14210",
          pluginName: "GitLab Runner Command Injection via Webhooks",
          severity: Severity.HIGH,
          cvssScore: 8.5,
          cve: "CVE-2023-4412",
          description: "Unauthenticated remote attackers can inject bash script commands into the runner pipeline during manual trigger parsing.",
          solution: "Update gitlab-runner agent to version 16.2.2.",
          port: "443",
          protocol: "tcp",
          synopsis: "The CI/CD runner is vulnerable to remote command execution."
        }
      ],
      riskScore: 8 // 8
    },

    // Corporate IT & Active Directory
    {
      ip: "10.30.30.10",
      hostname: "ad-primary.corp.internal",
      businessUnit: "Corporate IT & Active Directory",
      ownerName: "Marcus Brody",
      ownerEmail: "marcus.brody@org-secure.com",
      os: "Windows Server 2019 Standard",
      vulnerabilities: [
        {
          id: "corp-01",
          pluginId: "97994",
          pluginName: "MS17-010: EternalBlue SMBv1 Vulnerability",
          severity: Severity.CRITICAL,
          cvssScore: 10.0,
          cve: "CVE-2017-0144",
          description: "A remote code execution vulnerability in Microsoft SMBv1 allows attackers to execute system code using crafted messages.",
          solution: "Disable SMBv1 completely and apply Microsoft security update MS17-010.",
          port: "445",
          protocol: "tcp",
          synopsis: "The Active Directory server is fully exploitable via unauthenticated SMB packets."
        },
        {
          id: "corp-02",
          pluginId: "159021",
          pluginName: "Active Directory Privilege Escalation (sAMAccountName Spoofing)",
          severity: Severity.HIGH,
          cvssScore: 8.8,
          cve: "CVE-2021-42278",
          description: "Allows local domain users to impersonate Domain Controllers by renaming computer objects.",
          solution: "Apply MS security patch KB5008380.",
          port: "389",
          protocol: "tcp",
          synopsis: "A standard employee account can escalate to domain administrator."
        }
      ],
      riskScore: 23 // 15 + 8
    },
    {
      ip: "10.30.30.15",
      hostname: "vpn-gateway-01.corp.internal",
      businessUnit: "Corporate IT & Active Directory",
      ownerName: "Marcus Brody",
      ownerEmail: "marcus.brody@org-secure.com",
      os: "FortiOS 6.4.2",
      vulnerabilities: [
        {
          id: "corp-03",
          pluginId: "132411",
          pluginName: "Fortinet FortiOS SSL VPN Directory Traversal",
          severity: Severity.CRITICAL,
          cvssScore: 9.8,
          cve: "CVE-2018-13379",
          description: "A directory traversal vulnerability in FortiOS SSL VPN portal allows an unauthenticated attacker to download system files, including VPN session credentials.",
          solution: "Apply firmware upgrade or disable SSL VPN immediately.",
          port: "10443",
          protocol: "tcp",
          synopsis: "Remote unauthenticated attackers can extract cleartext VPN passwords."
        }
      ],
      riskScore: 15 // 15
    },
    {
      ip: "10.30.30.20",
      hostname: "mail-server-01.corp.internal",
      businessUnit: "Corporate IT & Active Directory",
      ownerName: "Marcus Brody",
      ownerEmail: "marcus.brody@org-secure.com",
      os: "Microsoft Exchange Server 2016",
      vulnerabilities: [
        {
          id: "corp-04",
          pluginId: "148201",
          pluginName: "Exchange Server Remote Code Execution (ProxyLogon)",
          severity: Severity.CRITICAL,
          cvssScore: 9.8,
          cve: "CVE-2021-26855",
          description: "A security bypass and SSRF vulnerability in Microsoft Exchange Server allows remote attackers to execute arbitrary system code without authorization.",
          solution: "Install Microsoft Exchange cumulative updates and security patches.",
          port: "443",
          protocol: "tcp",
          synopsis: "The mail gateway allows complete administrative compromise over the web."
        },
        {
          id: "corp-05",
          pluginId: "12301",
          pluginName: "IIS HTTP.sys Remote Code Execution",
          severity: Severity.HIGH,
          cvssScore: 8.1,
          cve: "CVE-2021-31166",
          description: "A vulnerability in the HTTP protocol stack (HTTP.sys) in Windows Server allows an unauthenticated remote attacker to trigger kernel-level crashes or run arbitrary code.",
          solution: "Apply the MS KB5003173 security patch.",
          port: "80",
          protocol: "tcp",
          synopsis: "Unauthenticated web traffic can crash the server kernel or trigger system takeover."
        }
      ],
      riskScore: 23 // 15 + 8
    },
    {
      ip: "10.30.30.41",
      hostname: "corp-share-nas.corp.internal",
      businessUnit: "Corporate IT & Active Directory",
      ownerName: "Marcus Brody",
      ownerEmail: "marcus.brody@org-secure.com",
      os: "FreeNAS 12",
      vulnerabilities: [
        {
          id: "corp-06",
          pluginId: "14920",
          pluginName: "Samba Symlink Path Traversal (SambaCry)",
          severity: Severity.MEDIUM,
          cvssScore: 6.8,
          cve: "CVE-2017-7494",
          description: "Samba versions from 3.5.0 onwards allow an attacker with upload permission to execute shared library code remotely.",
          solution: "Upgrade Samba configuration or add 'nt pipe support = no' to smb.conf.",
          port: "445",
          protocol: "tcp",
          synopsis: "The remote network share is susceptible to remote shell execution."
        }
      ],
      riskScore: 3 // 3
    },

    // Customer Support BU
    {
      ip: "10.40.40.11",
      hostname: "support-portal-01.cust.internal",
      businessUnit: "Customer Support & CRM",
      ownerName: "Elena Rostova",
      ownerEmail: "elena.rostova@org-secure.com",
      os: "Linux Kernel 5.15",
      vulnerabilities: [
        {
          id: "cs-01",
          pluginId: "161201",
          pluginName: "Log4j Remote Code Execution (Log4Shell)",
          severity: Severity.CRITICAL,
          cvssScore: 10.0,
          cve: "CVE-2021-44228",
          description: "Apache Log4j2 JNDI features used in configuration, log messages, and parameters do not protect against attacker-controlled LDAP and other JNDI endpoints.",
          solution: "Upgrade log4j library to version 2.17.1 or newer.",
          port: "8080",
          protocol: "tcp",
          synopsis: "The user portal executes arbitrary Java code when a logged string contains LDAP links."
        },
        {
          id: "cs-02",
          pluginId: "12314",
          pluginName: "Nginx HTTP/2 Protocol Denial of Service",
          severity: Severity.MEDIUM,
          cvssScore: 5.3,
          cve: "CVE-2023-44487",
          description: "The HTTP/2 rapid reset attack allows clients to overload the server by opening and canceling a massive sequence of streams.",
          solution: "Apply Nginx security patches or limit concurrent streams.",
          port: "443",
          protocol: "tcp",
          synopsis: "The frontend proxy can be easily knocked offline via rapid stream reset packets."
        }
      ],
      riskScore: 18 // 15 + 3
    },
    {
      ip: "10.40.40.12",
      hostname: "crm-db-primary.cust.internal",
      businessUnit: "Customer Support & CRM",
      ownerName: "Elena Rostova",
      ownerEmail: "elena.rostova@org-secure.com",
      os: "Linux Kernel 5.10",
      vulnerabilities: [
        {
          id: "cs-03",
          pluginId: "15911",
          pluginName: "MongoDB Weak Credentials Configuration",
          severity: Severity.HIGH,
          cvssScore: 7.5,
          cve: "N/A",
          description: "The remote database server is accessible using easy-to-guess administrative credentials.",
          solution: "Configure a secure password and enable auth in mongod.conf.",
          port: "27017",
          protocol: "tcp",
          synopsis: "Database access is granted via weak default admin accounts."
        }
      ],
      riskScore: 8 // 8
    },
    {
      ip: "10.40.40.13",
      hostname: "support-chat-routing.cust.internal",
      businessUnit: "Customer Support & CRM",
      ownerName: "Elena Rostova",
      ownerEmail: "elena.rostova@org-secure.com",
      os: "NodeJS Server on Linux",
      vulnerabilities: [
        {
          id: "cs-04",
          pluginId: "15011",
          pluginName: "NodeJS HTTP Request Smuggling",
          severity: Severity.MEDIUM,
          cvssScore: 6.1,
          cve: "CVE-2022-35256",
          description: "Allows HTTP request smuggling due to incorrect parsing of transfer-encoding headers.",
          solution: "Upgrade NodeJS to version 16.17.0 or greater.",
          port: "3000",
          protocol: "tcp",
          synopsis: "Allows hijacking or bypassing authorization checks."
        }
      ],
      riskScore: 3 // 3
    },
    {
      ip: "10.40.40.14",
      hostname: "kb-public-static.cust.internal",
      businessUnit: "Customer Support & CRM",
      ownerName: "Elena Rostova",
      ownerEmail: "elena.rostova@org-secure.com",
      os: "Linux Kernel 5.15",
      vulnerabilities: [],
      riskScore: 0
    }
  ];

  return assets;
}

// Generate high fidelity weekly, monthly, quarterly trend points for the past 12 months.
// To show a dynamic cyber risk remediation trend:
// We'll simulate 52 weeks of scans where vulnerability count drops and peaks depending on scan cycle and patch Tuesdays.
export function generateHistoricalTrends(assets: Asset[]): {
  weekly: HistoricalTrendPoint[];
  monthly: HistoricalTrendPoint[];
  quarterly: HistoricalTrendPoint[];
} {
  const weekly: HistoricalTrendPoint[] = [];
  const monthly: HistoricalTrendPoint[] = [];
  const quarterly: HistoricalTrendPoint[] = [];

  const now = new Date();
  
  // Total current baseline of vulnerabilities
  let currentCritical = 0;
  let currentHigh = 0;
  let currentMedium = 0;
  let currentLow = 0;
  
  assets.forEach(asset => {
    asset.vulnerabilities.forEach(v => {
      if (v.severity === Severity.CRITICAL) currentCritical++;
      else if (v.severity === Severity.HIGH) currentHigh++;
      else if (v.severity === Severity.MEDIUM) currentMedium++;
      else if (v.severity === Severity.LOW) currentLow++;
    });
  });

  // Let's model a 52-week timeline.
  // Week 52 (now) matches current counts exactly.
  // We trace backwards, assuming risk started higher 12 months ago and had some remediation cycles.
  for (let w = 52; w >= 1; w--) {
    const targetDate = new Date(now.getTime() - (52 - w) * 7 * 24 * 60 * 60 * 1000);
    const dateStr = targetDate.toISOString().split("T")[0];

    // Simulating progression: 
    // In Week 1 (12 months ago), the organization had more unpatched criticals & highs
    // Throughout the year, they did patches (remediations) but also discovered new CVEs on some weeks (peaks)
    
    // Remediation progress factor (reverses the trace)
    // w ranges from 1 to 52. Let's make an elegant decaying curve with some wave peaks
    const ratio = w / 52; // 0.01 to 1.0
    
    // Base multipliers
    const scaleFactor = 1.4 - (ratio * 0.4); // starts at 1.4x current, goes down to 1.0x
    const noise = 0.15 * Math.sin(w / 3); // some periodic peaks for Patch Tuesday scans
    
    let wCrit = Math.round(currentCritical * (scaleFactor + noise));
    let wHigh = Math.round(currentHigh * (scaleFactor + noise));
    let wMed = Math.round(currentMedium * (scaleFactor + 0.5 * noise));
    let wLow = Math.round(currentLow * (scaleFactor + 0.2 * noise));

    // Force exact matches at the latest week
    if (w === 52) {
      wCrit = currentCritical;
      wHigh = currentHigh;
      wMed = currentMedium;
      wLow = currentLow;
    }

    // Safety checks
    wCrit = Math.max(0, wCrit);
    wHigh = Math.max(0, wHigh);
    wMed = Math.max(0, wMed);
    wLow = Math.max(0, wLow);

    // Calculate aggregated score for this week point
    const riskScoreSum = (wCrit * 15) + (wHigh * 8) + (wMed * 3) + (wLow * 1);
    const calculatedAvgRisk = Math.min(100, Math.round(riskScoreSum / (assets.length * 1.5)));

    weekly.push({
      date: `Week ${w}`,
      timestamp: targetDate.getTime(),
      criticalCount: wCrit,
      highCount: wHigh,
      mediumCount: wMed,
      lowCount: wLow,
      riskScore: calculatedAvgRisk
    });
  }

  // Reverse weekly so it is chronologically ordered Week 1 to Week 52
  weekly.reverse();

  // Create monthly trend (12 points, one for each month)
  const monthNames = ["Jul", "Aug", "Sep", "Oct", "Nov", "Dec", "Jan", "Feb", "Mar", "Apr", "May", "Jun"];
  // Let's map month names backwards from today
  const currentMonthIdx = now.getMonth(); // 0-11
  
  for (let m = 11; m >= 0; m--) {
    const targetDate = new Date(now.getFullYear(), now.getMonth() - m, 1);
    const monthLabel = targetDate.toLocaleDateString("en-US", { month: "short", year: "2-digit" });
    
    // Find the weekly point closest to this month
    const weekIndex = Math.min(51, Math.floor(((11 - m) / 12) * 52));
    const wk = weekly[weekIndex];

    monthly.push({
      date: monthLabel,
      timestamp: targetDate.getTime(),
      criticalCount: wk.criticalCount,
      highCount: wk.highCount,
      mediumCount: wk.mediumCount,
      lowCount: wk.lowCount,
      riskScore: wk.riskScore
    });
  }

  // Create quarterly trend (4 points, Q1, Q2, Q3, Q4)
  for (let q = 4; q >= 1; q--) {
    // Q1 matches month index 0-2, Q2 matches 3-5, Q3 matches 6-8, Q4 matches 9-11
    const mIndex = Math.min(11, (4 - q) * 3 + 1);
    const mn = monthly[mIndex];

    quarterly.push({
      date: `Q${5 - q} '25-'26`,
      timestamp: mn.timestamp,
      criticalCount: mn.criticalCount,
      highCount: mn.highCount,
      mediumCount: mn.mediumCount,
      lowCount: mn.lowCount,
      riskScore: mn.riskScore
    });
  }

  return { weekly, monthly, quarterly };
}

// Aggregation for Business Units
export function calculateBusinessUnits(assets: Asset[]): BusinessUnit[] {
  const buMap: Record<string, {
    critical: number;
    high: number;
    medium: number;
    low: number;
    assetScores: number[];
  }> = {
    "Finance & Payment Systems": { critical: 0, high: 0, medium: 0, low: 0, assetScores: [] },
    "Engineering & Infrastructure": { critical: 0, high: 0, medium: 0, low: 0, assetScores: [] },
    "Corporate IT & Active Directory": { critical: 0, high: 0, medium: 0, low: 0, assetScores: [] },
    "Customer Support & CRM": { critical: 0, high: 0, medium: 0, low: 0, assetScores: [] },
    "General Operations": { critical: 0, high: 0, medium: 0, low: 0, assetScores: [] }
  };

  assets.forEach(asset => {
    const buName = asset.businessUnit || "General Operations";
    if (!buMap[buName]) {
      buMap[buName] = { critical: 0, high: 0, medium: 0, low: 0, assetScores: [] };
    }

    buMap[buName].assetScores.push(asset.riskScore);
    
    asset.vulnerabilities.forEach(v => {
      if (v.severity === Severity.CRITICAL) buMap[buName].critical++;
      else if (v.severity === Severity.HIGH) buMap[buName].high++;
      else if (v.severity === Severity.MEDIUM) buMap[buName].medium++;
      else if (v.severity === Severity.LOW) buMap[buName].low++;
    });
  });

  const bus: BusinessUnit[] = [];

  const buManagers: Record<string, { manager: string; email: string }> = {
    "Finance & Payment Systems": { manager: "Sarah Jenkins", email: "sarah.jenkins@org-secure.com" },
    "Engineering & Infrastructure": { manager: "Alex Chen", email: "alex.chen@org-secure.com" },
    "Corporate IT & Active Directory": { manager: "Marcus Brody", email: "marcus.brody@org-secure.com" },
    "Customer Support & CRM": { manager: "Elena Rostova", email: "elena.rostova@org-secure.com" },
    "General Operations": { manager: "SecOps Core Team", email: "security-ops@org-secure.com" }
  };

  Object.entries(buMap).forEach(([buName, data]) => {
    // skip general operations if there are no assets in it
    if (buName === "General Operations" && data.assetScores.length === 0) return;

    const avgRisk = data.assetScores.length > 0 
      ? Math.round(data.assetScores.reduce((a, b) => a + b, 0) / data.assetScores.length)
      : 0;

    const info = buManagers[buName] || { manager: "Vulnerability Operations", email: "security-ops@org-secure.com" };

    bus.push({
      name: buName,
      manager: info.manager,
      email: info.email,
      assetCount: data.assetScores.length,
      criticalCount: data.critical,
      highCount: data.high,
      mediumCount: data.medium,
      lowCount: data.low,
      riskScore: avgRisk
    });
  });

  return bus;
}
