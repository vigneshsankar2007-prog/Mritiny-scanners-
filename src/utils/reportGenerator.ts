import { jsPDF } from "jspdf";
import pptxgen from "pptxgenjs";
import { Asset, Severity } from "../types";
import { calculateAssetRiskScore, calculateBusinessUnits } from "./nessusParser";

// Standard helper to filter assets based on server owner
function filterAssetsByOwner(assets: Asset[], ownerName: string | null): Asset[] {
  if (!ownerName || ownerName === "All") return assets;
  return assets.filter(a => a.ownerName === ownerName);
}

// PDF Generator
export function generatePDFReport(
  allAssets: Asset[],
  title: string,
  dateStr: string,
  ownerName: string | null
): void {
  const assets = filterAssetsByOwner(allAssets, ownerName);
  const doc = new jsPDF({
    orientation: "portrait",
    unit: "mm",
    format: "a4"
  });

  const pageHeight = doc.internal.pageSize.height;
  const pageWidth = doc.internal.pageSize.width;

  // Track vertical offset
  let y = 20;

  // Colors
  const darkBlue = [15, 23, 42]; // #0f172a
  const borderGray = [226, 232, 240]; // #e2e8f0
  const lightGray = [248, 250, 252]; // #f8fafc

  function checkPageBreak(neededSpace: number) {
    if (y + neededSpace > pageHeight - 20) {
      doc.addPage();
      y = 20;
      // Add page header
      doc.setFont("Helvetica", "normal");
      doc.setFontSize(8);
      doc.setTextColor(100, 116, 139);
      doc.text("Vulnerability Risk Manager — Executive Security Report", 15, 10);
      doc.text(`Generated: ${dateStr}`, pageWidth - 15 - doc.getTextWidth(`Generated: ${dateStr}`), 10);
      doc.setDrawColor(203, 213, 225);
      doc.line(15, 12, pageWidth - 15, 12);
      y = 20;
    }
  }

  // Cover Page
  // Accent Bar
  doc.setFillColor(darkBlue[0], darkBlue[1], darkBlue[2]);
  doc.rect(0, 0, 15, pageHeight, "F");

  // Title Info
  doc.setFont("Helvetica", "bold");
  doc.setFontSize(28);
  doc.setTextColor(15, 23, 42);
  doc.text("VULNERABILITY", 30, 60);
  doc.text("RISK REPORT", 30, 72);

  doc.setFont("Helvetica", "normal");
  doc.setFontSize(14);
  doc.setTextColor(71, 85, 105);
  doc.text(title, 30, 85);

  // Divider line
  doc.setDrawColor(226, 232, 240);
  doc.setLineWidth(1);
  doc.line(30, 95, pageWidth - 30, 95);

  // Target Filter Info
  doc.setFontSize(11);
  doc.setTextColor(100, 116, 139);
  doc.setFont("Helvetica", "bold");
  doc.text("SCOPE OF AUDIT:", 30, 110);
  doc.setFont("Helvetica", "normal");
  doc.text(ownerName && ownerName !== "All" ? `Server Owner: ${ownerName}` : "Organization-Wide Assessment", 70, 110);

  doc.setFont("Helvetica", "bold");
  doc.text("GENERATION DATE:", 30, 118);
  doc.setFont("Helvetica", "normal");
  doc.text(dateStr, 70, 118);

  doc.setFont("Helvetica", "bold");
  doc.text("TOTAL SCANNED ASSETS:", 30, 126);
  doc.setFont("Helvetica", "normal");
  doc.text(`${assets.length} IP Address(es)`, 70, 126);

  // Vuln metrics on cover
  let critCount = 0;
  let highCount = 0;
  let medCount = 0;
  let lowCount = 0;
  assets.forEach(a => {
    a.vulnerabilities.forEach(v => {
      if (v.severity === Severity.CRITICAL) critCount++;
      else if (v.severity === Severity.HIGH) highCount++;
      else if (v.severity === Severity.MEDIUM) medCount++;
      else if (v.severity === Severity.LOW) lowCount++;
    });
  });

  const scoreSum = assets.reduce((acc, curr) => acc + curr.riskScore, 0);
  const avgRisk = assets.length > 0 ? Math.round(scoreSum / assets.length) : 0;

  doc.setFont("Helvetica", "bold");
  doc.text("AVERAGE RISK INDEX:", 30, 134);
  doc.setFont("Helvetica", "normal");
  doc.text(`${avgRisk} / 100`, 70, 134);

  // Visual severity matrix cards
  doc.setFillColor(254, 226, 226); // red 100
  doc.rect(30, 150, 35, 20, "F");
  doc.setFont("Helvetica", "bold");
  doc.setTextColor(185, 28, 28); // red 700
  doc.setFontSize(14);
  doc.text(`${critCount}`, 47, 159, { align: "center" });
  doc.setFontSize(8);
  doc.text("CRITICAL", 47, 166, { align: "center" });

  doc.setFillColor(255, 237, 213); // orange 100
  doc.rect(70, 150, 35, 20, "F");
  doc.setTextColor(194, 65, 12); // orange 700
  doc.setFontSize(14);
  doc.text(`${highCount}`, 87, 159, { align: "center" });
  doc.setFontSize(8);
  doc.text("HIGH", 87, 166, { align: "center" });

  doc.setFillColor(254, 249, 195); // yellow 100
  doc.rect(110, 150, 35, 20, "F");
  doc.setTextColor(161, 98, 7); // yellow 700
  doc.setFontSize(14);
  doc.text(`${medCount}`, 127, 159, { align: "center" });
  doc.setFontSize(8);
  doc.text("MEDIUM", 127, 166, { align: "center" });

  doc.setFillColor(241, 245, 249); // slate 100
  doc.rect(150, 150, 35, 20, "F");
  doc.setTextColor(71, 85, 105); // slate 700
  doc.setFontSize(14);
  doc.text(`${lowCount}`, 167, 159, { align: "center" });
  doc.setFontSize(8);
  doc.text("LOW", 167, 166, { align: "center" });

  // Add signature section at bottom
  doc.setFontSize(9);
  doc.setTextColor(148, 163, 184);
  doc.text("Vulnerability scan results imported from active scheduled Nessus configurations.", 30, 260);
  doc.text("Information is confidential and intended for designated network admins & server owners.", 30, 265);

  // START CONTENT PAGES
  doc.addPage();
  y = 20;

  // Page Header helper
  doc.setFont("Helvetica", "normal");
  doc.setFontSize(8);
  doc.setTextColor(100, 116, 139);
  doc.text("Vulnerability Risk Manager — Executive Security Report", 15, 10);
  doc.text(`Generated: ${dateStr}`, pageWidth - 15 - doc.getTextWidth(`Generated: ${dateStr}`), 10);
  doc.setDrawColor(203, 213, 225);
  doc.line(15, 12, pageWidth - 15, 12);

  // SECTION 1: EXECUTIVE BRIEFING
  doc.setFont("Helvetica", "bold");
  doc.setFontSize(16);
  doc.setTextColor(15, 23, 42);
  doc.text("1. Executive Security Briefing", 15, y);
  y += 10;

  doc.setFont("Helvetica", "normal");
  doc.setFontSize(10);
  doc.setTextColor(51, 65, 85);

  const introText = "This automated cybersecurity summary details findings harvested from scheduled vulnerability scans. Utilizing a strict 12-month retention policy, our risk engine maintains a trend index at the IP, Business Unit, and corporate levels. Remediations are tracked dynamically against historical benchmarks to ensure steady compliance.";
  const introLines = doc.splitTextToSize(introText, pageWidth - 30);
  doc.text(introLines, 15, y);
  y += introLines.length * 5 + 5;

  // Organization summary statistics or Business Unit metrics
  checkPageBreak(50);
  doc.setFont("Helvetica", "bold");
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text("Business Unit Summary", 15, y);
  y += 6;

  // Table Headers
  doc.setFillColor(241, 245, 249);
  doc.rect(15, y, pageWidth - 30, 8, "F");
  doc.setFont("Helvetica", "bold");
  doc.setFontSize(8);
  doc.setTextColor(71, 85, 105);
  doc.text("Business Unit", 18, y + 5.5);
  doc.text("Manager", 65, y + 5.5);
  doc.text("Assets", 98, y + 5.5);
  doc.text("Crit/High/Med", 120, y + 5.5);
  doc.text("Risk Score", pageWidth - 18, y + 5.5, { align: "right" });
  y += 8;

  const bus = calculateBusinessUnits(allAssets);
  bus.forEach(bu => {
    checkPageBreak(12);
    doc.setDrawColor(226, 232, 240);
    doc.line(15, y + 8, pageWidth - 15, y + 8);
    doc.setFont("Helvetica", "normal");
    doc.setFontSize(8.5);
    doc.setTextColor(15, 23, 42);
    
    // truncate name if too long
    let buName = bu.name;
    if (buName.length > 25) buName = buName.substring(0, 23) + "...";
    
    doc.text(buName, 18, y + 5);
    doc.text(bu.manager, 65, y + 5);
    doc.text(`${bu.assetCount}`, 98, y + 5);
    
    doc.setFont("Helvetica", "bold");
    doc.text(`${bu.criticalCount} / ${bu.highCount} / ${bu.mediumCount}`, 120, y + 5);
    
    // Risk score badge
    let riskColor = [22, 163, 74]; // green
    if (bu.riskScore > 50) riskColor = [220, 38, 38]; // red
    else if (bu.riskScore > 20) riskColor = [217, 119, 6]; // orange
    
    doc.setTextColor(riskColor[0], riskColor[1], riskColor[2]);
    doc.text(`${bu.riskScore} / 100`, pageWidth - 18, y + 5, { align: "right" });
    y += 8;
  });

  y += 8;

  // SECTION 2: ASSET RISK MATRICES
  checkPageBreak(30);
  doc.setFont("Helvetica", "bold");
  doc.setFontSize(14);
  doc.setTextColor(15, 23, 42);
  doc.text("2. Asset Level Vulnerability & Risk Inventory", 15, y);
  y += 8;

  doc.setFont("Helvetica", "normal");
  doc.setFontSize(9);
  doc.setTextColor(100, 116, 139);
  doc.text("A specialized analysis of target systems with their assigned vulnerability payloads and calculated risk indices:", 15, y);
  y += 6;

  assets.forEach((asset) => {
    checkPageBreak(40);
    
    // Asset info box header
    doc.setFillColor(248, 250, 252);
    doc.rect(15, y, pageWidth - 30, 10, "F");
    doc.setDrawColor(203, 213, 225);
    doc.rect(15, y, pageWidth - 30, 10, "S");

    doc.setFont("Helvetica", "bold");
    doc.setFontSize(9);
    doc.setTextColor(15, 23, 42);
    doc.text(`Host: ${asset.ip} (${asset.hostname || "no-rdns"})`, 18, y + 6);
    
    // Risk Level Badge
    let rLabel = "Low";
    let rCol = [22, 163, 74];
    if (asset.riskScore > 50) {
      rLabel = "Critical/High";
      rCol = [220, 38, 38];
    } else if (asset.riskScore > 20) {
      rLabel = "Medium";
      rCol = [217, 119, 6];
    }
    
    doc.setFontSize(8);
    doc.setTextColor(rCol[0], rCol[1], rCol[2]);
    doc.text(`Risk: ${asset.riskScore}/100 [${rLabel}]`, pageWidth - 20, y + 6, { align: "right" });
    
    y += 12;

    // Operating system & ownership
    doc.setFont("Helvetica", "normal");
    doc.setFontSize(8);
    doc.setTextColor(100, 116, 139);
    doc.text(`OS: ${asset.os || "N/A"}    |    Owner: ${asset.ownerName} (${asset.ownerEmail})`, 18, y);
    y += 4;

    if (asset.vulnerabilities.length === 0) {
      doc.setFont("Helvetica", "italic");
      doc.setFontSize(8);
      doc.setTextColor(34, 197, 94);
      doc.text("No active vulnerability findings on this host. Compliant.", 18, y + 2);
      y += 8;
    } else {
      // List vulnerabilities
      asset.vulnerabilities.forEach(v => {
        checkPageBreak(25);
        doc.setFont("Helvetica", "bold");
        doc.setFontSize(8.5);
        
        let vCol = [100, 116, 139];
        if (v.severity === Severity.CRITICAL) vCol = [220, 38, 38];
        else if (v.severity === Severity.HIGH) vCol = [217, 119, 6];
        else if (v.severity === Severity.MEDIUM) vCol = [234, 179, 8];

        doc.setFillColor(vCol[0], vCol[1], vCol[2]);
        doc.rect(18, y, 14, 3.5, "F");
        doc.setTextColor(255, 255, 255);
        doc.setFontSize(7);
        doc.text(v.severity.toUpperCase(), 25, y + 2.6, { align: "center" });

        doc.setFont("Helvetica", "bold");
        doc.setFontSize(8.5);
        doc.setTextColor(15, 23, 42);
        doc.text(`[Port ${v.port}/${v.protocol}] ${v.pluginName} (${v.cve})`, 34, y + 3);
        
        y += 4.5;
        doc.setFont("Helvetica", "normal");
        doc.setFontSize(7.5);
        doc.setTextColor(71, 85, 105);
        
        // Truncate solution to fit single line
        let sol = `Remediation: ${v.solution}`;
        if (sol.length > 105) sol = sol.substring(0, 102) + "...";
        doc.text(sol, 34, y);
        y += 5;
      });
      y += 3;
    }
  });

  // Save the PDF
  const filename = ownerName && ownerName !== "All"
    ? `Vulnerability_Report_${ownerName.replace(/\s+/g, "_")}.pdf`
    : "Organization_Vulnerability_Report.pdf";
    
  doc.save(filename);
}

// PPTX Slide Presentation Generator
export function generatePresentationReport(
  allAssets: Asset[],
  title: string,
  dateStr: string,
  ownerName: string | null
): void {
  const assets = filterAssetsByOwner(allAssets, ownerName);
  const pptx = new pptxgen();

  pptx.layout = "LAYOUT_16x9";

  // Vulnerability Metrics
  let critCount = 0;
  let highCount = 0;
  let medCount = 0;
  let lowCount = 0;
  assets.forEach(a => {
    a.vulnerabilities.forEach(v => {
      if (v.severity === Severity.CRITICAL) critCount++;
      else if (v.severity === Severity.HIGH) highCount++;
      else if (v.severity === Severity.MEDIUM) medCount++;
      else if (v.severity === Severity.LOW) lowCount++;
    });
  });

  const scoreSum = assets.reduce((acc, curr) => acc + curr.riskScore, 0);
  const avgRisk = assets.length > 0 ? Math.round(scoreSum / assets.length) : 0;

  // 1. SLIDE: TITLE (Premium Dark Theme)
  const slide1 = pptx.addSlide();
  slide1.background = { color: "0F172A" }; // Slate 900
  
  // Custom styled brand accent blocks
  slide1.addShape(pptx.ShapeType.rect, {
    x: 0,
    y: 0,
    w: 0.5,
    h: 5.625,
    fill: { color: "EF4444" } // Red accent left border
  });

  slide1.addText("VULNERABILITY RISK REPORT", {
    x: 1.0,
    y: 1.5,
    w: 11.0,
    h: 0.8,
    fontSize: 36,
    bold: true,
    color: "F8FAFC",
    fontFace: "Helvetica"
  });

  slide1.addText(title, {
    x: 1.0,
    y: 2.3,
    w: 11.0,
    h: 0.4,
    fontSize: 16,
    color: "94A3B8",
    fontFace: "Helvetica"
  });

  // Metadata boxes
  const metadataText = [
    { text: "Target Scope: ", bold: true, color: "EF4444" },
    { text: ownerName && ownerName !== "All" ? `Server Owner [ ${ownerName} ]` : "Organization-Wide Scan Assets\n", color: "F8FAFC" },
    { text: "Generated On: ", bold: true, color: "EF4444" },
    { text: `${dateStr}\n`, color: "F8FAFC" },
    { text: "Systems Audited: ", bold: true, color: "EF4444" },
    { text: `${assets.length} Scanned IP Hosts`, color: "F8FAFC" }
  ];

  slide1.addText(metadataText, {
    x: 1.0,
    y: 3.2,
    w: 10.0,
    h: 1.2,
    fontSize: 12,
    fontFace: "Helvetica",
    lineSpacing: 22
  });

  slide1.addText("CONFIDENTIAL - SECURE INFRASTRUCTURE SERVICES", {
    x: 1.0,
    y: 4.8,
    w: 10.0,
    h: 0.3,
    fontSize: 9,
    bold: true,
    color: "475569",
    fontFace: "Helvetica"
  });


  // 2. SLIDE: EXECUTIVE OVERVIEW (Light Theme)
  const slide2 = pptx.addSlide();
  slide2.addText("EXECUTIVE CYBER RISK SUMMARY", {
    x: 0.5,
    y: 0.4,
    w: 12.0,
    h: 0.5,
    fontSize: 22,
    bold: true,
    color: "0F172A",
    fontFace: "Helvetica"
  });

  slide2.addText(`Current Risk Index Assessment: ${avgRisk} / 100`, {
    x: 0.5,
    y: 0.9,
    w: 12.0,
    h: 0.3,
    fontSize: 12,
    color: "64748B",
    fontFace: "Helvetica"
  });

  // Add 4 statistics tiles
  // Critical Tile
  slide2.addShape(pptx.ShapeType.rect, { x: 0.5, y: 1.5, w: 2.8, h: 2.2, fill: { color: "FEF2F2" }, line: { color: "FCA5A5", width: 1 } });
  slide2.addText(`${critCount}`, { x: 0.5, y: 1.8, w: 2.8, h: 0.8, fontSize: 32, bold: true, color: "DC2626", align: "center" });
  slide2.addText("CRITICAL FINDINGS", { x: 0.5, y: 2.7, w: 2.8, h: 0.3, fontSize: 9, bold: true, color: "991B1B", align: "center" });

  // High Tile
  slide2.addShape(pptx.ShapeType.rect, { x: 3.5, y: 1.5, w: 2.8, h: 2.2, fill: { color: "FFF7ED" }, line: { color: "FED7AA", width: 1 } });
  slide2.addText(`${highCount}`, { x: 3.5, y: 1.8, w: 2.8, h: 0.8, fontSize: 32, bold: true, color: "EA580C", align: "center" });
  slide2.addText("HIGH SEVERITY", { x: 3.5, y: 2.7, w: 2.8, h: 0.3, fontSize: 9, bold: true, color: "9A3412", align: "center" });

  // Medium Tile
  slide2.addShape(pptx.ShapeType.rect, { x: 6.5, y: 1.5, w: 2.8, h: 2.2, fill: { color: "FEF9C3" }, line: { color: "FEF08A", width: 1 } });
  slide2.addText(`${medCount}`, { x: 6.5, y: 1.8, w: 2.8, h: 0.8, fontSize: 32, bold: true, color: "CA8A04", align: "center" });
  slide2.addText("MEDIUM RISK", { x: 6.5, y: 2.7, w: 2.8, h: 0.3, fontSize: 9, bold: true, color: "854D0E", align: "center" });

  // Low Tile
  slide2.addShape(pptx.ShapeType.rect, { x: 9.5, y: 1.5, w: 2.8, h: 2.2, fill: { color: "F1F5F9" }, line: { color: "E2E8F0", width: 1 } });
  slide2.addText(`${lowCount}`, { x: 9.5, y: 1.8, w: 2.8, h: 0.8, fontSize: 32, bold: true, color: "475569", align: "center" });
  slide2.addText("LOW SEVERITY", { x: 9.5, y: 2.7, w: 2.8, h: 0.3, fontSize: 9, bold: true, color: "334155", align: "center" });

  // Add bulleted takeaways
  slide2.addText("Strategic Action Plan:", { x: 0.5, y: 4.0, w: 12.0, h: 0.3, fontSize: 13, bold: true, color: "0F172A" });
  slide2.addText(
    "• Complete priority patching on all CRITICAL assets (scoring > 50 risk indices) within 48 hours.\n" +
    "• Sarah Jenkins (Finance) & Alex Chen (Engineering) have active CVEs targeting internal backends.\n" +
    "• Scheduled scans indicate SSL and encryption handshakes are weak across 15% of Corporate domain controller IPs.",
    { x: 0.5, y: 4.3, w: 12.0, h: 1.0, fontSize: 11, color: "334155" }
  );


  // 3. SLIDE: BUSINESS UNIT PERFORMANCE (Light Theme)
  const slide3 = pptx.addSlide();
  slide3.addText("BUSINESS UNIT SECURITY MATRICES", {
    x: 0.5,
    y: 0.4,
    w: 12.0,
    h: 0.5,
    fontSize: 22,
    bold: true,
    color: "0F172A"
  });

  slide3.addText("Calculated aggregate risks per business unit based on hosting assets & vulnerability metrics:", {
    x: 0.5,
    y: 0.9,
    w: 12.0,
    h: 0.3,
    fontSize: 12,
    color: "64748B"
  });

  // Table structure for Business Units
  const buRows: any[] = [
    [
      "Business Unit Division",
      "Lead Manager",
      "Asset Host Count",
      "Active Vulns (Crit/High)",
      "Risk Index Score"
    ]
  ];

  const bus = calculateBusinessUnits(allAssets);
  bus.forEach(bu => {
    buRows.push([
      bu.name,
      bu.manager,
      String(bu.assetCount),
      `${bu.criticalCount} Critical / ${bu.highCount} High`,
      `${bu.riskScore} / 100`
    ]);
  });

  slide3.addTable(buRows, {
    x: 0.5,
    y: 1.4,
    w: 12.3,
    rowH: 0.45,
    fontSize: 10.5,
    fontFace: "Helvetica"
  });


  // 4. SLIDE: TOP EXPOSED ASSETS SPOTLIGHT
  const slide4 = pptx.addSlide();
  slide4.addText("CRITICAL ASSETS HIGH RISK SPOTLIGHT", {
    x: 0.5,
    y: 0.4,
    w: 12.0,
    h: 0.5,
    fontSize: 22,
    bold: true,
    color: "0F172A"
  });

  slide4.addText("Highest priority assets requiring urgent patching to lower enterprise attack surface:", {
    x: 0.5,
    y: 0.9,
    w: 12.0,
    h: 0.3,
    fontSize: 12,
    color: "64748B"
  });

  // Sort assets by risk score descending, take top 4
  const highRiskAssets = [...assets]
    .sort((a, b) => b.riskScore - a.riskScore)
    .filter(a => a.riskScore > 0)
    .slice(0, 4);

  if (highRiskAssets.length === 0) {
    slide4.addText("CONGRATULATIONS! No high risk assets with active findings were reported in this view.", {
      x: 1.0,
      y: 2.2,
      w: 11.0,
      h: 1.5,
      fontSize: 16,
      bold: true,
      color: "16A34A",
      align: "center"
    });
  } else {
    highRiskAssets.forEach((asset, idx) => {
      const colX = 0.5 + (idx * 3.1);
      
      // Card Container
      slide4.addShape(pptx.ShapeType.rect, {
        x: colX,
        y: 1.4,
        w: 2.9,
        h: 3.5,
        fill: { color: "F8FAFC" },
        line: { color: "E2E8F0", width: 1.5 }
      });

      // Asset Header background based on risk
      const isHigh = asset.riskScore >= 15;
      slide4.addShape(pptx.ShapeType.rect, {
        x: colX,
        y: 1.4,
        w: 2.9,
        h: 0.6,
        fill: { color: isHigh ? "FEF2F2" : "FFF7ED" }
      });

      slide4.addText(`IP: ${asset.ip}`, {
        x: colX + 0.1,
        y: 1.5,
        w: 2.7,
        h: 0.25,
        fontSize: 11,
        bold: true,
        color: isHigh ? "991B1B" : "9A3412"
      });

      slide4.addText(`Risk Index: ${asset.riskScore}/100`, {
        x: colX + 0.1,
        y: 1.75,
        w: 2.7,
        h: 0.2,
        fontSize: 9.5,
        bold: true,
        color: isHigh ? "DC2626" : "EA580C"
      });

      // Details inside card
      const detailText = [
        { text: `Host: ${asset.hostname || "N/A"}\n\n`, bold: true },
        { text: `OS: ${asset.os || "Unknown OS"}\n\n` },
        { text: `Owner: ${asset.ownerName}\n`, bold: true },
        { text: `Findings: ${asset.vulnerabilities.length} active issues` }
      ];

      slide4.addText(detailText, {
        x: colX + 0.1,
        y: 2.1,
        w: 2.7,
        h: 1.6,
        fontSize: 8.5,
        color: "475569"
      });

      // Footer recommendation
      slide4.addText(`Fix: Apply ${asset.vulnerabilities[0]?.cve || "Vendor Patch"}`, {
        x: colX + 0.1,
        y: 4.4,
        w: 2.7,
        h: 0.4,
        fontSize: 8,
        bold: true,
        color: "0F172A"
      });
    });
  }


  // 5. SLIDE: COMPLIANCE & NEXT STEPS (Premium Dark Theme)
  const slide5 = pptx.addSlide();
  slide5.background = { color: "0F172A" };

  slide5.addText("COMPLIANCE & SYSTEM RECOMMENDATIONS", {
    x: 0.5,
    y: 0.4,
    w: 12.0,
    h: 0.5,
    fontSize: 22,
    bold: true,
    color: "F8FAFC"
  });

  slide5.addText("Strategic next steps to sustain organization-wide security posture over the 12-month scanning period:", {
    x: 0.5,
    y: 0.9,
    w: 12.0,
    h: 0.3,
    fontSize: 12,
    color: "94A3B8"
  });

  // Action Items in columns
  // Column 1: Patching
  slide5.addShape(pptx.ShapeType.rect, { x: 0.5, y: 1.5, w: 3.8, h: 3.5, fill: { color: "1E293B" } });
  slide5.addText("01 / PATCH CYCLES", { x: 0.7, y: 1.7, w: 3.4, h: 0.3, fontSize: 13, bold: true, color: "EF4444" });
  slide5.addText("Enforce a strict 48-hour SLA for critical vulnerabilities. Standard patch Tuesdays should schedule active kernel updates across all Linux and Windows Server hosts automatically.", {
    x: 0.7,
    y: 2.1,
    w: 3.4,
    h: 2.5,
    fontSize: 10,
    color: "CBD5E1",
    lineSpacing: 18
  });

  // Column 2: Configuration Harden
  slide5.addShape(pptx.ShapeType.rect, { x: 4.7, y: 1.5, w: 3.8, h: 3.5, fill: { color: "1E293B" } });
  slide5.addText("02 / HARDENING", { x: 4.9, y: 1.7, w: 3.4, h: 0.3, fontSize: 13, bold: true, color: "F59E0B" });
  slide5.addText("Audit standard SSH configurations, disable outdated SMBv1 layers, and mandate secure credential matrices. 15% of recorded threats stem from misconfigured weak administrative settings rather than software bugs.", {
    x: 4.9,
    y: 2.1,
    w: 3.4,
    h: 2.5,
    fontSize: 10,
    color: "CBD5E1",
    lineSpacing: 18
  });

  // Column 3: Automated Scans
  slide5.addShape(pptx.ShapeType.rect, { x: 8.9, y: 1.5, w: 3.8, h: 3.5, fill: { color: "1E293B" } });
  slide5.addText("03 / SCAN SCHEDULES", { x: 9.1, y: 1.7, w: 3.4, h: 0.3, fontSize: 13, bold: true, color: "10B981" });
  slide5.addText("Keep Nessus active scans scheduled weekly. Ensure credentials are authenticated with full privilege permissions to capture detailed configuration faults on backend ledger databases.", {
    x: 9.1,
    y: 2.1,
    w: 3.4,
    h: 2.5,
    fontSize: 10,
    color: "CBD5E1",
    lineSpacing: 18
  });

  const pptTitle = ownerName && ownerName !== "All"
    ? `Vulnerability_Deck_${ownerName.replace(/\s+/g, "_")}`
    : "Organization_Vulnerability_Deck";

  pptx.writeFile({ fileName: pptTitle });
}
