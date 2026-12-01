package com.fyp.androidguard.utils

import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.widget.Toast
import androidx.core.content.FileProvider
import com.fyp.androidguard.models.AnalysisReport
import com.fyp.androidguard.network.dynamic.DynamicAuditSessionSummary
import com.fyp.androidguard.network.dynamic.DynamicFlowSummary
import com.fyp.androidguard.network.dynamic.DynamicThreatClassification
import com.fyp.androidguard.services.DynamicAuditManager
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object ReportExporter {

    private fun formatBytes(bytes: Long): String {
        if (bytes < 1024L) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
        return String.format(Locale.US, "%.2f MB", kb / 1024.0)
    }

    private fun wrapText(text: String, maxChars: Int = 86): List<String> {
        val cleaned = text.trim().replace(Regex("\\s+"), " ")
        if (cleaned.isEmpty()) return emptyList()
        val words = cleaned.split(" ")
        val lines = mutableListOf<String>()
        var current = StringBuilder()
        for (w in words) {
            if (current.isEmpty()) {
                current.append(w.take(maxChars))
            } else if (current.length + 1 + w.length <= maxChars) {
                current.append(' ').append(w)
            } else {
                lines.add(current.toString())
                current = StringBuilder(w.take(maxChars))
            }
        }
        if (current.isNotEmpty()) lines.add(current.toString())
        return lines
    }

    private fun friendlyLevelTag(flow: DynamicFlowSummary): String {
        return when {
            flow.threatLevel == "CRITICAL" -> "CRITICAL ALERT"
            flow.isOwnerUnverified -> "External server (owner unverified)"
            flow.threatLevel == "HIGH" -> "HIGH RISK"
            flow.classification == DynamicThreatClassification.COMMERCIAL_TRACKER.name -> "AD / TRACKER"
            flow.threatLevel == "BENIGN" -> "SAFE / APP SERVER"
            flow.classification == DynamicThreatClassification.UNKNOWN_THIRD_PARTY.name -> {
                if (flow.category.contains("CDN", ignoreCase = true) || flow.category.contains("Content", ignoreCase = true)) {
                    "CONTENT / CDN"
                } else {
                    "External server (owner unverified)"
                }
            }
            else -> "External server (owner unverified)"
        }
    }

    private fun buildStaticCoverageSummary(staticReport: AnalysisReport): String {
        val tier = when {
            staticReport.engine.equals("Fallback", ignoreCase = true) -> "Tier-2 Fallback"
            staticReport.engine.equals("FlowDroid", ignoreCase = true) -> "Tier-1 FlowDroid"
            else -> staticReport.engine ?: "Static Engine"
        }
        val customReason = staticReport.static_coverage_reason
        if (!customReason.isNullOrBlank()) {
            return customReason
        }
        val outcome = staticReport.tier1_outcome ?: if (tier.contains("FlowDroid")) "success" else "unknown (pre-persistence)"
        val timeout = staticReport.configured_timeout_seconds?.let { "timeout=${it}s" } ?: "timeout=180s"
        val bsCount = staticReport.blind_spots.size
        val isLimited = staticReport.static_coverage == "limited" || bsCount >= 25
        return if (isLimited) {
            "$tier; $outcome ($timeout); limited (blind_spots=$bsCount)"
        } else {
            "$tier; $outcome ($timeout)"
        }
    }

    fun listCachedPdfs(context: Context): List<File> {
        val files = context.cacheDir.listFiles { _, name ->
            name.startsWith("AndroidGuard_") && name.endsWith("_Dossier.pdf")
        } ?: return emptyList()
        return files.sortedByDescending { it.lastModified() }
    }

    fun getCachedPdfCount(context: Context): Int = listCachedPdfs(context).size

    fun deleteCachedPdf(file: File): Boolean {
        return try {
            file.exists() && file.delete()
        } catch (_: Exception) {
            false
        }
    }

    fun clearCachedPdfs(context: Context): Int {
        var deleted = 0
        for (file in listCachedPdfs(context)) {
            if (file.delete()) deleted++
        }
        return deleted
    }

    private fun riskTagForFlow(flow: DynamicFlowSummary): String {
        return when {
            flow.classification == DynamicThreatClassification.PLAINTEXT_PII.name -> " [CONFIRMED LEAK]"
            flow.isOwnerUnverified -> ""
            flow.classification == DynamicThreatClassification.UNKNOWN_THIRD_PARTY.name -> ""
            flow.correlatedRisk -> " [CORRELATED RISK]"
            else -> ""
        }
    }

    private fun buildPlainVerdict(
        appName: String,
        endpointCount: Int,
        trackerCount: Int,
        criticalCount: Int,
        confirmedCount: Int,
        correlatedCount: Int,
        hasStaticCorrelation: Boolean,
        hasOnlyGenericStaticSources: Boolean = false
    ): String {
        val core = when {
            confirmedCount > 0 ->
                "Confirmed Privacy Leak: $appName transmitted sensitive personal/device data over unencrypted HTTP ($confirmedCount confirmed leak(s)), alongside $trackerCount ad/tracking network(s)."
            correlatedCount > 0 ->
                "Correlated Privacy Risk: $appName has static privacy-to-network code paths AND contacted $correlatedCount tracker or external server(s) at runtime (encrypted HTTPS payloads not decrypted)."
            criticalCount > 0 ->
                "Suspicious Network Activity: $appName contacted $criticalCount high-risk or unrecognized server(s) out of $endpointCount external endpoint(s), plus $trackerCount tracker(s)."
            trackerCount > 0 ->
                "Advertising & Analytics Detected: $appName connected to $trackerCount tracking/ad network(s) across $endpointCount total server(s). No confirmed cleartext PII leaks or correlated code risks were observed."
            else ->
                "Good Privacy Posture: $appName only communicated with $endpointCount normal app or content delivery server(s), with 0 tracking networks or high-risk connections observed."
        }
        val suffix = when {
            confirmedCount > 0 || correlatedCount > 0 -> ""
            hasStaticCorrelation && hasOnlyGenericStaticSources ->
                " Static code paths exist but sources are generic (no sensitive privacy data correlated with runtime traffic)."
            hasStaticCorrelation ->
                " Cross-checked against static code scan (no privacy-to-network paths correlated with runtime traffic)."
            else -> ""
        }
        return core + suffix
    }

    fun shareReportText(context: Context, appName: String, report: AnalysisReport) {
        val dateStr = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(Date())
        val engine = report.engine ?: "Static Analysis"

        val sb = StringBuilder()
        sb.appendLine("ANDROIDGUARD ANALYSIS REPORT")
        sb.appendLine("=========================================")
        sb.appendLine("Application: $appName")
        sb.appendLine("Analysis Date: $dateStr")
        sb.appendLine("Analysis Engine: $engine")
        sb.appendLine("Rules Version: ${report.rules_version ?: com.fyp.androidguard.BuildConfig.RULES_VERSION}")
        sb.appendLine("SHA-256 Fingerprint: ${report.sha256 ?: "N/A"}")
        sb.appendLine("Definitive Leaks Detected: ${report.definitive_leaks_count}")
        sb.appendLine()
        sb.appendLine("KEY STATIC LEAK FINDINGS (${report.findings.size} Total):")
        sb.appendLine("-----------------------------------------")

        report.findings.take(15).forEachIndexed { index, leak ->
            sb.appendLine("[#$index] Confidence: ${leak.confidence ?: "CONFIRMED"}")
            sb.appendLine("  SOURCE: ${leak.source?.target_signature ?: leak.source?.method ?: "N/A"}")
            sb.appendLine("  SINK:   ${leak.sink?.target_signature ?: leak.sink?.method ?: "N/A"}")
            val loc = leak.source?.className ?: leak.sink?.className ?: ""
            if (loc.isNotEmpty()) sb.appendLine("  Class:  $loc")
            sb.appendLine()
        }

        if (report.findings.size > 15) {
            sb.appendLine("... and ${report.findings.size - 15} more leak paths documented in full report.")
        }
        sb.appendLine("Generated by AndroidGuard Privacy & Vulnerability Scanner")

        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Security Audit: $appName")
            putExtra(Intent.EXTRA_TEXT, sb.toString())
        }
        context.startActivity(Intent.createChooser(intent, "Share Security Audit Report via"))
    }

    fun shareDynamicSessionText(context: Context, session: DynamicAuditSessionSummary) {
        val dateStr = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(Date(session.timestampMs))
        val uniqueCount = session.flows.size
        val trackerCount = session.flows.count { it.classification == DynamicThreatClassification.COMMERCIAL_TRACKER.name && !it.isOwnerUnverified }
        val ownerUnverifiedCount = session.flows.count { it.isOwnerUnverified }
        val criticalCount = session.flows.count { it.threatLevel == "CRITICAL" || it.threatLevel == "HIGH" }
        val confirmedCount = session.flows.count { it.classification == DynamicThreatClassification.PLAINTEXT_PII.name }
        val correlatedCount = session.flows.count {
            it.correlatedRisk &&
                !it.isOwnerUnverified &&
                it.classification != DynamicThreatClassification.PLAINTEXT_PII.name &&
                it.classification != DynamicThreatClassification.UNKNOWN_THIRD_PARTY.name
        }

        val sb = StringBuilder()
        sb.appendLine("ANDROIDGUARD PRIVACY AUDIT SUMMARY")
        sb.appendLine("=========================================")
        sb.appendLine("Application: ${session.appName} (${session.packageName})")
        sb.appendLine("Session Date: $dateStr")
        sb.appendLine("Rules Version: ${session.rulesVersion}")
        sb.appendLine("Summary: ${buildPlainVerdict(session.appName, uniqueCount, trackerCount, criticalCount, confirmedCount, correlatedCount, false, false)}")
        sb.appendLine("External Servers: $uniqueCount | Trackers: $trackerCount | Unclassified (owner unverified): $ownerUnverifiedCount | High-Risk: $criticalCount | Confirmed Leaks: $confirmedCount | Correlated Risks: $correlatedCount")
        sb.appendLine("Traffic Volume: Sent ${formatBytes(session.totalBytesSent)} / Received ${formatBytes(session.totalBytesReceived)}")
        sb.appendLine()
        sb.appendLine("EXTERNAL SERVERS CONTACTED ($uniqueCount Unique):")
        sb.appendLine("-----------------------------------------")

        session.flows.take(25).forEach { flow ->
            val riskTag = riskTagForFlow(flow)
            val otherUploads = session.flows.filter { it !== flow }.map { it.bytesSent }
            val highUploadNote = if (com.fyp.androidguard.network.dynamic.ThreatIntelligenceMatcher.isHighUploadUnclassified(flow.bytesSent, flow.isOwnerUnverified, otherUploads)) {
                "Unclassified, high upload volume: review manually"
            } else null
            sb.appendLine("[${friendlyLevelTag(flow)}]$riskTag ${flow.domain}")
            sb.appendLine("  Company/Type: ${flow.entity} (${flow.category}) | Sent ${formatBytes(flow.bytesSent)} / Recv ${formatBytes(flow.bytesReceived)}")
            if (flow.reason.isNotBlank()) {
                sb.appendLine("  What this means: ${flow.reason}")
            }
            if (highUploadNote != null) {
                sb.appendLine("  Note: $highUploadNote")
            }
            if (!flow.correlatedStaticSource.isNullOrBlank()) {
                sb.appendLine("  Privacy Data Accessed: ${flow.correlatedStaticSource}")
            }
            sb.appendLine()
        }

        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Privacy Audit: ${session.appName}")
            putExtra(Intent.EXTRA_TEXT, sb.toString())
        }
        context.startActivity(Intent.createChooser(intent, "Share Privacy Audit Report via"))
    }

    fun exportAndSharePdf(context: Context, appName: String, report: AnalysisReport) {
        val file = generateStaticPdfFile(context, appName, report) ?: return
        sharePdfFile(context, file)
    }

    /**
     * Generates a standalone Static Code Analysis PDF report.
     * Kept strictly separate from Unified Hybrid PDFs so static-only exports remain self-contained.
     */
    fun generateStaticPdfFile(context: Context, appName: String, report: AnalysisReport): File? {
        return generateUnifiedPdfFile(
            context = context,
            appName = appName,
            packageName = null,
            staticReport = report,
            dynamicSession = null
        )
    }

    fun exportDynamicSessionPdf(
        context: Context,
        session: DynamicAuditSessionSummary,
        linkedStaticReport: AnalysisReport? = null
    ) {
        val file = generateDynamicSessionPdfFile(context, session, linkedStaticReport) ?: return
        sharePdfFile(context, file)
    }

    fun generateDynamicSessionPdfFile(
        context: Context,
        session: DynamicAuditSessionSummary,
        linkedStaticReport: AnalysisReport? = null
    ): File? {
        val staticReport = linkedStaticReport ?: DynamicAuditManager.getStaticReportForPackage(session.packageName)
        return generateUnifiedPdfFile(
            context = context,
            appName = session.appName,
            packageName = session.packageName,
            staticReport = staticReport,
            dynamicSession = session
        )
    }

    fun exportUnifiedPdf(
        context: Context,
        appName: String,
        packageName: String?,
        staticReport: AnalysisReport?,
        dynamicSession: DynamicAuditSessionSummary?
    ) {
        val file = generateUnifiedPdfFile(context, appName, packageName, staticReport, dynamicSession) ?: return
        sharePdfFile(context, file)
    }

    fun sharePdfFile(context: Context, pdfFile: File) {
        try {
            val uri = FileProvider.getUriForFile(
                context,
                "${context.packageName}.fileprovider",
                pdfFile
            )
            val shareIntent = Intent(Intent.ACTION_SEND).apply {
                type = "application/pdf"
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            context.startActivity(Intent.createChooser(shareIntent, "Save or Share Audit PDF via"))
        } catch (e: Exception) {
            Toast.makeText(context, "Failed to share PDF: ${e.message}", Toast.LENGTH_SHORT).show()
        }
    }

    fun openPdfExternally(context: Context, pdfFile: File) {
        try {
            val uri = FileProvider.getUriForFile(
                context,
                "${context.packageName}.fileprovider",
                pdfFile
            )
            val viewIntent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/pdf")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(Intent.createChooser(viewIntent, "Open PDF with"))
        } catch (e: Exception) {
            Toast.makeText(context, "No external PDF viewer found; sharing instead.", Toast.LENGTH_SHORT).show()
            sharePdfFile(context, pdfFile)
        }
    }

    fun generateUnifiedPdfFile(
        context: Context,
        appName: String,
        packageName: String?,
        staticReport: AnalysisReport?,
        dynamicSession: DynamicAuditSessionSummary?
    ): File? {
        val pdfDocument = PdfDocument()

        val titlePaint = Paint().apply {
            color = Color.rgb(13, 27, 42)
            textSize = 18f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            isAntiAlias = true
        }
        val subtitlePaint = Paint().apply {
            color = Color.rgb(65, 90, 119)
            textSize = 10f
            typeface = Typeface.DEFAULT
            isAntiAlias = true
        }
        val headerPaint = Paint().apply {
            color = Color.rgb(27, 38, 59)
            textSize = 12f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            isAntiAlias = true
        }
        val textPaint = Paint().apply {
            color = Color.rgb(33, 33, 33)
            textSize = 9.5f
            typeface = Typeface.DEFAULT
            isAntiAlias = true
        }
        val boldPaint = Paint().apply {
            color = Color.rgb(33, 33, 33)
            textSize = 9.5f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            isAntiAlias = true
        }
        val linePaint = Paint().apply {
            color = Color.rgb(215, 220, 228)
            strokeWidth = 1.2f
        }

        var pageNumber = 1
        var page = pdfDocument.startPage(PdfDocument.PageInfo.Builder(595, 842, pageNumber).create())
        var canvas = page.canvas
        var y = 42f

        fun ensureSpace(neededHeight: Float) {
            if (y + neededHeight > 785f) {
                canvas.drawLine(36f, 795f, 559f, 795f, linePaint)
                canvas.drawText("AndroidGuard Privacy Auditing Ecosystem — Page $pageNumber", 36f, 812f, subtitlePaint)
                pdfDocument.finishPage(page)
                pageNumber++
                page = pdfDocument.startPage(PdfDocument.PageInfo.Builder(595, 842, pageNumber).create())
                canvas = page.canvas
                y = 42f
            }
        }

        val dateStr = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(Date())
        val auditScope = when {
            staticReport != null && dynamicSession != null -> "Unified Privacy Audit (Confirmed & Correlated Findings)"
            dynamicSession != null -> "On-Device Live Network Privacy Audit"
            else -> "Static Code Taint Analysis Report"
        }

        // Document Header
        canvas.drawText("ANDROIDGUARD PRIVACY AUDIT DOSSIER", 36f, y, titlePaint)
        y += 16f
        canvas.drawText("$auditScope | Generated: $dateStr", 36f, y, subtitlePaint)
        y += 13f
        val dossierRulesVersion = staticReport?.rules_version ?: dynamicSession?.rulesVersion ?: com.fyp.androidguard.BuildConfig.RULES_VERSION
        canvas.drawText("Rules Version: $dossierRulesVersion", 36f, y, subtitlePaint)
        y += 14f
        canvas.drawLine(36f, y, 559f, y, linePaint)
        y += 18f

        // Target Box
        val targetBoxPaint = Paint().apply {
            color = Color.rgb(240, 245, 250)
            style = Paint.Style.FILL
        }
        val staticCoverageText = staticReport?.let { buildStaticCoverageSummary(it) }
        val coverageLines = mutableListOf<String>()
        if (staticCoverageText != null) {
            coverageLines.addAll(wrapText("Static coverage: $staticCoverageText", 82))
        }
        staticReport?.let { rep ->
            if (rep.static_sources_by_category != null || rep.findings.isNotEmpty()) {
                val (identified, netTotal, unknown) = DynamicAuditManager.summarizeNetworkSources(rep)
                coverageLines.addAll(
                    wrapText(
                        "Static sources: $identified of $netTotal network-sink paths have an identified sensitive source (UNKNOWN=$unknown)",
                        82
                    )
                )
            }
        }
        val targetBoxHeight = 54f + (coverageLines.size * 12f)
        canvas.drawRoundRect(36f, y, 559f, y + targetBoxHeight, 6f, 6f, targetBoxPaint)
        canvas.drawText("TARGET APPLICATION: $appName", 48f, y + 20f, headerPaint)
        val pkgLine = "Package: ${packageName ?: "Installed App"} | Scan ID: ${staticReport?.sha256?.take(24) ?: "On-Device Session"}"
        canvas.drawText(pkgLine.take(86), 48f, y + 38f, textPaint)
        var targetY = y + 52f
        for (cLine in coverageLines) {
            canvas.drawText(cLine, 48f, targetY, subtitlePaint)
            targetY += 12f
        }
        y += targetBoxHeight + 16f

        // Section 1: Unified / Live Dynamic Network Summary (when dynamicSession is present)
        if (dynamicSession != null) {
            val flows = dynamicSession.flows
            val uniqueEndpointsCount = flows.size
            val trackerCount = flows.count { it.classification == DynamicThreatClassification.COMMERCIAL_TRACKER.name && !it.isOwnerUnverified }
            val ownerUnverifiedCount = flows.count { it.isOwnerUnverified }
            val criticalCount = flows.count { it.threatLevel == "CRITICAL" || it.threatLevel == "HIGH" }
            val confirmedCount = flows.count { it.classification == DynamicThreatClassification.PLAINTEXT_PII.name }
            val correlatedCount = flows.count {
                it.correlatedRisk &&
                    !it.isOwnerUnverified &&
                    it.classification != DynamicThreatClassification.PLAINTEXT_PII.name &&
                    it.classification != DynamicThreatClassification.UNKNOWN_THIRD_PARTY.name
            }

            val verdictText = buildPlainVerdict(
                appName = appName,
                endpointCount = uniqueEndpointsCount,
                trackerCount = trackerCount,
                criticalCount = criticalCount,
                confirmedCount = confirmedCount,
                correlatedCount = correlatedCount,
                hasStaticCorrelation = (staticReport != null),
                hasOnlyGenericStaticSources = DynamicAuditManager.hasOnlyGenericStaticSources(staticReport)
            )
            val verdictLines = wrapText(verdictText, 84)

            val summaryHeight = 82f + (verdictLines.size * 13f)
            ensureSpace(summaryHeight + 16f)

            val dynBoxColor = when {
                confirmedCount > 0 || correlatedCount > 0 || criticalCount > 0 -> Color.rgb(255, 235, 238)
                trackerCount > 0 || ownerUnverifiedCount > 0 -> Color.rgb(255, 243, 224)
                else -> Color.rgb(232, 245, 233)
            }
            val dynBoxPaint = Paint().apply {
                color = dynBoxColor
                style = Paint.Style.FILL
            }
            canvas.drawRoundRect(36f, y, 559f, y + summaryHeight, 6f, 6f, dynBoxPaint)

            var boxY = y + 20f
            canvas.drawText("EXECUTIVE PRIVACY SUMMARY (IN PLAIN ENGLISH)", 48f, boxY, headerPaint)
            boxY += 16f
            for (vLine in verdictLines) {
                canvas.drawText(vLine, 48f, boxY, textPaint)
                boxY += 13f
            }
            boxY += 4f
            canvas.drawText(
                "External Servers: $uniqueEndpointsCount | Trackers: $trackerCount | Unclassified (owner unverified): $ownerUnverifiedCount | Data: Sent ${formatBytes(dynamicSession.totalBytesSent)} / Recv ${formatBytes(dynamicSession.totalBytesReceived)}",
                48f, boxY, boldPaint
            )
            boxY += 16f
            val statusPaint = Paint().apply {
                color = when {
                    confirmedCount > 0 || correlatedCount > 0 || criticalCount > 0 -> Color.rgb(198, 40, 40)
                    trackerCount > 0 -> Color.rgb(230, 81, 0)
                    else -> Color.rgb(46, 125, 50)
                }
                textSize = 10.5f
                typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            }
            canvas.drawText(
                "Confirmed Cleartext Leaks: $confirmedCount   |   Correlated Risks: $correlatedCount   |   High-Risk Alerts: $criticalCount",
                48f, boxY, statusPaint
            )
            y += summaryHeight + 16f

            // Dynamic Flows List (confirmed cleartext leaks, correlated risks, or observed endpoints)
            ensureSpace(36f)
            canvas.drawText("EXTERNAL SERVERS & FINDINGS ($uniqueEndpointsCount UNIQUE):", 36f, y, headerPaint)
            y += 18f

            flows.take(35).forEach { flow ->
                val reasonLines = wrapText(flow.reason, 82)
                val otherUploads = flows.filter { it !== flow }.map { it.bytesSent }
                val highUploadNote = if (com.fyp.androidguard.network.dynamic.ThreatIntelligenceMatcher.isHighUploadUnclassified(flow.bytesSent, flow.isOwnerUnverified, otherUploads)) {
                    "Unclassified, high upload volume: review manually"
                } else null
                val noteLines = if (highUploadNote != null) wrapText(highUploadNote, 82) else emptyList()
                val taintLines = if (!flow.correlatedStaticSource.isNullOrBlank()) {
                    wrapText("Linked App Data Access: ${flow.correlatedStaticSource}", 82)
                } else emptyList()

                val needed = 34f + ((reasonLines.size + noteLines.size + taintLines.size) * 12f)
                ensureSpace(needed)

                val badgeColor = when (flow.threatLevel) {
                    "CRITICAL" -> Color.rgb(198, 40, 40)
                    "HIGH" -> Color.rgb(230, 81, 0)
                    "MEDIUM" -> Color.rgb(245, 124, 0)
                    "BENIGN" -> Color.rgb(46, 125, 50)
                    else -> Color.rgb(84, 110, 122)
                }
                val levelPaint = Paint(boldPaint).apply { color = badgeColor }
                val riskText = riskTagForFlow(flow)
                canvas.drawText(
                    "[${friendlyLevelTag(flow)}]$riskText  ${flow.domain}",
                    40f, y, levelPaint
                )
                y += 13f
                canvas.drawText(
                    "Company / Purpose: ${flow.entity} (${flow.category})  |  Sent ${formatBytes(flow.bytesSent)} / Recv ${formatBytes(flow.bytesReceived)}",
                    50f, y, textPaint
                )
                y += 12f
                for (rLine in reasonLines) {
                    canvas.drawText(rLine, 50f, y, subtitlePaint)
                    y += 12f
                }
                if (noteLines.isNotEmpty()) {
                    val notePaint = Paint(boldPaint).apply { color = Color.rgb(230, 81, 0) }
                    for (nLine in noteLines) {
                        canvas.drawText(nLine, 50f, y, notePaint)
                        y += 12f
                    }
                }
                if (taintLines.isNotEmpty()) {
                    val taintPaint = Paint(textPaint).apply { color = Color.rgb(183, 28, 28) }
                    for (tLine in taintLines) {
                        canvas.drawText(tLine, 50f, y, taintPaint)
                        y += 12f
                    }
                }
                y += 6f
            }
            y += 6f
        } else if (staticReport != null) {
            // Section 2: Standalone Static Code Analysis Report ONLY (never dumped inside Unified PDF)
            ensureSpace(105f)
            val statBoxPaint = Paint().apply {
                color = if (staticReport.definitive_leaks_count > 0) Color.rgb(255, 243, 224) else Color.rgb(232, 245, 233)
                style = Paint.Style.FILL
            }
            canvas.drawRoundRect(36f, y, 559f, y + 74f, 6f, 6f, statBoxPaint)
            canvas.drawText("STANDALONE STATIC CODE ANALYSIS SUMMARY", 48f, y + 20f, headerPaint)
            canvas.drawText("Analysis Engine: ${staticReport.engine ?: "FlowDroid / Smali AST"}", 48f, y + 36f, textPaint)
            val leakPaint = Paint(boldPaint).apply {
                color = if (staticReport.definitive_leaks_count > 0) Color.rgb(211, 47, 47) else Color.rgb(46, 125, 50)
                textSize = 11f
            }
            canvas.drawText(
                if (staticReport.definitive_leaks_count > 0)
                    "Potential Data Flow Paths Found in Code: ${staticReport.definitive_leaks_count}"
                else
                    "Clean - 0 Sensitive Data Flow Paths Detected in Code",
                48f, y + 54f, leakPaint
            )
            y += 90f

            if (staticReport.findings.isNotEmpty()) {
                val sortedFindings = staticReport.findings.sortedBy { leak ->
                    val src = (leak.source?.target_signature ?: leak.source?.method ?: "").lowercase()
                    val snk = (leak.sink?.target_signature ?: leak.sink?.method ?: "").lowercase()
                    val isNetwork = listOf("http", "okhttp", "retrofit", "socket", "webview", "openconnection").any { snk.contains(it) }
                    val isNoisy = snk.contains("string;->replace") || snk.contains("util/log;") ||
                        snk.contains("printstream") || snk.contains("printstacktrace") || src == snk
                    when {
                        isNetwork -> 0
                        !isNoisy -> 1
                        else -> 2
                    }
                }
                ensureSpace(32f)
                canvas.drawText("PRIORITIZED STATIC SOURCE-TO-SINK PATHS:", 36f, y, headerPaint)
                y += 16f

                sortedFindings.take(15).forEachIndexed { index, leak ->
                    ensureSpace(44f)
                    canvas.drawText("#${index + 1} [${leak.confidence ?: "DETECTED"}] Code Path", 40f, y, boldPaint)
                    y += 13f
                    val srcText = "DATA SOURCE: " + (leak.source?.target_signature ?: leak.source?.method ?: "N/A").take(80)
                    canvas.drawText(srcText, 50f, y, textPaint)
                    y += 12f
                    val snkText = "DESTINATION: " + (leak.sink?.target_signature ?: leak.sink?.method ?: "N/A").take(80)
                    canvas.drawText(snkText, 50f, y, textPaint)
                    y += 16f
                }
            }
        }

        // Final Page Footer
        canvas.drawLine(36f, 795f, 559f, 795f, linePaint)
        canvas.drawText("AndroidGuard Privacy Auditing Ecosystem — Page $pageNumber", 36f, 812f, subtitlePaint)
        pdfDocument.finishPage(page)

        val safeName = appName.replace("[^a-zA-Z0-9._-]".toRegex(), "_")
        val pdfFile = File(context.cacheDir, "AndroidGuard_${safeName}_Dossier.pdf")

        return try {
            FileOutputStream(pdfFile).use { out ->
                pdfDocument.writeTo(out)
            }
            pdfDocument.close()
            pdfFile
        } catch (e: Exception) {
            pdfDocument.close()
            Toast.makeText(context, "Failed to generate PDF: ${e.message}", Toast.LENGTH_SHORT).show()
            null
        }
    }
}
