package com.genz.reese

import android.app.Activity
import android.os.Bundle
import android.content.Intent
import android.graphics.Typeface
import android.net.Uri
import android.view.Gravity
import android.view.View
import android.widget.*
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import kotlin.math.ln

class MainActivity : Activity() {
    private lateinit var status: TextView
    private lateinit var report: TextView
    private lateinit var password: EditText
    private var selectedName: String = "No file selected"
    private var latestReport: String = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = android.graphics.Color.rgb(20, 33, 61)
        window.navigationBarColor = android.graphics.Color.rgb(20, 33, 61)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(24))
            setBackgroundColor(0xFFF4F6FA.toInt())
        }
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        scroll.addView(content)

        content.addView(text("GENZ REESE DECRYPTOR", 23f, true, 0xFF14213D.toInt()))
        content.addView(text("Reese Tunnel .RT file inspector", 14f, false, 0xFF596579.toInt()))
        content.addView(space(18))
        content.addView(text("Choose an exported .RT file to inspect its structure, integrity and readable metadata.", 15f, false, 0xFF263247.toInt()))
        content.addView(space(14))

        val choose = button("SELECT .RT FILE") { openFile() }
        content.addView(choose)
        status = text(selectedName, 14f, true, 0xFF315CBA.toInt())
        content.addView(status)
        content.addView(space(16))

        content.addView(text("File password (not saved)", 14f, true, 0xFF263247.toInt()))
        password = EditText(this).apply {
            hint = "Enter the file password"
            inputType = 0x00000081
            setSingleLine(true)
            setPadding(dp(12), dp(8), dp(12), dp(8))
            setBackgroundColor(0xFFFFFFFF.toInt())
        }
        content.addView(password, LinearLayout.LayoutParams(-1, dp(52)))
        content.addView(space(8))
        content.addView(text("Password entry is included for the planned compatible decryptor. This build does not yet decrypt RSE5 data.", 12f, false, 0xFF7A4B00.toInt()))
        content.addView(space(16))
        content.addView(button("INSPECT FILE") { inspectSelected() })
        content.addView(space(8))
        content.addView(button("SAVE DIAGNOSTIC REPORT") { saveReport() })
        content.addView(space(18))
        content.addView(text("DIAGNOSTIC RESULTS", 16f, true, 0xFF14213D.toInt()))
        report = text("No file inspected yet.", 13f, false, 0xFF263247.toInt()).apply {
            setPadding(dp(14), dp(14), dp(14), dp(14))
            setBackgroundColor(0xFFFFFFFF.toInt())
        }
        content.addView(report)
        content.addView(space(18))
        content.addView(text("Privacy: inspection runs on this device. The app does not upload your file or password.", 12f, false, 0xFF596579.toInt()))

        root.addView(scroll, LinearLayout.LayoutParams(-1, -1))
        setContentView(root)
    }

    private var fileUri: Uri? = null
    private fun openFile() {
        val i = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("application/octet-stream", "application/zip", "text/plain"))
        }
        startActivityForResult(i, 100)
    }

    @Deprecated("Deprecated in Android API; retained for broad compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 100 && resultCode == RESULT_OK) {
            fileUri = data?.data
            val uri = fileUri ?: return
            selectedName = queryName(uri) ?: (uri.lastPathSegment ?: "Selected file")
            status.text = "Selected: $selectedName"
            latestReport = "File selected: $selectedName\nTap INSPECT FILE to analyze it."
            report.text = latestReport
        } else if (requestCode == 101 && resultCode == RESULT_OK) {
            val uri = data?.data ?: return
            try {
                contentResolver.openOutputStream(uri)?.use { it.write(latestReport.toByteArray(Charsets.UTF_8)) }
                Toast.makeText(this, "Report saved", Toast.LENGTH_SHORT).show()
            } catch (e: Exception) {
                Toast.makeText(this, "Could not save report: ${e.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun inspectSelected() {
        val uri = fileUri
        if (uri == null) {
            Toast.makeText(this, "Select an .RT file first", Toast.LENGTH_SHORT).show(); return
        }
        try {
            val bytes = contentResolver.openInputStream(uri)?.use { input ->
                val out = ByteArrayOutputStream(); val buf = ByteArray(8192)
                while (true) { val n = input.read(buf); if (n < 0) break; out.write(buf, 0, n) }
                out.toByteArray()
            } ?: error("Unable to read selected file")
            latestReport = buildReport(selectedName, bytes)
            report.text = latestReport
        } catch (e: Exception) {
            latestReport = "INSPECTION FAILED\n${e.javaClass.simpleName}: ${e.message ?: "Unknown error"}\n\nCheck that the file is accessible and try again."
            report.text = latestReport
        }
    }

    private fun buildReport(name: String, b: ByteArray): String {
        if (b.isEmpty()) return "FILE CHECK\nName: $name\nSize: 0 bytes\n\nError: file is empty."
        val sha = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }
        val head = b.take(24).joinToString(" ") { "%02X".format(it) }
        val entropy = entropy(b)
        val printable = Regex("[\\x20-\\x7E]{5,}").findAll(String(b, Charsets.ISO_8859_1))
            .map { it.value }.distinct().take(60).toList()
        val likelyZip = b.size >= 4 && b[0] == 0x50.toByte() && b[1] == 0x4B.toByte()
        val likelyGzip = b.size >= 2 && b[0] == 0x1F.toByte() && b[1] == 0x8B.toByte()
        val likelyJson = b.toString(Charsets.UTF_8).trimStart().let { it.startsWith("{") || it.startsWith("[") }
        val sb = StringBuilder()
        sb.append("FILE DIAGNOSTIC\n")
        sb.append("Name: $name\nSize: ${b.size} bytes\nSHA-256: $sha\n")
        sb.append("First bytes: $head\nEntropy: ${"%.4f".format(entropy)} bits/byte\n")
        sb.append("\nFORMAT HINTS\n")
        sb.append("ZIP signature: ${if (likelyZip) "yes" else "no"}\n")
        sb.append("GZIP signature: ${if (likelyGzip) "yes" else "no"}\n")
        sb.append("Looks like JSON/text: ${if (likelyJson) "possibly" else "no"}\n")
        sb.append("\nREADABLE STRINGS (if any)\n")
        if (printable.isEmpty()) sb.append("No long printable strings found.\n") else printable.forEach { sb.append("• $it\n") }
        sb.append("\nASSESSMENT\n")
        if (entropy > 7.5) sb.append("Very high entropy: data may be encrypted or compressed. Entropy alone cannot prove encryption.\n")
        else sb.append("Entropy is not extremely high; file may contain structured or mixed data.\n")
        sb.append("\nDECRYPTION STATUS\n")
        sb.append("Not decrypted. This diagnostic build does not implement Reese Tunnel's proprietary RSE5 algorithm. A password field does not mean decryption has occurred.\n")
        sb.append("\nNEXT STEP\n")
        sb.append("Use a file exported for sharing and the correct password. For actual RSE5 decryption, use Reese Tunnel's documented export/decryption interface or an authorized SDK/specification.\n")
        return sb.toString()
    }

    private fun entropy(b: ByteArray): Double {
        val counts = IntArray(256)
        b.forEach { counts[it.toInt() and 0xff]++ }
        var h = 0.0
        for (n in counts) if (n > 0) { val p = n.toDouble() / b.size; h -= p * (ln(p) / ln(2.0)) }
        return h
    }

    private fun queryName(uri: Uri): String? = try {
        contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
            if (it.moveToFirst()) it.getString(0) else null
        }
    } catch (_: Exception) { null }

    private fun saveReport() {
        if (latestReport.isBlank()) { Toast.makeText(this, "Inspect a file first", Toast.LENGTH_SHORT).show(); return }
        val i = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE); type = "text/plain"; putExtra(Intent.EXTRA_TITLE, "Genz_Reese_Diagnostic.txt")
        }
        startActivityForResult(i, 101)
    }

    private fun text(s: String, size: Float, bold: Boolean, color: Int) = TextView(this).apply {
        text = s; textSize = size; setTextColor(color); if (bold) setTypeface(null, Typeface.BOLD)
    }
    private fun button(label: String, action: () -> Unit) = Button(this).apply {
        text = label; isAllCaps = false; setOnClickListener { action() }
    }
    private fun space(h: Int) = View(this).apply { layoutParams = LinearLayout.LayoutParams(1, dp(h)) }
    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()
}
