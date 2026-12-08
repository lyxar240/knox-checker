package com.getswift.knoxchecker

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.getswift.knoxchecker.databinding.ActivityMainBinding
import com.getswift.knoxchecker.databinding.ItemDetailRowBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private var latestReport: ScanReport? = null
    private var currentFilter: LogFilter = LogFilter.ALL
    private var isScanning = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.btnStartScan.setOnClickListener {
            if (!isScanning) {
                startScan()
            }
        }

        binding.btnExportLog.setOnClickListener {
            exportReportToClipboard()
        }

        binding.btnShareLog.setOnClickListener {
            shareReport()
        }

        setupLogFilterButtons()
    }

    private fun setupLogFilterButtons() {
        val filterMap = mapOf(
            binding.btnFilterAll to LogFilter.ALL,
            binding.btnFilterKnox to LogFilter.KNOX,
            binding.btnFilterSelinux to LogFilter.SELINUX,
            binding.btnFilterBoot to LogFilter.BOOT,
            binding.btnFilterErrors to LogFilter.ERRORS
        )
        filterMap.forEach { (button, filter) ->
            button.setOnClickListener {
                currentFilter = filter
                updateFilterButtonStyles(filterMap)
                latestReport?.let { report ->
                    binding.tvTerminalLogs.text = report.filterLogs(currentFilter)
                }
            }
        }
        updateFilterButtonStyles(filterMap)
    }

    private fun updateFilterButtonStyles(filterMap: Map<Button, LogFilter>) {
        val strokePx = (1 * resources.displayMetrics.density).toInt().coerceAtLeast(1)
        filterMap.forEach { (button, filter) ->
            val selected = filter == currentFilter
            val bgColor = ContextCompat.getColor(
                this,
                if (selected) R.color.bg_button_pressed else R.color.bg_surface
            )
            val borderColor = ContextCompat.getColor(
                this,
                if (selected) R.color.status_intact_text else R.color.border_default
            )
            val textColor = ContextCompat.getColor(
                this,
                if (selected) R.color.text_primary else R.color.text_secondary
            )
            button.background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = 0f
                setColor(bgColor)
                setStroke(strokePx, borderColor)
            }
            button.setTextColor(textColor)
        }
    }

    private fun startScan() {
        isScanning = true
        binding.btnStartScan.isEnabled = false
        binding.progressBar.visibility = View.VISIBLE
        binding.progressBar.progress = 0
        binding.resultsScrollView.visibility = View.GONE

        val scanner = KnoxScanner(applicationContext)

        lifecycleScope.launch {
            try {
                val report = scanner.runScan(object : KnoxScanner.ProgressListener {
                    override suspend fun onProgress(percent: Int, statusText: String) {
                        withContext(Dispatchers.Main) {
                            binding.progressBar.progress = percent
                            binding.tvScanStatus.text = statusText
                        }
                    }
                })
                latestReport = report
                renderReport(report)
            } catch (t: Throwable) {
                binding.tvScanStatus.text = "Scan error: ${t.message ?: t.javaClass.simpleName}"
            } finally {
                isScanning = false
                binding.btnStartScan.isEnabled = true
                binding.btnStartScan.text = getString(R.string.btn_rescan)
            }
        }
    }

    private fun renderReport(report: ScanReport) {
        val (bgColorRes, borderColorRes, titleColorRes) = when (report.status) {
            KnoxOverallStatus.INTACT -> Triple(
                R.color.status_intact_bg,
                R.color.status_intact_border,
                R.color.status_intact_text
            )
            KnoxOverallStatus.TRIPPED -> Triple(
                R.color.status_tripped_bg,
                R.color.status_tripped_border,
                R.color.status_tripped_text
            )
            KnoxOverallStatus.UNKNOWN -> Triple(
                R.color.status_unknown_bg,
                R.color.status_unknown_border,
                R.color.status_unknown_text
            )
        }

        val bannerDrawable = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = 0f
            setColor(ContextCompat.getColor(this@MainActivity, bgColorRes))
            val strokePx = (1 * resources.displayMetrics.density).toInt().coerceAtLeast(1)
            setStroke(strokePx, ContextCompat.getColor(this@MainActivity, borderColorRes))
        }
        binding.statusBanner.background = bannerDrawable
        binding.tvBannerTitle.text = report.statusTitle
        binding.tvBannerTitle.setTextColor(ContextCompat.getColor(this, titleColorRes))
        binding.tvBannerSubtitle.text = report.statusSubtitle

        populateTable(binding.knoxDetailsContainer, report.knoxDetails)
        populateTable(binding.integrityDetailsContainer, report.integrityDetails)
        populateTable(binding.hardwareSecurityContainer, report.hardwareSecurityDetails)
        populateTable(binding.deviceDetailsContainer, report.deviceDetails)

        binding.tvTerminalLogs.text = report.filterLogs(currentFilter)

        binding.resultsScrollView.visibility = View.VISIBLE
        binding.resultsScrollView.scrollTo(0, 0)
    }

    private fun populateTable(container: LinearLayout, rows: List<DetailRow>) {
        container.removeAllViews()
        val inflater = LayoutInflater.from(this)

        rows.forEachIndexed { index, row ->
            val rowBinding = ItemDetailRowBinding.inflate(inflater, container, false)
            rowBinding.rowKey.text = row.key
            rowBinding.rowValue.text = row.value

            val valueColorRes = when (row.severity) {
                ValueSeverity.OK -> R.color.status_intact_text
                ValueSeverity.WARN -> R.color.status_unknown_text
                ValueSeverity.ERROR -> R.color.status_tripped_text
                ValueSeverity.NORMAL -> R.color.text_primary
            }
            rowBinding.rowValue.setTextColor(ContextCompat.getColor(this, valueColorRes))

            if (index == rows.lastIndex) {
                rowBinding.rowDivider.visibility = View.GONE
            }
            container.addView(rowBinding.root)
        }
    }

    private fun exportReportToClipboard() {
        val report = latestReport
        if (report == null) {
            Toast.makeText(this, R.string.toast_no_report, Toast.LENGTH_SHORT).show()
            return
        }
        val formatted = KnoxScanner.formatReportForClipboard(report)
        val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("Knox Checker Report", formatted))
        Toast.makeText(this, R.string.toast_copied, Toast.LENGTH_SHORT).show()
    }

    private fun shareReport() {
        val report = latestReport
        if (report == null) {
            Toast.makeText(this, R.string.toast_no_report, Toast.LENGTH_SHORT).show()
            return
        }
        val formatted = KnoxScanner.formatReportForClipboard(report)
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Knox Checker Report (${report.timestamp})")
            putExtra(Intent.EXTRA_TEXT, formatted)
        }
        startActivity(Intent.createChooser(intent, getString(R.string.share_chooser_title)))
    }
}
