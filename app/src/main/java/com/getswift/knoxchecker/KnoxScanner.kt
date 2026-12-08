package com.getswift.knoxchecker

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class KnoxOverallStatus {
    INTACT,
    TRIPPED,
    UNKNOWN
}

enum class ValueSeverity {
    NORMAL,
    OK,
    WARN,
    ERROR
}

enum class LogFilter {
    ALL,
    KNOX,
    SELINUX,
    BOOT,
    ERRORS
}

data class DetailRow(
    val key: String,
    val value: String,
    val severity: ValueSeverity = ValueSeverity.NORMAL
)

data class ScanReport(
    val status: KnoxOverallStatus,
    val statusTitle: String,
    val statusSubtitle: String,
    val knoxDetails: List<DetailRow>,
    val integrityDetails: List<DetailRow>,
    val hardwareSecurityDetails: List<DetailRow>,
    val deviceDetails: List<DetailRow>,
    val propLogLines: List<String>,
    val logcatLines: List<String>,
    val timestamp: String
) {
    fun filterLogs(filter: LogFilter): String {
        val keywords = when (filter) {
            LogFilter.ALL -> null
            LogFilter.KNOX -> listOf("knox", "warranty", "tima", "vaultkeeper", "sem", "knoxmatrix")
            LogFilter.SELINUX -> listOf("selinux", "avc", "enforcing", "permissive")
            LogFilter.BOOT -> listOf("boot", "vbmeta", "verifiedboot", "flash.locked", "avb")
            LogFilter.ERRORS -> listOf("fail", "error", "denied", "fatal", "exception", "avc")
        }

        val sb = StringBuilder()
        val filteredProps = if (keywords == null) {
            propLogLines
        } else {
            propLogLines.filter { line ->
                val lower = line.lowercase(Locale.US)
                keywords.any { lower.contains(it) }
            }
        }
        sb.append("=== [GETPROP SECURITY FLAGS (${filteredProps.size})] ===\n")
        if (filteredProps.isNotEmpty()) {
            filteredProps.forEach { sb.append(it).append('\n') }
        } else {
            sb.append("(No matching properties for filter ${filter.name})\n")
        }

        val filteredLogs = if (keywords == null) {
            logcatLines
        } else {
            logcatLines.filter { line ->
                val lower = line.lowercase(Locale.US)
                keywords.any { lower.contains(it) }
            }
        }
        if (filteredLogs.isNotEmpty()) {
            sb.append("\n=== [LOGCAT (${filteredLogs.size})] ===\n")
            filteredLogs.forEach { sb.append(it).append('\n') }
        }

        return sb.toString().trimEnd()
    }
}

class KnoxScanner(private val context: Context) {

    interface ProgressListener {
        suspend fun onProgress(percent: Int, statusText: String)
    }

    suspend fun runScan(listener: ProgressListener): ScanReport = withContext(Dispatchers.IO) {
        val timestamp = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())

        listener.onProgress(15, "Reading build & hardware properties...")
        val isSamsung = isSamsungDevice()
        val deviceDetails = collectDeviceDetails()
        delay(360)

        listener.onProgress(40, "Checking Warranty Bit & Knox...")
        val knoxBase = collectKnoxAndBootloader(isSamsung)
        val securityExtras = collectSecurityExtras(isSamsung)
        delay(380)

        listener.onProgress(68, "Checking root traces, TEE & StrongBox...")
        val integrityDetails = collectIntegrityChecks()
        val hardwareSecurityDetails = collectHardwareSecurityDetails()
        delay(380)

        listener.onProgress(90, "Analyzing bootloader & security flags...")
        val logResult = collectSystemAndErrorLogs()
        delay(320)

        listener.onProgress(100, "Scan complete.")

        val (status, title, subtitle) = evaluateOverallStatus(
            isSamsung = isSamsung,
            warrantyBit = knoxBase.warrantyBitRaw,
            verifiedBootState = knoxBase.verifiedBootStateRaw
        )

        ScanReport(
            status = status,
            statusTitle = title,
            statusSubtitle = subtitle,
            knoxDetails = knoxBase.rows + securityExtras,
            integrityDetails = integrityDetails,
            hardwareSecurityDetails = hardwareSecurityDetails,
            deviceDetails = deviceDetails,
            propLogLines = logResult.propLines,
            logcatLines = logResult.logcatLines,
            timestamp = timestamp
        )
    }

    private fun isSamsungDevice(): Boolean {
        val manufacturer = Build.MANUFACTURER.orEmpty()
        val brand = Build.BRAND.orEmpty()
        val knoxProp = SystemPropertiesReader.getOrNull("ro.config.knox")
        val semProp = SystemPropertiesReader.getOrNull("ro.build.version.sem")
        return manufacturer.equals("samsung", ignoreCase = true) ||
            brand.equals("samsung", ignoreCase = true) ||
            knoxProp != null ||
            semProp != null
    }

    private data class KnoxBaseResult(
        val warrantyBitRaw: String?,
        val verifiedBootStateRaw: String?,
        val rows: List<DetailRow>
    )

    private fun collectKnoxAndBootloader(isSamsung: Boolean): KnoxBaseResult {
        val bootWarranty = SystemPropertiesReader.getOrNull("ro.boot.warranty_bit")
        val roWarranty = SystemPropertiesReader.getOrNull("ro.warranty_bit")
        val warrantyRaw = bootWarranty ?: roWarranty

        val warrantyDisplay = when {
            warrantyRaw != null -> {
                val formattedHex = if (warrantyRaw.startsWith("0x", ignoreCase = true)) {
                    warrantyRaw
                } else {
                    "0x$warrantyRaw"
                }
                val sources = buildList {
                    if (bootWarranty != null) add("boot=$bootWarranty")
                    if (roWarranty != null) add("ro=$roWarranty")
                }.joinToString(", ")
                "$formattedHex ($sources)"
            }
            !isSamsung -> "N/A (Non-Samsung kernel)"
            else -> "N/A (Not set)"
        }

        val warrantySeverity = when (normalizeBit(warrantyRaw)) {
            "0" -> ValueSeverity.OK
            "1" -> ValueSeverity.ERROR
            else -> ValueSeverity.WARN
        }

        val knoxConfig = SystemPropertiesReader.getOrNull("ro.config.knox")
        val semVersion = SystemPropertiesReader.getOrNull("ro.build.version.sem")
        val sepVersion = SystemPropertiesReader.getOrNull("ro.build.version.sep")
        val knoxVersionDisplay = buildList {
            if (knoxConfig != null) add("Knox=$knoxConfig")
            if (semVersion != null) add("SEM=$semVersion")
            if (sepVersion != null) add("OneUI/SEP=${formatSepVersion(sepVersion)}")
        }.ifEmpty {
            listOf(if (isSamsung) "N/A" else "N/A (Non-Samsung kernel)")
        }.joinToString(" | ")

        val knoxMatrix = SystemPropertiesReader.getOrNull("ro.security.knoxmatrix")
        val knoxGuardBit = SystemPropertiesReader.firstNonEmpty("ro.boot.kg.bit", "sys.knox.store")
        val knoxVault = SystemPropertiesReader.getOrNull("ro.security.vaultkeeper.feature")
        val knoxFeaturesDisplay = buildList {
            if (knoxMatrix != null) add("KnoxMatrix=$knoxMatrix")
            if (knoxVault != null) add("VaultKeeper=$knoxVault")
            if (knoxGuardBit != null) add("KG=$knoxGuardBit")
        }.ifEmpty {
            listOf(if (isSamsung) "Standard" else "N/A")
        }.joinToString(" | ")

        val verifiedBoot = SystemPropertiesReader.getOrNull("ro.boot.verifiedbootstate")
        val flashLocked = SystemPropertiesReader.getOrNull("ro.boot.flash.locked")
        val roSecure = SystemPropertiesReader.getOrNull("ro.secure")
        val roDebuggable = SystemPropertiesReader.getOrNull("ro.debuggable")

        val bootloaderDisplay = buildString {
            append("verifiedbootstate=${verifiedBoot ?: "N/A"}")
            append(", flash.locked=${flashLocked ?: "N/A"}")
            append(", ro.secure=${roSecure ?: "N/A"}")
            append(", ro.debuggable=${roDebuggable ?: "N/A"}")
        }

        val bootloaderSeverity = when {
            verifiedBoot.equals("orange", ignoreCase = true) ||
                verifiedBoot.equals("red", ignoreCase = true) ||
                flashLocked == "0" ||
                roDebuggable == "1" -> ValueSeverity.WARN
            verifiedBoot.equals("green", ignoreCase = true) && flashLocked == "1" -> ValueSeverity.OK
            else -> ValueSeverity.NORMAL
        }

        val rows = listOf(
            DetailRow("Warranty Bit", warrantyDisplay, warrantySeverity),
            DetailRow("Knox / One UI Version", knoxVersionDisplay, ValueSeverity.NORMAL),
            DetailRow("Knox Matrix & Vault", knoxFeaturesDisplay, ValueSeverity.NORMAL),
            DetailRow("Bootloader Status", bootloaderDisplay, bootloaderSeverity)
        )

        return KnoxBaseResult(
            warrantyBitRaw = warrantyRaw,
            verifiedBootStateRaw = verifiedBoot,
            rows = rows
        )
    }

    private fun collectSecurityExtras(isSamsung: Boolean): List<DetailRow> {
        val tima = SystemPropertiesReader.firstNonEmpty(
            "ro.config.tima",
            "sys.tima.status",
            "ro.boot.tima"
        )
        val rkp = SystemPropertiesReader.firstNonEmpty(
            "ro.boot.rkp",
            "ro.security.rkp",
            "sys.knox.rkp"
        )
        val emStatus = SystemPropertiesReader.getOrNull("ro.boot.em.status")
        val vbmetaState = SystemPropertiesReader.getOrNull("ro.boot.vbmeta.device_state")

        val rkpTimaDisplay = buildList {
            if (tima != null) add("TIMA=$tima")
            if (rkp != null) add("RKP=$rkp")
            if (emStatus != null) add("EM=$emStatus")
            if (vbmetaState != null) add("vbmeta=$vbmetaState")
        }.ifEmpty {
            listOf(if (isSamsung) "None active" else "N/A (Non-Samsung kernel)")
        }.joinToString(" | ")

        val selinux = readSeLinuxStatus()
        val selinuxSeverity = when {
            selinux.startsWith("Enforcing", ignoreCase = true) -> ValueSeverity.OK
            selinux.startsWith("Permissive", ignoreCase = true) -> ValueSeverity.ERROR
            else -> ValueSeverity.WARN
        }

        return listOf(
            DetailRow("RKP / TIMA / EM", rkpTimaDisplay, ValueSeverity.NORMAL),
            DetailRow("SELinux Status", selinux, selinuxSeverity)
        )
    }

    private fun collectIntegrityChecks(): List<DetailRow> {
        val rows = mutableListOf<DetailRow>()

        val suspiciousBinaries = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/vendor/bin/su",
            "/su/bin/su",
            "/data/local/bin/su",
            "/data/local/xbin/su",
            "/data/adb/magisk",
            "/data/adb/ksu",
            "/data/adb/ap",
            "/system/xbin/busybox"
        )
        val foundBinaries = suspiciousBinaries.filter { path ->
            try {
                File(path).exists()
            } catch (_: Throwable) {
                false
            }
        }
        rows += if (foundBinaries.isEmpty()) {
            DetailRow("Root Binaries (su/magisk)", "None detected", ValueSeverity.OK)
        } else {
            DetailRow("Root Binaries (su/magisk)", foundBinaries.joinToString(", "), ValueSeverity.ERROR)
        }

        val mountHits = checkSuspiciousMounts()
        if (mountHits != null) {
            rows += if (mountHits.isEmpty()) {
                DetailRow("Mount Overlays", "Clean (/proc/mounts)", ValueSeverity.OK)
            } else {
                DetailRow("Mount Overlays", mountHits.joinToString(", "), ValueSeverity.ERROR)
            }
        }

        val knownManagers = mapOf(
            "com.topjohnwu.magisk" to "Magisk",
            "io.github.vvb2060.magisk" to "Magisk Alpha",
            "io.github.huskydg.magisk" to "Magisk Delta",
            "me.weishu.kernelsu" to "KernelSU",
            "me.bmax.apatch" to "APatch",
            "org.lsposed.manager" to "LSPosed",
            "de.robv.android.xposed.installer" to "Xposed",
            "com.saurik.substrate" to "Substrate"
        )
        val foundPackages = knownManagers.entries.mapNotNull { (pkg, label) ->
            if (isPackageInstalled(pkg)) "$label ($pkg)" else null
        }
        rows += if (foundPackages.isEmpty()) {
            DetailRow("Root / Hook Packages", "None installed", ValueSeverity.OK)
        } else {
            DetailRow("Root / Hook Packages", foundPackages.joinToString(", "), ValueSeverity.WARN)
        }

        val buildTags = Build.TAGS.orEmpty().ifBlank { "N/A" }
        val buildType = Build.TYPE.orEmpty().ifBlank { "N/A" }
        val adbSecure = SystemPropertiesReader.getOrNull("ro.adb.secure") ?: "N/A"
        val buildSeverity = when {
            buildTags.contains("test-keys", ignoreCase = true) ||
                buildType != "user" -> ValueSeverity.WARN
            buildTags.contains("release-keys", ignoreCase = true) && buildType == "user" -> ValueSeverity.OK
            else -> ValueSeverity.NORMAL
        }
        rows += DetailRow(
            "Build Signature & Type",
            "tags=$buildTags | type=$buildType | adb.secure=$adbSecure",
            buildSeverity
        )

        return rows
    }

    private fun collectHardwareSecurityDetails(): List<DetailRow> {
        val pm = context.packageManager
        val hasStrongBoxFeature = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        } else {
            false
        }
        val hasHwKeystore = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pm.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE)
        } else {
            true
        }

        val keystoreLevel = probeKeystoreSecurityLevel()
        val keystoreSeverity = when {
            keystoreLevel.contains("STRONGBOX", ignoreCase = true) ||
                keystoreLevel.contains("TEE", ignoreCase = true) -> ValueSeverity.OK
            keystoreLevel.contains("SOFTWARE", ignoreCase = true) -> ValueSeverity.WARN
            else -> ValueSeverity.NORMAL
        }
        val keystoreRow = DetailRow(
            "Keystore / TEE / StrongBox",
            "$keystoreLevel (StrongBox=$hasStrongBoxFeature, HW=$hasHwKeystore)",
            keystoreSeverity
        )

        val avbVer = SystemPropertiesReader.getOrNull("ro.boot.vbmeta.avb_version") ?: "N/A"
        val avbAlg = SystemPropertiesReader.getOrNull("ro.boot.vbmeta.hash_alg") ?: "N/A"
        val vbmetaState = SystemPropertiesReader.getOrNull("ro.boot.vbmeta.device_state") ?: "N/A"
        val vbmetaDigest = SystemPropertiesReader.getOrNull("ro.boot.vbmeta.digest")
        val digestShort = if (vbmetaDigest != null && vbmetaDigest.length > 16) {
            "${vbmetaDigest.take(16)}..."
        } else {
            vbmetaDigest ?: "N/A"
        }
        val avbSeverity = when {
            vbmetaState.equals("locked", ignoreCase = true) -> ValueSeverity.OK
            vbmetaState.equals("unlocked", ignoreCase = true) -> ValueSeverity.ERROR
            else -> ValueSeverity.NORMAL
        }
        val avbRow = DetailRow(
            "AVB / vbmeta",
            "v$avbVer ($avbAlg) | state=$vbmetaState | digest=$digestShort",
            avbSeverity
        )

        val oemSupported = SystemPropertiesReader.getOrNull("ro.oem_unlock_supported") ?: "N/A"
        val oemAllowed = SystemPropertiesReader.getOrNull("sys.oem_unlock_allowed") ?: "N/A"
        val devEnabled = try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        } catch (_: Throwable) {
            false
        }
        val adbEnabled = try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        } catch (_: Throwable) {
            false
        }
        val oemSeverity = if (oemAllowed == "1") ValueSeverity.WARN else ValueSeverity.NORMAL
        val oemRow = DetailRow(
            "OEM Unlock & Debug",
            "oem_supported=$oemSupported | oem_allowed=$oemAllowed | dev=$devEnabled | adb=$adbEnabled",
            oemSeverity
        )

        return listOf(keystoreRow, avbRow, oemRow)
    }

    private fun probeKeystoreSecurityLevel(): String {
        val alias = "knoxchecker_tee_probe"
        return try {
            val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias)
            }
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            val spec = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_SIGN
            )
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
            kpg.initialize(spec)
            val pair = kpg.generateKeyPair()

            val factory = KeyFactory.getInstance(pair.private.algorithm, "AndroidKeyStore")
            val keyInfo = factory.getKeySpec(pair.private, KeyInfo::class.java)
            val level = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (keyInfo.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "STRONGBOX"
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE (Hardware)"
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> "SOFTWARE"
                    else -> "UNKNOWN (${keyInfo.securityLevel})"
                }
            } else {
                @Suppress("DEPRECATION")
                if (keyInfo.isInsideSecureHardware) "TEE (Hardware)" else "SOFTWARE"
            }
            keyStore.deleteEntry(alias)
            level
        } catch (t: Throwable) {
            "Unavailable (${t.javaClass.simpleName})"
        }
    }

    private fun checkSuspiciousMounts(): List<String>? {
        val patterns = listOf(
            "magisk" to Regex("\\bmagisk\\b"),
            "kernelsu" to Regex("\\bkernelsu\\b"),
            "ksu" to Regex("(?<![a-z0-9])ksu(?![a-z0-9])"),
            "apatch" to Regex("\\bapatch\\b")
        )
        return try {
            val file = File("/proc/mounts")
            if (!file.exists() || !file.canRead()) return null
            file.useLines { lines ->
                lines.mapNotNull { line ->
                    val lower = line.lowercase(Locale.US)
                    patterns.firstOrNull { (_, regex) -> regex.containsMatchIn(lower) }?.first
                }.distinct().toList()
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun isPackageInstalled(pkg: String): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.packageManager.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageInfo(pkg, 0)
            }
            true
        } catch (_: Throwable) {
            false
        }
    }

    private fun collectDeviceDetails(): List<DetailRow> {
        val manufacturer = Build.MANUFACTURER.orEmpty().ifBlank { "Unknown" }
        val model = Build.MODEL.orEmpty().ifBlank { "Unknown" }
        val device = SystemPropertiesReader.getOrNull("ro.product.device") ?: Build.DEVICE.orEmpty()
        val hwSummary = "$manufacturer $model ($device)"

        val soc = SystemPropertiesReader.firstNonEmpty("ro.soc.model", "ro.hardware.chipname")
            ?: Build.HARDWARE.orEmpty().ifBlank { "N/A" }
        val board = Build.BOARD.orEmpty().ifBlank { "N/A" }
        val socSummary = "$soc (board=$board)"

        val bootloaderVer = Build.BOOTLOADER.orEmpty().ifBlank {
            SystemPropertiesReader.getOrNull("ro.boot.bootloader") ?: "N/A"
        }
        val changelist = SystemPropertiesReader.getOrNull("ro.build.changelist") ?: "N/A"
        val blSummary = "$bootloaderVer (CL: $changelist)"

        val csc = SystemPropertiesReader.firstNonEmpty(
            "ro.csc.sales_code",
            "ril.sales_code",
            "ro.boot.sales_code"
        ) ?: "N/A"

        val display = Build.DISPLAY.orEmpty().ifBlank { "N/A" }
        val pda = SystemPropertiesReader.getOrNull("ro.build.PDA") ?: "N/A"
        val buildSummary = if (pda != "N/A") "$display (PDA: $pda)" else display

        val release = Build.VERSION.RELEASE.orEmpty().ifBlank { "N/A" }
        val sdk = Build.VERSION.SDK_INT
        val patch = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            Build.VERSION.SECURITY_PATCH.orEmpty().ifBlank { "N/A" }
        } else {
            "N/A"
        }
        val androidSummary = "Android $release (API $sdk) | Patch: $patch"

        val kernel = readKernelVersion()
        val uptime = formatUptime(SystemClock.elapsedRealtime())

        return listOf(
            DetailRow("Manufacturer & Model", hwSummary),
            DetailRow("SoC & Board", socSummary),
            DetailRow("Bootloader & CL", blSummary),
            DetailRow("CSC / Region", csc),
            DetailRow("Build Number & PDA", buildSummary),
            DetailRow("Android & Security Patch", androidSummary),
            DetailRow("Kernel Version", kernel),
            DetailRow("System Uptime", uptime)
        )
    }

    private fun evaluateOverallStatus(
        isSamsung: Boolean,
        warrantyBit: String?,
        verifiedBootState: String?
    ): Triple<KnoxOverallStatus, String, String> {
        val normalized = normalizeBit(warrantyBit)
        return when {
            normalized == "0" -> Triple(
                KnoxOverallStatus.INTACT,
                "KNOX INTACT (0x0)",
                "No custom firmware or tamper traces detected"
            )
            normalized == "1" -> Triple(
                KnoxOverallStatus.TRIPPED,
                "KNOX TRIPPED / VOID (0x1)",
                "Warranty bit triggered – custom binary, root, or bootloader unlock detected"
            )
            !isSamsung -> Triple(
                KnoxOverallStatus.UNKNOWN,
                "KNOX N/A (NON-SAMSUNG)",
                "No Samsung kernel detected. Verified Boot State: ${verifiedBootState ?: "N/A"}"
            )
            else -> Triple(
                KnoxOverallStatus.UNKNOWN,
                "KNOX STATUS UNKNOWN",
                "Unable to read warranty bit. Verified Boot: ${verifiedBootState ?: "N/A"}"
            )
        }
    }

    private fun normalizeBit(raw: String?): String? {
        if (raw == null) return null
        val cleaned = raw.trim().lowercase(Locale.US).removePrefix("0x")
        return when (cleaned) {
            "0", "00" -> "0"
            "1", "01" -> "1"
            else -> cleaned
        }
    }

    private fun formatSepVersion(sepRaw: String): String {
        val num = sepRaw.toIntOrNull() ?: return sepRaw
        val major = num / 10000
        val minor = (num % 10000) / 100
        return "$major.$minor ($sepRaw)"
    }

    private fun formatUptime(elapsedMs: Long): String {
        val totalSeconds = elapsedMs / 1000
        val days = totalSeconds / 86400
        val hours = (totalSeconds % 86400) / 3600
        val minutes = (totalSeconds % 3600) / 60
        val seconds = totalSeconds % 60
        return if (days > 0) {
            "${days}d ${hours}h ${minutes}m ${seconds}s"
        } else {
            "${hours}h ${minutes}m ${seconds}s"
        }
    }

    private fun readSeLinuxStatus(): String {
        try {
            val enforceFile = File("/sys/fs/selinux/enforce")
            if (enforceFile.exists() && enforceFile.canRead()) {
                val content = enforceFile.readText().trim()
                return when (content) {
                    "1" -> "Enforcing (sysfs)"
                    "0" -> "Permissive (sysfs)"
                    else -> "Unknown ($content)"
                }
            }
        } catch (_: Throwable) {
        }

        val shellResult = executeCommand(arrayOf("getenforce"), maxLines = 5)
        if (shellResult.lines.isNotEmpty()) {
            val first = shellResult.lines.first().trim()
            if (first.equals("Enforcing", ignoreCase = true) ||
                first.equals("Permissive", ignoreCase = true) ||
                first.equals("Disabled", ignoreCase = true)
            ) {
                return "$first (getenforce)"
            }
        }

        val prop = SystemPropertiesReader.firstNonEmpty("ro.boot.selinux", "ro.build.selinux")
        return if (prop != null) "$prop (prop)" else "Enforcing"
    }

    private fun readKernelVersion(): String {
        try {
            val procVersion = File("/proc/version")
            if (procVersion.exists() && procVersion.canRead()) {
                val text = procVersion.readText().trim()
                if (text.isNotEmpty()) return text
            }
        } catch (_: Throwable) {
        }
        return System.getProperty("os.version")?.trim().orEmpty().ifBlank { "N/A" }
    }

    private data class RawLogResult(
        val propLines: List<String>,
        val logcatLines: List<String>
    )

    private fun collectSystemAndErrorLogs(): RawLogResult {
        val getpropResult = executeCommand(arrayOf("getprop"), maxLines = 2500)
        val propKeywords = listOf(
            "knox", "warranty", "tima", "verifiedboot", "flash.locked",
            "vbmeta", "selinux", "ro.secure", "ro.debuggable", "vaultkeeper",
            "ro.build.version.sem", "ro.csc.sales_code", "ro.boot.em",
            "oem_unlock", "ro.adb.secure"
        )
        val filteredProps = getpropResult.lines.filter { line ->
            val lower = line.lowercase(Locale.US)
            propKeywords.any { kw -> lower.contains(kw) }
        }

        val logcatResult = executeCommand(
            arrayOf("logcat", "-d", "-b", "system", "-b", "main", "-t", "150"),
            maxLines = 300
        )
        val logKeywords = listOf(
            "knox", "tima", "warranty", "selinux", "avc", "boot", "fail", "error"
        )
        val filteredLogs = logcatResult.lines.filter { line ->
            val lower = line.lowercase(Locale.US)
            logKeywords.any { kw -> lower.contains(kw) }
        }

        return RawLogResult(
            propLines = filteredProps,
            logcatLines = filteredLogs
        )
    }

    private data class CommandResult(
        val lines: List<String>,
        val error: String? = null
    )

    private fun executeCommand(command: Array<String>, maxLines: Int): CommandResult {
        var process: Process? = null
        return try {
            process = Runtime.getRuntime().exec(command)
            val lines = mutableListOf<String>()
            BufferedReader(InputStreamReader(process.inputStream)).use { reader ->
                var line: String?
                while (reader.readLine().also { line = it } != null && lines.size < maxLines) {
                    line?.let { lines.add(it) }
                }
            }
            val stderr = BufferedReader(InputStreamReader(process.errorStream)).use { it.readText().trim() }
            val exitCode = process.waitFor()
            val errorMsg = if (exitCode != 0 && stderr.isNotEmpty()) stderr else null
            CommandResult(lines, errorMsg)
        } catch (t: Throwable) {
            CommandResult(emptyList(), t.message ?: t.javaClass.simpleName)
        } finally {
            try {
                process?.destroy()
            } catch (_: Throwable) {
            }
        }
    }

    companion object {
        fun formatReportForClipboard(report: ScanReport): String {
            val sb = StringBuilder()
            sb.append("========================================\n")
            sb.append("KNOX CHECKER REPORT\n")
            sb.append("Timestamp: ${report.timestamp}\n")
            sb.append("========================================\n\n")
            sb.append("[STATUS] ${report.statusTitle}\n")
            sb.append("${report.statusSubtitle}\n\n")
            sb.append("[KNOX & SECURITY DETAILS]\n")
            report.knoxDetails.forEach { sb.append("${it.key}: ${it.value}\n") }
            sb.append("\n[INTEGRITY & TAMPER CHECKS]\n")
            report.integrityDetails.forEach { sb.append("${it.key}: ${it.value}\n") }
            sb.append("\n[HARDWARE SECURITY & TEE]\n")
            report.hardwareSecurityDetails.forEach { sb.append("${it.key}: ${it.value}\n") }
            sb.append("\n[DEVICE & FIRMWARE INFO]\n")
            report.deviceDetails.forEach { sb.append("${it.key}: ${it.value}\n") }
            sb.append("\n[SYSTEM PROPERTIES & LOGS]\n")
            sb.append(report.filterLogs(LogFilter.ALL)).append('\n')
            return sb.toString()
        }
    }
}
