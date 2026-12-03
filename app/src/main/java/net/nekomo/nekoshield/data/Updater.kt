package net.nekomo.nekoshield.data

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import net.nekomo.nekoshield.BuildConfig
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

/** In-app updater — checks GitHub releases first; the centralized release hub
 * (primary host, then its mirror) is the automatic backup whenever GitHub is
 * unreachable or a download fails. */
object Updater {

    private const val REPO = "Nekomo-App/NekoShield"
    private const val API = "https://api.github.com/repos/$REPO/releases"
    private const val HUB_PRIMARY = "https://nekoxapp.netlify.app/dl"
    private const val HUB_MIRROR = "https://n3k0-dl.netlify.app"

    private val http = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(60, TimeUnit.SECONDS)
        .build()

    data class Release(
        val tag: String,
        val title: String,
        val notes: String,
        val apkUrl: String,
        val prerelease: Boolean,
        val sha256: String? = null,
        val size: Long = 0,
        val altUrls: List<String> = emptyList(),
    )

    /** Mirror twin of a hub file URL — the mirror hosts the same dl/ tree at its root. */
    private fun mirrorUrl(url: String): String = url.replace("$HUB_PRIMARY/", "$HUB_MIRROR/")

    private fun getJson(url: String): String? = try {
        http.newCall(Request.Builder().url(url).build()).execute().use { res ->
            if (res.isSuccessful) res.body?.string() else null
        }
    } catch (_: Exception) { null }

    /** Hub manifest (dl/nekoshield/latest.json) — flat object with apkUrl + hashes. */
    private fun fetchHub(base: String): Release? {
        val body = getJson("$base/nekoshield/latest.json") ?: return null
        val o = JSONObject(body)
        val tag = o.optString("version").ifEmpty { o.optString("versionName") }
        if (tag.isEmpty()) return null
        val code = o.optLong("versionCode", 0)
        if (code > 0 && code <= BuildConfig.VERSION_CODE) return null
        if (code <= 0 && !isNewer(tag, BuildConfig.VERSION_NAME)) return null
        val apk = o.optString("apkUrl").ifEmpty { o.optString("url") }
        if (!apk.startsWith("https://")) return null
        val mirror = mirrorUrl(apk)
        return Release(
            tag = tag,
            title = o.optString("name").ifEmpty { tag },
            notes = o.optString("notes"),
            apkUrl = apk,
            prerelease = o.optString("channel") != "stable",
            sha256 = o.optString("sha256").ifEmpty { null },
            size = o.optLong("size", 0),
            altUrls = if (mirror != apk) listOf(mirror) else emptyList())
    }

    /** Newest release whose tag is numerically newer than the installed version.
     * null = checked and you're current; throws when nothing can be reached. */
    fun fetchUpdate(): Release? {
        // Fetch the hub manifest alongside — it backs up GitHub (offer when
        // GitHub is unreachable, retry URLs + hash verification when it isn't).
        val hub = fetchHub(HUB_PRIMARY) ?: fetchHub(HUB_MIRROR)
        val body = getJson(API) ?: return hub ?: throw java.io.IOException("no update source reachable")
        val arr = JSONArray(body)
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            if (o.optBoolean("draft")) continue
            val tag = o.optString("tag_name")
            if (!isNewer(tag, BuildConfig.VERSION_NAME)) continue
            val assets = o.optJSONArray("assets") ?: continue
            var apk: String? = null
            for (j in 0 until assets.length()) {
                val a = assets.getJSONObject(j)
                if (a.optString("name").endsWith(".apk")) {
                    apk = a.optString("browser_download_url"); break
                }
            }
            if (apk != null) {
                // Retry targets when the GitHub download fails — the hub/mirror
                // copies of the same file (asset name == hub file name). The
                // hub manifest for the same version supplies hash/size checks.
                val name = apk.substringAfterLast('/')
                val verify = hub?.takeIf { it.tag.removePrefix("v") == tag.removePrefix("v") }
                return Release(
                    tag = tag,
                    title = o.optString("name").ifEmpty { tag },
                    notes = o.optString("body"),
                    apkUrl = apk,
                    prerelease = o.optBoolean("prerelease"),
                    sha256 = verify?.sha256,
                    size = verify?.size ?: 0,
                    altUrls = listOf("$HUB_PRIMARY/nekoshield/$name", "$HUB_MIRROR/nekoshield/$name"))
            }
        }
        // GitHub is reachable but has nothing newer — a newer hub offer still wins.
        return hub
    }

    /** "v0.1.1-alpha" > "0.1.0" — compares numeric dot-segments, ignores suffixes. */
    fun isNewer(tag: String, current: String): Boolean {
        fun nums(v: String) = v.trim().removePrefix("v")
            .split('.', '-', '+')
            .mapNotNull { it.takeWhile(Char::isDigit).toIntOrNull() }
        val a = nums(tag); val b = nums(current)
        for (i in 0 until maxOf(a.size, b.size)) {
            val x = a.getOrElse(i) { 0 }; val y = b.getOrElse(i) { 0 }
            if (x != y) return x > y
        }
        return false
    }

    /** Streams the APK to cache and returns the file, or null on failure.
     * Tries each mirror URL in turn; when the manifest published a sha256/size,
     * a mismatching file is deleted instead of handed to the installer. */
    fun download(ctx: Context, url: String, onProgress: (Int) -> Unit = {},
                 altUrls: List<String> = emptyList(), sha256: String? = null, size: Long = 0): File? {
        val out = File(ctx.cacheDir, "nekoshield-update.apk")
        for (u in listOf(url) + altUrls) {
            try {
                var ok = false
                http.newCall(Request.Builder().url(u).build()).execute().use { res ->
                    if (!res.isSuccessful) return@use
                    val body = res.body ?: return@use
                    val total = if (size > 0) size else body.contentLength()
                    body.byteStream().use { ins ->
                        out.outputStream().use { fos ->
                            val buf = ByteArray(64 * 1024)
                            var done = 0L
                            while (true) {
                                val n = ins.read(buf); if (n < 0) break
                                fos.write(buf, 0, n); done += n
                                if (total > 0) onProgress(((done * 100) / total).toInt().coerceIn(0, 100))
                            }
                        }
                    }
                    ok = true
                }
                if (!ok || out.length() <= 0) continue
                if (size > 0 && out.length() != size) { out.delete(); continue }
                if (sha256 != null && sha256File(out) != sha256.lowercase()) { out.delete(); continue }
                return out
            } catch (_: Exception) {
                out.delete()
            }
        }
        return null
    }

    private fun sha256File(f: File): String? = try {
        val d = MessageDigest.getInstance("SHA-256")
        f.inputStream().use { ins ->
            val buf = ByteArray(64 * 1024)
            while (true) { val n = ins.read(buf); if (n < 0) break; d.update(buf, 0, n) }
        }
        d.digest().joinToString("") { "%02x".format(it) }
    } catch (_: Exception) { null }

    /** True when installs from this app are already permitted, or we've asked. */
    fun canInstall(ctx: Context): Boolean =
        Build.VERSION.SDK_INT < 26 || ctx.packageManager.canRequestPackageInstalls()

    fun installPermissionIntent(ctx: Context): Intent =
        Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
            Uri.parse("package:${ctx.packageName}"))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    /** Hands the downloaded APK to the system package installer. */
    fun install(ctx: Context, apk: File) {
        val uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.fileprovider", apk)
        val i = Intent(Intent.ACTION_VIEW)
            .setDataAndType(uri, "application/vnd.android.package-archive")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        // Third-party APK handlers (SAI, Acode, …) also claim this intent and
        // trigger a chooser — pin it to the ROM's own package installer.
        listOf("com.google.android.packageinstaller", "com.android.packageinstaller",
            "com.samsung.android.packageinstaller", "com.miui.packageinstaller",
            "com.oplus.packageinstaller", "com.vivo.packageinstaller")
            .firstOrNull { pkg -> runCatching { ctx.packageManager.getPackageInfo(pkg, 0); true }.getOrDefault(false) }
            ?.let { i.setPackage(it) }
        ctx.startActivity(i)
    }
}
