package com.fyp.androidguard.network

import android.content.Context
import okhttp3.OkHttpClient
import okhttp3.Request
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import java.util.concurrent.TimeUnit

object ApiClient {
    private const val PREFS_NAME = "androidguard_network_prefs"
    private const val KEY_CUSTOM_SERVER = "custom_server_host"
    const val DEFAULT_LAN_HOST = "192.168.18.207:8080"

    @Volatile
    private var customServerHost: String? = null

    fun init(context: Context) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        customServerHost = prefs.getString(KEY_CUSTOM_SERVER, null)?.takeIf { it.isNotBlank() }
    }

    fun getConfiguredServer(context: Context): String {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getString(KEY_CUSTOM_SERVER, "") ?: ""
    }

    fun setConfiguredServer(context: Context, hostOrUrl: String) {
        val cleaned = hostOrUrl.trim()
            .removePrefix("http://")
            .removePrefix("https://")
            .trimEnd('/')
        val normalized = if (cleaned.isNotEmpty() && !cleaned.contains(":")) "$cleaned:8080" else cleaned
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putString(KEY_CUSTOM_SERVER, normalized).apply()
        customServerHost = normalized.takeIf { it.isNotBlank() }
    }

    private fun parseHostAndPort(hostPort: String): Pair<String, Int> {
        val parts = hostPort.split(":")
        val host = parts[0]
        val port = parts.getOrNull(1)?.toIntOrNull() ?: 8080
        return Pair(host, port)
    }

    private val okHttpClient = OkHttpClient.Builder()
        .connectTimeout(3, TimeUnit.SECONDS)
        .readTimeout(120, TimeUnit.SECONDS)
        .writeTimeout(120, TimeUnit.SECONDS)
        .addInterceptor { chain ->
            val original = chain.request()
            val candidates = mutableListOf<String>()

            customServerHost?.let { if (it.isNotBlank()) candidates.add(it) }
            candidates.add("10.0.2.2:8080")
            candidates.add("127.0.0.1:8080")
            candidates.add(DEFAULT_LAN_HOST)

            val uniqueCandidates = candidates.distinct()
            var lastError: Exception? = null

            for (candidate in uniqueCandidates) {
                val (host, port) = parseHostAndPort(candidate)
                val targetUrl = original.url.newBuilder()
                    .scheme("http")
                    .host(host)
                    .port(port)
                    .build()
                val req = original.newBuilder().url(targetUrl).build()
                try {
                    return@addInterceptor chain.proceed(req)
                } catch (e: Exception) {
                    lastError = e
                }
            }
            throw (lastError ?: java.io.IOException("Unable to reach AndroidGuard Analysis Server"))
        }
        .build()

    val instance: ApiService by lazy {
        Retrofit.Builder()
            .baseUrl("http://10.0.2.2:8080/")
            .client(okHttpClient)
            .addConverterFactory(GsonConverterFactory.create())
            .build()
            .create(ApiService::class.java)
    }

    /**
     * Checks whether the analysis backend is reachable using the active host fallback chain.
     * Blocking I/O — call from Dispatchers.IO.
     */
    fun checkServerConnection(): Boolean {
        return try {
            val request = Request.Builder()
                .url("http://10.0.2.2:8080/docs")
                .get()
                .build()
            okHttpClient.newCall(request).execute().use { response ->
                response.isSuccessful
            }
        } catch (_: Exception) {
            false
        }
    }
}
