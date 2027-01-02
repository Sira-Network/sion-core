package org.nostrcivic.mobile.net

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONArray
import org.json.JSONObject
import org.nostrcivic.mobile.BuildConfig
import org.nostrcivic.mobile.security.MediaAttachment
import org.nostrcivic.mobile.security.MediaImetaParser
import org.nostrcivic.mobile.security.QuarantinedMediaItem
import org.nostrcivic.mobile.security.RelayUrlValidator
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

data class RelayPostEvent(
    val id: String,
    val pubkey: String,
    val createdAt: Long,
    val kind: Int,
    val content: String,
    val wardTag: String?,
    val dTag: String? = null,
    val pTag: String? = null,
    val roomTag: String? = null,
    val rawJson: String = "",
    val mediaAttachments: List<MediaAttachment> = emptyList(),
    val quarantinedMedia: List<QuarantinedMediaItem> = emptyList()
)

/**
 * Pure Kotlin OkHttp Nostr WebSocket + bounded HTTPS API client.
 * - Custom DNS pinning rejects any resolved non-public IP (defeating DNS rebinding / nip.io),
 *   except literal `127.0.0.1` / `localhost` in `BuildConfig.DEBUG` builds only.
 * - Synchronizes WebSocket lifecycle with generation tokens so stale callbacks never clobber reconnects.
 * - Verifies every inbound EVENT via `eventVerifier` (Rust BIP-340 / NIP-01) before surfacing it.
 */
class SionNetworkClient(
    private val eventVerifier: (String) -> Boolean = { false },
    private val onIncomingEvent: (RelayPostEvent) -> Unit = {},
    private val useLocalTorSocksProxy: Boolean = false
) {
    companion object {
        const val MAX_FRAME_BYTES = 512 * 1024
        const val DEBUG_LOOPBACK_RELAY = "ws://127.0.0.1:7777"
    }

    private val publicPinnedDns = object : Dns {
        override fun lookup(hostname: String): List<InetAddress> {
            val host = hostname.lowercase().trimEnd('.')
            val addrs = Dns.SYSTEM.lookup(hostname)
            if (BuildConfig.DEBUG && (host == "127.0.0.1" || host == "localhost")) {
                return addrs
            }
            val safe = addrs.filter { RelayUrlValidator.isPublicIpAddress(it) }
            if (safe.isEmpty()) {
                throw UnknownHostException("Blocked non-public IP resolution for $hostname")
            }
            return safe
        }
    }

    internal val torPlaceholderDns = object : Dns {
        override fun lookup(hostname: String): List<InetAddress> =
            listOf(InetAddress.getByAddress(hostname, byteArrayOf(127, 0, 0, 1)))
    }

    internal fun toUnresolvedSocksEndpoint(endpoint: java.net.SocketAddress): java.net.SocketAddress =
        if (endpoint is java.net.InetSocketAddress) {
            java.net.InetSocketAddress.createUnresolved(endpoint.hostString, endpoint.port)
        } else {
            endpoint
        }

    private inner class TorSocks5hSocketFactory(
        private val proxyHost: String = "127.0.0.1",
        private val proxyPort: Int = 9050
    ) : javax.net.SocketFactory() {
        private val socksProxy = java.net.Proxy(
            java.net.Proxy.Type.SOCKS,
            java.net.InetSocketAddress(proxyHost, proxyPort)
        )
        override fun createSocket(): java.net.Socket = object : java.net.Socket(socksProxy) {
            override fun connect(endpoint: java.net.SocketAddress, timeout: Int) {
                super.connect(toUnresolvedSocksEndpoint(endpoint), timeout)
            }
        }
        override fun createSocket(host: String, port: Int): java.net.Socket =
            createSocket().apply { connect(java.net.InetSocketAddress.createUnresolved(host, port), 6_000) }
        override fun createSocket(host: String, port: Int, localHost: InetAddress?, localPort: Int): java.net.Socket =
            createSocket(host, port)
        override fun createSocket(host: InetAddress, port: Int): java.net.Socket =
            createSocket().apply { connect(java.net.InetSocketAddress.createUnresolved(host.hostName, port), 6_000) }
        override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress?, localPort: Int): java.net.Socket =
            createSocket(address, port)
    }

    private val client = OkHttpClient.Builder()
        .apply {
            if (useLocalTorSocksProxy) {
                // Prevent system DNS leakage: placeholder Dns preserves hostname, SocketFactory forces SOCKS5h unresolved connect.
                dns(torPlaceholderDns)
                proxy(java.net.Proxy.NO_PROXY)
                socketFactory(TorSocks5hSocketFactory())
            } else {
                dns(publicPinnedDns)
            }
        }
        .connectTimeout(6, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .pingInterval(25, TimeUnit.SECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    private val socketLock = Any()
    private val generation = AtomicLong(0L)

    private val _connected = MutableStateFlow(false)
    val connected: StateFlow<Boolean> = _connected.asStateFlow()

    private val _activeRelayUrl = MutableStateFlow<String?>(null)
    val activeRelayUrl: StateFlow<String?> = _activeRelayUrl.asStateFlow()

    private var socket: WebSocket? = null

    fun connectRelay(url: String): Boolean {
        val allowed = if (BuildConfig.DEBUG && isLoopbackDebugUrl(url)) {
            url
        } else {
            RelayUrlValidator.validatePublicWssUrl(url).getOrNull() ?: return false
        }
        val myGen: Long
        val prevSocket: WebSocket?
        synchronized(socketLock) {
            myGen = generation.incrementAndGet()
            prevSocket = socket
            socket = null
            _connected.value = false
            _activeRelayUrl.value = allowed
        }
        prevSocket?.close(1000, "reconnect")

        val req = Request.Builder().url(allowed).build()
        val newSocket = client.newWebSocket(req, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                synchronized(socketLock) {
                    if (generation.get() != myGen) return
                    _connected.value = true
                }
                val sub = JSONArray()
                    .put("REQ")
                    .put("sion-horizon-feed")
                    .put(
                        JSONObject()
                            .put("kinds", JSONArray().put(1).put(443).put(444).put(445).put(1059).put(1068).put(30000).put(30405).put(33880))
                            .put("limit", 40)
                    )
                webSocket.send(sub.toString())
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                if (generation.get() != myGen) return
                handleIncomingFrame(text)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                synchronized(socketLock) {
                    if (generation.get() == myGen) _connected.value = false
                }
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                synchronized(socketLock) {
                    if (generation.get() == myGen) _connected.value = false
                }
            }
        })
        synchronized(socketLock) {
            if (generation.get() == myGen) {
                socket = newSocket
            } else {
                newSocket.close(1000, "superseded")
            }
        }
        return true
    }

    fun sendEventFrame(eventJson: String): Boolean {
        val ws = synchronized(socketLock) {
            if (!_connected.value) null else socket
        } ?: return false
        return ws.send(eventJson)
    }

    fun requestPostById(postId: String): Boolean {
        if (!MediaImetaParser.isValidNostrEventId(postId)) return false
        val ws = synchronized(socketLock) {
            if (!_connected.value) null else socket
        } ?: return false
        val req = JSONArray()
            .put("REQ")
            .put("sion-post")
            .put(JSONObject().put("ids", JSONArray().put(postId)).put("limit", 1))
        return ws.send(req.toString())
    }

    suspend fun fetchBoundedBytes(url: String, maxBytes: Int = 8 * 1024 * 1024): Result<ByteArray> =
        withContext(Dispatchers.IO) {
            val validated = RelayUrlValidator.validateHttpsUrl(url, allowDebugLoopback = BuildConfig.DEBUG)
                .getOrElse { return@withContext Result.failure(it) }
            runCatching {
                val req = Request.Builder().url(validated).get().build()
                client.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) error("HTTP ${resp.code}")
                    val body = resp.body ?: error("Empty response")
                    body.byteStream().use { stream ->
                        val buf = ByteArray(16 * 1024)
                        val out = java.io.ByteArrayOutputStream()
                        var total = 0
                        while (true) {
                            val n = stream.read(buf)
                            if (n <= 0) break
                            total += n
                            if (total > maxBytes) error("Media exceeded ${maxBytes / (1024 * 1024)} MiB cap")
                            out.write(buf, 0, n)
                        }
                        out.toByteArray()
                    }
                }
            }
        }

    fun disconnect() {
        val prev: WebSocket?
        synchronized(socketLock) {
            generation.incrementAndGet()
            prev = socket
            socket = null
            _connected.value = false
        }
        prev?.close(1000, "client_close")
    }

    suspend fun fetchBoundedJson(url: String): Result<String> = withContext(Dispatchers.IO) {
        val validated = RelayUrlValidator.validateHttpsUrl(url, allowDebugLoopback = BuildConfig.DEBUG)
            .getOrElse { return@withContext Result.failure(it) }
        runCatching {
            val req = Request.Builder().url(validated).get().build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) error("HTTP ${resp.code}")
                val body = resp.body ?: error("Empty response")
                val bytes = body.byteStream().use { stream ->
                    val buf = ByteArray(8192)
                    val out = java.io.ByteArrayOutputStream()
                    var total = 0
                    while (true) {
                        val n = stream.read(buf)
                        if (n <= 0) break
                        total += n
                        if (total > MAX_FRAME_BYTES) error("Response exceeded 512 KiB cap")
                        out.write(buf, 0, n)
                    }
                    out.toByteArray()
                }
                String(bytes, Charsets.UTF_8)
            }
        }
    }

    suspend fun postBoundedJson(url: String, jsonBody: String): Result<String> = withContext(Dispatchers.IO) {
        val validated = RelayUrlValidator.validateHttpsUrl(url, allowDebugLoopback = BuildConfig.DEBUG)
            .getOrElse { return@withContext Result.failure(it) }
        runCatching {
            val req = Request.Builder()
                .url(validated)
                .post(jsonBody.toRequestBody("application/json; charset=utf-8".toMediaType()))
                .build()
            client.newCall(req).execute().use { resp ->
                val body = resp.body
                val bodyBytes = if (body == null) {
                    ByteArray(0)
                } else {
                    body.byteStream().use { stream ->
                        val buf = ByteArray(8192)
                        val out = java.io.ByteArrayOutputStream()
                        var total = 0
                        while (true) {
                            val n = stream.read(buf)
                            if (n <= 0) break
                            total += n
                            if (total > MAX_FRAME_BYTES) error("Response exceeded 512 KiB cap")
                            out.write(buf, 0, n)
                        }
                        out.toByteArray()
                    }
                }
                val text = String(bodyBytes, Charsets.UTF_8)
                if (!resp.isSuccessful) {
                    val err = runCatching { JSONObject(text).optString("error") }.getOrNull()
                    error(if (!err.isNullOrBlank()) err else "HTTP ${resp.code}")
                }
                text
            }
        }
    }

    private fun isLoopbackDebugUrl(url: String): Boolean =
        url == "ws://127.0.0.1:7777" || url == "ws://localhost:7777"

    internal fun handleIncomingFrame(text: String) {
        // Fast pre-check before UTF-8 copy; verify cryptographic NIP-01/BIP-340 signature.
        if (text.length > MAX_FRAME_BYTES) return
        if (text.toByteArray(Charsets.UTF_8).size > MAX_FRAME_BYTES) return
        parseVerifiedRelayMessage(text)?.let(onIncomingEvent)
    }

    internal fun parseVerifiedRelayMessage(text: String): RelayPostEvent? {
        return try {
            val arr = JSONArray(text)
            if (arr.length() < 3 || arr.optString(0) != "EVENT") return null
            val ev = arr.getJSONObject(2)
            if (!eventVerifier(ev.toString())) return null
            val tags = ev.optJSONArray("tags")
            var ward: String? = null
            var dTag: String? = null
            var pTag: String? = null
            var roomTag: String? = null
            if (tags != null) {
                for (i in 0 until tags.length()) {
                    val t = tags.optJSONArray(i) ?: continue
                    if (t.length() < 2) continue
                    when (t.optString(0)) {
                        "ward" -> ward = t.optString(1)
                        "d" -> dTag = t.optString(1)
                        "p" -> if (pTag == null) pTag = t.optString(1)
                        "room" -> roomTag = t.optString(1)
                    }
                }
            }
            RelayPostEvent(
                id = ev.getString("id"),
                pubkey = ev.optString("pubkey", ""),
                createdAt = ev.optLong("created_at", 0L),
                kind = ev.optInt("kind", 1),
                content = ev.optString("content", ""),
                wardTag = ward,
                dTag = dTag,
                pTag = pTag,
                roomTag = roomTag,
                rawJson = ev.toString(),
                mediaAttachments = MediaImetaParser.parseImetaTags(tags),
                quarantinedMedia = MediaImetaParser.parseQuarantinedMediaTags(tags)
            )
        } catch (_: Exception) {
            null
        }
    }
}
