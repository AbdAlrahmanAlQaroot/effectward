package dev.effectward.koog

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration

class EffectwardUnavailableException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

class EffectwardBlockedException(val outcome: String, val key: String, val reason: String) :
    RuntimeException("effectward $outcome for key $key: $reason")

data class BeginResult(
    val outcome: String,
    val state: String?,
    val rule: String?,
    val reason: String?,
    val result: JsonElement?,
    val error: String?,
)

class EffectwardClient(
    baseUrl: String,
    private val http: HttpClient = HttpClient.newHttpClient(),
    private val timeout: Duration = Duration.ofSeconds(10),
) {
    private val base = baseUrl.trimEnd('/')

    suspend fun begin(key: String, server: String, tool: String, args: JsonObject): BeginResult {
        val body = JsonObject(
            mapOf(
                "key" to JsonPrimitive(key),
                "server" to JsonPrimitive(server),
                "tool" to JsonPrimitive(tool),
                "args" to args,
            ),
        )
        val resp = post("/v1/calls/begin", body, setOf(200, 409))
        fun str(name: String) = (resp[name] as? JsonPrimitive)?.contentOrNull
        return BeginResult(
            outcome = str("outcome") ?: throw EffectwardUnavailableException("malformed response: no outcome"),
            state = str("state"),
            rule = str("rule"),
            reason = str("reason"),
            result = resp["result"]?.takeUnless { it is JsonNull },
            error = str("error"),
        )
    }

    suspend fun complete(key: String, succeeded: Boolean, result: JsonElement?, error: String?) {
        val body = JsonObject(
            buildMap {
                put("key", JsonPrimitive(key))
                put("status", JsonPrimitive(if (succeeded) "succeeded" else "failed"))
                if (result != null) put("result", result)
                if (error != null) put("error", JsonPrimitive(error))
            },
        )
        post("/v1/calls/complete", body, setOf(200))
    }

    private suspend fun post(path: String, body: JsonObject, ok: Set<Int>): JsonObject =
        withContext(Dispatchers.IO) {
            val req = HttpRequest.newBuilder(URI.create(base + path))
                .timeout(timeout)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString()))
                .build()
            val resp = try {
                http.send(req, HttpResponse.BodyHandlers.ofString())
            } catch (e: java.io.IOException) {
                throw EffectwardUnavailableException("sidecar unreachable at $base: ${e.message}", e)
            }
            if (resp.statusCode() !in ok) {
                throw EffectwardUnavailableException("sidecar returned ${resp.statusCode()}: ${resp.body()}")
            }
            Json.parseToJsonElement(resp.body()).jsonObject
        }
}
