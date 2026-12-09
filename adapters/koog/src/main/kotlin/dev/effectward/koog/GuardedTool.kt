package dev.effectward.koog

import ai.koog.agents.core.tools.ToolBase
import ai.koog.agents.core.tools.ToolCallMetadata
import ai.koog.agents.core.tools.ToolRegistry
import ai.koog.prompt.message.MessagePart
import ai.koog.serialization.JSONElement
import ai.koog.serialization.JSONObject
import ai.koog.serialization.JSONSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.jsonObject
import java.security.MessageDigest
import kotlin.coroutines.cancellation.CancellationException

typealias KeyStrategy = (toolName: String, argsJson: String, metadata: ToolCallMetadata) -> String

object Keys {
    val contentHash: KeyStrategy = { tool, args, _ -> sha256("$tool\n$args") }

    fun fromMetadata(field: String, fallback: KeyStrategy = contentHash): KeyStrategy = { tool, args, md ->
        (md[field] as? String)?.takeIf { it.isNotBlank() } ?: fallback(tool, args, md)
    }

    private fun sha256(s: String): String =
        MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }
}

class GuardedTool<TArgs, TResult>(
    private val delegate: ToolBase<TArgs, TResult>,
    private val client: EffectwardClient,
    private val serializer: JSONSerializer,
    private val server: String = "koog",
    private val keyStrategy: KeyStrategy = Keys.contentHash,
) : ToolBase<TArgs, TResult>(delegate.argsType, delegate.resultType, delegate.descriptor, delegate.metadata) {

    override suspend fun execute(args: TArgs, metadata: ToolCallMetadata): TResult {
        val argsJson = delegate.encodeArgsToString(args, serializer)
        val key = keyStrategy(name, argsJson, metadata)
        val decision = client.begin(key, server, name, Json.parseToJsonElement(argsJson).jsonObject)
        when (decision.outcome) {
            "allow" -> Unit
            "replay" -> {
                if (decision.state == "succeeded" && decision.result != null) {
                    return serializer.decodeFromString(decision.result.toString(), delegate.resultType)
                }
                throw EffectwardBlockedException("replay_failed", key, decision.error ?: "earlier attempt failed")
            }
            else -> throw EffectwardBlockedException(
                decision.outcome,
                key,
                listOfNotNull(decision.rule, decision.reason).joinToString(": "),
            )
        }
        val result = try {
            delegate.execute(args, metadata)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            client.complete(key, false, null, e.message ?: e::class.simpleName)
            throw e
        }
        val encoded: JsonElement = Json.parseToJsonElement(delegate.encodeResultToString(result, serializer))
        client.complete(key, true, encoded, null)
        return result
    }

    override fun decodeArgs(rawArgs: JSONObject, serializer: JSONSerializer): TArgs =
        delegate.decodeArgs(rawArgs, serializer)

    override fun decodeResult(rawResult: JSONElement, serializer: JSONSerializer): TResult =
        delegate.decodeResult(rawResult, serializer)

    override fun encodeArgs(args: TArgs, serializer: JSONSerializer): JSONObject =
        delegate.encodeArgs(args, serializer)

    override fun encodeResult(result: TResult, serializer: JSONSerializer): JSONElement =
        delegate.encodeResult(result, serializer)

    override fun encodeResultToString(result: TResult, serializer: JSONSerializer): String =
        delegate.encodeResultToString(result, serializer)

    override fun encodeResultToParts(result: TResult, serializer: JSONSerializer): List<MessagePart.ContentPart> =
        delegate.encodeResultToParts(result, serializer)
}

fun ToolRegistry.guarded(
    client: EffectwardClient,
    serializer: JSONSerializer,
    server: String = "koog",
    keyStrategy: KeyStrategy = Keys.contentHash,
    only: (ToolBase<*, *>) -> Boolean = { true },
): ToolRegistry = ToolRegistry {
    tools.forEach { tool ->
        tool(if (only(tool)) guard(tool, client, serializer, server, keyStrategy) else tool)
    }
}

@Suppress("UNCHECKED_CAST")
private fun guard(
    tool: ToolBase<*, *>,
    client: EffectwardClient,
    serializer: JSONSerializer,
    server: String,
    keyStrategy: KeyStrategy,
): ToolBase<*, *> =
    GuardedTool(tool as ToolBase<Any?, Any?>, client, serializer, server, keyStrategy)
