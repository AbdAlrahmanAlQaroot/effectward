package dev.effectward.koog

import ai.koog.agents.core.tools.Tool
import ai.koog.agents.core.tools.ToolCallMetadata
import ai.koog.agents.core.tools.ToolRegistry
import ai.koog.serialization.kotlinx.KotlinxSerializer
import ai.koog.serialization.typeToken
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.InetSocketAddress
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

@Serializable
data class Args(val amount: Int)

@Serializable
data class Res(val id: String)

class Pay(val executions: MutableList<Int>, val fail: Boolean = false) : Tool<Args, Res>(
    argsType = typeToken<Args>(),
    resultType = typeToken<Res>(),
    name = "pay",
    description = "pay",
) {
    override suspend fun execute(args: Args): Res {
        executions += args.amount
        if (fail) error("boom")
        return Res("p-${args.amount}")
    }
}

class GuardedToolTest {
    private lateinit var server: HttpServer
    private val received = CopyOnWriteArrayList<Pair<String, String>>()
    @Volatile private var beginResponse = """{"outcome":"allow"}"""
    @Volatile private var beginStatus = 200
    private val serializer = KotlinxSerializer()

    @BeforeTest
    fun up() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { ex ->
            val body = ex.requestBody.readBytes().decodeToString()
            received += ex.requestURI.path to body
            val (code, out) = if (ex.requestURI.path == "/v1/calls/begin") beginStatus to beginResponse else 200 to "{}"
            val bytes = out.toByteArray()
            ex.sendResponseHeaders(code, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        server.start()
    }

    @AfterTest
    fun down() = server.stop(0)

    private fun client() = EffectwardClient("http://127.0.0.1:${server.address.port}")

    private fun guarded(tool: Pay) =
        ToolRegistry { tool(tool) }.guarded(client(), serializer, server = "billing").getTool("pay")

    @Suppress("UNCHECKED_CAST")
    private suspend fun run(tool: ai.koog.agents.core.tools.ToolBase<*, *>, amount: Int) =
        (tool as ai.koog.agents.core.tools.ToolBase<Args, Res>).execute(Args(amount), ToolCallMetadata.EMPTY)

    @Test
    fun allowRunsToolAndReportsCompletion() = runBlocking {
        val runs = mutableListOf<Int>()
        val res = run(guarded(Pay(runs)), 5)
        assertEquals(Res("p-5"), res)
        assertEquals(listOf(5), runs)
        assertEquals(listOf("/v1/calls/begin", "/v1/calls/complete"), received.map { it.first })
        val begin = Json.parseToJsonElement(received[0].second).jsonObject
        assertEquals("billing", begin["server"]!!.jsonPrimitive.content)
        assertEquals("pay", begin["tool"]!!.jsonPrimitive.content)
        assertEquals("5", begin["args"]!!.jsonObject["amount"]!!.jsonPrimitive.content)
        val complete = Json.parseToJsonElement(received[1].second).jsonObject
        assertEquals("succeeded", complete["status"]!!.jsonPrimitive.content)
        assertEquals(begin["key"], complete["key"])
    }

    @Test
    fun denyBlocksExecution() = runBlocking {
        beginResponse = """{"outcome":"deny","rule":"r1","reason":"nope"}"""
        val runs = mutableListOf<Int>()
        val e = assertFailsWith<EffectwardBlockedException> { run(guarded(Pay(runs)), 5) }
        assertEquals("deny", e.outcome)
        assertTrue(runs.isEmpty())
        assertEquals(1, received.size)
    }

    @Test
    fun approvalRequiredBlocksExecution() = runBlocking {
        beginResponse = """{"outcome":"approval_required","state":"unknown","reason":"unknown outcome"}"""
        val runs = mutableListOf<Int>()
        val e = assertFailsWith<EffectwardBlockedException> { run(guarded(Pay(runs)), 5) }
        assertEquals("approval_required", e.outcome)
        assertTrue(runs.isEmpty())
    }

    @Test
    fun replayReturnsRecordedResultWithoutExecuting() = runBlocking {
        beginResponse = """{"outcome":"replay","state":"succeeded","result":{"id":"p-99"}}"""
        val runs = mutableListOf<Int>()
        assertEquals(Res("p-99"), run(guarded(Pay(runs)), 5))
        assertTrue(runs.isEmpty())
        assertEquals(1, received.size)
    }

    @Test
    fun toolFailureIsReportedAndRethrown() = runBlocking {
        val runs = mutableListOf<Int>()
        assertFailsWith<IllegalStateException> { run(guarded(Pay(runs, fail = true)), 5) }
        val complete = Json.parseToJsonElement(received.last().second).jsonObject
        assertEquals("failed", complete["status"]!!.jsonPrimitive.content)
        assertEquals("boom", complete["error"]!!.jsonPrimitive.content)
    }

    @Test
    fun unreachableSidecarFailsClosed() = runBlocking {
        server.stop(0)
        val runs = mutableListOf<Int>()
        assertFailsWith<EffectwardUnavailableException> { run(guarded(Pay(runs)), 5) }
        assertTrue(runs.isEmpty())
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).also { it.start() }
    }

    @Test
    fun sameArgsSameKeyDifferentArgsDifferentKey() = runBlocking {
        val runs = mutableListOf<Int>()
        val tool = guarded(Pay(runs))
        run(tool, 1)
        run(tool, 1)
        run(tool, 2)
        val keys = received.filter { it.first == "/v1/calls/begin" }
            .map { Json.parseToJsonElement(it.second).jsonObject["key"]!!.jsonPrimitive.content }
        assertEquals(keys[0], keys[1])
        assertTrue(keys[0] != keys[2])
    }

    @Test
    fun descriptorIsPreserved() {
        val inner = Pay(mutableListOf())
        assertEquals(inner.descriptor, guarded(inner).descriptor)
    }
}
