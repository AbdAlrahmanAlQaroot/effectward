import ai.koog.agents.core.tools.Tool
import ai.koog.agents.core.tools.ToolRegistry
import ai.koog.serialization.kotlinx.KotlinxSerializer
import ai.koog.serialization.typeToken
import dev.effectward.koog.EffectwardBlockedException
import dev.effectward.koog.EffectwardClient
import dev.effectward.koog.guarded
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.Serializable

@Serializable
data class PaymentArgs(val amount: Int, val to: String)

@Serializable
data class PaymentResult(val id: String)

class SendPayment : Tool<PaymentArgs, PaymentResult>(
    argsType = typeToken<PaymentArgs>(),
    resultType = typeToken<PaymentResult>(),
    name = "send_payment",
    description = "Sends a payment",
) {
    override suspend fun execute(args: PaymentArgs): PaymentResult = PaymentResult("pay-${args.amount}-${args.to}")
}

fun main() = runBlocking {
    val serializer = KotlinxSerializer()
    val client = EffectwardClient("http://127.0.0.1:8787")
    val registry = ToolRegistry { tool(SendPayment()) }.guarded(client, serializer, server = "billing")
    val tool = registry.getTool("send_payment")

    try {
        @Suppress("UNCHECKED_CAST")
        val guarded = tool as ai.koog.agents.core.tools.ToolBase<PaymentArgs, PaymentResult>
        println(guarded.execute(PaymentArgs(50, "acct-1"), ai.koog.agents.core.tools.ToolCallMetadata.EMPTY))
    } catch (e: EffectwardBlockedException) {
        println("blocked: ${e.message}")
    }
}
