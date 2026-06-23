import asyncio
from pathlib import Path

from nanobot.bus.queue import MessageBus
from nanobot.bus.events import InboundMessage
from nanobot.agent.loop import AgentLoop
from nanobot.providers.hf_provider import HuggingFaceProvider  # 本地模型

MODEL_PATH = Path(r"D:\hf_cache\Qwen2.5-7B-Instruct")

provider = HuggingFaceProvider(
    model_path=MODEL_PATH,
    tokenizer_path=MODEL_PATH,
    device="cuda"
)

bus = MessageBus()

agent = AgentLoop(
    bus=bus,
    provider=provider,
    workspace=Path("./workspace"),
    model=MODEL_PATH,
)


async def send_message():
    await bus.publish_inbound(
        InboundMessage(
            channel="cli",
            sender_id="user",
            chat_id="direct",
            content="帮我分析上海最近的咖啡店推荐"
        )
    )


async def consume_output():
    while True:
        try:
            out = await asyncio.wait_for(bus.consume_outbound(), timeout=30)
            print("\n=== Agent 输出 ===")
            print(out.content)
        except asyncio.TimeoutError:
            break


async def main():
    print(f"🚀 启动 AgentLoop，模型: {MODEL_PATH}")

    task = asyncio.create_task(agent.run())
    await asyncio.sleep(1)

    await send_message()
    await consume_output()

    agent.stop()
    await asyncio.sleep(1)
    task.cancel()


if __name__ == "__main__":
    asyncio.run(main())