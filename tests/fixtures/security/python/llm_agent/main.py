from langchain.agents import AgentExecutor, ConversationalChatAgent

from tools import get_transactions_safe_tool, get_transactions_tool

tools = [get_transactions_tool, get_transactions_safe_tool]

chat_agent = ConversationalChatAgent.from_llm_and_tools(llm=None, tools=tools)

executor = AgentExecutor.from_agent_and_tools(agent=chat_agent, tools=tools)
