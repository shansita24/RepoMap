from langchain.agents import AgentExecutor, ConversationalChatAgent

from tools import fetch_notes_checked_tool, fetch_notes_tool

tools = [fetch_notes_tool, fetch_notes_checked_tool]

chat_agent = ConversationalChatAgent.from_llm_and_tools(llm=None, tools=tools)

executor = AgentExecutor.from_agent_and_tools(agent=chat_agent, tools=tools)
