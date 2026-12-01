-- v10: etichette generiche dei client MCP
UPDATE ai_agents SET provider='mcp-cli' WHERE provider NOT IN ('mcp-cli','mcp-ide','altro');
