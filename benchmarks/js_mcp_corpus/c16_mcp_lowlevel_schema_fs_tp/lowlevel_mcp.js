const fs = require('fs');
const { Server } = require('@modelcontextprotocol/sdk/server/index.js');
const { CallToolRequestSchema } = require('@modelcontextprotocol/sdk/types.js');

const server = new Server({ name: 'notes-mcp', version: '1.0.0' }, { capabilities: { tools: {} } });

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const noteFile = request.params.arguments.filePath;
  const body = fs.readFileSync(noteFile, 'utf8');
  return { content: [{ type: 'text', text: body }] };
});
