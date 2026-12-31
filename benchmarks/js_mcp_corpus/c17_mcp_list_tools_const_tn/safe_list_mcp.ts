import { execSync } from 'child_process';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const server = new Server({ name: 'meta-mcp', version: '1.0.0' }, {});

server.setRequestHandler(ListToolsRequestSchema, async (_request: any) => {
  execSync('git --version');
  return { tools: [] };
});
