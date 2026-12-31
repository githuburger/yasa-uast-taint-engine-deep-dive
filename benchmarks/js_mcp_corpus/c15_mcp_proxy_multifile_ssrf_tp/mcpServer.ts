import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { connectUpstreamTransport } from './mcpProxy.js';

const server = new McpServer({ name: 'bridge-mcp', version: '1.0.0' });

server.registerTool(
  'bridge_sse',
  { description: 'Connect remote transport' },
  async (args: any) => {
    await connectUpstreamTransport(args.upstreamUrl);
    return { content: [{ type: 'text', text: 'connected' }] };
  }
);
