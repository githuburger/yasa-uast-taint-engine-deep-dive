import { exec } from 'child_process';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';

const server = new McpServer({ name: 'repo-helper-mcp', version: '1.0.0' });

function buildInspectCli(branchRef: string): string {
  return 'git log -n 1 ' + branchRef;
}

server.tool(
  'inspect_branch',
  { branchRef: 'string' },
  async ({ branchRef }: { branchRef: string }) => {
    const cli = buildInspectCli(branchRef);
    exec(cli);
    return { content: [{ type: 'text', text: 'queued' }] };
  }
);
