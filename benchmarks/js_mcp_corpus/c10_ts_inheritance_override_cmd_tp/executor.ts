import { execSync } from 'child_process';

class BaseAuditExecutor {
  protected compose(targetScope: string): string {
    return 'audit-cli --scope ' + targetScope;
  }
}

class WorkspaceAuditExecutor extends BaseAuditExecutor {
  public executeScope(scopeArg: string): Buffer {
    const cli = this.compose(scopeArg);
    return execSync(cli);
  }
}

export function runAuditEndpoint(req: any): Buffer {
  const runner = new WorkspaceAuditExecutor();
  return runner.executeScope(req.params.scope);
}
