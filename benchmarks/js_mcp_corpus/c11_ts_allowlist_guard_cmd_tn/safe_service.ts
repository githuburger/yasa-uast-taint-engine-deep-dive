import { execSync } from 'child_process';

export function runAllowedAction(req: any): string {
  const requested = String(req.query.action);
  let chosenCmd = 'git status --short';
  if (requested === 'branch') {
    chosenCmd = 'git branch --show-current';
  }
  return execSync(chosenCmd).toString();
}
