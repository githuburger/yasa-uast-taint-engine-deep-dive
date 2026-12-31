import { exec } from 'child_process';

export function invokeTaskRunner(profileName: string): void {
  exec('task-runner --profile ' + profileName);
}
