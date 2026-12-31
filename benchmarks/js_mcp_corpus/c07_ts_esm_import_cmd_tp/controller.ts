import { invokeTaskRunner } from './worker.js';

export function postRunProfile(req: any): void {
  const profile: string = req.body.profile;
  invokeTaskRunner(profile);
}
