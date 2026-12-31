import * as fs from 'fs';

interface RequestEnvelope {
  userNote: string;
  configPath: string;
}

export function loadDefaultSettings(req: any): string {
  const env: RequestEnvelope = {
    userNote: req.body.note,
    configPath: '/etc/service/default-settings.json',
  };
  return fs.readFileSync(env.configPath, 'utf8');
}
