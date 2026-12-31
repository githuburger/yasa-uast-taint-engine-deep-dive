import { pullFeed, SyncSpec } from './client.js';

export async function syncController(req: any): Promise<number> {
  const spec: SyncSpec = {
    feedUri: req.body.remoteFeed,
    timeoutMs: 3000,
  };
  const res = await pullFeed(spec);
  return res.status;
}
