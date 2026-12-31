export interface SyncSpec {
  feedUri: string;
  timeoutMs: number;
}

export async function pullFeed(spec: SyncSpec): Promise<Response> {
  return await fetch(spec.feedUri);
}
