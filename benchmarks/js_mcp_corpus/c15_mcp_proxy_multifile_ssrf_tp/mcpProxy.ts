export async function connectUpstreamTransport(sseUrl: string): Promise<Response> {
  return await fetch(sseUrl);
}
