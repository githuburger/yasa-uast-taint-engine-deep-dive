import axios from 'axios';

function withTracing(fn: (target: string) => Promise<any>) {
  return async (urlArg: string) => {
    return await fn(urlArg);
  };
}

export async function tracedWebhook(req: any): Promise<void> {
  const runner = withTracing((u: string) => axios.get(u));
  await runner(req.body.targetUrl);
}
