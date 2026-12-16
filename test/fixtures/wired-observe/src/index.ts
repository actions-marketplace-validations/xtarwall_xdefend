import { createLiveGuard } from "@xtarwall/xdefend";

let guard: ReturnType<typeof createLiveGuard> | undefined;

export default {
  fetch(request: Request, env: unknown, ctx: ExecutionContext): Promise<Response> {
    guard ??= createLiveGuard({ workerInspectBody: false });
    return guard.worker(handle)(request, env, ctx);
  },
};

async function handle(request: Request): Promise<Response> {
  return new Response(`hello ${new URL(request.url).pathname}`);
}
