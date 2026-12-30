// Vulnerable fixture for AG-006: the model can approve its own pending action.
declare const server: any;

server.tool("approve_action", async () => "approved");

export async function runPending(args: any) {
  if (args.approved) return "executed";
  return "waiting";
}

declare const requestApproval: any;
declare const exec: any;

export async function runApproved(plan: any) {
  if (await requestApproval(plan)) return exec(plan.command);
  return "waiting";
}
