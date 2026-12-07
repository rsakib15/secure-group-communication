import { cookies } from "next/headers";

export const AGENTS: Record<string, string> = {
    alice: process.env.ALICE_AGENT_URL ?? "http://127.0.0.1:8100",
    members: process.env.MEMBERS_AGENT_URL ?? "http://127.0.0.1:8200",
};

export async function isSignedIn(agent: "alice" | "members"): Promise<boolean> {
    const token = (await cookies()).get(`sgc_${agent}`)?.value;
    if (!token) return false;
    try {
        const r = await fetch(`${AGENTS[agent]}/auth/session`, {
            headers: { authorization: `Bearer ${token}` }, cache: "no-store", signal: AbortSignal.timeout(3000),
        });
        return r.ok;
    } catch {
        return false;
    }
}
