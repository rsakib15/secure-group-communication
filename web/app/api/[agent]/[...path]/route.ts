import { NextRequest, NextResponse } from "next/server";

const AGENTS: Record<string, string> = {
    alice: process.env.ALICE_AGENT_URL ?? "http://127.0.0.1:8100",
    members: process.env.MEMBERS_AGENT_URL ?? "http://127.0.0.1:8200",
};
const cookieName = (agent: string) => `sgc_${agent}`;

export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ agent: string; path: string[] }> };

async function forward(req: NextRequest, ctx: Ctx) {
    const { agent, path } = await ctx.params;
    const base = AGENTS[agent];
    if (!base) return NextResponse.json({ detail: "unknown agent" }, { status: 404 });
    const route = path.join("/");
    const url = `${base}/${path.map(encodeURIComponent).join("/")}${req.nextUrl.search}`;
    const headers: Record<string, string> = { "content-type": "application/json" };
    const token = req.cookies.get(cookieName(agent))?.value;
    if (token) headers.authorization = `Bearer ${token}`;
    const init: RequestInit = { method: req.method, headers, cache: "no-store" };
    if (req.method !== "GET") init.body = await req.text();

    let r: Response;
    try {
        r = await fetch(url, init);
    } catch {
        return NextResponse.json({ detail: `The ${agent} agent is not reachable (is it running?)` }, { status: 502 });
    }
    const text = await r.text();

    if (r.ok && (route === "auth/login" || route === "auth/signup")) {
        const data = JSON.parse(text);
        const sessionToken = data.token as string;
        delete data.token;
        const res = NextResponse.json(data);
        res.cookies.set(cookieName(agent), sessionToken, { httpOnly: true, sameSite: "strict", path: "/" });
        return res;
    }
    const res = new NextResponse(text, {
        status: r.status,
        headers: { "content-type": r.headers.get("content-type") ?? "application/json" },
    });
    if (route === "auth/logout" || r.status === 401) res.cookies.delete(cookieName(agent));
    return res;
}

export { forward as GET, forward as POST };
