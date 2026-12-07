"use client";

import { useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { Bubble, Button, Card, CheckList, formatCountdown, idleLabel, MemberTable, Notice, OnlineDot, StateMachine, StatusBadge, Tabs } from "@/components/ui";
import { api, type Me, type MemberRow, type Message, type PolicyResult, type ReconnectResult, useIdleLogout, usePoll } from "@/lib/api";

const TABS = ["Chat", "Members", "Access policy", "Security tests", "Activity log"];
const ATTACKS = [
    ["claim-level", "Claim a higher level (edit my credential)"],
    ["tamper", "Change one bit of a message"],
    ["impersonate", "Pretend to be another member"],
    ["replay", "Send my last message again"],
    ["old-key", "Use an old epoch key"],
];

export default function MemberApp() {
    const router = useRouter();
    const [tab, setTab] = useState("Chat");
    const { data: me, error, refresh } = usePoll<Me>("members/me", 1500);
    const [busy, setBusy] = useState(false);
    const [notice, setNotice] = useState<{ text: string; kind: "info" | "error" } | null>(null);

    const signedOut = useCallback(() => router.replace("/?reason=idle"), [router]);
    const secondsLeft = useIdleLogout("members", me?.idle_timeout ?? 300, signedOut);

    useEffect(() => {
        if (error?.status === 401) router.replace("/?reason=expired");
    }, [error, router]);

    async function logout() {
        await api("members/auth/logout", { reason: "logout" }).catch(() => undefined);
        router.replace("/?reason=logout");
    }

    async function reconnect() {
        setBusy(true);
        try {
            const r = await api<ReconnectResult>("members/me/reconnect", {});
            const passed = r.login.checks?.filter((c) => c.ok).length ?? 0;
            const next = r.phase === "ChatReady" ? "you can chat again."
                : r.phase === "Authenticated" ? "the new group key is on its way from Alice (a second or two)." : `now ${r.phase}.`;
            setNotice({ kind: "info", text: `Reconnected to epoch ${r.epoch}: ${passed} checks passed; ${next}` });
        } catch (e) {
            setNotice({ kind: "error", text: `Reconnect not possible: ${(e as Error).message}` });
        }
        setBusy(false);
        refresh();
    }

    if (!me) return <p className="text-slate-500">{error && error.status !== 401 ? error.message : "Loading…"}</p>;
    const ll = me.last_login;

    return (
        <div>
            <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
                <div>
                    <h1 className="flex items-center gap-3 text-2xl font-semibold">{me.handle} <StatusBadge status={me.status} /></h1>
                    <p className="text-xs text-slate-400">signed in as <span className="font-mono">{me.username}</span> (private, only you see this)</p>
                    <p className="mt-1 font-mono text-xs text-slate-500">
                        account {me.account_id.slice(0, 16)}… · key {me.fingerprint} · level {me.level ?? "-"}
                    </p>
                </div>
                <div className="flex flex-col items-end gap-2">
                    <div className="flex items-center gap-3">
                        {me.status === "approved" && <StateMachine phase={me.phase} />}
                        {me.status === "approved" && (
                            <Button kind={me.reconnect_needed || ["Disconnected", "Challenged"].includes(me.phase) ? "primary" : "secondary"}
                                disabled={busy} onClick={reconnect}
                                className={me.reconnect_needed && !busy ? "animate-pulse" : ""}>{busy ? "Reconnecting…" : "Reconnect"}</Button>
                        )}
                        <Button kind="secondary" onClick={logout}>Sign out</Button>
                    </div>
                    <p className="text-xs text-slate-500">
                        {me.status === "approved" && <>{me.auto_reconnect ? "auto-reconnect on" : "manual reconnect"} ·{" "}
                            group epoch {me.group_epoch ?? "-"} · {me.has_key ? "group key installed" : "waiting for group key"}
                            {ll?.checks && ` · last login: ${ll.checks.filter((c) => c.ok).length} checks passed`} · </>}
                        <span className={secondsLeft <= 60 ? "font-medium text-amber-700" : ""}>
                            auto sign-out after {idleLabel(me.idle_timeout)} idle{secondsLeft <= 60 ? ` (${formatCountdown(secondsLeft)})` : ""}
                        </span>
                    </p>
                </div>
            </div>
            {me.error && <Notice kind="error" text={`Background: ${me.error}`} />}
            {me.status === "approved" && me.reconnect_needed && !busy && (
                <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3">
                    <div className="text-sm text-amber-900">
                        <div className="font-semibold">{me.reconnect_needed.reason === "key_rotated" ? "New group key" : "Session ended"}</div>
                        {me.reconnect_needed.text}
                    </div>
                    <Button onClick={reconnect}>Reconnect now</Button>
                </div>
            )}
            {notice && <Notice kind={notice.kind} text={notice.text} />}

            {me.status === "pending" && <StatusCard title="Your request to join is pending" kind="warn"
                text="Alice has received your join request. As soon as she approves it, you'll be logged in to the group automatically and can start chatting. You can leave this page open." log={me.log} />}
            {me.status === "rejected" && <StatusCard title="Your request was rejected" kind="error"
                text="Alice did not approve your request to join the group." log={me.log} />}
            {me.status === "revoked" && <StatusCard title="You were removed from the group (revoked)" kind="error"
                text="Alice revoked your membership. You can no longer read new messages or send any. If Alice reinstates you, you'll be logged back in automatically." log={me.log} />}

            {me.status === "approved" && (
                <>
                    <Tabs tabs={TABS} active={tab} onChange={setTab} />
                    {tab === "Chat" && <Chat me={me} />}
                    {tab === "Members" && <Members />}
                    {tab === "Access policy" && <Policy level={me.level} />}
                    {tab === "Security tests" && <Attacks />}
                    {tab === "Activity log" && <Log log={me.log} />}
                </>
            )}
        </div>
    );
}

function StatusCard({ title, text, kind, log }: { title: string; text: string; kind: "warn" | "error"; log: string[] }) {
    return (
        <div className="grid gap-6 md:grid-cols-5">
            <Card className="md:col-span-2">
                <div className={`mb-2 text-lg font-semibold ${kind === "warn" ? "text-amber-700" : "text-red-600"}`}>{title}</div>
                <p className="text-sm text-slate-600">{text}</p>
            </Card>
            <div className="md:col-span-3"><Log log={log} /></div>
        </div>
    );
}

function Log({ log }: { log: string[] }) {
    return (
        <Card title="Activity log">
            <pre className="max-h-[460px] overflow-auto whitespace-pre-wrap text-xs leading-relaxed text-slate-700">
                {[...log].reverse().join("\n") || "—"}
            </pre>
        </Card>
    );
}

function Chat({ me }: { me: Me }) {
    const { data: messages, refresh } = usePoll<Message[]>("members/me/messages", 1000);
    const { data: roster } = usePoll<{ members: MemberRow[] }>("members/me/members", 3000);
    const [text, setText] = useState("");
    const [err, setErr] = useState<string | null>(null);
    const box = useRef<HTMLDivElement>(null);
    const ready = me.phase === "ChatReady";
    useEffect(() => {
        if (box.current) box.current.scrollTop = box.current.scrollHeight;
    }, [messages?.length]);

    async function send(e: React.FormEvent) {
        e.preventDefault();
        if (!text.trim()) return;
        try {
            await api("members/me/messages", { text });
            setText("");
            setErr(null);
            refresh();
        } catch (ex) {
            setErr((ex as Error).message);
        }
    }

    const active = (roster?.members ?? []).filter((m) => m.status === "active");
    return (
        <div className="grid gap-6 md:grid-cols-4">
            <Card className="md:col-span-3">
                <div ref={box} className="h-[440px] overflow-y-auto rounded-lg bg-slate-50 p-4">
                    {messages?.length === 0 && <p className="mt-24 text-center text-sm text-slate-400">No messages yet.</p>}
                    {messages?.map((m) => <Bubble key={`${m.seq}-${m.index}`} m={m} />)}
                </div>
                <form onSubmit={send} className="mt-4 flex gap-2">
                    <input value={text} onChange={(e) => setText(e.target.value)} disabled={!ready}
                        placeholder={ready ? "Write a message — encrypted and signed before it leaves your agent"
                            : me.reconnect_needed ? "Click Reconnect to continue chatting" : `Connecting to the group (${me.phase})…`}
                        className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:bg-slate-100" />
                    <Button type="submit" disabled={!ready || !text.trim()}>Send</Button>
                </form>
                <p className="mt-2 text-xs text-slate-500">
                    {err ? <span className="text-red-600">{err}</span> : ready && `Epoch ${me.epoch} · next message counter ${me.next_counter}`}
                </p>
            </Card>
            <Card title={`Online (${active.filter((m) => m.online).length})`}>
                <ul className="space-y-2 text-sm">
                    {active.sort((a, b) => Number(!!b.online) - Number(!!a.online)).map((m) => (
                        <li key={m.account_id} className="flex items-center gap-2">
                            <OnlineDot online={m.online} />
                            <span className={m.online ? "text-slate-800" : "text-slate-400"}>{m.handle}{m.me ? " (you)" : ""}</span>
                        </li>
                    ))}
                </ul>
                <p className="mt-4 text-xs text-slate-400">From signed, encrypted “logged in / logged out” notices. The relay can&apos;t see who is online.</p>
            </Card>
        </div>
    );
}

function Members() {
    const { data } = usePoll<{ epoch: number | null; hash?: string; prev_hash?: string; members: MemberRow[] }>("members/me/members", 3000);
    return (
        <Card title={data?.epoch ? `Signed member list — epoch ${data.epoch}` : "Signed member list"}>
            {data?.hash && (
                <p className="mb-3 font-mono text-xs text-slate-500">
                    state hash {data.hash.slice(0, 20)}… · previous {data.prev_hash?.slice(0, 20)}… (verified hash chain, signed by Alice)
                </p>
            )}
            <MemberTable rows={data?.members ?? []} />
        </Card>
    );
}

function Policy({ level }: { level: number | null }) {
    const [t, setT] = useState(2);
    const [busy, setBusy] = useState(false);
    const [result, setResult] = useState<PolicyResult | null>(null);
    const [err, setErr] = useState<string | null>(null);
    async function run() {
        setBusy(true);
        setErr(null);
        try {
            setResult(await api<PolicyResult>("members/me/policy-check", { threshold: t }));
        } catch (e) {
            setErr((e as Error).message);
        }
        setBusy(false);
    }
    return (
        <div className="grid gap-6 md:grid-cols-5">
            <Card title="Check “my level ≥ t”" className="md:col-span-2">
                <p className="mb-4 text-sm text-slate-500">
                    The relay reads the level from your credential (signed by Alice, so it can&apos;t be changed) and compares it
                    with the threshold t in Alice&apos;s signed policy. Your issued level is {level ?? "?"}.
                </p>
                <div className="mb-4 flex gap-2 text-sm">
                    <span className="py-1.5 text-slate-600">Threshold t:</span>
                    {[2, 3].map((v) => (
                        <button key={v} onClick={() => setT(v)} className={`rounded-md px-3 py-1.5 ${t === v ? "bg-blue-600 text-white" : "bg-slate-100"}`}>{v}</button>
                    ))}
                </div>
                <Button onClick={run} disabled={busy}>{busy ? "Checking…" : "Run check"}</Button>
            </Card>
            <Card title="Result" className="md:col-span-3">
                {err && <Notice kind="error" text={err} />}
                {!result && !err && <p className="text-sm text-slate-400">Run a check to see all five login checks.</p>}
                {result && (
                    <div className="space-y-3">
                        <div className={`text-lg font-semibold ${result.relay.accepted ? "text-green-700" : "text-red-600"}`}>
                            {result.relay.accepted ? "ACCEPTED" : "REJECTED"}
                        </div>
                        <CheckList checks={result.relay.checks} />
                    </div>
                )}
            </Card>
        </div>
    );
}

function Attacks() {
    const [log, setLog] = useState<string[]>([]);
    async function run(kind: string) {
        try {
            const r = await api<{ result: string }>("members/me/attack", { kind });
            setLog((l) => [r.result, ...l]);
        } catch (e) {
            setLog((l) => [`${kind}: ${(e as Error).message}`, ...l]);
        }
    }
    return (
        <div className="grid gap-6 md:grid-cols-5">
            <Card title="Send a malicious request" className="md:col-span-2">
                <p className="mb-4 text-sm text-slate-500">Each one must be refused.</p>
                <div className="flex flex-col gap-2">
                    {ATTACKS.map(([k, l]) => <Button key={k} kind="secondary" onClick={() => run(k)}>{l}</Button>)}
                </div>
            </Card>
            <Card title="Relay responses" className="md:col-span-3">
                {log.length === 0 ? <p className="text-sm text-slate-400">Nothing yet.</p> : (
                    <ul className="space-y-2 font-mono text-sm">
                        {log.map((l, i) => (
                            <li key={i} className={l.includes("REFUSED") || l.includes("duplicate=True") ? "text-green-700" : "text-slate-600"}>{l}</li>
                        ))}
                    </ul>
                )}
            </Card>
        </div>
    );
}
