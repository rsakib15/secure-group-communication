"use client";

import { useCallback, useState } from "react";
import { Bubble, Button, Card, formatCountdown, idleLabel, Notice, StatusBadge, Tabs } from "@/components/ui";
import { type AdminStatus, api, type Message, useIdleLogout, usePoll } from "@/lib/api";

const TABS = ["Overview", "Registrations", "Members", "Moderation", "Key deliveries"];

export default function AdminApp({ initiallySignedIn }: { initiallySignedIn: boolean }) {
    const { data, error, refresh } = usePoll<AdminStatus>("alice/status", 1500);
    const [signedOutReason, setSignedOutReason] = useState<string | null>(null);
    const [signedIn, setSignedIn] = useState(initiallySignedIn);
    if (!signedIn || error?.status === 401 || signedOutReason) {
        return <AdminLogin reason={signedOutReason} onSignedIn={() => { setSignedOutReason(null); setSignedIn(true); refresh(); }} />;
    }
    if (error && !data) return <Notice kind="error" text={error.message} />;
    if (!data) return <p className="text-slate-500">Loading…</p>;
    return <Console s={data} refresh={refresh} onSignedOut={setSignedOutReason} />;
}

function AdminLogin({ reason, onSignedIn }: { reason: string | null; onSignedIn: () => void }) {
    const [password, setPassword] = useState("");
    const [err, setErr] = useState<string | null>(null);
    async function submit(e: React.FormEvent) {
        e.preventDefault();
        try {
            await api("alice/auth/login", { password });
            onSignedIn();
        } catch (ex) {
            setErr((ex as Error).message);
        }
    }
    return (
        <div className="mx-auto max-w-md">
            <h1 className="mb-1 text-2xl font-semibold">Alice · administrator</h1>
            <p className="mb-6 text-sm text-slate-500">Sign in to manage the group. The password is checked against a salted scrypt hash.</p>
            {reason === "idle" && <Notice kind="warn" text="You were signed out after 5 minutes without activity." />}
            {reason === "logout" && <Notice kind="info" text="You signed out." />}
            {err && <Notice kind="error" text={err} />}
            <Card>
                <form onSubmit={submit} className="space-y-3">
                    <input type="password" autoComplete="current-password" placeholder="Administrator password" value={password}
                        onChange={(e) => setPassword(e.target.value)} className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm" />
                    <Button type="submit" disabled={!password}>Sign in</Button>
                </form>
            </Card>
        </div>
    );
}

function Console({ s, refresh, onSignedOut }: { s: AdminStatus; refresh: () => void; onSignedOut: (r: string) => void }) {
    const [tab, setTab] = useState("Overview");
    const idle = useCallback(() => onSignedOut("idle"), [onSignedOut]);
    const secondsLeft = useIdleLogout("alice", s.idle_timeout ?? 300, idle);
    const [busy, setBusy] = useState(false);
    const [notice, setNotice] = useState<{ text: string; kind: "info" | "error" } | null>(null);

    async function act(path: string, body: unknown, done: string) {
        setBusy(true);
        try {
            const r = await api<{ epoch: number }>(`alice/${path}`, body);
            setNotice({ text: `${done} — epoch ${r.epoch} is now active with a fresh group key.`, kind: "info" });
            refresh();
        } catch (e) {
            setNotice({ text: (e as Error).message, kind: "error" });
        }
        setBusy(false);
    }

    async function logout() {
        await api("alice/auth/logout", {}).catch(() => undefined);
        onSignedOut("logout");
    }

    const active = s.members.filter((m) => m.status === "active").length;

    return (
        <div>
            <div className="mb-6 flex items-start justify-between">
                <div>
                    <h1 className="text-2xl font-semibold">Alice · administrator</h1>
                    <p className="mt-1 font-mono text-xs text-slate-500">
                        admin key {s.fingerprint} · group {s.group_id.slice(0, 16)}… · {s.connected ? "connected to relay" : "connecting…"}
                    </p>
                </div>
                <div className="text-right">
                    <Button kind="secondary" onClick={logout}>Sign out</Button>
                    <p className={`mt-1 text-xs ${secondsLeft <= 60 ? "font-medium text-amber-700" : "text-slate-500"}`}>
                        auto sign-out after {idleLabel(s.idle_timeout ?? 300)} idle{secondsLeft <= 60 ? ` (${formatCountdown(secondsLeft)})` : ""}
                    </p>
                </div>
            </div>
            {s.error && <Notice kind="error" text={`Background: ${s.error}`} />}
            {notice && <Notice kind={notice.kind} text={notice.text} />}
            <Tabs tabs={TABS.map((t) => (t === "Registrations" && s.pending.length ? `${t} (${s.pending.length})` : t))}
                active={tab.startsWith("Registrations") && s.pending.length ? `Registrations (${s.pending.length})` : tab}
                onChange={(t) => setTab(t.replace(/ \(\d+\)$/, ""))} />

            {tab === "Overview" && (
                <div className="space-y-6">
                    <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
                        {[["Active epoch", s.epoch ?? "-"], ["Active members", active], ["Pending requests", s.pending.length],
                        ["Key packages sent", s.keys_sent]].map(([l, v]) => (
                            <Card key={l as string}><div className="text-sm text-slate-500">{l}</div><div className="text-3xl font-semibold">{v}</div></Card>
                        ))}
                    </div>
                    <Card title="Activity log">
                        <pre className="max-h-[380px] overflow-auto text-xs leading-relaxed text-slate-700">{[...s.log].reverse().join("\n") || "—"}</pre>
                    </Card>
                </div>
            )}
            {tab === "Registrations" && <Registrations s={s} busy={busy} act={act} />}
            {tab === "Members" && <Members s={s} busy={busy} act={act} />}
            {tab === "Moderation" && <Moderation busy={busy} act={act} />}
            {tab === "Key deliveries" && (
                <Card title="Sealed key packages (the relay forwards them but cannot open them)">
                    <table className="w-full text-left text-sm">
                        <thead className="text-xs uppercase text-slate-500"><tr><th className="py-2">Member</th><th>Epoch</th><th>Missed epochs included</th><th>Delivered</th><th>Acknowledged</th></tr></thead>
                        <tbody className="divide-y divide-slate-100">
                            {[...s.deliveries].reverse().map((d) => (
                                <tr key={d.request_id}><td className="py-2">{d.handle}</td><td>{d.epoch}</td><td>{d.catch_up || "—"}</td>
                                    <td>{d.delivered ? "yes" : "waiting"}</td><td>{d.acknowledged ? "yes" : "—"}</td></tr>
                            ))}
                        </tbody>
                    </table>
                </Card>
            )}
        </div>
    );
}

type Act = (path: string, body: unknown, done: string) => Promise<void>;

function Registrations({ s, busy, act }: { s: AdminStatus; busy: boolean; act: Act }) {
    const [level, setLevel] = useState<Record<string, number>>({});
    return (
        <Card title="Pending registrations">
            {s.pending.length === 0 ? <p className="text-sm text-slate-400">No pending requests.</p> : (
                <table className="w-full text-left text-sm">
                    <thead className="text-xs uppercase text-slate-500"><tr><th className="py-2">Pseudonym</th><th>Note</th><th>Key fingerprint</th><th>Level</th><th></th></tr></thead>
                    <tbody className="divide-y divide-slate-100">
                        {s.pending.map((p) => (
                            <tr key={p.account_id}>
                                <td className="py-3 font-medium">{p.handle}</td><td className="text-slate-500">{p.note || "—"}</td>
                                <td className="font-mono text-xs">{p.fingerprint}</td>
                                <td>
                                    <select value={level[p.account_id] ?? 1} onChange={(e) => setLevel({ ...level, [p.account_id]: +e.target.value })}
                                        className="rounded border border-slate-300 px-2 py-1">{[1, 2, 3].map((l) => <option key={l}>{l}</option>)}</select>
                                </td>
                                <td className="space-x-2 text-right">
                                    <Button disabled={busy} onClick={() => act("approve", { account_ids: [p.account_id], level: level[p.account_id] ?? 1 },
                                        `Approved ${p.handle} at level ${level[p.account_id] ?? 1}`)}>Approve</Button>
                                    <Button kind="secondary" disabled={busy} onClick={() => act("reject", { account_id: p.account_id }, `Rejected ${p.handle}`)}>Reject</Button>
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            )}
        </Card>
    );
}

function Members({ s, busy, act }: { s: AdminStatus; busy: boolean; act: Act }) {
    return (
        <Card title={`Signed member list — epoch ${s.epoch}`}>
            <div className="mb-4 flex justify-end">
                <Button kind="secondary" disabled={busy} onClick={() => act("rotate", {}, "Group key rotated")}>Rotate group key</Button>
            </div>
            <table className="w-full text-left text-sm">
                <thead className="text-xs uppercase text-slate-500"><tr><th className="py-2">Pseudonym</th><th>Level</th><th>Serial</th><th>Status</th><th>Key fingerprint</th><th></th></tr></thead>
                <tbody className="divide-y divide-slate-100">
                    {s.members.map((m) => (
                        <tr key={m.account_id} className={m.status === "revoked" ? "text-red-600" : ""}>
                            <td className="py-3 font-medium">{m.handle}</td><td>{m.level}</td><td>{m.serial}</td>
                            <td><StatusBadge status={m.status} /></td><td className="font-mono text-xs">{m.fingerprint}</td>
                            <td className="space-x-2 text-right">
                                {m.status === "active" && (
                                    <>
                                        <select defaultValue="" disabled={busy} className="rounded border border-slate-300 px-2 py-1.5 text-sm"
                                            onChange={(e) => { if (e.target.value) act("level", { account_id: m.account_id, level: +e.target.value }, `${m.handle} is now level ${e.target.value}`); e.target.value = ""; }}>
                                            <option value="">Change level…</option>
                                            {[1, 2, 3].filter((l) => l !== m.level).map((l) => <option key={l} value={l}>level {l}</option>)}
                                        </select>
                                        <Button kind="danger" disabled={busy} onClick={() => confirm(`Revoke ${m.handle}?`) &&
                                            act("revoke", { account_id: m.account_id }, `Revoked ${m.handle}`)}>Revoke</Button>
                                    </>
                                )}
                                {m.status === "revoked" && <Reinstate m={m} busy={busy} act={act} />}
                            </td>
                        </tr>
                    ))}
                </tbody>
            </table>
        </Card>
    );
}

function Reinstate({ m, busy, act }: { m: AdminStatus["members"][number]; busy: boolean; act: Act }) {
    const [level, setLevel] = useState(m.level);
    return (
        <span className="inline-flex items-center gap-2">
            <select value={level} disabled={busy} onChange={(e) => setLevel(+e.target.value)}
                className="rounded border border-slate-300 px-2 py-1.5 text-sm text-slate-700">
                {[1, 2, 3].map((l) => <option key={l} value={l}>level {l}</option>)}
            </select>
            <Button disabled={busy} onClick={() => confirm(`Reinstate ${m.handle} at level ${level}? They get a new credential and the next `
                + `epoch key, but not the keys of the epochs while they were removed.`) &&
                act("reinstate", { account_id: m.account_id, level }, `Reinstated ${m.handle} at level ${level}`)}>Reinstate</Button>
        </span>
    );
}

function Moderation({ busy, act }: { busy: boolean; act: Act }) {
    const { data: messages } = usePoll<Message[]>("alice/messages", 1500);
    return (
        <Card title="All group messages (Alice holds every epoch key)">
            <p className="mb-3 text-sm text-slate-500">Each message is verified against the sender&apos;s signing key. Click a message to revoke its sender.</p>
            <div className="h-[440px] overflow-y-auto rounded-lg bg-slate-50 p-4">
                {messages?.length === 0 && <p className="mt-24 text-center text-sm text-slate-400">No messages yet.</p>}
                {messages?.map((m) => (
                    <Bubble key={m.seq} m={m} onClick={busy || !m.sender || m.kind === "presence" ? undefined : () => {
                        if (confirm(`Revoke ${m.handle}, the verified sender of message #${m.seq}?`))
                            act("revoke", { account_id: m.sender }, `Revoked ${m.handle}`);
                    }} />
                ))}
            </div>
        </Card>
    );
}
