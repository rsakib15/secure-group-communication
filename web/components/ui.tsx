"use client";

import type { ReactNode } from "react";
import type { Check, MemberRow, Message } from "@/lib/api";

export const PHASES = ["Disconnected", "Challenged", "Authenticated", "KeyReady", "ChatReady"];

export function Card({ title, children, className = "" }: { title?: string; children: ReactNode; className?: string }) {
    return (
        <section className={`rounded-xl border border-slate-200 bg-white p-5 shadow-sm ${className}`}>
            {title && <h2 className="mb-3 text-sm font-semibold uppercase tracking-wide text-slate-500">{title}</h2>}
            {children}
        </section>
    );
}

export function Button({
    children, onClick, kind = "primary", disabled, type = "button", className = "",
}: {
    children: ReactNode; onClick?: () => void; kind?: "primary" | "secondary" | "danger"; disabled?: boolean;
    type?: "button" | "submit"; className?: string
}) {
    const styles = {
        primary: "bg-blue-600 text-white hover:bg-blue-700",
        secondary: "border border-slate-300 bg-white text-slate-700 hover:bg-slate-50",
        danger: "bg-red-600 text-white hover:bg-red-700",
    }[kind];
    return (
        <button type={type} onClick={onClick} disabled={disabled}
            className={`rounded-lg px-3.5 py-2 text-sm font-medium transition disabled:cursor-not-allowed disabled:opacity-40 ${styles} ${className}`}>
            {children}
        </button>
    );
}

export function OnlineDot({ online }: { online?: boolean }) {
    return <span title={online ? "online" : "offline"}
        className={`inline-block h-2.5 w-2.5 rounded-full ${online ? "bg-green-500" : "bg-slate-300"}`} />;
}

export function idleLabel(timeout: number) {
    return timeout >= 60 ? `${Math.round(timeout / 60)} min` : `${Math.round(timeout)} s`;
}

export function formatCountdown(seconds: number) {
    const s = Math.max(0, Math.floor(seconds));
    return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

export function Tabs({ tabs, active, onChange }: { tabs: string[]; active: string; onChange: (t: string) => void }) {
    return (
        <div className="mb-5 flex gap-1 border-b border-slate-200">
            {tabs.map((t) => (
                <button key={t} onClick={() => onChange(t)}
                    className={`-mb-px border-b-2 px-4 py-2 text-sm font-medium ${t === active
                        ? "border-blue-600 text-blue-700" : "border-transparent text-slate-500 hover:text-slate-800"}`}>
                    {t}
                </button>
            ))}
        </div>
    );
}

export function StatusBadge({ status }: { status: string }) {
    const color = {
        approved: "bg-green-100 text-green-800", active: "bg-green-100 text-green-800",
        pending: "bg-amber-100 text-amber-800", revoked: "bg-red-100 text-red-800", rejected: "bg-red-100 text-red-800",
    }[status] ?? "bg-slate-100 text-slate-700";
    return <span className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${color}`}>{status}</span>;
}

export function StateMachine({ phase }: { phase: string }) {
    const idx = PHASES.indexOf(phase);
    return (
        <div className="flex flex-wrap items-center gap-1.5">
            {PHASES.map((p, i) => (
                <div key={p} className="flex items-center gap-1.5">
                    <span className={`rounded-md px-2.5 py-1 text-xs font-medium ${i === idx ? "bg-blue-600 text-white"
                        : i < idx ? "bg-blue-100 text-blue-800" : "bg-slate-100 text-slate-400"}`}>{p}</span>
                    {i < PHASES.length - 1 && <span className="text-slate-300">›</span>}
                </div>
            ))}
        </div>
    );
}

export function Bubble({ m, onClick }: { m: Message; onClick?: () => void }) {
    const time = new Date(m.time * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    if (m.kind === "nokey" || m.kind === "error") {
        return <p className={`my-2 text-center text-xs italic ${m.kind === "error" ? "text-red-600" : "text-slate-400"}`}>{m.text}</p>;
    }
    if (m.kind === "presence") {
        const on = m.event === "online";
        return (
            <p className="my-2 flex items-center justify-center gap-2 text-xs text-slate-500">
                <span className={`inline-block h-2 w-2 rounded-full ${on ? "bg-green-500" : "bg-slate-400"}`} />
                {m.text} · {time}
            </p>
        );
    }
    const own = m.kind === "own";
    return (
        <div className={`my-1.5 flex ${own ? "justify-end" : "justify-start"}`}>
            <div onClick={onClick}
                className={`max-w-[70%] rounded-2xl px-4 py-2 shadow-sm ${own ? "bg-blue-600 text-white" : "border border-slate-200 bg-white"}
          ${onClick ? "cursor-pointer hover:ring-2 hover:ring-red-300" : ""}`}>
                <div className={`text-xs ${own ? "text-blue-100" : "text-slate-500"}`}>
                    <span className={`font-semibold ${own ? "text-white" : "text-blue-700"}`}>{m.handle}</span>
                    {" "}· level {m.level ?? "?"} · epoch {m.epoch} · {time}
                    {m.verified === false && <span className="ml-1 text-red-600">· NOT VERIFIED</span>}
                </div>
                <div className="mt-0.5 whitespace-pre-wrap break-words">{m.text}</div>
            </div>
        </div>
    );
}

export function CheckList({ checks }: { checks: Check[] }) {
    return (
        <ul className="space-y-1 font-mono text-sm">
            {checks.map((c, i) => (
                <li key={i} className="flex gap-2">
                    <span className={`w-10 font-semibold ${c.ok ? "text-green-700" : "text-red-600"}`}>{c.ok ? "PASS" : "FAIL"}</span>
                    <span className="w-28 text-slate-700">{c.check}</span>
                    <span className="text-slate-500">{c.detail}</span>
                </li>
            ))}
        </ul>
    );
}

export function Notice({ text, kind = "info" }: { text: string; kind?: "info" | "error" | "warn" }) {
    const c = { info: "bg-blue-50 text-blue-800", error: "bg-red-50 text-red-700", warn: "bg-amber-50 text-amber-800" }[kind];
    return <div className={`mb-4 rounded-lg px-4 py-2.5 text-sm ${c}`}>{text}</div>;
}

export function MemberTable({ rows }: { rows: MemberRow[] }) {
    return (
        <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-500">
                <tr><th className="py-2">Pseudonym</th><th>Online</th><th>Level</th><th>Serial</th><th>Status</th><th>Key fingerprint</th></tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
                {rows.map((m) => (
                    <tr key={m.account_id} className={m.status === "revoked" ? "text-red-600" : ""}>
                        <td className="py-2 font-medium">{m.handle}{m.me ? " (you)" : ""}</td>
                        <td><OnlineDot online={m.online} /></td><td>{m.level}</td><td>{m.serial}</td>
                        <td><StatusBadge status={m.status} /></td><td className="font-mono text-xs">{m.fingerprint}</td>
                    </tr>
                ))}
            </tbody>
        </table>
    );
}
