"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button, Card, Notice } from "@/components/ui";
import { api } from "@/lib/api";

const REASONS: Record<string, string> = {
    idle: "You were signed out after 5 minutes without activity. Sign in again to continue chatting.",
    logout: "You signed out. The group was told that you left.",
    expired: "Your session ended. Please sign in again.",
};

function revealsUsername(username: string, displayName: string) {
    const plain = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");
    const u = plain(username), d = plain(displayName);
    if (!u || !d) return false;
    if (u === d) return true;
    const [shorter, longer] = u.length <= d.length ? [u, d] : [d, u];
    return shorter.length >= 3 && longer.includes(shorter);
}

export default function SignIn({ reason }: { reason: string | null }) {
    const router = useRouter();
    const [mode, setMode] = useState<"login" | "signup">("login");
    const [username, setUsername] = useState("");
    const [displayName, setDisplayName] = useState("");
    const [password, setPassword] = useState("");
    const [confirm, setConfirm] = useState("");
    const [note, setNote] = useState("");
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string | null>(null);

    async function submit(e: React.FormEvent) {
        e.preventDefault();
        setError(null);
        if (mode === "signup" && password !== confirm) return setError("The two passwords are different.");
        if (mode === "signup" && revealsUsername(username, displayName))
            return setError("Your display name must not reveal your username. Choose a different one.");
        setBusy(true);
        try {
            if (mode === "signup") await api("members/auth/signup", { username, display_name: displayName, password, note });
            else await api("members/auth/login", { username, password });
            router.push("/me");
        } catch (ex) {
            setError((ex as Error).message);
            setBusy(false);
        }
    }

    const input = "w-full rounded-lg border border-slate-300 px-3 py-2 text-sm";
    return (
        <div className="mx-auto max-w-md">
            <h1 className="text-2xl font-semibold">{mode === "login" ? "Sign in" : "Create an account"}</h1>
            <p className="mb-6 mt-1 text-sm text-slate-500">
                Pseudonymous, end-to-end encrypted group chat. Use a nickname, not your real name.
            </p>
            {reason && REASONS[reason] && <Notice kind="warn" text={REASONS[reason]} />}
            {error && <Notice kind="error" text={error} />}
            <Card>
                <div className="mb-5 grid grid-cols-2 rounded-lg bg-slate-100 p-1 text-sm">
                    {(["login", "signup"] as const).map((m) => (
                        <button key={m} onClick={() => { setMode(m); setError(null); }}
                            className={`rounded-md py-1.5 font-medium ${mode === m ? "bg-white shadow-sm" : "text-slate-500"}`}>
                            {m === "login" ? "Sign in" : "Sign up"}
                        </button>
                    ))}
                </div>
                <form onSubmit={submit} className="space-y-3">
                    <input className={input} placeholder={mode === "signup" ? "Username (private, only for signing in)" : "Username"}
                        value={username} autoComplete="username" onChange={(e) => setUsername(e.target.value)} />
                    {mode === "signup" && (
                        <input className={input} placeholder="Display name (what the group sees)" value={displayName}
                            onChange={(e) => setDisplayName(e.target.value)} />
                    )}
                    <input className={input} type="password" placeholder="Password" value={password}
                        autoComplete={mode === "login" ? "current-password" : "new-password"} onChange={(e) => setPassword(e.target.value)} />
                    {mode === "signup" && (
                        <>
                            <input className={input} type="password" placeholder="Repeat password" value={confirm} autoComplete="new-password"
                                onChange={(e) => setConfirm(e.target.value)} />
                            <input className={input} placeholder="Note for Alice (optional), e.g. who invited you" value={note}
                                onChange={(e) => setNote(e.target.value)} />
                        </>
                    )}
                    <Button type="submit" disabled={busy || !username.trim() || password.length < 1 || (mode === "signup" && !displayName.trim())}>
                        {busy ? "Please wait…" : mode === "login" ? "Sign in" : "Sign up and request to join"}
                    </Button>
                </form>
                {mode === "signup" && (
                    <p className="mt-4 text-xs leading-relaxed text-slate-500">
                        Your <b>username</b> stays private: it is only used to sign in and is never shown to anyone or sent to
                        the relay. Others see only your <b>display name</b>, which must be different, so nobody can guess your
                        username from the chat. Signing up creates your signing key on this device and encrypts it with your password. Your password is
                        stored only as a salted scrypt hash and is never sent to the relay server. A join request is then sent
                        to Alice; you can chat once she approves it.
                    </p>
                )}
            </Card>
            <p className="mt-6 text-center text-sm text-slate-500">
                Administrator? <Link href="/admin" className="text-blue-700 hover:underline">Open Alice&apos;s console</Link>
            </p>
        </div>
    );
}
