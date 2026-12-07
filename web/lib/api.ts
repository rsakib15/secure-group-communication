"use client";

import { useCallback, useEffect, useRef, useState } from "react";

export class ApiError extends Error {
    constructor(message: string, public status: number) {
        super(message);
    }
}

export async function api<T = unknown>(path: string, body?: unknown): Promise<T> {
    const r = await fetch(`/api/${path}`, {
        method: body === undefined ? "GET" : "POST",
        headers: { "content-type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
        cache: "no-store",
    });
    const text = await r.text();
    let data: { detail?: unknown } | null = null;
    try {
        data = text ? JSON.parse(text) : null;
    } catch {
        data = null;
    }
    if (!r.ok) throw new ApiError(typeof data?.detail === "string" ? data.detail : `HTTP ${r.status}`, r.status);
    return data as T;
}

export function usePoll<T>(path: string | null, ms = 1500) {
    const [data, setData] = useState<T | null>(null);
    const [error, setError] = useState<{ message: string; status: number } | null>(null);
    const alive = useRef(true);
    const refresh = useCallback(async () => {
        if (!path) return;
        try {
            const d = await api<T>(path);
            if (alive.current) {
                setData(d);
                setError(null);
            }
        } catch (e) {
            if (alive.current) setError({ message: (e as Error).message, status: (e as ApiError).status ?? 0 });
        }
    }, [path]);
    useEffect(() => {
        alive.current = true;
        refresh();
        const id = setInterval(refresh, ms);
        return () => {
            alive.current = false;
            clearInterval(id);
        };
    }, [refresh, ms]);
    return { data, error, refresh };
}

export function useIdleLogout(agent: "members" | "alice", timeoutSeconds: number, onSignedOut: () => void) {
    const lastActivity = useRef(Date.now());
    const lastPing = useRef(0);
    const [secondsLeft, setSecondsLeft] = useState(timeoutSeconds);

    useEffect(() => {
        const mark = () => {
            lastActivity.current = Date.now();
        };
        const events = ["mousemove", "mousedown", "keydown", "scroll", "touchstart"];
        events.forEach((e) => window.addEventListener(e, mark, { passive: true }));
        const id = setInterval(async () => {
            const idle = (Date.now() - lastActivity.current) / 1000;
            setSecondsLeft(Math.max(0, Math.ceil(timeoutSeconds - idle)));
            if (idle >= timeoutSeconds) {
                clearInterval(id);
                try {
                    await api(`${agent}/auth/logout`, { reason: "idle" });
                } catch {
                    /* the agent may already have signed us out */
                }
                onSignedOut();
            } else if (lastActivity.current > lastPing.current && Date.now() - lastPing.current > 20000) {
                lastPing.current = Date.now();
                api(`${agent}/auth/activity`, {}).catch(() => undefined);
            }
        }, 1000);
        return () => {
            clearInterval(id);
            events.forEach((e) => window.removeEventListener(e, mark));
        };
    }, [agent, timeoutSeconds, onSignedOut]);

    return secondsLeft;
}


export type Check = { check: string; ok: boolean; detail: string };
export type PolicyResult = { client: { level: number; threshold: number }; relay: { accepted: boolean; checks: Check[] } };
export type LastLogin = { epoch?: number; level?: number; threshold?: number; checks?: Check[] };
export type ReconnectResult = { phase: string; epoch: number | null; login: LastLogin };
export type Me = {
    username: string; handle: string; status: string; phase: string; epoch: number | null; group_epoch: number | null;
    level: number | null; fingerprint: string; account_id: string; has_key: boolean; next_counter: number | null;
    outbox: number; last_login: LastLogin; log: string[]; error: string | null; seconds_left: number; idle_timeout: number;
    auto_reconnect: boolean;
    reconnect_needed: { reason: "key_rotated" | "session_ended"; from_epoch: number | null; to_epoch: number; text: string } | null;
};
export type Message = {
    index?: number; seq: number; epoch: number; time: number; handle?: string; level?: number;
    text: string; kind?: string; sender?: string | null; verified?: boolean; event?: string; reason?: string;
};
export type MemberRow = {
    handle: string; account_id: string; level: number; serial: number; status: string; fingerprint: string;
    online?: boolean; since?: number | null; me?: boolean;
};
export type AdminStatus = {
    connected: boolean; error: string | null; fingerprint: string; group_id: string; epoch: number | null;
    state_hash: string | null; keys_sent: number; idle_timeout?: number; members: MemberRow[];
    pending: { account_id: string; handle: string; note: string; fingerprint: string }[];
    deliveries: { request_id: string; handle: string; epoch: number; delivered: boolean; acknowledged: boolean; catch_up?: number }[];
    log: string[];
};
