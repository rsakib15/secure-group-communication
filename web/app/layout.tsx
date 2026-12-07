import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
    title: "Secure Group Communication",
    description: "Pseudonymous end-to-end encrypted group chat",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
    return (
        <html lang="en">
            <body className="min-h-screen antialiased">
                <header className="border-b border-slate-200 bg-slate-900 text-white">
                    <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-3">
                        <Link href="/" className="text-base font-semibold">Secure Group Communication</Link>
                        <nav className="flex gap-5 text-sm text-slate-300">
                            <Link href="/me" className="hover:text-white">My chat</Link>
                            <Link href="/admin" className="hover:text-white">Alice (admin)</Link>
                        </nav>
                    </div>
                </header>
                <main className="mx-auto max-w-6xl px-6 py-8">{children}</main>
            </body>
        </html>
    );
}
