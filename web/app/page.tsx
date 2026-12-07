import { redirect } from "next/navigation";
import { isSignedIn } from "@/lib/session";
import SignIn from "./sign-in";

export const dynamic = "force-dynamic";

export default async function Home({ searchParams }: { searchParams: Promise<{ reason?: string }> }) {
    if (await isSignedIn("members")) redirect("/me");
    const { reason } = await searchParams;
    return <SignIn reason={reason ?? null} />;
}
