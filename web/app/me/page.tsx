import { redirect } from "next/navigation";
import { isSignedIn } from "@/lib/session";
import MemberApp from "./member-app";

export const dynamic = "force-dynamic";

export default async function MePage() {
    if (!(await isSignedIn("members"))) redirect("/");
    return <MemberApp />;
}
