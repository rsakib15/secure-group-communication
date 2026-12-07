import { isSignedIn } from "@/lib/session";
import AdminApp from "./admin-app";

export const dynamic = "force-dynamic";

export default async function AdminPage() {
    return <AdminApp initiallySignedIn={await isSignedIn("alice")} />;
}
