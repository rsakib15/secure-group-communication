import type { NextConfig } from "next";

// "standalone" output = a small self-contained server for the Docker image.
const nextConfig: NextConfig = { output: "standalone" };

export default nextConfig;
