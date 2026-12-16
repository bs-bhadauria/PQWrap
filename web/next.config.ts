import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  async rewrites() {
    const apiUrl = process.env.PQWRAP_API_URL || "http://127.0.0.1:8080";
    return [
      {
        source: "/api/pqwrap/:path*",
        destination: `${apiUrl}/:path*`,
      },
    ];
  },
};

export default nextConfig;
