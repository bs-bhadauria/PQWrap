import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "PQWrap — Zero-Knowledge PQC Control Plane",
  description: "Post-Quantum Envelope Re-Wrapper, Blind-Index Search & CBOM Ledger",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
