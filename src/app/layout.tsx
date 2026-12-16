import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "MCP Guard — Read-Only Postgres & Cloud Control-Plane Isolation",
  description:
    "Interactive control-plane isolation policy inspector for MCP PostgreSQL, Cloud tools, and local secret boundaries.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
