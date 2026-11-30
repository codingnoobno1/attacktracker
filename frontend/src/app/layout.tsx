import type { Metadata } from "next";
import "./globals.css";

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="antialiased selection:bg-blue-100 selection:text-blue-900">
        {children}
      </body>
    </html>
  );
}

export const metadata: Metadata = {
  title: "Sentinel-Map Enterprise | Live Honeypot & Threat Behavior Platform",
  description:
    "Enterprise real-time 3D Honeypot Threat Map & Behavioral Malware Detection Platform for T-Pot, Cowrie, CandyJar, and multi-region Azure telemetry.",
};
