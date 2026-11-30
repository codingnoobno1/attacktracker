import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      fontFamily: {
        mono: ["ui-monospace", "SFMono-Regular", "Menlo", "Monaco", "Consolas", "monospace"],
      },
      colors: {
        cyber: {
          bg: "#040812",
          panel: "#081020",
          border: "#162645",
          cyan: "#00f0ff",
          pink: "#ff2a6d",
          amber: "#ff7b00",
          green: "#38ef7d",
        },
      },
    },
  },
  plugins: [],
};

export default config;
