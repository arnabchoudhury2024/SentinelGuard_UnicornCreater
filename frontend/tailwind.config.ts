import type { Config } from "tailwindcss";

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: { extend: { colors: { navy: "#07111f", panel: "#101d2d" } } },
  plugins: [],
} satisfies Config;
