/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        navy: {
          950: "#050912",
          900: "#0a1120",
          850: "#0f172a",
          800: "#141f35",
          700: "#1e2d4a",
        },
        cyanx: {
          400: "#38bdf8",
          500: "#06b6d4",
          600: "#0891b2",
        },
        violetx: {
          400: "#a78bfa",
          500: "#8b5cf6",
        },
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "-apple-system", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
    },
  },
  plugins: [],
};
